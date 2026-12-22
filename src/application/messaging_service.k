// Application Layer: Message Produce, Poll/Fetch, Consumer Offsets & Deferred Poll Registry
// Runs concurrent partition appends inside SQLite BEGIN IMMEDIATE for strictly contiguous offsets,
// enforces idempotent producer epoch fencing + sequence dedup, cooperative CG fencing,
// on-disk segment rolling, and deferred poll park/wake/cancel mutual exclusion.

namespace messaging_service;

import std;
import ffi;
import kboot_ddd;
import kboot_orm;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.consumer_group_ctx;
import src.infrastructure.crypto_kmq;
import src.infrastructure.schema;
import src.infrastructure.segment_store;
import src.infrastructure.hot_engine;
import src.application.topology_service;
import src.application.consumer_group_service;

struct SendResult {
    partition_id: u32 = 0,
    base_offset: u64 = 0,
    timestamp: u64 = 0,
    count: u32 = 0,
    deduplicated: bool = false,
}

struct PollResult {
    ctx: message_ctx::PartitionContext = message_ctx::PartitionContext { .. },
    partition_id: u32 = 0,
    current_offset: u64 = 0,
    count: u32 = 0,
    chain_next_offset: u64 = 0,
}

// ---------------------------------------------------------------------------
// Deferred Poll Registry (Park / Wake / Cancel Mutual Exclusion)
// Anchored in DeferredPollLifecycle.tla (`CancelledNeverCommits`, `BoundedDeferredCapacity`).
// ---------------------------------------------------------------------------

let MAX_DEFERRED_POLLS: i64 = 256;

struct DeferredSlot {
    active: bool = false,
    cancelled: bool = false,
    token_lo: u64 = 0,
    token_hi: u64 = 0,
    stream_id: u32 = 0,
    topic_id: u32 = 0,
    partition_id: u32 = 0,
}

var g_deferred: DeferredSlot[256] = [DeferredSlot { .. }; 256];
var g_notify_mem: u8[32] = [0; 32];

fn notify_seq_ptr() -> u64 {
    return (ffi::slice_ptr(g_notify_mem[..]) + 7) & 0xFFFFFFFFFFFFFFF8;
}

fn partition_notify_seq() -> i64 {
    return ffi::atomic_load_i64(notify_seq_ptr());
}

fn bump_partition_notify() {
    let _ = ffi::atomic_add_i64(notify_seq_ptr(), 1);
}

fn deferred_register(tok_lo: u64, tok_hi: u64, sid: u32, tid: u32, pid: u32) -> i64, kboot_ddd::DomainError {
    for i in MAX_DEFERRED_POLLS {
        if !g_deferred[i].active {
            g_deferred[i] = DeferredSlot {
                active: true,
                cancelled: false,
                token_lo: tok_lo,
                token_hi: tok_hi,
                stream_id: sid,
                topic_id: tid,
                partition_id: pid,
            };
            return i, kboot_ddd::ok_err();
        }
    }
    return -1, identity_ctx::err_iggy(identity_ctx::ERR_DEFERRED_POLL_CAPACITY, "deferred poll capacity exceeded");
}

fn deferred_cancel(tok_lo: u64, tok_hi: u64) -> bool {
    for i in MAX_DEFERRED_POLLS {
        if g_deferred[i].active && g_deferred[i].token_lo == tok_lo && g_deferred[i].token_hi == tok_hi {
            g_deferred[i].cancelled = true;
            bump_partition_notify();
            return true;
        }
    }
    return false;
}

fn deferred_is_cancelled(slot: i64) -> bool {
    if slot < 0 || slot >= MAX_DEFERRED_POLLS { return true; }
    return !g_deferred[slot].active || g_deferred[slot].cancelled;
}

fn deferred_release(slot: i64) {
    if slot >= 0 && slot < MAX_DEFERRED_POLLS {
        g_deferred[slot] = DeferredSlot { .. };
    }
}

// ---------------------------------------------------------------------------
// Consumer Key Helper
// ---------------------------------------------------------------------------

fn consumer_key_str(c: const message_ctx::ConsumerRef&, resolved_cg_id: u32, out: u8[>..]&) {
    out.clear();
    if c.kind == message_ctx::CONSUMER_GROUP && resolved_cg_id > 0 {
        format(out, "cg:", resolved_cg_id);
        return;
    }
    if c.id.kind == stream_ctx::ID_KIND_NUMERIC {
        format(out, "n:", c.id.num_id);
    } else {
        format(out, "s:", c.id.str_id[..]);
    }
}

// ---------------------------------------------------------------------------
// SendMessages (Append-Only Log + Segment Roll + Idempotent Producer Dedup)
// Anchored in PartitionLogAndSegmentRoll.tla & IdempotentProducerDedup.tla.
// ---------------------------------------------------------------------------

// Helper: resolve balanced rr_counter from hot cache (0 SQLite) or DB fallback
fn resolve_rr_counter(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32) -> u64 {
    let rr_c, hit = hot_engine::next_topic_rr(db, stream_id, topic_id);
    if hit { return rr_c; }
    var rr_val: u64 = 0;
    let rst, _ = kboot_orm::db_prepare(db, "SELECT rr_counter FROM kmq_topics WHERE stream_id = ? AND topic_id = ?");
    let _ = kboot_orm::sqlite_bind_int(rst, 1, stream_id);
    let _ = kboot_orm::sqlite_bind_int(rst, 2, topic_id);
    if kboot_orm::sqlite_step(rst) == kboot_orm::SQLITE_ROW {
        rr_val = kboot_orm::sqlite_col_int(rst, 0) as! u64;
    }
    kboot_orm::sqlite_finalize(rst);
    let up_rr, _ = kboot_orm::db_prepare(db, "UPDATE kmq_topics SET rr_counter = rr_counter + 1 WHERE stream_id = ? AND topic_id = ?");
    let _ = kboot_orm::sqlite_bind_int(up_rr, 1, stream_id);
    let _ = kboot_orm::sqlite_bind_int(up_rr, 2, topic_id);
    let _ = kboot_orm::sqlite_step(up_rr);
    kboot_orm::sqlite_finalize(up_rr);
    return rr_val;
}

// Helper: idempotent producer check before append; returns 0=proceed, 1=duplicate (res_out populated), -1=err (err_out set)
fn check_idemp_producer(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, pid: u32,
                        producer_id: u64, epoch: u16, base_seq: u32, now_us: u64,
                        res_out: SendResult&, err_out: kboot_ddd::DomainError&) -> i32 {
    let pst, _ = kboot_orm::db_prepare(db,
        "SELECT epoch, last_sequence, last_base_offset, last_msg_count FROM kmq_producer_state WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND producer_id = ?");
    let _ = kboot_orm::sqlite_bind_int(pst, 1, stream_id);
    let _ = kboot_orm::sqlite_bind_int(pst, 2, topic_id);
    let _ = kboot_orm::sqlite_bind_int(pst, 3, pid);
    let _ = kboot_orm::sqlite_bind_int(pst, 4, producer_id as! i64);
    var has_ps = false;
    var ps = message_ctx::ProducerEpochState { producer_id: producer_id, .. };
    if kboot_orm::sqlite_step(pst) == kboot_orm::SQLITE_ROW {
        has_ps = true;
        ps.epoch = kboot_orm::sqlite_col_int(pst, 0) as! u16;
        ps.last_sequence = kboot_orm::sqlite_col_int(pst, 1);
        ps.last_base_offset = kboot_orm::sqlite_col_int(pst, 2) as! u64;
        ps.last_msg_count = kboot_orm::sqlite_col_int(pst, 3) as! u32;
    }
    kboot_orm::sqlite_finalize(pst);

    let decision = message_ctx::check_producer_sequence(ps, has_ps, epoch, base_seq);
    if decision == message_ctx::DEDUP_ZOMBIE_EPOCH {
        err_out = identity_ctx::err_iggy(identity_ctx::ERR_INVALID_OFFSET, "zombie producer epoch fenced");
        return -1;
    }
    if decision == message_ctx::DEDUP_OUT_OF_ORDER {
        err_out = identity_ctx::err_iggy(identity_ctx::ERR_INVALID_OFFSET, "out-of-order producer sequence");
        return -1;
    }
    if decision == message_ctx::DEDUP_DUPLICATE {
        res_out = SendResult {
            partition_id: pid,
            base_offset: ps.last_base_offset,
            timestamp: now_us,
            count: ps.last_msg_count,
            deduplicated: true,
        };
        return 1;
    }
    return 0;
}

fn store_idemp_producer(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, pid: u32,
                        producer_id: u64, epoch: u16, base_seq: u32, base_offset: u64, msg_cnt: u32) {
    let ups, _ = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kmq_producer_state (stream_id, topic_id, partition_id, producer_id, epoch, last_sequence, last_base_offset, last_msg_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
    let _ = kboot_orm::sqlite_bind_int(ups, 1, stream_id);
    let _ = kboot_orm::sqlite_bind_int(ups, 2, topic_id);
    let _ = kboot_orm::sqlite_bind_int(ups, 3, pid);
    let _ = kboot_orm::sqlite_bind_int(ups, 4, producer_id as! i64);
    let _ = kboot_orm::sqlite_bind_int(ups, 5, epoch);
    let _ = kboot_orm::sqlite_bind_int(ups, 6, base_seq);
    let _ = kboot_orm::sqlite_bind_int(ups, 7, base_offset as! i64);
    let _ = kboot_orm::sqlite_bind_int(ups, 8, msg_cnt);
    let _ = kboot_orm::sqlite_step(ups);
    kboot_orm::sqlite_finalize(ups);
}

// Zero-copy TCP hot-path send: stamps client wire batch IN-PLACE and appends via HotPartition engine.
// ZERO MessageList allocation, ZERO payload copy, ZERO per-request SQLite transaction!
@kboot_ddd::CommandHandlerSync("message.send_client_batch_in_place")
fn cmd_send_client_batch_in_place(db: const kboot_orm::Db&, data_dir: const u8[:],
                                  enc: const crypto_kmq::EncryptionConfig&,
                                  t: const stream_ctx::TopicAggregate&,
                                  partitioning: const stream_ctx::Partitioning&,
                                  batch_mut: u8[:], now_us: u64,
                                  res_out: SendResult&) -> kboot_ddd::DomainError {
    var peek_h = message_ctx::BatchHeader { .. };
    let pk_err = message_ctx::peek_client_batch_header(batch_mut, peek_h);
    if kboot_ddd::is_err(pk_err) { return pk_err; }

    var rr_val: u64 = 0;
    if partitioning.kind == stream_ctx::PART_KIND_BALANCED {
        rr_val = resolve_rr_counter(db, t.stream_id, t.topic_id);
    }
    let pid, perr = stream_ctx::select_partition(partitioning, t.partitions_count, rr_val);
    if kboot_ddd::is_err(perr) { return perr; }

    let is_idemp = (peek_h.flags & message_ctx::BATCH_FLAG_PRODUCER) != 0 && peek_h.producer_id > 0;
    if is_idemp {
        var ierr = kboot_ddd::ok_err();
        let ic = check_idemp_producer(db, t.stream_id, t.topic_id, pid, peek_h.producer_id,
            peek_h.epoch, peek_h.base_sequence, now_us, res_out, ierr);
        if ic < 0 { return ierr; }
        if ic > 0 { return kboot_ddd::ok_err(); }
    }

    let slot = hot_engine::load_or_get_partition(db, data_dir, t, pid);
    if slot < 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "partition not found");
    }
    let base_offset = hot_engine::slot_next_base_offset(slot);
    var stamped_h = message_ctx::BatchHeader { .. };
    let serr = message_ctx::stamp_client_batch_in_place(batch_mut, pid, base_offset, now_us, stamped_h);
    if kboot_ddd::is_err(serr) { return serr; }

    var written: u64 = 0;
    let aerr = hot_engine::append_placed_batch(db, data_dir, slot, base_offset,
        stamped_h.message_count, now_us, batch_mut, enc, written);
    if kboot_ddd::is_err(aerr) { return aerr; }

    if is_idemp {
        store_idemp_producer(db, t.stream_id, t.topic_id, pid, peek_h.producer_id,
            peek_h.epoch, peek_h.base_sequence, base_offset, stamped_h.message_count);
    }
    bump_partition_notify();
    res_out = SendResult {
        partition_id: pid,
        base_offset: base_offset,
        timestamp: now_us,
        count: stamped_h.message_count,
        deduplicated: false,
    };
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("message.send_messages")
fn cmd_send_messages(db: const kboot_orm::Db&, data_dir: const u8[:],
                     enc: const crypto_kmq::EncryptionConfig&,
                     stream_id: const stream_ctx::Identifier&,
                     topic_id: const stream_ctx::Identifier&,
                     partitioning: const stream_ctx::Partitioning&,
                     producer_id: u64, epoch: u16, base_seq: u32, flags: u8,
                     msgs: const message_ctx::MessageList&, fsync_durable: bool,
                     now_us: u64, corr: const kboot_ddd::CorrelationContext&,
                     res_out: SendResult&) -> kboot_ddd::DomainError {
    let _ = fsync_durable;
    let _ = corr;
    if msgs.metas.len == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGES_COUNT, "messages list cannot be empty");
    }

    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic_fast(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    var rr_val: u64 = 0;
    if partitioning.kind == stream_ctx::PART_KIND_BALANCED {
        rr_val = resolve_rr_counter(db, t.stream_id, t.topic_id);
    }

    let pid, perr = stream_ctx::select_partition(partitioning, t.partitions_count, rr_val);
    if kboot_ddd::is_err(perr) { return perr; }

    let is_idemp = (flags & message_ctx::BATCH_FLAG_PRODUCER) != 0 && producer_id > 0;
    if is_idemp {
        var ierr = kboot_ddd::ok_err();
        let ic = check_idemp_producer(db, t.stream_id, t.topic_id, pid, producer_id,
            epoch, base_seq, now_us, res_out, ierr);
        if ic < 0 { return ierr; }
        if ic > 0 { return kboot_ddd::ok_err(); }
    }

    let slot = hot_engine::load_or_get_partition(db, data_dir, t, pid);
    if slot < 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "partition not found");
    }
    let base_offset = hot_engine::slot_next_base_offset(slot);
    let msg_cnt: u32 = msgs.metas.len as! u32;

    var batch_bytes: u8[>..] = [];
    let berr = message_ctx::build_canonical_batch(pid, base_offset, now_us, producer_id, epoch, base_seq, flags, msgs, batch_bytes);
    if kboot_ddd::is_err(berr) { return berr; }

    var written: u64 = 0;
    let aerr = hot_engine::append_placed_batch(db, data_dir, slot, base_offset,
        msg_cnt, now_us, batch_bytes[..], enc, written);
    if kboot_ddd::is_err(aerr) { return aerr; }

    if is_idemp {
        store_idemp_producer(db, t.stream_id, t.topic_id, pid, producer_id, epoch, base_seq, base_offset, msg_cnt);
    }

    bump_partition_notify();
    res_out = SendResult {
        partition_id: pid,
        base_offset: base_offset,
        timestamp: now_us,
        count: msg_cnt,
        deduplicated: false,
    };
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Consumer Offsets (Store / Get / Delete — Consumer, ConsumerGroup, ExternalGroup)
// Anchored in ConsumerOffsetMonotonicityAndCommit.tla.
// ---------------------------------------------------------------------------

fn resolve_consumer_and_partition(db: const kboot_orm::Db&, t: const stream_ctx::TopicAggregate&,
                                  consumer: const message_ctx::ConsumerRef&, client_id: u32,
                                  claimed_gen: u32, has_part_id: bool, req_part_id: u32,
                                  pid_out: u32&, ckey_out: u8[>..]&) -> kboot_ddd::DomainError {
    if consumer.kind == message_ctx::CONSUMER_GROUP {
        let sid = stream_ctx::id_numeric(t.stream_id);
        let tid = stream_ctx::id_numeric(t.topic_id);
        var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
        let gerr = consumer_group_service::qry_get_cg(db, sid, tid, consumer.id, cg);
        if kboot_ddd::is_err(gerr) { return gerr; }
        consumer_key_str(consumer, cg.group_id, ckey_out);
        if has_part_id {
            if client_id > 0 {
                let ferr = consumer_group_ctx::cg_verify_member_ownership(cg, client_id, claimed_gen, req_part_id);
                if kboot_ddd::is_err(ferr) { return ferr; }
            }
            if req_part_id >= t.partitions_count {
                return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "partition not found");
            }
            pid_out = req_part_id;
            return kboot_ddd::ok_err();
        }
        // Pick first assigned partition for this joined member
        let mi = consumer_group_ctx::cg_find_member(cg, client_id);
        if mi < 0 {
            return identity_ctx::err_iggy(identity_ctx::ERR_CG_MEMBER_NOT_FOUND, "client not joined to consumer group");
        }
        if claimed_gen > 0 && claimed_gen != cg.generation {
            return identity_ctx::err_iggy(identity_ctx::ERR_STALE_CG_GENERATION, "stale consumer group generation");
        }
        if cg.members[mi].assigned_count == 0 {
            return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_OWNED, "no partitions assigned to member");
        }
        pid_out = cg.members[mi].assigned_partitions[0];
        return kboot_ddd::ok_err();
    }
    consumer_key_str(consumer, 0, ckey_out);
    let pid = if has_part_id { req_part_id } else { 0 };
    if pid >= t.partitions_count {
        return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "partition not found");
    }
    pid_out = pid;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("message.store_consumer_offset")
fn cmd_store_consumer_offset(db: const kboot_orm::Db&, consumer: const message_ctx::ConsumerRef&,
                             client_id: u32, claimed_gen: u32,
                             stream_id: const stream_ctx::Identifier&,
                             topic_id: const stream_ctx::Identifier&,
                             has_part_id: bool, partition_id: u32, offset: u64,
                             now_us: u64) -> kboot_ddd::DomainError {
    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic_fast(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    var pid: u32 = 0; var ckey: u8[>..] = [];
    let rerr = resolve_consumer_and_partition(db, t, consumer, client_id, claimed_gen, has_part_id, partition_id, pid, ckey);
    if kboot_ddd::is_err(rerr) { return rerr; }

    var cur_off: u64 = 0; var has_msgs = false; var inc_tmp: u64 = 0; var ogen_tmp: u64 = 0;
    let _ = hot_engine::get_live_partition_head(db, t.stream_id, t.topic_id, pid, cur_off, has_msgs, inc_tmp, ogen_tmp);

    let verr = consumer_group_ctx::validate_consumer_offset_store(has_msgs, cur_off, offset);
    if kboot_ddd::is_err(verr) { return verr; }

    let st, perr = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kmq_consumer_offsets (stream_id, topic_id, partition_id, consumer_kind, consumer_key, stored_offset, updated_at_us) VALUES (?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(st, 3, pid);
    let _ = kboot_orm::sqlite_bind_int(st, 4, consumer.kind);
    let _ = kboot_orm::sqlite_bind_text(st, 5, ckey[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 6, offset as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 7, now_us as! i64);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("message.get_consumer_offset")
fn qry_get_consumer_offset(db: const kboot_orm::Db&, consumer: const message_ctx::ConsumerRef&,
                           client_id: u32, stream_id: const stream_ctx::Identifier&,
                           topic_id: const stream_ctx::Identifier&,
                           has_part_id: bool, partition_id: u32,
                           found_out: bool&, info_out: consumer_group_ctx::ConsumerOffsetInfo&) -> kboot_ddd::DomainError {
    found_out = false;
    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic_fast(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    var pid: u32 = 0; var ckey: u8[>..] = [];
    let rerr = resolve_consumer_and_partition(db, t, consumer, client_id, 0, has_part_id, partition_id, pid, ckey);
    if kboot_ddd::is_err(rerr) { return rerr; }

    var cur_off: u64 = 0; var has_m_tmp = false; var inc_tmp: u64 = 0; var ogen_tmp: u64 = 0;
    let _ = hot_engine::get_live_partition_head(db, t.stream_id, t.topic_id, pid, cur_off, has_m_tmp, inc_tmp, ogen_tmp);

    let st, perr = kboot_orm::db_prepare(db,
        "SELECT stored_offset FROM kmq_consumer_offsets WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND consumer_kind = ? AND consumer_key = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(st, 3, pid);
    let _ = kboot_orm::sqlite_bind_int(st, 4, consumer.kind);
    let _ = kboot_orm::sqlite_bind_text(st, 5, ckey[..]);
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        found_out = true;
        info_out = consumer_group_ctx::ConsumerOffsetInfo {
            partition_id: pid,
            current_offset: cur_off,
            stored_offset: kboot_orm::sqlite_col_int(st, 0) as! u64,
        };
    }
    kboot_orm::sqlite_finalize(st);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("message.delete_consumer_offset")
fn cmd_delete_consumer_offset(db: const kboot_orm::Db&, consumer: const message_ctx::ConsumerRef&,
                              client_id: u32, stream_id: const stream_ctx::Identifier&,
                              topic_id: const stream_ctx::Identifier&,
                              has_part_id: bool, partition_id: u32) -> kboot_ddd::DomainError {
    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    var pid: u32 = 0; var ckey: u8[>..] = [];
    let rerr = resolve_consumer_and_partition(db, t, consumer, client_id, 0, has_part_id, partition_id, pid, ckey);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let st, perr = kboot_orm::db_prepare(db,
        "DELETE FROM kmq_consumer_offsets WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND consumer_kind = ? AND consumer_key = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(st, 3, pid);
    let _ = kboot_orm::sqlite_bind_int(st, 4, consumer.kind);
    let _ = kboot_orm::sqlite_bind_text(st, 5, ckey[..]);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// PollMessages & FetchMessages (All 7 Polling Strategies + Auto-Commit)
// ---------------------------------------------------------------------------

// Zero-copy TCP hot poll: tries to serve exact canonical batch straight from hot slab into `raw_batch_out`!
// Returns 1 on direct zero-copy hit (0 decode, 0 re-encode, 0 re-hash!), 0 on miss (caller runs qry_poll_messages).
fn try_poll_raw_fast(db: const kboot_orm::Db&, enc: const crypto_kmq::EncryptionConfig&,
                     t: const stream_ctx::TopicAggregate&, consumer: const message_ctx::ConsumerRef&,
                     has_part_id: bool, partition_id: u32,
                     strategy: const message_ctx::PollingStrategy&, count: u32,
                     auto_commit: bool, now_us: u64,
                     res_out: PollResult&, raw_batch_out: u8[>..]&) -> i32 {
    if enc.enabled || consumer.kind == message_ctx::CONSUMER_GROUP { return 0; }
    if strategy.kind == message_ctx::POLL_TIMESTAMP || strategy.kind == message_ctx::POLL_NEXT { return 0; }
    let pid = if has_part_id { partition_id } else { 0 };
    if pid >= t.partitions_count { return 0; }
    var cur_off: u64 = 0; var has_msgs = false; var inc: u64 = 0; var ogen: u64 = 0;
    if !hot_engine::get_live_partition_head(db, t.stream_id, t.topic_id, pid, cur_off, has_msgs, inc, ogen) {
        return 0;
    }
    if !has_msgs { return 0; }
    let start_off, has_any = message_ctx::resolve_poll_start_offset(strategy, has_msgs, cur_off, false, 0, count);
    if !has_any { return 0; }
    let max_c: u32 = if count == 0 { 1000 } else { count };
    var c_off: u64 = 0; var c_inc: u64 = 0; var c_ogen: u64 = 0; var mcnt: u32 = 0; var cnext: u64 = 0;
    if hot_engine::try_poll_hot_raw_batch(db, t.stream_id, t.topic_id, pid, start_off, max_c, enc,
            c_off, c_inc, c_ogen, mcnt, cnext, raw_batch_out) != 1 {
        return 0;
    }
    var m_view: u32 = 0; var m_op: u64 = 0; var m_cm: u64 = 0;
    schema::read_meta_view_op(db, m_view, m_op, m_cm);
    res_out = PollResult {
        ctx: message_ctx::PartitionContext { incarnation: c_inc, owner_generation: c_ogen, metadata_op: m_op },
        partition_id: pid,
        current_offset: c_off,
        count: mcnt,
        chain_next_offset: cnext,
    };
    if auto_commit && mcnt > 0 {
        var ckey: u8[>..] = [];
        consumer_key_str(consumer, 0, ckey);
        let last_off = cnext - 1;
        let st, _ = kboot_orm::db_prepare(db,
            "INSERT OR REPLACE INTO kmq_consumer_offsets (stream_id, topic_id, partition_id, consumer_kind, consumer_key, stored_offset, updated_at_us) VALUES (?, ?, ?, ?, ?, ?, ?)");
        let _ = kboot_orm::sqlite_bind_int(st, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(st, 2, t.topic_id);
        let _ = kboot_orm::sqlite_bind_int(st, 3, pid);
        let _ = kboot_orm::sqlite_bind_int(st, 4, consumer.kind);
        let _ = kboot_orm::sqlite_bind_text(st, 5, ckey[..]);
        let _ = kboot_orm::sqlite_bind_int(st, 6, last_off as! i64);
        let _ = kboot_orm::sqlite_bind_int(st, 7, now_us as! i64);
        let _ = kboot_orm::sqlite_step(st);
        kboot_orm::sqlite_finalize(st);
    }
    return 1;
}

// Fast HTTP JSON hot poll: formats JSON + SIMD Base64 directly from hot slab with ZERO MessageList copy!
// Returns 1 on hit (out_json populated), 0 on miss.
fn try_poll_http_json_fast(db: const kboot_orm::Db&, enc: const crypto_kmq::EncryptionConfig&,
                           t: const stream_ctx::TopicAggregate&,
                           has_part_id: bool, partition_id: u32,
                           strategy: const message_ctx::PollingStrategy&, count: u32,
                           out_json: u8[>..]&) -> i32 {
    if enc.enabled { return 0; }
    if strategy.kind == message_ctx::POLL_TIMESTAMP || strategy.kind == message_ctx::POLL_NEXT { return 0; }
    let pid = if has_part_id { partition_id } else { 0 };
    if pid >= t.partitions_count { return 0; }
    var cur_off: u64 = 0; var has_msgs = false; var inc: u64 = 0; var ogen: u64 = 0;
    if !hot_engine::get_live_partition_head(db, t.stream_id, t.topic_id, pid, cur_off, has_msgs, inc, ogen) {
        return 0;
    }
    if !has_msgs { return 0; }
    let start_off, has_any = message_ctx::resolve_poll_start_offset(strategy, has_msgs, cur_off, false, 0, count);
    if !has_any { return 0; }
    let max_c: u32 = if count == 0 { 1000 } else { count };
    var m_view: u32 = 0; var m_op: u64 = 0; var m_cm: u64 = 0;
    schema::read_meta_view_op(db, m_view, m_op, m_cm);
    return hot_engine::try_poll_hot_http_json(db, t.stream_id, t.topic_id, pid, start_off, max_c, m_op, enc, out_json);
}

@kboot_ddd::QueryHandlerSync("message.poll_messages")
fn qry_poll_messages(db: const kboot_orm::Db&, data_dir: const u8[:],
                     enc: const crypto_kmq::EncryptionConfig&,
                     consumer: const message_ctx::ConsumerRef&,
                     client_id: u32, claimed_gen: u32,
                     stream_id: const stream_ctx::Identifier&,
                     topic_id: const stream_ctx::Identifier&,
                     has_part_id: bool, partition_id: u32,
                     strategy: const message_ctx::PollingStrategy&,
                     count: u32, auto_commit: bool, now_us: u64,
                     res_out: PollResult&, msgs_out: message_ctx::MessageList&) -> kboot_ddd::DomainError {
    message_ctx::msg_list_clear(msgs_out);
    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic_fast(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    var pid: u32 = 0; var ckey: u8[>..] = [];
    let rerr = resolve_consumer_and_partition(db, t, consumer, client_id, claimed_gen, has_part_id, partition_id, pid, ckey);
    if kboot_ddd::is_err(rerr) { return rerr; }

    var cur_off: u64 = 0; var has_msgs = false; var inc: u64 = 0; var ogen: u64 = 0;
    if !hot_engine::get_live_partition_head(db, t.stream_id, t.topic_id, pid, cur_off, has_msgs, inc, ogen) {
        return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "partition not found");
    }

    var m_view: u32 = 0; var m_op: u64 = 0; var m_cm: u64 = 0;
    schema::read_meta_view_op(db, m_view, m_op, m_cm);
    res_out = PollResult {
        ctx: message_ctx::PartitionContext { incarnation: inc, owner_generation: ogen, metadata_op: m_op },
        partition_id: pid,
        current_offset: cur_off,
        count: 0,
        chain_next_offset: if has_msgs { cur_off + 1 } else { 0 },
    };
    if !has_msgs { return kboot_ddd::ok_err(); }

    var has_stored = false;
    var stored_off: u64 = 0;
    if strategy.kind == message_ctx::POLL_NEXT {
        let qoff, _ = kboot_orm::db_prepare(db,
            "SELECT stored_offset FROM kmq_consumer_offsets WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND consumer_kind = ? AND consumer_key = ?");
        let _ = kboot_orm::sqlite_bind_int(qoff, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(qoff, 2, t.topic_id);
        let _ = kboot_orm::sqlite_bind_int(qoff, 3, pid);
        let _ = kboot_orm::sqlite_bind_int(qoff, 4, consumer.kind);
        let _ = kboot_orm::sqlite_bind_text(qoff, 5, ckey[..]);
        if kboot_orm::sqlite_step(qoff) == kboot_orm::SQLITE_ROW {
            has_stored = true;
            stored_off = kboot_orm::sqlite_col_int(qoff, 0) as! u64;
        }
        kboot_orm::sqlite_finalize(qoff);
    }

    let use_ts = strategy.kind == message_ctx::POLL_TIMESTAMP;
    var start_off: u64 = 0;
    if !use_ts {
        let so, has_any = message_ctx::resolve_poll_start_offset(strategy, has_msgs, cur_off, has_stored, stored_off, count);
        if !has_any { return kboot_ddd::ok_err(); }
        start_off = so;
    }

    let max_c: u32 = if count == 0 { 1000 } else { count };
    var served_hot = false;
    if !use_ts {
        if hot_engine::try_poll_hot_messages(db, t.stream_id, t.topic_id, pid, start_off, max_c, enc, msgs_out) == 1 {
            served_hot = true;
        }
    }

    if !served_hot {
        hot_engine::record_hot_miss();
        if !hot_engine::flush_partition(db, t.stream_id, t.topic_id, pid) {
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed flushing partition for cold read");
        }
        // List candidate segments in order
        let qsegs, _ = kboot_orm::db_prepare(db,
            "SELECT start_offset, end_offset FROM kmq_segments WHERE stream_id = ? AND topic_id = ? AND partition_id = ? ORDER BY start_offset ASC");
        let _ = kboot_orm::sqlite_bind_int(qsegs, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(qsegs, 2, t.topic_id);
        let _ = kboot_orm::sqlite_bind_int(qsegs, 3, pid);
        var seg_starts: u64[>..] = [];
        var seg_ends: u64[>..] = [];
        while kboot_orm::sqlite_step(qsegs) == kboot_orm::SQLITE_ROW {
            seg_starts.push(kboot_orm::sqlite_col_int(qsegs, 0) as! u64);
            seg_ends.push(kboot_orm::sqlite_col_int(qsegs, 1) as! u64);
        }
        kboot_orm::sqlite_finalize(qsegs);

        for i in seg_starts.len {
            if (msgs_out.metas.len as! u32) >= max_c { break; }
            if !use_ts && seg_ends[i] < start_off && i + 1 < seg_starts.len { continue; }
            let rem = max_c - (msgs_out.metas.len as! u32);
            let rseg_err = segment_store::read_segment_messages(data_dir, t.stream_id, t.topic_id, pid,
                seg_starts[i], start_off, use_ts, strategy.value, rem, enc, msgs_out);
            if kboot_ddd::is_err(rseg_err) { return rseg_err; }
        }
    }

    res_out.count = msgs_out.metas.len as! u32;
    if msgs_out.metas.len > 0 {
        hot_engine::record_poll(msgs_out.metas.len as u64);
        let last_off = msgs_out.metas[msgs_out.metas.len - 1].offset;
        res_out.chain_next_offset = last_off + 1;
        if auto_commit {
            let st, _ = kboot_orm::db_prepare(db,
                "INSERT OR REPLACE INTO kmq_consumer_offsets (stream_id, topic_id, partition_id, consumer_kind, consumer_key, stored_offset, updated_at_us) VALUES (?, ?, ?, ?, ?, ?, ?)");
            let _ = kboot_orm::sqlite_bind_int(st, 1, t.stream_id);
            let _ = kboot_orm::sqlite_bind_int(st, 2, t.topic_id);
            let _ = kboot_orm::sqlite_bind_int(st, 3, pid);
            let _ = kboot_orm::sqlite_bind_int(st, 4, consumer.kind);
            let _ = kboot_orm::sqlite_bind_text(st, 5, ckey[..]);
            let _ = kboot_orm::sqlite_bind_int(st, 6, last_off as! i64);
            let _ = kboot_orm::sqlite_bind_int(st, 7, now_us as! i64);
            let _ = kboot_orm::sqlite_step(st);
            kboot_orm::sqlite_finalize(st);
        }
    }
    return kboot_ddd::ok_err();
}
