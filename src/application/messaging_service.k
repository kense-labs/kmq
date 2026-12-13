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

let MAX_DEFERRED_POLLS: i64 = 64;

struct DeferredSlot {
    active: bool = false,
    cancelled: bool = false,
    token_lo: u64 = 0,
    token_hi: u64 = 0,
    stream_id: u32 = 0,
    topic_id: u32 = 0,
    partition_id: u32 = 0,
}

var g_deferred: DeferredSlot[64] = [DeferredSlot { .. }; 64];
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

@kboot_ddd::CommandHandler("SendMessages")
fn cmd_send_messages(db: const kboot_orm::Db&, data_dir: const u8[:],
                     enc: const crypto_kmq::EncryptionConfig&,
                     stream_id: const stream_ctx::Identifier&,
                     topic_id: const stream_ctx::Identifier&,
                     partitioning: const stream_ctx::Partitioning&,
                     producer_id: u64, epoch: u16, base_seq: u32, flags: u8,
                     msgs: const message_ctx::MessageList&, fsync_durable: bool,
                     now_us: u64, corr: const kboot_ddd::CorrelationContext&,
                     res_out: SendResult&) -> kboot_ddd::DomainError {
    if msgs.metas.len == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGES_COUNT, "messages list cannot be empty");
    }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { let _ = kboot_orm::db_rollback(db); return terr; }

    // Fetch & advance rr_counter atomically when Balanced partitioning is used
    var rr_val: u64 = 0;
    if partitioning.kind == stream_ctx::PART_KIND_BALANCED {
        let rst, _ = kboot_orm::db_prepare(db, "SELECT rr_counter FROM kmq_topics WHERE stream_id = ? AND topic_id = ?");
        let _ = kboot_orm::sqlite_bind_int(rst, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(rst, 2, t.topic_id);
        if kboot_orm::sqlite_step(rst) == kboot_orm::SQLITE_ROW {
            rr_val = kboot_orm::sqlite_col_int(rst, 0) as! u64;
        }
        kboot_orm::sqlite_finalize(rst);
        let up_rr, _ = kboot_orm::db_prepare(db, "UPDATE kmq_topics SET rr_counter = rr_counter + 1 WHERE stream_id = ? AND topic_id = ?");
        let _ = kboot_orm::sqlite_bind_int(up_rr, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(up_rr, 2, t.topic_id);
        let _ = kboot_orm::sqlite_step(up_rr);
        kboot_orm::sqlite_finalize(up_rr);
    }

    let pid, perr = stream_ctx::select_partition(partitioning, t.partitions_count, rr_val);
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }

    // Idempotent producer epoch fencing & sequence deduplication
    let is_idemp = (flags & message_ctx::BATCH_FLAG_PRODUCER) != 0 && producer_id > 0;
    if is_idemp {
        let pst, _ = kboot_orm::db_prepare(db,
            "SELECT epoch, last_sequence, last_base_offset, last_msg_count FROM kmq_producer_state WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND producer_id = ?");
        let _ = kboot_orm::sqlite_bind_int(pst, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(pst, 2, t.topic_id);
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
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_OFFSET, "zombie producer epoch fenced");
        }
        if decision == message_ctx::DEDUP_OUT_OF_ORDER {
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_OFFSET, "out-of-order producer sequence");
        }
        if decision == message_ctx::DEDUP_DUPLICATE {
            let _ = kboot_orm::db_rollback(db);
            res_out = SendResult {
                partition_id: pid,
                base_offset: ps.last_base_offset,
                timestamp: now_us,
                count: ps.last_msg_count,
                deduplicated: true,
            };
            return kboot_ddd::ok_err();
        }
    }

    // Load partition current_offset & has_messages inside BEGIN IMMEDIATE
    let qpart, _ = kboot_orm::db_prepare(db,
        "SELECT current_offset, has_messages, size_bytes, messages_count FROM kmq_partitions WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
    let _ = kboot_orm::sqlite_bind_int(qpart, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 3, pid);
    if kboot_orm::sqlite_step(qpart) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(qpart);
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "partition not found");
    }
    let cur_off = kboot_orm::sqlite_col_int(qpart, 0) as! u64;
    let has_msgs = kboot_orm::sqlite_col_int(qpart, 1) != 0;
    kboot_orm::sqlite_finalize(qpart);

    let base_offset: u64 = if has_msgs { cur_off + 1 } else { 0 };
    let msg_cnt: u32 = msgs.metas.len as! u32;
    let end_offset: u64 = base_offset + (msg_cnt as u64) - 1;

    var batch_bytes: u8[>..] = [];
    let berr = message_ctx::build_canonical_batch(pid, base_offset, now_us, producer_id, epoch, base_seq, flags, msgs, batch_bytes);
    if kboot_ddd::is_err(berr) { let _ = kboot_orm::db_rollback(db); return berr; }

    // Enforce max_topic_size if configured
    if t.max_topic_size > 0 && (t.size_bytes + (batch_bytes.len as u64)) > t.max_topic_size {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_MAX_TOPIC_SIZE_EXCEEDED, "max_topic_size exceeded");
    }

    // Load active (unsealed) segment for this partition
    let qseg, _ = kboot_orm::db_prepare(db,
        "SELECT start_offset, size_bytes FROM kmq_segments WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND sealed = 0 ORDER BY start_offset DESC LIMIT 1");
    let _ = kboot_orm::sqlite_bind_int(qseg, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(qseg, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(qseg, 3, pid);
    var seg_start: u64 = base_offset;
    var seg_size: u64 = 0;
    var has_seg = false;
    if kboot_orm::sqlite_step(qseg) == kboot_orm::SQLITE_ROW {
        has_seg = true;
        seg_start = kboot_orm::sqlite_col_int(qseg, 0) as! u64;
        seg_size = kboot_orm::sqlite_col_int(qseg, 1) as! u64;
    }
    kboot_orm::sqlite_finalize(qseg);

    var rolled = false;
    if !has_seg {
        let ins, _ = kboot_orm::db_prepare(db,
            "INSERT INTO kmq_segments (stream_id, topic_id, partition_id, start_offset, end_offset, size_bytes, messages_count, sealed, last_timestamp_us) VALUES (?, ?, ?, ?, ?, 0, 0, 0, ?)");
        let _ = kboot_orm::sqlite_bind_int(ins, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(ins, 2, t.topic_id);
        let _ = kboot_orm::sqlite_bind_int(ins, 3, pid);
        let _ = kboot_orm::sqlite_bind_int(ins, 4, base_offset as! i64);
        let _ = kboot_orm::sqlite_bind_int(ins, 5, base_offset as! i64);
        let _ = kboot_orm::sqlite_bind_int(ins, 6, now_us as! i64);
        let _ = kboot_orm::sqlite_step(ins);
        kboot_orm::sqlite_finalize(ins);
        seg_start = base_offset;
        seg_size = 0;
    } else if stream_ctx::should_roll_segment(seg_size, batch_bytes.len as u64, t.segment_max_bytes) {
        // Seal old active segment & open a fresh active segment starting at base_offset
        let seal_st, _ = kboot_orm::db_prepare(db,
            "UPDATE kmq_segments SET sealed = 1 WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND start_offset = ?");
        let _ = kboot_orm::sqlite_bind_int(seal_st, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(seal_st, 2, t.topic_id);
        let _ = kboot_orm::sqlite_bind_int(seal_st, 3, pid);
        let _ = kboot_orm::sqlite_bind_int(seal_st, 4, seg_start as! i64);
        let _ = kboot_orm::sqlite_step(seal_st);
        kboot_orm::sqlite_finalize(seal_st);

        let new_st, _ = kboot_orm::db_prepare(db,
            "INSERT INTO kmq_segments (stream_id, topic_id, partition_id, start_offset, end_offset, size_bytes, messages_count, sealed, last_timestamp_us) VALUES (?, ?, ?, ?, ?, 0, 0, 0, ?)");
        let _ = kboot_orm::sqlite_bind_int(new_st, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(new_st, 2, t.topic_id);
        let _ = kboot_orm::sqlite_bind_int(new_st, 3, pid);
        let _ = kboot_orm::sqlite_bind_int(new_st, 4, base_offset as! i64);
        let _ = kboot_orm::sqlite_bind_int(new_st, 5, base_offset as! i64);
        let _ = kboot_orm::sqlite_bind_int(new_st, 6, now_us as! i64);
        let _ = kboot_orm::sqlite_step(new_st);
        kboot_orm::sqlite_finalize(new_st);

        seg_start = base_offset;
        seg_size = 0;
        rolled = true;
    }

    var written: u64 = 0;
    let aerr = segment_store::append_batch(data_dir, t.stream_id, t.topic_id, pid,
        seg_start, seg_size, base_offset, now_us, batch_bytes[..], enc, fsync_durable, written);
    if kboot_ddd::is_err(aerr) { let _ = kboot_orm::db_rollback(db); return aerr; }

    // Update segment & partition accounting atomically
    let useg, _ = kboot_orm::db_prepare(db,
        "UPDATE kmq_segments SET end_offset = ?, size_bytes = size_bytes + ?, messages_count = messages_count + ?, last_timestamp_us = ? WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND start_offset = ?");
    let _ = kboot_orm::sqlite_bind_int(useg, 1, end_offset as! i64);
    let _ = kboot_orm::sqlite_bind_int(useg, 2, written as! i64);
    let _ = kboot_orm::sqlite_bind_int(useg, 3, msg_cnt);
    let _ = kboot_orm::sqlite_bind_int(useg, 4, now_us as! i64);
    let _ = kboot_orm::sqlite_bind_int(useg, 5, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(useg, 6, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(useg, 7, pid);
    let _ = kboot_orm::sqlite_bind_int(useg, 8, seg_start as! i64);
    let _ = kboot_orm::sqlite_step(useg);
    kboot_orm::sqlite_finalize(useg);

    let upart, _ = kboot_orm::db_prepare(db,
        "UPDATE kmq_partitions SET current_offset = ?, has_messages = 1, size_bytes = size_bytes + ?, messages_count = messages_count + ?, segments_count = segments_count + ? WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
    let _ = kboot_orm::sqlite_bind_int(upart, 1, end_offset as! i64);
    let _ = kboot_orm::sqlite_bind_int(upart, 2, written as! i64);
    let _ = kboot_orm::sqlite_bind_int(upart, 3, msg_cnt);
    let _ = kboot_orm::sqlite_bind_int(upart, 4, if rolled { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(upart, 5, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(upart, 6, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(upart, 7, pid);
    let _ = kboot_orm::sqlite_step(upart);
    kboot_orm::sqlite_finalize(upart);

    if is_idemp {
        let ups, _ = kboot_orm::db_prepare(db,
            "INSERT OR REPLACE INTO kmq_producer_state (stream_id, topic_id, partition_id, producer_id, epoch, last_sequence, last_base_offset, last_msg_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
        let _ = kboot_orm::sqlite_bind_int(ups, 1, t.stream_id);
        let _ = kboot_orm::sqlite_bind_int(ups, 2, t.topic_id);
        let _ = kboot_orm::sqlite_bind_int(ups, 3, pid);
        let _ = kboot_orm::sqlite_bind_int(ups, 4, producer_id as! i64);
        let _ = kboot_orm::sqlite_bind_int(ups, 5, epoch);
        let _ = kboot_orm::sqlite_bind_int(ups, 6, base_seq);
        let _ = kboot_orm::sqlite_bind_int(ups, 7, base_offset as! i64);
        let _ = kboot_orm::sqlite_bind_int(ups, 8, msg_cnt);
        let _ = kboot_orm::sqlite_step(ups);
        kboot_orm::sqlite_finalize(ups);
    }

    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }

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

@kboot_ddd::CommandHandler("StoreConsumerOffset")
fn cmd_store_consumer_offset(db: const kboot_orm::Db&, consumer: const message_ctx::ConsumerRef&,
                             client_id: u32, claimed_gen: u32,
                             stream_id: const stream_ctx::Identifier&,
                             topic_id: const stream_ctx::Identifier&,
                             has_part_id: bool, partition_id: u32, offset: u64,
                             now_us: u64) -> kboot_ddd::DomainError {
    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    var pid: u32 = 0; var ckey: u8[>..] = [];
    let rerr = resolve_consumer_and_partition(db, t, consumer, client_id, claimed_gen, has_part_id, partition_id, pid, ckey);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let qpart, _ = kboot_orm::db_prepare(db,
        "SELECT current_offset, has_messages FROM kmq_partitions WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
    let _ = kboot_orm::sqlite_bind_int(qpart, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 3, pid);
    var cur_off: u64 = 0; var has_msgs = false;
    if kboot_orm::sqlite_step(qpart) == kboot_orm::SQLITE_ROW {
        cur_off = kboot_orm::sqlite_col_int(qpart, 0) as! u64;
        has_msgs = kboot_orm::sqlite_col_int(qpart, 1) != 0;
    }
    kboot_orm::sqlite_finalize(qpart);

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

@kboot_ddd::QueryHandler("GetConsumerOffset")
fn qry_get_consumer_offset(db: const kboot_orm::Db&, consumer: const message_ctx::ConsumerRef&,
                           client_id: u32, stream_id: const stream_ctx::Identifier&,
                           topic_id: const stream_ctx::Identifier&,
                           has_part_id: bool, partition_id: u32,
                           found_out: bool&, info_out: consumer_group_ctx::ConsumerOffsetInfo&) -> kboot_ddd::DomainError {
    found_out = false;
    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    var pid: u32 = 0; var ckey: u8[>..] = [];
    let rerr = resolve_consumer_and_partition(db, t, consumer, client_id, 0, has_part_id, partition_id, pid, ckey);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let qpart, _ = kboot_orm::db_prepare(db,
        "SELECT current_offset FROM kmq_partitions WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
    let _ = kboot_orm::sqlite_bind_int(qpart, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 3, pid);
    var cur_off: u64 = 0;
    if kboot_orm::sqlite_step(qpart) == kboot_orm::SQLITE_ROW {
        cur_off = kboot_orm::sqlite_col_int(qpart, 0) as! u64;
    }
    kboot_orm::sqlite_finalize(qpart);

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

@kboot_ddd::CommandHandler("DeleteConsumerOffset")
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

@kboot_ddd::QueryHandler("PollMessages")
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
    let terr = topology_service::qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    var pid: u32 = 0; var ckey: u8[>..] = [];
    let rerr = resolve_consumer_and_partition(db, t, consumer, client_id, claimed_gen, has_part_id, partition_id, pid, ckey);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let qpart, _ = kboot_orm::db_prepare(db,
        "SELECT current_offset, has_messages, incarnation, owner_generation FROM kmq_partitions WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
    let _ = kboot_orm::sqlite_bind_int(qpart, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 3, pid);
    if kboot_orm::sqlite_step(qpart) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(qpart);
        return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "partition not found");
    }
    let cur_off = kboot_orm::sqlite_col_int(qpart, 0) as! u64;
    let has_msgs = kboot_orm::sqlite_col_int(qpart, 1) != 0;
    let inc = kboot_orm::sqlite_col_int(qpart, 2) as! u64;
    let ogen = kboot_orm::sqlite_col_int(qpart, 3) as! u64;
    kboot_orm::sqlite_finalize(qpart);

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

    let max_c: u32 = if count == 0 { 1000 } else { count };
    for i in seg_starts.len {
        if (msgs_out.metas.len as! u32) >= max_c { break; }
        if !use_ts && seg_ends[i] < start_off && i + 1 < seg_starts.len { continue; }
        let rem = max_c - (msgs_out.metas.len as! u32);
        let rseg_err = segment_store::read_segment_messages(data_dir, t.stream_id, t.topic_id, pid,
            seg_starts[i], start_off, use_ts, strategy.value, rem, enc, msgs_out);
        if kboot_ddd::is_err(rseg_err) { return rseg_err; }
    }

    res_out.count = msgs_out.metas.len as! u32;
    if msgs_out.metas.len > 0 {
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
