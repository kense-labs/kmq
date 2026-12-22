// Interfaces Layer: Apache Iggy 256-Byte VSR Binary Protocol Dispatcher
// Used identically by TCP (:8090), TCP+TLS, and WebSocket (:8092) binary transports.
// Implements exact 256B VSR RequestHeader/ReplyHeader/EvictionHeader framing,
// result-framed consensus replies, canonical 256B BatchHeader + 48B BatchMessageHeader,
// cooperative consumer group Join/Leave/Sync, and live Deferred Polling + Cancellation.

namespace binary_router;

import std;
import binary;
import kboot_ddd;
import src.application.broker_runtime;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.consumer_group_ctx;
import src.domain.cluster_ctx;
import src.domain.wire_ctx;
import src.infrastructure.crypto_kmq;
import src.infrastructure.schema;
import src.infrastructure.segment_store;
import src.infrastructure.hot_engine;
import src.infrastructure.vsr_replicator;
import src.application.identity_service;
import src.application.topology_service;
import src.application.consumer_group_service;
import src.application.messaging_service;
import src.application.system_service;

struct BinarySession {
    client_id: u32 = 0,
    client_lo: u64 = 0,
    client_hi: u64 = 0,
    session_id: u64 = 0,
    user_id: u32 = 0,
    authenticated: bool = false,
    evicted: bool = false,
    last_request: u64 = 0,
    transport: u8 = cluster_ctx::TRANSPORT_TCP,
    address: u8[..63] = "127.0.0.1:0",
}

// Returned when CMD_POLL_MESSAGES_DEFERRED needs to park asynchronously waiting for new messages.
struct DeferredPollSpec {
    active: bool = false,
    slot: i64 = -1,
    req_hdr: wire_ctx::VsrRequestHeader = wire_ctx::VsrRequestHeader { .. },
    consumer: message_ctx::ConsumerRef = message_ctx::ConsumerRef { .. },
    stream_id: stream_ctx::Identifier = stream_ctx::Identifier { .. },
    topic_id: stream_ctx::Identifier = stream_ctx::Identifier { .. },
    has_part_id: bool = false,
    partition_id: u32 = 0,
    strategy: message_ctx::PollingStrategy = message_ctx::PollingStrategy { .. },
    count: u32 = 10,
    auto_commit: bool = false,
    ack_on_read: bool = false,
    commit_offset: u64 = 0,
    wait_timeout_ms: u32 = 0,
    token_lo: u64 = 0,
    token_hi: u64 = 0,
}

// ---------------------------------------------------------------------------
// Wire Response Encoders (exact Apache Iggy binary layouts)
// ---------------------------------------------------------------------------

fn encode_partition_resp(p: const stream_ctx::PartitionEntity&, out: u8[>..]&) {
    binary::write_u32le(out, p.partition_id);
    binary::write_u64le(out, p.created_at_us);
    binary::write_u32le(out, p.segments_count);
    binary::write_u64le(out, p.current_offset);
    binary::write_u64le(out, p.size_bytes);
    binary::write_u64le(out, p.messages_count);
}

fn encode_topic_resp(t: const stream_ctx::TopicAggregate&, out: u8[>..]&) {
    binary::write_u32le(out, t.topic_id);
    binary::write_u64le(out, t.created_at_us);
    binary::write_u32le(out, t.partitions_count);
    binary::write_u64le(out, t.message_expiry_us);
    out.push(t.compression);
    binary::write_u64le(out, t.max_topic_size);
    out.push(t.replication_factor);
    binary::write_u64le(out, t.size_bytes);
    binary::write_u64le(out, t.messages_count);
    wire_ctx::write_wire_name(out, t.name[..]);
}

fn encode_topic_details_resp(db: const schema::BrokerStore&, t: const stream_ctx::TopicAggregate&, out: u8[>..]&) {
    encode_topic_resp(t, out);
    var parts: stream_ctx::PartitionEntity[>..] = [];
    let _ = topology_service::qry_list_partitions(db.connection, t.stream_id, t.topic_id, parts);
    for i in parts.len {
        encode_partition_resp(parts[i], out);
    }
}

fn encode_stream_resp(s: const stream_ctx::StreamAggregate&, out: u8[>..]&) {
    binary::write_u32le(out, s.stream_id);
    binary::write_u64le(out, s.created_at_us);
    binary::write_u32le(out, s.topics_count);
    binary::write_u64le(out, s.size_bytes);
    binary::write_u64le(out, s.messages_count);
    wire_ctx::write_wire_name(out, s.name[..]);
}

fn encode_stream_details_resp(db: const schema::BrokerStore&, s: const stream_ctx::StreamAggregate&, out: u8[>..]&) {
    encode_stream_resp(s, out);
    var topics: stream_ctx::TopicAggregate[>..] = []; var nc: u8[>..] = [];
    let pq = cluster_ctx::PageQuery { limit: 1000, .. };
    let sid = stream_ctx::id_numeric(s.stream_id);
    let _ = topology_service::qry_list_topics(db.connection, sid, pq, topics, nc);
    for i in topics.len {
        encode_topic_resp(topics[i], out);
    }
}

fn encode_user_resp(u: const identity_ctx::UserAggregate&, with_perms: bool, out: u8[>..]&) {
    binary::write_u32le(out, u.user_id);
    binary::write_u64le(out, u.created_at_us);
    out.push(u.status);
    wire_ctx::write_wire_name(out, u.username[..]);
    if with_perms {
        if u.permissions.has_permissions {
            var pb: u8[>..] = [];
            wire_ctx::write_wire_permissions(pb, u.permissions);
            out.push(1);
            binary::write_u32le(out, pb.len as! u32);
            out.append(pb[..]);
        } else {
            out.push(0);
        }
    }
}

fn encode_cg_resp(cg: const consumer_group_ctx::ConsumerGroupAggregate&, with_members: bool, out: u8[>..]&) {
    binary::write_u32le(out, cg.group_id);
    binary::write_u32le(out, cg.partitions_count);
    binary::write_u32le(out, cg.member_count as! u32);
    wire_ctx::write_wire_name(out, cg.name[..]);
    if with_members {
        for i in cg.member_count {
            let m = cg.members[i];
            binary::write_u32le(out, m.client_id);
            binary::write_u32le(out, m.assigned_count as! u32);
            for j in m.assigned_count {
                binary::write_u32le(out, m.assigned_partitions[j]);
            }
        }
    }
}

fn encode_client_resp(c: const cluster_ctx::ClientSessionEntity&, out: u8[>..]&) {
    binary::write_u32le(out, c.client_id);
    binary::write_u32le(out, c.user_id);
    out.push(c.transport);
    wire_ctx::write_len32_str(out, c.address[..]);
    binary::write_u32le(out, 0); // consumer groups count
}

// Direct zero-copy poll reply writer: writes 256B VSR reply header + 40B poll prefix + canonical batch
// directly into `out_frame` (eliminating 3 intermediate 100KB-1MB copies!).
fn write_reply_poll_raw_direct(db: const schema::BrokerStore&, req_h: const wire_ctx::VsrRequestHeader&,
                               pr: const messaging_service::PollResult&, raw_batch: const u8[:],
                               with_chain_next: bool, now_us: u64, out: u8[>..]&) {
    out.clear();
    var view: u32 = 0; var op: u64 = 0; var cm: u64 = 0;
    schema::read_meta_view_op(db.connection, view, op, cm);
    let prefix_len: i64 = 40 + (if with_chain_next { 8 } else { 0 });
    let body_len: i64 = prefix_len + raw_batch.len;
    let rh = wire_ctx::VsrReplyHeader {
        view: view,
        request_checksum_lo: req_h.request_checksum_lo,
        request_checksum_hi: req_h.request_checksum_hi,
        client_lo: req_h.client_lo,
        client_hi: req_h.client_hi,
        op: op,
        commit: cm,
        timestamp: now_us,
        request: req_h.request,
        operation: req_h.operation,
        status: identity_ctx::ERR_OK,
        committed_result: 1,
        partition_incarnation: req_h.partition_incarnation,
        ..
    };
    wire_ctx::encode_vsr_reply_frame(rh, "", out);
    // Patch total frame size at offset 48..52 to include prefix + raw_batch
    let total_sz: u32 = (wire_ctx::VSR_HEADER_SIZE + body_len) as! u32;
    message_ctx::write_u32le_at(out[..], 48, total_sz);
    message_ctx::encode_partition_context(pr.ctx, out);
    binary::write_u32le(out, pr.partition_id);
    binary::write_u64le(out, pr.current_offset);
    binary::write_u32le(out, pr.count);
    if with_chain_next {
        binary::write_u64le(out, pr.chain_next_offset);
    }
    if raw_batch.len > 0 {
        out.append(raw_batch);
    }
}

fn encode_poll_response_raw(pr: const messaging_service::PollResult&,
                            raw_batch: const u8[:],
                            with_deferred_flag: bool, with_chain_next: bool,
                            out: u8[>..]&) {
    message_ctx::encode_partition_context(pr.ctx, out);
    binary::write_u32le(out, pr.partition_id);
    binary::write_u64le(out, pr.current_offset);
    binary::write_u32le(out, pr.count);
    if with_chain_next {
        binary::write_u64le(out, pr.chain_next_offset);
    }
    if with_deferred_flag {
        out.push(0); // flags
    }
    if raw_batch.len > 0 {
        out.append(raw_batch);
    }
}

fn encode_poll_response_body(pr: const messaging_service::PollResult&,
                             msgs: const message_ctx::MessageList&,
                             with_deferred_flag: bool, with_chain_next: bool,
                             out: u8[>..]&) {
    message_ctx::encode_partition_context(pr.ctx, out);
    binary::write_u32le(out, pr.partition_id);
    binary::write_u64le(out, pr.current_offset);
    binary::write_u32le(out, pr.count);
    if with_chain_next {
        binary::write_u64le(out, pr.chain_next_offset);
    }
    if with_deferred_flag {
        out.push(0); // flags
    }
    if msgs.metas.len > 0 {
        let base_off = msgs.metas[0].offset;
        let base_ts = msgs.metas[0].timestamp;
        var batch: u8[>..] = [];
        let _ = message_ctx::build_canonical_batch(pr.partition_id, base_off, base_ts, 0, 0, 0, 0, msgs, batch);
        out.append(batch[..]);
    }
}

fn write_reply(db: const schema::BrokerStore&, req_h: const wire_ctx::VsrRequestHeader&,
               status: u32, payload: const u8[:], now_us: u64, out: u8[>..]&) {
    out.clear();
    var view: u32 = 0; var op: u64 = 0; var cm: u64 = 0;
    schema::read_meta_view_op(db.connection, view, op, cm);
    let rf = wire_ctx::operation_is_result_framed(req_h.operation);
    var body: u8[>..] = [];
    var hdr_status: u32 = status;
    if rf {
        if status == identity_ctx::ERR_OK {
            wire_ctx::encode_result_framed_ok(payload, body);
        } else {
            wire_ctx::encode_result_framed_err(status, body);
            hdr_status = 0; // Result-framed replies carry domain error inside the body!
        }
    } else if status == identity_ctx::ERR_OK {
        body.append(payload);
    }
    let rh = wire_ctx::VsrReplyHeader {
        view: view,
        request_checksum_lo: req_h.request_checksum_lo,
        request_checksum_hi: req_h.request_checksum_hi,
        client_lo: req_h.client_lo,
        client_hi: req_h.client_hi,
        op: op,
        commit: cm,
        timestamp: now_us,
        request: req_h.request,
        operation: req_h.operation,
        status: hdr_status,
        committed_result: 1,
        partition_incarnation: req_h.partition_incarnation,
        ..
    };
    wire_ctx::encode_vsr_reply_frame(rh, body[..], out);
}

fn finish_deferred_poll(ctx: const broker_runtime::ServerCtx&, db: const schema::BrokerStore&,
                        sess: const BinarySession&, spec: const DeferredPollSpec&,
                        cancelled: bool, out_frame: u8[>..]&) {
    let now_us: u64 = (kboot_ddd::now_ms() as! u64) * 1000;
    var pr = messaging_service::PollResult {
        partition_id: spec.partition_id,
        ..
    };
    var msgs = message_ctx::MessageList { .. };
    if !cancelled {
        let do_commit = spec.auto_commit || spec.ack_on_read;
        let err = messaging_service::qry_poll_messages(db.connection, ctx.data_dir[..], ctx.enc,
            spec.consumer, sess.client_id, spec.req_hdr.owner_generation as! u32,
            spec.stream_id, spec.topic_id, spec.has_part_id, spec.partition_id,
            spec.strategy, spec.count, do_commit, now_us, pr, msgs);
        if kboot_ddd::is_err(err) {
            write_reply(db, spec.req_hdr, identity_ctx::domain_err_code(err), "", now_us, out_frame);
            return;
        }
        // If explicit commit_offset requested on-read and messages returned, commit atomically
        if spec.ack_on_read && spec.commit_offset > 0 && msgs.metas.len > 0 {
            let _ = messaging_service::cmd_store_consumer_offset(db.connection, spec.consumer, sess.client_id,
                spec.req_hdr.owner_generation as! u32, spec.stream_id, spec.topic_id,
                true, pr.partition_id, spec.commit_offset, now_us);
        }
    }
    var pay: u8[>..] = [];
    encode_poll_response_body(pr, msgs, true, false, pay);
    write_reply(db, spec.req_hdr, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
}

// ---------------------------------------------------------------------------
// Main VSR Binary Protocol Dispatcher
// ---------------------------------------------------------------------------

// Zero-copy mutable dispatch: handles CMD_SEND_MESSAGES in-place on `body_mut` AND CMD_POLL_MESSAGES directly
// when single-node (ZERO 6 KB UserAggregate copy, ZERO 1.5 KB TopicAggregate copy, ZERO body copy!).
fn dispatch_mut(ctx: const broker_runtime::ServerCtx&, db: const schema::BrokerStore&,
                sess: BinarySession&, req_h: const wire_ctx::VsrRequestHeader&,
                body_mut: u8[:], out_frame: u8[>..]&, defer_out: DeferredPollSpec&) {
    hot_engine::inc_requests();
    let code = wire_ctx::resolve_command_code(req_h.operation, req_h.command_code);
    if (code == wire_ctx::CMD_SEND_MESSAGES || code == wire_ctx::CMD_POLL_MESSAGES) &&
       ctx.cluster.peer_count == 0 && sess.authenticated && !sess.evicted {
        out_frame.clear();
        defer_out = DeferredPollSpec { .. };
        let now_ms: i64 = kboot_ddd::now_ms();
        let now_us: u64 = (now_ms as! u64) * 1000;
        if !hot_engine::check_rate_limit(now_ms) {
            write_reply(db, req_h, identity_ctx::ERR_RATE_LIMITED, "", now_us, out_frame);
            return;
        }
        if code == wire_ctx::CMD_SEND_MESSAGES && ctx.max_batch_bytes > 0 && (body_mut.len as u64) > ctx.max_batch_bytes {
            write_reply(db, req_h, identity_ctx::ERR_TOO_BIG_MESSAGE_PAYLOAD, "", now_us, out_frame);
            return;
        }
        let is_rep = req_h.operation != wire_ctx::VSR_OP_NON_REPLICATED;
        if req_h.session != sess.session_id || (is_rep && req_h.request <= sess.last_request) {
            dispatch(ctx, db, sess, req_h, body_mut, out_frame, defer_out);
            return;
        }
        if code == wire_ctx::CMD_SEND_MESSAGES {
            var r = binary::reader(body_mut);
            let mlen, o0 = binary::read_u32le(r);
            if !o0 || r.pos + mlen > body_mut.len {
                write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return;
            }
            let meta_end = r.pos + mlen;
            let sid, o1 = wire_ctx::read_wire_identifier(r);
            let tid, o2 = wire_ctx::read_wire_identifier(r);
            let part, o3 = wire_ctx::read_wire_partitioning(r);
            let _mcnt, o4 = binary::read_u32le(r);
            if !(o1 && o2 && o3 && o4) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
            var ack_none = false;
            if r.pos < meta_end {
                let ack_b, oa = binary::read_u8(r);
                if oa && ack_b == 0 { ack_none = true; }
            }
            var s_num: u32 = 0; var t_num: u32 = 0; var pcnt: u32 = 0; var smb: u64 = 0; var mts: u64 = 0;
            if hot_engine::find_topic_cache_slot(db.connection, sid, tid, s_num, t_num, pcnt, smb, mts) < 0 {
                dispatch(ctx, db, sess, req_h, body_mut, out_frame, defer_out);
                return;
            }
            let prc = hot_engine::check_user_cache_msg_perm(db.connection, sess.user_id, true, s_num, t_num);
            if prc == 0 {
                dispatch(ctx, db, sess, req_h, body_mut, out_frame, defer_out);
                return;
            }
            if prc == -2 {
                sess.evicted = true;
                wire_ctx::encode_vsr_eviction_frame(req_h.client_lo, req_h.client_hi, cluster_ctx::EVICT_USER_INACTIVE, out_frame);
                return;
            }
            if is_rep { sess.last_request = req_h.request; }
            if prc < 0 {
                write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame);
                return;
            }
            if is_rep {
                let werr = cluster_ctx::can_accept_write(broker_runtime::local_node_role(db, ctx.cluster), false);
                if kboot_ddd::is_err(werr) {
                    write_reply(db, req_h, identity_ctx::domain_err_code(werr), "", now_us, out_frame);
                    return;
                }
            }
            var peek_h = message_ctx::BatchHeader { .. };
            let pk_err = message_ctx::peek_client_batch_header(body_mut[meta_end..], peek_h);
            if kboot_ddd::is_err(pk_err) { write_reply(db, req_h, identity_ctx::domain_err_code(pk_err), "", now_us, out_frame); return; }
            if (peek_h.flags & message_ctx::BATCH_FLAG_PRODUCER) != 0 && peek_h.producer_id > 0 {
                // Idempotent producer fallback via cmd_send_client_batch_in_place
                var t = stream_ctx::TopicAggregate { .. };
                let _ = topology_service::qry_get_topic_fast(db.connection, sid, tid, t);
                var sr = messaging_service::SendResult { .. };
                let serr = messaging_service::cmd_send_client_batch_in_place(db.connection, ctx.data_dir[..], ctx.enc, t, part, body_mut[meta_end..], now_us, sr);
                if kboot_ddd::is_err(serr) { write_reply(db, req_h, identity_ctx::domain_err_code(serr), "", now_us, out_frame); return; }
                var pay: u8[>..] = [];
                if !ack_none {
                    binary::write_u32le(pay, sr.partition_id); binary::write_u64le(pay, sr.base_offset);
                    binary::write_u64le(pay, sr.timestamp); binary::write_u32le(pay, sr.count);
                }
                write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
                return;
            }
            var rr_val: u64 = 0;
            if part.kind == stream_ctx::PART_KIND_BALANCED {
                rr_val = messaging_service::resolve_rr_counter(db.connection, s_num, t_num);
            }
            let pid, perr = stream_ctx::select_partition(part, pcnt, rr_val);
            if kboot_ddd::is_err(perr) { write_reply(db, req_h, identity_ctx::domain_err_code(perr), "", now_us, out_frame); return; }
            let slot = hot_engine::load_or_get_partition_ids(db.connection, ctx.data_dir[..], s_num, t_num, pid, smb, mts);
            if slot < 0 { write_reply(db, req_h, identity_ctx::ERR_PARTITION_NOT_FOUND, "", now_us, out_frame); return; }
            let base_offset = hot_engine::slot_next_base_offset(slot);
            var stamped_h = message_ctx::BatchHeader { .. };
            let st_err = message_ctx::stamp_client_batch_in_place(body_mut[meta_end..], pid, base_offset, now_us, stamped_h);
            if kboot_ddd::is_err(st_err) { write_reply(db, req_h, identity_ctx::domain_err_code(st_err), "", now_us, out_frame); return; }
            var written: u64 = 0;
            let aerr = hot_engine::append_placed_batch(db.connection, ctx.data_dir[..], slot, base_offset,
                stamped_h.message_count, now_us, body_mut[meta_end..], ctx.enc, written);
            if kboot_ddd::is_err(aerr) { write_reply(db, req_h, identity_ctx::domain_err_code(aerr), "", now_us, out_frame); return; }
            messaging_service::bump_partition_notify();
            var pay: u8[>..] = [];
            if !ack_none {
                binary::write_u32le(pay, pid);
                binary::write_u64le(pay, base_offset);
                binary::write_u64le(pay, now_us);
                binary::write_u32le(pay, stamped_h.message_count);
            }
            write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
            return;
        }

        // Fast zero-copy CMD_POLL_MESSAGES path (0 UserAggregate copy, 0 TopicAggregate copy!)
        var r = binary::reader(body_mut);
        let cref, o1 = wire_ctx::read_wire_consumer(r);
        let sid, o2 = wire_ctx::read_wire_identifier(r);
        let tid, o3 = wire_ctx::read_wire_identifier(r);
        let raw_pid, o4 = binary::read_u32le(r);
        let strat, o5 = wire_ctx::read_wire_polling_strategy(r);
        let cnt, o6 = binary::read_u32le(r);
        let ac_b, o7 = binary::read_u8(r);
        if (o1 && o2 && o3 && o4 && o5 && o6 && o7) && ac_b == 0 && cref.kind != message_ctx::CONSUMER_GROUP &&
           strat.kind != message_ctx::POLL_TIMESTAMP && strat.kind != message_ctx::POLL_NEXT && !ctx.enc.enabled {
            var s_num: u32 = 0; var t_num: u32 = 0; var pcnt: u32 = 0; var smb: u64 = 0; var mts: u64 = 0;
            if hot_engine::find_topic_cache_slot(db.connection, sid, tid, s_num, t_num, pcnt, smb, mts) >= 0 {
                let prc = hot_engine::check_user_cache_msg_perm(db.connection, sess.user_id, false, s_num, t_num);
                if prc == 1 {
                    let pid = if raw_pid != 0xFFFFFFFF { raw_pid } else { 0 };
                    if pid < pcnt {
                        var cur_off: u64 = 0; var has_msgs = false; var inc: u64 = 0; var ogen: u64 = 0;
                        if hot_engine::get_live_partition_head(db.connection, s_num, t_num, pid, cur_off, has_msgs, inc, ogen) && has_msgs {
                            let start_off, has_any = message_ctx::resolve_poll_start_offset(strat, has_msgs, cur_off, false, 0, cnt);
                            let max_c: u32 = if cnt == 0 { 1000 } else { cnt };
                            if has_any {
                                var c_off: u64 = 0; var c_inc: u64 = 0; var c_ogen: u64 = 0; var mcnt: u32 = 0; var cnext: u64 = 0;
                                var raw_batch: u8[>..] = [];
                                if hot_engine::try_poll_hot_raw_batch(db.connection, s_num, t_num, pid, start_off, max_c, ctx.enc,
                                        c_off, c_inc, c_ogen, mcnt, cnext, raw_batch) == 1 {
                                    var m_view: u32 = 0; var m_op: u64 = 0; var m_cm: u64 = 0;
                                    schema::read_meta_view_op(db.connection, m_view, m_op, m_cm);
                                    let pr = messaging_service::PollResult {
                                        ctx: message_ctx::PartitionContext { incarnation: c_inc, owner_generation: c_ogen, metadata_op: m_op },
                                        partition_id: pid, current_offset: c_off, count: mcnt, chain_next_offset: cnext,
                                    };
                                    write_reply_poll_raw_direct(db, req_h, pr, raw_batch[..], false, now_us, out_frame);
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    dispatch(ctx, db, sess, req_h, body_mut, out_frame, defer_out);
}

fn dispatch(ctx: const broker_runtime::ServerCtx&, db: const schema::BrokerStore&,
            sess: BinarySession&, req_h: const wire_ctx::VsrRequestHeader&,
            body: const u8[:], out_frame: u8[>..]&, defer_out: DeferredPollSpec&) {
    out_frame.clear();
    defer_out = DeferredPollSpec { .. };
    let now_us: u64 = (kboot_ddd::now_ms() as! u64) * 1000;
    let code = wire_ctx::resolve_command_code(req_h.operation, req_h.command_code);

    if wire_ctx::is_retired_command_code(code) {
        write_reply(db, req_h, identity_ctx::ERR_INVALID_COMMAND, "", now_us, out_frame);
        return;
    }

    // Unauthenticated PING allowed
    if code == wire_ctx::CMD_PING {
        write_reply(db, req_h, identity_ctx::ERR_OK, "", now_us, out_frame);
        return;
    }

    // Login / Session Registration (LOGIN_REGISTER = 40, LOGIN_USER = 38, LOGIN_REGISTER_WITH_PAT = 45, LOGIN_WITH_PAT = 44)
    if code == wire_ctx::CMD_LOGIN_REGISTER || code == wire_ctx::CMD_LOGIN_USER {
        var r = binary::reader(body);
        let uname, ok1 = wire_ctx::read_wire_name(r);
        let pw, ok2 = wire_ctx::read_wire_name(r);
        if !ok1 || !ok2 {
            wire_ctx::encode_vsr_eviction_frame(req_h.client_lo, req_h.client_hi, cluster_ctx::EVICT_MALFORMED_LOGIN, out_frame);
            return;
        }
        var u = identity_ctx::UserAggregate { .. };
        var tok: u8[>..] = []; var exp: u64 = 0;
        let lerr = identity_service::cmd_login_user(db.connection, uname, pw, ctx.jwt_secret[..], kboot_ddd::now_sec(), u, tok, exp);
        if kboot_ddd::is_err(lerr) {
            let ec = identity_ctx::domain_err_code(lerr);
            let reason = if ec == identity_ctx::ERR_USER_INACTIVE { cluster_ctx::EVICT_USER_INACTIVE } else { cluster_ctx::EVICT_INVALID_CREDENTIALS };
            wire_ctx::encode_vsr_eviction_frame(req_h.client_lo, req_h.client_hi, reason, out_frame);
            return;
        }
        var cs = cluster_ctx::ClientSessionEntity { .. };
        let rerr = system_service::cmd_register_session(db.connection, u.user_id, sess.transport, sess.address[..],
            req_h.client_lo, req_h.client_hi, now_us, cs);
        if kboot_ddd::is_err(rerr) {
            write_reply(db, req_h, identity_ctx::domain_err_code(rerr), "", now_us, out_frame);
            return;
        }
        sess.client_id = cs.client_id;
        sess.client_lo = req_h.client_lo;
        sess.client_hi = req_h.client_hi;
        sess.session_id = cs.session_id;
        sess.user_id = u.user_id;
        sess.authenticated = true;
        sess.evicted = false;
        sess.last_request = req_h.request;

        var cid = cluster_ctx::ClusterIdentity { .. };
        system_service::qry_cluster_identity(db.connection, cid);
        var pay: u8[>..] = [];
        binary::write_u32le(pay, u.user_id);
        if code == wire_ctx::CMD_LOGIN_REGISTER {
            binary::write_u64le(pay, cs.session_id);
            pay.append(cid.cluster_uid[..]);
            binary::write_u32le(pay, wire_ctx::IGGY_PROTOCOL_VERSION);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }

    if code == wire_ctx::CMD_LOGIN_REGISTER_WITH_PAT || code == wire_ctx::CMD_LOGIN_WITH_PAT {
        var r = binary::reader(body);
        let raw_pat, ok1 = wire_ctx::read_wire_name(r);
        if !ok1 {
            wire_ctx::encode_vsr_eviction_frame(req_h.client_lo, req_h.client_hi, cluster_ctx::EVICT_MALFORMED_LOGIN, out_frame);
            return;
        }
        var u = identity_ctx::UserAggregate { .. };
        var tok: u8[>..] = []; var exp: u64 = 0;
        let lerr = identity_service::cmd_login_with_pat(db.connection, raw_pat, ctx.jwt_secret[..], now_us, u, tok, exp);
        if kboot_ddd::is_err(lerr) {
            wire_ctx::encode_vsr_eviction_frame(req_h.client_lo, req_h.client_hi, cluster_ctx::EVICT_INVALID_TOKEN, out_frame);
            return;
        }
        var cs = cluster_ctx::ClientSessionEntity { .. };
        let rerr = system_service::cmd_register_session(db.connection, u.user_id, sess.transport, sess.address[..],
            req_h.client_lo, req_h.client_hi, now_us, cs);
        if kboot_ddd::is_err(rerr) {
            write_reply(db, req_h, identity_ctx::domain_err_code(rerr), "", now_us, out_frame);
            return;
        }
        sess.client_id = cs.client_id;
        sess.client_lo = req_h.client_lo;
        sess.client_hi = req_h.client_hi;
        sess.session_id = cs.session_id;
        sess.user_id = u.user_id;
        sess.authenticated = true;
        sess.evicted = false;
        sess.last_request = req_h.request;

        var cid = cluster_ctx::ClusterIdentity { .. };
        system_service::qry_cluster_identity(db.connection, cid);
        var pay: u8[>..] = [];
        binary::write_u32le(pay, u.user_id);
        if code == wire_ctx::CMD_LOGIN_REGISTER_WITH_PAT {
            binary::write_u64le(pay, cs.session_id);
            pay.append(cid.cluster_uid[..]);
            binary::write_u32le(pay, wire_ctx::IGGY_PROTOCOL_VERSION);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }

    // Cancel deferred poll does not need replicated sequence check (can arrive on sibling connection)
    if code == wire_ctx::CMD_CANCEL_DEFERRED_REQUEST {
        if body.len >= 16 {
            let tlo = binary::u64le(body, 0);
            let thi = binary::u64le(body, 8);
            let _ = messaging_service::deferred_cancel(tlo, thi);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, "", now_us, out_frame);
        return;
    }

    // All other commands require active authenticated session + monotonic request check
    let cs_check = cluster_ctx::ClientSessionEntity {
        client_id: sess.client_id,
        session_id: sess.session_id,
        user_id: sess.user_id,
        authenticated: sess.authenticated,
        evicted: sess.evicted,
        last_request: sess.last_request,
        ..
    };
    let is_rep = req_h.operation != wire_ctx::VSR_OP_NON_REPLICATED;
    let evict_reason = cluster_ctx::validate_session_request(cs_check, req_h.session, req_h.request, is_rep);
    if evict_reason != 0 {
        sess.evicted = true;
        wire_ctx::encode_vsr_eviction_frame(req_h.client_lo, req_h.client_hi, evict_reason, out_frame);
        return;
    }
    if is_rep && req_h.request > sess.last_request {
        sess.last_request = req_h.request;
    }

    // Load authenticated actor & permissions
    var actor = identity_ctx::UserAggregate { .. };
    let afound, _ = identity_service::qry_get_user_by_id(db.connection, sess.user_id, actor);
    if !afound || actor.status != identity_ctx::USER_STATUS_ACTIVE {
        sess.evicted = true;
        wire_ctx::encode_vsr_eviction_frame(req_h.client_lo, req_h.client_hi, cluster_ctx::EVICT_USER_INACTIVE, out_frame);
        return;
    }
    let corr = kboot_ddd::correlation_new("vsr", actor.username[..], "binary");

    // Multi-node VSR follower write fencing & leader view sync
    let from_leader = vsr_replicator::is_leader_replicated_hdr(req_h) &&
                      identity_ctx::can_manage_servers(actor.user_id, actor.permissions);
    if from_leader {
        let leader_id: u32 = req_h.replica & 0x7F;
        let verr = system_service::cmd_sync_view(db.connection, req_h.view, if leader_id == 0 { 1 } else { leader_id });
        if kboot_ddd::is_err(verr) {
            write_reply(db, req_h, identity_ctx::domain_err_code(verr), "", now_us, out_frame);
            return;
        }
    }
    if is_rep && code != wire_ctx::CMD_LOGOUT_USER && code != wire_ctx::CMD_MANAGE_CLUSTER {
        let werr = cluster_ctx::can_accept_write(broker_runtime::local_node_role(db, ctx.cluster), from_leader);
        if kboot_ddd::is_err(werr) {
            write_reply(db, req_h, identity_ctx::domain_err_code(werr), "", now_us, out_frame);
            return;
        }
    }

    // --- Logout & Session ---
    if code == wire_ctx::CMD_LOGOUT_USER {
        let logged_out = system_service::cmd_logout_session(db.connection, sess.client_id, now_us);
        sess.authenticated = false;
        sess.evicted = true;
        let status = if logged_out { identity_ctx::ERR_OK } else { identity_ctx::ERR_ERROR };
        write_reply(db, req_h, status, "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_BIND_SESSION {
        write_reply(db, req_h, identity_ctx::ERR_OK, "", now_us, out_frame);
        return;
    }

    // --- System Commands ---
    if code == wire_ctx::CMD_GET_STATS {
        if !identity_ctx::can_read_servers(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var st = system_service::SystemStats { .. };
        if !system_service::qry_stats(db.connection, ctx.start_time_us, now_us, st) {
            write_reply(db, req_h, identity_ctx::ERR_ERROR, "", now_us, out_frame); return;
        }
        var pay: u8[>..] = [];
        binary::write_u32le(pay, st.process_id);
        binary::write_f32le(pay, 0.0);
        binary::write_f32le(pay, 0.0);
        binary::write_u64le(pay, 0); binary::write_u64le(pay, 0); binary::write_u64le(pay, 0);
        binary::write_u64le(pay, st.run_time_us);
        binary::write_u64le(pay, st.start_time_us);
        binary::write_u64le(pay, 0);
        binary::write_u64le(pay, st.messages_size_bytes);
        binary::write_u64le(pay, st.messages_size_bytes);
        binary::write_u32le(pay, st.streams_count);
        binary::write_u32le(pay, st.topics_count);
        binary::write_u32le(pay, st.partitions_count);
        binary::write_u32le(pay, st.segments_count);
        binary::write_u64le(pay, st.messages_count);
        binary::write_u32le(pay, st.clients_count);
        binary::write_u32le(pay, st.consumer_groups_count);
        wire_ctx::write_len32_str(pay, "kmq");
        wire_ctx::write_len32_str(pay, "kmq-pure-k");
        wire_ctx::write_len32_str(pay, "0.12.5");
        wire_ctx::write_len32_str(pay, "k-0.4.1");
        wire_ctx::write_len32_str(pay, "0.12.5-kmq");
        binary::write_u32le(pay, 12005);
        binary::write_u32le(pay, 0); // cache_metrics_count
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_CLUSTER_IDENTITY {
        var cid = cluster_ctx::ClusterIdentity { .. };
        system_service::qry_cluster_identity(db.connection, cid);
        var pay: u8[>..] = [];
        pay.append(cid.cluster_uid[..]);
        wire_ctx::write_wire_name(pay, cid.cluster_name[..]);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_CLUSTER_METADATA {
        var cid = cluster_ctx::ClusterIdentity { .. };
        system_service::qry_cluster_identity(db.connection, cid);
        var nodes: cluster_ctx::ClusterNodeEntity[>..] = [];
        system_service::qry_list_cluster_nodes(db.connection, nodes);
        var pay: u8[>..] = [];
        wire_ctx::write_len32_str(pay, cid.cluster_name[..]);
        binary::write_u32le(pay, nodes.len as! u32);
        for i in nodes.len {
            let n = nodes[i];
            wire_ctx::write_len32_str(pay, n.name[..]);
            wire_ctx::write_len32_str(pay, n.ip[..]);
            binary::write_u16le(pay, n.tcp_port);
            binary::write_u16le(pay, n.quic_port);
            binary::write_u16le(pay, n.http_port);
            binary::write_u16le(pay, n.ws_port);
            pay.push(n.role);
            pay.push(n.status);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_ME {
        var c = cluster_ctx::ClientSessionEntity {
            client_id: sess.client_id, user_id: sess.user_id,
            transport: sess.transport, address: sess.address, ..
        };
        var pay: u8[>..] = [];
        encode_client_resp(c, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_CLIENTS {
        var cls: cluster_ctx::ClientSessionEntity[>..] = [];
        let _ = system_service::qry_list_clients(db.connection, cls);
        var pay: u8[>..] = [];
        for i in cls.len { encode_client_resp(cls[i], pay); }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_CLIENT {
        var r = binary::reader(body);
        let cid, ok = binary::read_u32le(r);
        if !ok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var c = cluster_ctx::ClientSessionEntity { .. };
        let found, err = system_service::qry_get_client(db.connection, cid, c);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        if !found { write_reply(db, req_h, identity_ctx::ERR_CLIENT_NOT_FOUND, "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        encode_client_resp(c, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_METADATA_CHANGES {
        var r = binary::reader(body);
        let after_op, o1 = binary::read_u64le(r);
        let lim, o2 = binary::read_u32le(r);
        var chgs: cluster_ctx::MetadataChangeRecord[>..] = [];
        system_service::qry_metadata_changes(db.connection, if o1 { after_op } else { 0 }, if o2 { lim } else { 100 }, chgs);
        var pay: u8[>..] = [];
        binary::write_u32le(pay, chgs.len as! u32);
        for i in chgs.len {
            binary::write_u64le(pay, chgs[i].op);
            binary::write_u64le(pay, chgs[i].timestamp_us);
            wire_ctx::write_wire_name(pay, chgs[i].kind[..]);
            binary::write_u32le(pay, chgs[i].resource_id);
            wire_ctx::write_wire_name(pay, chgs[i].summary[..]);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_CLUSTER_MEMBERS {
        var vsr = cluster_ctx::VsrMetadataState { .. };
        system_service::qry_local_vsr_state(db.connection, vsr);
        var nodes: cluster_ctx::ClusterNodeEntity[>..] = [];
        system_service::qry_list_cluster_nodes(db.connection, nodes);
        var pay: u8[>..] = [];
        binary::write_u32le(pay, vsr.view);
        binary::write_u32le(pay, nodes.len as! u32);
        for i in nodes.len {
            binary::write_u32le(pay, nodes[i].node_id);
            wire_ctx::write_wire_name(pay, nodes[i].name[..]);
            wire_ctx::write_wire_name(pay, nodes[i].ip[..]);
            binary::write_u16le(pay, nodes[i].tcp_port);
            pay.push(nodes[i].role);
            pay.push(nodes[i].status);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_CLUSTER_OPERATION {
        var ops: cluster_ctx::ClusterOperationEntity[>..] = [];
        system_service::qry_list_cluster_ops(db.connection, ops);
        var pay: u8[>..] = [];
        binary::write_u32le(pay, ops.len as! u32);
        for i in ops.len {
            binary::write_u64le(pay, ops[i].op_id);
            wire_ctx::write_wire_name(pay, ops[i].request_id[..]);
            wire_ctx::write_wire_name(pay, ops[i].action[..]);
            wire_ctx::write_wire_name(pay, ops[i].state[..]);
            wire_ctx::write_wire_name(pay, ops[i].detail[..]);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_MANAGE_CLUSTER {
        if !identity_ctx::can_manage_servers(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var r = binary::reader(body);
        let action, ok = wire_ctx::read_wire_name(r);
        if !ok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        if action == "promote" {
            var new_view: u32 = 0;
            let perr = system_service::cmd_promote_local_node(db.connection, ctx.cluster.node_id, now_us, new_view);
            if kboot_ddd::is_err(perr) { write_reply(db, req_h, identity_ctx::domain_err_code(perr), "", now_us, out_frame); return; }
            var pay: u8[>..] = [];
            binary::write_u32le(pay, ctx.cluster.node_id);
            binary::write_u32le(pay, new_view);
            write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
            return;
        }
        if action == "vote_view" {
            let c_view, v1 = binary::read_u32le(r);
            let c_id, v2 = binary::read_u32le(r);
            let c_log_len, v3 = binary::read_u64le(r);
            if !(v1 && v2 && v3) {
                write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return;
            }
            var local_v: u32 = 0;
            let granted = system_service::cmd_vote_view(db.connection, c_view, c_id, c_log_len, now_us, local_v);
            var pay: u8[>..] = [];
            pay.push(if granted { 1 } else { 0 });
            binary::write_u32le(pay, local_v);
            write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
            return;
        }
        write_reply(db, req_h, identity_ctx::ERR_INVALID_COMMAND, "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_SNAPSHOT_FILE {
        if !identity_ctx::can_manage_servers(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        if !hot_engine::flush_all(db.connection) {
            write_reply(db, req_h, identity_ctx::ERR_SNAPSHOT_FILE_ERROR, "", now_us, out_frame); return;
        }
        var snap: u8[>..] = [];
        let serr = segment_store::create_snapshot_bytes(ctx.db_path[..], snap);
        if kboot_ddd::is_err(serr) {
            write_reply(db, req_h, identity_ctx::domain_err_code(serr), "", now_us, out_frame); return;
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, snap[..], now_us, out_frame);
        return;
    }

    // --- Users & PATs ---
    if code == wire_ctx::CMD_CREATE_USER {
        if !identity_ctx::can_manage_users(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var r = binary::reader(body);
        let uname, o1 = wire_ctx::read_wire_name(r);
        let pw, o2 = wire_ctx::read_wire_name(r);
        let st, o3 = binary::read_u8(r);
        let hp, o4 = binary::read_u8(r);
        if !(o1 && o2 && o3 && o4) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var perms = identity_ctx::Permissions { .. };
        if hp != 0 {
            let plen, o5 = binary::read_u32le(r);
            let pb, o6 = binary::read_bytes(r, plen);
            if !(o5 && o6) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
            let p2, pok = wire_ctx::read_wire_permissions(pb);
            if !pok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
            perms = p2;
        }
        var u = identity_ctx::UserAggregate { .. };
        let err = identity_service::cmd_create_user(db.connection, uname, pw, st, perms, "{}", now_us, corr, u);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        encode_user_resp(u, true, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_USER {
        if !identity_ctx::can_read_users(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var r = binary::reader(body);
        let uid, ok = wire_ctx::read_wire_identifier(r);
        if !ok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var u = identity_ctx::UserAggregate { .. };
        let err = identity_service::qry_get_user(db.connection, uid, u);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        encode_user_resp(u, true, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_USERS {
        if !identity_ctx::can_read_users(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var r = binary::reader(body);
        let pq, _ = wire_ctx::read_wire_page_query(r);
        var list: identity_ctx::UserAggregate[>..] = []; var nc: u8[>..] = [];
        let _ = identity_service::qry_list_users(db.connection, pq, list, nc);
        var pay: u8[>..] = [];
        pay.push(0);
        binary::write_u32le(pay, list.len as! u32);
        for i in list.len { encode_user_resp(list[i], false, pay); }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_UPDATE_PERMISSIONS {
        if !identity_ctx::can_manage_users(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var r = binary::reader(body);
        let uid, o1 = wire_ctx::read_wire_identifier(r);
        let hp, o2 = binary::read_u8(r);
        if !(o1 && o2) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var perms = identity_ctx::Permissions { .. };
        if hp != 0 {
            let plen, o3 = binary::read_u32le(r);
            let pb, o4 = binary::read_bytes(r, plen);
            if !(o3 && o4) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
            let p2, pok = wire_ctx::read_wire_permissions(pb);
            if !pok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
            perms = p2;
        }
        let err = identity_service::cmd_update_permissions(db.connection, uid, perms, now_us, corr);
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_CHANGE_PASSWORD {
        var r = binary::reader(body);
        let uid, o1 = wire_ctx::read_wire_identifier(r);
        let cur_pw, o2 = wire_ctx::read_wire_name(r);
        let new_pw, o3 = wire_ctx::read_wire_name(r);
        if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let is_admin = identity_ctx::can_manage_users(actor.user_id, actor.permissions);
        let err = identity_service::cmd_change_password(db.connection, uid, cur_pw, new_pw, is_admin, now_us, corr);
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_UPDATE_RESOURCE {
        // Unified Iggy 0.12 resource update: [kind: u8 (1=stream, 2=topic, 3=user)] [id...] [new_name] [opt_status]
        var r = binary::reader(body);
        let kind, ok = binary::read_u8(r);
        if !ok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        if kind == 1 {
            let sid, o1 = wire_ctx::read_wire_identifier(r);
            let nm, o2 = wire_ctx::read_wire_name(r);
            if !(o1 && o2) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
            let err = topology_service::cmd_update_stream(db.connection, sid, nm, true, "{}", false, now_us, corr);
            write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
            return;
        }
        if kind == 2 {
            let sid, o1 = wire_ctx::read_wire_identifier(r);
            let tid, o2 = wire_ctx::read_wire_identifier(r);
            let nm, o3 = wire_ctx::read_wire_name(r);
            if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
            let err = topology_service::cmd_update_topic(db.connection, sid, tid, nm, true, 1, false, 0, false, 0, false, 1, false, 0, false, "{}", false, now_us, corr);
            write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
            return;
        }
        if kind == 3 {
            if !identity_ctx::can_manage_users(actor.user_id, actor.permissions) {
                write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
            }
            let uid, o1 = wire_ctx::read_wire_identifier(r);
            let nm, o2 = wire_ctx::read_wire_name(r);
            let st_b, o3 = binary::read_u8(r);
            if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
            let err = identity_service::cmd_update_user(db.connection, uid, nm, nm.len > 0, st_b, st_b > 0, "{}", false, now_us, corr);
            write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
            return;
        }
        write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_DELETE_USER {
        if !identity_ctx::can_manage_users(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var r = binary::reader(body);
        let uid, ok = wire_ctx::read_wire_identifier(r);
        if !ok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = identity_service::cmd_delete_user(db.connection, uid, now_us, corr);
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_CREATE_PAT {
        var r = binary::reader(body);
        let nm, o1 = wire_ctx::read_wire_name(r);
        let exp, o2 = binary::read_u64le(r);
        if !(o1 && o2) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var raw_tok: u8[>..] = [];
        let err = identity_service::cmd_create_pat(db.connection, actor.user_id, nm, exp, now_us, corr, raw_tok);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        wire_ctx::write_wire_name(pay, raw_tok[..]);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_PATS {
        var pats: identity_ctx::PersonalAccessTokenEntity[>..] = [];
        let _ = identity_service::qry_list_pats(db.connection, actor.user_id, pats);
        var pay: u8[>..] = [];
        for i in pats.len {
            wire_ctx::write_wire_name(pay, pats[i].name[..]);
            binary::write_u64le(pay, pats[i].expiry_at_us);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_DELETE_PAT {
        var r = binary::reader(body);
        let nm, o1 = wire_ctx::read_wire_name(r);
        if !o1 { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = identity_service::cmd_delete_pat(db.connection, actor.user_id, nm, now_us, corr);
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }

    // --- Streams ---
    if code == wire_ctx::CMD_CREATE_STREAM {
        if !identity_ctx::can_manage_streams(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var r = binary::reader(body);
        let nm, ok = wire_ctx::read_wire_name(r);
        if !ok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var s = stream_ctx::StreamAggregate { .. };
        let err = topology_service::cmd_create_stream(db.connection, nm, "{}", now_us, corr, s);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        if !from_leader && ctx.cluster.peer_count > 0 {
            let qerr = broker_runtime::replicate_command(ctx, db, wire_ctx::CMD_CREATE_STREAM, body);
            if kboot_ddd::is_err(qerr) { write_reply(db, req_h, identity_ctx::domain_err_code(qerr), "", now_us, out_frame); return; }
        }
        var pay: u8[>..] = [];
        encode_stream_details_resp(db, s, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_STREAM {
        var r = binary::reader(body);
        let sid, ok = wire_ctx::read_wire_identifier(r);
        if !ok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var s = stream_ctx::StreamAggregate { .. };
        let err = topology_service::qry_get_stream(db.connection, sid, s);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        if !identity_ctx::can_read_stream(actor.user_id, actor.permissions, s.stream_id) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var pay: u8[>..] = [];
        encode_stream_details_resp(db, s, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_STREAMS {
        if !identity_ctx::can_read_streams(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var r = binary::reader(body);
        let pq, _ = wire_ctx::read_wire_page_query(r);
        var list: stream_ctx::StreamAggregate[>..] = []; var nc: u8[>..] = [];
        let _ = topology_service::qry_list_streams(db.connection, pq, list, nc);
        var pay: u8[>..] = [];
        pay.push(0); // next_cursor_len
        binary::write_u32le(pay, list.len as! u32);
        for i in list.len { encode_stream_resp(list[i], pay); }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_DELETE_STREAM {
        var r = binary::reader(body);
        let sid, ok = wire_ctx::read_wire_identifier(r);
        if !ok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var s = stream_ctx::StreamAggregate { .. };
        let serr = topology_service::qry_get_stream(db.connection, sid, s);
        if kboot_ddd::is_err(serr) { write_reply(db, req_h, identity_ctx::domain_err_code(serr), "", now_us, out_frame); return; }
        if !identity_ctx::can_manage_stream(actor.user_id, actor.permissions, s.stream_id) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        let err = topology_service::cmd_delete_stream(db.connection, ctx.data_dir[..], sid, now_us, corr);
        if !kboot_ddd::is_err(err) && !from_leader && ctx.cluster.peer_count > 0 {
            let qerr = broker_runtime::replicate_command(ctx, db, wire_ctx::CMD_DELETE_STREAM, body);
            if kboot_ddd::is_err(qerr) { write_reply(db, req_h, identity_ctx::domain_err_code(qerr), "", now_us, out_frame); return; }
        }
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }

    // --- Topics ---
    if code == wire_ctx::CMD_CREATE_TOPIC {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let pcnt, o2 = binary::read_u32le(r);
        let comp, o3 = binary::read_u8(r);
        let rf, o4 = binary::read_u8(r);
        let mexp, o5 = binary::read_u64le(r);
        let mts, o6 = binary::read_u64le(r);
        let nm, o7 = wire_ctx::read_wire_name(r);
        if !(o1 && o2 && o3 && o4 && o5 && o6 && o7) {
            write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return;
        }
        var s = stream_ctx::StreamAggregate { .. };
        let serr = topology_service::qry_get_stream(db.connection, sid, s);
        if kboot_ddd::is_err(serr) { write_reply(db, req_h, identity_ctx::domain_err_code(serr), "", now_us, out_frame); return; }
        if !identity_ctx::can_manage_topics(actor.user_id, actor.permissions, s.stream_id) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var t = stream_ctx::TopicAggregate { .. };
        let err = topology_service::cmd_create_topic(db.connection, ctx.data_dir[..], sid, nm, pcnt, comp, rf, mexp, mts, 0, "{}", now_us, corr, t);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        if !from_leader && ctx.cluster.peer_count > 0 {
            let qerr = broker_runtime::replicate_command(ctx, db, wire_ctx::CMD_CREATE_TOPIC, body);
            if kboot_ddd::is_err(qerr) { write_reply(db, req_h, identity_ctx::domain_err_code(qerr), "", now_us, out_frame); return; }
        }
        var pay: u8[>..] = [];
        encode_topic_details_resp(db, t, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_TOPIC {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var t = stream_ctx::TopicAggregate { .. };
        let err = topology_service::qry_get_topic(db.connection, sid, tid, t);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        if !identity_ctx::can_read_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var pay: u8[>..] = [];
        encode_topic_details_resp(db, t, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_TOPICS {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        if !o1 { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let pq, _ = wire_ctx::read_wire_page_query(r);
        var list: stream_ctx::TopicAggregate[>..] = []; var nc: u8[>..] = [];
        let err = topology_service::qry_list_topics(db.connection, sid, pq, list, nc);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        pay.push(0);
        binary::write_u32le(pay, list.len as! u32);
        for i in list.len { encode_topic_resp(list[i], pay); }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_DELETE_TOPIC {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = topology_service::cmd_delete_topic(db.connection, ctx.data_dir[..], sid, tid, now_us, corr);
        if !kboot_ddd::is_err(err) && !from_leader && ctx.cluster.peer_count > 0 {
            let qerr = broker_runtime::replicate_command(ctx, db, wire_ctx::CMD_DELETE_TOPIC, body);
            if kboot_ddd::is_err(qerr) { write_reply(db, req_h, identity_ctx::domain_err_code(qerr), "", now_us, out_frame); return; }
        }
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }

    // --- Partitions & Segments ---
    if code == wire_ctx::CMD_GET_PARTITIONS {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var t = stream_ctx::TopicAggregate { .. };
        let terr = topology_service::qry_get_topic(db.connection, sid, tid, t);
        if kboot_ddd::is_err(terr) { write_reply(db, req_h, identity_ctx::domain_err_code(terr), "", now_us, out_frame); return; }
        var parts: stream_ctx::PartitionEntity[>..] = [];
        let _ = topology_service::qry_list_partitions(db.connection, t.stream_id, t.topic_id, parts);
        var pay: u8[>..] = [];
        binary::write_u32le(pay, parts.len as! u32);
        for i in parts.len {
            binary::write_u32le(pay, parts[i].partition_id);
            binary::write_u64le(pay, parts[i].created_at_us);
            binary::write_u32le(pay, parts[i].segments_count);
            binary::write_u64le(pay, parts[i].current_offset);
            binary::write_u64le(pay, parts[i].size_bytes);
            binary::write_u64le(pay, parts[i].messages_count);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_CREATE_PARTITIONS || code == wire_ctx::CMD_DELETE_PARTITIONS {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let cnt, o3 = binary::read_u32le(r);
        if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = if code == wire_ctx::CMD_CREATE_PARTITIONS {
            topology_service::cmd_create_partitions(db.connection, ctx.data_dir[..], sid, tid, cnt, now_us, corr)
        } else {
            topology_service::cmd_delete_partitions(db.connection, ctx.data_dir[..], sid, tid, cnt, now_us, corr)
        };
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_DELETE_SEGMENTS {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let pid, o3 = binary::read_u32le(r);
        let scnt, o4 = binary::read_u32le(r);
        if !(o1 && o2 && o3 && o4) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = topology_service::cmd_delete_segments(db.connection, ctx.data_dir[..], sid, tid, pid, scnt, now_us, corr);
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }

    // --- Messages (SEND_MESSAGES = 101, POLL_MESSAGES = 100, POLL_MESSAGES_DEFERRED = 106, FETCH_MESSAGES = 109) ---
    if code == wire_ctx::CMD_SEND_MESSAGES {
        var r = binary::reader(body);
        let mlen, o0 = binary::read_u32le(r);
        if !o0 || r.pos + mlen > body.len {
            write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return;
        }
        let meta_end = r.pos + mlen;
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let part, o3 = wire_ctx::read_wire_partitioning(r);
        let _mcnt, o4 = binary::read_u32le(r);
        if !(o1 && o2 && o3 && o4) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var ack_none = false;
        if r.pos < meta_end {
            let ack_b, oa = binary::read_u8(r);
            if oa && ack_b == 0 { ack_none = true; }
        }
        var t = stream_ctx::TopicAggregate { .. };
        let terr = topology_service::qry_get_topic_fast(db.connection, sid, tid, t);
        if kboot_ddd::is_err(terr) { write_reply(db, req_h, identity_ctx::domain_err_code(terr), "", now_us, out_frame); return; }
        if !identity_ctx::can_send_messages(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var bhdr = message_ctx::BatchHeader { .. };
        var mlist = message_ctx::MessageList { .. };
        let perr = message_ctx::parse_client_batch(body[meta_end..], bhdr, mlist);
        if kboot_ddd::is_err(perr) { write_reply(db, req_h, identity_ctx::domain_err_code(perr), "", now_us, out_frame); return; }
        var sr = messaging_service::SendResult { .. };
        let serr = messaging_service::cmd_send_messages(db.connection, ctx.data_dir[..], ctx.enc, sid, tid, part,
            bhdr.producer_id, bhdr.epoch, bhdr.base_sequence, bhdr.flags, mlist, !ack_none, now_us, corr, sr);
        if kboot_ddd::is_err(serr) { write_reply(db, req_h, identity_ctx::domain_err_code(serr), "", now_us, out_frame); return; }
        if !from_leader && ctx.cluster.peer_count > 0 && !sr.deduplicated {
            var rbody: u8[>..] = [];
            vsr_replicator::build_replicated_send_body(sid, tid, sr.partition_id,
                bhdr.producer_id, bhdr.epoch, bhdr.base_sequence, bhdr.flags, sr.timestamp, mlist, rbody);
            let qerr = broker_runtime::replicate_command(ctx, db, wire_ctx::CMD_SEND_MESSAGES, rbody[..]);
            if kboot_ddd::is_err(qerr) { write_reply(db, req_h, identity_ctx::domain_err_code(qerr), "", now_us, out_frame); return; }
        }
        var pay: u8[>..] = [];
        if !ack_none {
            binary::write_u32le(pay, sr.partition_id);
            binary::write_u64le(pay, sr.base_offset);
            binary::write_u64le(pay, sr.timestamp);
            binary::write_u32le(pay, sr.count);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }

    if code == wire_ctx::CMD_POLL_MESSAGES || code == wire_ctx::CMD_POLL_MESSAGES_DEFERRED {
        var r = binary::reader(body);
        let cref, o1 = wire_ctx::read_wire_consumer(r);
        let sid, o2 = wire_ctx::read_wire_identifier(r);
        let tid, o3 = wire_ctx::read_wire_identifier(r);
        let raw_pid, o4 = binary::read_u32le(r);
        let strat, o5 = wire_ctx::read_wire_polling_strategy(r);
        let cnt, o6 = binary::read_u32le(r);
        let ac_b, o7 = binary::read_u8(r);
        if !(o1 && o2 && o3 && o4 && o5 && o6 && o7) {
            write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return;
        }
        let has_pid = raw_pid != 0xFFFFFFFF;
        let auto_commit = ac_b != 0;

        var wait_ms: u32 = 0; var tok_lo: u64 = 0; var tok_hi: u64 = 0;
        var ack_on_read = false; var commit_off: u64 = 0;
        if code == wire_ctx::CMD_POLL_MESSAGES_DEFERRED {
            let wm, d1 = binary::read_u32le(r);
            let _minb, d2 = binary::read_u32le(r);
            let _maxb, d3 = binary::read_u32le(r);
            let tlo, d4 = binary::read_u64le(r);
            let thi, d5 = binary::read_u64le(r);
            let aor, d6 = binary::read_u8(r);
            let coff, d7 = binary::read_u64le(r);
            if !(d1 && d2 && d3 && d4 && d5 && d6 && d7) {
                write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return;
            }
            wait_ms = wm; tok_lo = tlo; tok_hi = thi;
            ack_on_read = aor != 0; commit_off = coff;
        }

        var t = stream_ctx::TopicAggregate { .. };
        let terr = topology_service::qry_get_topic_fast(db.connection, sid, tid, t);
        if kboot_ddd::is_err(terr) { write_reply(db, req_h, identity_ctx::domain_err_code(terr), "", now_us, out_frame); return; }
        if !identity_ctx::can_poll_messages(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }

        let do_commit = auto_commit || ack_on_read;
        var pr = messaging_service::PollResult { .. };
        // Zero-copy hot-slab TCP poll fast path (0 decode, 0 re-encode, 0 re-hash, direct reply frame!)
        if code == wire_ctx::CMD_POLL_MESSAGES {
            var raw_batch: u8[>..] = [];
            let hit = messaging_service::try_poll_raw_fast(db.connection, ctx.enc, t, cref, has_pid, raw_pid,
                    strat, cnt, do_commit, now_us, pr, raw_batch);
            if hit < 0 {
                write_reply(db, req_h, identity_ctx::ERR_ERROR, "", now_us, out_frame);
                return;
            }
            if hit == 1 {
                write_reply_poll_raw_direct(db, req_h, pr, raw_batch[..], false, now_us, out_frame);
                return;
            }
        }
        var msgs = message_ctx::MessageList { .. };
        let perr = messaging_service::qry_poll_messages(db.connection, ctx.data_dir[..], ctx.enc, cref,
            sess.client_id, req_h.owner_generation as! u32, sid, tid, has_pid, raw_pid,
            strat, cnt, do_commit, now_us, pr, msgs);
        if kboot_ddd::is_err(perr) { write_reply(db, req_h, identity_ctx::domain_err_code(perr), "", now_us, out_frame); return; }

        // If deferred poll has 0 messages right now and wait_timeout_ms > 0, park it!
        if code == wire_ctx::CMD_POLL_MESSAGES_DEFERRED && msgs.metas.len == 0 && wait_ms > 0 {
            let slot, derr = messaging_service::deferred_register(tok_lo, tok_hi, t.stream_id, t.topic_id, pr.partition_id);
            if kboot_ddd::is_err(derr) {
                write_reply(db, req_h, identity_ctx::domain_err_code(derr), "", now_us, out_frame); return;
            }
            defer_out = DeferredPollSpec {
                active: true,
                slot: slot,
                req_hdr: req_h,
                consumer: cref,
                stream_id: sid,
                topic_id: tid,
                has_part_id: has_pid,
                partition_id: raw_pid,
                strategy: strat,
                count: cnt,
                auto_commit: auto_commit,
                ack_on_read: ack_on_read,
                commit_offset: commit_off,
                wait_timeout_ms: wait_ms,
                token_lo: tok_lo,
                token_hi: tok_hi,
            };
            return;
        }
        if ack_on_read && commit_off > 0 && msgs.metas.len > 0 {
            let _ = messaging_service::cmd_store_consumer_offset(db.connection, cref, sess.client_id,
                req_h.owner_generation as! u32, sid, tid, true, pr.partition_id, commit_off, now_us);
        }
        var pay: u8[>..] = [];
        encode_poll_response_body(pr, msgs, code == wire_ctx::CMD_POLL_MESSAGES_DEFERRED, false, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }

    if code == wire_ctx::CMD_FETCH_MESSAGES {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let pid, o3 = binary::read_u32le(r);
        let strat, o4 = wire_ctx::read_wire_polling_strategy(r);
        if !(o1 && o2 && o3 && o4) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let cref = message_ctx::ConsumerRef { kind: message_ctx::CONSUMER_INDIVIDUAL, id: stream_ctx::id_numeric(sess.client_id) };
        var t = stream_ctx::TopicAggregate { .. };
        let terr = topology_service::qry_get_topic_fast(db.connection, sid, tid, t);
        if kboot_ddd::is_err(terr) { write_reply(db, req_h, identity_ctx::domain_err_code(terr), "", now_us, out_frame); return; }
        var pr = messaging_service::PollResult { .. };
        var raw_batch: u8[>..] = [];
        if messaging_service::try_poll_raw_fast(db.connection, ctx.enc, t, cref, true, pid, strat, 1000, false, now_us, pr, raw_batch) == 1 {
            write_reply_poll_raw_direct(db, req_h, pr, raw_batch[..], true, now_us, out_frame);
            return;
        }
        var msgs = message_ctx::MessageList { .. };
        let perr = messaging_service::qry_poll_messages(db.connection, ctx.data_dir[..], ctx.enc, cref,
            sess.client_id, 0, sid, tid, true, pid, strat, 1000, false, now_us, pr, msgs);
        if kboot_ddd::is_err(perr) { write_reply(db, req_h, identity_ctx::domain_err_code(perr), "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        encode_poll_response_body(pr, msgs, false, true, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }

    // --- Consumer Offsets ---
    if code == wire_ctx::CMD_GET_CONSUMER_OFFSET {
        var r = binary::reader(body);
        let cref, o1 = wire_ctx::read_wire_consumer(r);
        let sid, o2 = wire_ctx::read_wire_identifier(r);
        let tid, o3 = wire_ctx::read_wire_identifier(r);
        let raw_pid, o4 = binary::read_u32le(r);
        if !(o1 && o2 && o3 && o4) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var found = false; var info = consumer_group_ctx::ConsumerOffsetInfo { .. };
        let err = messaging_service::qry_get_consumer_offset(db.connection, cref, sess.client_id, sid, tid,
            raw_pid != 0xFFFFFFFF, raw_pid, found, info);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        if found {
            binary::write_u32le(pay, info.partition_id);
            binary::write_u64le(pay, info.current_offset);
            binary::write_u64le(pay, info.stored_offset);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_STORE_CONSUMER_OFFSET {
        var r = binary::reader(body);
        let cref, o1 = wire_ctx::read_wire_consumer(r);
        let sid, o2 = wire_ctx::read_wire_identifier(r);
        let tid, o3 = wire_ctx::read_wire_identifier(r);
        let raw_pid, o4 = binary::read_u32le(r);
        let off, o5 = binary::read_u64le(r);
        if !(o1 && o2 && o3 && o4 && o5) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = messaging_service::cmd_store_consumer_offset(db.connection, cref, sess.client_id,
            req_h.owner_generation as! u32, sid, tid, raw_pid != 0xFFFFFFFF, raw_pid, off, now_us);
        if !kboot_ddd::is_err(err) && !from_leader && ctx.cluster.peer_count > 0 {
            let qerr = broker_runtime::replicate_command(ctx, db, wire_ctx::CMD_STORE_CONSUMER_OFFSET, body);
            if kboot_ddd::is_err(qerr) { write_reply(db, req_h, identity_ctx::domain_err_code(qerr), "", now_us, out_frame); return; }
        }
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_DELETE_CONSUMER_OFFSET {
        var r = binary::reader(body);
        let cref, o1 = wire_ctx::read_wire_consumer(r);
        let sid, o2 = wire_ctx::read_wire_identifier(r);
        let tid, o3 = wire_ctx::read_wire_identifier(r);
        let raw_pid, o4 = binary::read_u32le(r);
        if !(o1 && o2 && o3 && o4) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = messaging_service::cmd_delete_consumer_offset(db.connection, cref, sess.client_id, sid, tid,
            raw_pid != 0xFFFFFFFF, raw_pid);
        if !kboot_ddd::is_err(err) && !from_leader && ctx.cluster.peer_count > 0 {
            let qerr = broker_runtime::replicate_command(ctx, db, wire_ctx::CMD_DELETE_CONSUMER_OFFSET, body);
            if kboot_ddd::is_err(qerr) { write_reply(db, req_h, identity_ctx::domain_err_code(qerr), "", now_us, out_frame); return; }
        }
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }

    // --- Consumer Groups (600..606) ---
    if code == wire_ctx::CMD_CREATE_CONSUMER_GROUP {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let nm, o3 = wire_ctx::read_wire_name(r);
        if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
        let err = consumer_group_service::cmd_create_cg(db.connection, sid, tid, nm, now_us, corr, cg);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        if !from_leader && ctx.cluster.peer_count > 0 {
            let qerr = broker_runtime::replicate_command(ctx, db, wire_ctx::CMD_CREATE_CONSUMER_GROUP, body);
            if kboot_ddd::is_err(qerr) { write_reply(db, req_h, identity_ctx::domain_err_code(qerr), "", now_us, out_frame); return; }
        }
        var pay: u8[>..] = [];
        encode_cg_resp(cg, true, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_CONSUMER_GROUP {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let gid, o3 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
        let err = consumer_group_service::qry_get_cg(db.connection, sid, tid, gid, cg);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        encode_cg_resp(cg, true, pay);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_CONSUMER_GROUPS {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let pq, _ = wire_ctx::read_wire_page_query(r);
        var cgs: consumer_group_ctx::ConsumerGroupAggregate[>..] = []; var nc: u8[>..] = [];
        let err = consumer_group_service::qry_list_cgs(db.connection, sid, tid, pq, cgs, nc);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        pay.push(0);
        binary::write_u32le(pay, cgs.len as! u32);
        for i in cgs.len { encode_cg_resp(cgs[i], false, pay); }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_DELETE_CONSUMER_GROUP {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let gid, o3 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = consumer_group_service::cmd_delete_cg(db.connection, sid, tid, gid, now_us, corr);
        if !kboot_ddd::is_err(err) && !from_leader && ctx.cluster.peer_count > 0 {
            let qerr = broker_runtime::replicate_command(ctx, db, wire_ctx::CMD_DELETE_CONSUMER_GROUP, body);
            if kboot_ddd::is_err(qerr) { write_reply(db, req_h, identity_ctx::domain_err_code(qerr), "", now_us, out_frame); return; }
        }
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_JOIN_CONSUMER_GROUP {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let gid, o3 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = consumer_group_service::cmd_join_cg(db.connection, sid, tid, gid, sess.client_id, sess.session_id, now_us, corr);
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_LEAVE_CONSUMER_GROUP {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let gid, o3 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let err = consumer_group_service::cmd_leave_cg(db.connection, sid, tid, gid, sess.client_id, now_us, corr);
        write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_SYNC_CONSUMER_GROUP {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let gid, o3 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var gen: u32 = 0; var st: u8 = 1; var assigned: u32[>..] = []; var revoked: u32[>..] = [];
        let err = consumer_group_service::cmd_sync_cg(db.connection, sid, tid, gid, sess.client_id, gen, st, assigned, revoked);
        if kboot_ddd::is_err(err) { write_reply(db, req_h, identity_ctx::domain_err_code(err), "", now_us, out_frame); return; }
        var pay: u8[>..] = [];
        binary::write_u32le(pay, gen);
        pay.push(st);
        binary::write_u32le(pay, assigned.len as! u32);
        for i in assigned.len { binary::write_u32le(pay, assigned[i]); }
        binary::write_u32le(pay, revoked.len as! u32);
        for i in revoked.len { binary::write_u32le(pay, revoked[i]); }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }

    // --- Remaining Active Apache Iggy 0.12 Commands (100% Command Surface) ---
    if code == wire_ctx::CMD_DESCRIBE_OPTIONS {
        var pay: u8[>..] = [];
        binary::write_u32le(pay, 2);
        wire_ctx::write_wire_name(pay, "durability");
        wire_ctx::write_wire_name(pay, "string");
        wire_ctx::write_wire_name(pay, "segment_size");
        wire_ctx::write_wire_name(pay, "uint64");
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_RETIRE_GEO_ORIGIN {
        if !identity_ctx::can_manage_servers(actor.user_id, actor.permissions) {
            write_reply(db, req_h, identity_ctx::ERR_UNAUTHORIZED, "", now_us, out_frame); return;
        }
        var r = binary::reader(body);
        let origin_nm, ok = wire_ctx::read_wire_name(r);
        if !ok { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        let _, oerr = schema::next_meta_op(db.connection, "geo.origin_retired", 0, origin_nm, now_us);
        write_reply(db, req_h, identity_ctx::domain_err_code(oerr), "", now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_PARTITION_ROUTE || code == wire_ctx::CMD_GET_PARTITION_EPOCH_ROUTE {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        let pid, o3 = binary::read_u32le(r);
        if !(o1 && o2 && o3) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var t = stream_ctx::TopicAggregate { .. };
        let terr = topology_service::qry_get_topic(db.connection, sid, tid, t);
        if kboot_ddd::is_err(terr) { write_reply(db, req_h, identity_ctx::domain_err_code(terr), "", now_us, out_frame); return; }
        var vsr = cluster_ctx::VsrMetadataState { .. };
        system_service::qry_local_vsr_state(db.connection, vsr);
        var pay: u8[>..] = [];
        binary::write_u32le(pay, t.stream_id);
        binary::write_u32le(pay, t.topic_id);
        binary::write_u32le(pay, pid);
        binary::write_u32le(pay, vsr.primary_node_id);
        binary::write_u32le(pay, vsr.view);
        binary::write_u64le(pay, vsr.op);
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }
    if code == wire_ctx::CMD_GET_GEO_POSITIONS || code == wire_ctx::CMD_GET_SHADOW_PARTITION {
        var r = binary::reader(body);
        let sid, o1 = wire_ctx::read_wire_identifier(r);
        let tid, o2 = wire_ctx::read_wire_identifier(r);
        if !(o1 && o2) { write_reply(db, req_h, identity_ctx::ERR_INVALID_FORMAT, "", now_us, out_frame); return; }
        var t = stream_ctx::TopicAggregate { .. };
        let terr = topology_service::qry_get_topic(db.connection, sid, tid, t);
        if kboot_ddd::is_err(terr) { write_reply(db, req_h, identity_ctx::domain_err_code(terr), "", now_us, out_frame); return; }
        var parts: stream_ctx::PartitionEntity[>..] = [];
        let _ = topology_service::qry_list_partitions(db.connection, t.stream_id, t.topic_id, parts);
        var pay: u8[>..] = [];
        binary::write_u32le(pay, parts.len as! u32);
        for i in parts.len {
            binary::write_u32le(pay, parts[i].partition_id);
            binary::write_u64le(pay, parts[i].current_offset);
            binary::write_u64le(pay, parts[i].messages_count);
        }
        write_reply(db, req_h, identity_ctx::ERR_OK, pay[..], now_us, out_frame);
        return;
    }

    write_reply(db, req_h, identity_ctx::ERR_INVALID_COMMAND, "", now_us, out_frame);
}
