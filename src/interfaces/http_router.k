// Interfaces Layer: Apache Iggy Compatible HTTP REST API Router (:3000 / TLS)
// Implements full Iggy HTTP surface: /ping, /metrics, /stats, /cluster/*, /options,
// /metadata/changes, /snapshot, /clients/*, /users/*, /personal-access-tokens/*,
// /streams/*, /topics/*, /partitions/*, /segments, /messages, /consumer-offsets,
// /consumer-groups/*, Iggy-View & Iggy-Durability headers, ListReply pagination,
// and exact Iggy JSON error format.

namespace http_router;

import std;
import binary;
import json;
import base64;
import kboot_ddd;
import kboot_http;
import kboot_orm;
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

struct ServerCtx {
    data_dir: u8[..255] = "./local_data",
    db_path: u8[..255] = "./local_data/meta.db",
    jwt_secret: u8[..127] = "",
    start_time_us: u64 = 0,
    enc: crypto_kmq::EncryptionConfig = crypto_kmq::EncryptionConfig { .. },
    cluster: cluster_ctx::ClusterRuntimeConfig = cluster_ctx::ClusterRuntimeConfig { .. },
    root_user: u8[..63] = "iggy",
    root_pass: u8[..63] = "iggy",
    max_batch_bytes: u64 = 0,
    require_client_cert: bool = false,
}

fn local_node_role(db: const kboot_orm::Db&, cfg: const cluster_ctx::ClusterRuntimeConfig&) -> u8 {
    if cfg.peer_count == 0 && cfg.role == cluster_ctx::NODE_ROLE_LEADER {
        return cluster_ctx::NODE_ROLE_LEADER;
    }
    var vsr = cluster_ctx::VsrMetadataState { .. };
    if !system_service::qry_local_vsr_state(db, vsr) { return cluster_ctx::NODE_ROLE_FOLLOWER; }
    return if vsr.primary_node_id == cfg.node_id { cluster_ctx::NODE_ROLE_LEADER } else { cluster_ctx::NODE_ROLE_FOLLOWER };
}

fn replicate_http_cmd(ctx: const ServerCtx&, db: const kboot_orm::Db&,
                      cmd_code: u32, body: const u8[:]) -> kboot_ddd::DomainError {
    if ctx.cluster.peer_count <= 0 { return kboot_ddd::ok_err(); }
    var vsr = cluster_ctx::VsrMetadataState { .. };
    if !system_service::qry_local_vsr_state(db, vsr) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "cluster state unavailable");
    }
    return vsr_replicator::replicate_vsr_cmd(ctx.cluster, vsr.view, ctx.root_user[..], ctx.root_pass[..], cmd_code, body);
}

// ---------------------------------------------------------------------------
// Response & Query Helpers
// ---------------------------------------------------------------------------

fn resp_iggy_err(resp: kboot_http::ResponseSync&, e: const kboot_ddd::DomainError&) {
    let code = identity_ctx::domain_err_code(e);
    let st = identity_ctx::iggy_http_status(code);
    let cname = identity_ctx::iggy_code_name(code);
    var j: u8[>..] = [];
    format(j, "{\"id\":", code, ",\"code\":");
    json::format_string(j, cname);
    j.append(",\"reason\":");
    json::format_string(j, if e.message.len > 0 { e.message[..] } else { cname });
    j.append(",\"field\":null}");
    kboot_http::resp_json(resp, st, j[..]);
}

fn resp_code_err(resp: kboot_http::ResponseSync&, code: u32, reason: const u8[:]) {
    let e = identity_ctx::err_iggy(code, reason);
    resp_iggy_err(resp, e);
}

fn query_param(q: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var pos: i64 = 0;
    while pos < q.len {
        let amp = find(q[pos..], "&");
        let end = if amp < 0 { q.len } else { pos + amp };
        let pair = q[pos..end];
        let eq = find(pair, "=");
        if eq > 0 && pair[..eq] == key {
            kboot_http::url_decode(pair[eq + 1..], out, true);
            return true;
        }
        if amp < 0 { break; }
        pos = end + 1;
    }
    return false;
}

fn parse_page_query(q: const u8[:]) -> cluster_ctx::PageQuery {
    var pq = cluster_ctx::PageQuery { .. };
    var val: u8[>..] = [];
    if query_param(q, "order", val) && val[..] == "created" {
        pq.order = cluster_ctx::PAGE_ORDER_CREATED;
    }
    if query_param(q, "descending", val) && (val[..] == "true" || val[..] == "1") {
        pq.descending = true;
    }
    if query_param(q, "limit", val) {
        let n, ok = parse_int(val[..], 10);
        if ok && n > 0 { pq.limit = n as! u32; pq.has_limit = true; }
    }
    if query_param(q, "cursor", val) && val.len > 0 {
        var ck: u8 = 0; var ccr: u64 = 0; var cid: u64 = 0;
        if cluster_ctx::decode_cursor_str(val[..], ck, ccr, cid) {
            pq.has_cursor = true;
            pq.cursor_kind = ck;
            pq.cursor_created_at = ccr;
            pq.cursor_id = cid;
        }
    }
    if query_param(q, "name", val) && val.len > 0 {
        pq.name_filter = kboot_ddd::clip(val[..], 255);
    }
    return pq;
}

fn split_path_segs(path: const u8[:], segs: u8[..255][8]&) -> i64 {
    var cnt: i64 = 0;
    var pos: i64 = 0;
    while pos < path.len && cnt < 8 {
        while pos < path.len && path[pos] == '/' { pos += 1; }
        if pos >= path.len { break; }
        var end = pos;
        while end < path.len && path[end] != '/' { end += 1; }
        segs[cnt] = kboot_ddd::clip(path[pos..end], 255);
        cnt += 1;
        pos = end;
    }
    return cnt;
}

fn extract_bearer_token(req: const kboot_http::RequestSync&, out: u8[>..]&) -> bool {
    out.clear();
    let auth = trim(kboot_http::req_header(req, "Authorization"));
    if auth.len > 7 && kboot_http::eq_fold(auth[..7], "Bearer ") {
        out.append(trim(auth[7..]));
        return out.len > 0;
    }
    return false;
}

// ---------------------------------------------------------------------------
// JSON Formatters (Apache Iggy Exact Schema Parity)
// ---------------------------------------------------------------------------

fn fmt_permissions_json(p: const identity_ctx::Permissions&, out: u8[>..]&) {
    if !p.has_permissions { out.append("null"); return; }
    out.append("{\"global\":{\"manage_servers\":");
    json::format_bool(out, p.global.manage_servers);
    out.append(",\"read_servers\":"); json::format_bool(out, p.global.read_servers);
    out.append(",\"manage_users\":"); json::format_bool(out, p.global.manage_users);
    out.append(",\"read_users\":"); json::format_bool(out, p.global.read_users);
    out.append(",\"manage_streams\":"); json::format_bool(out, p.global.manage_streams);
    out.append(",\"read_streams\":"); json::format_bool(out, p.global.read_streams);
    out.append(",\"manage_topics\":"); json::format_bool(out, p.global.manage_topics);
    out.append(",\"read_topics\":"); json::format_bool(out, p.global.read_topics);
    out.append(",\"poll_messages\":"); json::format_bool(out, p.global.poll_messages);
    out.append(",\"send_messages\":"); json::format_bool(out, p.global.send_messages);
    out.append("},\"streams\":");
    if p.stream_count == 0 {
        out.append("null}");
        return;
    }
    out.push('{');
    for i in p.stream_count {
        if i > 0 { out.push(','); }
        let sp = p.streams[i];
        format(out, "\"", sp.stream_id, "\":{\"manage_stream\":");
        json::format_bool(out, sp.manage_stream);
        out.append(",\"read_stream\":"); json::format_bool(out, sp.read_stream);
        out.append(",\"manage_topics\":"); json::format_bool(out, sp.manage_topics);
        out.append(",\"read_topics\":"); json::format_bool(out, sp.read_topics);
        out.append(",\"poll_messages\":"); json::format_bool(out, sp.poll_messages);
        out.append(",\"send_messages\":"); json::format_bool(out, sp.send_messages);
        out.append("}");
    }
    out.append("}}");
}

fn fmt_user_json(u: const identity_ctx::UserAggregate&, with_perms: bool, out: u8[>..]&) {
    format(out, "{\"id\":", u.user_id, ",\"created_at\":", u.created_at_us, ",\"status\":\"",
           if u.status == identity_ctx::USER_STATUS_ACTIVE { "active" } else { "inactive" }, "\",\"username\":");
    json::format_string(out, u.username[..]);
    if with_perms {
        out.append(",\"permissions\":");
        fmt_permissions_json(u.permissions, out);
    }
    out.push('}');
}

fn fmt_partition_json(p: const stream_ctx::PartitionEntity&, out: u8[>..]&) {
    format(out, "{\"id\":", p.partition_id, ",\"created_at\":", p.created_at_us,
           ",\"segments_count\":", p.segments_count, ",\"current_offset\":", p.current_offset,
           ",\"size\":", p.size_bytes, ",\"messages_count\":", p.messages_count, "}");
}

fn fmt_topic_json(t: const stream_ctx::TopicAggregate&, out: u8[>..]&) {
    format(out, "{\"id\":", t.topic_id, ",\"created_at\":", t.created_at_us,
           ",\"name\":");
    json::format_string(out, t.name[..]);
    format(out, ",\"size\":", t.size_bytes, ",\"message_expiry\":", t.message_expiry_us,
           ",\"compression_algorithm\":\"", if t.compression == stream_ctx::COMP_GZIP { "gzip" } else { "none" },
           "\",\"max_topic_size\":", t.max_topic_size,
           ",\"replication_factor\":", t.replication_factor,
           ",\"messages_count\":", t.messages_count,
           ",\"partitions_count\":", t.partitions_count, "}");
}

fn fmt_topic_details_json(db: const kboot_orm::Db&, t: const stream_ctx::TopicAggregate&, out: u8[>..]&) {
    var parts: stream_ctx::PartitionEntity[>..] = [];
    let _ = topology_service::qry_list_partitions(db, t.stream_id, t.topic_id, parts);
    format(out, "{\"id\":", t.topic_id, ",\"created_at\":", t.created_at_us, ",\"name\":");
    json::format_string(out, t.name[..]);
    format(out, ",\"size\":", t.size_bytes, ",\"message_expiry\":", t.message_expiry_us,
           ",\"compression_algorithm\":\"", if t.compression == stream_ctx::COMP_GZIP { "gzip" } else { "none" },
           "\",\"max_topic_size\":", t.max_topic_size,
           ",\"replication_factor\":", t.replication_factor,
           ",\"messages_count\":", t.messages_count,
           ",\"partitions_count\":", t.partitions_count, ",\"partitions\":[");
    for i in parts.len {
        if i > 0 { out.push(','); }
        fmt_partition_json(parts[i], out);
    }
    out.append("]}");
}

fn fmt_stream_json(s: const stream_ctx::StreamAggregate&, out: u8[>..]&) {
    format(out, "{\"id\":", s.stream_id, ",\"created_at\":", s.created_at_us, ",\"name\":");
    json::format_string(out, s.name[..]);
    format(out, ",\"size\":", s.size_bytes, ",\"messages_count\":", s.messages_count,
           ",\"topics_count\":", s.topics_count, "}");
}

fn fmt_stream_details_json(db: const kboot_orm::Db&, s: const stream_ctx::StreamAggregate&, out: u8[>..]&) {
    var topics: stream_ctx::TopicAggregate[>..] = [];
    var nc: u8[>..] = [];
    let pq = cluster_ctx::PageQuery { limit: 1000, .. };
    let sid = stream_ctx::id_numeric(s.stream_id);
    let _ = topology_service::qry_list_topics(db, sid, pq, topics, nc);
    format(out, "{\"id\":", s.stream_id, ",\"created_at\":", s.created_at_us, ",\"name\":");
    json::format_string(out, s.name[..]);
    format(out, ",\"size\":", s.size_bytes, ",\"messages_count\":", s.messages_count,
           ",\"topics_count\":", s.topics_count, ",\"topics\":[");
    for i in topics.len {
        if i > 0 { out.push(','); }
        fmt_topic_json(topics[i], out);
    }
    out.append("]}");
}

fn fmt_cg_json(cg: const consumer_group_ctx::ConsumerGroupAggregate&, with_members: bool, out: u8[>..]&) {
    format(out, "{\"id\":", cg.group_id, ",\"name\":");
    json::format_string(out, cg.name[..]);
    format(out, ",\"partitions_count\":", cg.partitions_count, ",\"members_count\":", cg.member_count);
    if with_members {
        out.append(",\"members\":[");
        for i in cg.member_count {
            if i > 0 { out.push(','); }
            let m = cg.members[i];
            format(out, "{\"id\":", m.client_id, ",\"partitions_count\":", m.assigned_count, ",\"partitions\":[");
            for j in m.assigned_count {
                if j > 0 { out.push(','); }
                format(out, m.assigned_partitions[j]);
            }
            out.append("]}");
        }
        out.push(']');
    }
    out.push('}');
}

fn wrap_list_reply(pq: const cluster_ctx::PageQuery&, items_arr: const u8[:],
                   next_cursor: const u8[:], out: u8[>..]&) {
    if pq.has_limit || pq.has_cursor {
        out.append("{\"items\":");
        out.append(items_arr);
        out.append(",\"next\":");
        if next_cursor.len > 0 { json::format_string(out, next_cursor); } else { out.append("null"); }
        out.push('}');
    } else {
        out.append(items_arr);
    }
}

// Parse JSON Permissions object into identity_ctx::Permissions
fn parse_permissions_json(r: json::Reader&, out: identity_ctx::Permissions&) {
    out = identity_ctx::Permissions { has_permissions: true, .. };
    if json::peek(r) == 'n' {
        json::skip(r);
        out.has_permissions = false;
        return;
    }
    json::each_member(r) { key =>
        if key == "global" {
            json::each_member(r) { gk =>
                let bv = json::read_bool(r);
                if gk == "manage_servers" { out.global.manage_servers = bv; }
                else if gk == "read_servers" { out.global.read_servers = bv; }
                else if gk == "manage_users" { out.global.manage_users = bv; }
                else if gk == "read_users" { out.global.read_users = bv; }
                else if gk == "manage_streams" { out.global.manage_streams = bv; }
                else if gk == "read_streams" { out.global.read_streams = bv; }
                else if gk == "manage_topics" { out.global.manage_topics = bv; }
                else if gk == "read_topics" { out.global.read_topics = bv; }
                else if gk == "poll_messages" { out.global.poll_messages = bv; }
                else if gk == "send_messages" { out.global.send_messages = bv; }
            }
        } else if key == "streams" {
            if json::peek(r) == '{' {
                json::each_member(r) { sk =>
                    let sid_i, sok = parse_int(sk, 10);
                    if sok && sid_i >= 0 && out.stream_count < 16 {
                        var sp = identity_ctx::StreamPermissions { stream_id: sid_i as! u32, .. };
                        json::each_member(r) { fk =>
                            if fk == "topics" {
                                if json::peek(r) == '{' {
                                    json::each_member(r) { tk =>
                                        let tid_i, tok = parse_int(tk, 10);
                                        if tok && tid_i >= 0 && sp.topic_count < 16 {
                                            var tp = identity_ctx::TopicPermissions { topic_id: tid_i as! u32, .. };
                                            json::each_member(r) { tfk =>
                                                let tb = json::read_bool(r);
                                                if tfk == "manage_topic" { tp.manage_topic = tb; }
                                                else if tfk == "read_topic" { tp.read_topic = tb; }
                                                else if tfk == "poll_messages" { tp.poll_messages = tb; }
                                                else if tfk == "send_messages" { tp.send_messages = tb; }
                                            }
                                            sp.topics[sp.topic_count] = tp;
                                            sp.topic_count += 1;
                                        } else { json::skip(r); }
                                    }
                                } else { json::skip(r); }
                            } else {
                                let sb = json::read_bool(r);
                                if fk == "manage_stream" { sp.manage_stream = sb; }
                                else if fk == "read_stream" { sp.read_stream = sb; }
                                else if fk == "manage_topics" { sp.manage_topics = sb; }
                                else if fk == "read_topics" { sp.read_topics = sb; }
                                else if fk == "poll_messages" { sp.poll_messages = sb; }
                                else if fk == "send_messages" { sp.send_messages = sb; }
                            }
                        }
                        out.streams[out.stream_count] = sp;
                        out.stream_count += 1;
                    } else { json::skip(r); }
                }
            } else { json::skip(r); }
        } else {
            json::skip(r);
        }
    }
}

// ---------------------------------------------------------------------------
// Main HTTP Request Dispatcher
// ---------------------------------------------------------------------------

// Zero-copy HTTP data-plane fast path for single-node POST/GET /streams/{s}/topics/{t}/messages.
// Avoids 6 KB UserAggregate copy, 1.5 KB TopicAggregate copy, 2 KB segs[8] stack zeroing, and response buffer double-copy.
// Returns true if handled, false to fall through to full router (cache miss, cluster mode, auth refresh, etc.).
fn try_dispatch_http_messages_fast(ctx: const ServerCtx&, db: const kboot_orm::Db&,
                                   req: const kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
                                   now_us: u64, now_sec: i64) -> bool {
    if ctx.cluster.peer_count > 0 { return false; }
    let method = req.method[..];
    let is_send = method == "POST";
    let is_poll = method == "GET";
    if !is_send && !is_poll { return false; }
    let path = req.path[..];
    if !starts_with(path, "/streams/") || !ends_with(path, "/messages") { return false; }
    // Parse /streams/{s}/topics/{t}/messages via zero-copy slices
    let after_s = path[9..];
    let sl1 = find(after_s, "/topics/");
    if sl1 <= 0 { return false; }
    let s_seg = after_s[..sl1];
    if find(s_seg, "/") >= 0 { return false; }
    let after_t = after_s[sl1 + 8..];
    let sl2 = find(after_t, "/messages");
    if sl2 <= 0 || sl2 + 9 != after_t.len { return false; }
    let t_seg = after_t[..sl2];
    if find(t_seg, "/") >= 0 { return false; }

    // Check cached topic first (zero copy)
    let sid = stream_ctx::id_from_str(s_seg);
    let tid = stream_ctx::id_from_str(t_seg);
    var s_num: u32 = 0; var t_num: u32 = 0; var pcnt: u32 = 0; var smb: u64 = 0; var mts: u64 = 0;
    if hot_engine::find_topic_cache_slot(db, sid, tid, s_num, t_num, pcnt, smb, mts) < 0 {
        return false;
    }

    // Check Bearer JWT directly in cache (zero 6 KB UserAggregate copy!)
    var bearer: u8[>..] = [];
    if !extract_bearer_token(req, bearer) { return false; }
    let perm_rc = hot_engine::check_jwt_cache_msg_perm(db, bearer[..], now_sec, is_send, s_num, t_num);
    if perm_rc == 0 { return false; } // cache miss -> run full auth + populate cache
    if perm_rc < 0 {
        resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, if is_send { "send_messages required" } else { "poll_messages required" });
        return true;
    }
    if is_send {
        let rerr = cluster_ctx::can_accept_write(local_node_role(db, ctx.cluster), false);
        if kboot_ddd::is_err(rerr) { resp_iggy_err(resp, rerr); return true; }
    }

    let query = req.query[..];
    if is_poll {
        // Reject HTTP-forbidden params cleanly, fall through for complex strategies
        if find(query, "auto_commit=") >= 0 || find(query, "consumer_kind=consumer_group") >= 0 {
            return false;
        }
        var has_pid = false; var pid: u32 = 0;
        var skind: u8 = message_ctx::POLL_OFFSET; var sval: u64 = 0; var cnt: u32 = 10;
        var val: u8[>..] = [];
        if query_param(query, "partition_id", val) && val.len > 0 {
            let n, ok = parse_int(val[..], 10);
            if ok && n >= 0 { has_pid = true; pid = n as! u32; }
        }
        if query_param(query, "kind", val) {
            if val[..] == "offset" { skind = message_ctx::POLL_OFFSET; }
            else if val[..] == "first" { skind = message_ctx::POLL_FIRST; }
            else if val[..] == "last" { skind = message_ctx::POLL_LAST; }
            else { return false; }
        }
        if query_param(query, "value", val) {
            let n, ok = parse_int(val[..], 10);
            if ok && n >= 0 { sval = n as! u64; }
        }
        if query_param(query, "count", val) {
            let n, ok = parse_int(val[..], 10);
            if ok && n > 0 { cnt = n as! u32; }
        }
        let eff_pid = if has_pid { pid } else { 0 };
        if eff_pid >= pcnt { return false; }
        var cur_off: u64 = 0; var has_msgs = false; var inc: u64 = 0; var ogen: u64 = 0;
        if !hot_engine::get_live_partition_head(db, s_num, t_num, eff_pid, cur_off, has_msgs, inc, ogen) || !has_msgs {
            return false;
        }
        let strat = message_ctx::PollingStrategy { kind: skind, value: sval };
        let start_off, has_any = message_ctx::resolve_poll_start_offset(strat, has_msgs, cur_off, false, 0, cnt);
        if !has_any { return false; }
        var m_view: u32 = 0; var m_op: u64 = 0; var m_cm: u64 = 0;
        schema::read_meta_view_op(db, m_view, m_op, m_cm);
        resp.body.clear();
        if hot_engine::try_poll_hot_http_json(db, s_num, t_num, eff_pid, start_off, cnt, m_op, ctx.enc, resp.body) == 1 {
            resp.status = 200;
            resp.content_type = "application/json";
            return true;
        }
        return false;
    }

    // Fast HTTP POST /streams/{s}/topics/{t}/messages
    var ack_none = false;
    if query.len > 0 {
        var ack_q: u8[>..] = [];
        ack_none = query_param(query, "ack", ack_q) && ack_q[..] == "none";
    }
    var part = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_BALANCED, .. };
    var mlist = message_ctx::MessageList { .. };
    var prod_id: u64 = 0; var prod_ep: u16 = 0; var prod_seq: u32 = 0; var pflags: u8 = 0;

    var r = json::reader(req.body[..]); var sc: u8[>..] = [];
    json::each_member(r) { k =>
        if k == "partitioning" {
            var pkind: u8[..31] = ""; var pval_s: u8[..255] = "";
            json::each_member(r) { pk =>
                if pk == "kind" { pkind = kboot_ddd::clip(json::read_string(r, sc), 31); }
                else if pk == "value" { pval_s = kboot_ddd::clip(json::read_string(r, sc), 255); }
                else { json::skip(r); }
            }
            if pkind[..] == "partition_id" {
                part.kind = stream_ctx::PART_KIND_PARTITION_ID;
                var dec_p: u8[>..] = [];
                if base64::decode(dec_p, pval_s[..]) && dec_p.len >= 4 {
                    part.partition_id = (dec_p[0] as u32) | ((dec_p[1] as u32) << 8) | ((dec_p[2] as u32) << 16) | ((dec_p[3] as u32) << 24);
                } else {
                    let n, ok = parse_int(pval_s[..], 10);
                    if ok && n >= 0 { part.partition_id = n as! u32; }
                }
            } else if pkind[..] == "messages_key" {
                part.kind = stream_ctx::PART_KIND_MESSAGES_KEY;
                var dec_k: u8[>..] = [];
                if base64::decode(dec_k, pval_s[..]) && dec_k.len > 0 {
                    part.key = kboot_ddd::clip(dec_k[..], 255);
                } else {
                    part.key = kboot_ddd::clip(pval_s[..], 255);
                }
            }
        } else if k == "producer_id" {
            prod_id = json::read_int(r) as! u64;
            pflags |= message_ctx::BATCH_FLAG_PRODUCER;
        } else if k == "epoch" {
            prod_ep = json::read_int(r) as! u16;
        } else if k == "base_sequence" {
            prod_seq = json::read_int(r) as! u32;
        } else if k == "messages" {
            var pl_raw: u8[>..] = [];
            json::each_element(r) {
                var mid_lo: u64 = 0;
                pl_raw.clear();
                json::each_member(r) { mk =>
                    if mk == "id" { mid_lo = json::read_int(r) as! u64; }
                    else if mk == "header" {
                        json::each_member(r) { hk =>
                            if hk == "id" { mid_lo = json::read_int(r) as! u64; }
                            else { json::skip(r); }
                        }
                    } else if mk == "payload" {
                        let b64_s = json::read_string(r, sc);
                        if !base64::decode(pl_raw, b64_s) {
                            pl_raw.clear();
                            pl_raw.append(b64_s);
                        }
                    } else { json::skip(r); }
                }
                message_ctx::msg_list_push(mlist, 0, now_us, now_us, 0, mid_lo, 0, pl_raw[..], "");
            }
        } else { json::skip(r); }
    }
    if (pflags & message_ctx::BATCH_FLAG_PRODUCER) != 0 && prod_id > 0 {
        // Idempotent producer uses standard messaging_service path
        let corr = kboot_ddd::CorrelationContext { .. };
        var sr = messaging_service::SendResult { .. };
        let serr = messaging_service::cmd_send_messages(db, ctx.data_dir[..], ctx.enc, sid, tid, part,
            prod_id, prod_ep, prod_seq, pflags, mlist, !ack_none, now_us, corr, sr);
        if kboot_ddd::is_err(serr) { resp_iggy_err(resp, serr); return true; }
        kboot_http::resp_set_header(resp, "Iggy-Durability", if ack_none { "none" } else { "replicated" });
        if ack_none { kboot_http::resp_empty(resp, 202); return true; }
        resp.body.clear();
        format(resp.body, "{\"partition_id\":", sr.partition_id, ",\"base_offset\":", sr.base_offset,
               ",\"timestamp\":", sr.timestamp, ",\"count\":", sr.count, "}");
        resp.status = 201; resp.content_type = "application/json";
        return true;
    }
    if mlist.metas.len == 0 {
        resp_code_err(resp, identity_ctx::ERR_INVALID_MESSAGES_COUNT, "messages list cannot be empty");
        return true;
    }
    if ctx.max_batch_bytes > 0 && (req.body.len as u64) > ctx.max_batch_bytes {
        resp_code_err(resp, identity_ctx::ERR_TOO_BIG_MESSAGE_PAYLOAD, "batch exceeds configured max_batch_bytes");
        return true;
    }
    var rr_val: u64 = 0;
    if part.kind == stream_ctx::PART_KIND_BALANCED {
        rr_val = messaging_service::resolve_rr_counter(db, s_num, t_num);
    }
    let pid, perr = stream_ctx::select_partition(part, pcnt, rr_val);
    if kboot_ddd::is_err(perr) { resp_iggy_err(resp, perr); return true; }
    let slot = hot_engine::load_or_get_partition_ids(db, ctx.data_dir[..], s_num, t_num, pid, smb, mts);
    if slot < 0 {
        resp_code_err(resp, identity_ctx::ERR_PARTITION_NOT_FOUND, "partition not found");
        return true;
    }
    let base_offset = hot_engine::slot_next_base_offset(slot);
    let msg_cnt: u32 = mlist.metas.len as! u32;
    var batch_bytes: u8[>..] = [];
    let berr = message_ctx::build_canonical_batch(pid, base_offset, now_us, 0, 0, 0, 0, mlist, batch_bytes);
    if kboot_ddd::is_err(berr) { resp_iggy_err(resp, berr); return true; }
    var written: u64 = 0;
    let aerr = hot_engine::append_placed_batch(db, ctx.data_dir[..], slot, base_offset, msg_cnt, now_us, batch_bytes[..], ctx.enc, written);
    if kboot_ddd::is_err(aerr) { resp_iggy_err(resp, aerr); return true; }
    messaging_service::bump_partition_notify();

    kboot_http::resp_set_header(resp, "Iggy-Durability", if ack_none { "none" } else { "replicated" });
    if ack_none {
        kboot_http::resp_empty(resp, 202);
    } else {
        resp.body.clear();
        format(resp.body, "{\"partition_id\":", pid, ",\"base_offset\":", base_offset,
               ",\"timestamp\":", now_us, ",\"count\":", msg_cnt, "}");
        resp.status = 201;
        resp.content_type = "application/json";
    }
    return true;
}

fn dispatch(ctx: const ServerCtx&, db: const kboot_orm::Db&,
            req: const kboot_http::RequestSync&, resp: kboot_http::ResponseSync&) {
    kboot_http::resp_reset(resp);
    let method = req.method[..];
    let path = req.path[..];
    let query = req.query[..];
    let now_ms: i64 = kboot_ddd::now_ms();
    let now_us: u64 = (now_ms as! u64) * 1000;
    let now_sec: i64 = kboot_ddd::now_sec();
    hot_engine::inc_requests();

    if method == "OPTIONS" {
        kboot_http::resp_empty(resp, 204);
        return;
    }

    // Unauthenticated /ping
    if method == "GET" && (path == "/ping" || path == "/") {
        kboot_http::resp_bytes(resp, 200, "text/plain", "pong");
        return;
    }

    // Backpressure / rate-limit enforcement (never blocks /ping or /metrics probes)
    if path != "/metrics" && !hot_engine::check_rate_limit(now_ms) {
        kboot_http::resp_set_header(resp, "Retry-After", "1");
        resp_code_err(resp, identity_ctx::ERR_RATE_LIMITED, "rate limit exceeded");
        return;
    }

    // Attach Iggy-View header to every non-/ping response
    var view: u32 = 0; var mop: u64 = 0; var mcm: u64 = 0;
    schema::read_meta_view_op(db, view, mop, mcm);
    var view_s: u8[>..] = []; format(view_s, view);
    kboot_http::resp_set_header(resp, "Iggy-View", view_s[..]);

    if ctx.jwt_secret.len == 0 {
        resp_code_err(resp, identity_ctx::ERR_ERROR, "JWT signing key is unavailable");
        return;
    }

    // Unauthenticated auth endpoints: /users/login, /users/refresh-token, /personal-access-tokens/login
    if method == "POST" && path == "/users/login" {
        var uname: u8[>..] = []; var pw: u8[>..] = [];
        var r = json::reader(req.body[..]); var sc: u8[>..] = [];
        json::each_member(r) { k =>
            if k == "username" { uname.append(json::read_string(r, sc)); }
            else if k == "password" { pw.append(json::read_string(r, sc)); }
            else { json::skip(r); }
        }
        var u = identity_ctx::UserAggregate { .. };
        var tok: u8[>..] = []; var exp: u64 = 0;
        let err = identity_service::cmd_login_user(db, uname[..], pw[..], ctx.jwt_secret[..], now_sec, u, tok, exp);
        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
        var j: u8[>..] = [];
        format(j, "{\"user_id\":", u.user_id, ",\"access_token\":{\"token\":");
        json::format_string(j, tok[..]);
        format(j, ",\"expiry\":", exp, "}}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "POST" && path == "/users/refresh-token" {
        var old_tok: u8[>..] = [];
        var r = json::reader(req.body[..]); var sc: u8[>..] = [];
        json::each_member(r) { k =>
            if k == "token" { old_tok.append(json::read_string(r, sc)); }
            else { json::skip(r); }
        }
        var u = identity_ctx::UserAggregate { .. };
        var tok: u8[>..] = []; var exp: u64 = 0;
        let err = identity_service::cmd_refresh_jwt(db, old_tok[..], ctx.jwt_secret[..], now_sec, u, tok, exp);
        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
        var j: u8[>..] = [];
        format(j, "{\"user_id\":", u.user_id, ",\"access_token\":{\"token\":");
        json::format_string(j, tok[..]);
        format(j, ",\"expiry\":", exp, "}}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "POST" && path == "/personal-access-tokens/login" {
        var pat: u8[>..] = [];
        var r = json::reader(req.body[..]); var sc: u8[>..] = [];
        json::each_member(r) { k =>
            if k == "token" { pat.append(json::read_string(r, sc)); }
            else { json::skip(r); }
        }
        var u = identity_ctx::UserAggregate { .. };
        var tok: u8[>..] = []; var exp: u64 = 0;
        let err = identity_service::cmd_login_with_pat(db, pat[..], ctx.jwt_secret[..], now_us, u, tok, exp);
        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
        var j: u8[>..] = [];
        format(j, "{\"user_id\":", u.user_id, ",\"access_token\":{\"token\":");
        json::format_string(j, tok[..]);
        format(j, ",\"expiry\":", exp, "}}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }

    // Fast data-plane path for POST/GET /streams/{s}/topics/{t}/messages (zero 6KB actor copy!)
    if try_dispatch_http_messages_fast(ctx, db, req, resp, now_us, now_sec) {
        resp.handled = true;
        return;
    }

    // All remaining endpoints require valid Bearer JWT
    var bearer: u8[>..] = [];
    if !extract_bearer_token(req, bearer) {
        resp_code_err(resp, identity_ctx::ERR_JWT_MISSING, "missing Authorization Bearer token");
        return;
    }
    var actor = identity_ctx::UserAggregate { .. };
    let aerr = identity_service::qry_authenticate_jwt(db, bearer[..], ctx.jwt_secret[..], now_sec, actor);
    if kboot_ddd::is_err(aerr) { resp_iggy_err(resp, aerr); return; }

    // Avoid getentropy() UUID syscall on hot message data-plane paths
    let is_hot_msg_path = ends_with(path, "/messages");
    let corr = if is_hot_msg_path {
        kboot_ddd::CorrelationContext { .. }
    } else {
        kboot_ddd::correlation_new("http", actor.username[..], path)
    };

    // Follower write fencing: reject direct mutating HTTP calls when this node is not the current Primary.
    let is_mutating_http = (method == "POST" || method == "PUT" || method == "DELETE") &&
        path != "/users/logout" && path != "/snapshot" && path != "/cluster/promote";
    if is_mutating_http {
        let rerr = cluster_ctx::can_accept_write(local_node_role(db, ctx.cluster), false);
        if kboot_ddd::is_err(rerr) { resp_iggy_err(resp, rerr); return; }
    }

    // Logout
    if method == "DELETE" && path == "/users/logout" {
        let lerr = identity_service::cmd_logout_jwt(db, bearer[..], ctx.jwt_secret[..], now_sec);
        if kboot_ddd::is_err(lerr) { resp_iggy_err(resp, lerr); return; }
        kboot_http::resp_empty(resp, 204);
        return;
    }

    // System & Observability routes
    if method == "GET" && path == "/metrics" {
        var st = system_service::SystemStats { .. };
        system_service::qry_stats(db, ctx.start_time_us, now_us, st);
        var prom: u8[>..] = [];
        system_service::format_prometheus_metrics(st, prom);
        kboot_http::resp_bytes(resp, 200, "text/plain; version=0.0.4", prom[..]);
        return;
    }
    if method == "GET" && path == "/stats" {
        if !identity_ctx::can_read_servers(actor.user_id, actor.permissions) {
            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_servers permission required"); return;
        }
        var st = system_service::SystemStats { .. };
        system_service::qry_stats(db, ctx.start_time_us, now_us, st);
        var j: u8[>..] = [];
        format(j, "{\"process_id\":", st.process_id, ",\"cpu_usage\":0.0,\"total_cpu_usage\":0.0,",
               "\"memory_usage\":0,\"total_memory\":0,\"available_memory\":0,",
               "\"run_time\":", st.run_time_us, ",\"start_time\":", st.start_time_us,
               ",\"read_bytes\":0,\"written_bytes\":", st.messages_size_bytes,
               ",\"messages_size_bytes\":", st.messages_size_bytes,
               ",\"streams_count\":", st.streams_count, ",\"topics_count\":", st.topics_count,
               ",\"partitions_count\":", st.partitions_count, ",\"segments_count\":", st.segments_count,
               ",\"messages_count\":", st.messages_count, ",\"clients_count\":", st.clients_count,
               ",\"consumer_groups_count\":", st.consumer_groups_count,
               ",\"hostname\":\"kmq\",\"os_name\":\"kmq-pure-k\",\"os_version\":\"0.12.5\",\"kernel_version\":\"k-0.4.1\",\"iggy_server_version\":\"0.12.5-kmq\",\"iggy_server_semver\":12005}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "GET" && path == "/cluster/metadata" {
        var cid = cluster_ctx::ClusterIdentity { .. };
        system_service::qry_cluster_identity(db, cid);
        var nodes: cluster_ctx::ClusterNodeEntity[>..] = [];
        system_service::qry_list_cluster_nodes(db, nodes);
        var j: u8[>..] = [];
        j.append("{\"name\":"); json::format_string(j, cid.cluster_name[..]);
        j.append(",\"nodes\":[");
        for i in nodes.len {
            if i > 0 { j.push(','); }
            let n = nodes[i];
            j.append("{\"name\":"); json::format_string(j, n.name[..]);
            j.append(",\"ip\":"); json::format_string(j, n.ip[..]);
            format(j, ",\"endpoints\":{\"tcp\":", n.tcp_port, ",\"quic\":", n.quic_port,
                   ",\"http\":", n.http_port, ",\"websocket\":", n.ws_port,
                   "},\"role\":\"", if n.role == 0 { "leader" } else { "follower" },
                   "\",\"status\":\"healthy\"}");
        }
        j.append("]}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "GET" && path == "/cluster/identity" {
        var cid = cluster_ctx::ClusterIdentity { .. };
        system_service::qry_cluster_identity(db, cid);
        var j: u8[>..] = [];
        j.append("{\"cluster_name\":"); json::format_string(j, cid.cluster_name[..]);
        j.append(",\"protocol_version\":\"0.12.5\"}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "GET" && path == "/cluster/members" {
        var vsr = cluster_ctx::VsrMetadataState { .. };
        system_service::qry_local_vsr_state(db, vsr);
        var nodes: cluster_ctx::ClusterNodeEntity[>..] = [];
        system_service::qry_list_cluster_nodes(db, nodes);
        var arr: u8[>..] = []; arr.push('[');
        for i in nodes.len {
            if i > 0 { arr.push(','); }
            let n = nodes[i];
            format(arr, "{\"node_id\":", n.node_id, ",\"name\":"); json::format_string(arr, n.name[..]);
            arr.append(",\"ip\":"); json::format_string(arr, n.ip[..]);
            format(arr, ",\"tcp_port\":", n.tcp_port, ",\"view\":", vsr.view, ",\"role\":\"",
                   if n.role == cluster_ctx::NODE_ROLE_LEADER { "leader" } else { "follower" },
                   "\",\"status\":\"healthy\"}");
        }
        arr.push(']');
        let pq = parse_page_query(query);
        var out: u8[>..] = [];
        wrap_list_reply(pq, arr[..], "", out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if method == "POST" && path == "/cluster/promote" {
        if !identity_ctx::can_manage_servers(actor.user_id, actor.permissions) {
            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_servers required"); return;
        }
        var new_view: u32 = 0;
        let perr = system_service::cmd_promote_local_node(db, ctx.cluster.node_id, now_us, new_view);
        if kboot_ddd::is_err(perr) { resp_iggy_err(resp, perr); return; }
        var j: u8[>..] = [];
        format(j, "{\"node_id\":", ctx.cluster.node_id, ",\"role\":\"leader\",\"view\":", new_view, "}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "GET" && path == "/cluster/operations" {
        var ops: cluster_ctx::ClusterOperationEntity[>..] = [];
        system_service::qry_list_cluster_ops(db, ops);
        var j: u8[>..] = []; j.push('[');
        for i in ops.len {
            if i > 0 { j.push(','); }
            format(j, "{\"op_id\":", ops[i].op_id, ",\"request_id\":"); json::format_string(j, ops[i].request_id[..]);
            j.append(",\"action\":"); json::format_string(j, ops[i].action[..]);
            j.append(",\"state\":"); json::format_string(j, ops[i].state[..]);
            j.append(",\"detail\":"); json::format_string(j, ops[i].detail[..]);
            format(j, ",\"created_at\":", ops[i].created_at_us, "}");
        }
        j.push(']');
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "GET" && path == "/options" {
        kboot_http::resp_json(resp, 200, "[{\"resource_kind\":\"topic\",\"key\":\"durability\",\"value_kind\":\"string\",\"critical\":false},{\"resource_kind\":\"topic\",\"key\":\"segment_size\",\"value_kind\":\"uint64\",\"critical\":false}]");
        return;
    }
    if method == "GET" && path == "/metadata/changes" {
        var after_op: u64 = 0; var lim: u32 = 100; var val: u8[>..] = [];
        if query_param(query, "after", val) {
            let n, ok = parse_int(val[..], 10);
            if ok && n > 0 { after_op = n as! u64; }
        }
        if query_param(query, "limit", val) {
            let n, ok = parse_int(val[..], 10);
            if ok && n > 0 { lim = n as! u32; }
        }
        var chgs: cluster_ctx::MetadataChangeRecord[>..] = [];
        system_service::qry_metadata_changes(db, after_op, lim, chgs);
        var j: u8[>..] = [];
        j.append("{\"status\":\"ok\",\"items\":[");
        for i in chgs.len {
            if i > 0 { j.push(','); }
            let c = chgs[i];
            format(j, "{\"op\":", c.op, ",\"timestamp\":", c.timestamp_us, ",\"kind\":");
            json::format_string(j, c.kind[..]);
            format(j, ",\"resource_id\":", c.resource_id, ",\"summary\":");
            json::format_string(j, c.summary[..]);
            j.push('}');
        }
        j.append("]}");
        kboot_http::resp_json(resp, 200, j[..]);
        return;
    }
    if method == "POST" && path == "/snapshot" {
        if !identity_ctx::can_manage_servers(actor.user_id, actor.permissions) {
            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_servers permission required"); return;
        }
        if !hot_engine::flush_all(db) {
            resp_code_err(resp, identity_ctx::ERR_SNAPSHOT_FILE_ERROR, "checkpoint failed"); return;
        }
        var snap: u8[>..] = [];
        let serr = segment_store::create_snapshot_bytes(ctx.db_path[..], snap);
        if kboot_ddd::is_err(serr) { resp_iggy_err(resp, serr); return; }
        kboot_http::resp_bytes(resp, 200, "application/octet-stream", snap[..]);
        return;
    }

    // Parse path segments for resource routing
    var segs: u8[..255][8] = [""; 8];
    let nseg = split_path_segs(path, segs);
    if nseg == 0 { resp_code_err(resp, identity_ctx::ERR_INVALID_COMMAND, "not found"); return; }

    let s0 = segs[0][..];

    // --- Clients ---
    if s0 == "clients" {
        if !identity_ctx::can_read_servers(actor.user_id, actor.permissions) {
            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_servers required"); return;
        }
        if nseg == 1 && method == "GET" {
            var cls: cluster_ctx::ClientSessionEntity[>..] = [];
            let _ = system_service::qry_list_clients(db, cls);
            var j: u8[>..] = []; j.push('[');
            for i in cls.len {
                if i > 0 { j.push(','); }
                let c = cls[i];
                format(j, "{\"client_id\":", c.client_id, ",\"user_id\":", c.user_id, ",\"address\":");
                json::format_string(j, c.address[..]);
                format(j, ",\"transport\":\"", if c.transport == cluster_ctx::TRANSPORT_WS { "WS" } else { "TCP" }, "\",\"consumer_groups_count\":0}");
            }
            j.push(']');
            kboot_http::resp_json(resp, 200, j[..]);
            return;
        }
        if nseg == 2 && method == "GET" {
            let cid_i, cok = parse_int(segs[1][..], 10);
            if !cok || cid_i < 0 { resp_code_err(resp, identity_ctx::ERR_INVALID_CLIENT_ID, "invalid client id"); return; }
            var c = cluster_ctx::ClientSessionEntity { .. };
            let found, _ = system_service::qry_get_client(db, cid_i as! u32, c);
            if !found { resp_code_err(resp, identity_ctx::ERR_CLIENT_NOT_FOUND, "client not found"); return; }
            var j: u8[>..] = [];
            format(j, "{\"client_id\":", c.client_id, ",\"user_id\":", c.user_id, ",\"address\":");
            json::format_string(j, c.address[..]);
            j.append(",\"transport\":\"TCP\",\"consumer_groups_count\":0,\"consumer_groups\":[]}");
            kboot_http::resp_json(resp, 200, j[..]);
            return;
        }
    }

    // --- Personal Access Tokens ---
    if s0 == "personal-access-tokens" {
        if nseg == 1 && method == "GET" {
            var pats: identity_ctx::PersonalAccessTokenEntity[>..] = [];
            let _ = identity_service::qry_list_pats(db, actor.user_id, pats);
            var j: u8[>..] = []; j.push('[');
            for i in pats.len {
                if i > 0 { j.push(','); }
                j.append("{\"name\":"); json::format_string(j, pats[i].name[..]);
                if pats[i].expiry_at_us > 0 {
                    format(j, ",\"expiry_at\":", pats[i].expiry_at_us, "}");
                } else {
                    j.append(",\"expiry_at\":null}");
                }
            }
            j.push(']');
            kboot_http::resp_json(resp, 200, j[..]);
            return;
        }
        if nseg == 1 && method == "POST" {
            var nm: u8[>..] = []; var exp_us: u64 = 0;
            var r = json::reader(req.body[..]); var sc: u8[>..] = [];
            json::each_member(r) { k =>
                if k == "name" { nm.append(json::read_string(r, sc)); }
                else if k == "expiry" {
                    if json::peek(r) == 'n' { json::skip(r); }
                    else { let v = json::read_int(r); if v > 0 { exp_us = v as! u64; } }
                } else { json::skip(r); }
            }
            var raw_tok: u8[>..] = [];
            let err = identity_service::cmd_create_pat(db, actor.user_id, nm[..], exp_us, now_us, corr, raw_tok);
            if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
            var j: u8[>..] = [];
            j.append("{\"token\":"); json::format_string(j, raw_tok[..]); j.push('}');
            kboot_http::resp_json(resp, 201, j[..]);
            return;
        }
        if nseg == 2 && method == "DELETE" {
            let err = identity_service::cmd_delete_pat(db, actor.user_id, segs[1][..], now_us, corr);
            if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
            kboot_http::resp_empty(resp, 204);
            return;
        }
    }

    // --- Users ---
    if s0 == "users" {
        if nseg == 1 && method == "GET" {
            if !identity_ctx::can_read_users(actor.user_id, actor.permissions) {
                resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_users required"); return;
            }
            let pq = parse_page_query(query);
            var us: identity_ctx::UserAggregate[>..] = []; var nc: u8[>..] = [];
            let err = identity_service::qry_list_users(db, pq, us, nc);
            if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
            var arr: u8[>..] = []; arr.push('[');
            for i in us.len {
                if i > 0 { arr.push(','); }
                fmt_user_json(us[i], false, arr);
            }
            arr.push(']');
            var out: u8[>..] = [];
            wrap_list_reply(pq, arr[..], nc[..], out);
            kboot_http::resp_json(resp, 200, out[..]);
            return;
        }
        if nseg == 1 && method == "POST" {
            if !identity_ctx::can_manage_users(actor.user_id, actor.permissions) {
                resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_users required"); return;
            }
            var uname: u8[>..] = []; var pw: u8[>..] = [];
            var st: u8 = identity_ctx::USER_STATUS_ACTIVE;
            var perms = identity_ctx::Permissions { .. };
            var r = json::reader(req.body[..]); var sc: u8[>..] = [];
            json::each_member(r) { k =>
                if k == "username" { uname.append(json::read_string(r, sc)); }
                else if k == "password" { pw.append(json::read_string(r, sc)); }
                else if k == "status" {
                    let s = json::read_string(r, sc);
                    if s == "inactive" { st = identity_ctx::USER_STATUS_INACTIVE; }
                } else if k == "permissions" {
                    parse_permissions_json(r, perms);
                } else { json::skip(r); }
            }
            var created = identity_ctx::UserAggregate { .. };
            let err = identity_service::cmd_create_user(db, uname[..], pw[..], st, perms, "{}", now_us, corr, created);
            if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
            var j: u8[>..] = [];
            fmt_user_json(created, true, j);
            kboot_http::resp_json(resp, 201, j[..]);
            return;
        }
        if nseg == 2 {
            let uid_id = stream_ctx::id_from_str(segs[1][..]);
            if method == "GET" {
                if !identity_ctx::can_read_users(actor.user_id, actor.permissions) {
                    resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_users required"); return;
                }
                var u = identity_ctx::UserAggregate { .. };
                let err = identity_service::qry_get_user(db, uid_id, u);
                if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                var j: u8[>..] = [];
                fmt_user_json(u, true, j);
                kboot_http::resp_json(resp, 200, j[..]);
                return;
            }
            if method == "PUT" {
                if !identity_ctx::can_manage_users(actor.user_id, actor.permissions) {
                    resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_users required"); return;
                }
                var new_nm: u8[>..] = []; var has_nm = false;
                var new_st: u8 = identity_ctx::USER_STATUS_ACTIVE; var has_st = false;
                var r = json::reader(req.body[..]); var sc: u8[>..] = [];
                json::each_member(r) { k =>
                    if k == "username" { new_nm.append(json::read_string(r, sc)); has_nm = true; }
                    else if k == "status" {
                        let s = json::read_string(r, sc);
                        new_st = if s == "inactive" { identity_ctx::USER_STATUS_INACTIVE } else { identity_ctx::USER_STATUS_ACTIVE };
                        has_st = true;
                    } else { json::skip(r); }
                }
                let err = identity_service::cmd_update_user(db, uid_id, new_nm[..], has_nm, new_st, has_st, "{}", false, now_us, corr);
                if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                kboot_http::resp_empty(resp, 204);
                return;
            }
            if method == "DELETE" {
                if !identity_ctx::can_manage_users(actor.user_id, actor.permissions) {
                    resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_users required"); return;
                }
                let err = identity_service::cmd_delete_user(db, uid_id, now_us, corr);
                if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                kboot_http::resp_empty(resp, 204);
                return;
            }
        }
        if nseg == 3 && method == "PUT" {
            let uid_id = stream_ctx::id_from_str(segs[1][..]);
            if segs[2][..] == "permissions" {
                if !identity_ctx::can_manage_users(actor.user_id, actor.permissions) {
                    resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_users required"); return;
                }
                var perms = identity_ctx::Permissions { .. };
                var r = json::reader(req.body[..]);
                json::each_member(r) { k =>
                    if k == "permissions" { parse_permissions_json(r, perms); }
                    else { json::skip(r); }
                }
                let err = identity_service::cmd_update_permissions(db, uid_id, perms, now_us, corr);
                if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                kboot_http::resp_empty(resp, 204);
                return;
            }
            if segs[2][..] == "password" {
                var cur_pw: u8[>..] = []; var new_pw: u8[>..] = [];
                var r = json::reader(req.body[..]); var sc: u8[>..] = [];
                json::each_member(r) { k =>
                    if k == "current_password" { cur_pw.append(json::read_string(r, sc)); }
                    else if k == "new_password" { new_pw.append(json::read_string(r, sc)); }
                    else { json::skip(r); }
                }
                let is_adm = identity_ctx::can_manage_users(actor.user_id, actor.permissions);
                let err = identity_service::cmd_change_password(db, uid_id, cur_pw[..], new_pw[..], is_adm, now_us, corr);
                if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                kboot_http::resp_empty(resp, 204);
                return;
            }
        }
    }

    // --- Streams, Topics, Partitions, Segments, Messages, Offsets, Consumer Groups ---
    if s0 == "streams" {
        if nseg == 1 && method == "GET" {
            if !identity_ctx::can_read_streams(actor.user_id, actor.permissions) {
                resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_streams required"); return;
            }
            let pq = parse_page_query(query);
            var list: stream_ctx::StreamAggregate[>..] = []; var nc: u8[>..] = [];
            let err = topology_service::qry_list_streams(db, pq, list, nc);
            if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
            var arr: u8[>..] = []; arr.push('[');
            for i in list.len {
                if i > 0 { arr.push(','); }
                fmt_stream_json(list[i], arr);
            }
            arr.push(']');
            var out: u8[>..] = [];
            wrap_list_reply(pq, arr[..], nc[..], out);
            kboot_http::resp_json(resp, 200, out[..]);
            return;
        }
        if nseg == 1 && method == "POST" {
            if !identity_ctx::can_manage_streams(actor.user_id, actor.permissions) {
                resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_streams required"); return;
            }
            var nm: u8[>..] = [];
            var r = json::reader(req.body[..]); var sc: u8[>..] = [];
            json::each_member(r) { k =>
                if k == "name" { nm.append(json::read_string(r, sc)); }
                else { json::skip(r); }
            }
            var s = stream_ctx::StreamAggregate { .. };
            let err = topology_service::cmd_create_stream(db, nm[..], "{}", now_us, corr, s);
            if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
            if ctx.cluster.peer_count > 0 {
                var rbody: u8[>..] = [];
                wire_ctx::write_wire_name(rbody, nm[..]);
                let qerr = replicate_http_cmd(ctx, db, wire_ctx::CMD_CREATE_STREAM, rbody[..]);
                if kboot_ddd::is_err(qerr) { resp_iggy_err(resp, qerr); return; }
            }
            var j: u8[>..] = [];
            fmt_stream_details_json(db, s, j);
            kboot_http::resp_json(resp, 201, j[..]);
            return;
        }
        let sid = stream_ctx::id_from_str(segs[1][..]);
        if nseg == 2 {
            var s = stream_ctx::StreamAggregate { .. };
            let serr = topology_service::qry_get_stream(db, sid, s);
            if kboot_ddd::is_err(serr) { resp_iggy_err(resp, serr); return; }
            if method == "GET" {
                if !identity_ctx::can_read_stream(actor.user_id, actor.permissions, s.stream_id) {
                    resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_stream required"); return;
                }
                var j: u8[>..] = [];
                fmt_stream_details_json(db, s, j);
                kboot_http::resp_json(resp, 200, j[..]);
                return;
            }
            if method == "PUT" {
                if !identity_ctx::can_manage_stream(actor.user_id, actor.permissions, s.stream_id) {
                    resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_stream required"); return;
                }
                var new_nm: u8[>..] = []; var has_nm = false;
                var r = json::reader(req.body[..]); var sc: u8[>..] = [];
                json::each_member(r) { k =>
                    if k == "name" { new_nm.append(json::read_string(r, sc)); has_nm = true; }
                    else { json::skip(r); }
                }
                let err = topology_service::cmd_update_stream(db, sid, new_nm[..], has_nm, "{}", false, now_us, corr);
                if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                kboot_http::resp_empty(resp, 204);
                return;
            }
            if method == "DELETE" {
                if !identity_ctx::can_manage_stream(actor.user_id, actor.permissions, s.stream_id) {
                    resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_stream required"); return;
                }
                let err = topology_service::cmd_delete_stream(db, ctx.data_dir[..], sid, now_us, corr);
                if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                if ctx.cluster.peer_count > 0 {
                    var rbody: u8[>..] = [];
                    wire_ctx::write_wire_identifier(rbody, sid);
                    let qerr = replicate_http_cmd(ctx, db, wire_ctx::CMD_DELETE_STREAM, rbody[..]);
                    if kboot_ddd::is_err(qerr) { resp_iggy_err(resp, qerr); return; }
                }
                kboot_http::resp_empty(resp, 204);
                return;
            }
        }
        // /streams/{s}/topics...
        if nseg >= 3 && segs[2][..] == "topics" {
            var s = stream_ctx::StreamAggregate { .. };
            let serr = topology_service::qry_get_stream(db, sid, s);
            if kboot_ddd::is_err(serr) { resp_iggy_err(resp, serr); return; }
            if nseg == 3 && method == "GET" {
                if !identity_ctx::can_read_stream(actor.user_id, actor.permissions, s.stream_id) {
                    resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_topics required"); return;
                }
                let pq = parse_page_query(query);
                var list: stream_ctx::TopicAggregate[>..] = []; var nc: u8[>..] = [];
                let err = topology_service::qry_list_topics(db, sid, pq, list, nc);
                if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                var arr: u8[>..] = []; arr.push('[');
                for i in list.len {
                    if i > 0 { arr.push(','); }
                    fmt_topic_json(list[i], arr);
                }
                arr.push(']');
                var out: u8[>..] = [];
                wrap_list_reply(pq, arr[..], nc[..], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return;
            }
            if nseg == 3 && method == "POST" {
                if !identity_ctx::can_manage_topics(actor.user_id, actor.permissions, s.stream_id) {
                    resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_topics required"); return;
                }
                var nm: u8[>..] = []; var pcnt: u32 = 1; var comp: u8 = stream_ctx::COMP_NONE;
                var rf: u8 = 1; var mexp: u64 = 0; var mts: u64 = 0; var smb: u64 = 0;
                var r = json::reader(req.body[..]); var sc: u8[>..] = [];
                json::each_member(r) { k =>
                    if k == "name" { nm.append(json::read_string(r, sc)); }
                    else if k == "partitions_count" { pcnt = json::read_int(r) as! u32; }
                    else if k == "compression_algorithm" {
                        if json::peek(r) == '"' {
                            let cv = json::read_string(r, sc);
                            comp = if cv == "gzip" { stream_ctx::COMP_GZIP } else { stream_ctx::COMP_NONE };
                        } else { comp = json::read_int(r) as! u8; }
                    } else if k == "replication_factor" {
                        if json::peek(r) == 'n' { json::skip(r); } else { rf = json::read_int(r) as! u8; }
                    } else if k == "message_expiry" {
                        if json::peek(r) == 'n' || json::peek(r) == '"' { json::skip(r); }
                        else { let v = json::read_int(r); if v > 0 { mexp = v as! u64; } }
                    } else if k == "max_topic_size" {
                        if json::peek(r) == 'n' || json::peek(r) == '"' { json::skip(r); }
                        else { let v = json::read_int(r); if v > 0 { mts = v as! u64; } }
                    } else if k == "segment_size" {
                        let v = json::read_int(r); if v > 0 { smb = v as! u64; }
                    } else { json::skip(r); }
                }
                var t = stream_ctx::TopicAggregate { .. };
                let err = topology_service::cmd_create_topic(db, ctx.data_dir[..], sid, nm[..], pcnt, comp, rf, mexp, mts, smb, "{}", now_us, corr, t);
                if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                if ctx.cluster.peer_count > 0 {
                    var rbody: u8[>..] = [];
                    wire_ctx::write_wire_identifier(rbody, sid);
                    binary::write_u32le(rbody, pcnt);
                    rbody.push(comp);
                    rbody.push(rf);
                    binary::write_u64le(rbody, mexp);
                    binary::write_u64le(rbody, mts);
                    wire_ctx::write_wire_name(rbody, nm[..]);
                    let qerr = replicate_http_cmd(ctx, db, wire_ctx::CMD_CREATE_TOPIC, rbody[..]);
                    if kboot_ddd::is_err(qerr) { resp_iggy_err(resp, qerr); return; }
                }
                var j: u8[>..] = [];
                fmt_topic_details_json(db, t, j);
                kboot_http::resp_json(resp, 201, j[..]);
                return;
            }
            if nseg >= 4 {
                let tid = stream_ctx::id_from_str(segs[3][..]);
                var t = stream_ctx::TopicAggregate { .. };
                let terr = if nseg == 4 && method == "GET" {
                    topology_service::qry_get_topic(db, sid, tid, t)
                } else {
                    topology_service::qry_get_topic_fast(db, sid, tid, t)
                };
                if kboot_ddd::is_err(terr) { resp_iggy_err(resp, terr); return; }
                if nseg == 4 {
                    if method == "GET" {
                        if !identity_ctx::can_read_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_topic required"); return;
                        }
                        var j: u8[>..] = [];
                        fmt_topic_details_json(db, t, j);
                        kboot_http::resp_json(resp, 200, j[..]);
                        return;
                    }
                    if method == "PUT" {
                        if !identity_ctx::can_manage_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_topic required"); return;
                        }
                        var nm: u8[>..] = []; var has_nm = false;
                        var comp: u8 = t.compression; var has_comp = false;
                        var mexp: u64 = t.message_expiry_us; var has_exp = false;
                        var mts: u64 = t.max_topic_size; var has_mts = false;
                        var rf: u8 = t.replication_factor; var has_rf = false;
                        var smb: u64 = t.segment_max_bytes; var has_smb = false;
                        var r = json::reader(req.body[..]); var sc: u8[>..] = [];
                        json::each_member(r) { k =>
                            if k == "name" { nm.append(json::read_string(r, sc)); has_nm = true; }
                            else if k == "compression_algorithm" {
                                if json::peek(r) == '"' {
                                    let cv = json::read_string(r, sc);
                                    comp = if cv == "gzip" { stream_ctx::COMP_GZIP } else { stream_ctx::COMP_NONE };
                                } else { comp = json::read_int(r) as! u8; }
                                has_comp = true;
                            } else if k == "message_expiry" {
                                mexp = json::read_int(r) as! u64; has_exp = true;
                            } else if k == "max_topic_size" {
                                mts = json::read_int(r) as! u64; has_mts = true;
                            } else if k == "replication_factor" {
                                rf = json::read_int(r) as! u8; has_rf = true;
                            } else if k == "segment_size" {
                                smb = json::read_int(r) as! u64; has_smb = true;
                            } else { json::skip(r); }
                        }
                        let err = topology_service::cmd_update_topic(db, sid, tid, nm[..], has_nm,
                            comp, has_comp, mexp, has_exp, mts, has_mts, rf, has_rf, smb, has_smb, "{}", false, now_us, corr);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        kboot_http::resp_empty(resp, 204);
                        return;
                    }
                    if method == "DELETE" {
                        if !identity_ctx::can_manage_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_topic required"); return;
                        }
                        let err = topology_service::cmd_delete_topic(db, ctx.data_dir[..], sid, tid, now_us, corr);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        if ctx.cluster.peer_count > 0 {
                            var rbody: u8[>..] = [];
                            wire_ctx::write_wire_identifier(rbody, sid);
                            wire_ctx::write_wire_identifier(rbody, tid);
                            let qerr = replicate_http_cmd(ctx, db, wire_ctx::CMD_DELETE_TOPIC, rbody[..]);
                            if kboot_ddd::is_err(qerr) { resp_iggy_err(resp, qerr); return; }
                        }
                        kboot_http::resp_empty(resp, 204);
                        return;
                    }
                }
                let sub = segs[4][..];

                // --- Partitions & Segments ---
                if sub == "partitions" {
                    if nseg == 5 && method == "GET" {
                        if !identity_ctx::can_read_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_topic required"); return;
                        }
                        var parts: stream_ctx::PartitionEntity[>..] = [];
                        let _ = topology_service::qry_list_partitions(db, t.stream_id, t.topic_id, parts);
                        var arr: u8[>..] = []; arr.push('[');
                        for i in parts.len {
                            if i > 0 { arr.push(','); }
                            fmt_partition_json(parts[i], arr);
                        }
                        arr.push(']');
                        let pq = parse_page_query(query);
                        var out: u8[>..] = [];
                        wrap_list_reply(pq, arr[..], "", out);
                        kboot_http::resp_json(resp, 200, out[..]);
                        return;
                    }
                    if nseg == 5 && method == "POST" {
                        if !identity_ctx::can_manage_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_topic required"); return;
                        }
                        var cnt: u32 = 0;
                        var r = json::reader(req.body[..]);
                        json::each_member(r) { k =>
                            if k == "partitions_count" { cnt = json::read_int(r) as! u32; }
                            else { json::skip(r); }
                        }
                        let err = topology_service::cmd_create_partitions(db, ctx.data_dir[..], sid, tid, cnt, now_us, corr);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        if ctx.cluster.peer_count > 0 {
                            var rbody: u8[>..] = [];
                            wire_ctx::write_wire_identifier(rbody, sid);
                            wire_ctx::write_wire_identifier(rbody, tid);
                            binary::write_u32le(rbody, cnt);
                            let qerr = replicate_http_cmd(ctx, db, wire_ctx::CMD_CREATE_PARTITIONS, rbody[..]);
                            if kboot_ddd::is_err(qerr) { resp_iggy_err(resp, qerr); return; }
                        }
                        kboot_http::resp_empty(resp, 201);
                        return;
                    }
                    if nseg == 5 && method == "DELETE" {
                        if !identity_ctx::can_manage_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_topic required"); return;
                        }
                        var val: u8[>..] = []; var cnt: u32 = 0;
                        if query_param(query, "partitions_count", val) {
                            let n, ok = parse_int(val[..], 10);
                            if ok && n > 0 { cnt = n as! u32; }
                        }
                        let err = topology_service::cmd_delete_partitions(db, ctx.data_dir[..], sid, tid, cnt, now_us, corr);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        kboot_http::resp_empty(resp, 204);
                        return;
                    }
                    if nseg == 7 && segs[6][..] == "segments" && method == "DELETE" {
                        if !identity_ctx::can_manage_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_topic required"); return;
                        }
                        let pid_i, pok = parse_int(segs[5][..], 10);
                        if !pok || pid_i < 0 { resp_code_err(resp, identity_ctx::ERR_PARTITION_NOT_FOUND, "invalid partition_id"); return; }
                        var val: u8[>..] = []; var scnt: u32 = 0;
                        if query_param(query, "segments_count", val) {
                            let n, ok = parse_int(val[..], 10);
                            if ok && n > 0 { scnt = n as! u32; }
                        }
                        let err = topology_service::cmd_delete_segments(db, ctx.data_dir[..], sid, tid, pid_i as! u32, scnt, now_us, corr);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        kboot_http::resp_empty(resp, 204);
                        return;
                    }
                }

                // --- Messages (Send & Poll) ---
                if sub == "messages" && nseg == 5 {
                    if method == "POST" {
                        if !identity_ctx::can_send_messages(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "send_messages required"); return;
                        }
                        var ack_none = false;
                        if query.len > 0 {
                            var ack_q: u8[>..] = [];
                            ack_none = query_param(query, "ack", ack_q) && ack_q[..] == "none";
                        }
                        var part = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_BALANCED, .. };
                        var mlist = message_ctx::MessageList { .. };
                        var prod_id: u64 = 0; var prod_ep: u16 = 0; var prod_seq: u32 = 0; var pflags: u8 = 0;

                        var r = json::reader(req.body[..]); var sc: u8[>..] = [];
                        json::each_member(r) { k =>
                            if k == "partitioning" {
                                var pkind: u8[..31] = ""; var pval_s: u8[..255] = "";
                                json::each_member(r) { pk =>
                                    if pk == "kind" { pkind = kboot_ddd::clip(json::read_string(r, sc), 31); }
                                    else if pk == "value" { pval_s = kboot_ddd::clip(json::read_string(r, sc), 255); }
                                    else { json::skip(r); }
                                }
                                if pkind[..] == "partition_id" {
                                    part.kind = stream_ctx::PART_KIND_PARTITION_ID;
                                    var dec_p: u8[>..] = [];
                                    if base64::decode(dec_p, pval_s[..]) && dec_p.len >= 4 {
                                        part.partition_id = (dec_p[0] as u32) | ((dec_p[1] as u32) << 8) | ((dec_p[2] as u32) << 16) | ((dec_p[3] as u32) << 24);
                                    } else {
                                        let n, ok = parse_int(pval_s[..], 10);
                                        if ok && n >= 0 { part.partition_id = n as! u32; }
                                    }
                                } else if pkind[..] == "messages_key" {
                                    part.kind = stream_ctx::PART_KIND_MESSAGES_KEY;
                                    var dec_k: u8[>..] = [];
                                    if base64::decode(dec_k, pval_s[..]) && dec_k.len > 0 {
                                        part.key = kboot_ddd::clip(dec_k[..], 255);
                                    } else {
                                        part.key = kboot_ddd::clip(pval_s[..], 255);
                                    }
                                }
                            } else if k == "producer_id" {
                                prod_id = json::read_int(r) as! u64;
                                pflags |= message_ctx::BATCH_FLAG_PRODUCER;
                            } else if k == "epoch" {
                                prod_ep = json::read_int(r) as! u16;
                            } else if k == "base_sequence" {
                                prod_seq = json::read_int(r) as! u32;
                            } else if k == "messages" {
                                var pl_raw: u8[>..] = [];
                                json::each_element(r) {
                                    var mid_lo: u64 = 0;
                                    pl_raw.clear();
                                    json::each_member(r) { mk =>
                                        if mk == "id" { mid_lo = json::read_int(r) as! u64; }
                                        else if mk == "header" {
                                            json::each_member(r) { hk =>
                                                if hk == "id" { mid_lo = json::read_int(r) as! u64; }
                                                else { json::skip(r); }
                                            }
                                        } else if mk == "payload" {
                                            let b64_s = json::read_string(r, sc);
                                            if !base64::decode(pl_raw, b64_s) {
                                                pl_raw.clear();
                                                pl_raw.append(b64_s);
                                            }
                                        } else { json::skip(r); }
                                    }
                                    message_ctx::msg_list_push(mlist, 0, now_us, now_us, 0, mid_lo, 0, pl_raw[..], "");
                                }
                            } else { json::skip(r); }
                        }

                        var sr = messaging_service::SendResult { .. };
                        let serr = messaging_service::cmd_send_messages(db, ctx.data_dir[..], ctx.enc, sid, tid, part,
                            prod_id, prod_ep, prod_seq, pflags, mlist, !ack_none, now_us, corr, sr);
                        if kboot_ddd::is_err(serr) { resp_iggy_err(resp, serr); return; }
                        if ctx.cluster.peer_count > 0 && !sr.deduplicated {
                            var rbody: u8[>..] = [];
                            vsr_replicator::build_replicated_send_body(sid, tid, sr.partition_id,
                                prod_id, prod_ep, prod_seq, pflags, sr.timestamp, mlist, rbody);
                            let qerr = replicate_http_cmd(ctx, db, wire_ctx::CMD_SEND_MESSAGES, rbody[..]);
                            if kboot_ddd::is_err(qerr) { resp_iggy_err(resp, qerr); return; }
                        }
                        kboot_http::resp_set_header(resp, "Iggy-Durability", if ack_none { "none" } else { "replicated" });
                        if ack_none {
                            kboot_http::resp_empty(resp, 202);
                        } else {
                            var j: u8[>..] = [];
                            format(j, "{\"partition_id\":", sr.partition_id, ",\"base_offset\":", sr.base_offset,
                                   ",\"timestamp\":", sr.timestamp, ",\"count\":", sr.count, "}");
                            kboot_http::resp_json(resp, 201, j[..]);
                        }
                        return;
                    }
                    if method == "GET" {
                        if !identity_ctx::can_poll_messages(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "poll_messages required"); return;
                        }
                        var val: u8[>..] = [];
                        // Apache Iggy HTTP forbids auto_commit=true and consumer_kind=consumer_group
                        if query_param(query, "auto_commit", val) && (val[..] == "true" || val[..] == "1") {
                            resp_code_err(resp, identity_ctx::ERR_INVALID_FORMAT, "auto_commit=true is not supported over HTTP"); return;
                        }
                        var ckind: u8 = message_ctx::CONSUMER_INDIVIDUAL;
                        if query_param(query, "consumer_kind", val) {
                            if val[..] == "consumer_group" {
                                resp_code_err(resp, identity_ctx::ERR_FEATURE_UNAVAILABLE, "consumer_group polling requires TCP/WS binary protocol"); return;
                            }
                            if val[..] == "external_group" { ckind = message_ctx::CONSUMER_EXTERNAL_GROUP; }
                        }
                        var cid = stream_ctx::id_numeric(1);
                        if query_param(query, "consumer_id", val) && val.len > 0 { cid = stream_ctx::id_from_str(val[..]); }
                        let cref = message_ctx::ConsumerRef { kind: ckind, id: cid };

                        var has_pid = false; var pid: u32 = 0;
                        if query_param(query, "partition_id", val) && val.len > 0 {
                            let n, ok = parse_int(val[..], 10);
                            if ok && n >= 0 { has_pid = true; pid = n as! u32; }
                        }
                        var skind: u8 = message_ctx::POLL_OFFSET; var sval: u64 = 0;
                        if query_param(query, "kind", val) {
                            if val[..] == "offset" { skind = message_ctx::POLL_OFFSET; }
                            else if val[..] == "timestamp" { skind = message_ctx::POLL_TIMESTAMP; }
                            else if val[..] == "first" { skind = message_ctx::POLL_FIRST; }
                            else if val[..] == "last" { skind = message_ctx::POLL_LAST; }
                            else if val[..] == "next" { skind = message_ctx::POLL_NEXT; }
                        }
                        if query_param(query, "value", val) {
                            let n, ok = parse_int(val[..], 10);
                            if ok && n >= 0 { sval = n as! u64; }
                        }
                        var cnt: u32 = 10;
                        if query_param(query, "count", val) {
                            let n, ok = parse_int(val[..], 10);
                            if ok && n > 0 { cnt = n as! u32; }
                        }
                        let strat = message_ctx::PollingStrategy { kind: skind, value: sval };
                        var j: u8[>..] = [];
                        if messaging_service::try_poll_http_json_fast(db, ctx.enc, t, has_pid, pid, strat, cnt, j) == 1 {
                            kboot_http::resp_json(resp, 200, j[..]);
                            return;
                        }
                        var pr = messaging_service::PollResult { .. };
                        var msgs = message_ctx::MessageList { .. };
                        let perr = messaging_service::qry_poll_messages(db, ctx.data_dir[..], ctx.enc, cref,
                            0, 0, sid, tid, has_pid, pid, strat, cnt, false, now_us, pr, msgs);
                        if kboot_ddd::is_err(perr) { resp_iggy_err(resp, perr); return; }

                        format(j, "{\"context\":{\"incarnation\":", pr.ctx.incarnation,
                               ",\"owner_generation\":", pr.ctx.owner_generation,
                               ",\"metadata_op\":", pr.ctx.metadata_op,
                               "},\"partition_id\":", pr.partition_id,
                               ",\"current_offset\":", pr.current_offset,
                               ",\"count\":", pr.count, ",\"messages\":[");
                        for i in msgs.metas.len {
                            if i > 0 { j.push(','); }
                            let m = msgs.metas[i];
                            let pl = message_ctx::msg_payload(msgs, i);
                            format(j, "{\"header\":{\"checksum\":", m.checksum,
                                   ",\"id\":", m.id_lo, ",\"offset\":", m.offset,
                                   ",\"timestamp\":", m.timestamp, ",\"origin_timestamp\":", m.origin_timestamp,
                                   ",\"user_headers_length\":", m.headers_len, ",\"payload_length\":", m.payload_len,
                                   "},\"payload\":\"");
                            base64::encode(j, pl);
                            j.append("\"}");
                        }
                        j.append("]}");
                        kboot_http::resp_json(resp, 200, j[..]);
                        return;
                    }
                }

                // --- Consumer Offsets ---
                if sub == "consumer-offsets" {
                    if nseg == 5 && method == "GET" {
                        if !identity_ctx::can_poll_messages(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "poll_messages required"); return;
                        }
                        var val: u8[>..] = [];
                        var ckind: u8 = message_ctx::CONSUMER_INDIVIDUAL;
                        if query_param(query, "consumer_kind", val) {
                            if val[..] == "external_group" { ckind = message_ctx::CONSUMER_EXTERNAL_GROUP; }
                            else if val[..] == "consumer_group" { ckind = message_ctx::CONSUMER_GROUP; }
                        }
                        var cid = stream_ctx::id_numeric(1);
                        if query_param(query, "consumer_id", val) && val.len > 0 { cid = stream_ctx::id_from_str(val[..]); }
                        var has_pid = false; var pid: u32 = 0;
                        if query_param(query, "partition_id", val) {
                            let n, ok = parse_int(val[..], 10);
                            if ok && n >= 0 { has_pid = true; pid = n as! u32; }
                        }
                        let cref = message_ctx::ConsumerRef { kind: ckind, id: cid };
                        var found = false; var info = consumer_group_ctx::ConsumerOffsetInfo { .. };
                        let err = messaging_service::qry_get_consumer_offset(db, cref, 0, sid, tid, has_pid, pid, found, info);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        if !found { resp_code_err(resp, identity_ctx::ERR_CONSUMER_OFFSET_NOT_FOUND, "consumer offset not found"); return; }
                        var j: u8[>..] = [];
                        format(j, "{\"partition_id\":", info.partition_id, ",\"current_offset\":", info.current_offset,
                               ",\"stored_offset\":", info.stored_offset, "}");
                        kboot_http::resp_json(resp, 200, j[..]);
                        return;
                    }
                    if nseg == 5 && method == "PUT" {
                        if !identity_ctx::can_poll_messages(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "poll_messages required"); return;
                        }
                        var ckind: u8 = message_ctx::CONSUMER_INDIVIDUAL;
                        var cid = stream_ctx::id_numeric(1);
                        var has_pid = false; var pid: u32 = 0; var off: u64 = 0;
                        var r = json::reader(req.body[..]); var sc: u8[>..] = [];
                        json::each_member(r) { k =>
                            if k == "consumer" {
                                json::each_member(r) { ck =>
                                    if ck == "kind" {
                                        let ks = json::read_string(r, sc);
                                        if ks == "external_group" { ckind = message_ctx::CONSUMER_EXTERNAL_GROUP; }
                                        else if ks == "consumer_group" { ckind = message_ctx::CONSUMER_GROUP; }
                                    } else if ck == "id" {
                                        if json::peek(r) == '"' { cid = stream_ctx::id_from_str(json::read_string(r, sc)); }
                                        else { cid = stream_ctx::id_numeric(json::read_int(r) as! u32); }
                                    } else { json::skip(r); }
                                }
                            } else if k == "partition_id" {
                                if json::peek(r) != 'n' { has_pid = true; pid = json::read_int(r) as! u32; } else { json::skip(r); }
                            } else if k == "offset" {
                                off = json::read_int(r) as! u64;
                            } else { json::skip(r); }
                        }
                        let cref = message_ctx::ConsumerRef { kind: ckind, id: cid };
                        let err = messaging_service::cmd_store_consumer_offset(db, cref, 0, 0, sid, tid, has_pid, pid, off, now_us);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        kboot_http::resp_empty(resp, 204);
                        return;
                    }
                    if nseg == 6 && method == "DELETE" {
                        if !identity_ctx::can_poll_messages(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "poll_messages required"); return;
                        }
                        var val: u8[>..] = [];
                        var ckind: u8 = message_ctx::CONSUMER_INDIVIDUAL;
                        if query_param(query, "consumer_kind", val) {
                            if val[..] == "external_group" { ckind = message_ctx::CONSUMER_EXTERNAL_GROUP; }
                            else if val[..] == "consumer_group" { ckind = message_ctx::CONSUMER_GROUP; }
                        }
                        var has_pid = false; var pid: u32 = 0;
                        if query_param(query, "partition_id", val) {
                            let n, ok = parse_int(val[..], 10);
                            if ok && n >= 0 { has_pid = true; pid = n as! u32; }
                        }
                        let cref = message_ctx::ConsumerRef { kind: ckind, id: stream_ctx::id_from_str(segs[5][..]) };
                        let err = messaging_service::cmd_delete_consumer_offset(db, cref, 0, sid, tid, has_pid, pid);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        kboot_http::resp_empty(resp, 204);
                        return;
                    }
                }

                // --- Consumer Groups ---
                if sub == "consumer-groups" {
                    if nseg == 5 && method == "GET" {
                        if !identity_ctx::can_read_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_topic required"); return;
                        }
                        let pq = parse_page_query(query);
                        var cgs: consumer_group_ctx::ConsumerGroupAggregate[>..] = []; var nc: u8[>..] = [];
                        let err = consumer_group_service::qry_list_cgs(db, sid, tid, pq, cgs, nc);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        var arr: u8[>..] = []; arr.push('[');
                        for i in cgs.len {
                            if i > 0 { arr.push(','); }
                            fmt_cg_json(cgs[i], false, arr);
                        }
                        arr.push(']');
                        var out: u8[>..] = [];
                        wrap_list_reply(pq, arr[..], nc[..], out);
                        kboot_http::resp_json(resp, 200, out[..]);
                        return;
                    }
                    if nseg == 5 && method == "POST" {
                        if !identity_ctx::can_manage_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                            resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_topic required"); return;
                        }
                        var nm: u8[>..] = [];
                        var r = json::reader(req.body[..]); var sc: u8[>..] = [];
                        json::each_member(r) { k =>
                            if k == "name" { nm.append(json::read_string(r, sc)); }
                            else { json::skip(r); }
                        }
                        var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
                        let err = consumer_group_service::cmd_create_cg(db, sid, tid, nm[..], now_us, corr, cg);
                        if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                        if ctx.cluster.peer_count > 0 {
                            var rbody: u8[>..] = [];
                            wire_ctx::write_wire_identifier(rbody, sid);
                            wire_ctx::write_wire_identifier(rbody, tid);
                            wire_ctx::write_wire_name(rbody, nm[..]);
                            let qerr = replicate_http_cmd(ctx, db, wire_ctx::CMD_CREATE_CONSUMER_GROUP, rbody[..]);
                            if kboot_ddd::is_err(qerr) { resp_iggy_err(resp, qerr); return; }
                        }
                        var j: u8[>..] = [];
                        fmt_cg_json(cg, true, j);
                        kboot_http::resp_json(resp, 201, j[..]);
                        return;
                    }
                    if nseg == 6 {
                        let gid = stream_ctx::id_from_str(segs[5][..]);
                        if method == "GET" {
                            if !identity_ctx::can_read_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                                resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "read_topic required"); return;
                            }
                            var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
                            let err = consumer_group_service::qry_get_cg(db, sid, tid, gid, cg);
                            if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                            var j: u8[>..] = [];
                            fmt_cg_json(cg, true, j);
                            kboot_http::resp_json(resp, 200, j[..]);
                            return;
                        }
                        if method == "DELETE" {
                            if !identity_ctx::can_manage_topic(actor.user_id, actor.permissions, t.stream_id, t.topic_id) {
                                resp_code_err(resp, identity_ctx::ERR_UNAUTHORIZED, "manage_topic required"); return;
                            }
                            let err = consumer_group_service::cmd_delete_cg(db, sid, tid, gid, now_us, corr);
                            if kboot_ddd::is_err(err) { resp_iggy_err(resp, err); return; }
                            kboot_http::resp_empty(resp, 204);
                            return;
                        }
                    }
                }
            }
        }
    }

    resp_code_err(resp, identity_ctx::ERR_INVALID_COMMAND, "route not found");
}
