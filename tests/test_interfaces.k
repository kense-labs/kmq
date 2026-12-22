// Unit Tests: KMQ Interfaces Layer (HTTP REST Router + 256B VSR Binary Router)

import std;
import os;
import binary;
import kboot_ddd;
import kboot_http;
import kboot_orm;
import kmq from "..";
import kmq.src.domain.identity_ctx;
import kmq.src.domain.stream_ctx;
import kmq.src.domain.message_ctx;
import kmq.src.domain.wire_ctx;
import kmq.src.infrastructure.schema;
import kmq.src.infrastructure.segment_store;
import kmq.src.application.identity_service;
import kmq.src.application.broker_runtime;
import kmq.src.interfaces.http_router;
import kmq.src.interfaces.binary_router;

fn make_http_req(method: const u8[:], path: const u8[:], query: const u8[:],
                 bearer: const u8[:], body: const u8[:], out: kboot_http::RequestSync&) {
    kboot_http::req_reset(out);
    out.method = kboot_ddd::clip(method, 15);
    out.path = kboot_ddd::clip(path, 511);
    out.query = kboot_ddd::clip(query, 511);
    if bearer.len > 0 {
        var auth: u8[>..] = [];
        format(auth, "Bearer ", bearer);
        out.headers.push(kboot_http::HeaderKV { name: "Authorization", value: kboot_ddd::clip(auth[..], 511) });
    }
    if body.len > 0 { out.body.append(body); }
}

fn test_http_router_full_flow() {
    var uid: u8[>..] = []; kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = []; format(tmp, "/tmp/kmq-http-test-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    assert(!kboot_ddd::is_err(identity_service::cmd_bootstrap_root(db, "", "", true, 1000000)));

    let store = schema::BrokerStore { connection: db, .. };
    let ctx = broker_runtime::ServerCtx {
        data_dir: kboot_ddd::clip(tmp[..], 255),
        jwt_secret: "kmq-http-test-secret-12345",
        start_time_us: 1000000,
        ..
    };

    var req = kboot_http::RequestSync { .. };
    var resp = kboot_http::ResponseSync { .. };

    // 1. /ping unauthenticated
    make_http_req("GET", "/ping", "", "", "", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 200 && resp.body[..] == "pong");

    // 2. /streams without JWT -> 401
    make_http_req("GET", "/streams", "", "", "", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 401);

    // 3. Login as root -> extract JWT
    make_http_req("POST", "/users/login", "", "", "{\"username\":\"iggy\",\"password\":\"iggy\"}", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 200 && find(resp.body[..], "\"access_token\"") >= 0);
    let tk_pos = find(resp.body[..], "\"token\":\"");
    assert(tk_pos > 0);
    let tk_rest = resp.body[tk_pos + 9..];
    let tk_end = find(tk_rest, "\"");
    var jwt: u8[>..] = [];
    jwt.append(tk_rest[..tk_end]);

    // 4. Create stream -> 201
    make_http_req("POST", "/streams", "", jwt[..], "{\"name\":\"payments\"}", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 201 && find(resp.body[..], "\"payments\"") >= 0);

    // 5. Create topic -> 201
    make_http_req("POST", "/streams/payments/topics", "", jwt[..],
        "{\"name\":\"tx\",\"partitions_count\":2,\"compression_algorithm\":\"none\",\"replication_factor\":1}", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 201 && find(resp.body[..], "\"partitions_count\":2") >= 0);

    // 6. Send message -> 201 & Poll message -> 200
    make_http_req("POST", "/streams/payments/topics/tx/messages", "", jwt[..],
        "{\"partitioning\":{\"kind\":\"partition_id\",\"value\":\"0\"},\"messages\":[{\"id\":7,\"payload\":\"aGVsbG8=\"}]}", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 201 && find(resp.body[..], "\"base_offset\":0") >= 0);

    // auto_commit=true over HTTP MUST fail 400 (Apache Iggy parity!)
    make_http_req("GET", "/streams/payments/topics/tx/messages", "partition_id=0&kind=offset&value=0&count=10&auto_commit=true", jwt[..], "", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 400);

    make_http_req("GET", "/streams/payments/topics/tx/messages", "partition_id=0&kind=offset&value=0&count=10", jwt[..], "", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 200 && find(resp.body[..], "\"aGVsbG8=\"") >= 0);

    // A cache hit must also tell KBoot the route produced a response.
    kboot_http::resp_reset(resp);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.handled && resp.status == 200 && find(resp.body[..], "aGVsbG8=") >= 0);

    // 7. Logout revokes JWT -> subsequent request returns 401
    make_http_req("DELETE", "/users/logout", "", jwt[..], "", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 204);

    make_http_req("GET", "/streams", "", jwt[..], "", req);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 401);
}

fn test_binary_vsr_router_full_flow() {
    var uid: u8[>..] = []; kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = []; format(tmp, "/tmp/kmq-vsr-test-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    assert(!kboot_ddd::is_err(identity_service::cmd_bootstrap_root(db, "", "", true, 1000000)));

    let store = schema::BrokerStore { connection: db, .. };
    let ctx = broker_runtime::ServerCtx {
        data_dir: kboot_ddd::clip(tmp[..], 255),
        jwt_secret: "kmq-vsr-test-secret-12345",
        start_time_us: 1000000,
        ..
    };
    var sess = binary_router::BinarySession { .. };
    var out: u8[>..] = [];
    var dspec = binary_router::DeferredPollSpec { .. };

    // 1. Retired code 205 -> ERR_INVALID_COMMAND
    let h_ret = wire_ctx::VsrRequestHeader { operation: wire_ctx::VSR_OP_NON_REPLICATED, command_code: 205, .. };
    binary_router::dispatch(ctx, store, sess, h_ret, "", out, dspec);
    let rh0, ok0 = wire_ctx::decode_vsr_reply_header(out[..]);
    assert(ok0 && rh0.status == identity_ctx::ERR_INVALID_COMMAND);

    // 2. LOGIN_REGISTER -> result-framed [0u32][user_id:4][session:8][cluster_uid:16][ver:4]
    var lbody: u8[>..] = [];
    wire_ctx::write_wire_name(lbody, "iggy");
    wire_ctx::write_wire_name(lbody, "iggy");
    let h_login = wire_ctx::VsrRequestHeader { client_lo: 101, operation: wire_ctx::VSR_OP_REGISTER, command_code: wire_ctx::CMD_LOGIN_REGISTER, .. };
    binary_router::dispatch(ctx, store, sess, h_login, lbody[..], out, dspec);
    assert(sess.authenticated && sess.session_id > 0 && out.len >= 256 + 4 + 32);
    assert(binary::u32le(out[..], 256) == 0); // result-framed ok count=0

    // 3. CREATE_STREAM -> result-framed ok
    var sbody: u8[>..] = [];
    wire_ctx::write_wire_name(sbody, "telemetry");
    let h_cs = wire_ctx::VsrRequestHeader { client_lo: 101, request: 1, session: sess.session_id, operation: wire_ctx::VSR_OP_CREATE_STREAM, command_code: wire_ctx::CMD_CREATE_STREAM, .. };
    binary_router::dispatch(ctx, store, sess, h_cs, sbody[..], out, dspec);
    assert(out.len > 260 && binary::u32le(out[..], 256) == 0 && binary::u32le(out[..], 260) == 1);

    // 4. Newly wired commands: GET_USERS, GET_CLIENT, GET_METADATA_CHANGES, GET_CLUSTER_MEMBERS, UPDATE_RESOURCE
    let h_users = wire_ctx::VsrRequestHeader { client_lo: 101, session: sess.session_id, operation: wire_ctx::VSR_OP_NON_REPLICATED, command_code: wire_ctx::CMD_GET_USERS, .. };
    binary_router::dispatch(ctx, store, sess, h_users, "", out, dspec);
    assert(out.len >= 261 && binary::u32le(out[..], 257) == 1);

    var gcl_b: u8[>..] = []; binary::write_u32le(gcl_b, sess.client_id);
    let h_gcl = wire_ctx::VsrRequestHeader { client_lo: 101, session: sess.session_id, operation: wire_ctx::VSR_OP_NON_REPLICATED, command_code: wire_ctx::CMD_GET_CLIENT, .. };
    binary_router::dispatch(ctx, store, sess, h_gcl, gcl_b[..], out, dspec);
    let rh_cl, ok_cl = wire_ctx::decode_vsr_reply_header(out[..]);
    assert(ok_cl && rh_cl.status == identity_ctx::ERR_OK && binary::u32le(out[..], 256) == sess.client_id);

    let h_mc = wire_ctx::VsrRequestHeader { client_lo: 101, session: sess.session_id, operation: wire_ctx::VSR_OP_NON_REPLICATED, command_code: wire_ctx::CMD_GET_METADATA_CHANGES, .. };
    binary_router::dispatch(ctx, store, sess, h_mc, "", out, dspec);
    let rh_mc, ok_mc = wire_ctx::decode_vsr_reply_header(out[..]);
    assert(ok_mc && rh_mc.status == identity_ctx::ERR_OK && binary::u32le(out[..], 256) >= 2);

    // Rename stream 1 -> "telemetry-v2" via CMD_UPDATE_RESOURCE
    var ur_b: u8[>..] = []; ur_b.push(1);
    let sid1 = stream_ctx::id_numeric(1);
    wire_ctx::write_wire_identifier(ur_b, sid1);
    wire_ctx::write_wire_name(ur_b, "telemetry-v2");
    let h_ur = wire_ctx::VsrRequestHeader { client_lo: 101, request: 2, session: sess.session_id, operation: wire_ctx::VSR_OP_UPDATE_RESOURCE, command_code: wire_ctx::CMD_UPDATE_RESOURCE, .. };
    binary_router::dispatch(ctx, store, sess, h_ur, ur_b[..], out, dspec);
    assert(out.len >= 260 && binary::u32le(out[..], 256) == 0);
}

fn test_binary_vsr_follower_fencing_and_promotion() {
    var uid: u8[>..] = []; kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = []; format(tmp, "/tmp/kmq-vsr-fol-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    assert(!kboot_ddd::is_err(identity_service::cmd_bootstrap_root(db, "", "", true, 1000000)));

    // Configure node_id = 2 as follower (kmq_meta_state.primary_node_id defaults to 1)
    let fcfg = cluster_ctx::ClusterRuntimeConfig {
        node_id: 2, node_name: "kmq-node-2", role: cluster_ctx::NODE_ROLE_FOLLOWER, quorum: 1, ..
    };
    let store = schema::BrokerStore { connection: db, .. };
    let ctx = broker_runtime::ServerCtx {
        data_dir: kboot_ddd::clip(tmp[..], 255),
        jwt_secret: "kmq-vsr-fol-secret-12345",
        start_time_us: 1000000,
        cluster: fcfg,
        ..
    };
    var sess = binary_router::BinarySession { .. };
    var out: u8[>..] = [];
    var dspec = binary_router::DeferredPollSpec { .. };

    // Login
    var lbody: u8[>..] = [];
    wire_ctx::write_wire_name(lbody, "iggy");
    wire_ctx::write_wire_name(lbody, "iggy");
    let h_login = wire_ctx::VsrRequestHeader { client_lo: 202, operation: wire_ctx::VSR_OP_REGISTER, command_code: wire_ctx::CMD_LOGIN_REGISTER, .. };
    binary_router::dispatch(ctx, store, sess, h_login, lbody[..], out, dspec);
    assert(sess.authenticated);

    // 1. Direct client CREATE_STREAM on follower -> fenced with ERR_NOT_LEADER (232)
    var sbody: u8[>..] = [];
    wire_ctx::write_wire_name(sbody, "blocked-on-follower");
    let h_cs = wire_ctx::VsrRequestHeader { client_lo: 202, request: 1, session: sess.session_id, operation: wire_ctx::VSR_OP_CREATE_STREAM, command_code: wire_ctx::CMD_CREATE_STREAM, .. };
    binary_router::dispatch(ctx, store, sess, h_cs, sbody[..], out, dspec);
    assert(out.len >= 268 && binary::u32le(out[..], 256) == 1 && binary::u32le(out[..], 264) == identity_ctx::ERR_NOT_LEADER);

    // 2. Leader-replicated frame (replica = 0x81, view = 0) -> accepted on follower!
    var rbody: u8[>..] = [];
    wire_ctx::write_wire_name(rbody, "replicated-from-leader");
    let h_rep = wire_ctx::VsrRequestHeader { replica: 0x81, view: 0, client_lo: 202, request: 2, session: sess.session_id, operation: wire_ctx::VSR_OP_CREATE_STREAM, command_code: wire_ctx::CMD_CREATE_STREAM, .. };
    binary_router::dispatch(ctx, store, sess, h_rep, rbody[..], out, dspec);
    assert(out.len >= 264 && binary::u32le(out[..], 256) == 0 && binary::u32le(out[..], 260) == 1);

    // 3. Promote node 2 via CMD_MANAGE_CLUSTER("promote") -> view advances 0 -> 1, direct writes now succeed!
    var pbody: u8[>..] = [];
    wire_ctx::write_wire_name(pbody, "promote");
    let h_prom = wire_ctx::VsrRequestHeader { client_lo: 202, request: 3, session: sess.session_id, operation: wire_ctx::VSR_OP_MANAGE_CLUSTER, command_code: wire_ctx::CMD_MANAGE_CLUSTER, .. };
    binary_router::dispatch(ctx, store, sess, h_prom, pbody[..], out, dspec);
    assert(out.len >= 268 && binary::u32le(out[..], 256) == 0 && binary::u32le(out[..], 260) == 2 && binary::u32le(out[..], 264) == 1);

    // Direct write now accepted!
    let h_cs2 = wire_ctx::VsrRequestHeader { client_lo: 202, request: 4, session: sess.session_id, operation: wire_ctx::VSR_OP_CREATE_STREAM, command_code: wire_ctx::CMD_CREATE_STREAM, .. };
    binary_router::dispatch(ctx, store, sess, h_cs2, sbody[..], out, dspec);
    assert(out.len >= 264 && binary::u32le(out[..], 256) == 0 && binary::u32le(out[..], 260) == 2);

    // 4. Quorum VSR view-change vote RPC over CMD_MANAGE_CLUSTER("vote_view")
    var vbody: u8[>..] = [];
    wire_ctx::write_wire_name(vbody, "vote_view");
    binary::write_u32le(vbody, 2); // candidate_view = 2 (> current view 1)
    binary::write_u32le(vbody, 3); // candidate_id = 3
    binary::write_u64le(vbody, 0); // candidate_log_len = 0
    let h_vote1 = wire_ctx::VsrRequestHeader { client_lo: 202, request: 5, session: sess.session_id, operation: wire_ctx::VSR_OP_MANAGE_CLUSTER, command_code: wire_ctx::CMD_MANAGE_CLUSTER, .. };
    binary_router::dispatch(ctx, store, sess, h_vote1, vbody[..], out, dspec);
    assert(out.len >= 265 && binary::u32le(out[..], 256) == 0 && out[260] == 1); // granted = 1!

    // Conflicting candidate 4 for same view 2 MUST be denied (granted = 0)!
    var vbody2: u8[>..] = [];
    wire_ctx::write_wire_name(vbody2, "vote_view");
    binary::write_u32le(vbody2, 2);
    binary::write_u32le(vbody2, 4);
    binary::write_u64le(vbody2, 0);
    let h_vote2 = wire_ctx::VsrRequestHeader { client_lo: 202, request: 6, session: sess.session_id, operation: wire_ctx::VSR_OP_MANAGE_CLUSTER, command_code: wire_ctx::CMD_MANAGE_CLUSTER, .. };
    binary_router::dispatch(ctx, store, sess, h_vote2, vbody2[..], out, dspec);
    assert(out.len >= 265 && binary::u32le(out[..], 256) == 0 && out[260] == 0); // denied = 0!
}

fn test_http_rate_limit_and_metrics_bypass() {
    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    assert(!kboot_ddd::is_err(identity_service::cmd_bootstrap_root(db, "", "", true, 1000)));

    let store = schema::BrokerStore { connection: db, .. };
    let ctx = broker_runtime::ServerCtx {
        jwt_secret: "kmq-rl-secret-123456",
        start_time_us: 1000000,
        ..
    };
    hot_engine::set_rate_limit_rps(2);
    defer hot_engine::set_rate_limit_rps(0);

    var req = kboot_http::RequestSync { method: "POST", path: "/users/login", body: "{\"username\":\"iggy\",\"password\":\"iggy\"}", .. };
    var resp = kboot_http::ResponseSync { .. };
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 200);
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 200);
    // 3rd request in same 1-second window MUST be rejected with HTTP 429 Too Many Requests!
    http_router::dispatch(ctx, store, req, resp);
    assert(resp.status == 429);

    // /ping MUST bypass rate limiting for health probes!
    var ping_req = kboot_http::RequestSync { method: "GET", path: "/ping", .. };
    http_router::dispatch(ctx, store, ping_req, resp);
    assert(resp.status == 200 && resp.body[..] == "pong");
}
