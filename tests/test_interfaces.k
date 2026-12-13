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
import kmq.src.application.identity_service;
import kmq.src.interfaces.http_router;
import kmq.src.interfaces.binary_router;

fn make_http_req(method: const u8[:], path: const u8[:], query: const u8[:],
                 bearer: const u8[:], body: const u8[:], out: kboot_http::Request&) {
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
    assert(os::make_dir_all(tmp[..]));
    defer os::remove_dir_all(tmp[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    assert(!kboot_ddd::is_err(identity_service::cmd_bootstrap_root(db, "", "", true, 1000000)));

    let ctx = http_router::ServerCtx {
        data_dir: kboot_ddd::clip(tmp[..], 255),
        jwt_secret: "kmq-http-test-secret-12345",
        start_time_us: 1000000,
        ..
    };

    var req = kboot_http::Request { .. };
    var resp = kboot_http::Response { .. };

    // 1. /ping unauthenticated
    make_http_req("GET", "/ping", "", "", "", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 200 && resp.body[..] == "pong");

    // 2. /streams without JWT -> 401
    make_http_req("GET", "/streams", "", "", "", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 401);

    // 3. Login as root -> extract JWT
    make_http_req("POST", "/users/login", "", "", "{\"username\":\"iggy\",\"password\":\"iggy\"}", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 200 && find(resp.body[..], "\"access_token\"") >= 0);
    let tk_pos = find(resp.body[..], "\"token\":\"");
    assert(tk_pos > 0);
    let tk_rest = resp.body[tk_pos + 9..];
    let tk_end = find(tk_rest, "\"");
    var jwt: u8[>..] = [];
    jwt.append(tk_rest[..tk_end]);

    // 4. Create stream -> 201
    make_http_req("POST", "/streams", "", jwt[..], "{\"name\":\"payments\"}", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 201 && find(resp.body[..], "\"payments\"") >= 0);

    // 5. Create topic -> 201
    make_http_req("POST", "/streams/payments/topics", "", jwt[..],
        "{\"name\":\"tx\",\"partitions_count\":2,\"compression_algorithm\":\"none\",\"replication_factor\":1}", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 201 && find(resp.body[..], "\"partitions_count\":2") >= 0);

    // 6. Send message -> 201 & Poll message -> 200
    make_http_req("POST", "/streams/payments/topics/tx/messages", "", jwt[..],
        "{\"partitioning\":{\"kind\":\"partition_id\",\"value\":\"0\"},\"messages\":[{\"id\":7,\"payload\":\"aGVsbG8=\"}]}", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 201 && find(resp.body[..], "\"base_offset\":0") >= 0);

    // auto_commit=true over HTTP MUST fail 400 (Apache Iggy parity!)
    make_http_req("GET", "/streams/payments/topics/tx/messages", "partition_id=0&kind=offset&value=0&count=10&auto_commit=true", jwt[..], "", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 400);

    make_http_req("GET", "/streams/payments/topics/tx/messages", "partition_id=0&kind=offset&value=0&count=10", jwt[..], "", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 200 && find(resp.body[..], "\"aGVsbG8=\"") >= 0);

    // 7. Logout revokes JWT -> subsequent request returns 401
    make_http_req("DELETE", "/users/logout", "", jwt[..], "", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 204);

    make_http_req("GET", "/streams", "", jwt[..], "", req);
    http_router::dispatch(ctx, db, req, resp);
    assert(resp.status == 401);
}

fn test_binary_vsr_router_full_flow() {
    var uid: u8[>..] = []; kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = []; format(tmp, "/tmp/kmq-vsr-test-", uid[..]);
    assert(os::make_dir_all(tmp[..]));
    defer os::remove_dir_all(tmp[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    assert(!kboot_ddd::is_err(identity_service::cmd_bootstrap_root(db, "", "", true, 1000000)));

    let ctx = http_router::ServerCtx {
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
    binary_router::dispatch(ctx, db, sess, h_ret, "", out, dspec);
    let rh0, ok0 = wire_ctx::decode_vsr_reply_header(out[..]);
    assert(ok0 && rh0.status == identity_ctx::ERR_INVALID_COMMAND);

    // 2. LOGIN_REGISTER -> result-framed [0u32][user_id:4][session:8][cluster_uid:16][ver:4]
    var lbody: u8[>..] = [];
    wire_ctx::write_wire_name(lbody, "iggy");
    wire_ctx::write_wire_name(lbody, "iggy");
    let h_login = wire_ctx::VsrRequestHeader { client_lo: 101, operation: wire_ctx::VSR_OP_REGISTER, command_code: wire_ctx::CMD_LOGIN_REGISTER, .. };
    binary_router::dispatch(ctx, db, sess, h_login, lbody[..], out, dspec);
    assert(sess.authenticated && sess.session_id > 0 && out.len >= 256 + 4 + 32);
    assert(binary::u32le(out[..], 256) == 0); // result-framed ok count=0

    // 3. CREATE_STREAM -> result-framed ok
    var sbody: u8[>..] = [];
    wire_ctx::write_wire_name(sbody, "telemetry");
    let h_cs = wire_ctx::VsrRequestHeader { client_lo: 101, request: 1, session: sess.session_id, operation: wire_ctx::VSR_OP_CREATE_STREAM, command_code: wire_ctx::CMD_CREATE_STREAM, .. };
    binary_router::dispatch(ctx, db, sess, h_cs, sbody[..], out, dspec);
    assert(out.len > 260 && binary::u32le(out[..], 256) == 0 && binary::u32le(out[..], 260) == 1);
}
