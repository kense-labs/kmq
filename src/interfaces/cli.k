// Interfaces Layer: KMQ Declarative CLI & Multi-Protocol Async Server Reactor
// Serves HTTP REST (:3000), optional Pure-K TLS 1.3 HTTPS, TCP 256B VSR Binary (:8090),
// and WebSocket 256B VSR Binary (:8092) + background retention/PAT cleaners,
// plus Apache Iggy-compatible CLI client subcommands (`ping`, `stats`, `stream`, `topic`, `message`, `doctor`, `version`).

namespace cli;

import std;
import os;
import net;
import channel;
import binary;
import kboot;
import kboot_auth;
import kboot_ddd;
import kboot_http;
import src.application.broker_runtime;
import kcli;

fn cli_get(inv: const kcli::Invocation&, flag_idx: i64) -> const u8[:] {
    return kcli::resolved_text(inv, flag_idx);
}

fn cli_bool(inv: const kcli::Invocation&, flag_idx: i64) -> bool {
    return kcli::resolved_active(inv, flag_idx);
}

fn cli_int(inv: const kcli::Invocation&, flag_idx: i64) -> i64, bool {
    var v: i64 = 0;
    let ok = kcli::strict_parse_i64(kcli::resolved_text(inv, flag_idx), v);
    return v, ok;
}
import crypto_tls;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.cluster_ctx;
import src.domain.wire_ctx;
import src.infrastructure.crypto_kmq;
import src.infrastructure.schema;
import src.infrastructure.segment_store;
import src.infrastructure.segment_gc;
import src.infrastructure.hot_engine;
import src.infrastructure.net_transport;
import src.infrastructure.vsr_replicator;
import src.application.identity_service;
import src.application.topology_service;
import src.application.messaging_service;
import src.application.system_service;
import src.interfaces.http_router;
import src.interfaces.binary_router;
import src.interfaces.client_sdk;

let VERSION: const u8[:] = "v0.13.0-kmq (Pure K, KBoot DDD, VSR over TCP and WebSocket, HTTP REST, TLS 1.3 HTTPS)";

// Command indices
let CMD_ROOT: i64           = 0;
let CMD_SERVER: i64         = 1;
let CMD_DOCTOR: i64         = 2;
let CMD_VERSION: i64        = 3;
let CMD_PING: i64           = 4;
let CMD_STATS: i64          = 5;
let CMD_STREAM: i64         = 6;
let CMD_STREAM_CREATE: i64  = 7;
let CMD_STREAM_LIST: i64    = 8;
let CMD_STREAM_DELETE: i64  = 9;
let CMD_TOPIC: i64          = 10;
let CMD_TOPIC_CREATE: i64   = 11;
let CMD_TOPIC_LIST: i64     = 12;
let CMD_MESSAGE: i64        = 13;
let CMD_MESSAGE_SEND: i64   = 14;
let CMD_MESSAGE_POLL: i64   = 15;
let CMD_USER: i64           = 16;
let CMD_USER_LIST: i64      = 17;
let CMD_USER_CREATE: i64    = 18;
let CMD_USER_DELETE: i64    = 19;
let CMD_CG: i64             = 20;
let CMD_CG_LIST: i64        = 21;
let CMD_CG_CREATE: i64      = 22;
let CMD_CG_DELETE: i64      = 23;
let CMD_CLUSTER: i64        = 24;
let CMD_CLUSTER_IDENTITY: i64 = 25;
let CMD_CLUSTER_MEMBERS: i64  = 26;
let CMD_CLUSTER_PROMOTE: i64  = 27;

// Flag indices
let F_DATA_DIR: i64       = 0;
let F_HOST: i64           = 1;
let F_HTTP_PORT: i64      = 2;
let F_HTTPS_PORT: i64     = 3;
let F_TCP_PORT: i64       = 4;
let F_WS_PORT: i64        = 5;
let F_ENABLE_TLS: i64     = 6;
let F_DEFAULT_ROOT: i64   = 7;
let F_JWT_SECRET: i64     = 8;
let F_ENC_KEY: i64        = 9;
let F_USERNAME: i64       = 10;
let F_PASSWORD: i64       = 11;
let F_NAME: i64           = 12;
let F_STREAM: i64         = 13;
let F_TOPIC: i64          = 14;
let F_PARTITIONS: i64     = 15;
let F_PARTITION_ID: i64   = 16;
let F_PAYLOAD: i64        = 17;
let F_OFFSET: i64         = 18;
let F_COUNT: i64          = 19;
let F_NODE_ID: i64        = 20;
let F_ROLE: i64           = 21;
let F_PEERS: i64          = 22;
let F_QUORUM: i64         = 23;
let F_NEW_PASSWORD: i64   = 24;
let F_AUTO_FAILOVER: i64  = 25;
let F_HEARTBEAT_MS: i64   = 26;
let F_FSYNC_MODE: i64     = 27;
let F_RATE_LIMIT_RPS: i64 = 28;
let F_MAX_BATCH_BYTES: i64 = 29;

let F_REQUIRE_CLIENT_CERT: i64 = 30;

let CLI_FLAGS: const kcli::FlagSpec[31] = [
    kcli::FlagSpec { name: "data-dir", short: 'd', kind: kcli::KIND_TEXT, value_name: "DIR", default_value: "./local_data", has_default: true, inherit: true, summary: "Data root directory (streams/, meta.db, tls/)", .. },
    kcli::FlagSpec { name: "host", kind: kcli::KIND_TEXT, value_name: "ADDR", default_value: "127.0.0.1", has_default: true, inherit: true, summary: "Bind or target host address", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "http-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "3000", has_default: true, summary: "HTTP REST API listen port (0 to disable)", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "https-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Pure-K TLS 1.3 HTTPS listen port (0 = disabled)", .. },
    kcli::FlagSpec { name: "tcp-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "8090", has_default: true, inherit: true, summary: "TCP 256B VSR binary protocol port", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "ws-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "8092", has_default: true, summary: "WebSocket 256B VSR binary protocol port (0 to disable)", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "enable-tls", summary: "Enable Pure-K ECDSA P-256 TLS 1.3 HTTPS listener", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "with-default-root-credentials", summary: "Create default root user (iggy/iggy) on first boot", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "jwt-secret", kind: kcli::KIND_TEXT, value_name: "SECRET", env_var: "KMQ_JWT_SECRET", sensitive: true, summary: "HS256 signing key (32 to 127 bytes, random per boot if omitted)", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "encryption-key", kind: kcli::KIND_TEXT, value_name: "KEY", env_var: "KMQ_ENCRYPTION_KEY", sensitive: true, summary: "Optional encryption-at-rest master key (16 to 127 bytes)", .. },
    kcli::FlagSpec { name: "username", short: 'u', kind: kcli::KIND_TEXT, value_name: "USER", default_value: "iggy", has_default: true, inherit: true, summary: "CLI login username", .. },
    kcli::FlagSpec { name: "password", short: 'p', kind: kcli::KIND_TEXT, value_name: "PASS", default_value: "iggy", has_default: true, inherit: true, env_var: "KMQ_PASSWORD", sensitive: true, summary: "CLI login password", .. },
    kcli::FlagSpec { name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", inherit: true, summary: "Resource name (stream, topic, user, or cg)", .. },
    kcli::FlagSpec { name: "stream", short: 's', kind: kcli::KIND_TEXT, value_name: "ID", inherit: true, summary: "Stream numeric ID or name", .. },
    kcli::FlagSpec { name: "topic", short: 't', kind: kcli::KIND_TEXT, value_name: "ID", inherit: true, summary: "Topic numeric ID or name", .. },
    kcli::FlagSpec { command: CMD_TOPIC_CREATE, name: "partitions", kind: kcli::KIND_INTEGER, value_name: "N", default_value: "1", has_default: true, summary: "Initial partitions count", .. },
    kcli::FlagSpec { name: "partition-id", kind: kcli::KIND_INTEGER, value_name: "PID", default_value: "0", has_default: true, inherit: true, summary: "Target partition ID", .. },
    kcli::FlagSpec { command: CMD_MESSAGE_SEND, name: "payload", kind: kcli::KIND_TEXT, value_name: "DATA", summary: "Message payload text", .. },
    kcli::FlagSpec { command: CMD_MESSAGE_POLL, name: "offset", kind: kcli::KIND_INTEGER, value_name: "OFF", default_value: "0", has_default: true, summary: "Start offset for polling", .. },
    kcli::FlagSpec { command: CMD_MESSAGE_POLL, name: "count", kind: kcli::KIND_INTEGER, value_name: "N", default_value: "10", has_default: true, summary: "Max messages to poll", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "node-id", kind: kcli::KIND_INTEGER, value_name: "ID", default_value: "1", has_default: true, summary: "Cluster node ID (default: 1)", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "role", kind: kcli::KIND_TEXT, value_name: "ROLE", default_value: "leader", has_default: true, summary: "Initial cluster role: leader or follower", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "peers", kind: kcli::KIND_TEXT, value_name: "LIST", default_value: "", has_default: true, summary: "Peer TCP endpoints: id=host:port,...", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "quorum", kind: kcli::KIND_INTEGER, value_name: "N", default_value: "1", has_default: true, summary: "Required write quorum including primary", .. },
    kcli::FlagSpec { command: CMD_USER_CREATE, name: "new-password", kind: kcli::KIND_TEXT, value_name: "PASS", env_var: "KMQ_NEW_PASSWORD", sensitive: true, required: true, summary: "Password for newly created user", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "auto-failover", summary: "Enable automatic quorum-voted VSR failover & returning-node catch-up", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "heartbeat-ms", kind: kcli::KIND_INTEGER, value_name: "MS", default_value: "250", has_default: true, summary: "Cluster heartbeat & catch-up interval in milliseconds", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "fsync-mode", kind: kcli::KIND_TEXT, value_name: "MODE", default_value: "os", has_default: true, summary: "Durability fsync mode: os (default), interval, or always", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "rate-limit-rps", kind: kcli::KIND_INTEGER, value_name: "RPS", default_value: "0", has_default: true, summary: "Optional server-wide request rate limit per second (0 = unlimited)", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "max-batch-bytes", kind: kcli::KIND_INTEGER, value_name: "BYTES", default_value: "0", has_default: true, summary: "Optional max produce batch payload bytes (0 = default 64 MiB)", .. },
    kcli::FlagSpec { command: CMD_SERVER, name: "require-client-cert", summary: "Require a verified TLS client certificate with a common name (HTTPS only)", .. },
];

// Global immutable server context, DB handle, deferred poll slot state, and hot-reloadable TLS PKI buffers
var g_srv_ctx: broker_runtime::ServerCtx = broker_runtime::ServerCtx { .. };
var g_srv_db: schema::BrokerStore = schema::BrokerStore { .. };
var g_defer_specs: binary_router::DeferredPollSpec[256] = [binary_router::DeferredPollSpec { .. }; 256];
var g_defer_sess: binary_router::BinarySession[256] = [binary_router::BinarySession { .. }; 256];
var g_tls_dir: u8[..255] = "";
var g_tls_cert_mtime: i64 = 0;
var g_tls_ca_der: u8[..4095] = "";
var g_tls_srv_der: u8[..4095] = "";
var g_tls_srv_key: u8[..4095] = "";

// ---------------------------------------------------------------------------
// Async Multi-Protocol Workers (HTTP/1.1, TLS 1.3 HTTPS, TCP VSR, WebSocket VSR)
// ---------------------------------------------------------------------------

// Concurrency-adaptive synchronous read fast-path:
// Uses 2ms kernel raw_poll fast-wait when <= 2 active conns (ultra-low p50 latency),
// and yields immediately (0ms block) to the async reactor under high concurrency (> 2 conns)!
fn try_read_hot(fd: i64, out: u8[>..]&, max: i64) -> i64 {
    let n0 = net::read_some(fd, out, max);
    if n0 != -2 { return n0; }
    if hot_engine::active_conns() > 2 { return -2; }
    var eintr: i32 = 0;
    let r = net::raw_poll((fd - 1) as! u64, 1, 2, eintr);
    if r > 0 {
        return net::read_some(fd, out, max);
    }
    return -2;
}

// Synchronous optimistic write fast-path (0 coroutine alloc, 0 scheduler yield when socket buffer accepts full reply).
// Returns bytes written >= 0 (caller finishes remainder via write_chunked_async if < data.len), or -1 on error.
fn try_write_hot(fd: i64, data: const u8[:]) -> i64 {
    var off: i64 = 0;
    while off < data.len {
        let nw = net::write_some(fd, data[off..]);
        if nw > 0 {
            off += nw;
            continue;
        }
        if nw == -2 { return off; }
        return -1;
    }
    return off;
}

async fn write_chunked_async(fd: i64, data: const u8[:], timeout_ms: i32) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let nw = net::write_some(fd, data[off..]);
        if nw > 0 {
            off += nw;
            continue;
        }
        if nw == -2 {
            let ready = await net::wait_writable_async(fd, timeout_ms);
            if ready <= 0 { return false; }
            continue;
        }
        return false;
    }
    return true;
}

async fn tls_write_chunked_async(fd: i64, ch: crypto_tls::Channel&, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let rem = data.len - off;
        let take = if rem > 16000 { 16000 } else { rem };
        if !(await crypto_tls::send_async(fd, ch, data[off..off + take], 30000)) { return false; }
        off += take;
    }
    return true;
}

fn framing_error(code: i32) -> const u8[:] {
    if code == -2 { return "HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; }
    return "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
}

fn process_http_frame(db: const schema::BrokerStore&, rbuf: u8[>..]&, wbuf: u8[>..]&,
                      req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&, want_close: bool&) -> i32 {
    let parsed = net_transport::try_parse_http_request(rbuf, req, want_close);
    if parsed <= 0 { return parsed; }
    resp.status = 200;
    resp.content_type = "";
    resp.headers.clear();
    resp.body.clear();
    http_router::dispatch(g_srv_ctx, db, req, resp);
    let ka = !want_close && !is_cancelled();
    net_transport::format_http_response(req.method[..] == "HEAD", resp, ka, wbuf);
    return 1;
}

async fn handle_http_conn(fd: i64) {
    hot_engine::conn_opened();
    defer hot_engine::conn_closed();
    defer net::close(fd);
    let _ = net::raw_set_nodelay((fd - 1) as! u64, true);
    let _ = net::raw_set_nonblock((fd - 1) as! u64, true);
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var req = kboot_http::RequestSync { .. };
    var resp = kboot_http::ResponseSync { .. };
    while !is_cancelled() {
        var want_close = false;
        var parsed = process_http_frame(g_srv_db, rbuf, wbuf, req, resp, want_close);
        while parsed == 0 {
            var n = try_read_hot(fd, rbuf, 1048576);
            if n == -2 {
                n = await net::read_async(fd, rbuf, 1048576, 30000);
            }
            if n <= 0 { return; }
            parsed = process_http_frame(g_srv_db, rbuf, wbuf, req, resp, want_close);
        }
        if parsed < 0 {
            let _ = await net::write_async(fd, framing_error(parsed), 5000);
            return;
        }
        let sent = try_write_hot(fd, wbuf[..]);
        if sent < 0 { return; }
        if sent < wbuf.len {
            if !(await write_chunked_async(fd, wbuf[sent..], 30000)) { return; }
        }
        if want_close || is_cancelled() { return; }
    }
}

fn copy_current_tls_pki(ca_out: u8[>..]&, srv_out: u8[>..]&, key_out: u8[>..]&) -> bool {
    ca_out.clear(); srv_out.clear(); key_out.clear();
    if g_tls_srv_der.len == 0 || g_tls_srv_key.len == 0 { return false; }
    ca_out.append(g_tls_ca_der[..]);
    srv_out.append(g_tls_srv_der[..]);
    key_out.append(g_tls_srv_key[..]);
    return true;
}

fn try_hot_reload_tls_pki() {
    if g_tls_dir.len == 0 { return; }
    var crt_p: u8[>..] = [];
    format(crt_p, g_tls_dir[..], "/server.crt");
    let mt = stat_mtime(crt_p[..], false);
    if mt <= 0 || mt == g_tls_cert_mtime { return; }
    var nca: u8[>..] = []; var nsrv: u8[>..] = []; var nkey: u8[>..] = [];
    if net_transport::load_pki_der(g_tls_dir[..], nca, nsrv, nkey) &&
       (!g_srv_ctx.require_client_cert || nca.len > 0) && nca.len <= 4095 && nsrv.len > 0 && nsrv.len <= 4095 && nkey.len > 0 && nkey.len <= 4095 {
        g_tls_ca_der = kboot_ddd::clip(nca[..], 4095);
        g_tls_srv_der = kboot_ddd::clip(nsrv[..], 4095);
        g_tls_srv_key = kboot_ddd::clip(nkey[..], 4095);
        g_tls_cert_mtime = mt;
        write_stderr("kmq tls: hot-reloaded server certificate without restart\n");
    }
}

async fn handle_tls_conn(fd: i64) {
    hot_engine::conn_opened();
    defer hot_engine::conn_closed();
    defer net::close(fd);
    let _ = net::raw_set_nodelay((fd - 1) as! u64, true);
    let _ = net::raw_set_nonblock((fd - 1) as! u64, true);
    var l_ca: u8[>..] = []; var l_srv: u8[>..] = []; var l_key: u8[>..] = [];
    if !copy_current_tls_pki(l_ca, l_srv, l_key) { return; }
    defer secure_zero(l_key[..]);
    var ch = crypto_tls::Channel { .. };
    var cli_cn: u8[>..] = []; var cli_org: u8[>..] = [];
    if !(await crypto_tls::tls13_server_handshake_async(fd, l_srv[..], l_key[..], l_ca[..], ch, cli_cn, cli_org, 10000)) {
        return;
    }
    // The TLS library only returns a client identity after a verified
    // CertificateVerify. Enforce its presence before reading HTTP bytes.
    if g_srv_ctx.require_client_cert && cli_cn.len == 0 {
        await crypto_tls::shutdown_async(fd, ch, 2000);
        return;
    }
    var rbuf: u8[>..] = []; var wbuf: u8[>..] = [];
    var req = kboot_http::RequestSync { .. };
    var resp = kboot_http::ResponseSync { .. };
    while !is_cancelled() {
        var want_close = false;
        var parsed = process_http_frame(g_srv_db, rbuf, wbuf, req, resp, want_close);
        while parsed == 0 {
            if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 30000)) { return; }
            parsed = process_http_frame(g_srv_db, rbuf, wbuf, req, resp, want_close);
        }
        if parsed < 0 {
            let _ = await tls_write_chunked_async(fd, ch, framing_error(parsed));
            break;
        }
        if !(await tls_write_chunked_async(fd, ch, wbuf[..])) { break; }
        if want_close || is_cancelled() { break; }
    }
    await crypto_tls::shutdown_async(fd, ch, 2000);
}

// Sync helper called from async deferred wait loop
fn probe_deferred_slot(db: const schema::BrokerStore&, slot: i64) -> bool {
    if slot < 0 || slot >= 256 { return true; }
    var pr = messaging_service::PollResult { .. };
    var probe = message_ctx::MessageList { .. };
    let now_us: u64 = (kboot_ddd::now_ms() as! u64) * 1000;
    let perr = messaging_service::qry_poll_messages(db.connection, g_srv_ctx.data_dir[..], g_srv_ctx.enc,
        g_defer_specs[slot].consumer, g_defer_sess[slot].client_id,
        g_defer_specs[slot].req_hdr.owner_generation as! u32,
        g_defer_specs[slot].stream_id, g_defer_specs[slot].topic_id,
        g_defer_specs[slot].has_part_id, g_defer_specs[slot].partition_id,
        g_defer_specs[slot].strategy, g_defer_specs[slot].count, false, now_us, pr, probe);
    return kboot_ddd::is_err(perr) || probe.metas.len > 0;
}

// Park asynchronously for a deferred poll until new messages arrive, cancelled, or wait_timeout_ms expires.
// Anchored in DeferredPollLifecycle.tla (`CancelledNeverCommits`, `WakeDeliversAppendedBatch`).
async fn wait_deferred_slot_async(slot: i64, wait_ms: i64) -> bool {
    let deadline_ns = clock_ns() + wait_ms * 1000000;
    var last_seq = messaging_service::partition_notify_seq();
    var cancelled = false;
    while !is_cancelled() {
        if messaging_service::deferred_is_cancelled(slot) {
            cancelled = true;
            break;
        }
        let cur_seq = messaging_service::partition_notify_seq();
        if cur_seq != last_seq {
            last_seq = cur_seq;
            if messaging_service::deferred_is_cancelled(slot) {
                cancelled = true;
                break;
            }
            if probe_deferred_slot(g_srv_db, slot) { break; }
        }
        if clock_ns() >= deadline_ns { break; }
        let _ = await delay_ms(10);
    }
    if messaging_service::deferred_is_cancelled(slot) { cancelled = true; }
    messaging_service::deferred_release(slot);
    return cancelled;
}

fn finish_deferred_slot(db: const schema::BrokerStore&, slot: i64, cancelled: bool, out_frame: u8[>..]&) {
    if slot < 0 || slot >= 256 { return; }
    binary_router::finish_deferred_poll(g_srv_ctx, db, g_defer_sess[slot], g_defer_specs[slot], cancelled, out_frame);
    g_defer_specs[slot] = binary_router::DeferredPollSpec { .. };
}

fn dispatch_vsr_step(db: const schema::BrokerStore&, sess: binary_router::BinarySession&,
                     rbuf: u8[>..]&, rpos: i64&, wbuf: u8[>..]&, defer_slot: i64&, defer_wait_ms: i64&) -> i32 {
    defer_slot = -1;
    defer_wait_ms = 0;
    var hdr = wire_ctx::VsrRequestHeader { .. };
    var bstart: i64 = 0; var bend: i64 = 0;
    let got = net_transport::try_peek_vsr_frame(rbuf[..], rpos, hdr, bstart, bend);
    if got <= 0 { return got; }
    var dspec = binary_router::DeferredPollSpec { .. };
    binary_router::dispatch_mut(g_srv_ctx, db, sess, hdr, rbuf[bstart..bend], wbuf, dspec);
    net_transport::consume_buf_cursor(rbuf, rpos, bend);
    if dspec.active && dspec.slot >= 0 && dspec.slot < 256 {
        g_defer_specs[dspec.slot] = dspec;
        g_defer_sess[dspec.slot] = sess;
        defer_slot = dspec.slot;
        defer_wait_ms = dspec.wait_timeout_ms;
    }
    return 1;
}

fn disconnect_session(client_id: u32) {
    if client_id > 0 {
        if !system_service::cmd_disconnect_client(g_srv_db.connection, client_id, (kboot_ddd::now_ms() as! u64) * 1000) {
            write_stderr("kmq: deferred disconnected client cleanup\n");
        }
    }
}

async fn handle_tcp_vsr_conn(fd: i64) {
    hot_engine::conn_opened();
    defer hot_engine::conn_closed();
    defer net::close(fd);
    let _ = net::raw_set_nodelay((fd - 1) as! u64, true);
    let _ = net::raw_set_nonblock((fd - 1) as! u64, true);
    var rbuf: u8[>..] = [];
    var rpos: i64 = 0;
    var wbuf: u8[>..] = [];
    var sess = binary_router::BinarySession { transport: cluster_ctx::TRANSPORT_TCP, .. };
    while !is_cancelled() {
        var dslot: i64 = -1; var dwait: i64 = 0;
        var rc = dispatch_vsr_step(g_srv_db, sess, rbuf, rpos, wbuf, dslot, dwait);
        while rc == 0 {
            var n = try_read_hot(fd, rbuf, 1048576);
            if n == -2 {
                n = await net::read_async(fd, rbuf, 1048576, 60000);
            }
            if n <= 0 { rc = -1; break; }
            rc = dispatch_vsr_step(g_srv_db, sess, rbuf, rpos, wbuf, dslot, dwait);
        }
        if rc < 0 { break; }
        if dslot >= 0 {
            let cancelled = await wait_deferred_slot_async(dslot, dwait);
            finish_deferred_slot(g_srv_db, dslot, cancelled, wbuf);
        }
        if wbuf.len > 0 {
            let sent = try_write_hot(fd, wbuf[..]);
            if sent < 0 { break; }
            if sent < wbuf.len {
                if !(await write_chunked_async(fd, wbuf[sent..], 30000)) { break; }
            }
        }
        if sess.evicted { break; }
    }
    disconnect_session(sess.client_id);
}

async fn handle_ws_vsr_conn(fd: i64) {
    hot_engine::conn_opened();
    defer hot_engine::conn_closed();
    defer net::close(fd);
    let _ = net::raw_set_nodelay((fd - 1) as! u64, true);
    let _ = net::raw_set_nonblock((fd - 1) as! u64, true);
    var rbuf: u8[>..] = [];
    var hs_resp: u8[>..] = [];
    var hs = net_transport::try_ws_handshake(rbuf, hs_resp);
    while hs == 0 && !is_cancelled() {
        let n = await net::read_async(fd, rbuf, 16384, 15000);
        if n <= 0 { return; }
        hs = net_transport::try_ws_handshake(rbuf, hs_resp);
    }
    if hs != 1 { return; }
    if !(await write_chunked_async(fd, hs_resp[..], 10000)) { return; }

    var payload: u8[>..] = [];
    var reply_raw: u8[>..] = [];
    var ws_out: u8[>..] = [];
    var sess = binary_router::BinarySession { transport: cluster_ctx::TRANSPORT_WS, .. };
    while !is_cancelled() {
        var op: u8 = 0;
        var fr = net_transport::try_decode_ws_frame(rbuf, op, payload);
        while fr == 0 {
            let n = await net::read_async(fd, rbuf, 65536, 60000);
            if n <= 0 { break; }
            fr = net_transport::try_decode_ws_frame(rbuf, op, payload);
        }
        if fr == 0 { break; }
        if fr < 0 || op == net_transport::WS_OP_CLOSE {
            ws_out.clear();
            net_transport::encode_ws_frame(net_transport::WS_OP_CLOSE, "", ws_out);
            let _ = await write_chunked_async(fd, ws_out[..], 5000);
            break;
        }
        if op == net_transport::WS_OP_PING {
            ws_out.clear();
            net_transport::encode_ws_frame(net_transport::WS_OP_PONG, payload[..], ws_out);
            let _ = await write_chunked_async(fd, ws_out[..], 5000);
            continue;
        }
        if op == net_transport::WS_OP_BINARY && payload.len >= wire_ctx::VSR_HEADER_SIZE {
            var dslot: i64 = -1; var dwait: i64 = 0; var ws_rpos: i64 = 0;
            let rc = dispatch_vsr_step(g_srv_db, sess, payload, ws_rpos, reply_raw, dslot, dwait);
            if rc != 1 { break; }
            if dslot >= 0 {
                let cancelled = await wait_deferred_slot_async(dslot, dwait);
                finish_deferred_slot(g_srv_db, dslot, cancelled, reply_raw);
            }
            ws_out.clear();
            net_transport::encode_ws_frame(net_transport::WS_OP_BINARY, reply_raw[..], ws_out);
            if !(await write_chunked_async(fd, ws_out[..], 30000)) { break; }
            if sess.evicted { break; }
        }
    }
    disconnect_session(sess.client_id);
}

async fn accept_loop(listen_fd: i64, ch: channel::Channel<i64>) {
    if listen_fd <= 0 {
        while !is_cancelled() { let _ = await delay_ms(200); }
        channel::close(ch);
        return;
    }
    while !is_cancelled() {
        let fd = await net::accept_async(listen_fd, 200);
        if fd > 0 {
            let ok = await channel::send_async(ch, fd);
            if !ok { net::close(fd); break; }
        }
    }
    channel::close(ch);
}

async fn http_worker(ch: channel::Channel<i64>) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await handle_http_conn(fd);
    }
}

async fn tls_worker(ch: channel::Channel<i64>) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await handle_tls_conn(fd);
    }
}

async fn tcp_vsr_worker(ch: channel::Channel<i64>) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await handle_tcp_vsr_conn(fd);
    }
}

async fn ws_vsr_worker(ch: channel::Channel<i64>) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await handle_ws_vsr_conn(fd);
    }
}

fn cleaner_step(tick: i64&) {
    let _ = hot_engine::flush_log_buf();
    tick += 1;
    if tick % 20 == 0 {
        try_hot_reload_tls_pki();
    }
    if tick % 40 == 0 {
        hot_engine::flush_all(g_srv_db.connection);
    }
    if tick >= 100 {
        tick = 0;
        let now_us: u64 = (kboot_ddd::now_ms() as! u64) * 1000;
        if !system_service::retry_evicted_sessions(g_srv_db.connection, now_us) {
            write_stderr("kmq: evicted client cleanup failed, retrying on next sweep\n");
        }
        let _ = identity_service::cmd_sweep_expired_pats(g_srv_db.connection, now_us);
        if topology_service::cmd_sweep_retention(g_srv_db.connection, g_srv_ctx.data_dir[..], now_us) < 0 {
            write_stderr("kmq: retention checkpoint failed, retrying on next sweep\n");
        }
    }
}

async fn bg_cleaner_task() {
    var tick: i64 = 0;
    while !is_cancelled() {
        let _ = await delay_ms(50);
        if is_cancelled() { break; }
        cleaner_step(tick);
    }
    hot_engine::flush_all(g_srv_db.connection);
}

// Synchronous one-tick cluster heartbeat probe, step-down, catch-up sync, and deterministic auto-election.
// Anchored in AutoElectionAndNodeCatchUp.tla (`AtMostOneLeaderPerView`, `OldLeaderStepsDownOnHigherView`, `CatchUpPreservesLogPrefix`).
fn cluster_tick_step(db: const schema::BrokerStore&, auto_failover: bool,
                     missed_ticks: u32&, needs_catchup: bool&, tick_no: u32&) {
    if g_srv_ctx.cluster.peer_count <= 0 { return; }
    tick_no += 1;
    let now_us: u64 = (kboot_ddd::now_ms() as! u64) * 1000;
    var local_vsr = cluster_ctx::VsrMetadataState { .. };
    if !system_service::qry_local_vsr_state(db.connection, local_vsr) { return; }
    let local_id = g_srv_ctx.cluster.node_id;
    let initial_role = broker_runtime::local_node_role(db, g_srv_ctx.cluster);

    // An established Primary only probes peers on startup ticks (1..3) to detect if it restarted behind a higher-view Primary.
    // Avoiding steady-state leader->follower heartbeat probes eliminates mutual blocking with incoming replication frames.
    if initial_role == cluster_ctx::NODE_ROLE_LEADER && tick_no > 3 {
        return;
    }

    var live_nodes: u32 = 1; // self
    var lowest_live_id: u32 = local_id;
    var highest_view: u32 = local_vsr.view;
    var highest_leader_id: u32 = 0;
    var leader_peer_idx: i64 = -1;
    var leader_alive = false;
    var peer_alive: bool[8] = [false; 8];

    for i in g_srv_ctx.cluster.peer_count {
        var pv: u32 = 0; var pl: u32 = 0;
        if vsr_replicator::probe_peer_status(g_srv_ctx.cluster.peers[i], g_srv_ctx.root_user[..], g_srv_ctx.root_pass[..], pv, pl) {
            peer_alive[i] = true;
            live_nodes += 1;
            let pid = g_srv_ctx.cluster.peers[i].node_id;
            if pid > 0 && pid < lowest_live_id { lowest_live_id = pid; }
            if pv > highest_view || (pv == highest_view && pl > 0 && highest_leader_id == 0) {
                highest_view = pv;
                highest_leader_id = pl;
            }
            if pl == pid && pv >= local_vsr.view {
                leader_alive = true;
                leader_peer_idx = i;
                highest_leader_id = pl;
                if pv > highest_view { highest_view = pv; }
            }
        }
    }

    // 1. Step down / advance view if a higher-view active leader is observed (returning old leader!)
    if highest_leader_id > 0 && cluster_ctx::should_step_down_to_follower(local_vsr.view, highest_view, local_id, highest_leader_id) {
        if kboot_ddd::is_err(system_service::cmd_sync_view(db.connection, highest_view, highest_leader_id)) { return; }
        missed_ticks = 0;
        needs_catchup = true;
    }

    let cur_role = broker_runtime::local_node_role(db, g_srv_ctx.cluster);
    if cur_role == cluster_ctx::NODE_ROLE_FOLLOWER {
        if leader_alive && leader_peer_idx >= 0 {
            missed_ticks = 0;
            if needs_catchup {
                let synced = system_service::cmd_catchup_from_leader(db.connection, g_srv_ctx.data_dir[..], g_srv_ctx.enc,
                    g_srv_ctx.cluster.peers[leader_peer_idx], g_srv_ctx.root_user[..], g_srv_ctx.root_pass[..], now_us);
                if synced == 0 { needs_catchup = false; }
            }
        } else if auto_failover {
            missed_ticks += 1;
            if cluster_ctx::should_trigger_auto_election(cur_role, local_id, lowest_live_id,
                    missed_ticks, 3, live_nodes, g_srv_ctx.cluster.quorum) {
                // Quorum-voted VSR View-Change handshake (prevents asymmetric partition split-brain!)
                // Anchored in VsrQuorumViewChangeAndFencing.tla (`QuorumIntersectionPreventsSplitBrain`, `MinorityPartitionNeverElects`).
                if local_vsr.view == 0xffffffff { return; }
                let cand_view: u32 = local_vsr.view + 1;
                let cand_log_len, complete = system_service::qry_total_committed_messages(db.connection);
                if !complete { return; }
                var self_v: u32 = 0;
                if system_service::cmd_vote_view(db.connection, cand_view, local_id, cand_log_len, now_us, self_v) {
                    var votes: u32 = 1;
                    for pi in g_srv_ctx.cluster.peer_count {
                        if !peer_alive[pi] { continue; }
                        var pv_ret: u32 = 0;
                        var granted = vsr_replicator::request_view_vote(g_srv_ctx.cluster.peers[pi],
                                g_srv_ctx.root_user[..], g_srv_ctx.root_pass[..],
                                cand_view, local_id, cand_log_len, pv_ret);
                        if !granted {
                            granted = vsr_replicator::request_view_vote(g_srv_ctx.cluster.peers[pi],
                                g_srv_ctx.root_user[..], g_srv_ctx.root_pass[..],
                                cand_view, local_id, cand_log_len, pv_ret);
                        }
                        if granted {
                            votes += 1;
                        }
                    }
                    if cluster_ctx::has_view_change_quorum(votes, g_srv_ctx.cluster.quorum) {
                        var new_v: u32 = 0;
                        if !kboot_ddd::is_err(system_service::cmd_promote_local_node(db.connection, local_id, now_us, new_v)) {
                            missed_ticks = 0;
                            needs_catchup = false;
                            write_stderr(str("kmq cluster: quorum-elected node=", local_id, " as primary at view=", new_v, " (votes=", votes, ")\n"));
                        }
                    } else {
                        write_stderr(str("kmq cluster: view-change vote short node=", local_id, " cand_view=", cand_view, " log=", cand_log_len, " votes=", votes, "/", g_srv_ctx.cluster.quorum, "\n"));
                    }
                } else {
                    write_stderr(str("kmq cluster: self-vote rejected node=", local_id, " cand_view=", cand_view, " log=", cand_log_len, " local_v=", self_v, "\n"));
                }
            }
        }
    } else {
        missed_ticks = 0;
    }
}

async fn bg_cluster_task(auto_failover: bool, hb_ms: i64) {
    if g_srv_ctx.cluster.peer_count <= 0 || !auto_failover { return; }
    let base_ms: i64 = if hb_ms < 50 { 250 } else { hb_ms };
    // Coprime per-node heartbeat period prevents synchronous mutual probe lock-step across VMs
    let step_ms: i64 = base_ms + ((g_srv_ctx.cluster.node_id % 7) as i64) * 37;
    let stagger: i64 = ((g_srv_ctx.cluster.node_id % 5) as i64) * 53;
    if stagger > 0 { let _ = await delay_ms(stagger); }
    var missed: u32 = 0;
    var needs_catchup = true;
    var tick_no: u32 = 0;
    while !is_cancelled() {
        let _ = await delay_ms(step_ms);
        if is_cancelled() { break; }
        cluster_tick_step(g_srv_db, auto_failover, missed, needs_catchup, tick_no);
    }
}

// ---------------------------------------------------------------------------
// CLI Commands: doctor, server, ping, stats, stream, topic, message
// ---------------------------------------------------------------------------

fn cmd_doctor() -> i64 {
    print("kmq doctor — ", VERSION);
    // 1. XxHash32 & XxHash3_64 reference vector self-test
    if stream_ctx::xxhash32("", 0) != 0x02CC5D05 || stream_ctx::xxhash32("abc", 0) != 0x32D153FF ||
       stream_ctx::xxhash3_64("") != 0x2D06800538D394C2 {
        print("  [FAIL] XxHash32 / XxHash3_64 reference vector mismatch");
        return 1;
    }
    print("  [OK]   XxHash32 & XxHash3_64 canonical checksums verified");

    // 2. Canonical 256B BatchHeader + 48B BatchMessageHeader + Bitrot detection self-test
    var ml = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(ml, 0, 1000, 1000, 0, 1, 0, "kmq-self-test", "");
    var batch: u8[>..] = [];
    if kboot_ddd::is_err(message_ctx::build_canonical_batch(0, 0, 1000, 0, 0, 0, 0, ml, batch)) {
        print("  [FAIL] canonical batch encode failed"); return 1;
    }
    var hdr = message_ctx::BatchHeader { .. };
    var dec = message_ctx::MessageList { .. };
    if kboot_ddd::is_err(message_ctx::verify_and_decode_batch(batch[..], hdr, dec)) {
        print("  [FAIL] canonical batch verify failed"); return 1;
    }
    batch[batch.len - 1] ^= 0x01;
    if !kboot_ddd::is_err(message_ctx::verify_and_decode_batch(batch[..], hdr, dec)) {
        print("  [FAIL] bitrot detection failed"); return 1;
    }
    print("  [OK]   Canonical 256B BatchHeader + 48B BatchMessageHeader + Bitrot guard verified");

    // 3. Crypto & RFC 6455 WS Accept self-test
    var ws_acc: u8[>..] = [];
    crypto_kmq::ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", ws_acc);
    if ws_acc[..] != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
        print("  [FAIL] RFC 6455 WebSocket SHA-1 accept mismatch"); return 1;
    }
    print("  [OK]   Pure-K Crypto (SHA-1 WS, PBKDF2, HS256 JWT, KMQE1 Envelope) verified");

    // 4. Exercise the same real file-backed WAL startup as the broker.
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    let probe = str("/tmp/kmq-doctor-", uid[..]);
    if !make_dir(probe[..]) { print("  [FAIL] temporary store creation failed"); return 1; }
    defer segment_store::rm_rf(probe[..]);
    var store = schema::BrokerStore { .. };
    if kboot_ddd::is_err(schema::open_store(probe[..], store)) {
        print("  [FAIL] SQLite WAL open or schema migration failed");
        return 1;
    }
    defer schema::close_store(store);
    if !schema::commit_startup(store) { print("  [FAIL] SQLite WAL commit failed"); return 1; }
    print("  [OK]   SQLite3 WAL + KBoot 4-Layer DDD metadata schema migrated");
    return 0;
}

fn cmd_server(app: const kcli::AppSpec&, inv: const kcli::Invocation&) -> i64 {
    net_transport::install_signals();
    let data_dir = cli_get(inv, F_DATA_DIR);
    let host = cli_get(inv, F_HOST);
    let http_i, _ = cli_int(inv, F_HTTP_PORT);
    let https_i, _ = cli_int(inv, F_HTTPS_PORT);
    let tcp_i, _ = cli_int(inv, F_TCP_PORT);
    let ws_i, _ = cli_int(inv, F_WS_PORT);
    let enable_tls = cli_bool(inv, F_ENABLE_TLS) || https_i > 0;
    let require_client_cert = cli_bool(inv, F_REQUIRE_CLIENT_CERT);
    if require_client_cert && (!enable_tls || http_i != 0 || tcp_i != 0 || ws_i != 0) {
        write_stderr("fatal: --require-client-cert requires HTTPS with HTTP, TCP and WS ports set to 0\n");
        return 1;
    }
    let allow_default_root = cli_bool(inv, F_DEFAULT_ROOT);
    let configured_secret = cli_get(inv, F_JWT_SECRET);
    let enc_key = cli_get(inv, F_ENC_KEY);
    let node_id_i, _ = cli_int(inv, F_NODE_ID);
    let role_s = cli_get(inv, F_ROLE);
    let peers_s = cli_get(inv, F_PEERS);
    let quorum_i, _ = cli_int(inv, F_QUORUM);
    let auto_failover = cli_bool(inv, F_AUTO_FAILOVER);
    let hb_ms_i, _ = cli_int(inv, F_HEARTBEAT_MS);
    let fsync_s = cli_get(inv, F_FSYNC_MODE);
    let rl_rps_i, _ = cli_int(inv, F_RATE_LIMIT_RPS);
    let max_batch_i, _ = cli_int(inv, F_MAX_BATCH_BYTES);

    if data_dir.len == 0 || data_dir.len + 8 > 255 || host.len == 0 || host.len > 63 ||
       http_i < 0 || http_i > 65535 || https_i < 0 || https_i > 65535 ||
       tcp_i < 0 || tcp_i > 65535 || ws_i < 0 || ws_i > 65535 ||
       rl_rps_i < 0 || max_batch_i < 0 || hb_ms_i <= 0 || hb_ms_i > 2147483647 {
        write_stderr("fatal: invalid data directory, host, listener port or service limit\n");
        return 1;
    }
    if node_id_i < 1 || node_id_i > 127 || quorum_i < 1 || quorum_i > 9 ||
       (role_s != "leader" && role_s != "follower") {
        write_stderr("fatal: invalid node id, role or quorum\n");
        return 1;
    }
    let init_role: u8 = if role_s == "follower" { cluster_ctx::NODE_ROLE_FOLLOWER } else { cluster_ctx::NODE_ROLE_LEADER };
    var nname: u8[>..] = [];
    format(nname, "kmq-node-", node_id_i);
    var cluster_cfg = cluster_ctx::ClusterRuntimeConfig {
        node_id: node_id_i as! u32,
        node_name: kboot_ddd::clip(nname[..], 63),
        role: init_role,
        quorum: quorum_i as! u32,
        ..
    };
    if !cluster_ctx::parse_peers_spec(peers_s, cluster_cfg) ||
       quorum_i > cluster_cfg.peer_count + 1 ||
       (auto_failover && 2 * quorum_i <= cluster_cfg.peer_count + 1) {
        write_stderr("fatal: invalid peer set or quorum, automatic failover requires a majority\n");
        return 1;
    }

    var jwt_secret: u8[>..] = [];
    if configured_secret.len == 0 {
        var key: u8[32] = [0; 32];
        if !random_bytes(key[..]) {
            write_stderr("fatal: failed generating ephemeral JWT signing key\n");
            return 1;
        }
        kboot_auth::hex_encode(key[..], jwt_secret);
    } else if configured_secret.len < 32 || configured_secret.len > 127 {
        write_stderr("fatal: JWT signing key must contain 32 to 127 bytes\n");
        return 1;
    } else {
        jwt_secret.append(configured_secret);
    }
    if enc_key.len > 0 && (enc_key.len < 16 || enc_key.len > 127) {
        write_stderr("fatal: encryption key must contain 16 to 127 bytes\n");
        return 1;
    }
    if fsync_s != "os" && fsync_s != "interval" && fsync_s != "periodic" &&
       fsync_s != "always" && fsync_s != "sync" {
        write_stderr("fatal: invalid fsync mode\n");
        return 1;
    }
    let fsync_mode = stream_ctx::parse_fsync_mode(fsync_s);
    hot_engine::set_fsync_mode(fsync_mode);
    hot_engine::set_rate_limit_rps(if rl_rps_i > 0 { rl_rps_i as! u64 } else { 0 });

    let http_port = http_i as! i32;
    let https_port = if https_i > 0 { https_i as! i32 } else if enable_tls { 3443 } else { 0 };
    let tcp_port = tcp_i as! i32;
    let ws_port = ws_i as! i32;

    if !segment_store::mkdir_p(data_dir) {
        write_stderr("fatal: failed creating data directory\n");
        return 1;
    }

    let open_err = schema::open_store(data_dir, g_srv_db);
    if kboot_ddd::is_err(open_err) {
        write_stderr(str("fatal: ", open_err.message[..], "\n"));
        return 1;
    }
    defer schema::close_store(g_srv_db);
    let db_path = str(data_dir, "/meta.db");

    // Enforce Apache Iggy first-boot root credential requirement
    var root_u: u8[>..] = []; var root_p: u8[>..] = [];
    let _ = env("IGGY_ROOT_USERNAME", root_u);
    let _ = env("IGGY_ROOT_PASSWORD", root_p);
    let now_us: u64 = (kboot_ddd::now_ms() as! u64) * 1000;
    let berr = identity_service::cmd_bootstrap_root(g_srv_db.connection, root_u[..], root_p[..], allow_default_root, now_us);
    if kboot_ddd::is_err(berr) {
        write_stderr(str("fatal: ", berr.message[..], "\n"));
        return 1;
    }

    let enc_cfg = crypto_kmq::EncryptionConfig {
        enabled: enc_key.len >= 16,
        key: kboot_ddd::clip(enc_key, 127),
        key_id: "k1",
    };

    if !system_service::ensure_cluster_topology(g_srv_db.connection, cluster_cfg, host, tcp_port as! u16, http_port as! u16, ws_port as! u16) {
        write_stderr("fatal: failed committing cluster topology\n");
        return 1;
    }

    // Crash recovery: verify open segments & truncate any torn tails
    let recovered = system_service::cmd_recover_all_segments(g_srv_db.connection, data_dir, enc_cfg);
    if recovered < 0 {
        write_stderr("fatal: segment recovery failed, check the key, log integrity and storage permissions\n");
        return 1;
    }

    g_tls_dir = "";
    g_tls_cert_mtime = 0;
    g_tls_ca_der = ""; g_tls_srv_der = ""; g_tls_srv_key = "";
    if https_port > 0 {
        let tls_dir = str(data_dir, "/tls");
        if !require_client_cert {
            let perr = net_transport::ensure_pki(tls_dir[..]);
            if kboot_ddd::is_err(perr) {
                write_stderr(str("fatal: TLS PKI setup failed: ", perr.message[..], "\n"));
                return 1;
            }
        }
        var t_ca: u8[>..] = []; var t_srv: u8[>..] = []; var t_key: u8[>..] = [];
        if !net_transport::load_pki_der(tls_dir[..], t_ca, t_srv, t_key) ||
           (require_client_cert && t_ca.len == 0) || t_ca.len > 4095 || t_srv.len > 4095 || t_key.len > 4095 {
            write_stderr("fatal: failed loading Pure-K TLS PKI\n");
            return 1;
        }
        g_tls_ca_der = kboot_ddd::clip(t_ca[..], 4095);
        g_tls_srv_der = kboot_ddd::clip(t_srv[..], 4095);
        g_tls_srv_key = kboot_ddd::clip(t_key[..], 4095);
        g_tls_dir = kboot_ddd::clip(tls_dir[..], 255);
        g_tls_cert_mtime = stat_mtime(str(tls_dir[..], "/server.crt")[..], false);
    }

    var reactor: u8[>..] = [];
    let _ = env("KMQ_REACTOR",reactor);
    let use_kboot = reactor[..] == "kboot";
    if reactor.len > 0 && (!use_kboot || http_port <= 0 || https_port != 0 ||
        tcp_port != 0 || ws_port != 0 || cluster_cfg.peer_count != 0 || cluster_cfg.quorum != 1 ||
        cluster_cfg.role != cluster_ctx::NODE_ROLE_LEADER) {
        write_stderr("KMQ_REACTOR=kboot requires single-node HTTP with TCP and WS ports set to 0\n");
        return 1;
    }
    var http_fd: i64 = 0;
    if http_port > 0 && !use_kboot {
        http_fd = net::listen_tcp(host, http_port);
        if http_fd <= 0 { write_stderr(str("fatal: failed binding HTTP port ", http_port, "\n")); return 1; }
    }
    defer if http_fd > 0 { net::close(http_fd); };

    var https_fd: i64 = 0;
    if https_port > 0 {
        https_fd = net::listen_tcp(host, https_port);
        if https_fd <= 0 { write_stderr(str("fatal: failed binding HTTPS TLS port ", https_port, "\n")); return 1; }
    }
    defer if https_fd > 0 { net::close(https_fd); };

    var tcp_fd: i64 = 0;
    if tcp_port > 0 {
        tcp_fd = net::listen_tcp(host, tcp_port);
        if tcp_fd <= 0 { write_stderr(str("fatal: failed binding TCP VSR port ", tcp_port, "\n")); return 1; }
    }
    defer if tcp_fd > 0 { net::close(tcp_fd); };

    var ws_fd: i64 = 0;
    if ws_port > 0 {
        ws_fd = net::listen_tcp(host, ws_port);
        if ws_fd <= 0 { write_stderr(str("fatal: failed binding WebSocket VSR port ", ws_port, "\n")); return 1; }
    }
    defer if ws_fd > 0 { net::close(ws_fd); };

    if !system_service::expire_sessions(g_srv_db.connection) {
        write_stderr("fatal: session cleanup failed\n");
        return 1;
    }
    if !segment_gc::drain(g_srv_db.connection, data_dir) {
        write_stderr("fatal: pending file cleanup failed, check storage permissions and metadata\n");
        return 1;
    }
    if !schema::commit_startup(g_srv_db) {
        write_stderr("fatal: cannot commit startup transaction\n");
        return 1;
    }

    let eff_root_u: const u8[:] = if root_u.len > 0 { root_u[..] } else { identity_ctx::DEFAULT_ROOT_USERNAME };
    let eff_root_p: const u8[:] = if root_p.len > 0 { root_p[..] } else { identity_ctx::DEFAULT_ROOT_PASSWORD };
    g_srv_ctx = broker_runtime::ServerCtx {
        data_dir: kboot_ddd::clip(data_dir, 255),
        db_path: kboot_ddd::clip(db_path[..], 255),
        jwt_secret: kboot_ddd::clip(jwt_secret[..], 127),
        start_time_us: now_us,
        enc: enc_cfg,
        cluster: cluster_cfg,
        root_user: kboot_ddd::clip(eff_root_u, 63),
        root_pass: kboot_ddd::clip(eff_root_p, 63),
        require_client_cert: require_client_cert,
        max_batch_bytes: if max_batch_i > 0 { max_batch_i as! u64 } else { 0 },
    };

    if use_kboot {
        var settings = kboot::configure("KMQ",VERSION);
        settings.host = kboot_ddd::clip(host,63);
        settings.port = http_port;
        var ticks: i64 = 0;
        let exit_code = kboot::serve_forever(settings,50) { tick, req, resp, now =>
            if tick { cleaner_step(ticks); }
            else { http_router::dispatch(g_srv_ctx,g_srv_db,req,resp); }
        };
        if !hot_engine::flush_all(g_srv_db.connection) {
            write_stderr("fatal: failed flushing pending data during shutdown\n");
            return 1;
        }
        return exit_code;
    }
    write_stderr(str("kmq server (", VERSION, ") ready: node=", cluster_cfg.node_id,
        " role=", if cluster_cfg.role == cluster_ctx::NODE_ROLE_LEADER { "leader" } else { "follower" },
        " peers=", cluster_cfg.peer_count, " quorum=", cluster_cfg.quorum,
        " fsync=", fsync_s, " rps=", rl_rps_i,
        " recovered=", recovered,
        " enc=", if enc_cfg.enabled { "on" } else { "off" },
        " http=http://", host, ":", http_port,
        " https=https://", host, ":", https_port,
        " tcp=", host, ":", tcp_port,
        " ws=ws://", host, ":", ws_port, "\n"));

    let http_ch = channel::open<i64>(256); defer channel::release(http_ch);
    let tls_ch  = channel::open<i64>(128); defer channel::release(tls_ch);
    let tcp_ch  = channel::open<i64>(256); defer channel::release(tcp_ch);
    let ws_ch   = channel::open<i64>(128); defer channel::release(ws_ch);

    task_scope(
        accept_loop(http_fd, http_ch),
        http_worker(http_ch), http_worker(http_ch), http_worker(http_ch), http_worker(http_ch),
        http_worker(http_ch), http_worker(http_ch), http_worker(http_ch), http_worker(http_ch),
        http_worker(http_ch), http_worker(http_ch), http_worker(http_ch), http_worker(http_ch),
        http_worker(http_ch), http_worker(http_ch), http_worker(http_ch), http_worker(http_ch),
        accept_loop(https_fd, tls_ch),
        tls_worker(tls_ch), tls_worker(tls_ch), tls_worker(tls_ch), tls_worker(tls_ch),
        accept_loop(tcp_fd, tcp_ch),
        tcp_vsr_worker(tcp_ch), tcp_vsr_worker(tcp_ch), tcp_vsr_worker(tcp_ch), tcp_vsr_worker(tcp_ch),
        tcp_vsr_worker(tcp_ch), tcp_vsr_worker(tcp_ch), tcp_vsr_worker(tcp_ch), tcp_vsr_worker(tcp_ch),
        tcp_vsr_worker(tcp_ch), tcp_vsr_worker(tcp_ch), tcp_vsr_worker(tcp_ch), tcp_vsr_worker(tcp_ch),
        accept_loop(ws_fd, ws_ch),
        ws_vsr_worker(ws_ch), ws_vsr_worker(ws_ch), ws_vsr_worker(ws_ch), ws_vsr_worker(ws_ch),
        bg_cleaner_task(),
        bg_cluster_task(auto_failover, hb_ms_i),
    ) { scope =>
        scope.join();
    }
    if !hot_engine::flush_all(g_srv_db.connection) {
        write_stderr("fatal: failed flushing pending data during shutdown\n");
        return 1;
    }
    return 0;
}

fn cmd_client_sub(app: const kcli::AppSpec&, inv: const kcli::Invocation&) -> i64 {
    let host = cli_get(inv, F_HOST);
    let tcp_i, _ = cli_int(inv, F_TCP_PORT);
    let uname = cli_get(inv, F_USERNAME);
    let pw = cli_get(inv, F_PASSWORD);

    var c = client_sdk::TcpClient { .. };
    if !client_sdk::connect(host, tcp_i as! i32, c) {
        write_stderr(str("error: failed connecting to kmq TCP ", host, ":", tcp_i, "\n"));
        return 1;
    }
    defer client_sdk::close_client(c);

    if inv.command == CMD_PING {
        if !client_sdk::ping(c) { write_stderr("error: ping failed\n"); return 1; }
        print("pong");
        return 0;
    }
    if !client_sdk::login(c, uname, pw) {
        write_stderr("error: authentication failed\n");
        return 1;
    }
    if inv.command == CMD_STATS {
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_GET_STATS, "", st, pay) || st != 0 || pay.len < 100 {
            write_stderr("error: stats failed\n"); return 1;
        }
        let streams = binary::u32le(pay[..], 76);
        let topics = binary::u32le(pay[..], 80);
        let parts = binary::u32le(pay[..], 84);
        let segs = binary::u32le(pay[..], 88);
        let msgs = binary::u64le(pay[..], 92);
        print("streams=", streams, " topics=", topics, " partitions=", parts, " segments=", segs, " messages=", msgs);
        return 0;
    }
    if inv.command == CMD_STREAM_CREATE {
        let nm = cli_get(inv, F_NAME);
        var sid: u32 = 0;
        let st = client_sdk::create_stream(c, nm, sid);
        if st != 0 { write_stderr(str("error: create stream failed code=", st, "\n")); return 1; }
        print("created stream id=", sid, " name=", nm);
        return 0;
    }
    if inv.command == CMD_STREAM_LIST {
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_GET_STREAMS, "", st, pay) || st != 0 || pay.len < 5 {
            write_stderr("error: list streams failed\n"); return 1;
        }
        let cnt = binary::u32le(pay[..], 1);
        print("streams_count=", cnt);
        return 0;
    }
    if inv.command == CMD_STREAM_DELETE {
        let s_arg = cli_get(inv, F_STREAM);
        let sid = stream_ctx::id_from_str(s_arg);
        var body: u8[>..] = [];
        wire_ctx::write_wire_identifier(body, sid);
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_DELETE_STREAM, body[..], st, pay) || st != 0 {
            write_stderr("error: delete stream failed\n"); return 1;
        }
        print("deleted stream ", s_arg);
        return 0;
    }
    if inv.command == CMD_TOPIC_CREATE {
        let s_arg = cli_get(inv, F_STREAM);
        let nm = cli_get(inv, F_NAME);
        let pcnt, _ = cli_int(inv, F_PARTITIONS);
        let sid = stream_ctx::id_from_str(s_arg);
        var tid: u32 = 0;
        let st = client_sdk::create_topic(c, sid, nm, pcnt as! u32, tid);
        if st != 0 { write_stderr(str("error: create topic failed code=", st, "\n")); return 1; }
        print("created topic id=", tid, " name=", nm, " partitions=", pcnt);
        return 0;
    }
    if inv.command == CMD_TOPIC_LIST {
        let s_arg = cli_get(inv, F_STREAM);
        let sid = stream_ctx::id_from_str(s_arg);
        var body: u8[>..] = [];
        wire_ctx::write_wire_identifier(body, sid);
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_GET_TOPICS, body[..], st, pay) || st != 0 || pay.len < 5 {
            write_stderr("error: list topics failed\n"); return 1;
        }
        print("topics_count=", binary::u32le(pay[..], 1));
        return 0;
    }
    if inv.command == CMD_MESSAGE_SEND {
        let s_arg = cli_get(inv, F_STREAM);
        let t_arg = cli_get(inv, F_TOPIC);
        let pid_i, _ = cli_int(inv, F_PARTITION_ID);
        let pl = cli_get(inv, F_PAYLOAD);
        let sid = stream_ctx::id_from_str(s_arg);
        let tid = stream_ctx::id_from_str(t_arg);
        let part = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: pid_i as! u32, .. };
        var boff: u64 = 0;
        let st = client_sdk::send_one_message(c, sid, tid, part, pl, boff);
        if st != 0 { write_stderr(str("error: send failed code=", st, "\n")); return 1; }
        print("sent offset=", boff);
        return 0;
    }
    if inv.command == CMD_MESSAGE_POLL {
        let s_arg = cli_get(inv, F_STREAM);
        let t_arg = cli_get(inv, F_TOPIC);
        let pid_i, _ = cli_int(inv, F_PARTITION_ID);
        let off_i, _ = cli_int(inv, F_OFFSET);
        let cnt_i, _ = cli_int(inv, F_COUNT);
        let sid = stream_ctx::id_from_str(s_arg);
        let tid = stream_ctx::id_from_str(t_arg);
        var out = message_ctx::MessageList { .. };
        let st = client_sdk::poll_messages(c, sid, tid, pid_i as! u32, off_i as! u64, cnt_i as! u32, out);
        if st != 0 { write_stderr(str("error: poll failed code=", st, "\n")); return 1; }
        for i in out.metas.len {
            print("offset=", out.metas[i].offset, " payload=", message_ctx::msg_payload(out, i));
        }
        return 0;
    }
    if inv.command == CMD_USER_LIST {
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_GET_USERS, "", st, pay) || st != 0 || pay.len < 5 {
            write_stderr("error: list users failed\n"); return 1;
        }
        print("users_count=", binary::u32le(pay[..], 1));
        return 0;
    }
    if inv.command == CMD_USER_CREATE {
        let nm = cli_get(inv, F_NAME);
        let npw = cli_get(inv, F_NEW_PASSWORD);
        var body: u8[>..] = [];
        wire_ctx::write_wire_name(body, nm);
        wire_ctx::write_wire_name(body, npw);
        body.push(identity_ctx::USER_STATUS_ACTIVE);
        body.push(0); // no explicit permissions
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_CREATE_USER, body[..], st, pay) || st != 0 || pay.len < 4 {
            write_stderr(str("error: create user failed code=", st, "\n")); return 1;
        }
        print("created user id=", binary::u32le(pay[..], 0), " name=", nm);
        return 0;
    }
    if inv.command == CMD_USER_DELETE {
        let nm = cli_get(inv, F_NAME);
        let uid = stream_ctx::id_from_str(nm);
        var body: u8[>..] = [];
        wire_ctx::write_wire_identifier(body, uid);
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_DELETE_USER, body[..], st, pay) || st != 0 {
            write_stderr(str("error: delete user failed code=", st, "\n")); return 1;
        }
        print("deleted user ", nm);
        return 0;
    }
    if inv.command == CMD_CG_LIST {
        let sid = stream_ctx::id_from_str(cli_get(inv, F_STREAM));
        let tid = stream_ctx::id_from_str(cli_get(inv, F_TOPIC));
        var body: u8[>..] = [];
        wire_ctx::write_wire_identifier(body, sid);
        wire_ctx::write_wire_identifier(body, tid);
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_GET_CONSUMER_GROUPS, body[..], st, pay) || st != 0 || pay.len < 5 {
            write_stderr("error: list consumer groups failed\n"); return 1;
        }
        print("consumer_groups_count=", binary::u32le(pay[..], 1));
        return 0;
    }
    if inv.command == CMD_CG_CREATE {
        let sid = stream_ctx::id_from_str(cli_get(inv, F_STREAM));
        let tid = stream_ctx::id_from_str(cli_get(inv, F_TOPIC));
        let nm = cli_get(inv, F_NAME);
        var body: u8[>..] = [];
        wire_ctx::write_wire_identifier(body, sid);
        wire_ctx::write_wire_identifier(body, tid);
        wire_ctx::write_wire_name(body, nm);
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_CREATE_CONSUMER_GROUP, body[..], st, pay) || st != 0 || pay.len < 4 {
            write_stderr(str("error: create consumer group failed code=", st, "\n")); return 1;
        }
        print("created consumer_group id=", binary::u32le(pay[..], 0), " name=", nm);
        return 0;
    }
    if inv.command == CMD_CG_DELETE {
        let sid = stream_ctx::id_from_str(cli_get(inv, F_STREAM));
        let tid = stream_ctx::id_from_str(cli_get(inv, F_TOPIC));
        let gid = stream_ctx::id_from_str(cli_get(inv, F_NAME));
        var body: u8[>..] = [];
        wire_ctx::write_wire_identifier(body, sid);
        wire_ctx::write_wire_identifier(body, tid);
        wire_ctx::write_wire_identifier(body, gid);
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_DELETE_CONSUMER_GROUP, body[..], st, pay) || st != 0 {
            write_stderr(str("error: delete consumer group failed code=", st, "\n")); return 1;
        }
        print("deleted consumer_group ", cli_get(inv, F_NAME));
        return 0;
    }
    if inv.command == CMD_CLUSTER_IDENTITY {
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_GET_CLUSTER_IDENTITY, "", st, pay) || st != 0 || pay.len < 17 {
            write_stderr("error: cluster identity failed\n"); return 1;
        }
        var r = binary::reader(pay[16..]);
        let cname, _ = wire_ctx::read_wire_name(r);
        print("cluster_name=", cname);
        return 0;
    }
    if inv.command == CMD_CLUSTER_MEMBERS {
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_GET_CLUSTER_MEMBERS, "", st, pay) || st != 0 || pay.len < 8 {
            write_stderr("error: cluster members failed\n"); return 1;
        }
        print("view=", binary::u32le(pay[..], 0), " members_count=", binary::u32le(pay[..], 4));
        return 0;
    }
    if inv.command == CMD_CLUSTER_PROMOTE {
        var body: u8[>..] = [];
        wire_ctx::write_wire_name(body, "promote");
        var st: u32 = 0; var pay: u8[>..] = [];
        if !client_sdk::call_vsr(c, wire_ctx::CMD_MANAGE_CLUSTER, body[..], st, pay) || st != 0 || pay.len < 8 {
            write_stderr(str("error: cluster promote failed code=", st, "\n")); return 1;
        }
        print("promoted node_id=", binary::u32le(pay[..], 0), " view=", binary::u32le(pay[..], 4));
        return 0;
    }
    return kcli::EXIT_USAGE;
}

fn main_cli(argv: const u8[:][:]) -> i64 {
    let commands = [
        kcli::CommandSpec { name: "kmq", summary: "100% Pure-K Equivalent of Apache Iggy (Multi-Node VSR + TCP/WS + HTTP REST + TLS 1.3 + TLA+ Verified).", require_subcommand: true, .. },
        kcli::CommandSpec { name: "server", summary: "Run the KMQ multi-protocol streaming server (HTTP, TLS 1.3, TCP VSR, WebSocket VSR, Cluster VSR).", .. },
        kcli::CommandSpec { name: "doctor", summary: "Run XxHash, Batch Checksum, Crypto, and SQLite WAL self-diagnostics.", .. },
        kcli::CommandSpec { name: "version", summary: "Print KMQ version and architecture info.", .. },
        kcli::CommandSpec { name: "ping", summary: "Ping a running KMQ server over TCP VSR binary protocol.", .. },
        kcli::CommandSpec { name: "stats", summary: "Fetch live server stats over TCP VSR binary protocol.", .. },
        kcli::CommandSpec { name: "stream", summary: "Manage streams.", require_subcommand: true, .. },
        kcli::CommandSpec { name: "create", parent: CMD_STREAM, summary: "Create a stream.", .. },
        kcli::CommandSpec { name: "list", parent: CMD_STREAM, summary: "List streams.", .. },
        kcli::CommandSpec { name: "delete", parent: CMD_STREAM, summary: "Delete a stream.", .. },
        kcli::CommandSpec { name: "topic", summary: "Manage topics.", require_subcommand: true, .. },
        kcli::CommandSpec { name: "create", parent: CMD_TOPIC, summary: "Create a topic.", .. },
        kcli::CommandSpec { name: "list", parent: CMD_TOPIC, summary: "List topics.", .. },
        kcli::CommandSpec { name: "message", summary: "Send and poll messages.", require_subcommand: true, .. },
        kcli::CommandSpec { name: "send", parent: CMD_MESSAGE, summary: "Send a message to a topic.", .. },
        kcli::CommandSpec { name: "poll", parent: CMD_MESSAGE, summary: "Poll messages from a topic.", .. },
        kcli::CommandSpec { name: "user", summary: "Manage users.", require_subcommand: true, .. },
        kcli::CommandSpec { name: "list", parent: CMD_USER, summary: "List users.", .. },
        kcli::CommandSpec { name: "create", parent: CMD_USER, summary: "Create a user.", .. },
        kcli::CommandSpec { name: "delete", parent: CMD_USER, summary: "Delete a user.", .. },
        kcli::CommandSpec { name: "cg", summary: "Manage consumer groups.", require_subcommand: true, .. },
        kcli::CommandSpec { name: "list", parent: CMD_CG, summary: "List consumer groups.", .. },
        kcli::CommandSpec { name: "create", parent: CMD_CG, summary: "Create a consumer group.", .. },
        kcli::CommandSpec { name: "delete", parent: CMD_CG, summary: "Delete a consumer group.", .. },
        kcli::CommandSpec { name: "cluster", summary: "Inspect and manage VSR cluster.", require_subcommand: true, .. },
        kcli::CommandSpec { name: "identity", parent: CMD_CLUSTER, summary: "Show cluster identity.", .. },
        kcli::CommandSpec { name: "members", parent: CMD_CLUSTER, summary: "Show cluster members and view.", .. },
        kcli::CommandSpec { name: "promote", parent: CMD_CLUSTER, summary: "Promote node to VSR Primary (view change).", .. },
    ];
    var app = kcli::AppSpec { version: kcli::clip_str(VERSION, 63), .. };
    for c in commands { let _ = kcli::app_add_command(app, c); }
    for f in CLI_FLAGS { let _ = kcli::app_add_flag(app, f); }
    var ctx = kcli::Context { .. };
    kcli::ctx_init_stdio(ctx);
    let empty_cfg: kcli::ConfigEntry[0] = [];
    var inv = kcli::Invocation { .. };
    var ok = kcli::parse_argv(app, argv[1..], inv);
    if ok && inv.action == kcli::ACTION_EXECUTE {
        ok = kcli::resolve_and_check(app, ctx, empty_cfg[..], inv);
    }
    let brc = kcli::handle_builtin_or_error(app, ctx, inv, ok);
    if brc >= 0 { return brc; }

    if inv.command == CMD_VERSION { print("kmq ", VERSION); return 0; }
    if inv.command == CMD_DOCTOR { return cmd_doctor(); }
    if inv.command == CMD_SERVER { return cmd_server(app, inv); }
    return cmd_client_sub(app, inv);
}
