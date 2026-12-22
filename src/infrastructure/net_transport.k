// Infrastructure Layer: Pure-K Multi-Protocol Transport Framing
// Supports:
//  - Pure-K ECDSA P-256 X.509v3 PKI + TLS 1.3 (zero OpenSSL, via kense-labs/k-crypto-tls)
//  - HTTP/1.1 Keep-Alive Request/Response Framing (with Iggy-View & CORS)
//  - TCP 256-Byte VSR Binary Protocol Framing (Apache Iggy live wire format)
//  - RFC 6455 WebSocket Handshake & Binary Frame Codec (for Iggy WS/WSS :8092)

namespace net_transport;

import std;
import os;
import net;
import base64;
import binary;
import kboot_ddd;
import kboot_http;
import crypto_tls;
import src.domain.wire_ctx;
import src.infrastructure.crypto_kmq;

let MAX_HTTP_BODY_BYTES: i64 = 67108864; // 64 MiB

// ---------------------------------------------------------------------------
// 1. OS Signal & Cancel Helpers
// ---------------------------------------------------------------------------

fn install_signals() {
    install_cancel_handlers();
}

fn shutdown_requested() -> bool {
    return is_cancelled();
}

// ---------------------------------------------------------------------------
// 2. Pure-K ECDSA P-256 X.509v3 PKI Bootstrap (Zero OpenSSL)
// ---------------------------------------------------------------------------

fn pem_encode(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    var b64: u8[>..] = [];
    base64::encode(b64, der);
    out.append("-----BEGIN "); out.append(label); out.append("-----\n");
    var pos: i64 = 0;
    while pos < b64.len {
        let take = if b64.len - pos > 64 { 64 } else { b64.len - pos };
        out.append(b64[pos..pos + take]);
        out.push('\n');
        pos += take;
    }
    out.append("-----END "); out.append(label); out.append("-----\n");
}

fn pem_decode(pem: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let start = find(pem, "-----BEGIN ");
    if start < 0 { return false; }
    let hdr_end = find(pem[start..], "\n");
    if hdr_end < 0 { return false; }
    let body_start = start + hdr_end + 1;
    let footer = find(pem[body_start..], "-----END ");
    if footer < 0 { return false; }
    var clean: u8[>..] = [];
    for i in footer {
        let c = pem[body_start + i];
        if c != '\r' && c != '\n' && c != ' ' && c != '\t' { clean.push(c); }
    }
    return base64::decode(out, clean[..]) && out.len > 0;
}

fn der_len(out: u8[>..]&, n: i64) {
    if n < 128 { out.push(n as! u8); }
    else if n < 256 { out.push(0x81); out.push(n as! u8); }
    else { out.push(0x82); out.push(((n >> 8) & 0xff) as! u8); out.push((n & 0xff) as! u8); }
}

fn der_wrap(tag: u8, body: const u8[:], out: u8[>..]&) {
    out.push(tag);
    der_len(out, body.len);
    out.append(body);
}

fn der_name(cn: const u8[:], out: u8[>..]&) {
    let oid_cn: u8[3] = [0x55, 0x04, 0x03];
    var atv_b: u8[>..] = [];
    der_wrap(0x06, oid_cn[..], atv_b);
    der_wrap(0x0c, cn, atv_b);
    var atv: u8[>..] = [];
    der_wrap(0x30, atv_b[..], atv);
    var rdn: u8[>..] = [];
    der_wrap(0x31, atv[..], rdn);
    der_wrap(0x30, rdn[..], out);
}

fn der_ext(oid: const u8[:], critical: bool, val: const u8[:], out: u8[>..]&) {
    var b: u8[>..] = [];
    der_wrap(0x06, oid, b);
    if critical {
        let ct: u8[3] = [0x01, 0x01, 0xff];
        b.append(ct[..]);
    }
    der_wrap(0x04, val, b);
    der_wrap(0x30, b[..], out);
}

fn build_x509_p256(subj_cn: const u8[:], issuer_cn: const u8[:],
                   subj_pub65: const u8[:], signer_sec1: const u8[:],
                   is_ca: bool, out_der: u8[>..]&) -> bool {
    out_der.clear();
    if subj_pub65.len != 65 || signer_sec1.len != 121 { return false; }
    var tbs_body: u8[>..] = [];
    let v3: u8[5] = [0xa0, 0x03, 0x02, 0x01, 0x02];
    tbs_body.append(v3[..]);
    var ser_raw: u8[8] = [0; 8];
    if !random_bytes(ser_raw[..]) { return false; }
    ser_raw[0] = (ser_raw[0] & 0x7f) | 0x01;
    der_wrap(0x02, ser_raw[..], tbs_body);
    let sig_alg: u8[12] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    tbs_body.append(sig_alg[..]);
    der_name(issuer_cn, tbs_body);
    var val_b: u8[>..] = [];
    der_wrap(0x17, "250101000000Z", val_b);
    der_wrap(0x17, "361231235959Z", val_b);
    der_wrap(0x30, val_b[..], tbs_body);
    der_name(subj_cn, tbs_body);
    let spki_hdr: u8[26] = [
        0x30, 0x59, 0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00,
    ];
    tbs_body.append(spki_hdr[..]);
    tbs_body.append(subj_pub65);

    var exts_b: u8[>..] = [];
    let oid_bc: u8[3]  = [0x55, 0x1d, 0x13];
    let oid_ku: u8[3]  = [0x55, 0x1d, 0x0f];
    let oid_eku: u8[3] = [0x55, 0x1d, 0x25];
    let oid_san: u8[3] = [0x55, 0x1d, 0x11];
    if is_ca {
        let bc_ca: u8[5] = [0x30, 0x03, 0x01, 0x01, 0xff];
        der_ext(oid_bc[..], true, bc_ca[..], exts_b);
        let ku_ca: u8[4] = [0x03, 0x02, 0x01, 0x06];
        der_ext(oid_ku[..], true, ku_ca[..], exts_b);
    } else {
        let bc_ee: u8[2] = [0x30, 0x00];
        der_ext(oid_bc[..], true, bc_ee[..], exts_b);
        let ku_ee: u8[4] = [0x03, 0x02, 0x07, 0x80];
        der_ext(oid_ku[..], true, ku_ee[..], exts_b);
        let eku_srv: u8[12] = [0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
        der_ext(oid_eku[..], false, eku_srv[..], exts_b);
        var san_b: u8[>..] = [];
        der_wrap(0x82, "localhost", san_b);
        let ip127: u8[4] = [127, 0, 0, 1];
        der_wrap(0x87, ip127[..], san_b);
        var san_seq: u8[>..] = [];
        der_wrap(0x30, san_b[..], san_seq);
        der_ext(oid_san[..], false, san_seq[..], exts_b);
    }
    var exts_seq: u8[>..] = [];
    der_wrap(0x30, exts_b[..], exts_seq);
    der_wrap(0xa3, exts_seq[..], tbs_body);

    var tbs: u8[>..] = [];
    der_wrap(0x30, tbs_body[..], tbs);

    var sig_der: u8[>..] = [];
    if !crypto_tls::ecdsa_sign_p256(signer_sec1[7..39], signer_sec1[56..121], tbs[..], sig_der) { return false; }

    var cert_b: u8[>..] = [];
    cert_b.append(tbs[..]);
    cert_b.append(sig_alg[..]);
    var sig_bs: u8[>..] = [];
    sig_bs.push(0x00);
    sig_bs.append(sig_der[..]);
    der_wrap(0x03, sig_bs[..], cert_b);
    der_wrap(0x30, cert_b[..], out_der);
    return true;
}

fn mkdir_p_tls(path: const u8[:]) -> bool {
    if path.len == 0 { return false; }
    if is_dir(path) { return true; }
    var cur: u8[>..] = [];
    var i: i64 = 0;
    if path[0] == '/' || path[0] == '\\' { cur.push(path[0]); i = 1; }
    while i < path.len {
        let start = i;
        while i < path.len && path[i] != '/' && path[i] != '\\' { i += 1; }
        if i > start {
            if cur.len > 0 && cur[cur.len - 1] != '/' { cur.push('/'); }
            cur.append(path[start..i]);
            if !make_dir(cur[..]) { return false; }
        }
        while i < path.len && (path[i] == '/' || path[i] == '\\') { i += 1; }
    }
    return is_dir(path);
}

fn ensure_pki(tls_dir: const u8[:]) -> kboot_ddd::DomainError {
    if !mkdir_p_tls(tls_dir) {
        return kboot_ddd::err_infra("pki_dir", "failed creating TLS PKI directory");
    }
    let ca_crt_p  = str(tls_dir, "/ca.crt");
    let srv_crt_p = str(tls_dir, "/server.crt");
    let srv_key_p = str(tls_dir, "/server.key");
    if file_exists(ca_crt_p[..]) && file_exists(srv_crt_p[..]) && file_exists(srv_key_p[..]) {
        return kboot_ddd::ok_err();
    }
    var ca_sec1: u8[121] = [0; 121];
    if !crypto_tls::ecdsa_generate_sec1(ca_sec1[..]) {
        return kboot_ddd::err_infra("pki_keygen", "CA P-256 keygen failed");
    }
    var ca_der: u8[>..] = [];
    if !build_x509_p256("kmq-ca", "kmq-ca", ca_sec1[56..121], ca_sec1[..], true, ca_der) {
        return kboot_ddd::err_infra("pki_ca", "CA cert build failed");
    }
    var srv_sec1: u8[121] = [0; 121];
    if !crypto_tls::ecdsa_generate_sec1(srv_sec1[..]) {
        return kboot_ddd::err_infra("pki_keygen", "server P-256 keygen failed");
    }
    var srv_der: u8[>..] = [];
    if !build_x509_p256("localhost", "kmq-ca", srv_sec1[56..121], ca_sec1[..], false, srv_der) {
        return kboot_ddd::err_infra("pki_srv", "server cert build failed");
    }
    var ca_pem: u8[>..] = [];  pem_encode("CERTIFICATE", ca_der[..], ca_pem);
    var srv_pem: u8[>..] = []; pem_encode("CERTIFICATE", srv_der[..], srv_pem);
    var key_pem: u8[>..] = []; pem_encode("EC PRIVATE KEY", srv_sec1[..], key_pem);
    if !write_file_atomic(ca_crt_p[..], ca_pem[..]) ||
       !write_file_atomic(srv_crt_p[..], srv_pem[..]) ||
       !write_file_atomic(srv_key_p[..], key_pem[..]) {
        return kboot_ddd::err_infra("pki_write", "failed writing PEM files");
    }
    return kboot_ddd::ok_err();
}

fn load_pki_der(tls_dir: const u8[:], ca_der: u8[>..]&, srv_der: u8[>..]&, srv_key: u8[>..]&) -> bool {
    var ca_p: u8[>..] = []; var srv_p: u8[>..] = []; var key_p: u8[>..] = [];
    if !read_file(str(tls_dir, "/ca.crt")[..], ca_p) { return false; }
    if !read_file(str(tls_dir, "/server.crt")[..], srv_p) { return false; }
    if !read_file(str(tls_dir, "/server.key")[..], key_p) { return false; }
    return pem_decode(ca_p[..], ca_der) && pem_decode(srv_p[..], srv_der) && pem_decode(key_p[..], srv_key);
}

// ---------------------------------------------------------------------------
// 3. HTTP/1.1 Keep-Alive Request Parser & Response Formatter
// ---------------------------------------------------------------------------

fn ci_eq(a: const u8[:], b: const u8[:]) -> bool {
    return kboot_http::eq_fold(a, b);
}

// Returns: 1 = parsed one request (consumed from buf), 0 = need more bytes, -1 = bad request, -2 = payload too large
fn try_parse_http_request(buf: u8[>..]&, req: kboot_http::RequestSync&, want_close: bool&) -> i32 {
    want_close = false;
    let hdr_end = find(buf[..], "\r\n\r\n");
    if hdr_end < 0 {
        return if buf.len > 65536 { -1 } else { 0 };
    }
    let hdr_block = buf[..hdr_end];
    let first_nl = find(hdr_block, "\r\n");
    let req_line = if first_nl < 0 { hdr_block } else { hdr_block[..first_nl] };
    let sp1 = find(req_line, " ");
    if sp1 <= 0 { return -1; }
    let method = req_line[..sp1];
    let rest1 = req_line[sp1 + 1..];
    let sp2 = find(rest1, " ");
    if sp2 <= 0 { return -1; }
    let raw_target = rest1[..sp2];
    let ver = trim(rest1[sp2 + 1..]);
    if ver == "HTTP/1.0" { want_close = true; }

    var clen: i64 = 0;
    var has_clen = false;
    var is_chunked = false;
    kboot_http::req_reset(req);
    var hpos: i64 = if first_nl >= 0 { first_nl + 2 } else { hdr_end };
    while hpos < hdr_end {
        let rel_nl = find(hdr_block[hpos..], "\r\n");
        let lend = if rel_nl < 0 { hdr_end } else { hpos + rel_nl };
        let line = hdr_block[hpos..lend];
        let col = find(line, ":");
        if col <= 0 { return -1; }
        let k = trim(line[..col]);
        let v = trim(line[col + 1..]);
        if ci_eq(k, "content-length") {
            let n, ok = parse_int(v, 10);
            if !ok || n < 0 { return -1; }
            if has_clen && n != clen { return -1; }
            has_clen = true;
            clen = n;
        } else if ci_eq(k, "transfer-encoding") && kboot_http::find_fold(v, "chunked") >= 0 {
            is_chunked = true;
        } else if ci_eq(k, "connection") && ci_eq(v, "close") {
            want_close = true;
        }
        req.headers.push(kboot_http::HeaderKV {
            name: kboot_ddd::clip(k, 63),
            value: kboot_ddd::clip(v, 511),
        });
        hpos = if rel_nl < 0 { hdr_end } else { lend + 2 };
    }
    if is_chunked && has_clen { return -1; }
    if clen > MAX_HTTP_BODY_BYTES { return -2; }

    let body_start = hdr_end + 4;
    var consumed: i64 = 0;
    if !is_chunked {
        if buf.len - body_start < clen { return 0; }
        consumed = body_start + clen;
        if clen > 0 { req.body.append(buf[body_start..body_start + clen]); }
    } else {
        var cp = body_start;
        var done = false;
        while cp < buf.len {
            let nl = find(buf[cp..], "\r\n");
            if nl < 0 { return 0; }
            let sz, ok = parse_int(trim(buf[cp..cp + nl]), 16);
            if !ok || sz < 0 { return -1; }
            cp += nl + 2;
            if sz == 0 {
                if cp + 2 > buf.len { return 0; }
                consumed = cp + 2;
                done = true;
                break;
            }
            if cp + sz + 2 > buf.len { return 0; }
            req.body.append(buf[cp..cp + sz]);
            cp += sz + 2;
        }
        if !done { return 0; }
    }

    req.method = kboot_ddd::clip(method, 15);
    req.raw_target = kboot_ddd::clip(raw_target, 1023);
    let qm = find(raw_target, "?");
    let raw_path = if qm >= 0 { raw_target[..qm] } else { raw_target };
    if find(raw_path, "%") < 0 {
        req.path = kboot_ddd::clip(raw_path, 511);
    } else {
        var dp: u8[>..] = [];
        kboot_http::url_decode(raw_path, dp, false);
        req.path = kboot_ddd::clip(dp[..], 511);
    }
    req.query = if qm >= 0 { kboot_ddd::clip(raw_target[qm + 1..], 511) } else { "" };

    let rem = buf.len - consumed;
    if rem > 0 {
        for i in rem { buf[i] = buf[consumed + i]; }
        buf.resize(rem);
    } else {
        buf.clear();
    }
    return 1;
}

fn http_status_reason(status: i32) -> const u8[:] {
    if status == 200 { return "OK"; }
    if status == 201 { return "Created"; }
    if status == 202 { return "Accepted"; }
    if status == 204 { return "No Content"; }
    if status == 400 { return "Bad Request"; }
    if status == 401 { return "Unauthorized"; }
    if status == 403 { return "Forbidden"; }
    if status == 404 { return "Not Found"; }
    if status == 405 { return "Method Not Allowed"; }
    if status == 409 { return "Conflict"; }
    if status == 413 { return "Payload Too Large"; }
    if status == 429 { return "Too Many Requests"; }
    if status == 500 { return "Internal Server Error"; }
    if status == 503 { return "Service Unavailable"; }
    return "OK";
}

fn format_http_response(is_head: bool, resp: const kboot_http::ResponseSync&, keep_alive: bool, out: u8[>..]&) {
    out.clear();
    format(out, "HTTP/1.1 ", resp.status, " ", http_status_reason(resp.status), "\r\n");
    out.append("Server: KMQ/0.12.5\r\n");
    out.append("Access-Control-Allow-Origin: *\r\n");
    out.append("Access-Control-Allow-Headers: Authorization, Content-Type\r\n");
    out.append("Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\n");
    var has_cl = false;
    var has_ct = false;
    for i in resp.headers.len {
        let h = resp.headers[i];
        if ci_eq(h.name[..], "content-length") { has_cl = true; }
        if ci_eq(h.name[..], "content-type") { has_ct = true; }
        out.append(h.name[..]); out.append(": "); out.append(h.value[..]); out.append("\r\n");
    }
    if !has_ct && resp.content_type.len > 0 && resp.status != 204 {
        out.append("Content-Type: "); out.append(resp.content_type[..]); out.append("\r\n");
    }
    if !has_cl && resp.status != 204 {
        format(out, "Content-Length: ", resp.body.len, "\r\n");
    }
    out.append(if keep_alive { "Connection: keep-alive\r\n\r\n" } else { "Connection: close\r\n\r\n" });
    if !is_head && resp.status != 204 && resp.body.len > 0 {
        out.append(resp.body[..]);
    }
}

// ---------------------------------------------------------------------------
// 4. TCP 256-Byte VSR Binary Frame Extractor
// Returns: 1 = extracted 1 frame, 0 = need more bytes, -1 = invalid frame
// ---------------------------------------------------------------------------

// Zero-copy VSR frame peek with read cursor `rpos` (avoids copying 1 MB SEND bodies or memmoving pipelined buffers).
// Returns: 1 = frame ready at [rpos + 256 .. rpos + total], 0 = need more bytes, -1 = invalid frame.
fn try_peek_vsr_frame(buf: const u8[:], rpos: i64, hdr_out: wire_ctx::VsrRequestHeader&,
                      body_start_out: i64&, body_end_out: i64&) -> i32 {
    let avail = buf.len - rpos;
    if avail < wire_ctx::VSR_HEADER_SIZE { return 0; }
    let hdr, ok = wire_ctx::decode_vsr_request_header(buf[rpos..]);
    if !ok { return -1; }
    let total = hdr.size as i64;
    if avail < total { return 0; }
    hdr_out = hdr;
    body_start_out = rpos + wire_ctx::VSR_HEADER_SIZE;
    body_end_out = rpos + total;
    return 1;
}

fn consume_buf_cursor(buf: u8[>..]&, rpos: i64&, new_pos: i64) {
    if new_pos >= buf.len {
        buf.clear();
        rpos = 0;
    } else if new_pos > 65536 {
        let rem = buf.len - new_pos;
        for i in rem { buf[i] = buf[new_pos + i]; }
        buf.resize(rem);
        rpos = 0;
    } else {
        rpos = new_pos;
    }
}

fn try_extract_vsr_frame(buf: u8[>..]&, hdr_out: wire_ctx::VsrRequestHeader&, body_out: u8[>..]&) -> i32 {
    body_out.clear();
    if buf.len < wire_ctx::VSR_HEADER_SIZE { return 0; }
    let hdr, ok = wire_ctx::decode_vsr_request_header(buf[..]);
    if !ok { return -1; }
    let total = hdr.size as i64;
    if buf.len < total { return 0; }
    if total > wire_ctx::VSR_HEADER_SIZE {
        body_out.append(buf[wire_ctx::VSR_HEADER_SIZE..total]);
    }
    hdr_out = hdr;
    let rem = buf.len - total;
    if rem > 0 {
        for i in rem { buf[i] = buf[total + i]; }
        buf.resize(rem);
    } else {
        buf.clear();
    }
    return 1;
}

// ---------------------------------------------------------------------------
// 5. RFC 6455 WebSocket Handshake & Binary Frame Codec (for Iggy WS :8092)
// ---------------------------------------------------------------------------

let WS_OP_CONT: u8   = 0x0;
let WS_OP_TEXT: u8   = 0x1;
let WS_OP_BINARY: u8 = 0x2;
let WS_OP_CLOSE: u8  = 0x8;
let WS_OP_PING: u8   = 0x9;
let WS_OP_PONG: u8   = 0xA;

// Returns: 1 = upgraded (response written to resp_out, HTTP headers consumed from rbuf), 0 = need more bytes, -1 = invalid
fn try_ws_handshake(rbuf: u8[>..]&, resp_out: u8[>..]&) -> i32 {
    resp_out.clear();
    let hdr_end = find(rbuf[..], "\r\n\r\n");
    if hdr_end < 0 { return if rbuf.len > 16384 { -1 } else { 0 }; }
    let hdrs = rbuf[..hdr_end];
    var ws_key: u8[>..] = [];
    var pos: i64 = 0;
    while pos < hdr_end {
        let nl = find(hdrs[pos..], "\r\n");
        let lend = if nl < 0 { hdr_end } else { pos + nl };
        let line = hdrs[pos..lend];
        let col = find(line, ":");
        if col > 0 && ci_eq(trim(line[..col]), "sec-websocket-key") {
            ws_key.clear();
            ws_key.append(trim(line[col + 1..]));
        }
        pos = if nl < 0 { hdr_end } else { lend + 2 };
    }
    if ws_key.len == 0 { return -1; }
    var accept: u8[>..] = [];
    crypto_kmq::ws_accept_key(ws_key[..], accept);
    resp_out.append("HTTP/1.1 101 Switching Protocols\r\n");
    resp_out.append("Upgrade: websocket\r\n");
    resp_out.append("Connection: Upgrade\r\n");
    resp_out.append("Sec-WebSocket-Accept: ");
    resp_out.append(accept[..]);
    resp_out.append("\r\n\r\n");

    let consumed = hdr_end + 4;
    let rem = rbuf.len - consumed;
    if rem > 0 {
        for i in rem { rbuf[i] = rbuf[consumed + i]; }
        rbuf.resize(rem);
    } else {
        rbuf.clear();
    }
    return 1;
}

// Decode one RFC 6455 frame from rbuf. Returns: 1 = frame decoded, 0 = need more bytes, -1 = invalid
fn try_decode_ws_frame(rbuf: u8[>..]&, opcode_out: u8&, payload_out: u8[>..]&) -> i32 {
    payload_out.clear();
    if rbuf.len < 2 { return 0; }
    let b0 = rbuf[0];
    let b1 = rbuf[1];
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    var plen: i64 = b1 & 0x7F;
    var pos: i64 = 2;
    if plen == 126 {
        if rbuf.len < 4 { return 0; }
        plen = binary::u16be(rbuf[..], 2);
        pos = 4;
    } else if plen == 127 {
        if rbuf.len < 10 { return 0; }
        plen = binary::u64be(rbuf[..], 2) as i64;
        pos = 10;
    }
    if plen < 0 || plen > wire_ctx::VSR_MAX_FRAME_SIZE { return -1; }
    let mask_len: i64 = if masked { 4 } else { 0 };
    let total = pos + mask_len + plen;
    if rbuf.len < total { return 0; }
    if masked {
        let mk0 = rbuf[pos]; let mk1 = rbuf[pos + 1]; let mk2 = rbuf[pos + 2]; let mk3 = rbuf[pos + 3];
        let mks: u8[4] = [mk0, mk1, mk2, mk3];
        pos += 4;
        for i in plen {
            payload_out.push(rbuf[pos + i] ^ mks[i & 3]);
        }
    } else if plen > 0 {
        payload_out.append(rbuf[pos..pos + plen]);
    }
    opcode_out = opcode;
    let rem = rbuf.len - total;
    if rem > 0 {
        for i in rem { rbuf[i] = rbuf[total + i]; }
        rbuf.resize(rem);
    } else {
        rbuf.clear();
    }
    return 1;
}

fn encode_ws_frame(opcode: u8, payload: const u8[:], out: u8[>..]&) {
    out.push(0x80 | (opcode & 0x0F));
    let n = payload.len;
    if n < 126 {
        out.push(n as! u8);
    } else if n <= 65535 {
        out.push(126);
        binary::write_u16be(out, n as! u16);
    } else {
        out.push(127);
        binary::write_u64be(out, n as u64);
    }
    if n > 0 { out.append(payload); }
}
