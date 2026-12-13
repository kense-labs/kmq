// Unit Tests: KMQ Infrastructure Layer
// Covers: SHA-1 / RFC 6455 WS Accept, PBKDF2, HS256 JWT, PAT, KMQE1 Encryption-at-Rest,
// SQLite WAL Schema + VSR Op, On-Disk Segment Log & 24B Sparse Index, Bitrot & Torn-Tail Recovery,
// WebSocket & VSR Binary Framing.

import std;
import os;
import kboot_ddd;
import kboot_orm;
import kmq from "..";
import kmq.src.domain.identity_ctx;
import kmq.src.domain.stream_ctx;
import kmq.src.domain.message_ctx;
import kmq.src.domain.wire_ctx;
import kmq.src.infrastructure.crypto_kmq;
import kmq.src.infrastructure.schema;
import kmq.src.infrastructure.segment_store;
import kmq.src.infrastructure.net_transport;

fn test_crypto_jwt_pat_and_encryption() {
    // Official RFC 6455 §1.3 WebSocket Sec-WebSocket-Accept vector!
    var ws_acc: u8[>..] = [];
    crypto_kmq::ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", ws_acc);
    assert(ws_acc[..] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

    // Password PBKDF2 hash & verify
    var pwh: u8[>..] = [];
    crypto_kmq::hash_password("iggy", pwh);
    assert(crypto_kmq::verify_password("iggy", pwh[..]));
    assert(!crypto_kmq::verify_password("wrong", pwh[..]));

    // PAT generation & hashing
    var pat_raw: u8[>..] = []; var pat_h: u8[>..] = [];
    crypto_kmq::generate_pat_token(pat_raw, pat_h);
    assert(starts_with(pat_raw[..], "iggy_pat_") && pat_h.len == 64);
    var pat_h2: u8[>..] = [];
    crypto_kmq::hash_pat_token(pat_raw[..], pat_h2);
    assert(pat_h[..] == pat_h2[..]);

    // JWT issue, verify, expired rejection, wrong secret rejection
    let secret = "kmq-jwt-test-secret-key-2026";
    var tok: u8[>..] = []; var exp: u64 = 0; var jti: u8[>..] = [];
    crypto_kmq::jwt_issue(7, 3, secret, 1700000000, 600, tok, exp, jti);
    assert(exp == 1700000600 && jti.len == 36);
    var claims = crypto_kmq::JwtClaims { .. };
    assert(!kboot_ddd::is_err(crypto_kmq::jwt_verify(tok[..], secret, 1700000100, claims)));
    assert(claims.user_id == 7 && claims.access_revision == 3 && claims.jti[..] == jti[..]);
    let exp_err = crypto_kmq::jwt_verify(tok[..], secret, 1700000700, claims);
    assert(kboot_ddd::is_err(exp_err) && identity_ctx::domain_err_code(exp_err) == identity_ctx::ERR_JWT_EXPIRED);
    assert(kboot_ddd::is_err(crypto_kmq::jwt_verify(tok[..], "bad-secret", 1700000100, claims)));

    // KMQE1 authenticated encryption at rest + tamper rejection
    let ekey = "0123456789abcdef0123456789abcdef";
    let pt = "TOP_SECRET_IGGY_MESSAGE_PAYLOAD";
    var env: u8[>..] = [];
    assert(!kboot_ddd::is_err(crypto_kmq::encrypt_envelope(ekey, "k1", pt, env)));
    assert(crypto_kmq::is_encrypted_envelope(env[..]));
    assert(find(env[..], "TOP_SECRET") < 0); // zero plaintext leakage!
    var dec: u8[>..] = [];
    assert(!kboot_ddd::is_err(crypto_kmq::decrypt_envelope(ekey, env[..], dec)));
    assert(dec[..] == pt);
    // Flip 1 bit in ciphertext -> MAC must fail!
    env[env.len - 35] ^= 0x01;
    assert(kboot_ddd::is_err(crypto_kmq::decrypt_envelope(ekey, env[..], dec)));
}

fn test_segment_store_index_bitrot_encryption_and_crash_recovery() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = [];
    format(tmp, "/tmp/kmq-seg-test-", uid[..]);
    assert(os::make_dir_all(tmp[..]));
    defer os::remove_dir_all(tmp[..]);

    let no_enc = crypto_kmq::EncryptionConfig { enabled: false, .. };
    var pos: u64 = 0;

    // Append 2 batches (offsets 0..1 and 2..3)
    var m1 = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(m1, 0, 1000, 1000, 0, 1, 0, "msg-0", "");
    message_ctx::msg_list_push(m1, 0, 1010, 1000, 0, 2, 0, "msg-1", "");
    var b1: u8[>..] = [];
    assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(0, 0, 1000, 0, 0, 0, 0, m1, b1)));
    var w1: u64 = 0;
    assert(!kboot_ddd::is_err(segment_store::append_batch(tmp[..], 1, 1, 0, 0, pos, 0, 1000, b1[..], no_enc, true, w1)));
    pos += w1;

    var m2 = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(m2, 0, 2000, 2000, 0, 3, 0, "msg-2", "hdr2");
    message_ctx::msg_list_push(m2, 0, 2010, 2000, 0, 4, 0, "msg-3", "");
    var b2: u8[>..] = [];
    assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(0, 2, 2000, 0, 0, 0, 0, m2, b2)));
    var w2: u64 = 0;
    assert(!kboot_ddd::is_err(segment_store::append_batch(tmp[..], 1, 1, 0, 0, pos, 2, 2000, b2[..], no_enc, true, w2)));
    pos += w2;

    // Sparse index seek reading from offset 2 -> returns msg-2, msg-3
    var out = message_ctx::MessageList { .. };
    assert(!kboot_ddd::is_err(segment_store::read_segment_messages(tmp[..], 1, 1, 0, 0, 2, false, 0, 10, no_enc, out)));
    assert(out.metas.len == 2 && out.metas[0].offset == 2 && message_ctx::msg_payload(out, 0) == "msg-2");
    assert(out.metas[1].offset == 3 && message_ctx::msg_payload(out, 1) == "msg-3");

    // Simulate torn crash write at EOF (append 27 garbage bytes) -> recover_segment_tail truncates cleanly!
    var lp: u8[>..] = []; var ip: u8[>..] = [];
    segment_store::segment_paths(tmp[..], 1, 1, 0, 0, lp, ip);
    assert(append_file(lp[..], "TORN_PARTIAL_WRITE_GARBAGE!"));
    var vbytes: u64 = 0; var vmsgs: u64 = 0; var loff: u64 = 0; var trunc = false;
    assert(!kboot_ddd::is_err(segment_store::recover_segment_tail(tmp[..], 1, 1, 0, 0, no_enc, vbytes, vmsgs, loff, trunc)));
    assert(trunc && vbytes == pos && vmsgs == 4 && loff == 3);

    // After recovery, all 4 messages read cleanly!
    message_ctx::msg_list_clear(out);
    assert(!kboot_ddd::is_err(segment_store::read_segment_messages(tmp[..], 1, 1, 0, 0, 0, false, 0, 10, no_enc, out)));
    assert(out.metas.len == 4);

    // Inject silent bitrot into committed batch -> read MUST reject with ERR_INVALID_MESSAGE_CHECKSUM!
    var raw_log: u8[>..] = [];
    assert(read_file(lp[..], raw_log));
    raw_log[raw_log.len - 2] ^= 0xFF;
    assert(write_file_atomic(lp[..], raw_log[..]));
    message_ctx::msg_list_clear(out);
    let br_err = segment_store::read_segment_messages(tmp[..], 1, 1, 0, 0, 0, false, 0, 10, no_enc, out);
    assert(kboot_ddd::is_err(br_err) && identity_ctx::domain_err_code(br_err) == identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM);

    // Encrypted segment: plaintext never appears on disk, decrypts cleanly with key
    let enc = crypto_kmq::EncryptionConfig { enabled: true, key: "kmq-seg-master-key-32bytes-long!", key_id: "k1" };
    var em = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(em, 0, 3000, 3000, 0, 9, 0, "SECRET_AT_REST_MARKER_42", "");
    var eb: u8[>..] = [];
    assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(1, 0, 3000, 0, 0, 0, 0, em, eb)));
    var ew: u64 = 0;
    assert(!kboot_ddd::is_err(segment_store::append_batch(tmp[..], 1, 1, 1, 0, 0, 0, 3000, eb[..], enc, true, ew)));
    var elp: u8[>..] = []; var eip: u8[>..] = [];
    segment_store::segment_paths(tmp[..], 1, 1, 1, 0, elp, eip);
    var eraw: u8[>..] = [];
    assert(read_file(elp[..], eraw));
    assert(find(eraw[..], "SECRET_AT_REST_MARKER_42") < 0);
    message_ctx::msg_list_clear(out);
    assert(!kboot_ddd::is_err(segment_store::read_segment_messages(tmp[..], 1, 1, 1, 0, 0, false, 0, 10, enc, out)));
    assert(out.metas.len == 1 && message_ctx::msg_payload(out, 0) == "SECRET_AT_REST_MARKER_42");
}

fn test_schema_and_ws_vsr_framing() {
    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    let op1, e1 = schema::next_meta_op(db, "stream.created", 1, "s1", 100);
    let op2, e2 = schema::next_meta_op(db, "topic.created", 1, "t1", 200);
    assert(!kboot_ddd::is_err(e1) && !kboot_ddd::is_err(e2) && op1 == 1 && op2 == 2);
    var v: u32 = 0; var op: u64 = 0; var cm: u64 = 0;
    schema::read_meta_view_op(db, v, op, cm);
    assert(v == 0 && op == 2 && cm == 2);

    // WebSocket handshake + masked binary VSR frame round-trip
    var ws_in: u8[>..] = [];
    ws_in.append("GET / HTTP/1.1\r\nHost: 127.0.0.1:8092\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    var ws_resp: u8[>..] = [];
    assert(net_transport::try_ws_handshake(ws_in, ws_resp) == 1);
    assert(find(ws_resp[..], "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") >= 0);

    var vsr_f: u8[>..] = [];
    let rh = wire_ctx::VsrRequestHeader { operation: wire_ctx::VSR_OP_NON_REPLICATED, command_code: wire_ctx::CMD_PING, .. };
    wire_ctx::encode_vsr_request_frame(rh, "", vsr_f);
    var ws_wire: u8[>..] = [];
    net_transport::encode_ws_frame(net_transport::WS_OP_BINARY, vsr_f[..], ws_wire);
    var op_out: u8 = 0; var pay_out: u8[>..] = [];
    assert(net_transport::try_decode_ws_frame(ws_wire, op_out, pay_out) == 1);
    assert(op_out == net_transport::WS_OP_BINARY && pay_out.len == 256);
    var dh = wire_ctx::VsrRequestHeader { .. }; var dbod: u8[>..] = [];
    assert(net_transport::try_extract_vsr_frame(pay_out, dh, dbod) == 1);
    assert(dh.command_code == wire_ctx::CMD_PING);
}
