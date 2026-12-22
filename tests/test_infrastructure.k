// Unit Tests: KMQ Infrastructure Layer
// Covers: SHA-1 / RFC 6455 WS Accept, PBKDF2, HS256 JWT, PAT, KMQE1 Encryption-at-Rest,
// SQLite WAL Schema + VSR Op, On-Disk Segment Log & 24B Sparse Index, Bitrot & Torn-Tail Recovery,
// WebSocket & VSR Binary Framing.

import std;
import os;
import kboot_ddd;
import kboot_orm;
import kboot_http;
import kmq from "..";
import kmq.src.domain.identity_ctx;
import kmq.src.domain.stream_ctx;
import kmq.src.domain.message_ctx;
import kmq.src.domain.wire_ctx;
import kmq.src.infrastructure.crypto_kmq;
import kmq.src.infrastructure.schema;
import kmq.src.infrastructure.metadata_store;
import kmq.src.infrastructure.segment_store;
import kmq.src.infrastructure.hot_engine;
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
    assert(crypto_kmq::generate_pat_token(pat_raw, pat_h));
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
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);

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
    var stale: u64 = 0;
    assert(kboot_ddd::is_err(segment_store::append_batch(tmp[..], 1, 1, 0, 0, 0, 2, 2000, b2[..], no_enc, true, stale)));
    assert(stale == 0 && stat_size(lp[..], false) == (pos as i64) && stat_size(ip[..], false) == 48);
    assert(kboot_ddd::is_err(segment_store::read_segment_messages(tmp[..], 1, 1, 0, 0, 2, false, 0, 10, no_enc, out, pos + 1)));
    assert(kboot_ddd::is_err(segment_store::read_segment_messages(tmp[..], 1, 1, 0, 99, 2, false, 0, 10, no_enc, out)));
    // A valid file position for the wrong batch must not skip data.
    var index: u8[>..] = [];
    assert(read_file(ip[..], index));
    message_ctx::write_u64le_at(index[..], 24, 1);
    assert(write_file_atomic(ip[..], index[..]));
    assert(kboot_ddd::is_err(segment_store::read_segment_messages(tmp[..], 1, 1, 0, 0, 1, false, 0, 10, no_enc, out)));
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

fn test_checked_sqlite_id_reservation() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    let tmp = str("/tmp/kmq-id-reservation-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);
    var db, open_err = kboot_orm::db_open_sqlite(str(tmp[..], "/meta.db")[..]);
    assert(!kboot_ddd::is_err(open_err));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    let owner: i64[1] = [1];
    let lookup = "SELECT next_stream_id FROM kmq_meta_state WHERE id=?";
    let advance = "UPDATE kmq_meta_state SET next_stream_id=next_stream_id+1 WHERE id=? AND next_stream_id=?";
    assert(!kboot_ddd::is_err(kboot_orm::db_begin(db)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "UPDATE kmq_meta_state SET next_stream_id=0")));
    assert(metadata_store::reserve_id(db, owner[..], lookup, advance) == 0);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "UPDATE kmq_meta_state SET next_stream_id=4294967295")));
    assert(metadata_store::reserve_id(db, owner[..], lookup, advance) == 0xffffffff);
    assert(metadata_store::reserve_id(db, owner[..], lookup, advance) == 0);
    assert(!kboot_ddd::is_err(kboot_orm::db_rollback(db)));
    assert(!kboot_ddd::is_err(kboot_orm::db_begin(db)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER ignore_id BEFORE UPDATE OF next_stream_id ON kmq_meta_state BEGIN SELECT RAISE(IGNORE); END")));
    assert(metadata_store::reserve_id(db, owner[..], lookup, advance) == 0);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER ignore_id")));
    assert(metadata_store::reserve_id(db, owner[..], lookup, advance) == 1);
    assert(metadata_store::reserve_id(db, owner[..], lookup, advance) == 2);
    assert(!kboot_ddd::is_err(kboot_orm::db_commit(db)));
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

fn test_hot_engine_coherency_bitrot_invalidation_and_auth_cache() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = [];
    format(tmp, "/tmp/kmq-hot-test-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    // Create partition & active segment row
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "INSERT INTO kmq_partitions (stream_id, topic_id, partition_id, created_at_us, segments_count, current_offset, has_messages, size_bytes, messages_count, incarnation, owner_generation) VALUES (1, 1, 0, 1000, 1, 0, 0, 0, 0, 1, 1)")));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "INSERT INTO kmq_segments (stream_id, topic_id, partition_id, start_offset, end_offset, size_bytes, messages_count, sealed, last_timestamp_us) VALUES (1, 1, 0, 0, 0, 0, 0, 0, 0)")));
    assert(segment_store::init_segment_files(tmp[..], 1, 1, 0, 0));

    let t = stream_ctx::TopicAggregate { stream_id: 1, topic_id: 1, partitions_count: 1, segment_max_bytes: 1048576, .. };
    let no_enc = crypto_kmq::EncryptionConfig { enabled: false, .. };
    let slot = hot_engine::load_or_get_partition(db, tmp[..], t, 0);
    assert(slot >= 0);

    // Append batch 0 (first batch flushes immediately to .log)
    var ml = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(ml, 0, 1000, 1000, 0, 1, 0, "hot-msg-0", "");
    var b0: u8[>..] = [];
    assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(0, 0, 1000, 0, 0, 0, 0, ml, b0)));
    var w0: u64 = 0;
    assert(!kboot_ddd::is_err(hot_engine::append_placed_batch(db, tmp[..], slot, 0, 1, 1000, b0[..], no_enc, w0)));
    assert(w0 == (b0.len as u64));

    // Hot raw poll hits slab directly (zero decode/re-encode!)
    var co: u64 = 0; var inc: u64 = 0; var ogen: u64 = 0; var mc: u32 = 0; var cn: u64 = 0;
    var raw_out: u8[>..] = [];
    assert(hot_engine::try_poll_hot_raw_batch(db, 1, 1, 0, 0, 10, no_enc, co, inc, ogen, mc, cn, raw_out) == 1);
    assert(mc == 1 && raw_out[..] == b0[..]);

    // External torn-tail corruption on disk MUST invalidate hot cache!
    var lp: u8[>..] = []; var ip: u8[>..] = [];
    segment_store::segment_paths(tmp[..], 1, 1, 0, 0, lp, ip);
    assert(append_file(lp[..], "EXTERNAL_CORRUPT_TAIL"));
    raw_out.clear();
    assert(hot_engine::try_poll_hot_raw_batch(db, 1, 1, 0, 0, 10, no_enc, co, inc, ogen, mc, cn, raw_out) == 0);

    // JWT auth cache hit & immediate invalidation on revocation
    let root_u = identity_ctx::UserAggregate { user_id: 0, status: identity_ctx::USER_STATUS_ACTIVE, permissions: identity_ctx::root_permissions(), .. };
    hot_engine::put_jwt_cache(db, "tok-abc", 2000, root_u);
    assert(hot_engine::check_jwt_cache_msg_perm(db, "tok-abc", 1500, true, 1, 1) == 1);
    assert(hot_engine::check_jwt_cache_msg_perm(db, "tok-abc", 2001, true, 1, 1) == 0); // expired!
    hot_engine::put_jwt_cache(db, "tok-def", 3000, root_u);
    assert(hot_engine::check_jwt_cache_msg_perm(db, "tok-def", 1500, true, 1, 1) == 1);
    hot_engine::invalidate_auth_cache();
    assert(hot_engine::check_jwt_cache_msg_perm(db, "tok-def", 1500, true, 1, 1) == 0); // invalidated!
}

fn test_streaming_cold_read_fsync_always_and_uncommitted_truncation() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = [];
    format(tmp, "/tmp/kmq-ent-infra-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);

    var db_p: u8[>..] = [];
    format(db_p, tmp[..], "/meta.db");
    var db, oerr = kboot_orm::db_open_sqlite(db_p[..]);
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "INSERT INTO kmq_partitions (stream_id, topic_id, partition_id, created_at_us, segments_count, current_offset, has_messages, size_bytes, messages_count, incarnation, owner_generation) VALUES (1, 1, 0, 1000, 1, 0, 0, 0, 0, 1, 1)")));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "INSERT INTO kmq_segments (stream_id, topic_id, partition_id, start_offset, end_offset, size_bytes, messages_count, sealed, last_timestamp_us) VALUES (1, 1, 0, 0, 0, 0, 0, 0, 0)")));
    assert(segment_store::init_segment_files(tmp[..], 1, 1, 0, 0));

    // Exercise --fsync-mode=always durability barrier + multi-batch cold streaming indexed read
    hot_engine::set_fsync_mode(stream_ctx::FSYNC_ALWAYS);
    defer hot_engine::set_fsync_mode(stream_ctx::FSYNC_OS);

    let t = stream_ctx::TopicAggregate { stream_id: 1, topic_id: 1, partitions_count: 1, segment_max_bytes: 10485760, .. };
    let no_enc = crypto_kmq::EncryptionConfig { enabled: false, .. };
    let slot = hot_engine::load_or_get_partition(db, tmp[..], t, 0);
    assert(slot >= 0);

    var rt_before = hot_engine::RuntimeMetrics { .. };
    hot_engine::read_runtime_metrics(rt_before);

    // Append 5 batches of 2 messages each (offsets 0..9)
    for bi in 5 {
        var ml = message_ctx::MessageList { .. };
        var p0: u8[>..] = []; format(p0, "cold-msg-", bi * 2);
        var p1: u8[>..] = []; format(p1, "cold-msg-", bi * 2 + 1);
        message_ctx::msg_list_push(ml, 0, 1000 + (bi as u64) * 10, 1000, 0, (bi * 2 + 1) as u64, 0, p0[..], "");
        message_ctx::msg_list_push(ml, 0, 1001 + (bi as u64) * 10, 1000, 0, (bi * 2 + 2) as u64, 0, p1[..], "");
        var bb: u8[>..] = [];
        assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(0, (bi * 2) as u64, 1000 + (bi as u64) * 10, 0, 0, 0, 0, ml, bb)));
        var w: u64 = 0;
        assert(!kboot_ddd::is_err(hot_engine::append_placed_batch(db, tmp[..], slot, (bi * 2) as u64, 2, 1000 + (bi as u64) * 10, bb[..], no_enc, w)));
        assert(w == (bb.len as u64));
    }
    var rt_after = hot_engine::RuntimeMetrics { .. };
    hot_engine::read_runtime_metrics(rt_after);
    assert(rt_after.fsyncs_total >= rt_before.fsyncs_total + 5);
    hot_engine::flush_all(db);

    // Streaming indexed cold read starting at offset 6 (must skip batches 0..2 via 24B sparse index!)
    var cold = message_ctx::MessageList { .. };
    assert(!kboot_ddd::is_err(segment_store::read_segment_messages(tmp[..], 1, 1, 0, 0, 6, false, 0, 3, no_enc, cold)));
    assert(cold.metas.len == 3);
    assert(cold.metas[0].offset == 6 && message_ctx::msg_payload(cold, 0) == "cold-msg-6");
    assert(cold.metas[2].offset == 8 && message_ctx::msg_payload(cold, 2) == "cold-msg-8");

    // Truncate uncommitted suffix past 4 messages (offsets 0..3 remain, offsets 4..9 truncated cleanly!)
    var vb: u64 = 0; var vm: u64 = 0; var lo: u64 = 0;
    assert(!kboot_ddd::is_err(segment_store::truncate_segment_to_max_msgs(tmp[..], 1, 1, 0, 0, 4, no_enc, vb, vm, lo)));
    assert(vm == 4 && lo == 3 && vb > 0);
    var after_trunc = message_ctx::MessageList { .. };
    assert(!kboot_ddd::is_err(segment_store::read_segment_messages(tmp[..], 1, 1, 0, 0, 0, false, 0, 20, no_enc, after_trunc)));
    assert(after_trunc.metas.len == 4 && after_trunc.metas[3].offset == 3);
}

fn test_checkpoint_retries_pending_writes_and_rolls_back_failed_rolls() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    let tmp = str("/tmp/kmq-dirty-checkpoint-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);
    var db, oerr = kboot_orm::db_open_sqlite(str(tmp[..], "/meta.db")[..]);
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "INSERT INTO kmq_partitions (stream_id,topic_id,partition_id,created_at_us) VALUES (1,1,0,1)")));
    assert(segment_store::init_segment_files(tmp[..], 1, 1, 0, 0));
    var lp: u8[>..] = []; var ip: u8[>..] = [];
    segment_store::segment_paths(tmp[..], 1, 1, 0, 0, lp, ip);
    let no_enc = crypto_kmq::EncryptionConfig { enabled: false, .. };
    hot_engine::set_fsync_mode(stream_ctx::FSYNC_OS);
    let topic = stream_ctx::TopicAggregate { stream_id: 1, topic_id: 1, partitions_count: 1, segment_max_bytes: 800, .. };
    let slot = hot_engine::load_or_get_partition(db, tmp[..], topic, 0);
    assert(slot >= 0);
    var msgs = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(msgs, 0, 1000, 1000, 0, 1, 0, "retry-message", "");
    var batch: u8[>..] = [];
    var written: u64 = 0;
    for i in 2 {
        batch.clear();
        assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(0, i as u64, 1000, 0, 0, 0, 0, msgs, batch)));
        assert(!kboot_ddd::is_err(hot_engine::append_placed_batch(db, tmp[..], slot, i as u64, 1, 1000, batch[..], no_enc, written)));
    }
    // Second batch is pending. Fail its disk write, then the index write,
    // then the SQLite transaction. Each retry must preserve the first batch.
    var first: u8[>..] = [];
    assert(read_file(lp[..], first) && first.len == batch.len);
    assert(delete_file(lp[..]) && make_dir(lp[..]));
    assert(!hot_engine::flush_all(db));
    assert(delete_dir(lp[..]) && write_file(lp[..], first[..]));
    assert(delete_file(ip[..]) && make_dir(ip[..]));
    assert(!hot_engine::flush_all(db));
    assert(stat_size(lp[..], false) == batch.len * 2);
    assert(delete_dir(ip[..]));
    // A torn index entry cannot be the base of another append. Keep the
    // pending pair intact until recovery (simulated here by restoring it).
    assert(write_file(ip[..], "partial"));
    assert(!hot_engine::flush_all(db));
    assert(stat_size(ip[..], false) == 7 && delete_file(ip[..]));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER reject_checkpoint BEFORE UPDATE ON kmq_partitions BEGIN SELECT RAISE(ABORT,'checkpoint'); END")));
    assert(!hot_engine::flush_all(db));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER reject_checkpoint")));
    {
        using var row = kboot_orm::db_stmt_using(db, "SELECT messages_count FROM kmq_segments");
        assert(kboot_orm::sqlite_step(row.stmt) == kboot_orm::SQLITE_ROW && kboot_orm::sqlite_col_int(row.stmt, 0) == 0);
    }
    assert(hot_engine::flush_all(db) && hot_engine::flush_all(db));
    assert(stat_size(lp[..], false) == batch.len * 2 && stat_size(ip[..], false) == 48);
    {
        using var row = kboot_orm::db_stmt_using(db, "SELECT messages_count FROM kmq_segments");
        assert(kboot_orm::sqlite_step(row.stmt) == kboot_orm::SQLITE_ROW && kboot_orm::sqlite_col_int(row.stmt, 0) == 2);
    }
    // A failed segment INSERT must leave the prior segment open and keep
    // the same next offset for a subsequent retry.
    batch.clear();
    assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(0, 2, 1000, 0, 0, 0, 0, msgs, batch)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER reject_roll BEFORE INSERT ON kmq_segments BEGIN SELECT RAISE(ABORT,'roll'); END")));
    assert(kboot_ddd::is_err(hot_engine::append_placed_batch(db, tmp[..], slot, 2, 1, 1000, batch[..], no_enc, written)));
    assert(written == 0 && hot_engine::slot_next_base_offset(slot) == 2);
    {
        using var row = kboot_orm::db_stmt_using(db, "SELECT sealed FROM kmq_segments WHERE start_offset=0");
        assert(kboot_orm::sqlite_step(row.stmt) == kboot_orm::SQLITE_ROW && kboot_orm::sqlite_col_int(row.stmt, 0) == 0);
    }
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER reject_roll")));
    assert(!kboot_ddd::is_err(hot_engine::append_placed_batch(db, tmp[..], slot, 2, 1, 1000, batch[..], no_enc, written)));
    assert(hot_engine::flush_all(db));
    assert(hot_engine::slot_next_base_offset(slot) == 3);
    assert(kboot_ddd::is_err(hot_engine::append_placed_batch(db, tmp[..], slot, 2, 1, 1000, batch[..], no_enc, written)));
}

fn test_encrypted_frame_size_controls_quota_and_roll() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    let tmp = str("/tmp/kmq-encrypted-size-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);
    var db, oerr = kboot_orm::db_open_sqlite(str(tmp[..], "/meta.db")[..]);
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "INSERT INTO kmq_partitions (stream_id,topic_id,partition_id,created_at_us) VALUES (7,8,0,1)")));
    defer hot_engine::invalidate_partition(7, 8, 0);
    let enc = crypto_kmq::EncryptionConfig { enabled: true, key: "kmq-test-encrypted-size", key_id: "active" };
    var topic = stream_ctx::TopicAggregate { stream_id: 7, topic_id: 8, partitions_count: 1, .. };
    var msgs = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(msgs, 0, 1000, 1000, 0, 1, 0, "encrypted", "");
    var batch: u8[>..] = [];
    assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(0, 0, 1000, 0, 0, 0, 0, msgs, batch)));
    var env: u8[>..] = [];
    assert(!kboot_ddd::is_err(crypto_kmq::encrypt_envelope(enc.key[..], enc.key_id[..], batch[..], env)));
    let frame_size = (env.len + 16) as u64;
    topic.max_topic_size = frame_size - 1;
    topic.segment_max_bytes = frame_size * 2 - 1;
    let slot = hot_engine::load_or_get_partition(db, tmp[..], topic, 0);
    assert(slot >= 0);
    var written: u64 = 0;
    assert(kboot_ddd::is_err(hot_engine::append_placed_batch(db, tmp[..], slot, 0, 1, 1000, batch[..], enc, written)));
    assert(written == 0 && hot_engine::slot_next_base_offset(slot) == 0);
    for i in 2 {
        topic.max_topic_size = frame_size * ((i + 1) as u64);
        assert(hot_engine::load_or_get_partition(db, tmp[..], topic, 0) == slot);
        batch.clear();
        assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(0, i as u64, 1000, 0, 0, 0, 0, msgs, batch)));
        assert(!kboot_ddd::is_err(hot_engine::append_placed_batch(db, tmp[..], slot, i as u64, 1, 1000, batch[..], enc, written)));
        assert(written == frame_size && hot_engine::flush_all(db));
        var lp: u8[>..] = []; var ip: u8[>..] = [];
        segment_store::segment_paths(tmp[..], 7, 8, 0, i as u64, lp, ip);
        assert(stat_size(lp[..], false) == (frame_size as i64) && stat_size(ip[..], false) == 24);
    }
}

fn test_http_framing_rejects_incomplete_or_ambiguous_input() {
    var req = kboot_http::RequestSync { .. };
    var close = false;
    var buf: u8[>..] = [];
    let chunked = "POST /users/login HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
    buf.append(chunked);
    buf.append("2\r\n{}\r\n0\r\n");
    assert(net_transport::try_parse_http_request(buf, req, close) == 0);
    assert(req.body.len == 0);
    buf.append("\r\nGET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert(net_transport::try_parse_http_request(buf, req, close) == 1);
    assert(req.body[..] == "{}" && req.path[..] == "/users/login" && !close);
    assert(net_transport::try_parse_http_request(buf, req, close) == 1);
    assert(req.path[..] == "/ping" && close && buf.len == 0);
    buf.append(chunked);
    buf.append("4000001\r\n");
    assert(net_transport::try_parse_http_request(buf, req, close) == -2);
    buf.clear();
    buf.append("POST /users/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 67108865\r\n\r\n");
    assert(net_transport::try_parse_http_request(buf, req, close) == -2);
    buf.clear();
    buf.append("GET /streams HTTP/1.1\r\nHost: localhost\r\nAuthorization: one\r\nAuthorization: two\r\n\r\n");
    assert(net_transport::try_parse_http_request(buf, req, close) == -1);
    buf.clear();
    buf.append("GET /ping HTTP/1.1\r\nHost: localhost\r\nUser-Agent: ");
    for _ in 512 { buf.push('x'); }
    buf.append("\r\n\r\n");
    assert(net_transport::try_parse_http_request(buf, req, close) == -1);
}
