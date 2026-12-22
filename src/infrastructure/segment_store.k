// Infrastructure Layer: Apache Iggy On-Disk Append-Only Segment & 24-Byte Sparse Index Store
// Layout: {data_dir}/streams/{stream_id}/topics/{topic_id}/partitions/{partition_id}/
//         {start_offset:020}.log   (canonical 256B BatchHeader + 48B BatchMessageHeader frames,
//                                   or KMQE1SEG + KMQE1 authenticated envelope when encrypted)
//         {start_offset:020}.index (24B entries: [offset: u64 LE][timestamp: u64 LE][position: u64 LE])
// Includes crash-recovery torn-tail truncation, bitrot checksum verification on every read,
// and SQLite online VACUUM INTO snapshot export.

namespace segment_store;

import std;
import os;
import binary;
import kboot_ddd;
import kboot_orm;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.infrastructure.crypto_kmq;

let ENC_SEG_MAGIC: const u8[:] = "KMQE1SEG";

// Format a u64 as 20-digit zero-padded string (matching Apache Iggy `{start_offset:020}`)
fn format_offset_20(v: u64, out: u8[>..]&) {
    var tmp: u8[20] = ['0'; 20];
    var x = v;
    var i: i64 = 19;
    while x > 0 && i >= 0 {
        tmp[i] = '0' + ((x % 10) as! u8);
        x = x / 10;
        i -= 1;
    }
    out.append(tmp[..]);
}

fn partition_dir_path(data_dir: const u8[:], stream_id: u32, topic_id: u32,
                      partition_id: u32, out: u8[>..]&) {
    out.clear();
    format(out, data_dir, "/streams/", stream_id, "/topics/", topic_id, "/partitions/", partition_id);
}

fn segment_paths(data_dir: const u8[:], stream_id: u32, topic_id: u32,
                 partition_id: u32, start_offset: u64,
                 log_out: u8[>..]&, idx_out: u8[>..]&) {
    var dir: u8[>..] = [];
    partition_dir_path(data_dir, stream_id, topic_id, partition_id, dir);
    log_out.clear();
    idx_out.clear();
    log_out.append(dir[..]); log_out.push('/');
    format_offset_20(start_offset, log_out);
    log_out.append(".log");

    idx_out.append(dir[..]); idx_out.push('/');
    format_offset_20(start_offset, idx_out);
    idx_out.append(".index");
}

// Portable mkdir -p / rm -rf (compatible with both klang v0.4.1 and v0.5.0 stdlib)
fn mkdir_p(path: const u8[:]) -> bool {
    if path.len == 0 { return false; }
    if is_dir(path) { return true; }
    var cur: u8[>..] = [];
    var i: i64 = 0;
    if path[0] == '/' || path[0] == '\\' {
        cur.push(path[0]);
        i = 1;
    }
    while i < path.len {
        let start = i;
        while i < path.len && path[i] != '/' && path[i] != '\\' { i += 1; }
        if i > start {
            if cur.len > 0 && cur[cur.len - 1] != '/' && cur[cur.len - 1] != '\\' { cur.push('/'); }
            cur.append(path[start..i]);
            if !make_dir(cur[..]) { return false; }
        }
        while i < path.len && (path[i] == '/' || path[i] == '\\') { i += 1; }
    }
    return is_dir(path);
}

fn rm_rf(path: const u8[:]) -> bool {
    if path.len == 0 { return false; }
    let kind = stat_kind(path, false);
    if kind == 0 { return true; }
    if kind != 2 { return delete_file(path); }
    var buf: u8[>..] = [];
    var starts: i64[>..] = [];
    var lens: i64[>..] = [];
    var expanded: u8[>..] = [];
    starts.push(0); lens.push(path.len); expanded.push(0);
    buf.append(path);
    var cur: u8[>..] = []; var entries: u8[>..] = []; var child: u8[>..] = [];
    while starts.len > 0 {
        let top = starts.len - 1;
        let s = starts[top]; let n = lens[top];
        if expanded[top] != 0 {
            cur.clear(); cur.append(buf[s..s + n]);
            starts.pop(); lens.pop(); expanded.pop(); buf.resize(s);
            if !delete_dir(cur[..]) { return false; }
            continue;
        }
        expanded[top] = 1;
        cur.clear(); cur.append(buf[s..s + n]);
        entries.clear();
        if !list_dir(cur[..], entries) { return false; }
        var pos: i64 = 0;
        while pos < entries.len {
            var end = pos;
            while end < entries.len && entries[end] != '\n' { end += 1; }
            if end > pos {
                child.clear(); child.append(cur[..]);
                if cur.len > 0 && cur[cur.len - 1] != '/' { child.push('/'); }
                child.append(entries[pos..end]);
                let ckind = stat_kind(child[..], false);
                if ckind == 2 {
                    starts.push(buf.len); lens.push(child.len); expanded.push(0);
                    buf.append(child[..]);
                } else if ckind != 0 {
                    if !delete_file(child[..]) { return false; }
                }
            }
            pos = end + 1;
        }
    }
    return true;
}

fn ensure_partition_dir(data_dir: const u8[:], stream_id: u32, topic_id: u32, partition_id: u32) -> bool {
    var dir: u8[>..] = [];
    partition_dir_path(data_dir, stream_id, topic_id, partition_id, dir);
    return mkdir_p(dir[..]);
}

fn partition_path_available(data_dir: const u8[:], stream_id: u32, topic_id: u32, pid: u32) -> bool {
    var path: u8[>..] = [];
    partition_dir_path(data_dir, stream_id, topic_id, pid, path);
    return stat_kind(path[..], false) == 0;
}

fn init_segment_files(data_dir: const u8[:], stream_id: u32, topic_id: u32,
                      partition_id: u32, start_offset: u64) -> bool {
    if !ensure_partition_dir(data_dir, stream_id, topic_id, partition_id) { return false; }
    var lp: u8[>..] = []; var ip: u8[>..] = [];
    segment_paths(data_dir, stream_id, topic_id, partition_id, start_offset, lp, ip);
    if !file_exists(lp[..]) {
        if !write_file(lp[..], "") { return false; }
    }
    if !file_exists(ip[..]) {
        if !write_file(ip[..], "") { return false; }
    }
    return true;
}

// Durable OS fsync + directory-sync barrier via write_file_atomic (.commit marker)
// Works identically in both AOT native binaries and JIT unit-test runtime.
// Anchored in DurabilityFsyncAndBackpressure.tla (`AlwaysFsyncDurableBeforeAck`).
fn fsync_segment_barrier(log_path: const u8[:], committed_offset: u64, committed_size: u64) -> bool {
    if !sync_file(log_path) { return false; }
    var sync_p: u8[>..] = [];
    format(sync_p, log_path, ".commit");
    var meta_b: u8[>..] = [];
    binary::write_u64le(meta_b, committed_offset);
    binary::write_u64le(meta_b, committed_size);
    return write_file_atomic(sync_p[..], meta_b[..]);
}

// A failed write or durability barrier must not be replayed as a successful
// append on restart. Only roll back bytes from this single-writer append.
fn append_log(path: const u8[:], expected_size: u64, data: const u8[:],
              durable: bool, end_offset: u64) -> bool {
    let size = stat_size(path, false);
    if size < 0 {
        if expected_size != 0 || stat_kind(path, false) != 0 { return false; }
    } else if (size as u64) != expected_size { return false; }

    if append_file(path, data) &&
       (!durable || fsync_segment_barrier(path, end_offset, expected_size + (data.len as u64))) {
        return true;
    }
    rollback_append(path, expected_size, data);
    return false;
}

fn rollback_append(path: const u8[:], expected_size: u64, data: const u8[:]) {
    let after = stat_size(path, false);
    if after > 0 && (after as u64) > expected_size {
        let before = expected_size as i64;
        let appended = after - before;
        var raw: u8[>..] = [];
        if appended <= data.len && read_file(path, raw) && raw.len == after &&
           raw[before..] == data[..appended] {
            if !write_file_atomic(path, raw[..before]) {
                write_stderr("kmq: failed rolling back segment append, disk size mismatch will block further appends\n");
            }
        }
    }
}

// The quota, roll policy and disk append must use the same framed bytes.
fn encrypt_frame(batch: const u8[:], enc: const crypto_kmq::EncryptionConfig&,
                 frame: u8[>..]&) -> kboot_ddd::DomainError {
    frame.clear();
    var env: u8[>..] = [];
    let err = crypto_kmq::encrypt_envelope(enc.key[..], enc.key_id[..], batch, env);
    if kboot_ddd::is_err(err) { return err; }
    frame.append(ENC_SEG_MAGIC);
    binary::write_u64le(frame, env.len as u64);
    frame.append(env[..]);
    return kboot_ddd::ok_err();
}

// Return the original index size for callers rolling back a paired log write.
fn append_index(path: const u8[:], entries: const u8[:]) -> u64, bool {
    let size = stat_size(path, false);
    let pos: u64 = if size > 0 { size as u64 } else { 0 };
    if pos % (stream_ctx::INDEX_ENTRY_SIZE as u64) != 0 ||
       entries.len == 0 || entries.len % stream_ctx::INDEX_ENTRY_SIZE != 0 {
        return pos, false;
    }
    return pos, append_log(path, pos, entries, false, 0);
}

// Append a canonical batch to segment .log + 24-byte sparse index entry to .index.
// Anchored in SegmentBitrotAndCrashRecovery.tla (`NoPlaintextWhenEncryptionEnabled`, `CommittedBatchDurable`).
fn append_batch(data_dir: const u8[:], stream_id: u32, topic_id: u32, partition_id: u32,
                start_offset: u64, current_log_pos: u64, base_offset: u64, base_ts: u64,
                batch_bytes: const u8[:], enc: const crypto_kmq::EncryptionConfig&,
                fsync_durable: bool, written_bytes_out: u64&) -> kboot_ddd::DomainError {
    written_bytes_out = 0;
    if !ensure_partition_dir(data_dir, stream_id, topic_id, partition_id) {
        return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed creating partition dir");
    }
    var lp: u8[>..] = []; var ip: u8[>..] = [];
    segment_paths(data_dir, stream_id, topic_id, partition_id, start_offset, lp, ip);

    var to_write: u8[>..] = [];
    if enc.enabled {
        let eerr = encrypt_frame(batch_bytes, enc, to_write);
        if kboot_ddd::is_err(eerr) { return eerr; }
    } else {
        to_write.append(batch_bytes);
    }

    var idx_bytes: u8[>..] = [];
    let ie = stream_ctx::IndexEntry {
        offset: base_offset,
        timestamp: base_ts,
        position: current_log_pos,
    };
    stream_ctx::encode_index_entry(ie, idx_bytes);
    // Publish the derived index first. A crash between writes is repaired
    // by reconcile_segment, and a failed index write cannot orphan a log.
    let idx_pos, index_ok = append_index(ip[..], idx_bytes[..]);
    if !index_ok {
        return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed appending to segment .index");
    }
    if !append_log(lp[..], current_log_pos, to_write[..], fsync_durable, base_offset) {
        rollback_append(ip[..], idx_pos, idx_bytes[..]);
        return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed appending to segment .log");
    }
    written_bytes_out = to_write.len as u64;
    return kboot_ddd::ok_err();
}

// Stream-read exactly `need` bytes appended into `out`.
// Returns: 1 = read `need` bytes, 0 = clean EOF before reading any byte, -1 = truncated/IO error.
fn stream_read_exact(rid: u64, out: u8[>..]&, need: i64) -> i32 {
    if need <= 0 { return 1; }
    let start_len = out.len;
    let target_len = start_len + need;
    while out.len < target_len {
        let rem = target_len - out.len;
        let chunk = if rem > 65536 { 65536 } else { rem };
        let n = os_reader::read(rid, out, chunk);
        if n < 0 { return -1; }
        if n == 0 {
            return if out.len == start_len { 0 } else { -1 };
        }
    }
    return 1;
}

// Skip `skip` bytes in bounded 64 KiB chunks (zero full-file RAM allocation on cold segments!).
fn stream_skip_bytes(rid: u64, skip: i64) -> bool {
    var rem = skip;
    var scratch: u8[>..] = [];
    while rem > 0 {
        scratch.clear();
        let take = if rem > 65536 { 65536 } else { rem };
        let n = os_reader::read(rid, scratch, take);
        if n <= 0 { return false; }
        rem -= n;
    }
    return true;
}

// Read & checksum-verify batches from one segment matching offset/timestamp bounds using
// bounded streaming chunk I/O + 24-byte sparse index seek (never loads entire `.log` into RAM!).
// Rejects ANY corrupted batch or tampered encrypted envelope (zero silent bitrot).
// Anchored in SegmentBitrotAndCrashRecovery.tla (`BitrotNeverReturnedToConsumer`)
// and DurabilityFsyncAndBackpressure.tla (`ColdIndexedReadMatchesCommittedLog`).
fn read_segment_messages(data_dir: const u8[:], stream_id: u32, topic_id: u32, partition_id: u32,
                         start_offset: u64, min_offset: u64, use_ts_filter: bool, min_ts: u64,
                         max_count: u32, enc: const crypto_kmq::EncryptionConfig&,
                         msgs_out: message_ctx::MessageList&, checkpoint_bytes: u64 = 0) -> kboot_ddd::DomainError {
    var lp: u8[>..] = []; var ip: u8[>..] = [];
    segment_paths(data_dir, stream_id, topic_id, partition_id, start_offset, lp, ip);
    let file_sz = stat_size(lp[..], false);
    if file_sz < 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_SEGMENT_NOT_FOUND, "missing segment .log");
    }
    if checkpoint_bytes > 0 && checkpoint_bytes != (file_sz as u64) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "segment size differs from checkpoint");
    }
    if file_sz == 0 { return kboot_ddd::ok_err(); }

    // Use 24-byte sparse index to fast-seek start position when reading by offset
    var pos: i64 = 0;
    var expected_offset = start_offset;
    if !use_ts_filter && min_offset > start_offset && file_exists(ip[..]) {
        var idx_raw: u8[>..] = [];
        if read_file(ip[..], idx_raw) && idx_raw.len >= stream_ctx::INDEX_ENTRY_SIZE {
            let n_entries = idx_raw.len / stream_ctx::INDEX_ENTRY_SIZE;
            var lo: i64 = 0;
            var hi: i64 = n_entries - 1;
            var best_pos: i64 = 0;
            var best_offset = start_offset;
            while lo <= hi {
                let mid = lo + (hi - lo) / 2;
                let e, ok = stream_ctx::decode_index_entry(idx_raw[..], mid * stream_ctx::INDEX_ENTRY_SIZE);
                if !ok { break; }
                if e.offset <= min_offset {
                    if e.position >= (file_sz as u64) || e.offset < start_offset {
                        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "invalid segment index");
                    }
                    best_pos = e.position as i64;
                    best_offset = e.offset;
                    lo = mid + 1;
                } else {
                    hi = mid - 1;
                }
            }
            if best_pos >= 0 && best_pos < file_sz {
                pos = best_pos;
                expected_offset = best_offset;
            }
        }
    }

    let rid = os_reader::open(lp[..]);
    if rid == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_SEGMENT_NOT_FOUND, "failed opening segment .log");
    }
    defer os_reader::close(rid);

    if pos > 0 && !stream_skip_bytes(rid, pos) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "failed seeking indexed segment position");
    }

    let start_cnt = msgs_out.metas.len;
    let limit: i64 = if max_count == 0 { 1000000 } else { max_count };
    var pfx: u8[>..] = [];
    var batch_plain: u8[>..] = [];
    var enc_buf: u8[>..] = [];

    while pos < file_sz && (msgs_out.metas.len - start_cnt) < limit {
        pfx.clear();
        let rc0 = stream_read_exact(rid, pfx, 16);
        if rc0 != 1 {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "corrupt truncated batch header in segment");
        }
        batch_plain.clear();
        var frame_len: i64 = 0;
        if pfx[0..8] == ENC_SEG_MAGIC {
            let raw_len = binary::u64le(pfx[..], 8);
            if raw_len < 54 || file_sz - pos < 16 || raw_len > ((file_sz - pos - 16) as u64) {
                return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "corrupt encrypted segment frame");
            }
            if !enc.enabled {
                return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_DECRYPT_DATA, "segment is encrypted but encryption key not configured");
            }
            let elen = raw_len as i64;
            enc_buf.clear();
            if stream_read_exact(rid, enc_buf, elen) != 1 {
                return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "corrupt truncated encrypted segment frame");
            }
            let derr = crypto_kmq::decrypt_envelope(enc.key[..], enc_buf[..], batch_plain);
            if kboot_ddd::is_err(derr) { return derr; }
            frame_len = 16 + elen;
        } else {
            batch_plain.append(pfx[..]);
            if stream_read_exact(rid, batch_plain, message_ctx::BATCH_HEADER_SIZE - 16) != 1 {
                return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "corrupt truncated batch header in segment");
            }
            let bh, bok = message_ctx::decode_batch_header(batch_plain[..], 0);
            if !bok || bh.batch_length < (message_ctx::BATCH_HEADER_SIZE as u64) || bh.batch_length > ((file_sz - pos) as u64) {
                return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "corrupt batch_length in segment");
            }
            let blen = bh.batch_length as i64;
            let body_rem = blen - message_ctx::BATCH_HEADER_SIZE;
            if body_rem > 0 && stream_read_exact(rid, batch_plain, body_rem) != 1 {
                return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "corrupt truncated batch body in segment");
            }
            frame_len = blen;
        }
        var bhdr = message_ctx::BatchHeader { .. };
        var tmp_msgs = message_ctx::MessageList { .. };
        let verr = message_ctx::verify_and_decode_batch(batch_plain[..], bhdr, tmp_msgs);
        if kboot_ddd::is_err(verr) { return verr; }
        if bhdr.partition_id != partition_id || bhdr.base_offset != expected_offset {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "segment offset or partition mismatch");
        }
        expected_offset += bhdr.message_count;
        for i in tmp_msgs.metas.len {
            if (msgs_out.metas.len - start_cnt) >= limit { break; }
            let m = tmp_msgs.metas[i];
            let match_ok = if use_ts_filter { m.timestamp >= min_ts } else { m.offset >= min_offset };
            if match_ok {
                let pl = message_ctx::msg_payload(tmp_msgs, i);
                let uh = message_ctx::msg_headers(tmp_msgs, i);
                message_ctx::msg_list_push(msgs_out, m.offset, m.timestamp, m.origin_timestamp,
                    m.checksum, m.id_lo, m.id_hi, pl, uh);
            }
        }
        pos += frame_len;
    }
    return kboot_ddd::ok_err();
}

// A torn write may only be discarded beyond every durable checkpoint.
// This predicate is translated and checked by tests/verify_recovery.py.
fn covers_checkpoint(valid_bytes: u64, valid_msgs: u64, db_bytes: u64,
                     db_msgs: u64, synced_bytes: u64) -> bool {
    return valid_bytes >= db_bytes && valid_msgs >= db_msgs && valid_bytes >= synced_bytes;
}

// A complete frame that fails authentication, checksum or placement checks
// is corruption, never a torn tail. Use subtraction before any length cast.
fn decode_recovery_frame(raw: const u8[:], enc: const crypto_kmq::EncryptionConfig&,
                         partition_id: u32, next_offset: u64, hdr: message_ctx::BatchHeader&,
                         frame_len: i64&) -> kboot_ddd::DomainError {
    frame_len = 0;
    var plain: u8[>..] = [];
    if raw.len >= 8 && raw[..8] == ENC_SEG_MAGIC {
        if !enc.enabled {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_DECRYPT_DATA, "encrypted segment requires an encryption key");
        }
        if raw.len < 16 { return kboot_ddd::ok_err(); }
        let elen = binary::u64le(raw, 8);
        if elen < 54 || elen > 9223372036854775791 {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "invalid encrypted frame length");
        }
        if elen > ((raw.len - 16) as u64) { return kboot_ddd::ok_err(); }
        frame_len = 16 + (elen as i64);
        let derr = crypto_kmq::decrypt_envelope(enc.key[..], raw[16..frame_len], plain);
        if kboot_ddd::is_err(derr) { return derr; }
    } else {
        if raw.len < message_ctx::BATCH_HEADER_SIZE { return kboot_ddd::ok_err(); }
        let bh, ok = message_ctx::decode_batch_header(raw, 0);
        if !ok || bh.batch_length < (message_ctx::BATCH_HEADER_SIZE as u64) ||
           bh.batch_length > 9223372036854775807 || bh.partition_id != partition_id ||
           bh.base_offset != next_offset {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "invalid segment header");
        }
        if bh.batch_length > (raw.len as u64) { return kboot_ddd::ok_err(); }
        frame_len = bh.batch_length as i64;
        plain.append(raw[..frame_len]);
    }
    var tmp = message_ctx::MessageList { .. };
    let verr = message_ctx::verify_and_decode_batch(plain[..], hdr, tmp);
    if kboot_ddd::is_err(verr) { return verr; }
    if hdr.partition_id != partition_id || hdr.base_offset != next_offset {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "noncontiguous segment");
    }
    return kboot_ddd::ok_err();
}

// One scanner and index builder for startup and VSR suffix reconciliation.
// Only VSR may explicitly shorten a verified log below its checkpoint.
fn reconcile_segment(data_dir: const u8[:], stream_id: u32, topic_id: u32, partition_id: u32,
                     start_offset: u64, enc: const crypto_kmq::EncryptionConfig&,
                     db_bytes: u64, db_msgs: u64, trim_suffix: bool, keep_end: u64,
                     valid_bytes_out: u64&, valid_msgs_out: u64&, last_offset_out: u64&,
                     truncated_out: bool&, producer_records: message_ctx::BatchHeader[>..]&) -> kboot_ddd::DomainError {
    valid_bytes_out = 0; valid_msgs_out = 0; last_offset_out = start_offset; truncated_out = false;
    var lp: u8[>..] = []; var ip: u8[>..] = [];
    segment_paths(data_dir, stream_id, topic_id, partition_id, start_offset, lp, ip);
    let marker = str(lp[..], ".commit");
    var synced_bytes: u64 = 0;
    if stat_kind(marker[..], false) != 0 {
        var meta: u8[>..] = [];
        if stat_size(marker[..], false) != 16 || !read_file(marker[..], meta) || meta.len != 16 {
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "unreadable segment commit marker");
        }
        synced_bytes = binary::u64le(meta[..], 8);
    }
    if stat_kind(lp[..], false) == 0 {
        if !covers_checkpoint(0, 0, db_bytes, db_msgs, synced_bytes) || stat_size(ip[..], false) > 0 {
            return identity_ctx::err_iggy(identity_ctx::ERR_SEGMENT_NOT_FOUND, "missing checkpointed segment");
        }
        return kboot_ddd::ok_err();
    }
    var raw: u8[>..] = [];
    if !read_file(lp[..], raw) {
        return identity_ctx::err_iggy(identity_ctx::ERR_SEGMENT_NOT_FOUND, "failed reading segment during recovery");
    }
    var pos: i64 = 0;
    var rebuilt_idx: u8[>..] = [];
    while pos < raw.len {
        var frame_len: i64 = 0;
        var hdr = message_ctx::BatchHeader { .. };
        let ferr = decode_recovery_frame(raw[pos..], enc, partition_id,
            start_offset + valid_msgs_out, hdr, frame_len);
        if kboot_ddd::is_err(ferr) { return ferr; }
        if frame_len == 0 {
            if trim_suffix {
                return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "incomplete segment during catch-up");
            }
            break;
        }
        if trim_suffix && hdr.base_offset + hdr.message_count > keep_end { break; }
        if !trim_suffix && (pos as u64) >= db_bytes &&
           (hdr.flags & message_ctx::BATCH_FLAG_PRODUCER) != 0 && hdr.producer_id != 0 {
            producer_records.push(hdr);
        }
        let ie = stream_ctx::IndexEntry {
            offset: hdr.base_offset, timestamp: hdr.base_timestamp, position: pos as u64,
        };
        stream_ctx::encode_index_entry(ie, rebuilt_idx);
        valid_msgs_out += hdr.message_count;
        last_offset_out = hdr.base_offset + hdr.message_count - 1;
        pos += frame_len;
    }
    valid_bytes_out = pos as u64;
    if !trim_suffix && !covers_checkpoint(valid_bytes_out, valid_msgs_out, db_bytes, db_msgs, synced_bytes) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "segment shorter than checkpoint");
    }
    if pos < raw.len {
        if !write_file_atomic(lp[..], raw[..pos]) {
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed truncating segment tail");
        }
        truncated_out = true;
        if trim_suffix && synced_bytes > valid_bytes_out &&
           !fsync_segment_barrier(lp[..], last_offset_out, valid_bytes_out) {
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed updating commit marker after truncation");
        }
    }
    var existing: u8[>..] = [];
    if stat_size(ip[..], false) != rebuilt_idx.len || !read_file(ip[..], existing) || existing[..] != rebuilt_idx[..] {
        if !write_file_atomic(ip[..], rebuilt_idx[..]) {
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed repairing segment index");
        }
    }
    return kboot_ddd::ok_err();
}

fn recover_segment_tail(data_dir: const u8[:], stream_id: u32, topic_id: u32, partition_id: u32,
                        start_offset: u64, enc: const crypto_kmq::EncryptionConfig&,
                        valid_bytes_out: u64&, valid_msgs_out: u64&,
                        last_offset_out: u64&, truncated_out: bool&,
                        db_bytes: u64 = 0, db_msgs: u64 = 0) -> kboot_ddd::DomainError {
    var producers: message_ctx::BatchHeader[>..] = [];
    return reconcile_segment(data_dir, stream_id, topic_id, partition_id, start_offset, enc,
        db_bytes, db_msgs, false, 0, valid_bytes_out, valid_msgs_out, last_offset_out, truncated_out, producers);
}

fn truncate_segment_to_max_msgs(data_dir: const u8[:], stream_id: u32, topic_id: u32, partition_id: u32,
                                start_offset: u64, keep_max_offset_excl: u64,
                                enc: const crypto_kmq::EncryptionConfig&,
                                valid_bytes_out: u64&, valid_msgs_out: u64&,
                                last_offset_out: u64&) -> kboot_ddd::DomainError {
    var truncated = false;
    var producers: message_ctx::BatchHeader[>..] = [];
    return reconcile_segment(data_dir, stream_id, topic_id, partition_id, start_offset, enc,
        0, 0, true, keep_max_offset_excl, valid_bytes_out, valid_msgs_out, last_offset_out, truncated, producers);
}

fn delete_segment_files(data_dir: const u8[:], stream_id: u32, topic_id: u32,
                        partition_id: u32, start_offset: u64) -> bool {
    var lp: u8[>..] = []; var ip: u8[>..] = [];
    segment_paths(data_dir, stream_id, topic_id, partition_id, start_offset, lp, ip);
    let marker = str(lp[..], ".commit");
    return (stat_kind(lp[..], false) == 0 || delete_file(lp[..])) &&
           (stat_kind(ip[..], false) == 0 || delete_file(ip[..])) &&
           (stat_kind(marker[..], false) == 0 || delete_file(marker[..]));
}

fn delete_partition_dir(data_dir: const u8[:], stream_id: u32, topic_id: u32, partition_id: u32) -> bool {
    var dir: u8[>..] = [];
    partition_dir_path(data_dir, stream_id, topic_id, partition_id, dir);
    return rm_rf(dir[..]);
}

fn delete_topic_dir(data_dir: const u8[:], stream_id: u32, topic_id: u32) -> bool {
    var dir: u8[>..] = [];
    format(dir, data_dir, "/streams/", stream_id, "/topics/", topic_id);
    return rm_rf(dir[..]);
}

fn delete_stream_dir(data_dir: const u8[:], stream_id: u32) -> bool {
    var dir: u8[>..] = [];
    format(dir, data_dir, "/streams/", stream_id);
    return rm_rf(dir[..]);
}

// Crash-consistent online SQLite snapshot via VACUUM INTO (returned as raw snapshot bytes)
fn create_snapshot_bytes(db_path: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    out.clear();
    if !file_exists(db_path) {
        return identity_ctx::err_iggy(identity_ctx::ERR_SNAPSHOT_FILE_ERROR, "metadata database missing");
    }
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    var tmp_dir: u8[>..] = [];
    format(tmp_dir, "/tmp/kmq-snap-", uid[..]);
    if !mkdir_p(tmp_dir[..]) {
        return identity_ctx::err_iggy(identity_ctx::ERR_SNAPSHOT_FILE_ERROR, "failed creating temp dir for snapshot");
    }
    defer rm_rf(tmp_dir[..]);
    var dst: u8[>..] = [];
    format(dst, tmp_dir[..], "/kmq-snapshot.db");

    var db, oerr = kboot_orm::db_open_sqlite(db_path);
    if kboot_ddd::is_err(oerr) {
        return identity_ctx::err_iggy(identity_ctx::ERR_SNAPSHOT_FILE_ERROR, "failed opening db for snapshot");
    }
    defer kboot_orm::db_close(db);

    var sql: u8[>..] = [];
    sql.append("VACUUM INTO '");
    for c in dst[..] {
        if c == '\'' { sql.push('\''); }
        sql.push(c);
    }
    sql.push('\'');
    if kboot_ddd::is_err(kboot_orm::db_exec(db, sql[..])) {
        return identity_ctx::err_iggy(identity_ctx::ERR_SNAPSHOT_FILE_ERROR, "VACUUM INTO failed");
    }
    if !read_file(dst[..], out) || out.len == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_SNAPSHOT_FILE_ERROR, "failed reading snapshot archive");
    }
    return kboot_ddd::ok_err();
}
