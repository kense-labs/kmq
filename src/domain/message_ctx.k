// Bounded Context: Message Batch & Polling (Canonical 256B BatchHeader + 48B BatchMessageHeader,
// XxHash3_64 Checksums, PollingStrategy, ConsumerRef, Idempotent Producer Epoch/Sequence Dedup)
// Strict DDD Domain Layer: ZERO I/O, ZERO SQL, ZERO HTTP, ZERO OS/FFI.

namespace message_ctx;

import std;
import binary;
import kboot_ddd;
import src.domain.identity_ctx;
import src.domain.stream_ctx;

@kboot_ddd::BoundedContext("message", "1.0")
struct MessageContext {}

// ---------------------------------------------------------------------------
// Constants (exact Apache Iggy core/binary_protocol/src/batch.rs parity)
// ---------------------------------------------------------------------------

let BATCH_HEADER_SIZE: i64     = 256;
let BATCH_MSG_HEADER_SIZE: i64 = 48;
let PARTITION_CONTEXT_SIZE: i64 = 24;
let MAX_PAYLOAD_SIZE: i64      = 64000000;
let MAX_USER_HEADERS_SIZE: i64 = 100000;

let BATCH_FLAG_PRODUCER: u8 = 0x01;
let BATCH_FLAG_PLACED: u8   = 0x02;

// PollingStrategy kinds
let POLL_OFFSET: u8      = 1;
let POLL_TIMESTAMP: u8   = 2;
let POLL_FIRST: u8       = 3;
let POLL_LAST: u8        = 4;
let POLL_NEXT: u8        = 5;
let POLL_CHAIN_FROM: u8  = 6;
let POLL_CHAIN_AFTER: u8 = 7;

// Consumer kinds
let CONSUMER_INDIVIDUAL: u8     = 1;
let CONSUMER_GROUP: u8          = 2;
let CONSUMER_EXTERNAL_GROUP: u8 = 3;

// HeaderValue kinds (1..15)
let HDR_RAW: u8     = 1;
let HDR_STRING: u8  = 2;
let HDR_BOOL: u8    = 3;
let HDR_INT8: u8    = 4;
let HDR_INT16: u8   = 5;
let HDR_INT32: u8   = 6;
let HDR_INT64: u8   = 7;
let HDR_INT128: u8  = 8;
let HDR_UINT8: u8   = 9;
let HDR_UINT16: u8  = 10;
let HDR_UINT32: u8  = 11;
let HDR_UINT64: u8  = 12;
let HDR_UINT128: u8 = 13;
let HDR_FLOAT32: u8 = 14;
let HDR_FLOAT64: u8 = 15;

// ---------------------------------------------------------------------------
// Value Objects
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("PartitionContext")
struct PartitionContext {
    incarnation: u64 = 1,
    owner_generation: u64 = 1,
    metadata_op: u64 = 1,
}

fn encode_partition_context(ctx: const PartitionContext&, out: u8[>..]&) {
    binary::write_u64le(out, ctx.incarnation);
    binary::write_u64le(out, ctx.owner_generation);
    binary::write_u64le(out, ctx.metadata_op);
}

@kboot_ddd::ValueObject("PollingStrategy")
struct PollingStrategy {
    kind: u8 = POLL_OFFSET,
    value: u64 = 0,
}

@kboot_ddd::ValueObject("ConsumerRef")
struct ConsumerRef {
    kind: u8 = CONSUMER_INDIVIDUAL,
    id: stream_ctx::Identifier = stream_ctx::Identifier { .. },
}

@kboot_ddd::ValueObject("BatchHeader")
struct BatchHeader {
    partition_id: u64 = 0,
    base_offset: u64 = 0,
    base_timestamp: u64 = 0,
    origin_timestamp: u64 = 0,
    batch_length: u64 = 0, // total bytes of BatchHeader (256) + message frames
    batch_checksum: u64 = 0,
    message_count: u32 = 0,
    flags: u8 = 0,
    producer_id: u64 = 0,
    epoch: u16 = 0,
    base_sequence: u32 = 0,
    gap_start: u64 = 0,
}

@kboot_ddd::ValueObject("BatchMessageHeader")
struct BatchMessageHeader {
    checksum: u64 = 0,
    id_lo: u64 = 0,
    id_hi: u64 = 0,
    offset_delta: u32 = 0,
    timestamp_delta: u32 = 0,
    user_headers_length: u32 = 0,
    payload_length: u32 = 0,
    reserved: u64 = 0,
}

@kboot_ddd::ValueObject("MessageMeta")
struct MessageMeta {
    offset: u64 = 0,
    timestamp: u64 = 0,
    origin_timestamp: u64 = 0,
    checksum: u64 = 0,
    id_lo: u64 = 0,
    id_hi: u64 = 0,
    payload_off: i64 = 0,
    payload_len: i64 = 0,
    headers_off: i64 = 0,
    headers_len: i64 = 0,
}

@kboot_ddd::ValueObject("MessageList")
root struct MessageList {
    metas: MessageMeta[>..] = [],
    arena: u8[>..] = [],
}

fn msg_list_clear(list: MessageList&) {
    list.metas.clear();
    list.arena.clear();
}

fn msg_list_push(list: MessageList&, offset: u64, ts: u64, origin_ts: u64, checksum: u64,
                 id_lo: u64, id_hi: u64, payload: const u8[:], user_headers: const u8[:]) {
    let poff = list.arena.len;
    if payload.len > 0 { list.arena.append(payload); }
    let hoff = list.arena.len;
    if user_headers.len > 0 { list.arena.append(user_headers); }
    list.metas.push(MessageMeta {
        offset: offset,
        timestamp: ts,
        origin_timestamp: origin_ts,
        checksum: checksum,
        id_lo: id_lo,
        id_hi: id_hi,
        payload_off: poff,
        payload_len: payload.len,
        headers_off: hoff,
        headers_len: user_headers.len,
    });
}

fn msg_payload(list: const MessageList&, idx: i64) -> const u8[:] {
    let m = list.metas[idx];
    return list.arena[m.payload_off..m.payload_off + m.payload_len];
}

fn msg_headers(list: const MessageList&, idx: i64) -> const u8[:] {
    let m = list.metas[idx];
    return list.arena[m.headers_off..m.headers_off + m.headers_len];
}

// ---------------------------------------------------------------------------
// Canonical 256-Byte BatchHeader & 48-Byte BatchMessageHeader Binary Codecs
// ---------------------------------------------------------------------------

fn encode_batch_header(h: const BatchHeader&, out: u8[>..]&) {
    let start = out.len;
    binary::write_u64le(out, h.partition_id);     // 0..8
    binary::write_u64le(out, h.base_offset);      // 8..16
    binary::write_u64le(out, h.base_timestamp);   // 16..24
    binary::write_u64le(out, h.origin_timestamp); // 24..32
    binary::write_u64le(out, h.batch_length);     // 32..40
    binary::write_u64le(out, h.batch_checksum);   // 40..48
    binary::write_u32le(out, h.message_count);    // 48..52
    out.push(h.flags);                            // 52
    out.push(0); out.push(0); out.push(0);        // 53..56
    binary::write_u64le(out, h.producer_id);      // 56..64
    binary::write_u16le(out, h.epoch);            // 64..66
    out.push(0); out.push(0);                     // 66..68
    binary::write_u32le(out, h.base_sequence);    // 68..72
    binary::write_u64le(out, h.gap_start);        // 72..80
    for _ in 176 { out.push(0); }                 // 80..256
    assert(out.len - start == BATCH_HEADER_SIZE);
}

fn decode_batch_header(data: const u8[:], at: i64) -> BatchHeader, bool {
    if at < 0 || at + BATCH_HEADER_SIZE > data.len { return BatchHeader { .. }, false; }
    return BatchHeader {
        partition_id: binary::u64le(data, at + 0),
        base_offset: binary::u64le(data, at + 8),
        base_timestamp: binary::u64le(data, at + 16),
        origin_timestamp: binary::u64le(data, at + 24),
        batch_length: binary::u64le(data, at + 32),
        batch_checksum: binary::u64le(data, at + 40),
        message_count: binary::u32le(data, at + 48),
        flags: data[at + 52],
        producer_id: binary::u64le(data, at + 56),
        epoch: binary::u16le(data, at + 64),
        base_sequence: binary::u32le(data, at + 68),
        gap_start: binary::u64le(data, at + 72),
    }, true;
}

fn encode_msg_frame(id_lo: u64, id_hi: u64, offset_delta: u32, ts_delta: u32,
                    payload: const u8[:], user_headers: const u8[:], out: u8[>..]&) {
    let start = out.len;
    // Placeholder checksum at 0..8
    binary::write_u64le(out, 0);
    binary::write_u64le(out, id_lo);
    binary::write_u64le(out, id_hi);
    binary::write_u32le(out, offset_delta);
    binary::write_u32le(out, ts_delta);
    binary::write_u32le(out, user_headers.len as! u32);
    binary::write_u32le(out, payload.len as! u32);
    binary::write_u64le(out, 0);
    out.append(payload);
    out.append(user_headers);
    // Compute exact XxHash3_64 over frame[8..end] (matching Apache Iggy batch.rs)
    let csum = stream_ctx::xxhash3_64(out[start + 8..]);
    for i in 8 {
        out[start + i] = ((csum >> ((i * 8) as u64)) & 0xFF) as! u8;
    }
}

fn decode_msg_header(data: const u8[:], at: i64) -> BatchMessageHeader, bool {
    if at < 0 || at + BATCH_MSG_HEADER_SIZE > data.len { return BatchMessageHeader { .. }, false; }
    return BatchMessageHeader {
        checksum: binary::u64le(data, at + 0),
        id_lo: binary::u64le(data, at + 8),
        id_hi: binary::u64le(data, at + 16),
        offset_delta: binary::u32le(data, at + 24),
        timestamp_delta: binary::u32le(data, at + 28),
        user_headers_length: binary::u32le(data, at + 32),
        payload_length: binary::u32le(data, at + 36),
        reserved: binary::u64le(data, at + 40),
    }, true;
}

// Compute canonical BatchHeader checksum over header[48..256] || messages_body
fn compute_batch_checksum(batch_bytes: const u8[:]) -> u64 {
    if batch_bytes.len < BATCH_HEADER_SIZE { return 0; }
    return stream_ctx::xxhash3_64(batch_bytes[48..]);
}

// Build a canonical placed batch from message list, stamping offsets, timestamps, and XxHash3_64 checksums.
// Writes directly into `out` in a single pass (zero intermediate body buffer copy).
fn build_canonical_batch(partition_id: u64, base_offset: u64, base_ts: u64,
                         producer_id: u64, epoch: u16, base_seq: u32, flags: u8,
                         msgs: const MessageList&, out: u8[>..]&) -> kboot_ddd::DomainError {
    if msgs.metas.len == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGES_COUNT, "batch must contain at least one message");
    }
    let start = out.len;
    let hdr = BatchHeader {
        partition_id: partition_id,
        base_offset: base_offset,
        base_timestamp: base_ts,
        origin_timestamp: base_ts,
        batch_length: 0,
        batch_checksum: 0,
        message_count: msgs.metas.len as! u32,
        flags: flags | BATCH_FLAG_PLACED,
        producer_id: producer_id,
        epoch: epoch,
        base_sequence: base_seq,
        gap_start: 0,
    };
    encode_batch_header(hdr, out);
    for i in msgs.metas.len {
        let m = msgs.metas[i];
        if m.payload_len > MAX_PAYLOAD_SIZE {
            out.resize(start);
            return identity_ctx::err_iggy(identity_ctx::ERR_TOO_BIG_MESSAGE_PAYLOAD, "message payload exceeds 64MB limit");
        }
        if m.headers_len > MAX_USER_HEADERS_SIZE {
            out.resize(start);
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_KEY_VALUE_LENGTH, "user headers exceed 100KB limit");
        }
        let ts_delta: u32 = if m.timestamp >= base_ts && (m.timestamp - base_ts) <= 4294967295 {
            (m.timestamp - base_ts) as! u32
        } else { 0 };
        let pl = msgs.arena[m.payload_off..m.payload_off + m.payload_len];
        let uh = msgs.arena[m.headers_off..m.headers_off + m.headers_len];
        encode_msg_frame(m.id_lo, m.id_hi, i as! u32, ts_delta, pl, uh, out);
    }
    let total_len: u64 = (out.len - start) as u64;
    write_u64le_at(out[start..], 32, total_len);
    let bcsum = compute_batch_checksum(out[start..]);
    write_u64le_at(out[start..], 40, bcsum);
    return kboot_ddd::ok_err();
}

// Verify batch + every message frame XxHash3_64 checksum and decode messages (bitrot defense).
// Anchored in SegmentBitrotAndCrashRecovery.tla (`BitrotNeverReturnedToConsumer`).
@kboot_ddd::Invariant("verify_batch_checksums")
fn verify_and_decode_batch(batch_bytes: const u8[:], hdr_out: BatchHeader&,
                           msgs_out: MessageList&) -> kboot_ddd::DomainError {
    let hdr, ok = decode_batch_header(batch_bytes, 0);
    if !ok || hdr.batch_length != (batch_bytes.len as u64) || hdr.message_count == 0 ||
       hdr.base_offset > (0x7fffffffffffffff as u64) - hdr.message_count {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "malformed canonical batch");
    }
    let expected_batch_csum = compute_batch_checksum(batch_bytes);
    if hdr.batch_checksum != expected_batch_csum {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "batch checksum mismatch (bitrot detected)");
    }
    var pos: i64 = BATCH_HEADER_SIZE;
    for i in hdr.message_count as i64 {
        let mh, mok = decode_msg_header(batch_bytes, pos);
        if !mok {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "truncated message frame header");
        }
        if mh.offset_delta != i || mh.timestamp_delta > 0xffffffffffffffff - hdr.base_timestamp {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "invalid message offset or timestamp delta");
        }
        let plen = mh.payload_length as i64;
        let hlen = mh.user_headers_length as i64;
        let frame_end = pos + BATCH_MSG_HEADER_SIZE + plen + hlen;
        if frame_end > batch_bytes.len {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "truncated message frame body");
        }
        let expected_mcsum = stream_ctx::xxhash3_64(batch_bytes[pos + 8..frame_end]);
        if mh.checksum != expected_mcsum {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "message frame checksum mismatch");
        }
        let pl = batch_bytes[pos + BATCH_MSG_HEADER_SIZE..pos + BATCH_MSG_HEADER_SIZE + plen];
        let uh = batch_bytes[pos + BATCH_MSG_HEADER_SIZE + plen..frame_end];
        msg_list_push(msgs_out,
            hdr.base_offset + mh.offset_delta,
            hdr.base_timestamp + mh.timestamp_delta,
            hdr.origin_timestamp, mh.checksum, mh.id_lo, mh.id_hi, pl, uh);
        pos = frame_end;
    }
    if pos != batch_bytes.len {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "trailing garbage in batch");
    }
    hdr_out = hdr;
    return kboot_ddd::ok_err();
}

fn write_u32le_at(buf: u8[:], at: i64, v: u32) {
    buf[at + 0] = (v & 0xFF) as! u8;
    buf[at + 1] = ((v >> 8) & 0xFF) as! u8;
    buf[at + 2] = ((v >> 16) & 0xFF) as! u8;
    buf[at + 3] = ((v >> 24) & 0xFF) as! u8;
}

fn write_u64le_at(buf: u8[:], at: i64, v: u64) {
    buf[at + 0] = (v & 0xFF) as! u8;
    buf[at + 1] = ((v >> 8) & 0xFF) as! u8;
    buf[at + 2] = ((v >> 16) & 0xFF) as! u8;
    buf[at + 3] = ((v >> 24) & 0xFF) as! u8;
    buf[at + 4] = ((v >> 32) & 0xFF) as! u8;
    buf[at + 5] = ((v >> 40) & 0xFF) as! u8;
    buf[at + 6] = ((v >> 48) & 0xFF) as! u8;
    buf[at + 7] = ((v >> 56) & 0xFF) as! u8;
}

// Validate & stamp an incoming client canonical batch directly in-place (ZERO MessageList copy).
// Preserves exact Apache Iggy 256B BatchHeader + 48B BatchMessageHeader + XxHash3_64 semantics.
fn stamp_client_batch_in_place(batch_mut: u8[:], partition_id: u64, base_offset: u64, base_ts: u64,
                               hdr_out: BatchHeader&) -> kboot_ddd::DomainError {
    let hdr, ok = decode_batch_header(batch_mut, 0);
    if !ok || hdr.message_count == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "invalid incoming batch header");
    }
    if (hdr.batch_length as i64) != batch_mut.len {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "incoming batch_length mismatch");
    }
    var pos: i64 = BATCH_HEADER_SIZE;
    for i in hdr.message_count as i64 {
        let mh, mok = decode_msg_header(batch_mut, pos);
        if !mok {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "truncated incoming message header");
        }
        let plen = mh.payload_length as i64;
        let hlen = mh.user_headers_length as i64;
        if plen > MAX_PAYLOAD_SIZE {
            return identity_ctx::err_iggy(identity_ctx::ERR_TOO_BIG_MESSAGE_PAYLOAD, "payload too big");
        }
        if hlen > MAX_USER_HEADERS_SIZE {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_KEY_VALUE_LENGTH, "user headers exceed 100KB limit");
        }
        let frame_end = pos + BATCH_MSG_HEADER_SIZE + plen + hlen;
        if frame_end > batch_mut.len {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "truncated incoming message body");
        }
        let orig_csum = mh.checksum;
        if orig_csum != 0 {
            let exp = stream_ctx::xxhash3_64(batch_mut[pos + 8..frame_end]);
            if orig_csum != exp {
                return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "client message checksum mismatch");
            }
        }
        let want_delta = i as! u32;
        if mh.offset_delta != want_delta {
            write_u32le_at(batch_mut, pos + 24, want_delta);
            let new_csum = stream_ctx::xxhash3_64(batch_mut[pos + 8..frame_end]);
            write_u64le_at(batch_mut, pos, new_csum);
        } else if orig_csum == 0 {
            let new_csum = stream_ctx::xxhash3_64(batch_mut[pos + 8..frame_end]);
            write_u64le_at(batch_mut, pos, new_csum);
        }
        pos = frame_end;
    }
    if pos != batch_mut.len {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "trailing garbage in incoming batch");
    }

    let origin_ts = if hdr.origin_timestamp > 0 { hdr.origin_timestamp } else { base_ts };
    let placed_flags = hdr.flags | BATCH_FLAG_PLACED;
    write_u64le_at(batch_mut, 0, partition_id);
    write_u64le_at(batch_mut, 8, base_offset);
    write_u64le_at(batch_mut, 16, base_ts);
    write_u64le_at(batch_mut, 24, origin_ts);
    batch_mut[52] = placed_flags;
    let bcsum = compute_batch_checksum(batch_mut);
    write_u64le_at(batch_mut, 40, bcsum);

    hdr_out = BatchHeader {
        partition_id: partition_id,
        base_offset: base_offset,
        base_timestamp: base_ts,
        origin_timestamp: origin_ts,
        batch_length: hdr.batch_length,
        batch_checksum: bcsum,
        message_count: hdr.message_count,
        flags: placed_flags,
        producer_id: hdr.producer_id,
        epoch: hdr.epoch,
        base_sequence: hdr.base_sequence,
        gap_start: hdr.gap_start,
    };
    return kboot_ddd::ok_err();
}

// Pure predicate: can a cached placed canonical batch be served straight to TCP wire without re-encoding?
fn can_serve_batch_directly(base_offset: u64, msg_count: u32, min_offset: u64, max_count: u32) -> bool {
    if msg_count == 0 { return false; }
    return base_offset >= min_offset && msg_count <= max_count;
}

// Pure validation of incoming batch header before partition placement (extracts producer metadata + count).
fn peek_client_batch_header(batch_bytes: const u8[:], hdr_out: BatchHeader&) -> kboot_ddd::DomainError {
    let hdr, ok = decode_batch_header(batch_bytes, 0);
    if !ok || hdr.message_count == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "invalid incoming batch header");
    }
    if (hdr.batch_length as i64) != batch_bytes.len {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "incoming batch_length mismatch");
    }
    hdr_out = hdr;
    return kboot_ddd::ok_err();
}

// Parse an incoming client-supplied canonical batch (may have unplaced offsets/checksums) into MessageList
fn parse_client_batch(batch_bytes: const u8[:], hdr_out: BatchHeader&,
                      msgs_out: MessageList&) -> kboot_ddd::DomainError {
    let hdr, ok = decode_batch_header(batch_bytes, 0);
    if !ok || hdr.message_count == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "invalid incoming batch header");
    }
    if (hdr.batch_length as i64) != batch_bytes.len {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "incoming batch_length mismatch");
    }
    var pos: i64 = BATCH_HEADER_SIZE;
    for _ in hdr.message_count as i64 {
        let mh, mok = decode_msg_header(batch_bytes, pos);
        if !mok { return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "truncated incoming message header"); }
        let plen = mh.payload_length as i64;
        let hlen = mh.user_headers_length as i64;
        if plen > MAX_PAYLOAD_SIZE {
            return identity_ctx::err_iggy(identity_ctx::ERR_TOO_BIG_MESSAGE_PAYLOAD, "payload too big");
        }
        let frame_end = pos + BATCH_MSG_HEADER_SIZE + plen + hlen;
        if frame_end > batch_bytes.len {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "truncated incoming message body");
        }
        if mh.checksum != 0 {
            let exp = stream_ctx::xxhash3_64(batch_bytes[pos + 8..frame_end]);
            if mh.checksum != exp {
                return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM, "client message checksum mismatch");
            }
        }
        let pl = batch_bytes[pos + BATCH_MSG_HEADER_SIZE..pos + BATCH_MSG_HEADER_SIZE + plen];
        let uh = batch_bytes[pos + BATCH_MSG_HEADER_SIZE + plen..frame_end];
        msg_list_push(msgs_out, 0, hdr.base_timestamp + mh.timestamp_delta,
            hdr.origin_timestamp, mh.checksum, mh.id_lo, mh.id_hi, pl, uh);
        pos = frame_end;
    }
    hdr_out = hdr;
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Idempotent Producer Epoch Fencing & Sequence Deduplication
// ---------------------------------------------------------------------------

let DEDUP_ACCEPT: i32       = 0;
let DEDUP_DUPLICATE: i32    = 1;
let DEDUP_ZOMBIE_EPOCH: i32 = -1;
let DEDUP_OUT_OF_ORDER: i32 = -2;

@kboot_ddd::ValueObject("ProducerEpochState")
struct ProducerEpochState {
    producer_id: u64 = 0,
    epoch: u16 = 0,
    last_sequence: i64 = -1,
    last_base_offset: u64 = 0,
    last_msg_count: u32 = 0,
}

// Anchored in IdempotentProducerDedup.tla (`ZombieEpochAlwaysRejected`, `DuplicateSequenceNeverReappended`).
@kboot_ddd::Invariant("idempotent_producer_check")
fn check_producer_sequence(st: const ProducerEpochState&, has_state: bool,
                           incoming_epoch: u16, base_seq: u32) -> i32 {
    if !has_state {
        if base_seq != 0 { return DEDUP_OUT_OF_ORDER; }
        return DEDUP_ACCEPT;
    }
    if incoming_epoch < st.epoch {
        return DEDUP_ZOMBIE_EPOCH;
    }
    if incoming_epoch > st.epoch {
        if base_seq != 0 { return DEDUP_OUT_OF_ORDER; }
        return DEDUP_ACCEPT;
    }
    // Same epoch
    let seq_i = base_seq as i64;
    if seq_i <= st.last_sequence {
        return DEDUP_DUPLICATE;
    }
    if seq_i > st.last_sequence + 1 {
        return DEDUP_OUT_OF_ORDER;
    }
    return DEDUP_ACCEPT;
}

// ---------------------------------------------------------------------------
// Pure Polling Offset Resolution
// ---------------------------------------------------------------------------

fn resolve_poll_start_offset(strategy: const PollingStrategy&, has_messages: bool,
                             current_offset: u64, has_stored_offset: bool,
                             stored_offset: u64, count: u32) -> u64, bool {
    if !has_messages { return 0, false; }
    if strategy.kind == POLL_FIRST {
        return 0, true;
    }
    if strategy.kind == POLL_LAST {
        let c = if count == 0 { 1 } else { count as u64 };
        let start = if current_offset + 1 >= c { current_offset + 1 - c } else { 0 };
        return start, true;
    }
    if strategy.kind == POLL_NEXT {
        if !has_stored_offset { return 0, true; }
        let next_off = stored_offset + 1;
        if next_off > current_offset { return next_off, false; }
        return next_off, true;
    }
    if strategy.kind == POLL_OFFSET || strategy.kind == POLL_CHAIN_FROM {
        if strategy.value > current_offset { return strategy.value, false; }
        return strategy.value, true;
    }
    if strategy.kind == POLL_CHAIN_AFTER {
        let next_off = strategy.value + 1;
        if next_off > current_offset { return next_off, false; }
        return next_off, true;
    }
    // POLL_TIMESTAMP is resolved via index/message timestamp scan
    return 0, true;
}
