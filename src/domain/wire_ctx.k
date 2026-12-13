// Bounded Context: Binary Wire Protocol & VSR 256-Byte Framing
// Exact Apache Iggy v0.12.5 live wire codec (TCP, TCP+TLS, WebSocket binary frames).
// Strict DDD Domain Layer: ZERO I/O, ZERO SQL, ZERO HTTP, ZERO OS/FFI.

namespace wire_ctx;

import std;
import binary;
import kboot_ddd;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.cluster_ctx;

@kboot_ddd::BoundedContext("wire", "0.12.5")
struct WireContext {}

// ---------------------------------------------------------------------------
// VSR 256-Byte Framing Constants (core/binary_protocol/src/consensus/header.rs)
// ---------------------------------------------------------------------------

let VSR_HEADER_SIZE: i64     = 256;
let VSR_SIZE_OFFSET: i64     = 48;
let VSR_MAX_FRAME_SIZE: i64  = 67108864; // 64 MiB

let VSR_CMD_REQUEST: u8  = 5;
let VSR_CMD_REPLY: u8    = 8;
let VSR_CMD_EVICTION: u8 = 13;

// VSR Operation enum values
let VSR_OP_REGISTER: u8               = 1;
let VSR_OP_NON_REPLICATED: u8         = 2;
let VSR_OP_LOGOUT: u8                 = 3;
let VSR_OP_CREATE_STREAM: u8          = 128;
let VSR_OP_DELETE_STREAM: u8          = 130;
let VSR_OP_CREATE_TOPIC: u8           = 132;
let VSR_OP_DELETE_TOPIC: u8           = 134;
let VSR_OP_CREATE_PARTITIONS: u8      = 136;
let VSR_OP_DELETE_PARTITIONS: u8      = 137;
let VSR_OP_DELETE_SEGMENTS: u8        = 138;
let VSR_OP_CREATE_CONSUMER_GROUP: u8  = 139;
let VSR_OP_DELETE_CONSUMER_GROUP: u8  = 140;
let VSR_OP_CREATE_USER: u8            = 141;
let VSR_OP_DELETE_USER: u8            = 143;
let VSR_OP_CHANGE_PASSWORD: u8        = 144;
let VSR_OP_UPDATE_PERMISSIONS: u8     = 145;
let VSR_OP_CREATE_PAT: u8             = 146;
let VSR_OP_DELETE_PAT: u8             = 147;
let VSR_OP_JOIN_CG: u8                = 148;
let VSR_OP_LEAVE_CG: u8               = 149;
let VSR_OP_UPDATE_RESOURCE: u8        = 150;
let VSR_OP_RETIRE_GEO_ORIGIN: u8      = 151;
let VSR_OP_MANAGE_CLUSTER: u8         = 152;
let VSR_OP_SEND_MESSAGES: u8          = 160;
let VSR_OP_STORE_CONSUMER_OFFSET: u8  = 161;
let VSR_OP_DELETE_CONSUMER_OFFSET: u8 = 162;

// Packed protocol version 0.12.5: (0 << 20) | (12 << 10) | 5 = 12293
let IGGY_PROTOCOL_VERSION: u32 = (0 << 20) | (12 << 10) | 5;

// ---------------------------------------------------------------------------
// Complete Apache Iggy Command Codes (core/binary_protocol/src/codes.rs)
// ---------------------------------------------------------------------------

let CMD_PING: u32                     = 1;
let CMD_GET_STATS: u32                = 10;
let CMD_GET_SNAPSHOT_FILE: u32        = 11;
let CMD_GET_CLUSTER_METADATA: u32     = 12;
let CMD_DESCRIBE_OPTIONS: u32         = 13;
let CMD_BIND_SESSION: u32             = 15;
let CMD_UPDATE_RESOURCE: u32          = 16;
let CMD_GET_METADATA_CHANGES: u32     = 17;
let CMD_RETIRE_GEO_ORIGIN: u32        = 18;
let CMD_GET_CLUSTER_IDENTITY: u32     = 19;
let CMD_GET_ME: u32                   = 20;
let CMD_GET_CLIENT: u32               = 21;
let CMD_GET_CLIENTS: u32              = 22;
let CMD_GET_USER: u32                 = 31;
let CMD_GET_USERS: u32                = 32;
let CMD_CREATE_USER: u32              = 33;
let CMD_DELETE_USER: u32              = 34;
let CMD_UPDATE_PERMISSIONS: u32       = 36;
let CMD_CHANGE_PASSWORD: u32          = 37;
let CMD_LOGIN_USER: u32               = 38;
let CMD_LOGOUT_USER: u32              = 39;
let CMD_LOGIN_REGISTER: u32           = 40;
let CMD_GET_PATS: u32                 = 41;
let CMD_CREATE_PAT: u32               = 42;
let CMD_DELETE_PAT: u32               = 43;
let CMD_LOGIN_WITH_PAT: u32           = 44;
let CMD_LOGIN_REGISTER_WITH_PAT: u32  = 45;
let CMD_POLL_MESSAGES: u32            = 100;
let CMD_SEND_MESSAGES: u32            = 101;
let CMD_GET_PARTITION_ROUTE: u32      = 105;
let CMD_POLL_MESSAGES_DEFERRED: u32   = 106;
let CMD_CANCEL_DEFERRED_REQUEST: u32  = 108;
let CMD_FETCH_MESSAGES: u32           = 109;
let CMD_GET_PARTITION_EPOCH_ROUTE: u32 = 110;
let CMD_GET_CONSUMER_OFFSET: u32      = 120;
let CMD_STORE_CONSUMER_OFFSET: u32    = 121;
let CMD_DELETE_CONSUMER_OFFSET: u32   = 122;
let CMD_GET_GEO_POSITIONS: u32        = 125;
let CMD_GET_STREAM: u32               = 200;
let CMD_GET_STREAMS: u32              = 201;
let CMD_CREATE_STREAM: u32            = 202;
let CMD_DELETE_STREAM: u32            = 203;
let CMD_GET_TOPIC: u32                = 300;
let CMD_GET_TOPICS: u32               = 301;
let CMD_CREATE_TOPIC: u32             = 302;
let CMD_DELETE_TOPIC: u32             = 303;
let CMD_CREATE_PARTITIONS: u32        = 402;
let CMD_DELETE_PARTITIONS: u32        = 403;
let CMD_GET_PARTITIONS: u32           = 404;
let CMD_GET_SHADOW_PARTITION: u32     = 405;
let CMD_DELETE_SEGMENTS: u32          = 503;
let CMD_GET_CONSUMER_GROUP: u32       = 600;
let CMD_GET_CONSUMER_GROUPS: u32      = 601;
let CMD_CREATE_CONSUMER_GROUP: u32    = 602;
let CMD_DELETE_CONSUMER_GROUP: u32    = 603;
let CMD_JOIN_CONSUMER_GROUP: u32      = 604;
let CMD_LEAVE_CONSUMER_GROUP: u32     = 605;
let CMD_SYNC_CONSUMER_GROUP: u32      = 606;
let CMD_GET_CLUSTER_MEMBERS: u32      = 700;
let CMD_GET_CLUSTER_OPERATION: u32    = 701;
let CMD_MANAGE_CLUSTER: u32           = 702;

fn is_retired_command_code(code: u32) -> bool {
    return code == 14 || code == 35 || code == 102 || code == 103 || code == 104 ||
           code == 107 || code == 123 || code == 124 || code == 204 || code == 205 ||
           code == 304 || code == 305;
}

fn operation_is_result_framed(op: u8) -> bool {
    return op == VSR_OP_REGISTER ||
           (op >= 128 && op <= 152) ||
           op == VSR_OP_STORE_CONSUMER_OFFSET ||
           op == VSR_OP_DELETE_CONSUMER_OFFSET;
}

// Resolve effective Iggy command code from VSR RequestHeader (operation + reserved[0..4])
fn resolve_command_code(op: u8, reserved_code: u32) -> u32 {
    if op == VSR_OP_NON_REPLICATED { return reserved_code; }
    if op == VSR_OP_REGISTER {
        return if reserved_code == CMD_LOGIN_REGISTER_WITH_PAT { CMD_LOGIN_REGISTER_WITH_PAT } else { CMD_LOGIN_REGISTER };
    }
    if op == VSR_OP_LOGOUT { return CMD_LOGOUT_USER; }
    if op == VSR_OP_CREATE_STREAM { return CMD_CREATE_STREAM; }
    if op == VSR_OP_DELETE_STREAM { return CMD_DELETE_STREAM; }
    if op == VSR_OP_CREATE_TOPIC { return CMD_CREATE_TOPIC; }
    if op == VSR_OP_DELETE_TOPIC { return CMD_DELETE_TOPIC; }
    if op == VSR_OP_CREATE_PARTITIONS { return CMD_CREATE_PARTITIONS; }
    if op == VSR_OP_DELETE_PARTITIONS { return CMD_DELETE_PARTITIONS; }
    if op == VSR_OP_DELETE_SEGMENTS { return CMD_DELETE_SEGMENTS; }
    if op == VSR_OP_CREATE_CONSUMER_GROUP { return CMD_CREATE_CONSUMER_GROUP; }
    if op == VSR_OP_DELETE_CONSUMER_GROUP { return CMD_DELETE_CONSUMER_GROUP; }
    if op == VSR_OP_CREATE_USER { return CMD_CREATE_USER; }
    if op == VSR_OP_DELETE_USER { return CMD_DELETE_USER; }
    if op == VSR_OP_CHANGE_PASSWORD { return CMD_CHANGE_PASSWORD; }
    if op == VSR_OP_UPDATE_PERMISSIONS { return CMD_UPDATE_PERMISSIONS; }
    if op == VSR_OP_CREATE_PAT { return CMD_CREATE_PAT; }
    if op == VSR_OP_DELETE_PAT { return CMD_DELETE_PAT; }
    if op == VSR_OP_JOIN_CG { return CMD_JOIN_CONSUMER_GROUP; }
    if op == VSR_OP_LEAVE_CG { return CMD_LEAVE_CONSUMER_GROUP; }
    if op == VSR_OP_UPDATE_RESOURCE { return CMD_UPDATE_RESOURCE; }
    if op == VSR_OP_RETIRE_GEO_ORIGIN { return CMD_RETIRE_GEO_ORIGIN; }
    if op == VSR_OP_MANAGE_CLUSTER { return CMD_MANAGE_CLUSTER; }
    if op == VSR_OP_SEND_MESSAGES { return CMD_SEND_MESSAGES; }
    if op == VSR_OP_STORE_CONSUMER_OFFSET { return CMD_STORE_CONSUMER_OFFSET; }
    if op == VSR_OP_DELETE_CONSUMER_OFFSET { return CMD_DELETE_CONSUMER_OFFSET; }
    return reserved_code;
}

fn command_to_vsr_op(code: u32) -> u8 {
    if code == CMD_LOGIN_REGISTER || code == CMD_LOGIN_REGISTER_WITH_PAT { return VSR_OP_REGISTER; }
    if code == CMD_LOGOUT_USER { return VSR_OP_LOGOUT; }
    if code == CMD_CREATE_STREAM { return VSR_OP_CREATE_STREAM; }
    if code == CMD_DELETE_STREAM { return VSR_OP_DELETE_STREAM; }
    if code == CMD_CREATE_TOPIC { return VSR_OP_CREATE_TOPIC; }
    if code == CMD_DELETE_TOPIC { return VSR_OP_DELETE_TOPIC; }
    if code == CMD_CREATE_PARTITIONS { return VSR_OP_CREATE_PARTITIONS; }
    if code == CMD_DELETE_PARTITIONS { return VSR_OP_DELETE_PARTITIONS; }
    if code == CMD_DELETE_SEGMENTS { return VSR_OP_DELETE_SEGMENTS; }
    if code == CMD_CREATE_CONSUMER_GROUP { return VSR_OP_CREATE_CONSUMER_GROUP; }
    if code == CMD_DELETE_CONSUMER_GROUP { return VSR_OP_DELETE_CONSUMER_GROUP; }
    if code == CMD_CREATE_USER { return VSR_OP_CREATE_USER; }
    if code == CMD_DELETE_USER { return VSR_OP_DELETE_USER; }
    if code == CMD_CHANGE_PASSWORD { return VSR_OP_CHANGE_PASSWORD; }
    if code == CMD_UPDATE_PERMISSIONS { return VSR_OP_UPDATE_PERMISSIONS; }
    if code == CMD_CREATE_PAT { return VSR_OP_CREATE_PAT; }
    if code == CMD_DELETE_PAT { return VSR_OP_DELETE_PAT; }
    if code == CMD_JOIN_CONSUMER_GROUP { return VSR_OP_JOIN_CG; }
    if code == CMD_LEAVE_CONSUMER_GROUP { return VSR_OP_LEAVE_CG; }
    if code == CMD_UPDATE_RESOURCE { return VSR_OP_UPDATE_RESOURCE; }
    if code == CMD_RETIRE_GEO_ORIGIN { return VSR_OP_RETIRE_GEO_ORIGIN; }
    if code == CMD_MANAGE_CLUSTER { return VSR_OP_MANAGE_CLUSTER; }
    if code == CMD_SEND_MESSAGES { return VSR_OP_SEND_MESSAGES; }
    if code == CMD_STORE_CONSUMER_OFFSET { return VSR_OP_STORE_CONSUMER_OFFSET; }
    if code == CMD_DELETE_CONSUMER_OFFSET { return VSR_OP_DELETE_CONSUMER_OFFSET; }
    return VSR_OP_NON_REPLICATED;
}

// ---------------------------------------------------------------------------
// VSR 256-Byte RequestHeader / ReplyHeader / EvictionHeader Codecs
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("VsrRequestHeader")
struct VsrRequestHeader {
    size: u32 = 256,
    view: u32 = 0,
    release: u32 = 0,
    command: u8 = VSR_CMD_REQUEST,
    replica: u8 = 0,
    client_lo: u64 = 0,
    client_hi: u64 = 0,
    request_checksum_lo: u64 = 0,
    request_checksum_hi: u64 = 0,
    timestamp: u64 = 0,
    request: u64 = 0,
    operation: u8 = VSR_OP_NON_REPLICATED,
    session: u64 = 0,
    user_id: u32 = 0,
    command_code: u32 = 0, // reserved[0..4]
    partition_incarnation: u64 = 0,
    owner_generation: u64 = 0,
    minimum_metadata_op: u64 = 0,
}

@kboot_ddd::ValueObject("VsrReplyHeader")
struct VsrReplyHeader {
    size: u32 = 256,
    view: u32 = 0,
    command: u8 = VSR_CMD_REPLY,
    replica: u8 = 0,
    request_checksum_lo: u64 = 0,
    request_checksum_hi: u64 = 0,
    client_lo: u64 = 0,
    client_hi: u64 = 0,
    op: u64 = 0,
    commit: u64 = 0,
    timestamp: u64 = 0,
    request: u64 = 0,
    operation: u8 = 0,
    status: u32 = 0,
    committed_result: u8 = 1,
    partition_incarnation: u64 = 0,
}

fn decode_vsr_request_header(buf: const u8[:]) -> VsrRequestHeader, bool {
    if buf.len < VSR_HEADER_SIZE { return VsrRequestHeader { .. }, false; }
    let sz = binary::u32le(buf, 48);
    if (sz as i64) < VSR_HEADER_SIZE || (sz as i64) > VSR_MAX_FRAME_SIZE {
        return VsrRequestHeader { .. }, false;
    }
    return VsrRequestHeader {
        size: sz,
        view: binary::u32le(buf, 52),
        release: binary::u32le(buf, 56),
        command: buf[60],
        replica: buf[61],
        client_lo: binary::u64le(buf, 128),
        client_hi: binary::u64le(buf, 136),
        request_checksum_lo: binary::u64le(buf, 144),
        request_checksum_hi: binary::u64le(buf, 152),
        timestamp: binary::u64le(buf, 160),
        request: binary::u64le(buf, 168),
        operation: buf[176],
        session: binary::u64le(buf, 184),
        user_id: binary::u32le(buf, 192),
        command_code: binary::u32le(buf, 196),
        partition_incarnation: binary::u64le(buf, 200),
        owner_generation: binary::u64le(buf, 208),
        minimum_metadata_op: binary::u64le(buf, 216),
    }, true;
}

fn encode_vsr_request_frame(h: const VsrRequestHeader&, body: const u8[:], out: u8[>..]&) {
    let start = out.len;
    let total_sz: u32 = (VSR_HEADER_SIZE + body.len) as! u32;
    for _ in 48 { out.push(0); }                         // 0..48 checksums + cluster
    binary::write_u32le(out, total_sz);                  // 48..52
    binary::write_u32le(out, h.view);                    // 52..56
    binary::write_u32le(out, h.release);                 // 56..60
    out.push(VSR_CMD_REQUEST);                           // 60
    out.push(h.replica);                                 // 61
    for _ in 66 { out.push(0); }                         // 62..128 reserved_frame
    binary::write_u64le(out, h.client_lo);               // 128..136
    binary::write_u64le(out, h.client_hi);               // 136..144
    binary::write_u64le(out, h.request_checksum_lo);     // 144..152
    binary::write_u64le(out, h.request_checksum_hi);     // 152..160
    binary::write_u64le(out, h.timestamp);               // 160..168
    binary::write_u64le(out, h.request);                 // 168..176
    out.push(h.operation);                               // 176
    for _ in 7 { out.push(0); }                          // 177..184 operation_padding
    binary::write_u64le(out, h.session);                 // 184..192
    binary::write_u32le(out, h.user_id);                 // 192..196
    binary::write_u32le(out, h.command_code);            // 196..200
    binary::write_u64le(out, h.partition_incarnation);   // 200..208
    binary::write_u64le(out, h.owner_generation);        // 208..216
    binary::write_u64le(out, h.minimum_metadata_op);     // 216..224
    for _ in 32 { out.push(0); }                         // 224..256 reserved_tail
    assert(out.len - start == VSR_HEADER_SIZE);
    out.append(body);
}

fn encode_vsr_reply_frame(h: const VsrReplyHeader&, body: const u8[:], out: u8[>..]&) {
    let start = out.len;
    let total_sz: u32 = (VSR_HEADER_SIZE + body.len) as! u32;
    for _ in 48 { out.push(0); }                         // 0..48
    binary::write_u32le(out, total_sz);                  // 48..52
    binary::write_u32le(out, h.view);                    // 52..56
    binary::write_u32le(out, 0);                         // 56..60 release
    out.push(VSR_CMD_REPLY);                             // 60
    out.push(h.replica);                                 // 61
    for _ in 66 { out.push(0); }                         // 62..128
    binary::write_u64le(out, h.request_checksum_lo);     // 128..136
    binary::write_u64le(out, h.request_checksum_hi);     // 136..144
    for _ in 16 { out.push(0); }                         // 144..160 context
    binary::write_u64le(out, h.client_lo);               // 160..168
    binary::write_u64le(out, h.client_hi);               // 168..176
    binary::write_u64le(out, h.op);                      // 176..184
    binary::write_u64le(out, h.commit);                  // 184..192
    binary::write_u64le(out, h.timestamp);               // 192..200
    binary::write_u64le(out, h.request);                 // 200..208
    out.push(h.operation);                               // 208
    for _ in 7 { out.push(0); }                          // 209..216
    binary::write_u32le(out, h.status);                  // 216..220
    out.push(h.committed_result);                        // 220
    out.push(0); out.push(0); out.push(0);               // 221..224
    binary::write_u64le(out, h.partition_incarnation);   // 224..232
    for _ in 24 { out.push(0); }                         // 232..256
    assert(out.len - start == VSR_HEADER_SIZE);
    out.append(body);
}

fn decode_vsr_reply_header(buf: const u8[:]) -> VsrReplyHeader, bool {
    if buf.len < VSR_HEADER_SIZE { return VsrReplyHeader { .. }, false; }
    let sz = binary::u32le(buf, 48);
    if (sz as i64) < VSR_HEADER_SIZE || (sz as i64) > VSR_MAX_FRAME_SIZE {
        return VsrReplyHeader { .. }, false;
    }
    return VsrReplyHeader {
        size: sz,
        view: binary::u32le(buf, 52),
        command: buf[60],
        replica: buf[61],
        request_checksum_lo: binary::u64le(buf, 128),
        request_checksum_hi: binary::u64le(buf, 136),
        client_lo: binary::u64le(buf, 160),
        client_hi: binary::u64le(buf, 168),
        op: binary::u64le(buf, 176),
        commit: binary::u64le(buf, 184),
        timestamp: binary::u64le(buf, 192),
        request: binary::u64le(buf, 200),
        operation: buf[208],
        status: binary::u32le(buf, 216),
        committed_result: buf[220],
        partition_incarnation: binary::u64le(buf, 224),
    }, true;
}

fn encode_vsr_eviction_frame(client_lo: u64, client_hi: u64, reason: u8, out: u8[>..]&) {
    let start = out.len;
    for _ in 48 { out.push(0); }
    binary::write_u32le(out, VSR_HEADER_SIZE as! u32);   // 48..52
    binary::write_u32le(out, 0);                         // 52..56 view
    binary::write_u32le(out, 0);                         // 56..60 release
    out.push(VSR_CMD_EVICTION);                          // 60
    out.push(0);                                         // 61 replica
    for _ in 66 { out.push(0); }                         // 62..128
    binary::write_u64le(out, client_lo);                 // 128..136
    binary::write_u64le(out, client_hi);                 // 136..144
    binary::write_u32le(out, IGGY_PROTOCOL_VERSION);     // 144..148 server_protocol_version
    binary::write_u32le(out, IGGY_PROTOCOL_VERSION);     // 148..152 server_protocol_version_min
    for _ in 103 { out.push(0); }                        // 152..255
    out.push(reason);                                    // 255
    assert(out.len - start == VSR_HEADER_SIZE);
}

// Result-framed reply wrapper (core/binary_protocol/src/consensus/reply_result.rs)
fn encode_result_framed_ok(payload: const u8[:], out: u8[>..]&) {
    binary::write_u32le(out, 0);
    out.append(payload);
}

fn encode_result_framed_err(iggy_err: u32, out: u8[>..]&) {
    binary::write_u32le(out, 1);
    binary::write_u32le(out, 0);
    binary::write_u32le(out, iggy_err);
}

// ---------------------------------------------------------------------------
// Wire Primitives Codecs (WireName, WireIdentifier, WirePartitioning, etc.)
// ---------------------------------------------------------------------------

fn write_wire_name(out: u8[>..]&, s: const u8[:]) {
    let n = if s.len > 255 { 255 } else { s.len };
    out.push(n as! u8);
    out.append(s[..n]);
}

fn read_wire_name(r: binary::Reader&) -> const u8[:], bool {
    let n, ok = binary::read_u8(r);
    if !ok { return r.data[..0], false; }
    return binary::read_bytes(r, n as i64);
}

fn write_len32_str(out: u8[>..]&, s: const u8[:]) {
    binary::write_u32le(out, s.len as! u32);
    out.append(s);
}

fn read_len32_str(r: binary::Reader&) -> const u8[:], bool {
    let n, ok = binary::read_u32le(r);
    if !ok || (n as i64) > 1048576 { return r.data[..0], false; }
    return binary::read_bytes(r, n as i64);
}

fn write_wire_identifier(out: u8[>..]&, id: const stream_ctx::Identifier&) {
    if id.kind == stream_ctx::ID_KIND_NUMERIC {
        out.push(stream_ctx::ID_KIND_NUMERIC);
        out.push(4);
        binary::write_u32le(out, id.num_id);
    } else {
        out.push(stream_ctx::ID_KIND_STRING);
        write_wire_name(out, id.str_id[..]);
    }
}

fn read_wire_identifier(r: binary::Reader&) -> stream_ctx::Identifier, bool {
    let kind, ok1 = binary::read_u8(r);
    let len, ok2 = binary::read_u8(r);
    if !ok1 || !ok2 { return stream_ctx::Identifier { .. }, false; }
    if kind == stream_ctx::ID_KIND_NUMERIC {
        if len != 4 { return stream_ctx::Identifier { .. }, false; }
        let v, ok3 = binary::read_u32le(r);
        if !ok3 { return stream_ctx::Identifier { .. }, false; }
        return stream_ctx::id_numeric(v), true;
    }
    if kind == stream_ctx::ID_KIND_STRING {
        if len == 0 { return stream_ctx::Identifier { .. }, false; }
        let s, ok3 = binary::read_bytes(r, len as i64);
        if !ok3 { return stream_ctx::Identifier { .. }, false; }
        return stream_ctx::id_named(s), true;
    }
    return stream_ctx::Identifier { .. }, false;
}

fn write_wire_partitioning(out: u8[>..]&, p: const stream_ctx::Partitioning&) {
    out.push(p.kind);
    if p.kind == stream_ctx::PART_KIND_BALANCED {
        out.push(0);
    } else if p.kind == stream_ctx::PART_KIND_PARTITION_ID {
        out.push(4);
        binary::write_u32le(out, p.partition_id);
    } else {
        write_wire_name(out, p.key[..]);
    }
}

fn read_wire_partitioning(r: binary::Reader&) -> stream_ctx::Partitioning, bool {
    let kind, ok1 = binary::read_u8(r);
    let len, ok2 = binary::read_u8(r);
    if !ok1 || !ok2 { return stream_ctx::Partitioning { .. }, false; }
    if kind == stream_ctx::PART_KIND_BALANCED {
        if len != 0 { return stream_ctx::Partitioning { .. }, false; }
        return stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_BALANCED, .. }, true;
    }
    if kind == stream_ctx::PART_KIND_PARTITION_ID {
        if len != 4 { return stream_ctx::Partitioning { .. }, false; }
        let pid, ok3 = binary::read_u32le(r);
        if !ok3 { return stream_ctx::Partitioning { .. }, false; }
        return stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: pid, .. }, true;
    }
    if kind == stream_ctx::PART_KIND_MESSAGES_KEY {
        if len == 0 { return stream_ctx::Partitioning { .. }, false; }
        let k, ok3 = binary::read_bytes(r, len as i64);
        if !ok3 { return stream_ctx::Partitioning { .. }, false; }
        return stream_ctx::Partitioning {
            kind: stream_ctx::PART_KIND_MESSAGES_KEY,
            partition_id: 0,
            key: kboot_ddd::clip(k, 255),
        }, true;
    }
    return stream_ctx::Partitioning { .. }, false;
}

fn write_wire_polling_strategy(out: u8[>..]&, s: const message_ctx::PollingStrategy&) {
    out.push(s.kind);
    binary::write_u64le(out, s.value);
}

fn read_wire_polling_strategy(r: binary::Reader&) -> message_ctx::PollingStrategy, bool {
    let k, ok1 = binary::read_u8(r);
    let v, ok2 = binary::read_u64le(r);
    if !ok1 || !ok2 || k < 1 || k > 7 { return message_ctx::PollingStrategy { .. }, false; }
    return message_ctx::PollingStrategy { kind: k, value: v }, true;
}

fn write_wire_consumer(out: u8[>..]&, c: const message_ctx::ConsumerRef&) {
    out.push(c.kind);
    write_wire_identifier(out, c.id);
}

fn read_wire_consumer(r: binary::Reader&) -> message_ctx::ConsumerRef, bool {
    let k, ok1 = binary::read_u8(r);
    if !ok1 || k < 1 || k > 3 { return message_ctx::ConsumerRef { .. }, false; }
    let id, ok2 = read_wire_identifier(r);
    if !ok2 { return message_ctx::ConsumerRef { .. }, false; }
    return message_ctx::ConsumerRef { kind: k, id: id }, true;
}

fn write_wire_permissions(out: u8[>..]&, p: const identity_ctx::Permissions&) {
    out.push(if p.global.manage_servers { 1 } else { 0 });
    out.push(if p.global.read_servers { 1 } else { 0 });
    out.push(if p.global.manage_users { 1 } else { 0 });
    out.push(if p.global.read_users { 1 } else { 0 });
    out.push(if p.global.manage_streams { 1 } else { 0 });
    out.push(if p.global.read_streams { 1 } else { 0 });
    out.push(if p.global.manage_topics { 1 } else { 0 });
    out.push(if p.global.read_topics { 1 } else { 0 });
    out.push(if p.global.poll_messages { 1 } else { 0 });
    out.push(if p.global.send_messages { 1 } else { 0 });
    if p.stream_count == 0 {
        out.push(0);
        return;
    }
    out.push(1);
    for i in p.stream_count {
        let sp = p.streams[i];
        binary::write_u32le(out, sp.stream_id);
        out.push(if sp.manage_stream { 1 } else { 0 });
        out.push(if sp.read_stream { 1 } else { 0 });
        out.push(if sp.manage_topics { 1 } else { 0 });
        out.push(if sp.read_topics { 1 } else { 0 });
        out.push(if sp.poll_messages { 1 } else { 0 });
        out.push(if sp.send_messages { 1 } else { 0 });
        if sp.topic_count == 0 {
            out.push(0);
        } else {
            out.push(1);
            for j in sp.topic_count {
                let tp = sp.topics[j];
                binary::write_u32le(out, tp.topic_id);
                out.push(if tp.manage_topic { 1 } else { 0 });
                out.push(if tp.read_topic { 1 } else { 0 });
                out.push(if tp.poll_messages { 1 } else { 0 });
                out.push(if tp.send_messages { 1 } else { 0 });
                out.push(if j + 1 < sp.topic_count { 1 } else { 0 });
            }
        }
        out.push(if i + 1 < p.stream_count { 1 } else { 0 });
    }
}

fn read_wire_permissions(data: const u8[:]) -> identity_ctx::Permissions, bool {
    var r = binary::reader(data);
    var p = identity_ctx::Permissions { has_permissions: true, .. };
    let b0, o0 = binary::read_u8(r); let b1, o1 = binary::read_u8(r);
    let b2, o2 = binary::read_u8(r); let b3, o3 = binary::read_u8(r);
    let b4, o4 = binary::read_u8(r); let b5, o5 = binary::read_u8(r);
    let b6, o6 = binary::read_u8(r); let b7, o7 = binary::read_u8(r);
    let b8, o8 = binary::read_u8(r); let b9, o9 = binary::read_u8(r);
    let hs, os = binary::read_u8(r);
    if !(o0 && o1 && o2 && o3 && o4 && o5 && o6 && o7 && o8 && o9 && os) {
        return identity_ctx::Permissions { .. }, false;
    }
    p.global = identity_ctx::GlobalPermissions {
        manage_servers: b0 != 0, read_servers: b1 != 0,
        manage_users: b2 != 0, read_users: b3 != 0,
        manage_streams: b4 != 0, read_streams: b5 != 0,
        manage_topics: b6 != 0, read_topics: b7 != 0,
        poll_messages: b8 != 0, send_messages: b9 != 0,
    };
    if hs == 0 { return p, true; }
    var more_s: u8 = 1;
    while more_s != 0 {
        if p.stream_count >= 16 { return p, false; }
        let sid, ok_sid = binary::read_u32le(r);
        let s0, ok0 = binary::read_u8(r); let s1, ok1 = binary::read_u8(r);
        let s2, ok2 = binary::read_u8(r); let s3, ok3 = binary::read_u8(r);
        let s4, ok4 = binary::read_u8(r); let s5, ok5 = binary::read_u8(r);
        let ht, okt = binary::read_u8(r);
        if !(ok_sid && ok0 && ok1 && ok2 && ok3 && ok4 && ok5 && okt) { return p, false; }
        var sp = identity_ctx::StreamPermissions {
            stream_id: sid,
            manage_stream: s0 != 0, read_stream: s1 != 0,
            manage_topics: s2 != 0, read_topics: s3 != 0,
            poll_messages: s4 != 0, send_messages: s5 != 0,
            ..
        };
        if ht != 0 {
            var more_t: u8 = 1;
            while more_t != 0 {
                if sp.topic_count >= 16 { return p, false; }
                let tid, otid = binary::read_u32le(r);
                let t0, q0 = binary::read_u8(r); let t1, q1 = binary::read_u8(r);
                let t2, q2 = binary::read_u8(r); let t3, q3 = binary::read_u8(r);
                let nt, qn = binary::read_u8(r);
                if !(otid && q0 && q1 && q2 && q3 && qn) { return p, false; }
                sp.topics[sp.topic_count] = identity_ctx::TopicPermissions {
                    topic_id: tid,
                    manage_topic: t0 != 0, read_topic: t1 != 0,
                    poll_messages: t2 != 0, send_messages: t3 != 0,
                };
                sp.topic_count += 1;
                more_t = nt;
            }
        }
        p.streams[p.stream_count] = sp;
        p.stream_count += 1;
        let ns, oks = binary::read_u8(r);
        if !oks { return p, false; }
        more_s = ns;
    }
    return p, true;
}

fn read_wire_page_query(r: binary::Reader&) -> cluster_ctx::PageQuery, bool {
    if r.pos >= r.data.len {
        return cluster_ctx::PageQuery { .. }, true;
    }
    let ord, o1 = binary::read_u8(r);
    let desc, o2 = binary::read_u8(r);
    let lim, o3 = binary::read_u32le(r);
    let clen, o4 = binary::read_u8(r);
    if !(o1 && o2 && o3 && o4) { return cluster_ctx::PageQuery { .. }, false; }
    var pq = cluster_ctx::PageQuery {
        order: ord,
        descending: desc != 0,
        limit: lim,
        has_limit: lim > 0,
        ..
    };
    if clen > 0 {
        let cb, oc = binary::read_bytes(r, clen as i64);
        if !oc { return pq, false; }
        var ck: u8 = 0; var ccr: u64 = 0; var cid: u64 = 0;
        if !cluster_ctx::decode_cursor_bin(cb, ck, ccr, cid) { return pq, false; }
        pq.has_cursor = true;
        pq.cursor_kind = ck;
        pq.cursor_created_at = ccr;
        pq.cursor_id = cid;
    }
    let nlen, o5 = binary::read_u8(r);
    if !o5 { return pq, false; }
    if nlen > 0 {
        let nm, onm = binary::read_bytes(r, nlen as i64);
        if !onm { return pq, false; }
        pq.name_filter = kboot_ddd::clip(nm, 255);
    }
    return pq, true;
}
