// Bounded Context: Stream & Topic Topology (Streams, Topics, Partitions, Segments,
// 24-Byte Sparse Index, Partitioning, Exact XxHash32 & XxHash3_64)
// Strict DDD Domain Layer: ZERO I/O, ZERO SQL, ZERO HTTP, ZERO OS/FFI.

namespace stream_ctx;

import std;
import binary;
import kboot_ddd;
import src.domain.identity_ctx;

@kboot_ddd::BoundedContext("stream", "1.0")
struct StreamContext {}

// ---------------------------------------------------------------------------
// Constants & Enums (exact Apache Iggy parity)
// ---------------------------------------------------------------------------

let ID_KIND_NUMERIC: u8 = 1;
let ID_KIND_STRING: u8  = 2;

let PART_KIND_BALANCED: u8     = 1;
let PART_KIND_PARTITION_ID: u8 = 2;
let PART_KIND_MESSAGES_KEY: u8 = 3;

let COMP_NONE: u8 = 1;
let COMP_GZIP: u8 = 2;

let INDEX_ENTRY_SIZE: i64 = 24; // [offset: u64 LE][timestamp: u64 LE][position: u64 LE]
let DEFAULT_SEGMENT_MAX_BYTES: u64 = 1073741824; // 1 GiB
let MAX_PARTITIONS_PER_OP: u32 = 100000;

// ---------------------------------------------------------------------------
// Pure-K Exact XxHash32 (used by Apache Iggy MessagesKey partitioning)
// ---------------------------------------------------------------------------

let XXH32_P1: u32 = 0x9E3779B1;
let XXH32_P2: u32 = 0x85EBCA77;
let XXH32_P3: u32 = 0xC2B2AE3D;
let XXH32_P4: u32 = 0x27D4EB2F;
let XXH32_P5: u32 = 0x165667B1;

fn xxh32_round(acc: u32, lane: u32) -> u32 {
    var a = acc + lane * XXH32_P2;
    a = rotl(a, 13);
    return a * XXH32_P1;
}

fn xxhash32(data: const u8[:], seed: u32) -> u32 {
    let n = data.len;
    var h: u32 = 0;
    var p: i64 = 0;
    if n >= 16 {
        var v1 = seed + XXH32_P1 + XXH32_P2;
        var v2 = seed + XXH32_P2;
        var v3 = seed;
        var v4 = seed - XXH32_P1;
        let lim = n - 16;
        while p <= lim {
            v1 = xxh32_round(v1, binary::u32le(data, p));
            v2 = xxh32_round(v2, binary::u32le(data, p + 4));
            v3 = xxh32_round(v3, binary::u32le(data, p + 8));
            v4 = xxh32_round(v4, binary::u32le(data, p + 12));
            p += 16;
        }
        h = rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18);
    } else {
        h = seed + XXH32_P5;
    }
    h = h + (n as! u32);
    while p + 4 <= n {
        h = h + binary::u32le(data, p) * XXH32_P3;
        h = rotl(h, 17) * XXH32_P4;
        p += 4;
    }
    while p < n {
        h = h + data[p] * XXH32_P5;
        h = rotl(h, 11) * XXH32_P1;
        p += 1;
    }
    h ^= h >> 15;
    h = h * XXH32_P2;
    h ^= h >> 13;
    h = h * XXH32_P3;
    h ^= h >> 16;
    return h;
}

// ---------------------------------------------------------------------------
// Pure-K Exact XxHash3_64 (seed=0, exact RFC/xxHash v0.8.x default secret)
// Used by Apache Iggy BatchHeader.batch_checksum & BatchMessageHeader.checksum
// ---------------------------------------------------------------------------

let XXH3_SECRET: u8[192] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
];

let XXH64_P1: u64 = 0x9E3779B185EBCA87;
let XXH64_P2: u64 = 0xC2B2AE3D27D4EB4F;
let XXH64_P3: u64 = 0x165667B19E3779F9;
let XXH64_P4: u64 = 0x85EBCA77C2B2AE63;
let XXH64_P5: u64 = 0x27D4EB2F165667C5;
let XXH3_P_MX1: u64 = 0x165667919E3779F9;
let XXH3_P_MX2: u64 = 0x9FB21C651E98DF25;

// Exact 64x64 -> 128 bit multiply, returning lo ^ hi (XXH3_mul128_fold64)
fn xxh3_mul128_fold64(lhs: u64, rhs: u64) -> u64 {
    let a0 = lhs & 0xFFFFFFFF;
    let a1 = lhs >> 32;
    let b0 = rhs & 0xFFFFFFFF;
    let b1 = rhs >> 32;
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 32) + (p01 & 0xFFFFFFFF) + (p10 & 0xFFFFFFFF);
    let lo = (p00 & 0xFFFFFFFF) | (mid << 32);
    let hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return lo ^ hi;
}

fn xxh64_avalanche(h0: u64) -> u64 {
    var h = h0;
    h ^= h >> 33;
    h = h * XXH64_P2;
    h ^= h >> 29;
    h = h * XXH64_P3;
    h ^= h >> 32;
    return h;
}

fn xxh3_avalanche(h0: u64) -> u64 {
    var h = h0;
    h ^= h >> 37;
    h = h * XXH3_P_MX1;
    h ^= h >> 32;
    return h;
}

fn xxh3_rrmxmx(h0: u64, len: u64) -> u64 {
    var h = h0 ^ (rotl(h0, 49) ^ rotl(h0, 24));
    h = h * XXH3_P_MX2;
    h ^= (h >> 35) + len;
    h = h * XXH3_P_MX2;
    return h ^ (h >> 28);
}

fn xxh3_u64le(b: const u8[:], at: i64) -> u64 {
    return b[at] |
           ((b[at + 1] as u64) << 8) |
           ((b[at + 2] as u64) << 16) |
           ((b[at + 3] as u64) << 24) |
           ((b[at + 4] as u64) << 32) |
           ((b[at + 5] as u64) << 40) |
           ((b[at + 6] as u64) << 48) |
           ((b[at + 7] as u64) << 56);
}

fn xxh3_mix16b(data: const u8[:], off: i64, sec_off: i64) -> u64 {
    let d = data[off..off + 16];
    let s = XXH3_SECRET[sec_off..sec_off + 16];
    let i0 = xxh3_u64le(d, 0);
    let i1 = xxh3_u64le(d, 8);
    let s0 = xxh3_u64le(s, 0);
    let s1 = xxh3_u64le(s, 8);
    return xxh3_mul128_fold64(i0 ^ s0, i1 ^ s1);
}

fn xxh3_acc_512(acc: u64[8]&, data: const u8[:], off: i64, sec_off: i64) {
    let d = data[off..off + 64];
    let s = XXH3_SECRET[sec_off..sec_off + 64];
    let d0 = xxh3_u64le(d, 0);  let k0 = d0 ^ xxh3_u64le(s, 0);
    let d1 = xxh3_u64le(d, 8);  let k1 = d1 ^ xxh3_u64le(s, 8);
    let d2 = xxh3_u64le(d, 16); let k2 = d2 ^ xxh3_u64le(s, 16);
    let d3 = xxh3_u64le(d, 24); let k3 = d3 ^ xxh3_u64le(s, 24);
    let d4 = xxh3_u64le(d, 32); let k4 = d4 ^ xxh3_u64le(s, 32);
    let d5 = xxh3_u64le(d, 40); let k5 = d5 ^ xxh3_u64le(s, 40);
    let d6 = xxh3_u64le(d, 48); let k6 = d6 ^ xxh3_u64le(s, 48);
    let d7 = xxh3_u64le(d, 56); let k7 = d7 ^ xxh3_u64le(s, 56);
    acc[1] = acc[1] + d0; acc[0] = acc[0] + ((k0 & 0xFFFFFFFF) * (k0 >> 32));
    acc[0] = acc[0] + d1; acc[1] = acc[1] + ((k1 & 0xFFFFFFFF) * (k1 >> 32));
    acc[3] = acc[3] + d2; acc[2] = acc[2] + ((k2 & 0xFFFFFFFF) * (k2 >> 32));
    acc[2] = acc[2] + d3; acc[3] = acc[3] + ((k3 & 0xFFFFFFFF) * (k3 >> 32));
    acc[5] = acc[5] + d4; acc[4] = acc[4] + ((k4 & 0xFFFFFFFF) * (k4 >> 32));
    acc[4] = acc[4] + d5; acc[5] = acc[5] + ((k5 & 0xFFFFFFFF) * (k5 >> 32));
    acc[7] = acc[7] + d6; acc[6] = acc[6] + ((k6 & 0xFFFFFFFF) * (k6 >> 32));
    acc[6] = acc[6] + d7; acc[7] = acc[7] + ((k7 & 0xFFFFFFFF) * (k7 >> 32));
}

fn xxh3_scramble_acc(acc: u64[8]&, sec_off: i64) {
    let s = XXH3_SECRET[sec_off..sec_off + 64];
    for i in 8 {
        var a = acc[i];
        a ^= a >> 47;
        a ^= xxh3_u64le(s, i * 8);
        a = a * XXH32_P1;
        acc[i] = a;
    }
}

fn xxh3_merge_accs(acc: const u64[8]&, sec_off: i64, start: u64) -> u64 {
    let s = XXH3_SECRET[sec_off..sec_off + 64];
    var r = start;
    for i in 4 {
        let a0 = acc[i * 2] ^ xxh3_u64le(s, i * 16);
        let a1 = acc[i * 2 + 1] ^ xxh3_u64le(s, i * 16 + 8);
        r = r + xxh3_mul128_fold64(a0, a1);
    }
    return xxh3_avalanche(r);
}

fn xxhash3_64(data: const u8[:]) -> u64 {
    let n = data.len;
    let nu = n as u64;
    if n == 0 {
        let s56 = binary::u64le(XXH3_SECRET[..], 56);
        let s64 = binary::u64le(XXH3_SECRET[..], 64);
        return xxh64_avalanche(s56 ^ s64);
    }
    if n <= 3 {
        let c1 = data[0] as u32;
        let c2 = data[n >> 1] as u32;
        let c3 = data[n - 1] as u32;
        let comb = (c1 << 16) | (c2 << 24) | c3 | ((n as! u32) << 8);
        let bitflip = ((binary::u32le(XXH3_SECRET[..], 0) ^ binary::u32le(XXH3_SECRET[..], 4)) as u64);
        return xxh64_avalanche(comb ^ bitflip);
    }
    if n <= 8 {
        let lo = binary::u32le(data, 0) as u64;
        let hi = binary::u32le(data, n - 4) as u64;
        let comb = hi + (lo << 32);
        let bitflip = binary::u64le(XXH3_SECRET[..], 8) ^ binary::u64le(XXH3_SECRET[..], 16);
        return xxh3_rrmxmx(comb ^ bitflip, nu);
    }
    if n <= 16 {
        let bf1 = binary::u64le(XXH3_SECRET[..], 24) ^ binary::u64le(XXH3_SECRET[..], 32);
        let bf2 = binary::u64le(XXH3_SECRET[..], 40) ^ binary::u64le(XXH3_SECRET[..], 48);
        let lo = binary::u64le(data, 0) ^ bf1;
        let hi = binary::u64le(data, n - 8) ^ bf2;
        let acc = nu + bswap64(lo) + hi + xxh3_mul128_fold64(lo, hi);
        return xxh3_avalanche(acc);
    }
    if n <= 128 {
        var acc = nu * XXH64_P1;
        if n > 32 {
            if n > 64 {
                if n > 96 {
                    acc = acc + xxh3_mix16b(data, 48, 96);
                    acc = acc + xxh3_mix16b(data, n - 64, 112);
                }
                acc = acc + xxh3_mix16b(data, 32, 64);
                acc = acc + xxh3_mix16b(data, n - 48, 80);
            }
            acc = acc + xxh3_mix16b(data, 16, 32);
            acc = acc + xxh3_mix16b(data, n - 32, 48);
        }
        acc = acc + xxh3_mix16b(data, 0, 0);
        acc = acc + xxh3_mix16b(data, n - 16, 16);
        return xxh3_avalanche(acc);
    }
    if n <= 240 {
        var acc = nu * XXH64_P1;
        let nb = n / 16;
        for i in 8 {
            acc = acc + xxh3_mix16b(data, i * 16, i * 16);
        }
        acc = xxh3_avalanche(acc);
        for i in 8..nb {
            acc = acc + xxh3_mix16b(data, i * 16, (i - 8) * 16 + 3);
        }
        acc = acc + xxh3_mix16b(data, n - 16, 119);
        return xxh3_avalanche(acc);
    }
    // Long path (> 240 bytes)
    var acc: u64[8] = [
        XXH32_P3, XXH64_P1, XXH64_P2, XXH64_P3,
        XXH64_P4, XXH32_P2, XXH64_P5, XXH32_P1,
    ];
    let stripes_per_block: i64 = (192 - 64) / 8; // 16
    let block_len: i64 = 64 * stripes_per_block;  // 1024
    let nb_blocks = (n - 1) / block_len;
    for b in nb_blocks {
        for s in stripes_per_block {
            xxh3_acc_512(acc, data, b * block_len + s * 64, s * 8);
        }
        xxh3_scramble_acc(acc, 192 - 64);
    }
    let last_block_off = nb_blocks * block_len;
    let nb_stripes = ((n - 1) - last_block_off) / 64;
    for s in nb_stripes {
        xxh3_acc_512(acc, data, last_block_off + s * 64, s * 8);
    }
    xxh3_acc_512(acc, data, n - 64, 192 - 64 - 7);
    return xxh3_merge_accs(acc, 11, nu * XXH64_P1);
}

fn bswap64(v: u64) -> u64 {
    return ((v & 0x00000000000000FF) << 56) |
           ((v & 0x000000000000FF00) << 40) |
           ((v & 0x0000000000FF0000) << 24) |
           ((v & 0x00000000FF000000) << 8)  |
           ((v & 0x000000FF00000000) >> 8)  |
           ((v & 0x0000FF0000000000) >> 24) |
           ((v & 0x00FF000000000000) >> 40) |
           ((v & 0xFF00000000000000) >> 56);
}

// ---------------------------------------------------------------------------
// Value Objects: Identifier, Partitioning, IndexEntry
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("Identifier")
struct Identifier {
    kind: u8 = ID_KIND_NUMERIC,
    num_id: u32 = 0,
    str_id: u8[..255] = "",
}

fn id_numeric(v: u32) -> Identifier {
    return Identifier { kind: ID_KIND_NUMERIC, num_id: v, str_id: "" };
}

fn id_named(s: const u8[:]) -> Identifier {
    return Identifier { kind: ID_KIND_STRING, num_id: 0, str_id: kboot_ddd::clip(s, 255) };
}

fn id_from_str(raw: const u8[:]) -> Identifier {
    let v, ok = parse_int(raw, 10);
    if ok && v >= 0 && v <= 4294967295 {
        return id_numeric(v as! u32);
    }
    return id_named(raw);
}

@kboot_ddd::ValueObject("Partitioning")
struct Partitioning {
    kind: u8 = PART_KIND_BALANCED,
    partition_id: u32 = 0,
    key: u8[..255] = "",
}

@kboot_ddd::Invariant("valid_resource_name")
fn resource_name_valid(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 255 { return false; }
    for c in name {
        if c < 32 || c == 127 || c == '/' || c == '\\' { return false; }
    }
    return true;
}

fn select_partition(p: const Partitioning&, partitions_count: u32,
                    rr_counter: u64) -> u32, kboot_ddd::DomainError {
    if partitions_count == 0 {
        return 0, identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "topic has zero partitions");
    }
    if p.kind == PART_KIND_BALANCED {
        return (rr_counter % partitions_count) as! u32, kboot_ddd::ok_err();
    }
    if p.kind == PART_KIND_PARTITION_ID {
        if p.partition_id >= partitions_count {
            return 0, identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "partition id out of range");
        }
        return p.partition_id, kboot_ddd::ok_err();
    }
    if p.kind == PART_KIND_MESSAGES_KEY {
        if p.key.len == 0 || p.key.len > 255 {
            return 0, identity_ctx::err_iggy(identity_ctx::ERR_INVALID_KEY_VALUE_LENGTH, "messages key must be 1..255 bytes");
        }
        let h = xxhash32(p.key[..], 0);
        return h % partitions_count, kboot_ddd::ok_err();
    }
    return 0, identity_ctx::err_iggy(identity_ctx::ERR_INVALID_FORMAT, "invalid partitioning kind");
}

// 24-byte on-disk sparse index entry (Apache Iggy core/partitions/src/iggy_index.rs)
@kboot_ddd::ValueObject("IndexEntry")
struct IndexEntry {
    offset: u64 = 0,
    timestamp: u64 = 0,
    position: u64 = 0,
}

fn encode_index_entry(e: const IndexEntry&, out: u8[>..]&) {
    binary::write_u64le(out, e.offset);
    binary::write_u64le(out, e.timestamp);
    binary::write_u64le(out, e.position);
}

fn decode_index_entry(data: const u8[:], at: i64) -> IndexEntry, bool {
    if at < 0 || at + INDEX_ENTRY_SIZE > data.len { return IndexEntry { .. }, false; }
    return IndexEntry {
        offset: binary::u64le(data, at),
        timestamp: binary::u64le(data, at + 8),
        position: binary::u64le(data, at + 16),
    }, true;
}

// ---------------------------------------------------------------------------
// Aggregates & Entities: Stream, Topic, Partition, Segment
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Stream", "stream")
struct StreamAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    stream_id: u32 = 0,
    name: u8[..255] = "",
    created_at_us: u64 = 0,
    topics_count: u32 = 0,
    size_bytes: u64 = 0,
    messages_count: u64 = 0,
    options_json: u8[..1023] = "{}",
}

@kboot_ddd::Aggregate("Topic", "stream")
struct TopicAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    stream_id: u32 = 0,
    topic_id: u32 = 0,
    name: u8[..255] = "",
    created_at_us: u64 = 0,
    partitions_count: u32 = 0,
    compression: u8 = COMP_NONE,
    replication_factor: u8 = 1,
    message_expiry_us: u64 = 0, // 0 = unlimited
    max_topic_size: u64 = 0,    // 0 = unlimited
    segment_max_bytes: u64 = DEFAULT_SEGMENT_MAX_BYTES,
    size_bytes: u64 = 0,
    messages_count: u64 = 0,
    options_json: u8[..1023] = "{}",
}

@kboot_ddd::Entity("Partition")
struct PartitionEntity {
    stream_id: u32 = 0,
    topic_id: u32 = 0,
    partition_id: u32 = 0,
    created_at_us: u64 = 0,
    segments_count: u32 = 1,
    current_offset: u64 = 0,
    has_messages: bool = false,
    size_bytes: u64 = 0,
    messages_count: u64 = 0,
    incarnation: u64 = 1,
    owner_generation: u64 = 1,
}

@kboot_ddd::Entity("Segment")
struct SegmentMeta {
    stream_id: u32 = 0,
    topic_id: u32 = 0,
    partition_id: u32 = 0,
    start_offset: u64 = 0,
    end_offset: u64 = 0,
    size_bytes: u64 = 0,
    messages_count: u64 = 0,
    sealed: bool = false,
    last_timestamp_us: u64 = 0,
}

// Anchored in PartitionLogAndSegmentRoll.tla (`ActiveSegmentNeverDeleted`).
@kboot_ddd::Invariant("sealed_segment_only_delete")
fn can_delete_segment(seg: const SegmentMeta&) -> bool {
    return seg.sealed;
}

// Anchored in PartitionLogAndSegmentRoll.tla (`SegmentRollPreservesContiguity`).
@kboot_ddd::Invariant("segment_roll_check")
fn should_roll_segment(current_size: u64, incoming_bytes: u64, max_segment_bytes: u64) -> bool {
    if max_segment_bytes == 0 { return false; }
    return current_size > 0 && (current_size + incoming_bytes > max_segment_bytes);
}

@kboot_ddd::Invariant("segment_retention_expiry")
fn is_segment_expired(seg: const SegmentMeta&, expiry_us: u64, now_us: u64) -> bool {
    if !seg.sealed || expiry_us == 0 || seg.last_timestamp_us == 0 { return false; }
    return now_us >= seg.last_timestamp_us + expiry_us;
}

// Configurable durability fsync policies:
// 0 = os (OS page-cache + 512 KiB / 50 ms coalescing, matches Apache Iggy default),
// 1 = interval (fsync on every 50 ms flush tick / batch flush),
// 2 = always (immediate write + OS fsync before acking every SEND for zero-RPO durability).
let FSYNC_OS: u8       = 0;
let FSYNC_INTERVAL: u8 = 1;
let FSYNC_ALWAYS: u8   = 2;

fn parse_fsync_mode(raw: const u8[:]) -> u8 {
    if raw == "always" || raw == "sync" { return FSYNC_ALWAYS; }
    if raw == "interval" || raw == "periodic" { return FSYNC_INTERVAL; }
    return FSYNC_OS;
}

// Anchored in DurabilityFsyncAndBackpressure.tla (`AlwaysFsyncDurableBeforeAck`).
@kboot_ddd::Invariant("always_fsync_durable_before_ack")
fn needs_immediate_fsync(mode: u8) -> bool {
    return mode == FSYNC_ALWAYS;
}

fn needs_interval_fsync(mode: u8) -> bool {
    return mode == FSYNC_INTERVAL || mode == FSYNC_ALWAYS;
}

fn stream_create(stream_id: u32, name: const u8[:], now_us: u64,
                 events: kboot_ddd::EventCollector&,
                 corr: const kboot_ddd::CorrelationContext&) -> StreamAggregate, kboot_ddd::DomainError {
    if !resource_name_valid(name) {
        return StreamAggregate { .. }, identity_ctx::err_iggy(identity_ctx::ERR_INVALID_STREAM_NAME, "invalid stream name");
    }
    var s = StreamAggregate {
        meta: kboot_ddd::aggregate_create("str"),
        stream_id: stream_id,
        name: kboot_ddd::clip(name, 255),
        created_at_us: now_us,
        ..
    };
    var pl: u8[>..] = [];
    format(pl, "{\"stream_id\":", stream_id, ",\"name\":\"", s.name[..], "\"}");
    let _ = kboot_ddd::collector_record(events, "stream.created", "Stream", s.meta, corr, pl[..]);
    return s, kboot_ddd::ok_err();
}

fn topic_create(stream_id: u32, topic_id: u32, name: const u8[:],
                partitions_count: u32, compression: u8, replication_factor: u8,
                message_expiry_us: u64, max_topic_size: u64, now_us: u64,
                events: kboot_ddd::EventCollector&,
                corr: const kboot_ddd::CorrelationContext&) -> TopicAggregate, kboot_ddd::DomainError {
    if !resource_name_valid(name) {
        return TopicAggregate { .. }, identity_ctx::err_iggy(identity_ctx::ERR_INVALID_TOPIC_NAME, "invalid topic name");
    }
    if partitions_count > MAX_PARTITIONS_PER_OP {
        return TopicAggregate { .. }, identity_ctx::err_iggy(identity_ctx::ERR_INVALID_PARTITIONS_COUNT, "partitions count out of range");
    }
    let comp = if compression == 0 { COMP_NONE } else { compression };
    if comp != COMP_NONE && comp != COMP_GZIP {
        return TopicAggregate { .. }, identity_ctx::err_iggy(identity_ctx::ERR_INVALID_COMPRESSION, "invalid compression algorithm");
    }
    let rf = if replication_factor == 0 { 1 } else { replication_factor };
    var t = TopicAggregate {
        meta: kboot_ddd::aggregate_create("top"),
        stream_id: stream_id,
        topic_id: topic_id,
        name: kboot_ddd::clip(name, 255),
        created_at_us: now_us,
        partitions_count: partitions_count,
        compression: comp,
        replication_factor: rf,
        message_expiry_us: message_expiry_us,
        max_topic_size: max_topic_size,
        ..
    };
    var pl: u8[>..] = [];
    format(pl, "{\"stream_id\":", stream_id, ",\"topic_id\":", topic_id, ",\"name\":\"", t.name[..], "\"}");
    let _ = kboot_ddd::collector_record(events, "topic.created", "Topic", t.meta, corr, pl[..]);
    return t, kboot_ddd::ok_err();
}
