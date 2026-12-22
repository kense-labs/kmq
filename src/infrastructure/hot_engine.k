// Infrastructure Layer: High-Performance Write-Through Hot Partition Engine & Caches
// Keeps active partition heads, bounded shared canonical batch slab (32 MiB cap, lazily allocated),
// VSR metadata state, verified JWT/user entries, and topic topology in RAM while
// persisting every committed batch immediately to segment `.log` files and
// batch-checkpointing SQLite metadata + `.index` files on checkpoint/roll/shutdown.
// Anchored in HotCacheCoherencyAndLogRecovery.tla.

namespace hot_engine;

import std;
import os;
import ffi;
import binary;
import base64;
import kboot_ddd;
import kboot_orm;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.cluster_ctx;
import src.infrastructure.crypto_kmq;
import src.infrastructure.segment_store;
import src.infrastructure.metadata_store;

let MAX_JWT_CACHE: i64       = 128;
let MAX_USER_CACHE: i64      = 128;
let MAX_PW_CACHE: i64        = 16;
let MAX_TOPIC_CACHE: i64     = 128;
let MAX_HOT_PARTITIONS: i64  = 256;
let HOT_PART_BUCKETS: i64    = 512;
let MAX_PART_BATCHES: i64    = 1024;
let MAX_TOTAL_BATCHES: i64   = 32768;
let HOT_SLAB_HALF_BYTES: i64 = 33554432; // 2 x 32 MiB double-buffered slab (no sudden eviction cliff, bounded RSS)
let WRITE_COALESCE_BYTES: i64 = 524288;  // 512 KiB coalescing log buffer (matches Iggy group-commit, 50ms max window)

// Configurable durability mode, backpressure rate-limiter & lightweight runtime telemetry
var g_fsync_mode: u8         = stream_ctx::FSYNC_OS;
var g_rl_max_rps: u64        = 0;
var g_rl_window_ms: i64      = 0;
var g_rl_used: u64           = 0;
var g_metric_requests: u64      = 0;
var g_metric_produce_msgs: u64  = 0;
var g_metric_produce_bytes: u64 = 0;
var g_metric_poll_msgs: u64     = 0;
var g_metric_hot_hits: u64      = 0;
var g_metric_hot_misses: u64    = 0;
var g_metric_rate_limited: u64  = 0;
var g_metric_fsyncs: u64        = 0;
var g_metric_active_conns: i64  = 0;

struct RuntimeMetrics {
    requests_total: u64 = 0,
    produce_msgs_total: u64 = 0,
    produce_bytes_total: u64 = 0,
    poll_msgs_total: u64 = 0,
    hot_hits_total: u64 = 0,
    hot_misses_total: u64 = 0,
    rate_limited_total: u64 = 0,
    fsyncs_total: u64 = 0,
    active_conns: i64 = 0,
}

fn set_fsync_mode(mode: u8) { g_fsync_mode = mode; }
fn get_fsync_mode() -> u8 { return g_fsync_mode; }
fn set_rate_limit_rps(rps: u64) { g_rl_max_rps = rps; g_rl_window_ms = 0; g_rl_used = 0; }

// Anchored in DurabilityFsyncAndBackpressure.tla (`RateLimitEnforcedWhenExceeded`).
fn check_rate_limit(now_ms: i64) -> bool {
    if g_rl_max_rps == 0 { return true; }
    var nw: i64 = 0; var nu: u64 = 0;
    let ok = cluster_ctx::check_rate_limit_window(g_rl_window_ms, now_ms, g_rl_used, g_rl_max_rps, nw, nu);
    g_rl_window_ms = nw;
    g_rl_used = nu;
    if !ok { g_metric_rate_limited += 1; }
    return ok;
}

fn conn_opened() { g_metric_active_conns += 1; }
fn conn_closed() { if g_metric_active_conns > 0 { g_metric_active_conns -= 1; } }
fn active_conns() -> i64 { return g_metric_active_conns; }
fn inc_requests() { g_metric_requests += 1; }
fn record_produce(msgs: u64, bytes: u64) { g_metric_produce_msgs += msgs; g_metric_produce_bytes += bytes; }
fn record_poll(msgs: u64) { g_metric_poll_msgs += msgs; }
fn record_hot_hit() { g_metric_hot_hits += 1; }
fn record_hot_miss() { g_metric_hot_misses += 1; }

fn read_runtime_metrics(out: RuntimeMetrics&) {
    out = RuntimeMetrics {
        requests_total: g_metric_requests,
        produce_msgs_total: g_metric_produce_msgs,
        produce_bytes_total: g_metric_produce_bytes,
        poll_msgs_total: g_metric_poll_msgs,
        hot_hits_total: g_metric_hot_hits,
        hot_misses_total: g_metric_hot_misses,
        rate_limited_total: g_metric_rate_limited,
        fsyncs_total: g_metric_fsyncs,
        active_conns: g_metric_active_conns,
    };
}

// ---------------------------------------------------------------------------
// Global DB-Scoped State (auto-cleared whenever SQLite Db handle changes)
// ---------------------------------------------------------------------------

var g_db_handle: u64 = 0;

// 1. VSR Metadata State Cache
var g_meta_valid: bool  = false;
var g_meta_view: u32    = 0;
var g_meta_op: u64      = 0;
var g_meta_commit: u64  = 0;

// 2. Verified JWT & User Caches
struct JwtCacheEntry {
    active: bool = false,
    token: u8[..511] = "",
    exp: i64 = 0,
    user: identity_ctx::UserAggregate = identity_ctx::UserAggregate { .. },
}

struct UserCacheEntry {
    active: bool = false,
    user_id: u32 = 0,
    user: identity_ctx::UserAggregate = identity_ctx::UserAggregate { .. },
}

struct PwCacheEntry {
    active: bool = false,
    user_id: u32 = 0,
    digest: u8[32] = [0; 32],
}

var g_jwt_cache: JwtCacheEntry[128] = [JwtCacheEntry { .. }; 128];
var g_jwt_next: i64 = 0;
var g_user_cache: UserCacheEntry[128] = [UserCacheEntry { .. }; 128];
var g_user_next: i64 = 0;
var g_pw_cache: PwCacheEntry[16] = [PwCacheEntry { .. }; 16];
var g_pw_next: i64 = 0;

// 3. Topic Topology Cache
struct TopicCacheEntry {
    active: bool = false,
    stream_id: u32 = 0,
    topic_id: u32 = 0,
    stream_name: u8[..255] = "",
    topic_name: u8[..255] = "",
    rr_counter: u64 = 0,
    topic: stream_ctx::TopicAggregate = stream_ctx::TopicAggregate { .. },
}

var g_topic_cache: TopicCacheEntry[128] = [TopicCacheEntry { .. }; 128];
var g_topic_next: i64 = 0;

// 4. Hot Write-Through Partition Engine + Double-Buffered Bounded Canonical Batch Slab
struct HotBatchRef {
    base_offset: u64 = 0,
    count: u32 = 0,
    base_ts: u64 = 0,
    slab_half: i32 = 0,
    slab_gen: u64 = 0,
    slab_off: i64 = 0,
    slab_len: i64 = 0,
}

struct HotPartition {
    active: bool = false,
    stream_id: u32 = 0,
    topic_id: u32 = 0,
    partition_id: u32 = 0,
    current_offset: u64 = 0,
    has_messages: bool = false,
    size_bytes: u64 = 0,
    messages_count: u64 = 0,
    incarnation: u64 = 1,
    owner_generation: u64 = 1,
    active_seg_start: u64 = 0,
    active_seg_size: u64 = 0,
    active_seg_msgs: u64 = 0,
    active_seg_last_ts: u64 = 0,
    seg_max_bytes: u64 = 1073741824,
    max_topic_size: u64 = 0,
    dir_ensured: bool = false,
    dirty_sql: bool = false,
    recovery_required: bool = false,
    dirty_idx: bool = false,
    log_path: u8[..511] = "",
    idx_path: u8[..511] = "",
    last_disk_size: i64 = -1,
    last_used_seq: u64 = 0,
    pending_idx: u8[..1023] = "",
    batch_cnt: i32 = 0,
    batch_refs: i32[1024] = [0; 1024],
}

var g_hot_parts: HotPartition[256] = [HotPartition { .. }; 256];
var g_part_buckets: i16[512] = [0; 512]; // open-addressing hash index (slot + 1, 0 = empty)
var g_lru_clock: u64 = 1;
var g_slab_ptr: u64[2] = [0, 0];
var g_slab_len: i64[2] = [0, 0];
var g_slab_half_gen: u64[2] = [1, 2];
var g_active_half: i32 = 0;
var g_next_gen: u64 = 3;
var g_batches: HotBatchRef[32768] = [HotBatchRef { .. }; 32768];
var g_batches_len: i64 = 0;
var g_any_dirty: bool = false;

// Shared 512 KiB coalescing write buffer for unencrypted steady-state appends
var g_wbuf_ptr: u64  = 0;
var g_wbuf_len: i64  = 0;
var g_wbuf_slot: i64 = -1;

fn ensure_wbuf_alloc() -> bool {
    if g_wbuf_ptr != 0 { return true; }
    g_wbuf_ptr = ffi::alloc(WRITE_COALESCE_BYTES);
    return g_wbuf_ptr != 0;
}

fn flush_log_buf() -> bool {
    if g_wbuf_len <= 0 || g_wbuf_slot < 0 || g_wbuf_slot >= MAX_HOT_PARTITIONS {
        g_wbuf_len = 0;
        g_wbuf_slot = -1;
        return true;
    }
    let slot = g_wbuf_slot;
    let n = g_wbuf_len;
    if !g_hot_parts[slot].active { return false; }
    var tmp: u8[>..] = [];
    let durable = stream_ctx::needs_interval_fsync(g_fsync_mode);
    if !ffi::bytes(g_wbuf_ptr, n, tmp) || tmp.len != n ||
       !segment_store::append_log(g_hot_parts[slot].log_path[..], g_hot_parts[slot].last_disk_size as u64,
                                  tmp[..], durable, g_hot_parts[slot].current_offset) {
        return false;
    }
    if durable { g_metric_fsyncs += 1; }
    g_wbuf_len = 0;
    g_wbuf_slot = -1;
    g_hot_parts[slot].last_disk_size += n;
    return true;
}

fn ensure_half_alloc(h: i32) -> bool {
    if g_slab_ptr[h] != 0 { return true; }
    g_slab_ptr[h] = ffi::alloc(HOT_SLAB_HALF_BYTES);
    return g_slab_ptr[h] != 0;
}

fn batch_alive(b: const HotBatchRef&) -> bool {
    let h = b.slab_half;
    if h < 0 || h > 1 { return false; }
    return g_slab_ptr[h] != 0 && b.slab_gen == g_slab_half_gen[h];
}

fn rotate_slab_half() {
    let next_h: i32 = 1 - g_active_half;
    g_active_half = next_h;
    g_slab_len[next_h] = 0;
    g_slab_half_gen[next_h] = g_next_gen;
    g_next_gen += 1;
}

fn clear_slab() {
    g_slab_len[0] = 0;
    g_slab_len[1] = 0;
    g_slab_half_gen[0] = g_next_gen; g_next_gen += 1;
    g_slab_half_gen[1] = g_next_gen; g_next_gen += 1;
    g_active_half = 0;
    g_batches_len = 0;
    for i in MAX_HOT_PARTITIONS {
        g_hot_parts[i].batch_cnt = 0;
    }
}

fn clear_all_caches() {
    let _ = flush_log_buf();
    g_meta_valid = false;
    g_meta_view = 0;
    g_meta_op = 0;
    g_meta_commit = 0;
    for i in MAX_JWT_CACHE { g_jwt_cache[i] = JwtCacheEntry { .. }; }
    g_jwt_next = 0;
    for i in MAX_USER_CACHE { g_user_cache[i] = UserCacheEntry { .. }; }
    g_user_next = 0;
    for i in MAX_PW_CACHE { g_pw_cache[i] = PwCacheEntry { .. }; }
    g_pw_next = 0;
    for i in MAX_TOPIC_CACHE { g_topic_cache[i] = TopicCacheEntry { .. }; }
    g_topic_next = 0;
    for i in MAX_HOT_PARTITIONS {
        g_hot_parts[i].active = false;
        g_hot_parts[i].dirty_sql = false;
        g_hot_parts[i].dirty_idx = false;
        g_hot_parts[i].pending_idx = "";
        g_hot_parts[i].batch_cnt = 0;
    }
    for i in HOT_PART_BUCKETS { g_part_buckets[i] = 0; }
    clear_slab();
    g_any_dirty = false;
}

fn bind_db(db: const kboot_orm::Db&) {
    if db.handle != g_db_handle {
        clear_all_caches();
        g_db_handle = db.handle;
    }
}

// ---------------------------------------------------------------------------
// 1. VSR Metadata View/Op Cache
// ---------------------------------------------------------------------------

fn get_meta_view_op(db: const kboot_orm::Db&, view_out: u32&, op_out: u64&, commit_out: u64&) -> bool {
    bind_db(db);
    if g_meta_valid {
        view_out = g_meta_view;
        op_out = g_meta_op;
        commit_out = g_meta_commit;
        return true;
    }
    return false;
}

fn set_meta_view_op(db: const kboot_orm::Db&, view: u32, op: u64, commit: u64) {
    bind_db(db);
    g_meta_view = view;
    g_meta_op = op;
    g_meta_commit = commit;
    g_meta_valid = true;
}

fn invalidate_meta_cache() {
    g_meta_valid = false;
}

// ---------------------------------------------------------------------------
// 2. Auth JWT & User Cache
// Anchored in HotCacheCoherencyAndLogRecovery.tla (`AuthCacheInvalidatedOnRevocation`).
// ---------------------------------------------------------------------------

// Zero-copy permission check directly against cached JWT UserAggregate (avoids 6 KB UserAggregate copy per HTTP req!)
// Returns: 1 = authorized, -1 = forbidden (authenticated but lacks perm), 0 = cache miss (caller runs full auth).
fn check_jwt_cache_msg_perm(db: const kboot_orm::Db&, token: const u8[:], now_sec: i64,
                            is_send: bool, stream_id: u32, topic_id: u32) -> i32 {
    bind_db(db);
    if token.len == 0 || token.len > 511 { return 0; }
    for i in MAX_JWT_CACHE {
        if g_jwt_cache[i].active && g_jwt_cache[i].token[..] == token {
            if now_sec >= g_jwt_cache[i].exp {
                g_jwt_cache[i].active = false;
                return 0;
            }
            let ok = if is_send {
                identity_ctx::can_send_messages(g_jwt_cache[i].user.user_id, g_jwt_cache[i].user.permissions, stream_id, topic_id)
            } else {
                identity_ctx::can_poll_messages(g_jwt_cache[i].user.user_id, g_jwt_cache[i].user.permissions, stream_id, topic_id)
            };
            return if ok { 1 } else { -1 };
        }
    }
    return 0;
}

// Zero-copy permission check directly against cached UserAggregate by user_id (avoids 6 KB copy per TCP req!)
// Returns: 1 = active & authorized, -1 = forbidden, -2 = inactive, 0 = cache miss.
fn check_user_cache_msg_perm(db: const kboot_orm::Db&, user_id: u32,
                             is_send: bool, stream_id: u32, topic_id: u32) -> i32 {
    bind_db(db);
    for i in MAX_USER_CACHE {
        if g_user_cache[i].active && g_user_cache[i].user_id == user_id {
            if g_user_cache[i].user.status != identity_ctx::USER_STATUS_ACTIVE { return -2; }
            let ok = if is_send {
                identity_ctx::can_send_messages(g_user_cache[i].user.user_id, g_user_cache[i].user.permissions, stream_id, topic_id)
            } else {
                identity_ctx::can_poll_messages(g_user_cache[i].user.user_id, g_user_cache[i].user.permissions, stream_id, topic_id)
            };
            return if ok { 1 } else { -1 };
        }
    }
    return 0;
}

fn lookup_jwt_cache(db: const kboot_orm::Db&, token: const u8[:], now_sec: i64,
                    user_out: identity_ctx::UserAggregate&) -> bool {
    bind_db(db);
    if token.len == 0 || token.len > 511 { return false; }
    for i in MAX_JWT_CACHE {
        if g_jwt_cache[i].active && g_jwt_cache[i].token[..] == token {
            if now_sec < g_jwt_cache[i].exp {
                user_out = g_jwt_cache[i].user;
                return true;
            }
            g_jwt_cache[i].active = false;
            return false;
        }
    }
    return false;
}

fn put_jwt_cache(db: const kboot_orm::Db&, token: const u8[:], exp: i64,
                 user: const identity_ctx::UserAggregate&) {
    bind_db(db);
    if token.len == 0 || token.len > 511 { return; }
    let idx = g_jwt_next % MAX_JWT_CACHE;
    g_jwt_next += 1;
    g_jwt_cache[idx] = JwtCacheEntry {
        active: true,
        token: kboot_ddd::clip(token, 511),
        exp: exp,
        user: user,
    };
}

fn lookup_user_cache(db: const kboot_orm::Db&, user_id: u32,
                     user_out: identity_ctx::UserAggregate&) -> bool {
    bind_db(db);
    for i in MAX_USER_CACHE {
        if g_user_cache[i].active && g_user_cache[i].user_id == user_id {
            user_out = g_user_cache[i].user;
            return true;
        }
    }
    return false;
}

fn put_user_cache(db: const kboot_orm::Db&, user: const identity_ctx::UserAggregate&) {
    bind_db(db);
    for i in MAX_USER_CACHE {
        if g_user_cache[i].active && g_user_cache[i].user_id == user.user_id {
            g_user_cache[i].user = user;
            return;
        }
    }
    let idx = g_user_next % MAX_USER_CACHE;
    g_user_next += 1;
    g_user_cache[idx] = UserCacheEntry {
        active: true,
        user_id: user.user_id,
        user: user,
    };
}

fn check_pw_cache(db: const kboot_orm::Db&, user_id: u32, digest: const u8[:]) -> bool {
    bind_db(db);
    if digest.len != 32 { return false; }
    for i in MAX_PW_CACHE {
        if g_pw_cache[i].active && g_pw_cache[i].user_id == user_id && g_pw_cache[i].digest[..] == digest {
            return true;
        }
    }
    return false;
}

fn put_pw_cache(db: const kboot_orm::Db&, user_id: u32, digest: const u8[:]) {
    bind_db(db);
    if digest.len != 32 { return; }
    let idx = g_pw_next % MAX_PW_CACHE;
    g_pw_next += 1;
    g_pw_cache[idx].active = true;
    g_pw_cache[idx].user_id = user_id;
    for j in 32 { g_pw_cache[idx].digest[j] = digest[j]; }
}

fn invalidate_auth_cache() {
    for i in MAX_JWT_CACHE { g_jwt_cache[i].active = false; }
    for i in MAX_USER_CACHE { g_user_cache[i].active = false; }
    for i in MAX_PW_CACHE { g_pw_cache[i].active = false; }
}

// ---------------------------------------------------------------------------
// 3. Topic Topology Cache
// ---------------------------------------------------------------------------

// Zero-copy topic cache slot lookup (avoids 1.5 KB TopicAggregate copy on hot SEND/POLL!).
fn find_topic_cache_slot(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                         topic_id: const stream_ctx::Identifier&,
                         sid_out: u32&, tid_out: u32&, pcnt_out: u32&,
                         smb_out: u64&, mts_out: u64&) -> i64 {
    bind_db(db);
    for i in MAX_TOPIC_CACHE {
        if !g_topic_cache[i].active { continue; }
        let smatch = if stream_id.kind == stream_ctx::ID_KIND_NUMERIC {
            g_topic_cache[i].stream_id == stream_id.num_id
        } else {
            g_topic_cache[i].stream_name[..] == stream_id.str_id[..]
        };
        if !smatch { continue; }
        let tmatch = if topic_id.kind == stream_ctx::ID_KIND_NUMERIC {
            g_topic_cache[i].topic_id == topic_id.num_id
        } else {
            g_topic_cache[i].topic_name[..] == topic_id.str_id[..]
        };
        if tmatch {
            sid_out = g_topic_cache[i].stream_id;
            tid_out = g_topic_cache[i].topic_id;
            pcnt_out = g_topic_cache[i].topic.partitions_count;
            smb_out = g_topic_cache[i].topic.segment_max_bytes;
            mts_out = g_topic_cache[i].topic.max_topic_size;
            return i;
        }
    }
    return -1;
}

// Fast hot partition lookup using already-resolved numeric IDs (avoids copying TopicAggregate).
fn load_or_get_partition_ids(db: const kboot_orm::Db&, data_dir: const u8[:],
                             sid: u32, tid: u32, pid: u32,
                             seg_max_bytes: u64, max_topic_size: u64) -> i64 {
    bind_db(db);
    let existing = find_hot_part(sid, tid, pid);
    if existing >= 0 {
        g_hot_parts[existing].seg_max_bytes = seg_max_bytes;
        g_hot_parts[existing].max_topic_size = max_topic_size;
        return existing;
    }
    var tmp_t = stream_ctx::TopicAggregate {
        stream_id: sid, topic_id: tid,
        segment_max_bytes: seg_max_bytes, max_topic_size: max_topic_size,
        ..
    };
    return load_or_get_partition(db, data_dir, tmp_t, pid);
}

fn lookup_topic_cache(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                      topic_id: const stream_ctx::Identifier&,
                      out: stream_ctx::TopicAggregate&) -> bool {
    bind_db(db);
    for i in MAX_TOPIC_CACHE {
        if !g_topic_cache[i].active { continue; }
        let smatch = if stream_id.kind == stream_ctx::ID_KIND_NUMERIC {
            g_topic_cache[i].stream_id == stream_id.num_id
        } else {
            g_topic_cache[i].stream_name[..] == stream_id.str_id[..]
        };
        if !smatch { continue; }
        let tmatch = if topic_id.kind == stream_ctx::ID_KIND_NUMERIC {
            g_topic_cache[i].topic_id == topic_id.num_id
        } else {
            g_topic_cache[i].topic_name[..] == topic_id.str_id[..]
        };
        if tmatch {
            out = g_topic_cache[i].topic;
            return true;
        }
    }
    return false;
}

fn put_topic_cache(db: const kboot_orm::Db&, stream_name: const u8[:],
                   topic: const stream_ctx::TopicAggregate&, rr_counter: u64) {
    bind_db(db);
    for i in MAX_TOPIC_CACHE {
        if g_topic_cache[i].active &&
           g_topic_cache[i].stream_id == topic.stream_id &&
           g_topic_cache[i].topic_id == topic.topic_id {
            g_topic_cache[i].stream_name = kboot_ddd::clip(stream_name, 255);
            g_topic_cache[i].topic_name = topic.name;
            g_topic_cache[i].topic = topic;
            return;
        }
    }
    let idx = g_topic_next % MAX_TOPIC_CACHE;
    g_topic_next += 1;
    g_topic_cache[idx] = TopicCacheEntry {
        active: true,
        stream_id: topic.stream_id,
        topic_id: topic.topic_id,
        stream_name: kboot_ddd::clip(stream_name, 255),
        topic_name: topic.name,
        rr_counter: rr_counter,
        topic: topic,
    };
}

fn next_topic_rr(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32) -> u64, bool {
    bind_db(db);
    for i in MAX_TOPIC_CACHE {
        if g_topic_cache[i].active &&
           g_topic_cache[i].stream_id == stream_id &&
           g_topic_cache[i].topic_id == topic_id {
            let v = g_topic_cache[i].rr_counter;
            g_topic_cache[i].rr_counter = v + 1;
            return v, true;
        }
    }
    return 0, false;
}

fn invalidate_topology_cache() {
    for i in MAX_TOPIC_CACHE { g_topic_cache[i].active = false; }
}

// ---------------------------------------------------------------------------
// 4. Hot Write-Through Partition Engine & Bounded Slab (O(1) Hash Lookup + LRU)
// ---------------------------------------------------------------------------

fn part_hash_bucket(stream_id: u32, topic_id: u32, partition_id: u32) -> i64 {
    var h: u64 = (stream_id as u64) * 2654435761 ^ ((topic_id as u64) * 2246822519) ^ ((partition_id as u64) * 3266489917);
    h = (h ^ (h >> 16)) & 511;
    return h as i64;
}

fn rebuild_part_index() {
    for i in HOT_PART_BUCKETS { g_part_buckets[i] = 0; }
    for slot in MAX_HOT_PARTITIONS {
        if !g_hot_parts[slot].active { continue; }
        var b = part_hash_bucket(g_hot_parts[slot].stream_id, g_hot_parts[slot].topic_id, g_hot_parts[slot].partition_id);
        for _ in HOT_PART_BUCKETS {
            if g_part_buckets[b] == 0 {
                g_part_buckets[b] = (slot + 1) as! i16;
                break;
            }
            b = (b + 1) & 511;
        }
    }
}

fn find_hot_part(stream_id: u32, topic_id: u32, partition_id: u32) -> i64 {
    var b = part_hash_bucket(stream_id, topic_id, partition_id);
    for _ in HOT_PART_BUCKETS {
        let ent = g_part_buckets[b];
        if ent == 0 { return -1; }
        let slot: i64 = (ent as i64) - 1;
        if g_hot_parts[slot].active &&
           g_hot_parts[slot].stream_id == stream_id &&
           g_hot_parts[slot].topic_id == topic_id &&
           g_hot_parts[slot].partition_id == partition_id {
            g_lru_clock += 1;
            g_hot_parts[slot].last_used_seq = g_lru_clock;
            return slot;
        }
        b = (b + 1) & 511;
    }
    return -1;
}

fn flush_slot_idx(slot: i64) -> bool {
    if slot < 0 || slot >= MAX_HOT_PARTITIONS { return false; }
    if !g_hot_parts[slot].active || !g_hot_parts[slot].dirty_idx { return true; }
    if g_hot_parts[slot].pending_idx.len > 0 {
        if !append_file(g_hot_parts[slot].idx_path[..], g_hot_parts[slot].pending_idx[..]) { return false; }
        g_hot_parts[slot].pending_idx = "";
    }
    g_hot_parts[slot].dirty_idx = false;
    return true;
}

fn flush_slot_sql_in_tx(db: const kboot_orm::Db&, slot: i64) -> bool {
    if slot < 0 || slot >= MAX_HOT_PARTITIONS || !g_hot_parts[slot].active { return false; }
    if !g_hot_parts[slot].dirty_sql { return true; }
    let seg: i64[8] = [
        g_hot_parts[slot].current_offset as! i64, g_hot_parts[slot].active_seg_size as! i64,
        g_hot_parts[slot].active_seg_msgs as! i64, g_hot_parts[slot].active_seg_last_ts as! i64,
        g_hot_parts[slot].stream_id, g_hot_parts[slot].topic_id, g_hot_parts[slot].partition_id,
        g_hot_parts[slot].active_seg_start as! i64,
    ];
    let part: i64[7] = [
        g_hot_parts[slot].current_offset as! i64, if g_hot_parts[slot].has_messages { 1 } else { 0 },
        g_hot_parts[slot].size_bytes as! i64, g_hot_parts[slot].messages_count as! i64,
        g_hot_parts[slot].stream_id, g_hot_parts[slot].topic_id, g_hot_parts[slot].partition_id,
    ];
    return metadata_store::update_one(db,
        "UPDATE kmq_segments SET end_offset=?, size_bytes=?, messages_count=?, last_timestamp_us=? WHERE stream_id=? AND topic_id=? AND partition_id=? AND start_offset=?", seg[..]) &&
        metadata_store::update_one(db,
        "UPDATE kmq_partitions SET current_offset=?, has_messages=?, size_bytes=?, messages_count=? WHERE stream_id=? AND topic_id=? AND partition_id=?", part[..]);
}

// Publish dirty flags only after the transaction commits. SQLite can reject
// COMMIT after every individual UPDATE succeeded.
fn checkpoint_slots(db: const kboot_orm::Db&, first: i64, end: i64) -> bool {
    var need_sql = false;
    for i in first..end {
        if g_hot_parts[i].active {
            if g_hot_parts[i].recovery_required || !flush_slot_idx(i) { return false; }
            if g_hot_parts[i].dirty_sql { need_sql = true; }
        }
    }
    if !need_sql { return true; }
    if kboot_ddd::is_err(kboot_orm::db_begin(db)) { return false; }
    var committed = false;
    defer if !committed { let _ = kboot_orm::db_rollback(db); };
    for i in first..end {
        if g_hot_parts[i].active && !flush_slot_sql_in_tx(db, i) { return false; }
    }
    if kboot_ddd::is_err(kboot_orm::db_commit(db)) { return false; }
    committed = true;
    for i in first..end {
        if g_hot_parts[i].active { g_hot_parts[i].dirty_sql = false; }
    }
    return true;
}

fn flush_all(db: const kboot_orm::Db&) -> bool {
    bind_db(db);
    if !flush_log_buf() { return false; }
    if !g_any_dirty { return true; }
    if !checkpoint_slots(db, 0, MAX_HOT_PARTITIONS) { return false; }
    g_any_dirty = false;
    return true;
}

fn flush_partition(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, partition_id: u32) -> bool {
    bind_db(db);
    let slot = find_hot_part(stream_id, topic_id, partition_id);
    if slot < 0 { return true; }
    if g_wbuf_slot == slot && !flush_log_buf() { return false; }
    return checkpoint_slots(db, slot, slot + 1);
}

fn invalidate_partition(stream_id: u32, topic_id: u32, partition_id: u32) {
    let slot = find_hot_part(stream_id, topic_id, partition_id);
    if slot >= 0 {
        if g_wbuf_slot == slot { g_wbuf_len = 0; g_wbuf_slot = -1; }
        g_hot_parts[slot].active = false;
        g_hot_parts[slot].dirty_sql = false;
        g_hot_parts[slot].dirty_idx = false;
        g_hot_parts[slot].pending_idx = "";
        g_hot_parts[slot].batch_cnt = 0;
        rebuild_part_index();
    }
}

fn invalidate_topic(stream_id: u32, topic_id: u32) {
    var changed = false;
    for i in MAX_HOT_PARTITIONS {
        if g_hot_parts[i].active &&
           g_hot_parts[i].stream_id == stream_id &&
           g_hot_parts[i].topic_id == topic_id {
            if g_wbuf_slot == i { g_wbuf_len = 0; g_wbuf_slot = -1; }
            g_hot_parts[i].active = false;
            g_hot_parts[i].dirty_sql = false;
            g_hot_parts[i].dirty_idx = false;
            g_hot_parts[i].pending_idx = "";
            g_hot_parts[i].batch_cnt = 0;
            changed = true;
        }
    }
    if changed { rebuild_part_index(); }
}

fn invalidate_stream(stream_id: u32) {
    var changed = false;
    for i in MAX_HOT_PARTITIONS {
        if g_hot_parts[i].active && g_hot_parts[i].stream_id == stream_id {
            if g_wbuf_slot == i { g_wbuf_len = 0; g_wbuf_slot = -1; }
            g_hot_parts[i].active = false;
            g_hot_parts[i].dirty_sql = false;
            g_hot_parts[i].dirty_idx = false;
            g_hot_parts[i].pending_idx = "";
            g_hot_parts[i].batch_cnt = 0;
            changed = true;
        }
    }
    if changed { rebuild_part_index(); }
}

// Get live partition head (RAM-first, SQLite fallback) for offset validation / polling.
fn get_live_partition_head(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, partition_id: u32,
                           cur_off_out: u64&, has_msgs_out: bool&, inc_out: u64&, ogen_out: u64&) -> bool {
    bind_db(db);
    let slot = find_hot_part(stream_id, topic_id, partition_id);
    if slot >= 0 {
        cur_off_out = g_hot_parts[slot].current_offset;
        has_msgs_out = g_hot_parts[slot].has_messages;
        inc_out = g_hot_parts[slot].incarnation;
        ogen_out = g_hot_parts[slot].owner_generation;
        return true;
    }
    let qpart, err = kboot_orm::db_prepare(db,
        "SELECT current_offset, has_messages, incarnation, owner_generation FROM kmq_partitions WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
    if kboot_ddd::is_err(err) { return false; }
    let _ = kboot_orm::sqlite_bind_int(qpart, 1, stream_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 2, topic_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 3, partition_id);
    if kboot_orm::sqlite_step(qpart) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(qpart);
        return false;
    }
    cur_off_out = kboot_orm::sqlite_col_int(qpart, 0) as! u64;
    has_msgs_out = kboot_orm::sqlite_col_int(qpart, 1) != 0;
    inc_out = kboot_orm::sqlite_col_int(qpart, 2) as! u64;
    ogen_out = kboot_orm::sqlite_col_int(qpart, 3) as! u64;
    kboot_orm::sqlite_finalize(qpart);
    return true;
}

// Load or retrieve a HotPartition slot for (stream_id, topic_id, partition_id).
fn load_or_get_partition(db: const kboot_orm::Db&, data_dir: const u8[:],
                         t: const stream_ctx::TopicAggregate&, pid: u32) -> i64 {
    bind_db(db);
    let existing = find_hot_part(t.stream_id, t.topic_id, pid);
    if existing >= 0 {
        g_hot_parts[existing].seg_max_bytes = t.segment_max_bytes;
        g_hot_parts[existing].max_topic_size = t.max_topic_size;
        return existing;
    }

    let qpart, err = kboot_orm::db_prepare(db,
        "SELECT current_offset, has_messages, size_bytes, messages_count, incarnation, owner_generation FROM kmq_partitions WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
    if kboot_ddd::is_err(err) { return -1; }
    let _ = kboot_orm::sqlite_bind_int(qpart, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(qpart, 3, pid);
    if kboot_orm::sqlite_step(qpart) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(qpart);
        return -1;
    }
    let cur_off = kboot_orm::sqlite_col_int(qpart, 0) as! u64;
    let has_msgs = kboot_orm::sqlite_col_int(qpart, 1) != 0;
    let p_size = kboot_orm::sqlite_col_int(qpart, 2) as! u64;
    let p_msgs = kboot_orm::sqlite_col_int(qpart, 3) as! u64;
    let inc = kboot_orm::sqlite_col_int(qpart, 4) as! u64;
    let ogen = kboot_orm::sqlite_col_int(qpart, 5) as! u64;
    kboot_orm::sqlite_finalize(qpart);

    let qseg, _ = kboot_orm::db_prepare(db,
        "SELECT start_offset, size_bytes, messages_count, last_timestamp_us FROM kmq_segments WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND sealed = 0 ORDER BY start_offset DESC LIMIT 1");
    let _ = kboot_orm::sqlite_bind_int(qseg, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(qseg, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(qseg, 3, pid);
    var seg_start: u64 = if has_msgs { cur_off + 1 } else { 0 };
    var seg_size: u64 = 0;
    var seg_msgs: u64 = 0;
    var seg_ts: u64 = 0;
    var has_seg = false;
    if kboot_orm::sqlite_step(qseg) == kboot_orm::SQLITE_ROW {
        has_seg = true;
        seg_start = kboot_orm::sqlite_col_int(qseg, 0) as! u64;
        seg_size = kboot_orm::sqlite_col_int(qseg, 1) as! u64;
        seg_msgs = kboot_orm::sqlite_col_int(qseg, 2) as! u64;
        seg_ts = kboot_orm::sqlite_col_int(qseg, 3) as! u64;
    }
    kboot_orm::sqlite_finalize(qseg);

    if !has_seg {
        let args: i64[5] = [t.stream_id, t.topic_id, pid, seg_start as! i64, seg_start as! i64];
        if !metadata_store::update_one(db,
            "INSERT INTO kmq_segments (stream_id, topic_id, partition_id, start_offset, end_offset, size_bytes, messages_count, sealed, last_timestamp_us) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0)", args[..]) {
            return -1;
        }
    }

    var slot: i64 = -1;
    for i in MAX_HOT_PARTITIONS {
        if !g_hot_parts[i].active { slot = i; break; }
    }
    if slot < 0 {
        // LRU eviction: flush least-recently-used hot partition cleanly before reusing its slot
        var lru_slot: i64 = 0;
        var lru_seq: u64 = g_hot_parts[0].last_used_seq;
        for i in 1..MAX_HOT_PARTITIONS {
            if g_hot_parts[i].last_used_seq < lru_seq {
                lru_seq = g_hot_parts[i].last_used_seq;
                lru_slot = i;
            }
        }
        if !flush_partition(db, g_hot_parts[lru_slot].stream_id, g_hot_parts[lru_slot].topic_id, g_hot_parts[lru_slot].partition_id) { return -1; }
        g_hot_parts[lru_slot].active = false;
        rebuild_part_index();
        slot = lru_slot;
    }

    var lp: u8[>..] = []; var ip: u8[>..] = [];
    segment_store::segment_paths(data_dir, t.stream_id, t.topic_id, pid, seg_start, lp, ip);
    let disk_sz = stat_size(lp[..], false);

    g_lru_clock += 1;
    g_hot_parts[slot].active = true;
    g_hot_parts[slot].stream_id = t.stream_id;
    g_hot_parts[slot].topic_id = t.topic_id;
    g_hot_parts[slot].partition_id = pid;
    g_hot_parts[slot].current_offset = cur_off;
    g_hot_parts[slot].has_messages = has_msgs;
    g_hot_parts[slot].size_bytes = p_size;
    g_hot_parts[slot].messages_count = p_msgs;
    g_hot_parts[slot].incarnation = inc;
    g_hot_parts[slot].owner_generation = ogen;
    g_hot_parts[slot].active_seg_start = seg_start;
    g_hot_parts[slot].active_seg_size = seg_size;
    g_hot_parts[slot].active_seg_msgs = seg_msgs;
    g_hot_parts[slot].active_seg_last_ts = seg_ts;
    g_hot_parts[slot].seg_max_bytes = t.segment_max_bytes;
    g_hot_parts[slot].max_topic_size = t.max_topic_size;
    g_hot_parts[slot].dir_ensured = disk_sz >= 0;
    g_hot_parts[slot].dirty_sql = false;
    g_hot_parts[slot].dirty_idx = false;
    g_hot_parts[slot].recovery_required = false;
    g_hot_parts[slot].log_path = kboot_ddd::clip(lp[..], 511);
    g_hot_parts[slot].idx_path = kboot_ddd::clip(ip[..], 511);
    g_hot_parts[slot].last_disk_size = if disk_sz >= 0 { disk_sz } else { 0 };
    g_hot_parts[slot].last_used_seq = g_lru_clock;
    g_hot_parts[slot].pending_idx = "";
    g_hot_parts[slot].batch_cnt = 0;

    // Insert into open-addressing O(1) lookup bucket
    var b = part_hash_bucket(t.stream_id, t.topic_id, pid);
    for _ in HOT_PART_BUCKETS {
        if g_part_buckets[b] == 0 {
            g_part_buckets[b] = (slot + 1) as! i16;
            break;
        }
        b = (b + 1) & 511;
    }
    return slot;
}

fn slot_next_base_offset(slot: i64) -> u64 {
    if g_hot_parts[slot].has_messages { return g_hot_parts[slot].current_offset + 1; }
    return 0;
}

fn live_topic_size_bytes(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32) -> u64, bool {
    if !flush_all(db) { return 0, false; }
    using var query = kboot_orm::db_stmt_using(db,
        "SELECT COALESCE(SUM(size_bytes), 0) FROM kmq_partitions WHERE stream_id = ? AND topic_id = ?");
    let st = query.stmt;
    if st == 0 || kboot_orm::sqlite_bind_int(st, 1, stream_id) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_bind_int(st, 2, topic_id) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return 0, false; }
    let n = kboot_orm::sqlite_col_int(st, 0);
    if n < 0 { return 0, false; }
    return n as u64, true;
}

// Write-through append of an ALREADY-stamped canonical placed batch to `.log` + hot batch slab.
// Immediate `.log` write guarantees zero data loss on crash + zero plaintext when encrypted.
// Anchored in HotCacheCoherencyAndLogRecovery.tla (`HotReadMatchesCommittedLog`, `CrashLogRecoveryRebuildsMetadata`).
fn append_placed_batch(db: const kboot_orm::Db&, data_dir: const u8[:], slot: i64,
                       base_offset: u64, msg_cnt: u32, now_us: u64,
                       batch_bytes: const u8[:], enc: const crypto_kmq::EncryptionConfig&,
                       written_out: u64&) -> kboot_ddd::DomainError {
    written_out = 0;
    if slot < 0 || slot >= MAX_HOT_PARTITIONS || !g_hot_parts[slot].active {
        return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "hot partition inactive");
    }

    if g_hot_parts[slot].recovery_required {
        return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "producer commit requires restart recovery");
    }
    let hdr, header_ok = message_ctx::decode_batch_header(batch_bytes, 0);
    if !header_ok || hdr.partition_id != g_hot_parts[slot].partition_id ||
       hdr.message_count != msg_cnt || hdr.base_offset != base_offset ||
       hdr.batch_length != (batch_bytes.len as u64) ||
       base_offset > (0x7fffffffffffffff as u64) - msg_cnt ||
       msg_cnt == 0 || base_offset != slot_next_base_offset(slot) {
        return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "stale append offset or empty batch");
    }
    if g_hot_parts[slot].max_topic_size > 0 {
        let cur_topic_sz, complete = live_topic_size_bytes(db, g_hot_parts[slot].stream_id, g_hot_parts[slot].topic_id);
        if !complete {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "cannot verify topic quota");
        }
        if cur_topic_sz + (batch_bytes.len as u64) > g_hot_parts[slot].max_topic_size {
            return identity_ctx::err_iggy(identity_ctx::ERR_MAX_TOPIC_SIZE_EXCEEDED, "max_topic_size exceeded");
        }
    }

    // Roll segment if active segment would exceed seg_max_bytes
    if stream_ctx::should_roll_segment(g_hot_parts[slot].active_seg_size, batch_bytes.len as u64, g_hot_parts[slot].seg_max_bytes) {
        if (g_wbuf_slot == slot && !flush_log_buf()) || !flush_slot_idx(slot) {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed flushing before segment roll");
        }
        let eb = kboot_orm::db_begin(db);
        if kboot_ddd::is_err(eb) { return eb; }
        var committed = false;
        defer if !committed { let _ = kboot_orm::db_rollback(db); };
        let seal_args: i64[4] = [
            g_hot_parts[slot].stream_id, g_hot_parts[slot].topic_id, g_hot_parts[slot].partition_id,
            g_hot_parts[slot].active_seg_start as! i64,
        ];
        let open_args: i64[6] = [
            seal_args[0], seal_args[1], seal_args[2], base_offset as! i64, base_offset as! i64, now_us as! i64,
        ];
        if !flush_slot_sql_in_tx(db, slot) ||
           !metadata_store::update_one(db, "UPDATE kmq_segments SET sealed=1 WHERE stream_id=? AND topic_id=? AND partition_id=? AND start_offset=? AND sealed=0", seal_args[..]) ||
           !metadata_store::update_one(db, "INSERT INTO kmq_segments (stream_id,topic_id,partition_id,start_offset,end_offset,size_bytes,messages_count,sealed,last_timestamp_us) VALUES (?,?,?,?,?,0,0,0,?)", open_args[..]) ||
           !metadata_store::update_one(db, "UPDATE kmq_partitions SET segments_count=segments_count+1 WHERE stream_id=? AND topic_id=? AND partition_id=?", seal_args[..3]) {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed rolling segment");
        }
        let ec = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(ec) { return ec; }
        committed = true;
        g_hot_parts[slot].dirty_sql = false;

        var lp: u8[>..] = []; var ip: u8[>..] = [];
        segment_store::segment_paths(data_dir, g_hot_parts[slot].stream_id, g_hot_parts[slot].topic_id,
            g_hot_parts[slot].partition_id, base_offset, lp, ip);
        g_hot_parts[slot].active_seg_start = base_offset;
        g_hot_parts[slot].active_seg_size = 0;
        g_hot_parts[slot].active_seg_msgs = 0;
        g_hot_parts[slot].log_path = kboot_ddd::clip(lp[..], 511);
        g_hot_parts[slot].idx_path = kboot_ddd::clip(ip[..], 511);
        g_hot_parts[slot].last_disk_size = 0;
        g_hot_parts[slot].batch_cnt = 0;
    }

    if !g_hot_parts[slot].dir_ensured {
        if !segment_store::ensure_partition_dir(data_dir, g_hot_parts[slot].stream_id,
                g_hot_parts[slot].topic_id, g_hot_parts[slot].partition_id) {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed creating partition dir");
        }
        g_hot_parts[slot].dir_ensured = true;
    }

    if g_hot_parts[slot].pending_idx.len + stream_ctx::INDEX_ENTRY_SIZE > 1023 {
        if (g_wbuf_slot == slot && !flush_log_buf()) || !flush_slot_idx(slot) {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed flushing pending index");
        }
    }
    let log_pos = g_hot_parts[slot].active_seg_size;
    // The producer row is staged, then made visible only after its batch
    // is durable. A crash before COMMIT replays the authenticated frame.
    let idempotent = (hdr.flags & message_ctx::BATCH_FLAG_PRODUCER) != 0 && hdr.producer_id != 0;
    let imm_fsync = idempotent || stream_ctx::needs_immediate_fsync(g_fsync_mode);
    var pending_producer = false;
    defer if pending_producer { let _ = kboot_orm::db_rollback(db); };
    if idempotent {
        let begin_err = kboot_orm::db_begin(db);
        if kboot_ddd::is_err(begin_err) { return begin_err; }
        pending_producer = true;
        if !metadata_store::record_producer(db, g_hot_parts[slot].stream_id, g_hot_parts[slot].topic_id,
                g_hot_parts[slot].partition_id, hdr) {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed staging producer state");
        }
    }
    var written: u64 = 0;
    if enc.enabled {
        if g_wbuf_slot == slot {
            if !flush_log_buf() {
                return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed flushing segment .log before encrypted write");
            }
        }
        var env: u8[>..] = [];
        let eerr = crypto_kmq::encrypt_envelope(enc.key[..], enc.key_id[..], batch_bytes, env);
        if kboot_ddd::is_err(eerr) { return eerr; }
        var to_write: u8[>..] = [];
        to_write.append(segment_store::ENC_SEG_MAGIC);
        binary::write_u64le(to_write, env.len as u64);
        to_write.append(env[..]);
        if !segment_store::append_log(g_hot_parts[slot].log_path[..], log_pos, to_write[..], imm_fsync, base_offset + msg_cnt - 1) {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed writing segment or durability marker");
        }
        if imm_fsync { g_metric_fsyncs += 1; }
        written = to_write.len as u64;
        g_hot_parts[slot].last_disk_size += to_write.len;
    } else if imm_fsync || log_pos == 0 || batch_bytes.len >= WRITE_COALESCE_BYTES || !ensure_wbuf_alloc() {
        // Anchored in DurabilityFsyncAndBackpressure.tla (`AlwaysFsyncDurableBeforeAck`, `WriteErrorNeverAdvancesOffset`):
        // Always flush immediately when --fsync-mode=always, first batch of a segment, or >= 512 KiB batch.
        if g_wbuf_slot == slot && g_wbuf_len > 0 {
            if !flush_log_buf() {
                return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed flushing coalesced segment .log");
            }
        }
        if !segment_store::append_log(g_hot_parts[slot].log_path[..], log_pos, batch_bytes, imm_fsync, base_offset + msg_cnt - 1) {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed writing segment or durability marker");
        }
        if imm_fsync { g_metric_fsyncs += 1; }
        written = batch_bytes.len as u64;
        g_hot_parts[slot].last_disk_size += batch_bytes.len;
    } else {
        // Coalesce steady-state small/medium appends into 512 KiB group-commit buffer (flushed on full or 50ms tick)
        if g_wbuf_slot != slot || g_wbuf_len + batch_bytes.len > WRITE_COALESCE_BYTES {
            if !flush_log_buf() {
                return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed flushing coalesced segment .log");
            }
        }
        if !ffi::write_bytes(g_wbuf_ptr + (g_wbuf_len as u64), batch_bytes) {
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "failed buffering segment");
        }
        g_wbuf_len += batch_bytes.len;
        g_wbuf_slot = slot;
        written = batch_bytes.len as u64;
    }

    if pending_producer {
        let commit_err = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(commit_err) {
            // The log is already durable. Do not accept another append,
            // evict this slot, or checkpoint an uncertain producer state.
            g_hot_parts[slot].recovery_required = true;
            g_any_dirty = true;
            return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_APPEND_MESSAGE, "producer commit requires restart recovery");
        }
        pending_producer = false;
    }

    // Buffer 24-byte sparse index entry in inline 1024B buffer (zero heap alloc, flushed every 42 batches or checkpoint)
    var ie_arr: u8[24] = [0; 24];
    message_ctx::write_u64le_at(ie_arr[..], 0, base_offset);
    message_ctx::write_u64le_at(ie_arr[..], 8, now_us);
    message_ctx::write_u64le_at(ie_arr[..], 16, log_pos);
    g_hot_parts[slot].pending_idx.append(ie_arr[..]);
    g_hot_parts[slot].dirty_idx = true;

    let end_offset: u64 = base_offset + msg_cnt - 1;
    g_hot_parts[slot].current_offset = end_offset;
    g_hot_parts[slot].has_messages = true;
    g_hot_parts[slot].size_bytes += written;
    g_hot_parts[slot].messages_count += msg_cnt;
    g_hot_parts[slot].active_seg_size += written;
    g_hot_parts[slot].active_seg_msgs += msg_cnt;
    g_hot_parts[slot].active_seg_last_ts = now_us;
    g_hot_parts[slot].dirty_sql = true;
    g_any_dirty = true;

    // Cache unencrypted canonical batch in double-buffered shared hot slab (retains latest 32-64 MiB with no cliff!)
    if !enc.enabled && batch_bytes.len <= HOT_SLAB_HALF_BYTES {
        if g_batches_len >= MAX_TOTAL_BATCHES {
            clear_slab();
        }
        if g_slab_len[g_active_half] + batch_bytes.len > HOT_SLAB_HALF_BYTES {
            rotate_slab_half();
        }
        let h = g_active_half;
        if ensure_half_alloc(h) {
            // Compact stale half refs from this partition's ref array if full
            if g_hot_parts[slot].batch_cnt >= MAX_PART_BATCHES {
                var w: i32 = 0;
                for ri in g_hot_parts[slot].batch_cnt {
                    let bid_old = g_hot_parts[slot].batch_refs[ri];
                    if batch_alive(g_batches[bid_old]) {
                        g_hot_parts[slot].batch_refs[w] = bid_old;
                        w += 1;
                    }
                }
                if w >= MAX_PART_BATCHES { w = 0; }
                g_hot_parts[slot].batch_cnt = w;
            }
            let soff = g_slab_len[h];
            let _ = ffi::write_bytes(g_slab_ptr[h] + (soff as u64), batch_bytes);
            g_slab_len[h] = soff + batch_bytes.len;
            let bid = g_batches_len as! i32;
            g_batches[g_batches_len] = HotBatchRef {
                base_offset: base_offset,
                count: msg_cnt,
                base_ts: now_us,
                slab_half: h,
                slab_gen: g_slab_half_gen[h],
                slab_off: soff,
                slab_len: batch_bytes.len,
            };
            g_batches_len += 1;
            let bc = g_hot_parts[slot].batch_cnt;
            g_hot_parts[slot].batch_refs[bc] = bid;
            g_hot_parts[slot].batch_cnt += 1;
        }
    }

    written_out = written;
    g_metric_produce_msgs += msg_cnt;
    g_metric_produce_bytes += written;
    return kboot_ddd::ok_err();
}

// Binary search per-partition batch refs for largest live batch with base_offset <= target_offset
fn find_batch_pos(slot: i64, target_offset: u64) -> i64 {
    let n: i64 = g_hot_parts[slot].batch_cnt;
    if n <= 0 { return -1; }
    var lo: i64 = 0;
    var hi: i64 = n - 1;
    var best: i64 = -1;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let b = g_batches[g_hot_parts[slot].batch_refs[mid]];
        if b.base_offset <= target_offset {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    if best < 0 { return -1; }
    let bm = g_batches[g_hot_parts[slot].batch_refs[best]];
    if !batch_alive(bm) { return -1; }
    return best;
}

// Verify on-disk `.log` has not been externally modified/corrupted (torn tail / truncation).
// Anchored in HotCacheCoherencyAndLogRecovery.tla (`ExternalBitrotInvalidatesCache`).
fn hot_disk_intact(slot: i64) -> bool {
    let sz = stat_size(g_hot_parts[slot].log_path[..], false);
    if sz != g_hot_parts[slot].last_disk_size {
        g_hot_parts[slot].batch_cnt = 0;
        return false;
    }
    return true;
}

// Zero-copy TCP hot poll: returns 1 if an exact canonical placed batch from the hot slab
// satisfies (start_off, max_count) directly (ZERO decode, ZERO re-encode, ZERO re-hash!).
fn try_poll_hot_raw_batch(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, pid: u32,
                          start_off: u64, max_count: u32, enc: const crypto_kmq::EncryptionConfig&,
                          cur_off_out: u64&, inc_out: u64&, ogen_out: u64&,
                          matched_count_out: u32&, chain_next_out: u64&,
                          raw_batch_out: u8[>..]&) -> i32 {
    bind_db(db);
    if enc.enabled { return 0; }
    let slot = find_hot_part(stream_id, topic_id, pid);
    if slot < 0 || !g_hot_parts[slot].has_messages || g_hot_parts[slot].batch_cnt <= 0 { return 0; }
    if !hot_disk_intact(slot) { return 0; }

    let bi = find_batch_pos(slot, start_off);
    if bi < 0 { return 0; }
    let b = g_batches[g_hot_parts[slot].batch_refs[bi]];
    if !batch_alive(b) || !message_ctx::can_serve_batch_directly(b.base_offset, b.count, start_off, max_count) {
        return 0;
    }
    let n: i64 = g_hot_parts[slot].batch_cnt;
    if b.count < max_count && bi + 1 < n {
        let nb = g_batches[g_hot_parts[slot].batch_refs[bi + 1]];
        if b.count + nb.count <= max_count {
            return 0;
        }
    }
    cur_off_out = g_hot_parts[slot].current_offset;
    inc_out = g_hot_parts[slot].incarnation;
    ogen_out = g_hot_parts[slot].owner_generation;
    matched_count_out = b.count;
    chain_next_out = b.base_offset + b.count;
    let _ = ffi::bytes(g_slab_ptr[b.slab_half] + (b.slab_off as u64), b.slab_len, raw_batch_out);
    g_metric_hot_hits += 1;
    g_metric_poll_msgs += b.count;
    return 1;
}

// Fast HTTP JSON hot poll: formats JSON + SIMD Base64 directly from hot slab canonical batches
// with ZERO intermediate MessageList allocation/copy! Returns 1 on hit, 0 on miss.
fn try_poll_hot_http_json(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, pid: u32,
                          start_off: u64, max_count: u32, meta_op: u64,
                          enc: const crypto_kmq::EncryptionConfig&, out_json: u8[>..]&) -> i32 {
    bind_db(db);
    if enc.enabled { return 0; }
    let slot = find_hot_part(stream_id, topic_id, pid);
    if slot < 0 || !g_hot_parts[slot].has_messages || g_hot_parts[slot].batch_cnt <= 0 { return 0; }
    if !hot_disk_intact(slot) { return 0; }

    let bi0 = find_batch_pos(slot, start_off);
    if bi0 < 0 { return 0; }

    let n: i64 = g_hot_parts[slot].batch_cnt;
    var total_cnt: u32 = 0;
    var bi = bi0;
    while bi < n && total_cnt < max_count {
        let b = g_batches[g_hot_parts[slot].batch_refs[bi]];
        if !batch_alive(b) { return 0; }
        let bend = b.base_offset + b.count;
        if bend > start_off {
            let skip: u64 = if start_off > b.base_offset { start_off - b.base_offset } else { 0 };
            let avail: u32 = (b.count - skip) as! u32;
            let rem = max_count - total_cnt;
            total_cnt += if avail > rem { rem } else { avail };
        }
        bi += 1;
    }

    out_json.clear();
    format(out_json, "{\"context\":{\"incarnation\":", g_hot_parts[slot].incarnation,
           ",\"owner_generation\":", g_hot_parts[slot].owner_generation,
           ",\"metadata_op\":", meta_op,
           "},\"partition_id\":", pid,
           ",\"current_offset\":", g_hot_parts[slot].current_offset,
           ",\"count\":", total_cnt, ",\"messages\":[");

    var emitted: u32 = 0;
    var batch_buf: u8[>..] = [];
    bi = bi0;
    while bi < n && emitted < total_cnt {
        let b = g_batches[g_hot_parts[slot].batch_refs[bi]];
        batch_buf.clear();
        let _ = ffi::bytes(g_slab_ptr[b.slab_half] + (b.slab_off as u64), b.slab_len, batch_buf);
        let bh, ok = message_ctx::decode_batch_header(batch_buf[..], 0);
        if !ok { return 0; }
        var pos: i64 = message_ctx::BATCH_HEADER_SIZE;
        for _ in bh.message_count as i64 {
            if emitted >= total_cnt { break; }
            let mh, mok = message_ctx::decode_msg_header(batch_buf[..], pos);
            if !mok { return 0; }
            let plen = mh.payload_length as i64;
            let hlen = mh.user_headers_length as i64;
            let frame_end = pos + message_ctx::BATCH_MSG_HEADER_SIZE + plen + hlen;
            let moff = bh.base_offset + mh.offset_delta;
            if moff >= start_off {
                if emitted > 0 { out_json.push(','); }
                let mts = bh.base_timestamp + mh.timestamp_delta;
                let pl = batch_buf[pos + message_ctx::BATCH_MSG_HEADER_SIZE..pos + message_ctx::BATCH_MSG_HEADER_SIZE + plen];
                format(out_json, "{\"header\":{\"checksum\":", mh.checksum,
                       ",\"id\":", mh.id_lo, ",\"offset\":", moff,
                       ",\"timestamp\":", mts, ",\"origin_timestamp\":", bh.origin_timestamp,
                       ",\"user_headers_length\":", hlen, ",\"payload_length\":", plen,
                       "},\"payload\":\"");
                base64::encode(out_json, pl);
                out_json.append("\"}");
                emitted += 1;
            }
            pos = frame_end;
        }
        bi += 1;
    }
    out_json.append("]}");
    g_metric_hot_hits += 1;
    g_metric_poll_msgs += emitted;
    return 1;
}

// Hot-slab MessageList fallback for multi-batch / partial unencrypted polls (avoids full-file read!)
fn try_poll_hot_messages(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, pid: u32,
                         start_off: u64, max_count: u32, enc: const crypto_kmq::EncryptionConfig&,
                         msgs_out: message_ctx::MessageList&) -> i32 {
    bind_db(db);
    if enc.enabled { return 0; }
    let slot = find_hot_part(stream_id, topic_id, pid);
    if slot < 0 || !g_hot_parts[slot].has_messages || g_hot_parts[slot].batch_cnt <= 0 { return 0; }
    if !hot_disk_intact(slot) { return 0; }

    var bi = find_batch_pos(slot, start_off);
    if bi < 0 { return 0; }

    let n: i64 = g_hot_parts[slot].batch_cnt;
    var batch_buf: u8[>..] = [];
    while bi < n && (msgs_out.metas.len as! u32) < max_count {
        let b = g_batches[g_hot_parts[slot].batch_refs[bi]];
        if !batch_alive(b) { return 0; }
        batch_buf.clear();
        let _ = ffi::bytes(g_slab_ptr[b.slab_half] + (b.slab_off as u64), b.slab_len, batch_buf);
        let bh, ok = message_ctx::decode_batch_header(batch_buf[..], 0);
        if !ok { return 0; }
        var pos: i64 = message_ctx::BATCH_HEADER_SIZE;
        for _ in bh.message_count as i64 {
            if (msgs_out.metas.len as! u32) >= max_count { break; }
            let mh, mok = message_ctx::decode_msg_header(batch_buf[..], pos);
            if !mok { return 0; }
            let plen = mh.payload_length as i64;
            let hlen = mh.user_headers_length as i64;
            let frame_end = pos + message_ctx::BATCH_MSG_HEADER_SIZE + plen + hlen;
            let moff = bh.base_offset + mh.offset_delta;
            if moff >= start_off {
                let pl = batch_buf[pos + message_ctx::BATCH_MSG_HEADER_SIZE..pos + message_ctx::BATCH_MSG_HEADER_SIZE + plen];
                let uh = batch_buf[pos + message_ctx::BATCH_MSG_HEADER_SIZE + plen..frame_end];
                message_ctx::msg_list_push(msgs_out, moff,
                    bh.base_timestamp + mh.timestamp_delta,
                    bh.origin_timestamp, mh.checksum, mh.id_lo, mh.id_hi, pl, uh);
            }
            pos = frame_end;
        }
        bi += 1;
    }
    g_metric_hot_hits += 1;
    return 1;
}
