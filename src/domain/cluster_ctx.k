// Bounded Context: Cluster, VSR Consensus State & Client Sessions
// Strict DDD Domain Layer: ZERO I/O, ZERO SQL, ZERO HTTP, ZERO OS/FFI.

namespace cluster_ctx;

import std;
import binary;
import base64;
import kboot_ddd;
import src.domain.identity_ctx;

@kboot_ddd::BoundedContext("cluster", "1.0")
struct ClusterContext {}

// ---------------------------------------------------------------------------
// Constants: Cluster Roles/Status, Transport Kinds, Eviction Reasons, Pagination
// ---------------------------------------------------------------------------

let NODE_ROLE_LEADER: u8   = 0;
let NODE_ROLE_FOLLOWER: u8 = 1;

let NODE_STATUS_HEALTHY: u8     = 0;
let NODE_STATUS_STARTING: u8    = 1;
let NODE_STATUS_STOPPING: u8    = 2;
let NODE_STATUS_UNREACHABLE: u8 = 3;

let TRANSPORT_TCP: u8  = 1;
let TRANSPORT_QUIC: u8 = 2;
let TRANSPORT_HTTP: u8 = 3;
let TRANSPORT_WS: u8   = 4;

// EvictionReason (exact parity with core/binary_protocol/src/consensus/header.rs)
let EVICT_NO_SESSION: u8                = 1;
let EVICT_CLIENT_RELEASE_TOO_LOW: u8    = 2;
let EVICT_CLIENT_RELEASE_TOO_HIGH: u8   = 3;
let EVICT_INVALID_REQUEST_OP: u8        = 4;
let EVICT_INVALID_REQUEST_BODY: u8      = 5;
let EVICT_INVALID_REQUEST_BODY_SIZE: u8 = 6;
let EVICT_SESSION_TOO_LOW: u8           = 7;
let EVICT_SESSION_RELEASE_MISMATCH: u8  = 8;
let EVICT_INVALID_CREDENTIALS: u8       = 9;
let EVICT_INVALID_TOKEN: u8             = 10;
let EVICT_USER_INACTIVE: u8             = 11;
let EVICT_SESSION_ERROR: u8             = 12;
let EVICT_STALE_CLIENT: u8              = 13;
let EVICT_INCOMPATIBLE_PROTOCOL: u8     = 14;
let EVICT_MALFORMED_LOGIN: u8           = 15;

let PAGE_ORDER_ID: u8      = 0;
let PAGE_ORDER_CREATED: u8 = 1;
let PAGE_DEFAULT_LIMIT: u32 = 100;
let PAGE_MAX_LIMIT: u32     = 1000;

let CURSOR_KIND_ID: u8      = 1;
let CURSOR_KIND_CREATED: u8 = 2;

// ---------------------------------------------------------------------------
// Value Objects & Entities
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("ClusterIdentity")
struct ClusterIdentity {
    cluster_uid: u8[16] = [0; 16],
    cluster_name: u8[..127] = "kmq-cluster",
}

@kboot_ddd::Entity("ClusterNode")
struct ClusterNodeEntity {
    node_id: u32 = 1,
    name: u8[..127] = "kmq-node-1",
    ip: u8[..63] = "127.0.0.1",
    tcp_port: u16 = 8090,
    quic_port: u16 = 8080,
    http_port: u16 = 3000,
    ws_port: u16 = 8092,
    role: u8 = NODE_ROLE_LEADER,
    status: u8 = NODE_STATUS_HEALTHY,
}

@kboot_ddd::Aggregate("VsrMetadataState", "cluster")
struct VsrMetadataState {
    view: u32 = 0,
    op: u64 = 0,
    commit: u64 = 0,
    primary_node_id: u32 = 1,
}

@kboot_ddd::ValueObject("ClusterPeerSpec")
struct ClusterPeerSpec {
    node_id: u32 = 0,
    host: u8[..63] = "127.0.0.1",
    tcp_port: u16 = 8090,
}

@kboot_ddd::ValueObject("ClusterRuntimeConfig")
struct ClusterRuntimeConfig {
    node_id: u32 = 1,
    node_name: u8[..63] = "kmq-node-1",
    role: u8 = NODE_ROLE_LEADER,
    quorum: u32 = 1,
    peer_count: i64 = 0,
    peers: ClusterPeerSpec[8] = [ClusterPeerSpec { .. }; 8],
}

// Anchored in MultiNodeVsrReplicationAndFailover.tla (`FollowerNeverAcceptsDirectWrite`).
@kboot_ddd::Invariant("follower_write_fencing")
fn can_accept_write(role: u8, from_leader_replication: bool) -> kboot_ddd::DomainError {
    if role != NODE_ROLE_LEADER && !from_leader_replication {
        return identity_ctx::err_iggy(identity_ctx::ERR_NOT_LEADER, "node is follower; send writes to primary");
    }
    return kboot_ddd::ok_err();
}

// Anchored in MultiNodeVsrReplicationAndFailover.tla (`QuorumWriteSurvivesFailover`).
@kboot_ddd::Invariant("replication_quorum_ack")
fn check_replication_quorum(acks_including_self: u32, required_quorum: u32) -> kboot_ddd::DomainError {
    let req = if required_quorum == 0 { 1 } else { required_quorum };
    if acks_including_self < req {
        return identity_ctx::err_iggy(identity_ctx::ERR_QUORUM_UNAVAILABLE, "replication quorum not reached");
    }
    return kboot_ddd::ok_err();
}

// Anchored in MultiNodeVsrReplicationAndFailover.tla (`MonotonicClusterView`).
@kboot_ddd::Invariant("leader_view_fencing")
fn can_accept_leader_view(local_view: u32, incoming_view: u32) -> kboot_ddd::DomainError {
    if incoming_view < local_view {
        return identity_ctx::err_iggy(identity_ctx::ERR_METADATA_HISTORY_CHANGED, "stale leader view rejected");
    }
    return kboot_ddd::ok_err();
}

// Deterministic lowest-ID auto-election guard (prevents split-brain promotions in the same view).
// Anchored in AutoElectionAndNodeCatchUp.tla (`AtMostOneLeaderPerView`).
@kboot_ddd::Invariant("deterministic_auto_election")
fn should_trigger_auto_election(local_role: u8, local_node_id: u32, lowest_live_id: u32,
                                missed_ticks: u32, threshold: u32,
                                live_nodes: u32, required_quorum: u32) -> bool {
    let thr = if threshold == 0 { 3 } else { threshold };
    let req = if required_quorum == 0 { 1 } else { required_quorum };
    return local_role == NODE_ROLE_FOLLOWER &&
           missed_ticks >= thr &&
           local_node_id == lowest_live_id &&
           live_nodes >= req;
}

// Step-down guard when a restarted old leader discovers a strictly higher-view active leader.
// Anchored in AutoElectionAndNodeCatchUp.tla (`OldLeaderStepsDownOnHigherView`).
@kboot_ddd::Invariant("higher_view_step_down")
fn should_step_down_to_follower(local_view: u32, observed_view: u32,
                                local_node_id: u32, observed_primary_id: u32) -> bool {
    return observed_view > local_view && observed_primary_id > 0 && observed_primary_id != local_node_id;
}

// Next contiguous offset for returning-node catch-up sync.
// Anchored in AutoElectionAndNodeCatchUp.tla (`CatchUpPreservesLogPrefix`).
@kboot_ddd::Invariant("catchup_contiguous_offset")
fn compute_catchup_offset(local_messages_count: u64, local_current_offset: u64) -> u64 {
    if local_messages_count == 0 { return 0; }
    return local_current_offset + 1;
}

// Quorum-voted VSR View-Change guard: ensures at most one vote per view per node,
// strictly monotonic voted_view, and log-completeness so stale candidates never win election.
// Anchored in VsrQuorumViewChangeAndFencing.tla (`QuorumIntersectionPreventsSplitBrain`, `ElectedLeaderHasCommittedLog`, `VoteMonotonicPerNode`).
@kboot_ddd::Invariant("vsr_quorum_view_vote")
fn can_grant_view_vote(local_view: u32, last_voted_view: u32, last_voted_for: u32,
                       local_log_len: u64, candidate_view: u32, candidate_id: u32,
                       candidate_log_len: u64) -> bool {
    if candidate_id == 0 || candidate_view <= local_view { return false; }
    if candidate_view < last_voted_view { return false; }
    if candidate_view == last_voted_view && last_voted_for != 0 && last_voted_for != candidate_id {
        return false;
    }
    if candidate_log_len < local_log_len { return false; }
    return true;
}

// Quorum intersection check for VSR view-change leadership promotion.
// Anchored in VsrQuorumViewChangeAndFencing.tla (`QuorumIntersectionPreventsSplitBrain`, `MinorityPartitionNeverElects`).
@kboot_ddd::Invariant("vsr_view_change_quorum")
fn has_view_change_quorum(votes_including_self: u32, required_quorum: u32) -> bool {
    let req = if required_quorum == 0 { 1 } else { required_quorum };
    return votes_including_self >= req;
}

// Detect uncommitted divergent suffix when a partitioned old primary rejoins a higher-view leader.
// Anchored in VsrQuorumViewChangeAndFencing.tla (`ElectedLeaderHasCommittedLog`).
@kboot_ddd::Invariant("uncommitted_log_truncation_check")
fn needs_uncommitted_log_truncation(local_msgs: u64, leader_msgs: u64) -> bool {
    return local_msgs > leader_msgs;
}

// Sliding 1-second fixed-window rate limiter guard for backpressure / overload protection.
// Anchored in DurabilityFsyncAndBackpressure.tla (`RateLimitEnforcedWhenExceeded`).
@kboot_ddd::Invariant("rate_limit_window_enforced")
fn check_rate_limit_window(window_start_ms: i64, now_ms: i64, used_in_window: u64,
                           max_rps: u64, new_window_out: i64&, new_used_out: u64&) -> bool {
    if max_rps == 0 {
        new_window_out = window_start_ms;
        new_used_out = used_in_window;
        return true;
    }
    if window_start_ms <= 0 || now_ms < window_start_ms || (now_ms - window_start_ms) >= 1000 {
        new_window_out = now_ms;
        new_used_out = 1;
        return true;
    }
    if used_in_window >= max_rps {
        new_window_out = window_start_ms;
        new_used_out = used_in_window;
        return false;
    }
    new_window_out = window_start_ms;
    new_used_out = used_in_window + 1;
    return true;
}

// Parse `--peers "2=127.0.0.1:8091,3=127.0.0.1:8092"` into ClusterRuntimeConfig.
fn parse_peers_spec(raw: const u8[:], cfg: ClusterRuntimeConfig&) -> bool {
    // Parse before publishing any peers. An ignored suffix, repeated voter
    // or truncated address would silently change the quorum.
    var peers: ClusterPeerSpec[8] = [ClusterPeerSpec { .. }; 8];
    var count: i64 = 0;
    var pos: i64 = 0;
    while pos < raw.len {
        if count == peers.len { return false; }
        var end = pos;
        while end < raw.len && raw[end] != ',' { end += 1; }
        if end == pos || end + 1 == raw.len { return false; }
        let item = raw[pos..end];
        var eq: i64 = -1;
        var colon: i64 = -1;
        for i in item.len {
            if item[i] <= 32 || item[i] == 127 { return false; }
            if item[i] == '=' {
                if eq >= 0 { return false; }
                eq = i;
            }
            if item[i] == ':' { colon = i; }
        }
        let hstart = eq + 1;
        if colon <= hstart || colon - hstart > 63 || colon + 1 >= item.len { return false; }
        var nid: u32 = (count as! u32) + 2;
        if eq >= 0 {
            if eq == 0 || eq > 3 { return false; }
            for i in eq { if item[i] < '0' || item[i] > '9' { return false; } }
            let nv, ok = parse_int(item[..eq], 10);
            if !ok || nv <= 0 || nv > 127 { return false; }
            nid = nv as! u32;
        }
        if nid == cfg.node_id { return false; }
        let host = item[hstart..colon];
        let port = item[colon + 1..];
        if port.len > 5 { return false; }
        for i in port.len { if port[i] < '0' || port[i] > '9' { return false; } }
        let pv, pok = parse_int(port, 10);
        if !pok || pv <= 0 || pv > 65535 { return false; }
        for i in count {
            if peers[i].node_id == nid ||
               (peers[i].tcp_port == pv && peers[i].host[..] == host) { return false; }
        }
        peers[count] = ClusterPeerSpec {
            node_id: nid,
            host: kboot_ddd::clip(host, 63),
            tcp_port: pv as! u16,
        };
        count += 1;
        pos = end + 1;
    }
    cfg.peers = peers;
    cfg.peer_count = count;
    return true;
}

// Anchored in VsrMetadataConsensusAndSession.tla (`CommitNeverExceedsOp`, `ViewMonotonic`).
@kboot_ddd::Invariant("vsr_prepare_commit_order")
fn vsr_advance_commit(st: VsrMetadataState&, new_op: u64) -> kboot_ddd::DomainError {
    if new_op != st.op + 1 {
        return identity_ctx::err_iggy(identity_ctx::ERR_METADATA_HISTORY_CHANGED, "non-contiguous VSR op");
    }
    st.op = new_op;
    st.commit = new_op;
    return kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("vsr_view_monotonic")
fn vsr_advance_view(st: VsrMetadataState&, new_view: u32, new_primary: u32) -> kboot_ddd::DomainError {
    if new_view < st.view {
        return identity_ctx::err_iggy(identity_ctx::ERR_METADATA_HISTORY_CHANGED, "VSR view cannot regress");
    }
    st.view = new_view;
    st.primary_node_id = new_primary;
    return kboot_ddd::ok_err();
}

@kboot_ddd::Entity("ClientSession")
struct ClientSessionEntity {
    client_id: u32 = 0,
    client_u128_lo: u64 = 0,
    client_u128_hi: u64 = 0,
    session_id: u64 = 0,
    user_id: u32 = 0,
    authenticated: bool = false,
    evicted: bool = false,
    last_request: u64 = 0,
    transport: u8 = TRANSPORT_TCP,
    address: u8[..63] = "127.0.0.1:0",
    created_at_us: u64 = 0,
}

// Validate monotonic VSR client request numbering & eviction fencing.
// Anchored in VsrMetadataConsensusAndSession.tla (`EvictedSessionNeverMutates`, `ClientRequestMonotonic`).
@kboot_ddd::Invariant("client_session_request_order")
fn validate_session_request(sess: const ClientSessionEntity&, req_session: u64,
                            req_num: u64, is_replicated: bool) -> u8 {
    if sess.evicted || !sess.authenticated || sess.session_id == 0 {
        return EVICT_NO_SESSION;
    }
    if req_session != 0 && req_session < sess.session_id {
        return EVICT_SESSION_TOO_LOW;
    }
    if is_replicated && req_num > 0 && req_num < sess.last_request {
        return EVICT_STALE_CLIENT;
    }
    return 0;
}

@kboot_ddd::ValueObject("MetadataChange")
struct MetadataChangeRecord {
    op: u64 = 0,
    timestamp_us: u64 = 0,
    kind: u8[..31] = "",
    resource_id: u32 = 0,
    summary: u8[..255] = "",
}

@kboot_ddd::ValueObject("ClusterOperation")
struct ClusterOperationEntity {
    op_id: u64 = 0,
    request_id: u8[..63] = "",
    action: u8[..31] = "",
    state: u8[..31] = "completed",
    detail: u8[..255] = "",
    created_at_us: u64 = 0,
}

// ---------------------------------------------------------------------------
// WirePageQuery & `pg1_` Cursor Codec (exact Apache Iggy pagination)
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("PageQuery")
struct PageQuery {
    order: u8 = PAGE_ORDER_ID,
    descending: bool = false,
    limit: u32 = PAGE_DEFAULT_LIMIT,
    has_limit: bool = false,
    has_cursor: bool = false,
    cursor_kind: u8 = 0,
    cursor_id: u64 = 0,
    cursor_created_at: u64 = 0,
    name_filter: u8[..255] = "",
}

fn page_limit_clamped(q: const PageQuery&) -> u32 {
    if q.limit == 0 { return PAGE_DEFAULT_LIMIT; }
    if q.limit > PAGE_MAX_LIMIT { return PAGE_MAX_LIMIT; }
    return q.limit;
}

fn encode_cursor_bin(kind: u8, created_at: u64, id: u64, out: u8[>..]&) {
    out.clear();
    out.push(kind);
    if kind == CURSOR_KIND_CREATED {
        binary::write_u64le(out, created_at);
    }
    binary::write_u64le(out, id);
}

fn decode_cursor_bin(raw: const u8[:], kind_out: u8&, created_out: u64&, id_out: u64&) -> bool {
    if raw.len == 9 && raw[0] == CURSOR_KIND_ID {
        kind_out = CURSOR_KIND_ID;
        created_out = 0;
        id_out = binary::u64le(raw, 1);
        return true;
    }
    if raw.len == 17 && raw[0] == CURSOR_KIND_CREATED {
        kind_out = CURSOR_KIND_CREATED;
        created_out = binary::u64le(raw, 1);
        id_out = binary::u64le(raw, 9);
        return true;
    }
    return false;
}

fn encode_cursor_str(kind: u8, created_at: u64, id: u64, out: u8[>..]&) {
    out.clear();
    var bin: u8[>..] = [];
    encode_cursor_bin(kind, created_at, id, bin);
    out.append("pg1_");
    base64::encode(out, bin[..]);
}

fn decode_cursor_str(s: const u8[:], kind_out: u8&, created_out: u64&, id_out: u64&) -> bool {
    if !starts_with(s, "pg1_") { return false; }
    var bin: u8[>..] = [];
    if !base64::decode(bin, s[4..]) { return false; }
    return decode_cursor_bin(bin[..], kind_out, created_out, id_out);
}
