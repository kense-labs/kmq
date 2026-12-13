// Infrastructure Layer: Multi-Node Physical TCP 256B VSR Replicator
// Forwards committed Primary writes over live TCP VSR frames to Follower peers
// with leader-replication marker (`replica | 0x80`) and enforces quorum acks.

namespace vsr_replicator;

import std;
import net;
import binary;
import kboot_ddd;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.cluster_ctx;
import src.domain.wire_ctx;

let REPLICA_LEADER_FLAG: u8 = 0x80;

fn is_leader_replicated_hdr(hdr: const wire_ctx::VsrRequestHeader&) -> bool {
    return (hdr.replica & REPLICA_LEADER_FLAG) != 0;
}

fn read_exact_peer(fd: i64, out: u8[>..]&, need: i64) -> bool {
    while out.len < need {
        let n = net::read(fd, out, need - out.len);
        if n <= 0 { return false; }
    }
    return true;
}

fn send_peer_frame(fd: i64, client_lo: u64, session_id: u64, req_num: u64,
                   view: u32, replica_byte: u8, cmd_code: u32, body: const u8[:],
                   status_out: u32&, reply_out: u8[>..]&) -> bool {
    reply_out.clear();
    status_out = identity_ctx::ERR_ERROR;
    let op = wire_ctx::command_to_vsr_op(cmd_code);
    let hdr = wire_ctx::VsrRequestHeader {
        view: view,
        replica: replica_byte,
        client_lo: client_lo,
        request: req_num,
        operation: op,
        session: session_id,
        command_code: cmd_code,
        ..
    };
    var frame: u8[>..] = [];
    wire_ctx::encode_vsr_request_frame(hdr, body, frame);
    if !net::write_all(fd, frame[..]) { return false; }

    var rbuf: u8[>..] = [];
    if !read_exact_peer(fd, rbuf, wire_ctx::VSR_HEADER_SIZE) { return false; }
    if rbuf[60] == wire_ctx::VSR_CMD_EVICTION {
        status_out = identity_ctx::ERR_UNAUTHENTICATED;
        return false;
    }
    let rh, ok = wire_ctx::decode_vsr_reply_header(rbuf[..]);
    if !ok { return false; }
    let total: i64 = rh.size;
    if total > wire_ctx::VSR_HEADER_SIZE {
        if !read_exact_peer(fd, rbuf, total) { return false; }
    }
    let raw_body = rbuf[wire_ctx::VSR_HEADER_SIZE..total];
    if wire_ctx::operation_is_result_framed(op) {
        if raw_body.len < 4 { return false; }
        let err_cnt = binary::u32le(raw_body, 0);
        if err_cnt == 0 {
            status_out = identity_ctx::ERR_OK;
            if raw_body.len > 4 { reply_out.append(raw_body[4..]); }
            return true;
        }
        if raw_body.len >= 12 { status_out = binary::u32le(raw_body, 8); }
        return false;
    }
    status_out = rh.status;
    if rh.status == identity_ctx::ERR_OK && raw_body.len > 0 {
        reply_out.append(raw_body);
    }
    return rh.status == identity_ctx::ERR_OK;
}

// Replicate one canonical VSR command to a single follower over TCP.
fn replicate_to_one_peer(peer: const cluster_ctx::ClusterPeerSpec&, leader_node_id: u32,
                         view: u32, root_user: const u8[:], root_pass: const u8[:],
                         cmd_code: u32, body: const u8[:]) -> bool {
    let fd = net::connect_tcp(peer.host[..], peer.tcp_port, 1500);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 3000, 3000);

    let clo: u64 = (kboot_ddd::now_ms() as! u64) | 1;
    var lbody: u8[>..] = [];
    wire_ctx::write_wire_name(lbody, root_user);
    wire_ctx::write_wire_name(lbody, root_pass);
    binary::write_u32le(lbody, wire_ctx::IGGY_PROTOCOL_VERSION);
    wire_ctx::write_wire_name(lbody, "kmq-replicator");
    wire_ctx::write_wire_name(lbody, "0.12.5");
    binary::write_u32le(lbody, 0);

    var lst: u32 = 0; var lpay: u8[>..] = [];
    if !send_peer_frame(fd, clo, 0, 0, view, 0, wire_ctx::CMD_LOGIN_REGISTER, lbody[..], lst, lpay) {
        return false;
    }
    if lst != identity_ctx::ERR_OK || lpay.len < 12 { return false; }
    let sess_id = binary::u64le(lpay[..], 4);

    let rbyte: u8 = REPLICA_LEADER_FLAG | ((leader_node_id & 0x7F) as! u8);
    var rst: u32 = 0; var rpay: u8[>..] = [];
    return send_peer_frame(fd, clo, sess_id, 1, view, rbyte, cmd_code, body, rst, rpay);
}

// Replicate a committed command from Primary to all configured Follower peers and verify quorum.
// Anchored in MultiNodeVsrReplicationAndFailover.tla (`QuorumWriteSurvivesFailover`, `ReplicaLogPrefixMatchesPrimary`).
fn replicate_vsr_cmd(cfg: const cluster_ctx::ClusterRuntimeConfig&, view: u32,
                     root_user: const u8[:], root_pass: const u8[:],
                     cmd_code: u32, body: const u8[:]) -> kboot_ddd::DomainError {
    if cfg.peer_count <= 0 {
        return kboot_ddd::ok_err();
    }
    var acks: u32 = 1; // Primary self-ack
    for i in cfg.peer_count {
        var ok = replicate_to_one_peer(cfg.peers[i], cfg.node_id, view, root_user, root_pass, cmd_code, body);
        if !ok {
            ok = replicate_to_one_peer(cfg.peers[i], cfg.node_id, view, root_user, root_pass, cmd_code, body);
        }
        if ok {
            acks += 1;
        }
    }
    return cluster_ctx::check_replication_quorum(acks, cfg.quorum);
}

// Build canonical VSR SEND_MESSAGES wire body targeting an explicit resolved partition_id
// so every follower appends to the exact same partition and offset as the primary.
fn build_replicated_send_body(sid: const stream_ctx::Identifier&, tid: const stream_ctx::Identifier&,
                              partition_id: u32, producer_id: u64, epoch: u16, base_seq: u32,
                              flags: u8, base_ts: u64, msgs: const message_ctx::MessageList&,
                              out: u8[>..]&) {
    out.clear();
    var meta: u8[>..] = [];
    wire_ctx::write_wire_identifier(meta, sid);
    wire_ctx::write_wire_identifier(meta, tid);
    let part = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: partition_id, .. };
    wire_ctx::write_wire_partitioning(meta, part);
    binary::write_u32le(meta, msgs.metas.len as! u32);
    meta.push(1);

    var batch: u8[>..] = [];
    let _ = message_ctx::build_canonical_batch(0, 0, base_ts, producer_id, epoch, base_seq, flags, msgs, batch);
    binary::write_u32le(out, meta.len as! u32);
    out.append(meta[..]);
    out.append(batch[..]);
}

// Generic authenticated read/query VSR RPC to a remote peer (used for heartbeat probe & catch-up sync).
fn fetch_remote_vsr(peer: const cluster_ctx::ClusterPeerSpec&,
                    root_user: const u8[:], root_pass: const u8[:],
                    cmd_code: u32, body: const u8[:],
                    status_out: u32&, pay_out: u8[>..]&) -> bool {
    pay_out.clear();
    status_out = identity_ctx::ERR_ERROR;
    let fd = net::connect_tcp(peer.host[..], peer.tcp_port, 250);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 2000, 2000);

    let clo: u64 = (kboot_ddd::now_ms() as! u64) | 1;
    var lbody: u8[>..] = [];
    wire_ctx::write_wire_name(lbody, root_user);
    wire_ctx::write_wire_name(lbody, root_pass);
    binary::write_u32le(lbody, wire_ctx::IGGY_PROTOCOL_VERSION);
    wire_ctx::write_wire_name(lbody, "kmq-sync");
    wire_ctx::write_wire_name(lbody, "0.12.5");
    binary::write_u32le(lbody, 0);

    var lst: u32 = 0; var lpay: u8[>..] = [];
    if !send_peer_frame(fd, clo, 0, 0, 0, 0, wire_ctx::CMD_LOGIN_REGISTER, lbody[..], lst, lpay) {
        return false;
    }
    if lst != identity_ctx::ERR_OK || lpay.len < 12 { return false; }
    let sess_id = binary::u64le(lpay[..], 4);
    return send_peer_frame(fd, clo, sess_id, 1, 0, 0, cmd_code, body, status_out, pay_out);
}

// Probe a peer's liveness, current VSR view, and who it believes is Primary.
// Anchored in AutoElectionAndNodeCatchUp.tla (`OldLeaderStepsDownOnHigherView`).
fn probe_peer_status(peer: const cluster_ctx::ClusterPeerSpec&,
                     root_user: const u8[:], root_pass: const u8[:],
                     view_out: u32&, leader_id_out: u32&) -> bool {
    view_out = 0;
    leader_id_out = 0;
    var st: u32 = 0; var pay: u8[>..] = [];
    if !fetch_remote_vsr(peer, root_user, root_pass, wire_ctx::CMD_GET_CLUSTER_MEMBERS, "", st, pay) {
        return false;
    }
    if st != identity_ctx::ERR_OK || pay.len < 8 { return false; }
    var r = binary::reader(pay[..]);
    let v, o1 = binary::read_u32le(r);
    let cnt, o2 = binary::read_u32le(r);
    if !(o1 && o2) { return false; }
    view_out = v;
    for _ in cnt {
        let nid, c1 = binary::read_u32le(r);
        let _, c2 = wire_ctx::read_wire_name(r);
        let _, c3 = wire_ctx::read_wire_name(r);
        let _, c4 = binary::read_u16le(r);
        let role, c5 = binary::read_u8(r);
        let _, c6 = binary::read_u8(r);
        if !(c1 && c2 && c3 && c4 && c5 && c6) { break; }
        if role == cluster_ctx::NODE_ROLE_LEADER {
            leader_id_out = nid;
        }
    }
    return true;
}

// Request a quorum VSR view-change vote from a peer over TCP VSR (CMD_MANAGE_CLUSTER "vote_view").
// Anchored in VsrQuorumViewChangeAndFencing.tla (`QuorumIntersectionPreventsSplitBrain`, `ElectedLeaderHasCommittedLog`).
fn request_view_vote(peer: const cluster_ctx::ClusterPeerSpec&,
                     root_user: const u8[:], root_pass: const u8[:],
                     candidate_view: u32, candidate_id: u32, candidate_log_len: u64,
                     peer_view_out: u32&) -> bool {
    peer_view_out = 0;
    var body: u8[>..] = [];
    wire_ctx::write_wire_name(body, "vote_view");
    binary::write_u32le(body, candidate_view);
    binary::write_u32le(body, candidate_id);
    binary::write_u64le(body, candidate_log_len);
    var st: u32 = 0; var pay: u8[>..] = [];
    if !fetch_remote_vsr(peer, root_user, root_pass, wire_ctx::CMD_MANAGE_CLUSTER, body[..], st, pay) {
        return false;
    }
    if st != identity_ctx::ERR_OK || pay.len < 5 { return false; }
    let granted = pay[0] != 0;
    peer_view_out = binary::u32le(pay[..], 1);
    return granted;
}
