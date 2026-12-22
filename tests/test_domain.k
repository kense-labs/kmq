// Unit Tests: KMQ Pure DDD Domain Layer (Zero I/O)
// Covers: Identity/RBAC, XxHash32 & XxHash3_64, Stream/Topic/Partitioning,
// Canonical 256B BatchHeader + 48B BatchMessageHeader, Idempotent Producer Dedup,
// Cooperative Consumer Group Rebalancing & Fencing, VSR State & 256B Wire Framing.

import std;
import binary;
import kboot_ddd;
import kmq from "..";
import kmq.src.domain.identity_ctx;
import kmq.src.domain.stream_ctx;
import kmq.src.domain.message_ctx;
import kmq.src.domain.consumer_group_ctx;
import kmq.src.domain.cluster_ctx;
import kmq.src.domain.wire_ctx;

fn test_identity_rbac_and_invariants() {
    assert(identity_ctx::username_valid("iggy"));
    assert(identity_ctx::username_valid("alice_01-prod.ok"));
    assert(!identity_ctx::username_valid("ab"));
    assert(!identity_ctx::username_valid("bad user"));
    assert(identity_ctx::password_valid("iggy"));
    assert(!identity_ctx::password_valid("ab"));
    assert(identity_ctx::pat_name_valid("ci-token_1"));
    assert(!identity_ctx::pat_name_valid("x"));

    // Root immutability
    assert(kboot_ddd::is_err(identity_ctx::validate_delete_user(0)));
    assert(!kboot_ddd::is_err(identity_ctx::validate_delete_user(1)));
    assert(kboot_ddd::is_err(identity_ctx::validate_change_permissions(0)));

    // Root bypasses all permission checks even with empty permissions struct
    let empty_p = identity_ctx::Permissions { .. };
    assert(identity_ctx::can_manage_servers(0, empty_p));
    assert(identity_ctx::can_send_messages(0, empty_p, 7, 9));
    assert(!identity_ctx::can_read_streams(2, empty_p));

    // Implication hierarchy: global manage_streams -> read_streams, manage_topics, read_topics, poll, send
    let mgr_p = identity_ctx::Permissions {
        has_permissions: true,
        global: identity_ctx::GlobalPermissions { manage_streams: true, .. },
        ..
    };
    assert(identity_ctx::can_read_streams(5, mgr_p));
    assert(identity_ctx::can_manage_topic(5, mgr_p, 1, 2));
    assert(identity_ctx::can_poll_messages(5, mgr_p, 1, 2));
    assert(identity_ctx::can_send_messages(5, mgr_p, 1, 2));
    assert(!identity_ctx::can_manage_users(5, mgr_p));

    // Per-stream / per-topic granular RBAC
    var scoped = identity_ctx::Permissions { has_permissions: true, stream_count: 1, .. };
    scoped.streams[0] = identity_ctx::StreamPermissions {
        stream_id: 10,
        read_stream: true,
        topic_count: 1,
        ..
    };
    scoped.streams[0].topics[0] = identity_ctx::TopicPermissions {
        topic_id: 3,
        send_messages: true,
        ..
    };
    assert(identity_ctx::can_read_stream(5, scoped, 10));
    assert(!identity_ctx::can_read_stream(5, scoped, 11));
    assert(identity_ctx::can_poll_messages(5, scoped, 10, 99)); // read_stream implies poll
    assert(identity_ctx::can_send_messages(5, scoped, 10, 3));  // topic override
    assert(!identity_ctx::can_send_messages(5, scoped, 10, 4)); // denied on other topic

    // PAT expiry invariant
    let pat = identity_ctx::PersonalAccessTokenEntity { user_id: 1, name: "tok", token_hash: "h", expiry_at_us: 1000 };
    assert(!kboot_ddd::is_err(identity_ctx::pat_is_valid_at(pat, 999)));
    assert(kboot_ddd::is_err(identity_ctx::pat_is_valid_at(pat, 1000)));
}

fn test_xxhash_and_partitioning_and_segments() {
    // Official XXH32 reference vectors
    assert(stream_ctx::xxhash32("", 0) == 0x02CC5D05);
    assert(stream_ctx::xxhash32("abc", 0) == 0x32D153FF);
    // Official XXH3_64 reference vector for empty input
    assert(stream_ctx::xxhash3_64("") == 0x2D06800538D394C2);
    // Test all XXH3_64 length paths (1..3, 4..8, 9..16, 17..128, 129..240, >240)
    var buf: u8[>..] = [];
    for i in 1200 { buf.push(((i * 31 + 7) & 0xFF) as! u8); }
    let h1 = stream_ctx::xxhash3_64(buf[..2]);
    let h2 = stream_ctx::xxhash3_64(buf[..6]);
    let h3 = stream_ctx::xxhash3_64(buf[..14]);
    let h4 = stream_ctx::xxhash3_64(buf[..80]);
    let h5 = stream_ctx::xxhash3_64(buf[..200]);
    let h6 = stream_ctx::xxhash3_64(buf[..1200]);
    assert(h1 != 0 && h2 != 0 && h3 != 0 && h4 != 0 && h5 != 0 && h6 != 0);
    assert(h4 != h5 && h5 != h6);

    // Partitioning: Balanced, PartitionId, MessagesKey
    let p_bal = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_BALANCED, .. };
    let pid0, e0 = stream_ctx::select_partition(p_bal, 4, 5);
    assert(!kboot_ddd::is_err(e0) && pid0 == 1);

    let p_id = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: 2, .. };
    let pid2, e2 = stream_ctx::select_partition(p_id, 4, 0);
    assert(!kboot_ddd::is_err(e2) && pid2 == 2);
    let p_oob = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: 4, .. };
    let pid_oob, e_oob = stream_ctx::select_partition(p_oob, 4, 0);
    assert(pid_oob == 0 && kboot_ddd::is_err(e_oob));

    let p_key = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_MESSAGES_KEY, key: "order-42", .. };
    let pk1, ek1 = stream_ctx::select_partition(p_key, 8, 0);
    let pk2, ek2 = stream_ctx::select_partition(p_key, 8, 99);
    assert(!kboot_ddd::is_err(ek1) && !kboot_ddd::is_err(ek2) && pk1 == pk2 && pk1 < 8);

    // 24-byte sparse index codec
    let ie = stream_ctx::IndexEntry { offset: 123, timestamp: 9876543210, position: 4096 };
    var ibuf: u8[>..] = [];
    stream_ctx::encode_index_entry(ie, ibuf);
    assert(ibuf.len == 24);
    let ie2, ok = stream_ctx::decode_index_entry(ibuf[..], 0);
    assert(ok && ie2.offset == 123 && ie2.timestamp == 9876543210 && ie2.position == 4096);

    // Active open segment NEVER deleted; sealed segment CAN be deleted
    let active_seg = stream_ctx::SegmentMeta { start_offset: 0, sealed: false, .. };
    let sealed_seg = stream_ctx::SegmentMeta { start_offset: 0, sealed: true, last_timestamp_us: 100, .. };
    assert(!stream_ctx::can_delete_segment(active_seg));
    assert(stream_ctx::can_delete_segment(sealed_seg));
    assert(stream_ctx::is_segment_expired(sealed_seg, 50, 150));
    assert(!stream_ctx::is_segment_expired(active_seg, 50, 150));
}

fn test_canonical_batch_checksums_and_idempotent_producer() {
    var recs = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(recs, 0, 1000, 1000, 0, 11, 0, "hello kmq", "");
    message_ctx::msg_list_push(recs, 0, 1050, 1000, 0, 22, 0, "second message", "hdr-bytes");

    var batch: u8[>..] = [];
    let berr = message_ctx::build_canonical_batch(3, 100, 1000, 77, 1, 0, message_ctx::BATCH_FLAG_PRODUCER, recs, batch);
    assert(!kboot_ddd::is_err(berr));
    assert(batch.len > 256 + 96);

    var hdr = message_ctx::BatchHeader { .. };
    var dec = message_ctx::MessageList { .. };
    assert(!kboot_ddd::is_err(message_ctx::verify_and_decode_batch(batch[..], hdr, dec)));
    assert(hdr.partition_id == 3 && hdr.base_offset == 100 && hdr.message_count == 2);
    assert(dec.metas.len == 2 && dec.metas[0].offset == 100 && message_ctx::msg_payload(dec, 0) == "hello kmq");
    assert(dec.metas[1].offset == 101 && message_ctx::msg_payload(dec, 1) == "second message" && message_ctx::msg_headers(dec, 1) == "hdr-bytes");

    // The header and frame checksums alone do not guarantee valid offsets.
    var malformed: u8[>..] = [];
    malformed.append(batch[..]);
    message_ctx::write_u64le_at(malformed[..], 8, 0x7fffffffffffffff);
    message_ctx::write_u64le_at(malformed[..], 40, message_ctx::compute_batch_checksum(malformed[..]));
    assert(kboot_ddd::is_err(message_ctx::verify_and_decode_batch(malformed[..], hdr, dec)));
    malformed.clear();
    malformed.append(batch[..]);
    let at = message_ctx::BATCH_HEADER_SIZE;
    message_ctx::write_u32le_at(malformed[..], at + 24, 1);
    let sum = stream_ctx::xxhash3_64(malformed[at + 8..at + message_ctx::BATCH_MSG_HEADER_SIZE + 9]);
    message_ctx::write_u64le_at(malformed[..], at, sum);
    message_ctx::write_u64le_at(malformed[..], 40, message_ctx::compute_batch_checksum(malformed[..]));
    assert(kboot_ddd::is_err(message_ctx::verify_and_decode_batch(malformed[..], hdr, dec)));

    // Flip 1 bit in payload -> MUST detect bitrot!
    batch[batch.len - 1] ^= 0x01;
    var dec2 = message_ctx::MessageList { .. };
    let corrupt_err = message_ctx::verify_and_decode_batch(batch[..], hdr, dec2);
    assert(kboot_ddd::is_err(corrupt_err));
    assert(identity_ctx::domain_err_code(corrupt_err) == identity_ctx::ERR_INVALID_MESSAGE_CHECKSUM);

    // In-place client batch stamping (zero-copy TCP hot path)
    var raw_batch: u8[>..] = [];
    assert(!kboot_ddd::is_err(message_ctx::build_canonical_batch(0, 0, 0, 0, 0, 0, 0, recs, raw_batch)));
    // Zero out message checksums & partition/base_offset to simulate unplaced client batch
    message_ctx::write_u64le_at(raw_batch[..], 0, 0);
    message_ctx::write_u64le_at(raw_batch[..], 8, 0);
    message_ctx::write_u64le_at(raw_batch[..], 40, 0);
    message_ctx::write_u64le_at(raw_batch[..], message_ctx::BATCH_HEADER_SIZE, 0);
    var st_hdr = message_ctx::BatchHeader { .. };
    assert(!kboot_ddd::is_err(message_ctx::stamp_client_batch_in_place(raw_batch[..], 5, 250, 9999, st_hdr)));
    assert(st_hdr.partition_id == 5 && st_hdr.base_offset == 250 && st_hdr.message_count == 2);
    var dec_ip = message_ctx::MessageList { .. };
    assert(!kboot_ddd::is_err(message_ctx::verify_and_decode_batch(raw_batch[..], hdr, dec_ip)));
    assert(dec_ip.metas.len == 2 && dec_ip.metas[0].offset == 250 && dec_ip.metas[1].offset == 251);
    assert(message_ctx::can_serve_batch_directly(250, 2, 250, 10));
    assert(!message_ctx::can_serve_batch_directly(250, 2, 251, 10));
    assert(!message_ctx::can_serve_batch_directly(250, 2, 250, 1));

    // Idempotent producer epoch fencing & sequence dedup
    let st = message_ctx::ProducerEpochState { producer_id: 77, epoch: 2, last_sequence: 5, .. };
    assert(message_ctx::check_producer_sequence(st, true, 1, 0) == message_ctx::DEDUP_ZOMBIE_EPOCH);
    assert(message_ctx::check_producer_sequence(st, true, 2, 5) == message_ctx::DEDUP_DUPLICATE);
    assert(message_ctx::check_producer_sequence(st, true, 2, 6) == message_ctx::DEDUP_ACCEPT);
    assert(message_ctx::check_producer_sequence(st, true, 2, 7) == message_ctx::DEDUP_OUT_OF_ORDER);
    assert(message_ctx::check_producer_sequence(st, true, 3, 0) == message_ctx::DEDUP_ACCEPT);
}

fn test_consumer_group_rebalance_and_fencing() {
    let corr = kboot_ddd::correlation_new("test", "user", "cg");
    var evs = kboot_ddd::EventCollector { .. };
    var cg, err = consumer_group_ctx::cg_create(1, 1, 1, "workers", 4, evs, corr);
    assert(!kboot_ddd::is_err(err));

    assert(!kboot_ddd::is_err(consumer_group_ctx::cg_join(cg, 10, 100)));
    let gen1 = cg.generation;
    assert(cg.member_count == 1 && cg.members[0].assigned_count == 4);

    // Second member joins -> cooperative rebalance splits 4 partitions (0,2) and (1,3) disjointly!
    assert(!kboot_ddd::is_err(consumer_group_ctx::cg_join(cg, 20, 200)));
    assert(cg.generation > gen1 && cg.rebalancing);
    assert(cg.members[0].assigned_count == 2 && cg.members[1].assigned_count == 2);
    assert(cg.members[0].revoked_count == 2); // partitions 1 and 3 revoked from client 10

    // Stale generation is fenced!
    let ferr = consumer_group_ctx::cg_verify_member_ownership(cg, 10, gen1, 0);
    assert(kboot_ddd::is_err(ferr) && identity_ctx::domain_err_code(ferr) == identity_ctx::ERR_STALE_CG_GENERATION);
    // Current generation succeeds for owned partition 0, fails for non-owned partition 1
    assert(!kboot_ddd::is_err(consumer_group_ctx::cg_verify_member_ownership(cg, 10, cg.generation, 0)));
    let oerr = consumer_group_ctx::cg_verify_member_ownership(cg, 10, cg.generation, 1);
    assert(kboot_ddd::is_err(oerr) && identity_ctx::domain_err_code(oerr) == identity_ctx::ERR_PARTITION_NOT_OWNED);
}

fn test_vsr_wire_framing_and_primitives() {
    let req_h = wire_ctx::VsrRequestHeader {
        view: 3, client_lo: 99, request: 7,
        operation: wire_ctx::VSR_OP_CREATE_STREAM, session: 42,
        command_code: wire_ctx::CMD_CREATE_STREAM,
        ..
    };
    var frame: u8[>..] = [];
    wire_ctx::encode_vsr_request_frame(req_h, "payload", frame);
    assert(frame.len == 256 + 7);
    let dec_h, ok = wire_ctx::decode_vsr_request_header(frame[..]);
    assert(ok && dec_h.size == 263 && dec_h.view == 3 && dec_h.client_lo == 99 && dec_h.request == 7);
    assert(wire_ctx::resolve_command_code(dec_h.operation, dec_h.command_code) == wire_ctx::CMD_CREATE_STREAM);
    assert(wire_ctx::operation_is_result_framed(dec_h.operation));
    assert(wire_ctx::is_retired_command_code(205));
    assert(!wire_ctx::is_retired_command_code(202));

    // Permissions wire round-trip
    var p = identity_ctx::root_permissions();
    p.stream_count = 1;
    p.streams[0] = identity_ctx::StreamPermissions { stream_id: 5, read_stream: true, topic_count: 1, .. };
    p.streams[0].topics[0] = identity_ctx::TopicPermissions { topic_id: 2, poll_messages: true, .. };
    var pb: u8[>..] = [];
    wire_ctx::write_wire_permissions(pb, p);
    let p2, pok = wire_ctx::read_wire_permissions(pb[..]);
    assert(pok && p2.global.manage_servers && p2.stream_count == 1 && p2.streams[0].stream_id == 5);
    assert(p2.streams[0].topic_count == 1 && p2.streams[0].topics[0].topic_id == 2 && p2.streams[0].topics[0].poll_messages);

    // Cursor round-trip
    var cs: u8[>..] = [];
    cluster_ctx::encode_cursor_str(cluster_ctx::CURSOR_KIND_ID, 0, 42, cs);
    assert(starts_with(cs[..], "pg1_"));
    var ck: u8 = 0; var ccr: u64 = 0; var cid: u64 = 0;
    assert(cluster_ctx::decode_cursor_str(cs[..], ck, ccr, cid) && ck == 1 && cid == 42);
}

fn test_cluster_replication_and_view_invariants() {
    // Follower write fencing
    let f_dir = cluster_ctx::can_accept_write(cluster_ctx::NODE_ROLE_FOLLOWER, false);
    assert(kboot_ddd::is_err(f_dir) && identity_ctx::domain_err_code(f_dir) == identity_ctx::ERR_NOT_LEADER);
    assert(identity_ctx::iggy_http_status(identity_ctx::ERR_NOT_LEADER) == 503);
    assert(!kboot_ddd::is_err(cluster_ctx::can_accept_write(cluster_ctx::NODE_ROLE_FOLLOWER, true)));
    assert(!kboot_ddd::is_err(cluster_ctx::can_accept_write(cluster_ctx::NODE_ROLE_LEADER, false)));

    // Quorum check
    let q_fail = cluster_ctx::check_replication_quorum(1, 2);
    assert(kboot_ddd::is_err(q_fail) && identity_ctx::domain_err_code(q_fail) == identity_ctx::ERR_QUORUM_UNAVAILABLE);
    assert(!kboot_ddd::is_err(cluster_ctx::check_replication_quorum(2, 2)));

    // Leader view monotonicity
    let v_stale = cluster_ctx::can_accept_leader_view(3, 2);
    assert(kboot_ddd::is_err(v_stale) && identity_ctx::domain_err_code(v_stale) == identity_ctx::ERR_METADATA_HISTORY_CHANGED);
    assert(!kboot_ddd::is_err(cluster_ctx::can_accept_leader_view(3, 3)));
    assert(!kboot_ddd::is_err(cluster_ctx::can_accept_leader_view(3, 4)));

    // Peer spec parser
    var cfg = cluster_ctx::ClusterRuntimeConfig { .. };
    assert(cluster_ctx::parse_peers_spec("2=127.0.0.1:8091,3=127.0.0.1:8092", cfg));
    assert(cfg.peer_count == 2);
    assert(cfg.peers[0].node_id == 2 && cfg.peers[0].tcp_port == 8091 && cfg.peers[0].host[..] == "127.0.0.1");
    assert(cfg.peers[1].node_id == 3 && cfg.peers[1].tcp_port == 8092);

    assert(!cluster_ctx::parse_peers_spec("2=h:1,2=h:2", cfg));
    assert(!cluster_ctx::parse_peers_spec("2=h:1,3=h:1", cfg));
    assert(!cluster_ctx::parse_peers_spec("1=h:1", cfg));
    assert(!cluster_ctx::parse_peers_spec("128=h:1", cfg));
    assert(!cluster_ctx::parse_peers_spec("127=h:0", cfg));
    assert(!cluster_ctx::parse_peers_spec("h:65536", cfg));
    assert(!cluster_ctx::parse_peers_spec("h:1,", cfg));
    assert(!cluster_ctx::parse_peers_spec("h:1,malformed", cfg));
    assert(!cluster_ctx::parse_peers_spec("h:1,h:2,h:3,h:4,h:5,h:6,h:7,h:8,h:9", cfg));
    assert(cfg.peer_count == 2 && cfg.peers[0].tcp_port == 8091 && cfg.peers[1].tcp_port == 8092);
    assert(cluster_ctx::parse_peers_spec("127=h:65535", cfg));
    assert(cfg.peer_count == 1 && cfg.peers[0].node_id == 127 && cfg.peers[0].tcp_port == 65535);

    // Auto-election deterministic lowest-ID priority guard
    assert(!cluster_ctx::should_trigger_auto_election(cluster_ctx::NODE_ROLE_FOLLOWER, 2, 2, 2, 3, 2, 2)); // below threshold
    assert(!cluster_ctx::should_trigger_auto_election(cluster_ctx::NODE_ROLE_FOLLOWER, 3, 2, 3, 3, 2, 2)); // not lowest live ID
    assert(!cluster_ctx::should_trigger_auto_election(cluster_ctx::NODE_ROLE_FOLLOWER, 2, 2, 3, 3, 1, 2)); // below quorum
    assert(cluster_ctx::should_trigger_auto_election(cluster_ctx::NODE_ROLE_FOLLOWER, 2, 2, 3, 3, 2, 2));  // exact election trigger!
    assert(!cluster_ctx::should_trigger_auto_election(cluster_ctx::NODE_ROLE_LEADER, 1, 1, 5, 3, 2, 2));   // already leader

    // Returning old-leader higher-view step-down & contiguous catch-up offset
    assert(cluster_ctx::should_step_down_to_follower(0, 1, 1, 2));
    assert(!cluster_ctx::should_step_down_to_follower(2, 1, 2, 1));
    assert(cluster_ctx::compute_catchup_offset(0, 0) == 0);
    assert(cluster_ctx::compute_catchup_offset(4, 3) == 4);

    // Enterprise GA: Quorum VSR view-change voting, log completeness, uncommitted truncation, fsync & rate-limit
    assert(cluster_ctx::can_grant_view_vote(0, 0, 0, 10, 1, 2, 10));  // valid higher-view equal-log vote
    assert(cluster_ctx::can_grant_view_vote(0, 1, 2, 10, 1, 2, 10));  // idempotent same-candidate re-vote
    assert(!cluster_ctx::can_grant_view_vote(0, 1, 2, 10, 1, 3, 12)); // split-brain different candidate same view REJECTED
    assert(!cluster_ctx::can_grant_view_vote(2, 0, 0, 10, 2, 3, 10)); // stale/same view <= local_view REJECTED
    assert(!cluster_ctx::can_grant_view_vote(0, 0, 0, 10, 1, 2, 9));  // stale log candidate REJECTED
    assert(!cluster_ctx::can_grant_view_vote(0, 3, 2, 10, 2, 3, 15)); // monotonic voted_view regression REJECTED
    assert(cluster_ctx::has_view_change_quorum(2, 2));
    assert(!cluster_ctx::has_view_change_quorum(1, 2));
    assert(cluster_ctx::needs_uncommitted_log_truncation(12, 10));
    assert(!cluster_ctx::needs_uncommitted_log_truncation(10, 10));

    // Fsync modes & rate-limit window
    assert(stream_ctx::parse_fsync_mode("always") == stream_ctx::FSYNC_ALWAYS);
    assert(stream_ctx::parse_fsync_mode("interval") == stream_ctx::FSYNC_INTERVAL);
    assert(stream_ctx::parse_fsync_mode("os") == stream_ctx::FSYNC_OS);
    assert(stream_ctx::needs_immediate_fsync(stream_ctx::FSYNC_ALWAYS));
    assert(!stream_ctx::needs_immediate_fsync(stream_ctx::FSYNC_OS));
    assert(stream_ctx::needs_interval_fsync(stream_ctx::FSYNC_INTERVAL));
    assert(identity_ctx::iggy_http_status(identity_ctx::ERR_RATE_LIMITED) == 429);

    var nw: i64 = 0; var nu: u64 = 0;
    assert(cluster_ctx::check_rate_limit_window(1000, 1050, 1, 2, nw, nu) && nu == 2);
    assert(!cluster_ctx::check_rate_limit_window(1000, 1060, 2, 2, nw, nu) && nu == 2); // exceeded!
    assert(cluster_ctx::check_rate_limit_window(1000, 2001, 2, 2, nw, nu) && nw == 2001 && nu == 1); // next window!
}
