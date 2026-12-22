// Unit Tests: KMQ Application Layer (CQRS Services + SQLite WAL + On-Disk Segments)
// Covers: Root bootstrap, User/RBAC/JWT/PAT lifecycle, Stream/Topic/Partition/Segment CRUD,
// Segment Rolling + Sealed-Only Deletion, Idempotent Producer Dedup, Cooperative CG Rebalance & Fencing,
// Polling Strategies (Offset/Timestamp/First/Last/Next + Auto-Commit), Consumer Offsets, Retention & Stats.

import std;
import os;
import kboot_ddd;
import kboot_orm;
import kmq from "..";
import kmq.src.domain.identity_ctx;
import kmq.src.domain.stream_ctx;
import kmq.src.domain.message_ctx;
import kmq.src.domain.consumer_group_ctx;
import kmq.src.domain.cluster_ctx;
import kmq.src.infrastructure.crypto_kmq;
import kmq.src.infrastructure.schema;
import kmq.src.infrastructure.segment_store;
import kmq.src.infrastructure.segment_gc;
import kmq.src.application.identity_service;
import kmq.src.application.topology_service;
import kmq.src.application.consumer_group_service;
import kmq.src.application.messaging_service;
import kmq.src.application.system_service;

fn test_identity_jwt_revocation_and_pat_service() {
    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    // Empty credentials without allow_defaults MUST fail closed!
    assert(kboot_ddd::is_err(identity_service::cmd_bootstrap_root(db, "", "", false, 1000000)));
    // With allow_defaults -> creates root user id=0 (iggy/iggy)
    assert(!kboot_ddd::is_err(identity_service::cmd_bootstrap_root(db, "", "", true, 1000000)));

    let secret = "kmq-app-test-jwt-secret-1234";
    var u = identity_ctx::UserAggregate { .. };
    var tok: u8[>..] = []; var exp: u64 = 0;
    assert(!kboot_ddd::is_err(identity_service::cmd_login_user(db, "iggy", "iggy", secret, 1700000000, u, tok, exp)));
    assert(u.user_id == 0 && tok.len > 20);

    // Authenticate valid JWT -> ok; Logout revokes jti -> MUST reject immediately!
    var au = identity_ctx::UserAggregate { .. };
    assert(!kboot_ddd::is_err(identity_service::qry_authenticate_jwt(db, tok[..], secret, 1700000010, au)));
    assert(au.user_id == 0);
    assert(!kboot_ddd::is_err(identity_service::cmd_logout_jwt(db, tok[..], secret, 1700000020)));
    assert(kboot_ddd::is_err(identity_service::qry_authenticate_jwt(db, tok[..], secret, 1700000030, au)));

    // Create user, change password -> old JWT invalidated via access_revision bump!
    let corr = kboot_ddd::correlation_new("test", "root", "user");
    let perms = identity_ctx::Permissions {
        has_permissions: true,
        global: identity_ctx::GlobalPermissions { read_streams: true, poll_messages: true, .. },
        ..
    };
    var alice = identity_ctx::UserAggregate { .. };
    assert(!kboot_ddd::is_err(identity_service::cmd_create_user(db, "alice", "secret123",
        identity_ctx::USER_STATUS_ACTIVE, perms, "{}", 2000000, corr, alice)));
    assert(alice.user_id == 1);
    var atok: u8[>..] = []; var aexp: u64 = 0;
    assert(!kboot_ddd::is_err(identity_service::cmd_login_user(db, "alice", "secret123", secret, 1700000000, u, atok, aexp)));
    let aid = stream_ctx::id_numeric(1);
    assert(!kboot_ddd::is_err(identity_service::cmd_change_password(db, aid, "secret123", "newpass999", false, 3000000, corr)));
    assert(kboot_ddd::is_err(identity_service::qry_authenticate_jwt(db, atok[..], secret, 1700000010, au)));

    // PAT create, login, expiry, delete
    var pat_raw: u8[>..] = [];
    assert(!kboot_ddd::is_err(identity_service::cmd_create_pat(db, 1, "ci-bot", 5000000, 1000000, corr, pat_raw)));
    var ptok: u8[>..] = []; var pexp: u64 = 0;
    assert(!kboot_ddd::is_err(identity_service::cmd_login_with_pat(db, pat_raw[..], secret, 2000000, u, ptok, pexp)));
    assert(u.user_id == 1);
    // After expiry -> rejected!
    assert(kboot_ddd::is_err(identity_service::cmd_login_with_pat(db, pat_raw[..], secret, 7000000, u, ptok, pexp)));
    assert(!kboot_ddd::is_err(identity_service::cmd_delete_pat(db, 1, "ci-bot", 8000000, corr)));
    assert(kboot_ddd::is_err(identity_service::cmd_login_with_pat(db, pat_raw[..], secret, 2000000, u, ptok, pexp)));
}

fn test_topology_messaging_segment_roll_and_idempotent_dedup() {
    var uid: u8[>..] = []; kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = []; format(tmp, "/tmp/kmq-app-test-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    let corr = kboot_ddd::correlation_new("test", "root", "msg");
    let no_enc = crypto_kmq::EncryptionConfig { enabled: false, .. };

    // Create stream + topic with 2 partitions and tiny 500-byte segment_max_bytes to test segment roll!
    var st = stream_ctx::StreamAggregate { .. };
    assert(!kboot_ddd::is_err(topology_service::cmd_create_stream(db, "orders", "{}", 1000, corr, st)));
    let sid = stream_ctx::id_named("orders");
    var top = stream_ctx::TopicAggregate { .. };
    assert(!kboot_ddd::is_err(topology_service::cmd_create_topic(db, tmp[..], sid, "events", 2,
        stream_ctx::COMP_NONE, 1, 0, 0, 500, "{}", 1000, corr, top)));
    let tid = stream_ctx::id_named("events");

    // Send 3 batches to partition 0 with idempotent producer (pid=42, epoch=1, seq=0,1,2)
    let part0 = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: 0, .. };
    for seq in 3 {
        var ml = message_ctx::MessageList { .. };
        var pl: u8[>..] = []; format(pl, "event-payload-seq-", seq);
        message_ctx::msg_list_push(ml, 0, 2000 + (seq as u64) * 100, 2000, 0, (seq + 1) as u64, 0, pl[..], "");
        var sr = messaging_service::SendResult { .. };
        assert(!kboot_ddd::is_err(messaging_service::cmd_send_messages(db, tmp[..], no_enc, sid, tid, part0,
            42, 1, seq as! u32, message_ctx::BATCH_FLAG_PRODUCER, ml, true, 2000 + (seq as u64) * 100, corr, sr)));
        assert(sr.partition_id == 0 && sr.base_offset == (seq as u64) && sr.count == 1 && !sr.deduplicated);
    }

    // Retry seq=2 -> idempotently deduplicated without creating offset 3!
    var dup_ml = message_ctx::MessageList { .. };
    message_ctx::msg_list_push(dup_ml, 0, 2200, 2200, 0, 3, 0, "event-payload-seq-2", "");
    var dup_sr = messaging_service::SendResult { .. };
    assert(!kboot_ddd::is_err(messaging_service::cmd_send_messages(db, tmp[..], no_enc, sid, tid, part0,
        42, 1, 2, message_ctx::BATCH_FLAG_PRODUCER, dup_ml, true, 2300, corr, dup_sr)));
    assert(dup_sr.deduplicated && dup_sr.base_offset == 2);

    // Zombie epoch=0 -> MUST reject!
    assert(kboot_ddd::is_err(messaging_service::cmd_send_messages(db, tmp[..], no_enc, sid, tid, part0,
        42, 0, 0, message_ctx::BATCH_FLAG_PRODUCER, dup_ml, true, 2400, corr, dup_sr)));

    // Verify segment rolled (3 batches > 500B each -> 3 segments: 2 sealed + 1 active)!
    var parts: stream_ctx::PartitionEntity[>..] = [];
    assert(!kboot_ddd::is_err(topology_service::qry_list_partitions(db, st.stream_id, top.topic_id, parts)));
    assert(parts.len == 2 && parts[0].segments_count == 3 && parts[0].current_offset == 2 && parts[0].messages_count == 3);

    // Poll with Next + auto_commit -> reads 0..1 then reads 2 then reads 0
    let c1 = message_ctx::ConsumerRef { kind: message_ctx::CONSUMER_INDIVIDUAL, id: stream_ctx::id_numeric(99) };
    let strat_next = message_ctx::PollingStrategy { kind: message_ctx::POLL_NEXT, value: 0 };
    var pr = messaging_service::PollResult { .. };
    var out = message_ctx::MessageList { .. };
    // A rejected commit must not report success or advance the cursor.
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER reject_offset BEFORE INSERT ON kmq_consumer_offsets BEGIN SELECT RAISE(ABORT,'offset'); END")));
    assert(kboot_ddd::is_err(messaging_service::cmd_store_consumer_offset(db, c1, 0, 0, sid, tid, true, 0, 1, 2900)));
    assert(kboot_ddd::is_err(messaging_service::qry_poll_messages(db, tmp[..], no_enc, c1, 0, 0, sid, tid, true, 0, strat_next, 2, true, 2900, pr, out)));
    assert(out.metas.len == 0 && pr.count == 0);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER reject_offset")));
    assert(!kboot_ddd::is_err(messaging_service::qry_poll_messages(db, tmp[..], no_enc, c1, 0, 0, sid, tid, true, 0, strat_next, 2, true, 3000, pr, out)));
    assert(out.metas.len == 2 && out.metas[0].offset == 0 && out.metas[1].offset == 1);

    assert(!kboot_ddd::is_err(messaging_service::qry_poll_messages(db, tmp[..], no_enc, c1, 0, 0, sid, tid, true, 0, strat_next, 2, true, 3100, pr, out)));
    assert(out.metas.len == 1 && out.metas[0].offset == 2 && message_ctx::msg_payload(out, 0) == "event-payload-seq-2");

    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER reject_delete BEFORE DELETE ON kmq_consumer_offsets BEGIN SELECT RAISE(ABORT,'delete'); END")));
    assert(kboot_ddd::is_err(messaging_service::cmd_delete_consumer_offset(db, c1, 0, sid, tid, true, 0)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER reject_delete")));
    var found = false;
    var offset = consumer_group_ctx::ConsumerOffsetInfo { .. };
    assert(!kboot_ddd::is_err(messaging_service::qry_get_consumer_offset(db, c1, 0, sid, tid, true, 0, found, offset)));
    assert(found && offset.stored_offset == 2);

    // A trigger failure in a retention pass must preserve both sealed logs,
    // their index rows and the exact partition accounting.
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "UPDATE kmq_topics SET message_expiry_us=1")));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER reject_retire BEFORE DELETE ON kmq_segments WHEN OLD.start_offset=1 BEGIN SELECT RAISE(ABORT,'retire'); END")));
    assert(topology_service::cmd_sweep_retention(db, tmp[..], 4000) == -1);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER reject_retire")));
    for i in 3 {
        var lp: u8[>..] = []; var ip: u8[>..] = [];
        segment_store::segment_paths(tmp[..], st.stream_id, top.topic_id, 0, i as u64, lp, ip);
        assert(stat_size(lp[..], false) > 0 && stat_size(ip[..], false) == 24);
    }
    parts.clear();
    assert(!kboot_ddd::is_err(topology_service::qry_list_partitions(db, st.stream_id, top.topic_id, parts)));
    assert(parts[0].segments_count == 3 && parts[0].messages_count == 3);
    // A stale cleanup record must never unlink an active path.
    assert(segment_gc::schedule(db, st.stream_id, top.topic_id, 0, 2));
    assert(!segment_gc::drain(db, tmp[..]));
    var active_log: u8[>..] = []; var active_idx: u8[>..] = [];
    segment_store::segment_paths(tmp[..], st.stream_id, top.topic_id, 0, 2, active_log, active_idx);
    assert(stat_size(active_log[..], false) > 0 && stat_size(active_idx[..], false) == 24);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DELETE FROM kmq_pending_deletions")));

    // Delete 10 segments -> MUST delete ONLY the 2 sealed segments and keep active segment intact!
    assert(!kboot_ddd::is_err(topology_service::cmd_delete_segments(db, tmp[..], sid, tid, 0, 10, 4000, corr)));
    parts.clear();
    assert(!kboot_ddd::is_err(topology_service::qry_list_partitions(db, st.stream_id, top.topic_id, parts)));
    assert(parts[0].segments_count == 1);
    assert(topology_service::cmd_sweep_retention(db, tmp[..], 5000) == 0);
    assert(stat_size(active_log[..], false) > 0 && stat_size(active_idx[..], false) == 24);

    // Stats check
    var stats = system_service::SystemStats { .. };
    assert(system_service::qry_stats(db, 1000, 5000, stats));
    assert(stats.streams_count == 1 && stats.topics_count == 1 && stats.partitions_count == 2);
}

fn test_consumer_group_cooperative_rebalance_and_fencing_service() {
    var uid: u8[>..] = []; kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = []; format(tmp, "/tmp/kmq-cg-test-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    let corr = kboot_ddd::correlation_new("test", "root", "cg");
    let no_enc = crypto_kmq::EncryptionConfig { enabled: false, .. };
    var st = stream_ctx::StreamAggregate { .. };
    assert(!kboot_ddd::is_err(topology_service::cmd_create_stream(db, "s1", "{}", 1000, corr, st)));
    let sid = stream_ctx::id_numeric(1);
    var top = stream_ctx::TopicAggregate { .. };
    assert(!kboot_ddd::is_err(topology_service::cmd_create_topic(db, tmp[..], sid, "t1", 4, 1, 1, 0, 0, 0, "{}", 1000, corr, top)));
    let tid = stream_ctx::id_numeric(1);

    var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
    assert(!kboot_ddd::is_err(consumer_group_service::cmd_create_cg(db, sid, tid, "grp1", 1000, corr, cg)));
    let gid = stream_ctx::id_named("grp1");

    // Client 10 joins -> owns all 4 partitions at gen=2
    assert(!kboot_ddd::is_err(consumer_group_service::cmd_join_cg(db, sid, tid, gid, 10, 100, 1100, corr)));
    var g1: u32 = 0; var st1: u8 = 0; var a1: u32[>..] = []; var r1: u32[>..] = [];
    assert(!kboot_ddd::is_err(consumer_group_service::cmd_sync_cg(db, sid, tid, gid, 10, g1, st1, a1, r1)));
    assert(g1 == 2 && a1.len == 4 && r1.len == 0);

    // Reject a partial or malformed assignment list before any rewrite.
    assert(!kboot_ddd::is_err(kboot_orm::db_begin(db)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "UPDATE kmq_cg_members SET assigned_csv='0,,2'")));
    assert(kboot_ddd::is_err(consumer_group_service::qry_get_cg(db, sid, tid, gid, cg)));
    assert(!kboot_ddd::is_err(kboot_orm::db_rollback(db)));

    // A partial member rewrite must roll back the new generation.
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER reject_join BEFORE INSERT ON kmq_cg_members WHEN NEW.client_id=20 BEGIN SELECT RAISE(ABORT,'join'); END")));
    assert(kboot_ddd::is_err(consumer_group_service::cmd_join_cg(db, sid, tid, gid, 20, 200, 1200, corr)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER reject_join")));
    assert(!kboot_ddd::is_err(consumer_group_service::qry_get_cg(db, sid, tid, gid, cg)));
    assert(cg.generation == 2 && cg.member_count == 1 && cg.members[0].client_id == 10);

    // Client 20 joins -> gen=3; client 10 has partitions 1 & 3 revoked!
    assert(!kboot_ddd::is_err(consumer_group_service::cmd_join_cg(db, sid, tid, gid, 20, 200, 1200, corr)));
    // Client 10 polling with stale gen=2 -> FENCED!
    let cg_ref = message_ctx::ConsumerRef { kind: message_ctx::CONSUMER_GROUP, id: gid };
    let strat = message_ctx::PollingStrategy { kind: message_ctx::POLL_FIRST, value: 0 };
    var pr = messaging_service::PollResult { .. };
    var out = message_ctx::MessageList { .. };
    let ferr = messaging_service::qry_poll_messages(db, tmp[..], no_enc, cg_ref, 10, g1, sid, tid, true, 0, strat, 5, false, 1300, pr, out);
    assert(kboot_ddd::is_err(ferr) && identity_ctx::domain_err_code(ferr) == identity_ctx::ERR_STALE_CG_GENERATION);

    // Client 10 syncs -> receives gen=3, assigned=[0,2], revoked=[1,3], then polls partition 0 cleanly!
    var g2: u32 = 0; var st2: u8 = 0;
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER ignore_sync BEFORE UPDATE ON kmq_consumer_groups BEGIN SELECT RAISE(IGNORE); END")));
    assert(kboot_ddd::is_err(consumer_group_service::cmd_sync_cg(db, sid, tid, gid, 10, g2, st2, a1, r1)));
    assert(g2 == 0 && a1.len == 0 && r1.len == 0);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER ignore_sync")));
    assert(!kboot_ddd::is_err(consumer_group_service::cmd_sync_cg(db, sid, tid, gid, 10, g2, st2, a1, r1)));
    assert(g2 == 3 && a1.len == 2 && r1.len == 2);
    assert(!kboot_ddd::is_err(messaging_service::qry_poll_messages(db, tmp[..], no_enc, cg_ref, 10, g2, sid, tid, true, 0, strat, 5, false, 1400, pr, out)));

    // Client 20 disconnects -> client 10 automatically regains all 4 partitions!
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER reject_leave BEFORE DELETE ON kmq_cg_members BEGIN SELECT RAISE(ABORT,'leave'); END")));
    assert(!system_service::cmd_disconnect_client(db, 20, 1500));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER reject_leave")));
    assert(!kboot_ddd::is_err(consumer_group_service::qry_get_cg(db, sid, tid, gid, cg)));
    assert(cg.member_count == 2 && cg.generation == 3);
    assert(system_service::cmd_disconnect_client(db, 20, 1500));
    assert(!kboot_ddd::is_err(consumer_group_service::cmd_sync_cg(db, sid, tid, gid, 10, g2, st2, a1, r1)));
    assert(g2 == 4 && a1.len == 4);
    for _ in 2 {
        assert(!kboot_ddd::is_err(kboot_orm::db_begin(db)));
        assert(system_service::expire_sessions(db));
        assert(!kboot_ddd::is_err(kboot_orm::db_commit(db)));
        assert(!kboot_ddd::is_err(consumer_group_service::qry_get_cg(db, sid, tid, gid, cg)));
        assert(cg.member_count == 0 && cg.generation == 5 && !cg.rebalancing);
    }
}

fn test_vsr_quorum_vote_persistence_and_cg_lag_metrics() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    var tmp: u8[>..] = [];
    format(tmp, "/tmp/kmq-ent-app-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);

    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    assert(!kboot_ddd::is_err(oerr));
    defer kboot_orm::db_close(db);
    assert(!kboot_ddd::is_err(schema::migrate_all(db)));

    let corr = kboot_ddd::correlation_new("test", "root", "ent-app");
    var s = stream_ctx::StreamAggregate { .. };
    assert(!kboot_ddd::is_err(topology_service::cmd_create_stream(db, "ent-stream", "{}", 1000, corr, s)));
    let sid = stream_ctx::id_numeric(s.stream_id);
    var t = stream_ctx::TopicAggregate { .. };
    assert(!kboot_ddd::is_err(topology_service::cmd_create_topic(db, tmp[..], sid, "ent-topic", 1, stream_ctx::COMP_NONE, 1, 0, 0, 1048576, "{}", 1000, corr, t)));
    let tid = stream_ctx::id_numeric(t.topic_id);

    // Produce 5 messages (offsets 0..4) and commit consumer offset at 1 -> lag MUST equal 3!
    let no_enc = crypto_kmq::EncryptionConfig { enabled: false, .. };
    var ml = message_ctx::MessageList { .. };
    for i in 5 { message_ctx::msg_list_push(ml, 0, 2000 + (i as u64), 2000, 0, (i + 1) as u64, 0, "lag-msg", ""); }
    let part = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: 0, .. };
    var sr = messaging_service::SendResult { .. };
    assert(!kboot_ddd::is_err(messaging_service::cmd_send_messages(db, tmp[..], no_enc, sid, tid, part, 0, 0, 0, 0, ml, true, 2000, corr, sr)));
    let cref = message_ctx::ConsumerRef { kind: message_ctx::CONSUMER_INDIVIDUAL, id: stream_ctx::id_numeric(1) };
    assert(!kboot_ddd::is_err(messaging_service::cmd_store_consumer_offset(db, cref, 0, 0, sid, tid, true, 0, 1, 2100)));

    var stats = system_service::SystemStats { .. };
    assert(system_service::qry_stats(db, 1000, 3000, stats));
    assert(stats.cg_lag_total == 3 && stats.cg_lag_max == 3);
    var prom: u8[>..] = [];
    system_service::format_prometheus_metrics(stats, prom);
    assert(find(prom[..], "kmq_consumer_group_lag_total 3\n") >= 0);
    assert(find(prom[..], "kmq_hot_cache_hits_total ") >= 0);
    assert(find(prom[..], "kmq_fsync_total ") >= 0);

    // VSR quorum view-change voting persistence: local_log_len == 5
    var lv: u32 = 0;
    assert(!system_service::cmd_vote_view(db, 1, 2, 4, 3000, lv)); // stale log (4 < 5) REJECTED!
    assert(system_service::cmd_vote_view(db, 1, 2, 5, 3000, lv));  // up-to-date candidate 2 GRANTED!
    assert(!system_service::cmd_vote_view(db, 1, 3, 6, 3000, lv)); // conflicting candidate 3 in same view 1 REJECTED!
    assert(system_service::cmd_vote_view(db, 2, 3, 6, 3000, lv));  // higher view 2 GRANTED!
}

fn test_vote_and_view_change_failures_are_atomic_across_reopens() {
    var uid: u8[>..] = [];
    kboot_ddd::uuid_v4(uid);
    let tmp = str("/tmp/kmq-vote-", uid[..]);
    assert(segment_store::mkdir_p(tmp[..]));
    defer segment_store::rm_rf(tmp[..]);
    let path = str(tmp[..], "/meta.db");
    var view: u32 = 0;
    {
        var db, err = kboot_orm::db_open_sqlite(path[..]);
        assert(!kboot_ddd::is_err(err));
        defer kboot_orm::db_close(db);
        assert(!kboot_ddd::is_err(schema::migrate_all(db)));
        assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
            "CREATE TRIGGER reject_vote BEFORE UPDATE OF voted_view ON kmq_meta_state BEGIN SELECT RAISE(ABORT,'vote'); END")));
        assert(!system_service::cmd_vote_view(db, 1, 2, 0, 1000, view));
        assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER reject_vote")));
        assert(system_service::cmd_vote_view(db, 1, 3, 0, 1000, view));
    }
    var db, err = kboot_orm::db_open_sqlite(path[..]);
    assert(!kboot_ddd::is_err(err));
    defer kboot_orm::db_close(db);
    assert(!system_service::cmd_vote_view(db, 1, 2, 0, 1001, view));
    assert(kboot_ddd::is_err(system_service::cmd_promote_local_node(db, 2, 1001, view)));
    assert(!kboot_ddd::is_err(system_service::cmd_sync_view(db, 1, 2)));
    assert(kboot_ddd::is_err(system_service::cmd_sync_view(db, 1, 3)));
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db,
        "CREATE TRIGGER reject_change BEFORE INSERT ON kmq_meta_changes BEGIN SELECT RAISE(ABORT,'publish'); END")));
    assert(kboot_ddd::is_err(system_service::cmd_promote_local_node(db, 3, 1002, view)));
    var state = cluster_ctx::VsrMetadataState { .. };
    assert(system_service::qry_local_vsr_state(db, state));
    assert(state.view == 1 && state.primary_node_id == 2 && state.op == 0);
    var ops: cluster_ctx::ClusterOperationEntity[>..] = [];
    system_service::qry_list_cluster_ops(db, ops);
    assert(ops.len == 0);
    assert(!kboot_ddd::is_err(kboot_orm::db_exec(db, "DROP TRIGGER reject_change")));
    assert(!kboot_ddd::is_err(system_service::cmd_promote_local_node(db, 3, 1003, view)));
    assert(view == 2 && system_service::qry_local_vsr_state(db, state));
    assert(state.view == 2 && state.primary_node_id == 3 && state.op == 1);
    system_service::qry_list_cluster_ops(db, ops);
    assert(ops.len == 1);
}
