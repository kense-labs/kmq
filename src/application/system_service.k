// Application Layer: System Stats, Prometheus Metrics, Client Sessions,
// Cluster Metadata/Operations, Metadata Change Log & Startup Crash Recovery.

namespace system_service;

import std;
import os;
import binary;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.message_ctx;
import src.domain.cluster_ctx;
import src.domain.wire_ctx;
import src.infrastructure.crypto_kmq;
import src.infrastructure.schema;
import src.infrastructure.segment_store;
import src.infrastructure.hot_engine;
import src.infrastructure.vsr_replicator;
import src.application.topology_service;
import src.application.consumer_group_service;
import src.application.messaging_service;

fn col_str(stmt: u64, col: i32, out: u8[>..]&) {
    out.clear();
    kboot_orm::stmt_text(stmt, col, out);
}

struct SystemStats {
    process_id: u32 = 1,
    start_time_us: u64 = 0,
    run_time_us: u64 = 0,
    streams_count: u32 = 0,
    topics_count: u32 = 0,
    partitions_count: u32 = 0,
    segments_count: u32 = 0,
    messages_count: u64 = 0,
    messages_size_bytes: u64 = 0,
    clients_count: u32 = 0,
    consumer_groups_count: u32 = 0,
    view: u32 = 0,
    op: u64 = 0,
    cg_lag_total: u64 = 0,
    cg_lag_max: u64 = 0,
    runtime: hot_engine::RuntimeMetrics = hot_engine::RuntimeMetrics { .. },
}

fn count_table(db: const kboot_orm::Db&, sql: const u8[:]) -> u64 {
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return 0; }
    var v: u64 = 0;
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        v = kboot_orm::sqlite_col_int(st, 0) as! u64;
    }
    kboot_orm::sqlite_finalize(st);
    return v;
}

@kboot_ddd::QueryHandlerSync("cluster.get_stats")
fn qry_stats(db: const kboot_orm::Db&, start_time_us: u64, now_us: u64, out: SystemStats&) {
    hot_engine::flush_all(db);
    var view: u32 = 0; var op: u64 = 0; var cm: u64 = 0;
    schema::read_meta_view_op(db, view, op, cm);
    var rt = hot_engine::RuntimeMetrics { .. };
    hot_engine::read_runtime_metrics(rt);
    var lag_tot: u64 = 0; var lag_max: u64 = 0;
    let qlag, lerr = kboot_orm::db_prepare(db,
        "SELECT COALESCE(SUM(CASE WHEN p.has_messages = 1 AND p.current_offset > c.stored_offset THEN p.current_offset - c.stored_offset ELSE 0 END), 0), COALESCE(MAX(CASE WHEN p.has_messages = 1 AND p.current_offset > c.stored_offset THEN p.current_offset - c.stored_offset ELSE 0 END), 0) FROM kmq_consumer_offsets c JOIN kmq_partitions p ON c.stream_id = p.stream_id AND c.topic_id = p.topic_id AND c.partition_id = p.partition_id");
    if !kboot_ddd::is_err(lerr) {
        if kboot_orm::sqlite_step(qlag) == kboot_orm::SQLITE_ROW {
            lag_tot = kboot_orm::sqlite_col_int(qlag, 0) as! u64;
            lag_max = kboot_orm::sqlite_col_int(qlag, 1) as! u64;
        }
        kboot_orm::sqlite_finalize(qlag);
    }
    out = SystemStats {
        process_id: 1,
        start_time_us: start_time_us,
        run_time_us: if now_us >= start_time_us { now_us - start_time_us } else { 0 },
        streams_count: count_table(db, "SELECT COUNT(*) FROM kmq_streams") as! u32,
        topics_count: count_table(db, "SELECT COUNT(*) FROM kmq_topics") as! u32,
        partitions_count: count_table(db, "SELECT COUNT(*) FROM kmq_partitions") as! u32,
        segments_count: count_table(db, "SELECT COUNT(*) FROM kmq_segments") as! u32,
        messages_count: count_table(db, "SELECT COALESCE(SUM(messages_count), 0) FROM kmq_partitions"),
        messages_size_bytes: count_table(db, "SELECT COALESCE(SUM(size_bytes), 0) FROM kmq_partitions"),
        clients_count: count_table(db, "SELECT COUNT(*) FROM kmq_clients WHERE evicted = 0") as! u32,
        consumer_groups_count: count_table(db, "SELECT COUNT(*) FROM kmq_consumer_groups") as! u32,
        view: view,
        op: op,
        cg_lag_total: lag_tot,
        cg_lag_max: lag_max,
        runtime: rt,
    };
}

fn format_prometheus_metrics(s: const SystemStats&, out: u8[>..]&) {
    out.clear();
    format(out, "# HELP kmq_streams_total Number of streams\n# TYPE kmq_streams_total gauge\nkmq_streams_total ", s.streams_count, "\n");
    format(out, "# HELP kmq_topics_total Number of topics\n# TYPE kmq_topics_total gauge\nkmq_topics_total ", s.topics_count, "\n");
    format(out, "# HELP kmq_partitions_total Number of partitions\n# TYPE kmq_partitions_total gauge\nkmq_partitions_total ", s.partitions_count, "\n");
    format(out, "# HELP kmq_segments_total Number of segments\n# TYPE kmq_segments_total gauge\nkmq_segments_total ", s.segments_count, "\n");
    format(out, "# HELP kmq_messages_total Total stored messages\n# TYPE kmq_messages_total gauge\nkmq_messages_total ", s.messages_count, "\n");
    format(out, "# HELP kmq_messages_bytes_total Total stored message bytes\n# TYPE kmq_messages_bytes_total gauge\nkmq_messages_bytes_total ", s.messages_size_bytes, "\n");
    format(out, "# HELP kmq_clients_active Active connected clients\n# TYPE kmq_clients_active gauge\nkmq_clients_active ", s.clients_count, "\n");
    format(out, "# HELP kmq_consumer_groups_total Number of consumer groups\n# TYPE kmq_consumer_groups_total gauge\nkmq_consumer_groups_total ", s.consumer_groups_count, "\n");
    format(out, "# HELP kmq_vsr_metadata_op Current VSR committed metadata op\n# TYPE kmq_vsr_metadata_op counter\nkmq_vsr_metadata_op ", s.op, "\n");
    format(out, "# HELP kmq_vsr_view Current VSR cluster view\n# TYPE kmq_vsr_view gauge\nkmq_vsr_view ", s.view, "\n");
    format(out, "# HELP kmq_consumer_group_lag_total Total unconsumed message lag across stored consumer offsets\n# TYPE kmq_consumer_group_lag_total gauge\nkmq_consumer_group_lag_total ", s.cg_lag_total, "\n");
    format(out, "# HELP kmq_consumer_group_lag_max Maximum per-partition consumer lag\n# TYPE kmq_consumer_group_lag_max gauge\nkmq_consumer_group_lag_max ", s.cg_lag_max, "\n");
    format(out, "# HELP kmq_requests_total Total dispatched API requests\n# TYPE kmq_requests_total counter\nkmq_requests_total ", s.runtime.requests_total, "\n");
    format(out, "# HELP kmq_produce_messages_total Total produced messages\n# TYPE kmq_produce_messages_total counter\nkmq_produce_messages_total ", s.runtime.produce_msgs_total, "\n");
    format(out, "# HELP kmq_produce_bytes_total Total produced canonical bytes\n# TYPE kmq_produce_bytes_total counter\nkmq_produce_bytes_total ", s.runtime.produce_bytes_total, "\n");
    format(out, "# HELP kmq_poll_messages_total Total polled messages\n# TYPE kmq_poll_messages_total counter\nkmq_poll_messages_total ", s.runtime.poll_msgs_total, "\n");
    format(out, "# HELP kmq_hot_cache_hits_total Hot write-through slab read hits\n# TYPE kmq_hot_cache_hits_total counter\nkmq_hot_cache_hits_total ", s.runtime.hot_hits_total, "\n");
    format(out, "# HELP kmq_hot_cache_misses_total Cold streaming segment read fallbacks\n# TYPE kmq_hot_cache_misses_total counter\nkmq_hot_cache_misses_total ", s.runtime.hot_misses_total, "\n");
    format(out, "# HELP kmq_fsync_total Total OS fsync durability flushes\n# TYPE kmq_fsync_total counter\nkmq_fsync_total ", s.runtime.fsyncs_total, "\n");
    format(out, "# HELP kmq_rate_limited_total Total requests rejected by rate limiter\n# TYPE kmq_rate_limited_total counter\nkmq_rate_limited_total ", s.runtime.rate_limited_total, "\n");
    format(out, "# HELP kmq_active_connections Current active client connections\n# TYPE kmq_active_connections gauge\nkmq_active_connections ", s.runtime.active_conns, "\n");
}

// ---------------------------------------------------------------------------
// Client Session Management (VSR Register / Bind / Logout / Disconnect)
// ---------------------------------------------------------------------------

@kboot_ddd::CommandHandlerSync("cluster.register_client_session")
fn cmd_register_session(db: const kboot_orm::Db&, user_id: u32, transport: u8,
                        address: const u8[:], client_lo: u64, client_hi: u64,
                        now_us: u64, out: cluster_ctx::ClientSessionEntity&) -> kboot_ddd::DomainError {
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let id_st, _ = kboot_orm::db_prepare(db, "SELECT next_client_id FROM kmq_meta_state WHERE id = 1");
    var cid: u32 = 1;
    if kboot_orm::sqlite_step(id_st) == kboot_orm::SQLITE_ROW {
        cid = kboot_orm::sqlite_col_int(id_st, 0) as! u32;
    }
    kboot_orm::sqlite_finalize(id_st);
    let _ = kboot_orm::db_exec(db, "UPDATE kmq_meta_state SET next_client_id = next_client_id + 1 WHERE id = 1");

    let op, eop = schema::next_meta_op(db, "session.registered", cid, address, now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }

    var cu_hex: u8[>..] = [];
    format(cu_hex, client_hi, ":", client_lo);

    let st, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kmq_clients (client_id, client_u128_hex, session_id, user_id, authenticated, evicted, last_request, transport, address, created_at_us) VALUES (?, ?, ?, ?, 1, 0, 0, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, cid);
    let _ = kboot_orm::sqlite_bind_text(st, 2, cu_hex[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 3, op as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 4, user_id);
    let _ = kboot_orm::sqlite_bind_int(st, 5, transport);
    let _ = kboot_orm::sqlite_bind_text(st, 6, address);
    let _ = kboot_orm::sqlite_bind_int(st, 7, now_us as! i64);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);

    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }

    out = cluster_ctx::ClientSessionEntity {
        client_id: cid,
        client_u128_lo: client_lo,
        client_u128_hi: client_hi,
        session_id: op,
        user_id: user_id,
        authenticated: true,
        evicted: false,
        last_request: 0,
        transport: transport,
        address: kboot_ddd::clip(address, 63),
        created_at_us: now_us,
    };
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("cluster.logout_client_session")
fn cmd_logout_session(db: const kboot_orm::Db&, client_id: u32, now_us: u64) {
    let st, err = kboot_orm::db_prepare(db, "UPDATE kmq_clients SET authenticated = 0, evicted = 1 WHERE client_id = ?");
    if !kboot_ddd::is_err(err) {
        let _ = kboot_orm::sqlite_bind_int(st, 1, client_id);
        let _ = kboot_orm::sqlite_step(st);
        kboot_orm::sqlite_finalize(st);
    }
    consumer_group_service::cmd_remove_client_from_all_cgs(db, client_id, now_us);
}

@kboot_ddd::CommandHandlerSync("cluster.disconnect_client")
fn cmd_disconnect_client(db: const kboot_orm::Db&, client_id: u32, now_us: u64) {
    if client_id == 0 { return; }
    let st, err = kboot_orm::db_prepare(db, "DELETE FROM kmq_clients WHERE client_id = ?");
    if !kboot_ddd::is_err(err) {
        let _ = kboot_orm::sqlite_bind_int(st, 1, client_id);
        let _ = kboot_orm::sqlite_step(st);
        kboot_orm::sqlite_finalize(st);
    }
    consumer_group_service::cmd_remove_client_from_all_cgs(db, client_id, now_us);
}

@kboot_ddd::QueryHandlerSync("cluster.get_client")
fn qry_get_client(db: const kboot_orm::Db&, client_id: u32,
                  out: cluster_ctx::ClientSessionEntity&) -> bool, kboot_ddd::DomainError {
    let st, err = kboot_orm::db_prepare(db,
        "SELECT client_id, session_id, user_id, authenticated, evicted, last_request, transport, address, created_at_us FROM kmq_clients WHERE client_id = ?");
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, client_id);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        return false, kboot_ddd::ok_err();
    }
    var addr: u8[>..] = []; col_str(st, 7, addr);
    out = cluster_ctx::ClientSessionEntity {
        client_id: kboot_orm::sqlite_col_int(st, 0) as! u32,
        session_id: kboot_orm::sqlite_col_int(st, 1) as! u64,
        user_id: kboot_orm::sqlite_col_int(st, 2) as! u32,
        authenticated: kboot_orm::sqlite_col_int(st, 3) != 0,
        evicted: kboot_orm::sqlite_col_int(st, 4) != 0,
        last_request: kboot_orm::sqlite_col_int(st, 5) as! u64,
        transport: kboot_orm::sqlite_col_int(st, 6) as! u8,
        address: kboot_ddd::clip(addr[..], 63),
        created_at_us: kboot_orm::sqlite_col_int(st, 8) as! u64,
        ..
    };
    kboot_orm::sqlite_finalize(st);
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("cluster.list_clients")
fn qry_list_clients(db: const kboot_orm::Db&, out: cluster_ctx::ClientSessionEntity[>..]&) -> kboot_ddd::DomainError {
    let st, err = kboot_orm::db_prepare(db,
        "SELECT client_id, session_id, user_id, authenticated, evicted, last_request, transport, address, created_at_us FROM kmq_clients WHERE evicted = 0 ORDER BY client_id ASC");
    if kboot_ddd::is_err(err) { return err; }
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        var addr: u8[>..] = []; col_str(st, 7, addr);
        out.push(cluster_ctx::ClientSessionEntity {
            client_id: kboot_orm::sqlite_col_int(st, 0) as! u32,
            session_id: kboot_orm::sqlite_col_int(st, 1) as! u64,
            user_id: kboot_orm::sqlite_col_int(st, 2) as! u32,
            authenticated: kboot_orm::sqlite_col_int(st, 3) != 0,
            evicted: kboot_orm::sqlite_col_int(st, 4) != 0,
            last_request: kboot_orm::sqlite_col_int(st, 5) as! u64,
            transport: kboot_orm::sqlite_col_int(st, 6) as! u8,
            address: kboot_ddd::clip(addr[..], 63),
            created_at_us: kboot_orm::sqlite_col_int(st, 8) as! u64,
            ..
        });
    }
    kboot_orm::sqlite_finalize(st);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Cluster Identity, Nodes, Operations & Metadata Change Feed
// ---------------------------------------------------------------------------

fn ensure_local_cluster_node(db: const kboot_orm::Db&, name: const u8[:], ip: const u8[:],
                             tcp_port: u16, http_port: u16, ws_port: u16) {
    let st, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kmq_cluster_nodes (node_id, name, ip, tcp_port, quic_port, http_port, ws_port, role, status) VALUES (1, ?, ?, ?, 8080, ?, ?, 0, 0)");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, name);
    let _ = kboot_orm::sqlite_bind_text(st, 2, ip);
    let _ = kboot_orm::sqlite_bind_int(st, 3, tcp_port);
    let _ = kboot_orm::sqlite_bind_int(st, 4, http_port);
    let _ = kboot_orm::sqlite_bind_int(st, 5, ws_port);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
}

fn ensure_cluster_topology(db: const kboot_orm::Db&, cfg: const cluster_ctx::ClusterRuntimeConfig&,
                           ip: const u8[:], tcp_port: u16, http_port: u16, ws_port: u16) {
    let st, err = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kmq_cluster_nodes (node_id, name, ip, tcp_port, quic_port, http_port, ws_port, role, status) VALUES (?, ?, ?, ?, 8080, ?, ?, ?, 0)");
    if !kboot_ddd::is_err(err) {
        let _ = kboot_orm::sqlite_bind_int(st, 1, cfg.node_id);
        let _ = kboot_orm::sqlite_bind_text(st, 2, cfg.node_name[..]);
        let _ = kboot_orm::sqlite_bind_text(st, 3, ip);
        let _ = kboot_orm::sqlite_bind_int(st, 4, tcp_port);
        let _ = kboot_orm::sqlite_bind_int(st, 5, http_port);
        let _ = kboot_orm::sqlite_bind_int(st, 6, ws_port);
        let _ = kboot_orm::sqlite_bind_int(st, 7, cfg.role);
        let _ = kboot_orm::sqlite_step(st);
        kboot_orm::sqlite_finalize(st);
    }
    for i in cfg.peer_count {
        let p = cfg.peers[i];
        var pname: u8[>..] = [];
        format(pname, "kmq-node-", p.node_id);
        let prole: u8 = if cfg.role == cluster_ctx::NODE_ROLE_LEADER {
            cluster_ctx::NODE_ROLE_FOLLOWER
        } else if p.node_id == 1 {
            cluster_ctx::NODE_ROLE_LEADER
        } else {
            cluster_ctx::NODE_ROLE_FOLLOWER
        };
        let ps, pe = kboot_orm::db_prepare(db,
            "INSERT OR IGNORE INTO kmq_cluster_nodes (node_id, name, ip, tcp_port, quic_port, http_port, ws_port, role, status) VALUES (?, ?, ?, ?, 8080, 0, 0, ?, 0)");
        if !kboot_ddd::is_err(pe) {
            let _ = kboot_orm::sqlite_bind_int(ps, 1, p.node_id);
            let _ = kboot_orm::sqlite_bind_text(ps, 2, pname[..]);
            let _ = kboot_orm::sqlite_bind_text(ps, 3, p.host[..]);
            let _ = kboot_orm::sqlite_bind_int(ps, 4, p.tcp_port);
            let _ = kboot_orm::sqlite_bind_int(ps, 5, prole);
            let _ = kboot_orm::sqlite_step(ps);
            kboot_orm::sqlite_finalize(ps);
        }
    }
}

@kboot_ddd::QueryHandlerSync("cluster.get_vsr_metadata_state")
fn qry_local_vsr_state(db: const kboot_orm::Db&, out: cluster_ctx::VsrMetadataState&) {
    out = cluster_ctx::VsrMetadataState { .. };
    let st, err = kboot_orm::db_prepare(db, "SELECT view, op, commit_op, primary_node_id FROM kmq_meta_state WHERE id = 1");
    if kboot_ddd::is_err(err) { return; }
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        out.view = kboot_orm::sqlite_col_int(st, 0) as! u32;
        out.op = kboot_orm::sqlite_col_int(st, 1) as! u64;
        out.commit = kboot_orm::sqlite_col_int(st, 2) as! u64;
        out.primary_node_id = kboot_orm::sqlite_col_int(st, 3) as! u32;
    }
    kboot_orm::sqlite_finalize(st);
}

// Sync follower's view when receiving an authenticated frame from a leader in a newer view.
// Anchored in MultiNodeVsrReplicationAndFailover.tla (`MonotonicClusterView`).
@kboot_ddd::CommandHandlerSync("cluster.sync_leader_view")
fn cmd_sync_view(db: const kboot_orm::Db&, incoming_view: u32, primary_node_id: u32) -> kboot_ddd::DomainError {
    var st = cluster_ctx::VsrMetadataState { .. };
    qry_local_vsr_state(db, st);
    let verr = cluster_ctx::can_accept_leader_view(st.view, incoming_view);
    if kboot_ddd::is_err(verr) { return verr; }
    if incoming_view > st.view {
        let aerr = cluster_ctx::vsr_advance_view(st, incoming_view, primary_node_id);
        if kboot_ddd::is_err(aerr) { return aerr; }
        let u, err = kboot_orm::db_prepare(db, "UPDATE kmq_meta_state SET view = ?, primary_node_id = ? WHERE id = 1");
        if !kboot_ddd::is_err(err) {
            let _ = kboot_orm::sqlite_bind_int(u, 1, st.view);
            let _ = kboot_orm::sqlite_bind_int(u, 2, st.primary_node_id);
            let _ = kboot_orm::sqlite_step(u);
            kboot_orm::sqlite_finalize(u);
        }
        let u2, e2 = kboot_orm::db_prepare(db,
            "UPDATE kmq_cluster_nodes SET role = CASE WHEN node_id = ? THEN 0 ELSE 1 END");
        if !kboot_ddd::is_err(e2) {
            let _ = kboot_orm::sqlite_bind_int(u2, 1, primary_node_id);
            let _ = kboot_orm::sqlite_step(u2);
            kboot_orm::sqlite_finalize(u2);
        }
        hot_engine::invalidate_meta_cache();
    }
    return kboot_ddd::ok_err();
}

// View-change failover promotion: advances VSR view monotonically and promotes local node to Primary.
// Anchored in MultiNodeVsrReplicationAndFailover.tla (`MonotonicClusterView`, `QuorumWriteSurvivesFailover`).
@kboot_ddd::CommandHandlerSync("cluster.promote_local_node")
fn cmd_promote_local_node(db: const kboot_orm::Db&, local_node_id: u32, now_us: u64,
                          new_view_out: u32&) -> kboot_ddd::DomainError {
    var st = cluster_ctx::VsrMetadataState { .. };
    qry_local_vsr_state(db, st);
    let target_view: u32 = st.view + 1;
    let aerr = cluster_ctx::vsr_advance_view(st, target_view, local_node_id);
    if kboot_ddd::is_err(aerr) { return aerr; }
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let u1, e1 = kboot_orm::db_prepare(db, "UPDATE kmq_meta_state SET view = ?, primary_node_id = ? WHERE id = 1");
    if kboot_ddd::is_err(e1) { let _ = kboot_orm::db_rollback(db); return e1; }
    let _ = kboot_orm::sqlite_bind_int(u1, 1, st.view);
    let _ = kboot_orm::sqlite_bind_int(u1, 2, local_node_id);
    let _ = kboot_orm::sqlite_step(u1);
    kboot_orm::sqlite_finalize(u1);

    let u2, e2 = kboot_orm::db_prepare(db,
        "UPDATE kmq_cluster_nodes SET role = CASE WHEN node_id = ? THEN 0 ELSE 1 END");
    if !kboot_ddd::is_err(e2) {
        let _ = kboot_orm::sqlite_bind_int(u2, 1, local_node_id);
        let _ = kboot_orm::sqlite_step(u2);
        kboot_orm::sqlite_finalize(u2);
    }

    var req_id: u8[>..] = [];
    format(req_id, "promote-v", st.view, "-n", local_node_id);
    var detail: u8[>..] = [];
    format(detail, "promoted node ", local_node_id, " to primary at view ", st.view);
    let ins, e3 = kboot_orm::db_prepare(db,
        "INSERT OR REPLACE INTO kmq_cluster_ops (request_id, action, state, detail, created_at_us) VALUES (?, 'promote', 'completed', ?, ?)");
    if !kboot_ddd::is_err(e3) {
        let _ = kboot_orm::sqlite_bind_text(ins, 1, req_id[..]);
        let _ = kboot_orm::sqlite_bind_text(ins, 2, detail[..]);
        let _ = kboot_orm::sqlite_bind_int(ins, 3, now_us as! i64);
        let _ = kboot_orm::sqlite_step(ins);
        kboot_orm::sqlite_finalize(ins);
    }
    let _ = schema::next_meta_op(db, "cluster.promoted", local_node_id, detail[..], now_us);
    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) { return ec; }
    hot_engine::invalidate_meta_cache();
    new_view_out = st.view;
    return kboot_ddd::ok_err();
}

fn qry_total_committed_messages(db: const kboot_orm::Db&) -> u64 {
    hot_engine::flush_all(db);
    return count_table(db, "SELECT COALESCE(SUM(messages_count), 0) FROM kmq_partitions");
}

// Persistent VSR View-Change quorum vote handler: guarantees monotonic voted_view,
// at most one candidate per view per node, and log-completeness fencing.
// Anchored in VsrQuorumViewChangeAndFencing.tla (`QuorumIntersectionPreventsSplitBrain`, `ElectedLeaderHasCommittedLog`, `VoteMonotonicPerNode`).
@kboot_ddd::CommandHandlerSync("cluster.vote_view_change")
fn cmd_vote_view(db: const kboot_orm::Db&, candidate_view: u32, candidate_id: u32,
                 candidate_log_len: u64, now_us: u64, local_view_out: u32&) -> bool {
    let local_log_len = qry_total_committed_messages(db);
    var local_view: u32 = 0; var voted_view: u32 = 0; var voted_for: u32 = 0;
    let st, err = kboot_orm::db_prepare(db, "SELECT view, voted_view, voted_for FROM kmq_meta_state WHERE id = 1");
    if kboot_ddd::is_err(err) { local_view_out = 0; return false; }
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        local_view = kboot_orm::sqlite_col_int(st, 0) as! u32;
        voted_view = kboot_orm::sqlite_col_int(st, 1) as! u32;
        voted_for = kboot_orm::sqlite_col_int(st, 2) as! u32;
    }
    kboot_orm::sqlite_finalize(st);
    local_view_out = local_view;

    if !cluster_ctx::can_grant_view_vote(local_view, voted_view, voted_for, local_log_len,
                                         candidate_view, candidate_id, candidate_log_len) {
        return false;
    }
    let up, uerr = kboot_orm::db_prepare(db, "UPDATE kmq_meta_state SET voted_view = ?, voted_for = ? WHERE id = 1");
    if kboot_ddd::is_err(uerr) { return false; }
    let _ = kboot_orm::sqlite_bind_int(up, 1, candidate_view);
    let _ = kboot_orm::sqlite_bind_int(up, 2, candidate_id);
    let _ = kboot_orm::sqlite_step(up);
    kboot_orm::sqlite_finalize(up);
    let _ = now_us;
    return true;
}

@kboot_ddd::QueryHandlerSync("cluster.list_cluster_operations")
fn qry_list_cluster_ops(db: const kboot_orm::Db&, out: cluster_ctx::ClusterOperationEntity[>..]&) {
    let st, err = kboot_orm::db_prepare(db,
        "SELECT op_id, request_id, action, state, detail, created_at_us FROM kmq_cluster_ops ORDER BY op_id DESC LIMIT 50");
    if kboot_ddd::is_err(err) { return; }
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        var rid: u8[>..] = []; col_str(st, 1, rid);
        var act: u8[>..] = []; col_str(st, 2, act);
        var sst: u8[>..] = []; col_str(st, 3, sst);
        var det: u8[>..] = []; col_str(st, 4, det);
        out.push(cluster_ctx::ClusterOperationEntity {
            op_id: kboot_orm::sqlite_col_int(st, 0) as! u64,
            request_id: kboot_ddd::clip(rid[..], 63),
            action: kboot_ddd::clip(act[..], 31),
            state: kboot_ddd::clip(sst[..], 31),
            detail: kboot_ddd::clip(det[..], 255),
            created_at_us: kboot_orm::sqlite_col_int(st, 5) as! u64,
        });
    }
    kboot_orm::sqlite_finalize(st);
}

@kboot_ddd::QueryHandlerSync("cluster.get_cluster_identity")
fn qry_cluster_identity(db: const kboot_orm::Db&, out: cluster_ctx::ClusterIdentity&) {
    out = cluster_ctx::ClusterIdentity { .. };
    let st, err = kboot_orm::db_prepare(db, "SELECT cluster_uid_hex, cluster_name FROM kmq_meta_state WHERE id = 1");
    if kboot_ddd::is_err(err) { return; }
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        var uid_hex: u8[>..] = []; col_str(st, 0, uid_hex);
        var cname: u8[>..] = []; col_str(st, 1, cname);
        out.cluster_name = kboot_ddd::clip(cname[..], 127);
        var uid_bin: u8[>..] = [];
        if kboot_auth::hex_decode(uid_hex[..], uid_bin) && uid_bin.len >= 16 {
            for i in 16 { out.cluster_uid[i] = uid_bin[i]; }
        }
    }
    kboot_orm::sqlite_finalize(st);
}

@kboot_ddd::QueryHandlerSync("cluster.list_cluster_nodes")
fn qry_list_cluster_nodes(db: const kboot_orm::Db&, out: cluster_ctx::ClusterNodeEntity[>..]&) {
    let st, err = kboot_orm::db_prepare(db,
        "SELECT node_id, name, ip, tcp_port, quic_port, http_port, ws_port, role, status FROM kmq_cluster_nodes ORDER BY node_id ASC");
    if kboot_ddd::is_err(err) { return; }
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        var nm: u8[>..] = []; col_str(st, 1, nm);
        var ip: u8[>..] = []; col_str(st, 2, ip);
        out.push(cluster_ctx::ClusterNodeEntity {
            node_id: kboot_orm::sqlite_col_int(st, 0) as! u32,
            name: kboot_ddd::clip(nm[..], 127),
            ip: kboot_ddd::clip(ip[..], 63),
            tcp_port: kboot_orm::sqlite_col_int(st, 3) as! u16,
            quic_port: kboot_orm::sqlite_col_int(st, 4) as! u16,
            http_port: kboot_orm::sqlite_col_int(st, 5) as! u16,
            ws_port: kboot_orm::sqlite_col_int(st, 6) as! u16,
            role: kboot_orm::sqlite_col_int(st, 7) as! u8,
            status: kboot_orm::sqlite_col_int(st, 8) as! u8,
        });
    }
    kboot_orm::sqlite_finalize(st);
}

@kboot_ddd::QueryHandlerSync("cluster.list_metadata_changes")
fn qry_metadata_changes(db: const kboot_orm::Db&, after_op: u64, limit: u32,
                        out: cluster_ctx::MetadataChangeRecord[>..]&) {
    let lim = if limit == 0 || limit > 1000 { 100 } else { limit };
    let st, err = kboot_orm::db_prepare(db,
        "SELECT op, timestamp_us, kind, resource_id, summary FROM kmq_meta_changes WHERE op > ? ORDER BY op ASC LIMIT ?");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, after_op as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 2, lim);
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        var k: u8[>..] = []; col_str(st, 2, k);
        var s: u8[>..] = []; col_str(st, 4, s);
        out.push(cluster_ctx::MetadataChangeRecord {
            op: kboot_orm::sqlite_col_int(st, 0) as! u64,
            timestamp_us: kboot_orm::sqlite_col_int(st, 1) as! u64,
            kind: kboot_ddd::clip(k[..], 31),
            resource_id: kboot_orm::sqlite_col_int(st, 3) as! u32,
            summary: kboot_ddd::clip(s[..], 255),
        });
    }
    kboot_orm::sqlite_finalize(st);
}

// Startup crash recovery across all open segments: truncates any partial torn tail writes
// and reconciles SQLite segment & partition metadata directly from verified `.log` truth
// (Log-First Crash Recovery: recovers committed batches written before SQLite checkpoint).
// Anchored in HotCacheCoherencyAndLogRecovery.tla (`CrashLogRecoveryRebuildsMetadata`).
@kboot_ddd::CommandHandlerSync("cluster.recover_all_segments")
fn cmd_recover_all_segments(db: const kboot_orm::Db&, data_dir: const u8[:],
                            enc: const crypto_kmq::EncryptionConfig&) -> i64 {
    var repaired: i64 = 0;
    let st, err = kboot_orm::db_prepare(db,
        "SELECT stream_id, topic_id, partition_id, start_offset, size_bytes, messages_count FROM kmq_segments WHERE sealed = 0");
    if kboot_ddd::is_err(err) { return 0; }
    var sids: u32[>..] = []; var tids: u32[>..] = []; var pids: u32[>..] = [];
    var offs: u64[>..] = []; var dbsz: u64[>..] = []; var dbmc: u64[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        sids.push(kboot_orm::sqlite_col_int(st, 0) as! u32);
        tids.push(kboot_orm::sqlite_col_int(st, 1) as! u32);
        pids.push(kboot_orm::sqlite_col_int(st, 2) as! u32);
        offs.push(kboot_orm::sqlite_col_int(st, 3) as! u64);
        dbsz.push(kboot_orm::sqlite_col_int(st, 4) as! u64);
        dbmc.push(kboot_orm::sqlite_col_int(st, 5) as! u64);
    }
    kboot_orm::sqlite_finalize(st);

    for i in sids.len {
        var vb: u64 = 0; var vm: u64 = 0; var lo: u64 = 0; var tr = false;
        let rerr = segment_store::recover_segment_tail(data_dir, sids[i], tids[i], pids[i], offs[i], enc, vb, vm, lo, tr);
        if !kboot_ddd::is_err(rerr) && (tr || vb != dbsz[i] || vm != dbmc[i]) {
            if tr { repaired += 1; }
            let u1, _ = kboot_orm::db_prepare(db,
                "UPDATE kmq_segments SET size_bytes = ?, messages_count = ?, end_offset = ? WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND start_offset = ?");
            let _ = kboot_orm::sqlite_bind_int(u1, 1, vb as! i64);
            let _ = kboot_orm::sqlite_bind_int(u1, 2, vm as! i64);
            let _ = kboot_orm::sqlite_bind_int(u1, 3, lo as! i64);
            let _ = kboot_orm::sqlite_bind_int(u1, 4, sids[i]);
            let _ = kboot_orm::sqlite_bind_int(u1, 5, tids[i]);
            let _ = kboot_orm::sqlite_bind_int(u1, 6, pids[i]);
            let _ = kboot_orm::sqlite_bind_int(u1, 7, offs[i] as! i64);
            let _ = kboot_orm::sqlite_step(u1);
            kboot_orm::sqlite_finalize(u1);

            // Recompute exact partition totals from all segments so crash before checkpoint loses zero metadata
            let qtot, _ = kboot_orm::db_prepare(db,
                "SELECT COALESCE(SUM(size_bytes), 0), COALESCE(SUM(messages_count), 0), COALESCE(MAX(end_offset), 0) FROM kmq_segments WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
            let _ = kboot_orm::sqlite_bind_int(qtot, 1, sids[i]);
            let _ = kboot_orm::sqlite_bind_int(qtot, 2, tids[i]);
            let _ = kboot_orm::sqlite_bind_int(qtot, 3, pids[i]);
            var tot_b: u64 = 0; var tot_m: u64 = 0; var max_eo: u64 = 0;
            if kboot_orm::sqlite_step(qtot) == kboot_orm::SQLITE_ROW {
                tot_b = kboot_orm::sqlite_col_int(qtot, 0) as! u64;
                tot_m = kboot_orm::sqlite_col_int(qtot, 1) as! u64;
                max_eo = kboot_orm::sqlite_col_int(qtot, 2) as! u64;
            }
            kboot_orm::sqlite_finalize(qtot);

            let u2, _ = kboot_orm::db_prepare(db,
                "UPDATE kmq_partitions SET size_bytes = ?, messages_count = ?, current_offset = ?, has_messages = ? WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
            let _ = kboot_orm::sqlite_bind_int(u2, 1, tot_b as! i64);
            let _ = kboot_orm::sqlite_bind_int(u2, 2, tot_m as! i64);
            let _ = kboot_orm::sqlite_bind_int(u2, 3, max_eo as! i64);
            let _ = kboot_orm::sqlite_bind_int(u2, 4, if tot_m > 0 { 1 } else { 0 });
            let _ = kboot_orm::sqlite_bind_int(u2, 5, sids[i]);
            let _ = kboot_orm::sqlite_bind_int(u2, 6, tids[i]);
            let _ = kboot_orm::sqlite_bind_int(u2, 7, pids[i]);
            let _ = kboot_orm::sqlite_step(u2);
            kboot_orm::sqlite_finalize(u2);
        }
    }
    return repaired;
}

// Catch up missing streams, topics, partitions, and message batches from the active Primary over TCP VSR.
// Anchored in AutoElectionAndNodeCatchUp.tla (`CatchUpPreservesLogPrefix`, `NoDataLossAfterFullRecovery`).
@kboot_ddd::CommandHandlerSync("cluster.catch_up_from_leader")
fn cmd_catchup_from_leader(db: const kboot_orm::Db&, data_dir: const u8[:],
                           enc: const crypto_kmq::EncryptionConfig&,
                           leader_peer: const cluster_ctx::ClusterPeerSpec&,
                           root_user: const u8[:], root_pass: const u8[:],
                           now_us: u64) -> i64 {
    var synced: i64 = 0;
    let corr = kboot_ddd::correlation_new("vsr-catchup", "follower", "sync");

    // 1. Fetch remote streams list (CMD_GET_STREAMS = 201)
    var st_s: u32 = 0; var pay_s: u8[>..] = [];
    if !vsr_replicator::fetch_remote_vsr(leader_peer, root_user, root_pass, wire_ctx::CMD_GET_STREAMS, "", st_s, pay_s) {
        return 0;
    }
    if st_s != identity_ctx::ERR_OK || pay_s.len < 5 { return 0; }

    var rs = binary::reader(pay_s[..]);
    let ncl, o0 = binary::read_u8(rs);
    if !o0 { return 0; }
    if ncl > 0 { let _, _ = binary::read_bytes(rs, ncl); }
    let scnt, o1 = binary::read_u32le(rs);
    if !o1 { return 0; }

    var remote_sids: u32[>..] = [];
    for _ in scnt {
        let rsid, a1 = binary::read_u32le(rs);
        let _, a2 = binary::read_u64le(rs); // created_at
        let _, a3 = binary::read_u32le(rs); // topics_count
        let _, a4 = binary::read_u64le(rs); // size
        let _, a5 = binary::read_u64le(rs); // messages
        let sname, a6 = wire_ctx::read_wire_name(rs);
        if !(a1 && a2 && a3 && a4 && a5 && a6) { break; }
        remote_sids.push(rsid);

        // Ensure stream exists locally
        let sid_id = stream_ctx::id_from_str(sname);
        var local_s = stream_ctx::StreamAggregate { .. };
        if kboot_ddd::is_err(topology_service::qry_get_stream(db, sid_id, local_s)) {
            let _ = topology_service::cmd_create_stream(db, sname, "{}", now_us, corr, local_s);
        }
    }

    // 2. For each stream, sync topics, partitions, and missing messages
    for si in remote_sids.len {
        let sid_id = stream_ctx::id_numeric(remote_sids[si]);
        var tbody: u8[>..] = [];
        wire_ctx::write_wire_identifier(tbody, sid_id);
        var st_t: u32 = 0; var pay_t: u8[>..] = [];
        if !vsr_replicator::fetch_remote_vsr(leader_peer, root_user, root_pass, wire_ctx::CMD_GET_TOPICS, tbody[..], st_t, pay_t) {
            continue;
        }
        if st_t != identity_ctx::ERR_OK || pay_t.len < 5 { continue; }
        var rt = binary::reader(pay_t[..]);
        let tncl, t0 = binary::read_u8(rt);
        if !t0 { continue; }
        if tncl > 0 { let _, _ = binary::read_bytes(rt, tncl); }
        let tcnt, t1 = binary::read_u32le(rt);
        if !t1 { continue; }

        for _ in tcnt {
            let rtid, b1 = binary::read_u32le(rt);
            let _, b2 = binary::read_u64le(rt); // created_at
            let pcnt, b3 = binary::read_u32le(rt);
            let mexp, b4 = binary::read_u64le(rt);
            let comp, b5 = binary::read_u8(rt);
            let mts, b6 = binary::read_u64le(rt);
            let rf, b7 = binary::read_u8(rt);
            let _, b8 = binary::read_u64le(rt); // size
            let _, b9 = binary::read_u64le(rt); // messages
            let tname, b10 = wire_ctx::read_wire_name(rt);
            if !(b1 && b2 && b3 && b4 && b5 && b6 && b7 && b8 && b9 && b10) { break; }

            let tid_id = stream_ctx::id_numeric(rtid);
            var local_t = stream_ctx::TopicAggregate { .. };
            if kboot_ddd::is_err(topology_service::qry_get_topic(db, sid_id, tid_id, local_t)) {
                let _ = topology_service::cmd_create_topic(db, data_dir, sid_id, tname, pcnt, comp, rf, mexp, mts, 0, "{}", now_us, corr, local_t);
            }

            // Fetch remote partitions to detect lagging partitions
            var pbody: u8[>..] = [];
            wire_ctx::write_wire_identifier(pbody, sid_id);
            wire_ctx::write_wire_identifier(pbody, tid_id);
            var st_p: u32 = 0; var pay_p: u8[>..] = [];
            if !vsr_replicator::fetch_remote_vsr(leader_peer, root_user, root_pass, wire_ctx::CMD_GET_PARTITIONS, pbody[..], st_p, pay_p) {
                continue;
            }
            if st_p != identity_ctx::ERR_OK || pay_p.len < 4 { continue; }
            var rp = binary::reader(pay_p[..]);
            let rpcnt, p0 = binary::read_u32le(rp);
            if !p0 { continue; }

            var local_parts: stream_ctx::PartitionEntity[>..] = [];
            let _ = topology_service::qry_list_partitions(db, remote_sids[si], rtid, local_parts);

            for _ in rpcnt {
                let pid, d1 = binary::read_u32le(rp);
                let _, d2 = binary::read_u64le(rp);
                let _, d3 = binary::read_u32le(rp);
                let _, d4 = binary::read_u64le(rp);
                let _, d5 = binary::read_u64le(rp);
                let r_msgs, d6 = binary::read_u64le(rp);
                if !(d1 && d2 && d3 && d4 && d5 && d6) { break; }

                var l_msgs: u64 = 0; var l_cur: u64 = 0;
                for li in local_parts.len {
                    if local_parts[li].partition_id == pid {
                        l_msgs = local_parts[li].messages_count;
                        l_cur = local_parts[li].current_offset;
                    }
                }
                if cluster_ctx::needs_uncommitted_log_truncation(l_msgs, r_msgs) {
                    // Truncate local uncommitted divergent suffix so returning partitioned node matches new leader prefix
                    hot_engine::flush_partition(db, remote_sids[si], rtid, pid);
                    let qseg, _ = kboot_orm::db_prepare(db,
                        "SELECT start_offset FROM kmq_segments WHERE stream_id = ? AND topic_id = ? AND partition_id = ? ORDER BY start_offset ASC");
                    let _ = kboot_orm::sqlite_bind_int(qseg, 1, remote_sids[si]);
                    let _ = kboot_orm::sqlite_bind_int(qseg, 2, rtid);
                    let _ = kboot_orm::sqlite_bind_int(qseg, 3, pid);
                    var s_offs: u64[>..] = [];
                    while kboot_orm::sqlite_step(qseg) == kboot_orm::SQLITE_ROW {
                        s_offs.push(kboot_orm::sqlite_col_int(qseg, 0) as! u64);
                    }
                    kboot_orm::sqlite_finalize(qseg);
                    var tot_b: u64 = 0; var tot_m: u64 = 0; var max_eo: u64 = 0;
                    for s_i in s_offs.len {
                        var vb: u64 = 0; var vm: u64 = 0; var lo: u64 = 0;
                        let _ = segment_store::truncate_segment_to_max_msgs(data_dir, remote_sids[si], rtid, pid,
                            s_offs[s_i], r_msgs, enc, vb, vm, lo);
                        let u1, _ = kboot_orm::db_prepare(db,
                            "UPDATE kmq_segments SET size_bytes = ?, messages_count = ?, end_offset = ? WHERE stream_id = ? AND topic_id = ? AND partition_id = ? AND start_offset = ?");
                        let _ = kboot_orm::sqlite_bind_int(u1, 1, vb as! i64);
                        let _ = kboot_orm::sqlite_bind_int(u1, 2, vm as! i64);
                        let _ = kboot_orm::sqlite_bind_int(u1, 3, lo as! i64);
                        let _ = kboot_orm::sqlite_bind_int(u1, 4, remote_sids[si]);
                        let _ = kboot_orm::sqlite_bind_int(u1, 5, rtid);
                        let _ = kboot_orm::sqlite_bind_int(u1, 6, pid);
                        let _ = kboot_orm::sqlite_bind_int(u1, 7, s_offs[s_i] as! i64);
                        let _ = kboot_orm::sqlite_step(u1);
                        kboot_orm::sqlite_finalize(u1);
                        tot_b += vb; tot_m += vm;
                        if vm > 0 && lo >= max_eo { max_eo = lo; }
                    }
                    let u2, _ = kboot_orm::db_prepare(db,
                        "UPDATE kmq_partitions SET size_bytes = ?, messages_count = ?, current_offset = ?, has_messages = ? WHERE stream_id = ? AND topic_id = ? AND partition_id = ?");
                    let _ = kboot_orm::sqlite_bind_int(u2, 1, tot_b as! i64);
                    let _ = kboot_orm::sqlite_bind_int(u2, 2, tot_m as! i64);
                    let _ = kboot_orm::sqlite_bind_int(u2, 3, max_eo as! i64);
                    let _ = kboot_orm::sqlite_bind_int(u2, 4, if tot_m > 0 { 1 } else { 0 });
                    let _ = kboot_orm::sqlite_bind_int(u2, 5, remote_sids[si]);
                    let _ = kboot_orm::sqlite_bind_int(u2, 6, rtid);
                    let _ = kboot_orm::sqlite_bind_int(u2, 7, pid);
                    let _ = kboot_orm::sqlite_step(u2);
                    kboot_orm::sqlite_finalize(u2);
                    hot_engine::invalidate_partition(remote_sids[si], rtid, pid);
                    l_msgs = tot_m;
                    l_cur = max_eo;
                }
                if r_msgs <= l_msgs { continue; }
                let start_off = cluster_ctx::compute_catchup_offset(l_msgs, l_cur);

                // Fetch missing messages via CMD_FETCH_MESSAGES (109)
                var fbody: u8[>..] = [];
                wire_ctx::write_wire_identifier(fbody, sid_id);
                wire_ctx::write_wire_identifier(fbody, tid_id);
                binary::write_u32le(fbody, pid);
                let fstrat = message_ctx::PollingStrategy { kind: message_ctx::POLL_OFFSET, value: start_off };
                wire_ctx::write_wire_polling_strategy(fbody, fstrat);
                var st_f: u32 = 0; var pay_f: u8[>..] = [];
                if !vsr_replicator::fetch_remote_vsr(leader_peer, root_user, root_pass, wire_ctx::CMD_FETCH_MESSAGES, fbody[..], st_f, pay_f) {
                    continue;
                }
                if st_f != identity_ctx::ERR_OK || pay_f.len <= 48 { continue; }
                // FETCH_MESSAGES response has 48-byte prefix (24B ctx + 8B chain_next + 4B cnt + 12B pad) followed by canonical batch
                var bh = message_ctx::BatchHeader { .. };
                var ml = message_ctx::MessageList { .. };
                if kboot_ddd::is_err(message_ctx::verify_and_decode_batch(pay_f[48..], bh, ml)) { continue; }
                if ml.metas.len == 0 { continue; }
                let part_spec = stream_ctx::Partitioning { kind: stream_ctx::PART_KIND_PARTITION_ID, partition_id: pid, .. };
                var sr = messaging_service::SendResult { .. };
                let serr = messaging_service::cmd_send_messages(db, data_dir, enc, sid_id, tid_id, part_spec,
                    bh.producer_id, bh.epoch, bh.base_sequence, bh.flags, ml, true, now_us, corr, sr);
                if !kboot_ddd::is_err(serr) {
                    synced += sr.count;
                }
            }
        }
    }
    return synced;
}
