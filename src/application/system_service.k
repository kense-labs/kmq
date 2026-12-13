// Application Layer: System Stats, Prometheus Metrics, Client Sessions,
// Cluster Metadata/Operations, Metadata Change Log & Startup Crash Recovery.

namespace system_service;

import std;
import os;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import src.domain.identity_ctx;
import src.domain.cluster_ctx;
import src.infrastructure.crypto_kmq;
import src.infrastructure.schema;
import src.infrastructure.segment_store;
import src.application.consumer_group_service;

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

@kboot_ddd::QueryHandler("GetStats")
fn qry_stats(db: const kboot_orm::Db&, start_time_us: u64, now_us: u64, out: SystemStats&) {
    var view: u32 = 0; var op: u64 = 0; var cm: u64 = 0;
    schema::read_meta_view_op(db, view, op, cm);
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
}

// ---------------------------------------------------------------------------
// Client Session Management (VSR Register / Bind / Logout / Disconnect)
// ---------------------------------------------------------------------------

@kboot_ddd::CommandHandler("RegisterClientSession")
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

@kboot_ddd::CommandHandler("LogoutClientSession")
fn cmd_logout_session(db: const kboot_orm::Db&, client_id: u32, now_us: u64) {
    let st, err = kboot_orm::db_prepare(db, "UPDATE kmq_clients SET authenticated = 0, evicted = 1 WHERE client_id = ?");
    if !kboot_ddd::is_err(err) {
        let _ = kboot_orm::sqlite_bind_int(st, 1, client_id);
        let _ = kboot_orm::sqlite_step(st);
        kboot_orm::sqlite_finalize(st);
    }
    consumer_group_service::cmd_remove_client_from_all_cgs(db, client_id, now_us);
}

@kboot_ddd::CommandHandler("DisconnectClient")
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

@kboot_ddd::QueryHandler("GetClient")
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

@kboot_ddd::QueryHandler("ListClients")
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

@kboot_ddd::QueryHandler("GetVsrMetadataState")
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
@kboot_ddd::CommandHandler("SyncLeaderView")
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
    }
    return kboot_ddd::ok_err();
}

// View-change failover promotion: advances VSR view monotonically and promotes local node to Primary.
// Anchored in MultiNodeVsrReplicationAndFailover.tla (`MonotonicClusterView`, `QuorumWriteSurvivesFailover`).
@kboot_ddd::CommandHandler("PromoteLocalNode")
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
    new_view_out = st.view;
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("ListClusterOperations")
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

@kboot_ddd::QueryHandler("GetClusterIdentity")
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

@kboot_ddd::QueryHandler("ListClusterNodes")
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

@kboot_ddd::QueryHandler("ListMetadataChanges")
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
// and reconciles SQLite segment/partition metadata cleanly.
@kboot_ddd::CommandHandler("RecoverAllSegments")
fn cmd_recover_all_segments(db: const kboot_orm::Db&, data_dir: const u8[:],
                            enc: const crypto_kmq::EncryptionConfig&) -> i64 {
    var repaired: i64 = 0;
    let st, err = kboot_orm::db_prepare(db,
        "SELECT stream_id, topic_id, partition_id, start_offset FROM kmq_segments WHERE sealed = 0");
    if kboot_ddd::is_err(err) { return 0; }
    var sids: u32[>..] = []; var tids: u32[>..] = []; var pids: u32[>..] = []; var offs: u64[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        sids.push(kboot_orm::sqlite_col_int(st, 0) as! u32);
        tids.push(kboot_orm::sqlite_col_int(st, 1) as! u32);
        pids.push(kboot_orm::sqlite_col_int(st, 2) as! u32);
        offs.push(kboot_orm::sqlite_col_int(st, 3) as! u64);
    }
    kboot_orm::sqlite_finalize(st);

    for i in sids.len {
        var vb: u64 = 0; var vm: u64 = 0; var lo: u64 = 0; var tr = false;
        let rerr = segment_store::recover_segment_tail(data_dir, sids[i], tids[i], pids[i], offs[i], enc, vb, vm, lo, tr);
        if !kboot_ddd::is_err(rerr) && tr {
            repaired += 1;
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
        }
    }
    return repaired;
}
