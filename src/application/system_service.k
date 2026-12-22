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
import src.infrastructure.metadata_store;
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

@kboot_ddd::QueryHandlerSync("cluster.get_stats")
fn qry_stats(db: const kboot_orm::Db&, start_time_us: u64, now_us: u64, out: SystemStats&) -> bool {
    if !hot_engine::flush_all(db) { return false; }
    // Keep metadata, partition totals and consumer lag in one SQLite read
    // snapshot. A failed read must never be published as zero queue depth.
    using var result = kboot_orm::db_stmt_using(db, """
        WITH totals AS (
            SELECT COUNT(*) AS parts, COALESCE(SUM(messages_count), 0) AS msgs,
                   COALESCE(SUM(size_bytes), 0) AS bytes
            FROM kmq_partitions
        ), lags AS (
            SELECT CASE WHEN p.has_messages = 1 AND p.current_offset > c.stored_offset
                        THEN p.current_offset - c.stored_offset ELSE 0 END AS lag
            FROM kmq_consumer_offsets c JOIN kmq_partitions p
              USING (stream_id, topic_id, partition_id)
        )
        SELECT (SELECT COUNT(*) FROM kmq_streams), (SELECT COUNT(*) FROM kmq_topics),
               totals.parts, (SELECT COUNT(*) FROM kmq_segments), totals.msgs, totals.bytes,
               (SELECT COUNT(*) FROM kmq_clients WHERE evicted = 0),
               (SELECT COUNT(*) FROM kmq_consumer_groups), m.view, m.op,
               delays.total_lag, delays.max_lag
        FROM kmq_meta_state m CROSS JOIN totals CROSS JOIN
            (SELECT COALESCE(SUM(lag), 0) AS total_lag, COALESCE(MAX(lag), 0) AS max_lag FROM lags) delays
        WHERE m.id = 1
        """);
    let st = result.stmt;
    if st == 0 || kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    var rt = hot_engine::RuntimeMetrics { .. };
    hot_engine::read_runtime_metrics(rt);
    out = SystemStats {
        process_id: 1,
        start_time_us: start_time_us,
        run_time_us: if now_us >= start_time_us { now_us - start_time_us } else { 0 },
        streams_count: kboot_orm::sqlite_col_int(st, 0) as! u32,
        topics_count: kboot_orm::sqlite_col_int(st, 1) as! u32,
        partitions_count: kboot_orm::sqlite_col_int(st, 2) as! u32,
        segments_count: kboot_orm::sqlite_col_int(st, 3) as! u32,
        messages_count: kboot_orm::sqlite_col_int(st, 4) as! u64,
        messages_size_bytes: kboot_orm::sqlite_col_int(st, 5) as! u64,
        clients_count: kboot_orm::sqlite_col_int(st, 6) as! u32,
        consumer_groups_count: kboot_orm::sqlite_col_int(st, 7) as! u32,
        view: kboot_orm::sqlite_col_int(st, 8) as! u32,
        op: kboot_orm::sqlite_col_int(st, 9) as! u64,
        cg_lag_total: kboot_orm::sqlite_col_int(st, 10) as! u64,
        cg_lag_max: kboot_orm::sqlite_col_int(st, 11) as! u64,
        runtime: rt,
    };
    return true;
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

    var cid: u32 = 0;
    {
        using var state = kboot_orm::db_stmt_using(db, """
            SELECT next_client_id FROM kmq_meta_state
            WHERE id=1 AND next_client_id BETWEEN 1 AND 4294967295
            """);
        if state.stmt == 0 || kboot_orm::sqlite_step(state.stmt) != kboot_orm::SQLITE_ROW {
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "client allocator unavailable");
        }
        cid = kboot_orm::sqlite_col_int(state.stmt, 0) as! u32;
    }
    let key: i64[1] = [cid];
    if !metadata_store::update_one(db,
        "UPDATE kmq_meta_state SET next_client_id=next_client_id+1 WHERE id=1 AND next_client_id=?", key[..]) {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed allocating client id");
    }

    let op, eop = schema::next_meta_op(db, "session.registered", cid, address, now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }

    var cu_hex: u8[>..] = [];
    format(cu_hex, client_hi, ":", client_lo);

    {
        using var row = kboot_orm::db_stmt_using(db, """
            INSERT INTO kmq_clients (client_id, client_u128_hex, session_id, user_id, authenticated,
                                     evicted, last_request, transport, address, created_at_us)
            VALUES (?, ?, ?, ?, 1, 0, 0, ?, ?, ?)
            """);
        let st = row.stmt;
        if st == 0 ||
           kboot_orm::sqlite_bind_int(st, 1, cid) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_text(st, 2, cu_hex[..]) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(st, 3, op as! i64) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(st, 4, user_id) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(st, 5, transport) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_text(st, 6, address) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(st, 7, now_us as! i64) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_DONE ||
           kboot_orm::sqlite_changes(db.handle) != 1 {
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed registering session");
        }
    }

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

// Sessions and group assignments are bound to live transport connections.
// Invalidate them in the startup transaction, keeping committed offsets.
fn expire_sessions(db: const kboot_orm::Db&) -> bool {
    var affected: i64 = 0;
    {
        using var rows = kboot_orm::db_stmt_using(db, """
            SELECT COUNT(*) FROM (
                SELECT DISTINCT stream_id, topic_id, group_id FROM kmq_cg_members)
            """);
        if rows.stmt == 0 || kboot_orm::sqlite_step(rows.stmt) != kboot_orm::SQLITE_ROW { return false; }
        affected = kboot_orm::sqlite_col_int(rows.stmt, 0);
    }
    var args: i64[>..] = [];
    if affected > 0 && metadata_store::execute_count(db, """
        UPDATE kmq_consumer_groups SET generation=generation+1, rebalancing=0
        WHERE generation<4294967295 AND EXISTS (
            SELECT 1 FROM kmq_cg_members m
            WHERE m.stream_id=kmq_consumer_groups.stream_id AND m.topic_id=kmq_consumer_groups.topic_id
              AND m.group_id=kmq_consumer_groups.group_id)
        """, args[..]) != affected {
        return false;
    }
    return metadata_store::delete_matching(db, "kmq_cg_members", args[..]) &&
           metadata_store::delete_matching(db, "kmq_clients", args[..]);
}

fn evict_session(db: const kboot_orm::Db&, client_id: u32) -> bool {
    let key: i64[1] = [client_id];
    return metadata_store::update_one(db,
        "UPDATE kmq_clients SET authenticated=0, evicted=1 WHERE client_id=?", key[..]);
}

fn finish_session(db: const kboot_orm::Db&, client_id: u32, now_us: u64, logout: bool) -> bool {
    if client_id == 0 { return !logout; }
    // Rebalancing reads partition totals. Finish outstanding checkpoints
    // before a nested group transaction can roll them back.
    var joined = false;
    {
        using var check = kboot_orm::db_stmt_using(db, "SELECT 1 FROM kmq_cg_members WHERE client_id=? LIMIT 1");
        if check.stmt == 0 ||
           kboot_orm::sqlite_bind_int(check.stmt, 1, client_id) != kboot_orm::SQLITE_OK { return false; }
        let rc = kboot_orm::sqlite_step(check.stmt);
        if rc != kboot_orm::SQLITE_DONE && rc != kboot_orm::SQLITE_ROW { return false; }
        joined = rc == kboot_orm::SQLITE_ROW;
    }
    if joined && !hot_engine::flush_all(db) { return false; }
    if kboot_ddd::is_err(kboot_orm::db_begin(db)) { return false; }
    var committed = false;
    defer if !committed { let _ = kboot_orm::db_rollback(db); };
    let key: i64[1] = [client_id];
    if logout {
        if !evict_session(db, client_id) { return false; }
    } else if !metadata_store::delete_matching(db, "kmq_clients WHERE client_id=?", key[..]) {
        return false;
    }
    if joined && !consumer_group_service::cmd_remove_client_from_all_cgs(db, client_id, now_us) {
        return false;
    }
    if kboot_ddd::is_err(kboot_orm::db_commit(db)) { return false; }
    committed = true;
    return true;
}

@kboot_ddd::CommandHandlerSync("cluster.logout_client_session")
fn cmd_logout_session(db: const kboot_orm::Db&, client_id: u32, now_us: u64) -> bool {
    return finish_session(db, client_id, now_us, true);
}

@kboot_ddd::CommandHandlerSync("cluster.disconnect_client")
fn cmd_disconnect_client(db: const kboot_orm::Db&, client_id: u32, now_us: u64) -> bool {
    if finish_session(db, client_id, now_us, false) { return true; }
    // The socket is already closed. Persist an eviction so the cleaner
    // can retry. Restart discards all stale sessions even after I/O errors.
    if !evict_session(db, client_id) {
        write_stderr("kmq: session cleanup unavailable, retry on broker restart\n");
    }
    return false;
}

fn retry_evicted_sessions(db: const kboot_orm::Db&, now_us: u64) -> bool {
    var clients: u32[>..] = [];
    {
        using var rows = kboot_orm::db_stmt_using(db,
            "SELECT client_id FROM kmq_clients WHERE evicted=1 ORDER BY client_id LIMIT 256");
        if rows.stmt == 0 { return false; }
        while true {
            let rc = kboot_orm::sqlite_step(rows.stmt);
            if rc == kboot_orm::SQLITE_DONE { break; }
            if rc != kboot_orm::SQLITE_ROW { return false; }
            clients.push(kboot_orm::sqlite_col_int(rows.stmt, 0) as! u32);
        }
    }
    var complete = true;
    for id in clients {
        if !finish_session(db, id, now_us, false) { complete = false; }
    }
    return complete;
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

fn save_cluster_node(db: const kboot_orm::Db&, node_id: u32, name: const u8[:], ip: const u8[:],
                     tcp_port: u16, http_port: u16, ws_port: u16, primary_id: u32) -> bool {
    using var node = kboot_orm::db_stmt_using(db, """
        INSERT INTO kmq_cluster_nodes (node_id, name, ip, tcp_port, quic_port, http_port, ws_port, role, status)
        VALUES (?, ?, ?, ?, 8080, ?, ?, ?, 0)
        ON CONFLICT(node_id) DO UPDATE SET name=excluded.name, ip=excluded.ip, tcp_port=excluded.tcp_port,
            http_port=excluded.http_port, ws_port=excluded.ws_port, role=excluded.role, status=excluded.status
        """);
    let st = node.stmt;
    let role = if node_id == primary_id { cluster_ctx::NODE_ROLE_LEADER } else { cluster_ctx::NODE_ROLE_FOLLOWER };
    return st != 0 &&
        kboot_orm::sqlite_bind_int(st, 1, node_id) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_text(st, 2, name) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_text(st, 3, ip) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_int(st, 4, tcp_port) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_int(st, 5, http_port) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_int(st, 6, ws_port) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_int(st, 7, role) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_DONE && kboot_orm::sqlite_changes(db.handle) == 1;
}

// The configured role seeds a new cluster only. A restart must preserve
// the elected primary even if the launch arguments name a different role.
fn ensure_cluster_topology(db: const kboot_orm::Db&, cfg: cluster_ctx::ClusterRuntimeConfig&,
                           ip: const u8[:], tcp_port: u16, http_port: u16, ws_port: u16) -> bool {
    if kboot_ddd::is_err(kboot_orm::db_begin(db)) { return false; }
    var committed = false;
    defer if !committed { let _ = kboot_orm::db_rollback(db); };
    var state = cluster_ctx::VsrMetadataState { .. };
    if !qry_local_vsr_state(db, state) { return false; }
    var primary = state.primary_node_id;
    if state.view == 0 {
        using var nodes = kboot_orm::db_stmt_using(db, "SELECT 1 FROM kmq_cluster_nodes LIMIT 1");
        if nodes.stmt == 0 { return false; }
        let rc = kboot_orm::sqlite_step(nodes.stmt);
        if rc == kboot_orm::SQLITE_DONE {
            primary = cfg.node_id;
            if cfg.role == cluster_ctx::NODE_ROLE_FOLLOWER {
                primary = if cfg.node_id == 1 { 2 } else { 1 };
                if cfg.peer_count > 0 {
                    primary = cfg.peers[0].node_id;
                    for i in cfg.peer_count {
                        if cfg.peers[i].node_id < primary { primary = cfg.peers[i].node_id; }
                    }
                }
            }
            let args: i64[1] = [primary];
            if !metadata_store::update_one(db, "UPDATE kmq_meta_state SET primary_node_id=? WHERE id=1 AND view=0", args[..]) {
                return false;
            }
        } else if rc != kboot_orm::SQLITE_ROW { return false; }
    }
    if primary == 0 || primary > 127 ||
       !save_cluster_node(db, cfg.node_id, cfg.node_name[..], ip, tcp_port, http_port, ws_port, primary) {
        return false;
    }
    for i in cfg.peer_count {
        let p = cfg.peers[i];
        let pname = str("kmq-node-", p.node_id);
        if !save_cluster_node(db, p.node_id, pname[..], p.host[..], p.tcp_port, 0, 0, primary) { return false; }
    }
    if kboot_ddd::is_err(kboot_orm::db_commit(db)) { return false; }
    committed = true;
    cfg.role = if primary == cfg.node_id { cluster_ctx::NODE_ROLE_LEADER } else { cluster_ctx::NODE_ROLE_FOLLOWER };
    return true;
}

@kboot_ddd::QueryHandlerSync("cluster.get_vsr_metadata_state")
fn qry_local_vsr_state(db: const kboot_orm::Db&, out: cluster_ctx::VsrMetadataState&) -> bool {
    out = cluster_ctx::VsrMetadataState { .. };
    let st, err = kboot_orm::db_prepare(db, "SELECT view, op, commit_op, primary_node_id FROM kmq_meta_state WHERE id = 1");
    if kboot_ddd::is_err(err) { return false; }
    let found = kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW;
    if found {
        out.view = kboot_orm::sqlite_col_int(st, 0) as! u32;
        out.op = kboot_orm::sqlite_col_int(st, 1) as! u64;
        out.commit = kboot_orm::sqlite_col_int(st, 2) as! u64;
        out.primary_node_id = kboot_orm::sqlite_col_int(st, 3) as! u32;
    }
    kboot_orm::sqlite_finalize(st);
    return found;
}

// Compare the observed view while updating the node roles under the same
// writer transaction. A node may learn that another candidate won a quorum
// without changing its recorded vote. It may not elect itself against its vote.
fn apply_view(db: const kboot_orm::Db&, observed: u32, target: u32, leader: u32, promote: bool) -> kboot_ddd::DomainError {
    if leader == 0 || leader > 127 || target <= observed {
        return identity_ctx::err_iggy(identity_ctx::ERR_METADATA_HISTORY_CHANGED, "invalid leader or stale view");
    }
    let args: i64[4] = [target, leader, observed, if promote { 1 } else { 0 }];
    if !metadata_store::update_one(db, """
        UPDATE kmq_meta_state SET view=?1, primary_node_id=?2
        WHERE id=1 AND view=?3 AND voted_view<=?1 AND (?4=0 OR voted_view<?1 OR voted_for IN (0,?2))
        """, args[..]) {
        return identity_ctx::err_iggy(identity_ctx::ERR_METADATA_HISTORY_CHANGED, "view changed or vote conflicts");
    }
    using var roles = kboot_orm::db_stmt_using(db,
        "UPDATE kmq_cluster_nodes SET role = CASE WHEN node_id = ? THEN 0 ELSE 1 END");
    if roles.stmt == 0 || kboot_orm::sqlite_bind_int(roles.stmt, 1, leader) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_step(roles.stmt) != kboot_orm::SQLITE_DONE {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed updating cluster roles");
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("cluster.sync_leader_view")
fn cmd_sync_view(db: const kboot_orm::Db&, incoming_view: u32, primary_node_id: u32) -> kboot_ddd::DomainError {
    var st = cluster_ctx::VsrMetadataState { .. };
    if !qry_local_vsr_state(db, st) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed reading cluster view");
    }
    let verr = cluster_ctx::can_accept_leader_view(st.view, incoming_view);
    if kboot_ddd::is_err(verr) { return verr; }
    if incoming_view == st.view {
        if st.primary_node_id != primary_node_id {
            return identity_ctx::err_iggy(identity_ctx::ERR_METADATA_HISTORY_CHANGED, "conflicting leader in current view");
        }
        return kboot_ddd::ok_err();
    }
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committed = false;
    defer if !committed { let _ = kboot_orm::db_rollback(db); };
    let change = apply_view(db, st.view, incoming_view, primary_node_id, false);
    if kboot_ddd::is_err(change) { return change; }
    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) { return ec; }
    committed = true;
    hot_engine::invalidate_meta_cache();
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("cluster.promote_local_node")
fn cmd_promote_local_node(db: const kboot_orm::Db&, local_node_id: u32, now_us: u64,
                          new_view_out: u32&) -> kboot_ddd::DomainError {
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committed = false;
    defer if !committed { let _ = kboot_orm::db_rollback(db); };
    var st = cluster_ctx::VsrMetadataState { .. };
    if !qry_local_vsr_state(db, st) || st.view == 0xffffffff {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "cluster view unavailable or exhausted");
    }
    let target_view: u32 = st.view + 1;
    let change = apply_view(db, st.view, target_view, local_node_id, true);
    if kboot_ddd::is_err(change) { return change; }
    let req_id = str("promote-v", target_view, "-n", local_node_id);
    let detail = str("promoted node ", local_node_id, " to primary at view ", target_view);
    using var op = kboot_orm::db_stmt_using(db,
        "INSERT INTO kmq_cluster_ops (request_id, action, state, detail, created_at_us) VALUES (?, 'promote', 'completed', ?, ?)");
    if op.stmt == 0 ||
       kboot_orm::sqlite_bind_text(op.stmt, 1, req_id[..]) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_bind_text(op.stmt, 2, detail[..]) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_bind_int(op.stmt, 3, now_us as! i64) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_step(op.stmt) != kboot_orm::SQLITE_DONE ||
       kboot_orm::sqlite_changes(db.handle) != 1 {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed recording view change");
    }
    let _, event_err = schema::next_meta_op(db, "cluster.promoted", local_node_id, detail[..], now_us);
    if kboot_ddd::is_err(event_err) { return event_err; }
    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) { return ec; }
    committed = true;
    hot_engine::invalidate_meta_cache();
    new_view_out = target_view;
    return kboot_ddd::ok_err();
}

fn qry_total_committed_messages(db: const kboot_orm::Db&) -> u64, bool {
    if !hot_engine::flush_all(db) { return 0, false; }
    return read_committed_messages(db);
}

fn read_committed_messages(db: const kboot_orm::Db&) -> u64, bool {
    using var total = kboot_orm::db_stmt_using(db, "SELECT COALESCE(SUM(messages_count), 0) FROM kmq_partitions");
    if total.stmt == 0 || kboot_orm::sqlite_step(total.stmt) != kboot_orm::SQLITE_ROW { return 0, false; }
    let count = kboot_orm::sqlite_col_int(total.stmt, 0);
    if count < 0 { return 0, false; }
    return count as u64, true;
}

// Persistent VSR View-Change quorum vote handler: guarantees monotonic voted_view,
// at most one candidate per view per node, and log-completeness fencing.
// Anchored in VsrQuorumViewChangeAndFencing.tla (`QuorumIntersectionPreventsSplitBrain`, `ElectedLeaderHasCommittedLog`, `VoteMonotonicPerNode`).
@kboot_ddd::CommandHandlerSync("cluster.vote_view_change")
fn cmd_vote_view(db: const kboot_orm::Db&, candidate_view: u32, candidate_id: u32,
                 candidate_log_len: u64, now_us: u64, local_view_out: u32&) -> bool {
    local_view_out = 0;
    if !hot_engine::flush_all(db) || kboot_ddd::is_err(kboot_orm::db_begin(db)) { return false; }
    var committed = false;
    defer if !committed { let _ = kboot_orm::db_rollback(db); };
    let local_log_len, complete = read_committed_messages(db);
    if !complete { return false; }

    var voted_view: u32 = 0; var voted_for: u32 = 0;
    {
        using var row = kboot_orm::db_stmt_using(db, "SELECT view, voted_view, voted_for FROM kmq_meta_state WHERE id=1");
        if row.stmt == 0 || kboot_orm::sqlite_step(row.stmt) != kboot_orm::SQLITE_ROW { return false; }
        local_view_out = kboot_orm::sqlite_col_int(row.stmt, 0) as! u32;
        voted_view = kboot_orm::sqlite_col_int(row.stmt, 1) as! u32;
        voted_for = kboot_orm::sqlite_col_int(row.stmt, 2) as! u32;
    }
    if candidate_id > 127 || !cluster_ctx::can_grant_view_vote(local_view_out, voted_view, voted_for,
            local_log_len, candidate_view, candidate_id, candidate_log_len) { return false; }
    let args: i64[5] = [candidate_view, candidate_id, local_view_out, voted_view, voted_for];
    if !metadata_store::update_one(db,
        "UPDATE kmq_meta_state SET voted_view=?, voted_for=? WHERE id=1 AND view=? AND voted_view=? AND voted_for=?", args[..]) {
        return false;
    }
    if kboot_ddd::is_err(kboot_orm::db_commit(db)) { return false; }
    committed = true;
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

// Both the segment and the derived partition head belong to one SQLite
// transaction. A missing row or failed statement must abort reconciliation.
fn save_recovered_head(db: const kboot_orm::Db&, seg: const stream_ctx::SegmentMeta&) -> bool {
    let args: i64[7] = [
        seg.size_bytes as i64, seg.messages_count as i64, seg.end_offset as i64,
        seg.stream_id, seg.topic_id, seg.partition_id, seg.start_offset as i64,
    ];
    return metadata_store::update_one(db,
        "UPDATE kmq_segments SET size_bytes=?, messages_count=?, end_offset=? WHERE stream_id=? AND topic_id=? AND partition_id=? AND start_offset=?", args[..]) &&
        metadata_store::update_one(db, """
        UPDATE kmq_partitions
           SET (size_bytes, messages_count, current_offset, has_messages) =
               (SELECT SUM(size_bytes), SUM(messages_count),
                       COALESCE(MAX(CASE WHEN messages_count > 0 THEN end_offset END), 0),
                       SUM(messages_count) > 0
                FROM kmq_segments WHERE stream_id=?1 AND topic_id=?2 AND partition_id=?3)
         WHERE stream_id=?1 AND topic_id=?2 AND partition_id=?3
        """, args[3..6]);
}

// Startup is log-first. Never lower an acknowledged checkpoint or accept
// clients after storage validation or transaction failure.
@kboot_ddd::CommandHandlerSync("cluster.recover_all_segments")
fn cmd_recover_all_segments(db: const kboot_orm::Db&, data_dir: const u8[:],
                            enc: const crypto_kmq::EncryptionConfig&) -> i64 {
    if kboot_ddd::is_err(kboot_orm::db_begin(db)) { return -1; }
    var committed = false;
    defer if !committed { let _ = kboot_orm::db_rollback(db); };
    var repaired: i64 = 0;
    var segments: stream_ctx::SegmentMeta[>..] = [];
    {
        using var rows = kboot_orm::db_stmt_using(db,
            "SELECT stream_id, topic_id, partition_id, start_offset, size_bytes, messages_count, end_offset FROM kmq_segments WHERE sealed = 0");
        let st = rows.stmt;
        if st == 0 { return -1; }
        while true {
            let rc = kboot_orm::sqlite_step(st);
            if rc == kboot_orm::SQLITE_DONE { break; }
            if rc != kboot_orm::SQLITE_ROW { return -1; }
            segments.push(stream_ctx::SegmentMeta {
                stream_id: kboot_orm::sqlite_col_int(st, 0) as! u32,
                topic_id: kboot_orm::sqlite_col_int(st, 1) as! u32,
                partition_id: kboot_orm::sqlite_col_int(st, 2) as! u32,
                start_offset: kboot_orm::sqlite_col_int(st, 3) as! u64,
                end_offset: kboot_orm::sqlite_col_int(st, 6) as! u64,
                size_bytes: kboot_orm::sqlite_col_int(st, 4) as! u64,
                messages_count: kboot_orm::sqlite_col_int(st, 5) as! u64,
                ..
            });
        }
    }
    for seg in segments {
        var vb: u64 = 0; var vm: u64 = 0; var lo: u64 = 0; var tr = false;
        var producers: message_ctx::BatchHeader[>..] = [];
        let err = segment_store::reconcile_segment(data_dir, seg.stream_id, seg.topic_id, seg.partition_id,
            seg.start_offset, enc, seg.size_bytes, seg.messages_count, false, 0, vb, vm, lo, tr, producers);
        if kboot_ddd::is_err(err) { return -1; }
        for record in producers {
            if !metadata_store::record_producer(db, seg.stream_id, seg.topic_id, seg.partition_id, record) { return -1; }
        }
        if tr { repaired += 1; }
        if tr || vb != seg.size_bytes || vm != seg.messages_count || lo != seg.end_offset {
            var head = seg;
            head.size_bytes = vb; head.messages_count = vm; head.end_offset = lo;
            if !save_recovered_head(db, head) { return -1; }
        }
    }
    if kboot_ddd::is_err(kboot_orm::db_commit(db)) { return -1; }
    committed = true;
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
                    if !hot_engine::flush_partition(db, remote_sids[si], rtid, pid) { return -1; }
                    let qseg, qerr = kboot_orm::db_prepare(db,
                        "SELECT start_offset FROM kmq_segments WHERE stream_id = ? AND topic_id = ? AND partition_id = ? ORDER BY start_offset ASC");
                    if kboot_ddd::is_err(qerr) { return -1; }
                    let _ = kboot_orm::sqlite_bind_int(qseg, 1, remote_sids[si]);
                    let _ = kboot_orm::sqlite_bind_int(qseg, 2, rtid);
                    let _ = kboot_orm::sqlite_bind_int(qseg, 3, pid);
                    var s_offs: u64[>..] = [];
                    var rc = kboot_orm::sqlite_step(qseg);
                    while rc == kboot_orm::SQLITE_ROW {
                        s_offs.push(kboot_orm::sqlite_col_int(qseg, 0) as! u64);
                        rc = kboot_orm::sqlite_step(qseg);
                    }
                    kboot_orm::sqlite_finalize(qseg);
                    if rc != kboot_orm::SQLITE_DONE || s_offs.len == 0 { return -1; }
                    var tot_m: u64 = 0; var max_eo: u64 = 0;
                    if kboot_ddd::is_err(kboot_orm::db_begin(db)) { return -1; }
                    var committed = false;
                    defer if !committed { let _ = kboot_orm::db_rollback(db); };
                    for s_i in s_offs.len {
                        var vb: u64 = 0; var vm: u64 = 0; var lo: u64 = 0;
                        let terr = segment_store::truncate_segment_to_max_msgs(data_dir, remote_sids[si], rtid, pid,
                            s_offs[s_i], r_msgs, enc, vb, vm, lo);
                        if kboot_ddd::is_err(terr) { return -1; }
                        let head = stream_ctx::SegmentMeta {
                            stream_id: remote_sids[si], topic_id: rtid, partition_id: pid,
                            start_offset: s_offs[s_i], end_offset: lo, size_bytes: vb, messages_count: vm,
                            ..
                        };
                        if !save_recovered_head(db, head) { return -1; }
                        tot_m += vm;
                        if vm > 0 && lo >= max_eo { max_eo = lo; }
                    }
                    if kboot_ddd::is_err(kboot_orm::db_commit(db)) { return -1; }
                    committed = true;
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
