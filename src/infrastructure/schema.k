// Infrastructure Layer: SQLite3 WAL Metadata & VSR State Store for KMQ
// Stores VSR op/view/commit log, metadata change feed, users, RBAC permissions, PATs,
// revoked JWTs, streams, topics, partitions, segments, consumer groups, members,
// consumer offsets, idempotent producer epochs, clients, and cluster state.

namespace schema;

import std;
import kboot;
import kboot_ddd;
import kboot_orm;
import src.infrastructure.hot_engine;

// One broker owns one metadata connection and a separate lease on its
// data directory. Nested commands use savepoints until startup commits.
struct BrokerStore {
    connection: kboot_orm::Db = kboot_orm::Db { .. },
    lease: kboot_orm::Db = kboot_orm::Db { .. },
    starting: bool = false,
}

fn close_store(store: BrokerStore&) {
    if store.starting {
        let _ = kboot_orm::db_rollback(store.connection);
        store.starting = false;
    }
    kboot_orm::db_close(store.connection);
    if store.lease.handle != 0 {
        let _ = kboot_orm::db_rollback(store.lease);
        kboot_orm::db_close(store.lease);
    }
}

fn open_store(data_dir: const u8[:], store: BrokerStore&) -> kboot_ddd::DomainError {
    if store.connection.handle != 0 || store.lease.handle != 0 {
        return kboot_ddd::err_infra("store_active", "broker store already open");
    }
    // An immediate transaction on a dedicated file excludes competing
    // writers on other ports and releases automatically on SIGKILL.
    let lock_path = str(data_dir, "/kmq.lock");
    let lease, lock_err = kboot_orm::db_open_sqlite(lock_path[..]);
    if kboot_ddd::is_err(lock_err) {
        return kboot_ddd::err_infra("lock_open_failed", "cannot open data directory lock");
    }
    store.lease = lease;
    var opened = false;
    defer if !opened { close_store(store); };
    if kboot_ddd::is_err(kboot_orm::db_exec(store.lease, "PRAGMA busy_timeout=0")) ||
       kboot_ddd::is_err(kboot_orm::db_begin(store.lease)) {
        return kboot_ddd::err_infra("lock_failed", "cannot acquire exclusive data directory lock");
    }
    let db_path = str(data_dir, "/meta.db");
    let db, open_err = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(open_err) { return open_err; }
    store.connection = db;
    let migration = migrate_all(store.connection);
    if kboot_ddd::is_err(migration) { return migration; }
    let begin_err = kboot_orm::db_begin(store.connection);
    if kboot_ddd::is_err(begin_err) { return begin_err; }
    store.starting = true;
    opened = true;
    return kboot_ddd::ok_err();
}

fn commit_startup(store: BrokerStore&) -> bool {
    if !store.starting || kboot_ddd::is_err(kboot_orm::db_commit(store.connection)) { return false; }
    store.starting = false;
    return true;
}

fn migrate_all(db: const kboot_orm::Db&) -> kboot_ddd::DomainError {
    let e0 = kboot::bootstrap_storage(db);
    if kboot_ddd::is_err(e0) { return e0; }

    let ddl = """
CREATE TABLE IF NOT EXISTS kmq_meta_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    view INTEGER NOT NULL DEFAULT 0,
    op INTEGER NOT NULL DEFAULT 0,
    commit_op INTEGER NOT NULL DEFAULT 0,
    primary_node_id INTEGER NOT NULL DEFAULT 1,
    voted_view INTEGER NOT NULL DEFAULT 0,
    voted_for INTEGER NOT NULL DEFAULT 0,
    next_user_id INTEGER NOT NULL DEFAULT 1,
    next_stream_id INTEGER NOT NULL DEFAULT 1,
    next_client_id INTEGER NOT NULL DEFAULT 1,
    next_cluster_op_id INTEGER NOT NULL DEFAULT 1,
    cluster_uid_hex TEXT NOT NULL DEFAULT '0102030405060708090a0b0c0d0e0f10',
    cluster_name TEXT NOT NULL DEFAULT 'kmq-cluster'
);
INSERT OR IGNORE INTO kmq_meta_state (id) VALUES (1);

CREATE TABLE IF NOT EXISTS kmq_meta_changes (
    op INTEGER PRIMARY KEY,
    timestamp_us INTEGER NOT NULL,
    kind TEXT NOT NULL,
    resource_id INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS kmq_users (
    user_id INTEGER PRIMARY KEY,
    agg_id TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    status INTEGER NOT NULL DEFAULT 1,
    created_at_us INTEGER NOT NULL,
    access_revision INTEGER NOT NULL DEFAULT 1,
    permissions_hex TEXT NOT NULL DEFAULT '',
    options_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS kmq_pats (
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expiry_at_us INTEGER NOT NULL DEFAULT 0,
    created_at_us INTEGER NOT NULL,
    PRIMARY KEY(user_id, name)
);
CREATE INDEX IF NOT EXISTS idx_kmq_pats_hash ON kmq_pats(token_hash);

CREATE TABLE IF NOT EXISTS kmq_revoked_jwts (
    jti TEXT PRIMARY KEY,
    expires_at_sec INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kmq_streams (
    stream_id INTEGER PRIMARY KEY,
    agg_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    created_at_us INTEGER NOT NULL,
    next_topic_id INTEGER NOT NULL DEFAULT 1,
    options_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS kmq_topics (
    stream_id INTEGER NOT NULL,
    topic_id INTEGER NOT NULL,
    agg_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created_at_us INTEGER NOT NULL,
    partitions_count INTEGER NOT NULL DEFAULT 0,
    compression INTEGER NOT NULL DEFAULT 1,
    replication_factor INTEGER NOT NULL DEFAULT 1,
    message_expiry_us INTEGER NOT NULL DEFAULT 0,
    max_topic_size INTEGER NOT NULL DEFAULT 0,
    segment_max_bytes INTEGER NOT NULL DEFAULT 1073741824,
    rr_counter INTEGER NOT NULL DEFAULT 0,
    next_cg_id INTEGER NOT NULL DEFAULT 1,
    options_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY(stream_id, topic_id),
    UNIQUE(stream_id, name)
);

CREATE TABLE IF NOT EXISTS kmq_partitions (
    stream_id INTEGER NOT NULL,
    topic_id INTEGER NOT NULL,
    partition_id INTEGER NOT NULL,
    created_at_us INTEGER NOT NULL,
    segments_count INTEGER NOT NULL DEFAULT 1,
    current_offset INTEGER NOT NULL DEFAULT 0,
    has_messages INTEGER NOT NULL DEFAULT 0,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    messages_count INTEGER NOT NULL DEFAULT 0,
    incarnation INTEGER NOT NULL DEFAULT 1,
    owner_generation INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(stream_id, topic_id, partition_id)
);

CREATE TABLE IF NOT EXISTS kmq_segments (
    stream_id INTEGER NOT NULL,
    topic_id INTEGER NOT NULL,
    partition_id INTEGER NOT NULL,
    start_offset INTEGER NOT NULL,
    end_offset INTEGER NOT NULL DEFAULT 0,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    messages_count INTEGER NOT NULL DEFAULT 0,
    sealed INTEGER NOT NULL DEFAULT 0,
    last_timestamp_us INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(stream_id, topic_id, partition_id, start_offset)
);

CREATE TABLE IF NOT EXISTS kmq_pending_deletions (
    stream_id INTEGER NOT NULL CHECK (stream_id BETWEEN 0 AND 4294967295),
    topic_id INTEGER NOT NULL CHECK (topic_id BETWEEN -1 AND 4294967295),
    partition_id INTEGER NOT NULL CHECK (partition_id BETWEEN -1 AND 4294967295),
    start_offset INTEGER NOT NULL CHECK (start_offset >= -1),
    CHECK (topic_id >= 0 OR partition_id = -1),
    CHECK (partition_id >= 0 OR start_offset = -1),
    UNIQUE(stream_id, topic_id, partition_id, start_offset)
);

CREATE TABLE IF NOT EXISTS kmq_consumer_groups (
    stream_id INTEGER NOT NULL,
    topic_id INTEGER NOT NULL,
    group_id INTEGER NOT NULL,
    agg_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    rebalancing INTEGER NOT NULL DEFAULT 0,
    created_at_us INTEGER NOT NULL,
    PRIMARY KEY(stream_id, topic_id, group_id),
    UNIQUE(stream_id, topic_id, name)
);

CREATE TABLE IF NOT EXISTS kmq_cg_members (
    stream_id INTEGER NOT NULL,
    topic_id INTEGER NOT NULL,
    group_id INTEGER NOT NULL,
    client_id INTEGER NOT NULL,
    session_id INTEGER NOT NULL DEFAULT 0,
    generation INTEGER NOT NULL DEFAULT 1,
    assigned_csv TEXT NOT NULL DEFAULT '',
    revoked_csv TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(stream_id, topic_id, group_id, client_id)
);

CREATE INDEX IF NOT EXISTS idx_kmq_cg_members_client ON kmq_cg_members(client_id);

CREATE TABLE IF NOT EXISTS kmq_consumer_offsets (
    stream_id INTEGER NOT NULL,
    topic_id INTEGER NOT NULL,
    partition_id INTEGER NOT NULL,
    consumer_kind INTEGER NOT NULL,
    consumer_key TEXT NOT NULL,
    stored_offset INTEGER NOT NULL DEFAULT 0,
    updated_at_us INTEGER NOT NULL,
    PRIMARY KEY(stream_id, topic_id, partition_id, consumer_kind, consumer_key)
);

CREATE TABLE IF NOT EXISTS kmq_producer_state (
    stream_id INTEGER NOT NULL,
    topic_id INTEGER NOT NULL,
    partition_id INTEGER NOT NULL,
    producer_id INTEGER NOT NULL,
    epoch INTEGER NOT NULL DEFAULT 0,
    last_sequence INTEGER NOT NULL DEFAULT -1,
    last_base_offset INTEGER NOT NULL DEFAULT 0,
    last_msg_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(stream_id, topic_id, partition_id, producer_id)
);

CREATE TABLE IF NOT EXISTS kmq_clients (
    client_id INTEGER PRIMARY KEY,
    client_u128_hex TEXT NOT NULL DEFAULT '',
    session_id INTEGER NOT NULL DEFAULT 0,
    user_id INTEGER NOT NULL DEFAULT 0,
    authenticated INTEGER NOT NULL DEFAULT 0,
    evicted INTEGER NOT NULL DEFAULT 0,
    last_request INTEGER NOT NULL DEFAULT 0,
    transport INTEGER NOT NULL DEFAULT 1,
    address TEXT NOT NULL DEFAULT '127.0.0.1:0',
    created_at_us INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kmq_cluster_nodes (
    node_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    ip TEXT NOT NULL DEFAULT '127.0.0.1',
    tcp_port INTEGER NOT NULL DEFAULT 8090,
    quic_port INTEGER NOT NULL DEFAULT 8080,
    http_port INTEGER NOT NULL DEFAULT 3000,
    ws_port INTEGER NOT NULL DEFAULT 8092,
    role INTEGER NOT NULL DEFAULT 0,
    status INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS kmq_cluster_ops (
    op_id INTEGER PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'completed',
    detail TEXT NOT NULL DEFAULT '',
    created_at_us INTEGER NOT NULL
);
""";
    let err = kboot_orm::db_exec(db, ddl);
    if kboot_ddd::is_err(err) { return err; }
    // Backward-compatible schema evolution for pre-existing meta.db files
    let _ = kboot_orm::db_exec(db, "ALTER TABLE kmq_meta_state ADD COLUMN voted_view INTEGER NOT NULL DEFAULT 0");
    let _ = kboot_orm::db_exec(db, "ALTER TABLE kmq_meta_state ADD COLUMN voted_for INTEGER NOT NULL DEFAULT 0");
    return kboot_ddd::ok_err();
}

// Allocate next monotonic VSR metadata op and advance commit_op inside active transaction.
// Anchored in VsrMetadataConsensusAndSession.tla (`CommitNeverExceedsOp`).
fn next_meta_op(db: const kboot_orm::Db&, kind: const u8[:], res_id: u32,
                summary: const u8[:], now_us: u64) -> u64, kboot_ddd::DomainError {
    let e1 = kboot_orm::db_exec(db, "UPDATE kmq_meta_state SET op = op + 1, commit_op = op + 1 WHERE id = 1");
    if kboot_ddd::is_err(e1) { return 0, e1; }
    if kboot_orm::sqlite_changes(db.handle) != 1 {
        return 0, kboot_ddd::err_infra("metadata_unavailable", "metadata state is missing");
    }
    using var state = kboot_orm::db_stmt_using(db, "SELECT op FROM kmq_meta_state WHERE id = 1");
    if state.stmt == 0 || kboot_orm::sqlite_step(state.stmt) != kboot_orm::SQLITE_ROW {
        return 0, kboot_ddd::err_infra("metadata_unavailable", "failed reading metadata operation");
    }
    let op = kboot_orm::sqlite_col_int(state.stmt, 0) as! u64;
    using var event = kboot_orm::db_stmt_using(db,
        "INSERT INTO kmq_meta_changes (op, timestamp_us, kind, resource_id, summary) VALUES (?, ?, ?, ?, ?)");
    let ins = event.stmt;
    if ins == 0 ||
       kboot_orm::sqlite_bind_int(ins, 1, op as! i64) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_bind_int(ins, 2, now_us as! i64) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_bind_text(ins, 3, kind) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_bind_int(ins, 4, res_id) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_bind_text(ins, 5, summary) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_step(ins) != kboot_orm::SQLITE_DONE ||
       kboot_orm::sqlite_changes(db.handle) != 1 {
        return 0, kboot_ddd::err_infra("metadata_write_failed", "failed writing metadata operation");
    }
    hot_engine::invalidate_meta_cache();
    return op, kboot_ddd::ok_err();
}

fn read_meta_view_op(db: const kboot_orm::Db&, view_out: u32&, op_out: u64&, commit_out: u64&) {
    if hot_engine::get_meta_view_op(db, view_out, op_out, commit_out) { return; }
    view_out = 0; op_out = 0; commit_out = 0;
    let st, err = kboot_orm::db_prepare(db, "SELECT view, op, commit_op FROM kmq_meta_state WHERE id = 1");
    if kboot_ddd::is_err(err) { return; }
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        view_out = kboot_orm::sqlite_col_int(st, 0) as! u32;
        op_out = kboot_orm::sqlite_col_int(st, 1) as! u64;
        commit_out = kboot_orm::sqlite_col_int(st, 2) as! u64;
        hot_engine::set_meta_view_op(db, view_out, op_out, commit_out);
    }
    kboot_orm::sqlite_finalize(st);
}

fn commit_uow(db: const kboot_orm::Db&, uow: kboot_ddd::UnitOfWork&,
              events: kboot_ddd::EventCollector&) -> kboot_ddd::DomainError {
    let es = kboot_ddd::uow_stage_events(uow, events);
    if kboot_ddd::is_err(es) {
        let _ = kboot_orm::db_rollback(db);
        kboot_ddd::uow_rollback(uow);
        return es;
    }
    let _, ef = kboot_orm::flush_uow_outbox(db, uow);
    if kboot_ddd::is_err(ef) {
        let _ = kboot_orm::db_rollback(db);
        kboot_ddd::uow_rollback(uow);
        return ef;
    }
    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) {
        let _ = kboot_orm::db_rollback(db);
        kboot_ddd::uow_rollback(uow);
        return ec;
    }
    let _ = kboot_ddd::uow_commit(uow);
    return kboot_ddd::ok_err();
}
