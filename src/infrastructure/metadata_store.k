// Checked SQLite writes shared by log checkpoints and VSR metadata.
namespace metadata_store;

import std;
import kboot_orm;
import src.domain.message_ctx;

fn execute_count(db: const kboot_orm::Db&, sql: const u8[:], args: const i64[:]) -> i64 {
    using var query = kboot_orm::db_stmt_using(db, sql);
    if query.stmt == 0 { return -1; }
    for i in args.len {
        if kboot_orm::sqlite_bind_int(query.stmt, (i + 1) as! i32, args[i]) != kboot_orm::SQLITE_OK { return -1; }
    }
    if kboot_orm::sqlite_step(query.stmt) != kboot_orm::SQLITE_DONE { return -1; }
    return kboot_orm::sqlite_changes(db.handle);
}

fn update_one(db: const kboot_orm::Db&, sql: const u8[:], args: const i64[:]) -> bool {
    return execute_count(db, sql, args) == 1;
}

fn valid_allocated_id(value: i64) -> bool {
    return value > 0 && value <= 4294967295;
}

// Resolve a single owner row, validate the wire ID before conversion, then
// reserve exactly that value in the caller's writer transaction. All five
// allocators use zero for failure. The root user is created separately.
fn reserve_id(db: const kboot_orm::Db&, owner: const i64[:],
              lookup: const u8[:], advance: const u8[:]) -> u32 {
    if owner.len < 1 || owner.len > 2 { return 0; }
    var args: i64[3] = [0; 3];
    var value: i64 = 0;
    {
        using var state = kboot_orm::db_stmt_using(db, lookup);
        let st = state.stmt;
        if st == 0 { return 0; }
        for i in owner.len {
            args[i] = owner[i];
            if kboot_orm::sqlite_bind_int(st, (i + 1) as! i32, args[i]) != kboot_orm::SQLITE_OK { return 0; }
        }
        if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return 0; }
        value = kboot_orm::sqlite_col_int(st, 0);
    }
    if !valid_allocated_id(value) { return 0; }
    args[owner.len] = value;
    if !update_one(db, advance, args[..owner.len + 1]) { return 0; }
    return value as! u32;
}

// Match the affected rows against the same predicate in the caller's
// transaction. SQLite reports SQLITE_DONE for ignored trigger writes.
fn delete_matching(db: const kboot_orm::Db&, predicate: const u8[:], args: const i64[:]) -> bool {
    let count_sql = str("SELECT COUNT(*) FROM ", predicate);
    var expected: i64 = 0;
    {
        using var count = kboot_orm::db_stmt_using(db, count_sql[..]);
        if count.stmt == 0 { return false; }
        for i in args.len {
            if kboot_orm::sqlite_bind_int(count.stmt, (i + 1) as! i32, args[i]) != kboot_orm::SQLITE_OK { return false; }
        }
        if kboot_orm::sqlite_step(count.stmt) != kboot_orm::SQLITE_ROW { return false; }
        expected = kboot_orm::sqlite_col_int(count.stmt, 0);
    }
    let remove_sql = str("DELETE FROM ", predicate);
    return execute_count(db, remove_sql[..], args) == expected;
}

fn bind_offset_key(stmt: u64, stream_id: u32, topic_id: u32, pid: u32,
                   kind: u8, key: const u8[:]) -> bool {
    return stmt != 0 &&
        kboot_orm::sqlite_bind_int(stmt, 1, stream_id) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_int(stmt, 2, topic_id) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_int(stmt, 3, pid) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_int(stmt, 4, kind) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_text(stmt, 5, key) == kboot_orm::SQLITE_OK;
}

fn store_offset(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, pid: u32,
                kind: u8, key: const u8[:], offset: u64, now_us: u64) -> bool {
    if offset > 0x7fffffffffffffff || now_us > 0x7fffffffffffffff { return false; }
    using var query = kboot_orm::db_stmt_using(db, """
        INSERT INTO kmq_consumer_offsets
            (stream_id, topic_id, partition_id, consumer_kind, consumer_key, stored_offset, updated_at_us)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(stream_id, topic_id, partition_id, consumer_kind, consumer_key)
        DO UPDATE SET stored_offset=excluded.stored_offset, updated_at_us=excluded.updated_at_us
        """);
    return bind_offset_key(query.stmt, stream_id, topic_id, pid, kind, key) &&
        kboot_orm::sqlite_bind_int(query.stmt, 6, offset as! i64) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_int(query.stmt, 7, now_us as! i64) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_step(query.stmt) == kboot_orm::SQLITE_DONE &&
        kboot_orm::sqlite_changes(db.handle) == 1;
}

fn read_offset(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, pid: u32,
               kind: u8, key: const u8[:], found: bool&, offset: u64&) -> bool {
    found = false;
    offset = 0;
    using var query = kboot_orm::db_stmt_using(db, """
        SELECT stored_offset FROM kmq_consumer_offsets
        WHERE stream_id=? AND topic_id=? AND partition_id=? AND consumer_kind=? AND consumer_key=?
        """);
    if !bind_offset_key(query.stmt, stream_id, topic_id, pid, kind, key) { return false; }
    let rc = kboot_orm::sqlite_step(query.stmt);
    if rc == kboot_orm::SQLITE_DONE { return true; }
    if rc != kboot_orm::SQLITE_ROW { return false; }
    let stored = kboot_orm::sqlite_col_int(query.stmt, 0);
    if stored < 0 { return false; }
    found = true;
    offset = stored as u64;
    return true;
}

fn delete_offset(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32, pid: u32,
                 kind: u8, key: const u8[:]) -> bool {
    using var query = kboot_orm::db_stmt_using(db, """
        DELETE FROM kmq_consumer_offsets
        WHERE stream_id=? AND topic_id=? AND partition_id=? AND consumer_kind=? AND consumer_key=?
        """);
    return bind_offset_key(query.stmt, stream_id, topic_id, pid, kind, key) &&
        kboot_orm::sqlite_step(query.stmt) == kboot_orm::SQLITE_DONE;
}

// Used during append and when replaying durable frames beyond a checkpoint.
fn record_producer(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32,
                   partition_id: u32, hdr: const message_ctx::BatchHeader&) -> bool {
    let args: i64[8] = [stream_id, topic_id, partition_id, hdr.producer_id as! i64,
        hdr.epoch, hdr.base_sequence, hdr.base_offset as! i64, hdr.message_count];
    return update_one(db, """
        INSERT INTO kmq_producer_state
            (stream_id, topic_id, partition_id, producer_id, epoch, last_sequence, last_base_offset, last_msg_count)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(stream_id, topic_id, partition_id, producer_id)
        DO UPDATE SET epoch=excluded.epoch, last_sequence=excluded.last_sequence,
                      last_base_offset=excluded.last_base_offset, last_msg_count=excluded.last_msg_count
        """, args[..]);
}
