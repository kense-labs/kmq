// File removal follows a committed SQLite tombstone. The queue contains
// numeric storage identifiers only, so cleanup always derives its own paths.
namespace segment_gc;

import std;
import kboot_ddd;
import kboot_orm;
import src.infrastructure.segment_store;
import src.infrastructure.metadata_store;

// A negative component denotes the parent object (e.g. a whole partition).
fn schedule(db: const kboot_orm::Db&, stream_id: u32, topic_id: i64,
            partition_id: i64, start_offset: i64) -> bool {
    let key: i64[4] = [stream_id, topic_id, partition_id, start_offset];
    return metadata_store::update_one(db, """
        INSERT INTO kmq_pending_deletions (stream_id, topic_id, partition_id, start_offset)
        VALUES (?, ?, ?, ?)
        """, key[..]);
}

// Do not reuse a path until its old deletion has been acknowledged. Hold
// the SQLite writer lock through the final live-reference check and unlink.
// A crash after an unlink but before COMMIT retries an absent file safely.
fn drain(db: const kboot_orm::Db&, data_dir: const u8[:]) -> bool {
    if kboot_ddd::is_err(kboot_orm::db_begin(db)) { return false; }
    var committed = false;
    defer if !committed { let _ = kboot_orm::db_rollback(db); };
    while true {
        var row_id: i64 = 0;
        var sid: u32 = 0;
        var tid: i64 = 0;
        var pid: i64 = 0;
        var start: i64 = 0;
        {
            using var row = kboot_orm::db_stmt_using(db, """
                SELECT d.rowid, d.stream_id, d.topic_id, d.partition_id, d.start_offset,
                    CASE
                      WHEN d.topic_id < 0 THEN EXISTS (
                          SELECT 1 FROM kmq_streams s WHERE s.stream_id=d.stream_id)
                      WHEN d.partition_id < 0 THEN EXISTS (
                          SELECT 1 FROM kmq_topics t WHERE t.stream_id=d.stream_id AND t.topic_id=d.topic_id)
                      WHEN d.start_offset < 0 THEN EXISTS (
                          SELECT 1 FROM kmq_partitions p WHERE p.stream_id=d.stream_id AND p.topic_id=d.topic_id
                            AND p.partition_id=d.partition_id)
                      ELSE EXISTS (
                          SELECT 1 FROM kmq_segments s WHERE s.stream_id=d.stream_id AND s.topic_id=d.topic_id
                            AND s.partition_id=d.partition_id AND s.start_offset=d.start_offset)
                    END
                FROM kmq_pending_deletions d ORDER BY d.rowid LIMIT 1
                """);
            let st = row.stmt;
            if st == 0 { return false; }
            let rc = kboot_orm::sqlite_step(st);
            if rc == kboot_orm::SQLITE_DONE { break; }
            if rc != kboot_orm::SQLITE_ROW || kboot_orm::sqlite_col_int(st, 5) != 0 { return false; }
            row_id = kboot_orm::sqlite_col_int(st, 0);
            sid = kboot_orm::sqlite_col_int(st, 1) as! u32;
            tid = kboot_orm::sqlite_col_int(st, 2);
            pid = kboot_orm::sqlite_col_int(st, 3);
            start = kboot_orm::sqlite_col_int(st, 4);
        }
        if tid < 0 {
            if !segment_store::delete_stream_dir(data_dir, sid) { return false; }
        } else if pid < 0 {
            if !segment_store::delete_topic_dir(data_dir, sid, tid as! u32) { return false; }
        } else if start < 0 {
            if !segment_store::delete_partition_dir(data_dir, sid, tid as! u32, pid as! u32) { return false; }
        } else if !segment_store::delete_segment_files(data_dir, sid, tid as! u32, pid as! u32, start as! u64) {
            return false;
        }
        let args: i64[1] = [row_id];
        if !metadata_store::update_one(db, "DELETE FROM kmq_pending_deletions WHERE rowid=?", args[..]) {
            return false;
        }
    }
    if kboot_ddd::is_err(kboot_orm::db_commit(db)) { return false; }
    committed = true;
    return true;
}

fn after_commit(db: const kboot_orm::Db&, data_dir: const u8[:]) {
    if !drain(db, data_dir) {
        write_stderr("kmq: file cleanup deferred, retrying from durable deletion queue\n");
    }
}
