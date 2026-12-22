// Application Layer: Stream, Topic, Partition & Segment Topology Services
// Enforces sealed-segment-only deletion, monotonic IDs, and retention sweeps.

namespace topology_service;

import std;
import kboot_ddd;
import kboot_orm;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.cluster_ctx;
import src.infrastructure.schema;
import src.infrastructure.metadata_store;
import src.infrastructure.segment_store;
import src.infrastructure.segment_gc;
import src.infrastructure.hot_engine;

fn col_str(stmt: u64, col: i32, out: u8[>..]&) {
    out.clear();
    kboot_orm::stmt_text(stmt, col, out);
}

fn fill_stream_totals(db: const kboot_orm::Db&, s: stream_ctx::StreamAggregate&) -> bool {
    using var totals = kboot_orm::db_stmt_using(db, """
        SELECT (SELECT COUNT(*) FROM kmq_topics WHERE stream_id=?1),
               COALESCE(SUM(size_bytes), 0), COALESCE(SUM(messages_count), 0)
        FROM kmq_partitions WHERE stream_id=?1
        """);
    let st = totals.stmt;
    if st == 0 || kboot_orm::sqlite_bind_int(st, 1, s.stream_id) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    s.topics_count = kboot_orm::sqlite_col_int(st, 0) as! u32;
    s.size_bytes = kboot_orm::sqlite_col_int(st, 1) as! u64;
    s.messages_count = kboot_orm::sqlite_col_int(st, 2) as! u64;
    return true;
}

fn fill_topic_totals(db: const kboot_orm::Db&, t: stream_ctx::TopicAggregate&) -> bool {
    using var totals = kboot_orm::db_stmt_using(db, """
        SELECT COALESCE(SUM(size_bytes), 0), COALESCE(SUM(messages_count), 0), COUNT(*)
        FROM kmq_partitions WHERE stream_id=? AND topic_id=?
        """);
    let st = totals.stmt;
    if st == 0 || kboot_orm::sqlite_bind_int(st, 1, t.stream_id) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_bind_int(st, 2, t.topic_id) != kboot_orm::SQLITE_OK ||
       kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    t.size_bytes = kboot_orm::sqlite_col_int(st, 0) as! u64;
    t.messages_count = kboot_orm::sqlite_col_int(st, 1) as! u64;
    t.partitions_count = kboot_orm::sqlite_col_int(st, 2) as! u32;
    return true;
}

// ---------------------------------------------------------------------------
// Stream Queries & Commands
// ---------------------------------------------------------------------------

@kboot_ddd::QueryHandlerSync("stream.get_stream")
fn qry_get_stream(db: const kboot_orm::Db&, id: const stream_ctx::Identifier&,
                  out: stream_ctx::StreamAggregate&) -> kboot_ddd::DomainError {
    let sql: const u8[:] = if id.kind == stream_ctx::ID_KIND_NUMERIC {
        "SELECT stream_id, agg_id, name, created_at_us, options_json FROM kmq_streams WHERE stream_id = ?"
    } else {
        "SELECT stream_id, agg_id, name, created_at_us, options_json FROM kmq_streams WHERE name = ?"
    };
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if id.kind == stream_ctx::ID_KIND_NUMERIC {
        let _ = kboot_orm::sqlite_bind_int(st, 1, id.num_id);
    } else {
        let _ = kboot_orm::sqlite_bind_text(st, 1, id.str_id[..]);
    }
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        let code = if id.kind == stream_ctx::ID_KIND_NUMERIC {
            identity_ctx::ERR_STREAM_ID_NOT_FOUND
        } else {
            identity_ctx::ERR_STREAM_NAME_NOT_FOUND
        };
        return identity_ctx::err_iggy(code, "stream not found");
    }
    let sid = kboot_orm::sqlite_col_int(st, 0) as! u32;
    var aid: u8[>..] = []; col_str(st, 1, aid);
    var nm: u8[>..] = []; col_str(st, 2, nm);
    let cr = kboot_orm::sqlite_col_int(st, 3) as! u64;
    var opts: u8[>..] = []; col_str(st, 4, opts);
    kboot_orm::sqlite_finalize(st);

    var s = stream_ctx::StreamAggregate {
        meta: kboot_ddd::aggregate_reconstitute(aid[..], 1, (cr / 1000) as! i64, (cr / 1000) as! i64, 0),
        stream_id: sid,
        name: kboot_ddd::clip(nm[..], 255),
        created_at_us: cr,
        options_json: kboot_ddd::clip(opts[..], 1023),
        ..
    };
    if !hot_engine::flush_all(db) || !fill_stream_totals(db, s) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "stream totals unavailable");
    }
    out = s;
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("stream.list_streams")
fn qry_list_streams(db: const kboot_orm::Db&, page: const cluster_ctx::PageQuery&,
                    out: stream_ctx::StreamAggregate[>..]&, next_cursor: u8[>..]&) -> kboot_ddd::DomainError {
    next_cursor.clear();
    if !hot_engine::flush_all(db) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "partition checkpoint failed");
    }
    let lim = cluster_ctx::page_limit_clamped(page);
    var sql: u8[>..] = [];
    format(sql, "SELECT stream_id, agg_id, name, created_at_us, options_json FROM kmq_streams ORDER BY ",
           if page.order == cluster_ctx::PAGE_ORDER_CREATED { "created_at_us " } else { "stream_id " },
           if page.descending { "DESC" } else { "ASC" });
    let st, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    var raw_list: stream_ctx::StreamAggregate[>..] = [];
    var count: u32 = 0;
    var has_more = false;
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let sid = kboot_orm::sqlite_col_int(st, 0) as! u32;
        var aid: u8[>..] = []; col_str(st, 1, aid);
        var nm: u8[>..] = []; col_str(st, 2, nm);
        let cr = kboot_orm::sqlite_col_int(st, 3) as! u64;
        var opts: u8[>..] = []; col_str(st, 4, opts);
        if page.name_filter.len > 0 && find(nm[..], page.name_filter[..]) < 0 { continue; }
        if page.has_cursor {
            let skip = if page.descending { sid >= page.cursor_id } else { sid <= page.cursor_id };
            if skip { continue; }
        }
        if count >= lim { has_more = true; break; }
        raw_list.push(stream_ctx::StreamAggregate {
            meta: kboot_ddd::aggregate_reconstitute(aid[..], 1, (cr / 1000) as! i64, (cr / 1000) as! i64, 0),
            stream_id: sid, name: kboot_ddd::clip(nm[..], 255), created_at_us: cr,
            options_json: kboot_ddd::clip(opts[..], 1023), ..
        });
        count += 1;
    }
    kboot_orm::sqlite_finalize(st);
    for i in raw_list.len {
        var s = raw_list[i];
        if !fill_stream_totals(db, s) {
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "stream totals unavailable");
        }
        raw_list[i] = s;
    }
    for i in raw_list.len { out.push(raw_list[i]); }
    if has_more && out.len > 0 {
        let last = out[out.len - 1];
        cluster_ctx::encode_cursor_str(cluster_ctx::CURSOR_KIND_ID, last.created_at_us, last.stream_id, next_cursor);
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("stream.create_stream")
fn cmd_create_stream(db: const kboot_orm::Db&, name: const u8[:], options_json: const u8[:],
                     now_us: u64, corr: const kboot_ddd::CorrelationContext&,
                     out: stream_ctx::StreamAggregate&) -> kboot_ddd::DomainError {
    if !stream_ctx::resource_name_valid(name) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_STREAM_NAME, "invalid stream name");
    }
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var sid: u32 = 0;
    {
        using var state = kboot_orm::db_stmt_using(db, "SELECT next_stream_id FROM kmq_meta_state WHERE id=1 AND next_stream_id BETWEEN 1 AND 4294967295");
        if state.stmt == 0 || kboot_orm::sqlite_step(state.stmt) != kboot_orm::SQLITE_ROW {
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "stream allocator unavailable");
        }
        sid = kboot_orm::sqlite_col_int(state.stmt, 0) as! u32;
    }
    let key: i64[1] = [sid];
    if !metadata_store::update_one(db,
        "UPDATE kmq_meta_state SET next_stream_id=next_stream_id+1 WHERE id=1 AND next_stream_id=?", key[..]) {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed allocating stream id");
    }

    var evs = kboot_ddd::EventCollector { .. };
    var s, derr = stream_ctx::stream_create(sid, name, now_us, evs, corr);
    if kboot_ddd::is_err(derr) { let _ = kboot_orm::db_rollback(db); return derr; }
    let opts: const u8[:] = if options_json.len > 0 { options_json } else { "{}" };
    s.options_json = kboot_ddd::clip(opts, 1023);

    let st, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kmq_streams (stream_id, agg_id, name, created_at_us, next_topic_id, options_json) VALUES (?, ?, ?, ?, 1, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, sid);
    let _ = kboot_orm::sqlite_bind_text(st, 2, s.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 3, s.name[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 4, now_us as! i64);
    let _ = kboot_orm::sqlite_bind_text(st, 5, s.options_json[..]);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_STREAM_ALREADY_EXISTS, "stream already exists");
    }
    let _, eop = schema::next_meta_op(db, "stream.created", sid, s.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }
    out = s;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("stream.update_stream")
fn cmd_update_stream(db: const kboot_orm::Db&, id: const stream_ctx::Identifier&,
                     new_name: const u8[:], has_name: bool, options_json: const u8[:], has_opts: bool,
                     now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var s = stream_ctx::StreamAggregate { .. };
    let qerr = qry_get_stream(db, id, s);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if has_name && !stream_ctx::resource_name_valid(new_name) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_STREAM_NAME, "invalid stream name");
    }
    let nm: const u8[:] = if has_name { new_name } else { s.name[..] };
    let opts: const u8[:] = if has_opts { options_json } else { s.options_json[..] };

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let st, perr = kboot_orm::db_prepare(db, "UPDATE kmq_streams SET name = ?, options_json = ? WHERE stream_id = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, nm);
    let _ = kboot_orm::sqlite_bind_text(st, 2, opts);
    let _ = kboot_orm::sqlite_bind_int(st, 3, s.stream_id);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_STREAM_ALREADY_EXISTS, "stream name already exists");
    }
    let _, eop = schema::next_meta_op(db, "stream.updated", s.stream_id, nm, now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if !kboot_ddd::is_err(ec) { hot_engine::invalidate_topology_cache(); }
    return ec;
}

@kboot_ddd::CommandHandlerSync("stream.delete_stream")
fn cmd_delete_stream(db: const kboot_orm::Db&, data_dir: const u8[:], id: const stream_ctx::Identifier&,
                     now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var s = stream_ctx::StreamAggregate { .. };
    let qerr = qry_get_stream(db, id, s);
    if kboot_ddd::is_err(qerr) { return qerr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let tables: const u8[:][8] = [
        "kmq_cg_members WHERE stream_id = ?",
        "kmq_consumer_groups WHERE stream_id = ?",
        "kmq_consumer_offsets WHERE stream_id = ?",
        "kmq_producer_state WHERE stream_id = ?",
        "kmq_segments WHERE stream_id = ?",
        "kmq_partitions WHERE stream_id = ?",
        "kmq_topics WHERE stream_id = ?",
        "kmq_streams WHERE stream_id = ?",
    ];
    let key: i64[1] = [s.stream_id];
    for i in 8 {
        if !metadata_store::delete_matching(db, tables[i], key[..]) {
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed deleting stream data");
        }
    }
    if !segment_gc::schedule(db, s.stream_id, -1, -1, -1) {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed scheduling stream cleanup");
    }
    let _, eop = schema::next_meta_op(db, "stream.deleted", s.stream_id, s.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }
    hot_engine::invalidate_stream(s.stream_id);
    hot_engine::invalidate_topology_cache();
    segment_gc::after_commit(db, data_dir);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Topic Queries & Commands
// ---------------------------------------------------------------------------

fn read_topic_row(stmt: u64) -> stream_ctx::TopicAggregate {
    let sid = kboot_orm::sqlite_col_int(stmt, 0) as! u32;
    let tid = kboot_orm::sqlite_col_int(stmt, 1) as! u32;
    var aid: u8[>..] = []; col_str(stmt, 2, aid);
    var nm: u8[>..] = []; col_str(stmt, 3, nm);
    let cr = kboot_orm::sqlite_col_int(stmt, 4) as! u64;
    let pc = kboot_orm::sqlite_col_int(stmt, 5) as! u32;
    let comp = kboot_orm::sqlite_col_int(stmt, 6) as! u8;
    let rf = kboot_orm::sqlite_col_int(stmt, 7) as! u8;
    let exp = kboot_orm::sqlite_col_int(stmt, 8) as! u64;
    let mts = kboot_orm::sqlite_col_int(stmt, 9) as! u64;
    let smb = kboot_orm::sqlite_col_int(stmt, 10) as! u64;
    var opts: u8[>..] = []; col_str(stmt, 11, opts);
    return stream_ctx::TopicAggregate {
        meta: kboot_ddd::aggregate_reconstitute(aid[..], 1, (cr / 1000) as! i64, (cr / 1000) as! i64, 0),
        stream_id: sid, topic_id: tid, name: kboot_ddd::clip(nm[..], 255),
        created_at_us: cr, partitions_count: pc, compression: comp,
        replication_factor: rf, message_expiry_us: exp, max_topic_size: mts,
        segment_max_bytes: smb, options_json: kboot_ddd::clip(opts[..], 1023), ..
    };
}

let TOPIC_COLS: const u8[:] = "stream_id, topic_id, agg_id, name, created_at_us, partitions_count, compression, replication_factor, message_expiry_us, max_topic_size, segment_max_bytes, options_json";

// Hot-path cached topic resolution for SEND/POLL (avoids SUM() totals & SQLite on cache hit).
@kboot_ddd::QueryHandlerSync("stream.get_topic_fast")
fn qry_get_topic_fast(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                      topic_id: const stream_ctx::Identifier&,
                      out: stream_ctx::TopicAggregate&) -> kboot_ddd::DomainError {
    if hot_engine::lookup_topic_cache(db, stream_id, topic_id, out) {
        return kboot_ddd::ok_err();
    }
    // Resolve stream id & name without expensive SUM() totals
    let ssql: const u8[:] = if stream_id.kind == stream_ctx::ID_KIND_NUMERIC {
        "SELECT stream_id, name FROM kmq_streams WHERE stream_id = ?"
    } else {
        "SELECT stream_id, name FROM kmq_streams WHERE name = ?"
    };
    let sst, serr = kboot_orm::db_prepare(db, ssql);
    if kboot_ddd::is_err(serr) { return serr; }
    if stream_id.kind == stream_ctx::ID_KIND_NUMERIC {
        let _ = kboot_orm::sqlite_bind_int(sst, 1, stream_id.num_id);
    } else {
        let _ = kboot_orm::sqlite_bind_text(sst, 1, stream_id.str_id[..]);
    }
    if kboot_orm::sqlite_step(sst) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(sst);
        let code = if stream_id.kind == stream_ctx::ID_KIND_NUMERIC {
            identity_ctx::ERR_STREAM_ID_NOT_FOUND
        } else {
            identity_ctx::ERR_STREAM_NAME_NOT_FOUND
        };
        return identity_ctx::err_iggy(code, "stream not found");
    }
    let sid = kboot_orm::sqlite_col_int(sst, 0) as! u32;
    var sname: u8[>..] = []; col_str(sst, 1, sname);
    kboot_orm::sqlite_finalize(sst);

    var sql: u8[>..] = [];
    if topic_id.kind == stream_ctx::ID_KIND_NUMERIC {
        format(sql, "SELECT ", TOPIC_COLS, ", rr_counter FROM kmq_topics WHERE stream_id = ? AND topic_id = ?");
    } else {
        format(sql, "SELECT ", TOPIC_COLS, ", rr_counter FROM kmq_topics WHERE stream_id = ? AND name = ?");
    }
    let st, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, sid);
    if topic_id.kind == stream_ctx::ID_KIND_NUMERIC {
        let _ = kboot_orm::sqlite_bind_int(st, 2, topic_id.num_id);
    } else {
        let _ = kboot_orm::sqlite_bind_text(st, 2, topic_id.str_id[..]);
    }
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        let code = if topic_id.kind == stream_ctx::ID_KIND_NUMERIC {
            identity_ctx::ERR_TOPIC_ID_NOT_FOUND
        } else {
            identity_ctx::ERR_TOPIC_NAME_NOT_FOUND
        };
        return identity_ctx::err_iggy(code, "topic not found");
    }
    let t = read_topic_row(st);
    let rr = kboot_orm::sqlite_col_int(st, 12) as! u64;
    kboot_orm::sqlite_finalize(st);
    hot_engine::put_topic_cache(db, sname[..], t, rr);
    out = t;
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("stream.get_topic")
fn qry_get_topic(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                 topic_id: const stream_ctx::Identifier&,
                 out: stream_ctx::TopicAggregate&) -> kboot_ddd::DomainError {
    var s = stream_ctx::StreamAggregate { .. };
    let serr = qry_get_stream(db, stream_id, s);
    if kboot_ddd::is_err(serr) { return serr; }
    var sql: u8[>..] = [];
    if topic_id.kind == stream_ctx::ID_KIND_NUMERIC {
        format(sql, "SELECT ", TOPIC_COLS, " FROM kmq_topics WHERE stream_id = ? AND topic_id = ?");
    } else {
        format(sql, "SELECT ", TOPIC_COLS, " FROM kmq_topics WHERE stream_id = ? AND name = ?");
    }
    let st, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, s.stream_id);
    if topic_id.kind == stream_ctx::ID_KIND_NUMERIC {
        let _ = kboot_orm::sqlite_bind_int(st, 2, topic_id.num_id);
    } else {
        let _ = kboot_orm::sqlite_bind_text(st, 2, topic_id.str_id[..]);
    }
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        let code = if topic_id.kind == stream_ctx::ID_KIND_NUMERIC {
            identity_ctx::ERR_TOPIC_ID_NOT_FOUND
        } else {
            identity_ctx::ERR_TOPIC_NAME_NOT_FOUND
        };
        return identity_ctx::err_iggy(code, "topic not found");
    }
    var t = read_topic_row(st);
    kboot_orm::sqlite_finalize(st);
    if !fill_topic_totals(db, t) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "topic totals unavailable");
    }
    out = t;
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("stream.list_topics")
fn qry_list_topics(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                   page: const cluster_ctx::PageQuery&,
                   out: stream_ctx::TopicAggregate[>..]&, next_cursor: u8[>..]&) -> kboot_ddd::DomainError {
    next_cursor.clear();
    var s = stream_ctx::StreamAggregate { .. };
    let serr = qry_get_stream(db, stream_id, s);
    if kboot_ddd::is_err(serr) { return serr; }
    let lim = cluster_ctx::page_limit_clamped(page);
    var sql: u8[>..] = [];
    format(sql, "SELECT ", TOPIC_COLS, " FROM kmq_topics WHERE stream_id = ? ORDER BY ",
           if page.order == cluster_ctx::PAGE_ORDER_CREATED { "created_at_us " } else { "topic_id " },
           if page.descending { "DESC" } else { "ASC" });
    let st, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, s.stream_id);
    var raw_list: stream_ctx::TopicAggregate[>..] = [];
    var count: u32 = 0;
    var has_more = false;
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let t = read_topic_row(st);
        if page.name_filter.len > 0 && find(t.name[..], page.name_filter[..]) < 0 { continue; }
        if page.has_cursor {
            let skip = if page.descending { t.topic_id >= page.cursor_id } else { t.topic_id <= page.cursor_id };
            if skip { continue; }
        }
        if count >= lim { has_more = true; break; }
        raw_list.push(t);
        count += 1;
    }
    kboot_orm::sqlite_finalize(st);
    for i in raw_list.len {
        var t = raw_list[i];
        if !fill_topic_totals(db, t) {
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "topic totals unavailable");
        }
        raw_list[i] = t;
    }
    for i in raw_list.len { out.push(raw_list[i]); }
    if has_more && out.len > 0 {
        let last = out[out.len - 1];
        cluster_ctx::encode_cursor_str(cluster_ctx::CURSOR_KIND_ID, last.created_at_us, last.topic_id, next_cursor);
    }
    return kboot_ddd::ok_err();
}

fn insert_partition_tx(db: const kboot_orm::Db&, data_dir: const u8[:],
                       stream_id: u32, topic_id: u32, part_id: u32, now_us: u64) -> kboot_ddd::DomainError {
    // New empty partitions own no files until the first append. A failed
    // metadata transaction cannot leak a directory or resurrect old frames.
    if !segment_store::partition_path_available(data_dir, stream_id, topic_id, part_id) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "partition storage is still occupied");
    }
    let args: i64[4] = [stream_id, topic_id, part_id, now_us as! i64];
    if !metadata_store::update_one(db, """
        INSERT INTO kmq_partitions
          (stream_id, topic_id, partition_id, created_at_us, segments_count, current_offset,
           has_messages, size_bytes, messages_count, incarnation, owner_generation)
        VALUES (?, ?, ?, ?, 1, 0, 0, 0, 0, 1, 1)
        """, args[..]) || !metadata_store::update_one(db, """
        INSERT INTO kmq_segments
          (stream_id, topic_id, partition_id, start_offset, end_offset, size_bytes, messages_count, sealed, last_timestamp_us)
        VALUES (?, ?, ?, 0, 0, 0, 0, 0, 0)
        """, args[..3]) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed creating partition");
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("stream.create_topic")
fn cmd_create_topic(db: const kboot_orm::Db&, data_dir: const u8[:], stream_id: const stream_ctx::Identifier&,
                    name: const u8[:], partitions_count: u32, compression: u8, rf: u8,
                    message_expiry_us: u64, max_topic_size: u64, seg_max_bytes: u64,
                    options_json: const u8[:], now_us: u64, corr: const kboot_ddd::CorrelationContext&,
                    out: stream_ctx::TopicAggregate&) -> kboot_ddd::DomainError {
    var s = stream_ctx::StreamAggregate { .. };
    let serr = qry_get_stream(db, stream_id, s);
    if kboot_ddd::is_err(serr) { return serr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var tid: u32 = 0;
    {
        using var state = kboot_orm::db_stmt_using(db,
            "SELECT next_topic_id FROM kmq_streams WHERE stream_id=? AND next_topic_id BETWEEN 1 AND 4294967295");
        if state.stmt == 0 || kboot_orm::sqlite_bind_int(state.stmt, 1, s.stream_id) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_step(state.stmt) != kboot_orm::SQLITE_ROW {
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "topic allocator unavailable");
        }
        tid = kboot_orm::sqlite_col_int(state.stmt, 0) as! u32;
    }
    let key: i64[2] = [s.stream_id, tid];
    if !metadata_store::update_one(db,
        "UPDATE kmq_streams SET next_topic_id=next_topic_id+1 WHERE stream_id=? AND next_topic_id=?", key[..]) {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed allocating topic id");
    }

    var evs = kboot_ddd::EventCollector { .. };
    var t, derr = stream_ctx::topic_create(s.stream_id, tid, name, partitions_count, compression, rf,
        message_expiry_us, max_topic_size, now_us, evs, corr);
    if kboot_ddd::is_err(derr) { let _ = kboot_orm::db_rollback(db); return derr; }
    let smb: u64 = if seg_max_bytes > 0 { seg_max_bytes } else { stream_ctx::DEFAULT_SEGMENT_MAX_BYTES };
    t.segment_max_bytes = smb;
    t.options_json = kboot_ddd::clip(if options_json.len > 0 { options_json } else { "{}" }, 1023);

    let st, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kmq_topics (stream_id, topic_id, agg_id, name, created_at_us, partitions_count, compression, replication_factor, message_expiry_us, max_topic_size, segment_max_bytes, rr_counter, next_cg_id, options_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, s.stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, tid);
    let _ = kboot_orm::sqlite_bind_text(st, 3, t.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 4, t.name[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 5, now_us as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 6, t.partitions_count);
    let _ = kboot_orm::sqlite_bind_int(st, 7, t.compression);
    let _ = kboot_orm::sqlite_bind_int(st, 8, t.replication_factor);
    let _ = kboot_orm::sqlite_bind_int(st, 9, t.message_expiry_us as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 10, t.max_topic_size as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 11, t.segment_max_bytes as! i64);
    let _ = kboot_orm::sqlite_bind_text(st, 12, t.options_json[..]);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_TOPIC_ALREADY_EXISTS, "topic already exists");
    }

    for pid in partitions_count {
        let pe = insert_partition_tx(db, data_dir, s.stream_id, tid, pid, now_us);
        if kboot_ddd::is_err(pe) { let _ = kboot_orm::db_rollback(db); return pe; }
    }
    let _, eop = schema::next_meta_op(db, "topic.created", tid, t.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }
    hot_engine::invalidate_topology_cache();
    out = t;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("stream.update_topic")
fn cmd_update_topic(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                    topic_id: const stream_ctx::Identifier&, new_name: const u8[:], has_name: bool,
                    compression: u8, has_comp: bool, message_expiry_us: u64, has_exp: bool,
                    max_topic_size: u64, has_max: bool, rf: u8, has_rf: bool,
                    seg_max_bytes: u64, has_smb: bool, options_json: const u8[:], has_opts: bool,
                    now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var t = stream_ctx::TopicAggregate { .. };
    let qerr = qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if has_name && !stream_ctx::resource_name_valid(new_name) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_TOPIC_NAME, "invalid topic name");
    }
    let nm: const u8[:] = if has_name { new_name } else { t.name[..] };
    let comp: u8 = if has_comp { compression } else { t.compression };
    let exp: u64 = if has_exp { message_expiry_us } else { t.message_expiry_us };
    let mts: u64 = if has_max { max_topic_size } else { t.max_topic_size };
    let rfv: u8  = if has_rf && rf > 0 { rf } else { t.replication_factor };
    let smb: u64 = if has_smb && seg_max_bytes > 0 { seg_max_bytes } else { t.segment_max_bytes };
    let opts: const u8[:] = if has_opts { options_json } else { t.options_json[..] };

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let st, perr = kboot_orm::db_prepare(db,
        "UPDATE kmq_topics SET name = ?, compression = ?, message_expiry_us = ?, max_topic_size = ?, replication_factor = ?, segment_max_bytes = ?, options_json = ? WHERE stream_id = ? AND topic_id = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, nm);
    let _ = kboot_orm::sqlite_bind_int(st, 2, comp);
    let _ = kboot_orm::sqlite_bind_int(st, 3, exp as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 4, mts as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 5, rfv);
    let _ = kboot_orm::sqlite_bind_int(st, 6, smb as! i64);
    let _ = kboot_orm::sqlite_bind_text(st, 7, opts);
    let _ = kboot_orm::sqlite_bind_int(st, 8, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 9, t.topic_id);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_TOPIC_ALREADY_EXISTS, "topic name already exists");
    }
    let _, eop = schema::next_meta_op(db, "topic.updated", t.topic_id, nm, now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if !kboot_ddd::is_err(ec) { hot_engine::invalidate_topology_cache(); }
    return ec;
}

@kboot_ddd::CommandHandlerSync("stream.delete_topic")
fn cmd_delete_topic(db: const kboot_orm::Db&, data_dir: const u8[:], stream_id: const stream_ctx::Identifier&,
                    topic_id: const stream_ctx::Identifier&, now_us: u64,
                    corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var t = stream_ctx::TopicAggregate { .. };
    let qerr = qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(qerr) { return qerr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let tables: const u8[:][7] = [
        "kmq_cg_members WHERE stream_id = ? AND topic_id = ?",
        "kmq_consumer_groups WHERE stream_id = ? AND topic_id = ?",
        "kmq_consumer_offsets WHERE stream_id = ? AND topic_id = ?",
        "kmq_producer_state WHERE stream_id = ? AND topic_id = ?",
        "kmq_segments WHERE stream_id = ? AND topic_id = ?",
        "kmq_partitions WHERE stream_id = ? AND topic_id = ?",
        "kmq_topics WHERE stream_id = ? AND topic_id = ?",
    ];
    let key: i64[2] = [t.stream_id, t.topic_id];
    for i in 7 {
        if !metadata_store::delete_matching(db, tables[i], key[..]) {
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed deleting topic data");
        }
    }
    if !segment_gc::schedule(db, t.stream_id, t.topic_id, -1, -1) {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed scheduling topic cleanup");
    }
    let _, eop = schema::next_meta_op(db, "topic.deleted", t.topic_id, t.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }
    hot_engine::invalidate_topic(t.stream_id, t.topic_id);
    hot_engine::invalidate_topology_cache();
    segment_gc::after_commit(db, data_dir);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Partition & Segment Queries & Commands
// ---------------------------------------------------------------------------

@kboot_ddd::QueryHandlerSync("stream.list_partitions")
fn qry_list_partitions(db: const kboot_orm::Db&, stream_id: u32, topic_id: u32,
                       out: stream_ctx::PartitionEntity[>..]&) -> kboot_ddd::DomainError {
    if !hot_engine::flush_all(db) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "partition checkpoint failed");
    }
    let st, err = kboot_orm::db_prepare(db,
        "SELECT partition_id, created_at_us, segments_count, current_offset, has_messages, size_bytes, messages_count, incarnation, owner_generation FROM kmq_partitions WHERE stream_id = ? AND topic_id = ? ORDER BY partition_id ASC");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, topic_id);
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        out.push(stream_ctx::PartitionEntity {
            stream_id: stream_id,
            topic_id: topic_id,
            partition_id: kboot_orm::sqlite_col_int(st, 0) as! u32,
            created_at_us: kboot_orm::sqlite_col_int(st, 1) as! u64,
            segments_count: kboot_orm::sqlite_col_int(st, 2) as! u32,
            current_offset: kboot_orm::sqlite_col_int(st, 3) as! u64,
            has_messages: kboot_orm::sqlite_col_int(st, 4) != 0,
            size_bytes: kboot_orm::sqlite_col_int(st, 5) as! u64,
            messages_count: kboot_orm::sqlite_col_int(st, 6) as! u64,
            incarnation: kboot_orm::sqlite_col_int(st, 7) as! u64,
            owner_generation: kboot_orm::sqlite_col_int(st, 8) as! u64,
        });
    }
    kboot_orm::sqlite_finalize(st);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("stream.create_partitions")
fn cmd_create_partitions(db: const kboot_orm::Db&, data_dir: const u8[:],
                         stream_id: const stream_ctx::Identifier&, topic_id: const stream_ctx::Identifier&,
                         add_count: u32, now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if add_count == 0 || add_count > stream_ctx::MAX_PARTITIONS_PER_OP {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_PARTITIONS_COUNT, "invalid partitions_count");
    }
    var t = stream_ctx::TopicAggregate { .. };
    let qerr = qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(qerr) { return qerr; }

    if add_count > 0xffffffff - t.partitions_count {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_PARTITIONS_COUNT, "partition id exhausted");
    }
    if !segment_gc::drain(db, data_dir) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "pending file cleanup failed");
    }
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let base_pid = t.partitions_count;
    for i in add_count {
        let pe = insert_partition_tx(db, data_dir, t.stream_id, t.topic_id, base_pid + i, now_us);
        if kboot_ddd::is_err(pe) { let _ = kboot_orm::db_rollback(db); return pe; }
    }
    let args: i64[4] = [add_count, t.stream_id, t.topic_id, base_pid];
    if !metadata_store::update_one(db, """
        UPDATE kmq_topics SET partitions_count=partitions_count+?
        WHERE stream_id=? AND topic_id=? AND partitions_count=?
        """, args[..]) {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed extending partition set");
    }

    let _, eop = schema::next_meta_op(db, "partitions.created", t.topic_id, t.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if !kboot_ddd::is_err(ec) { hot_engine::invalidate_topology_cache(); }
    return ec;
}

@kboot_ddd::CommandHandlerSync("stream.delete_partitions")
fn cmd_delete_partitions(db: const kboot_orm::Db&, data_dir: const u8[:],
                         stream_id: const stream_ctx::Identifier&, topic_id: const stream_ctx::Identifier&,
                         del_count: u32, now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var t = stream_ctx::TopicAggregate { .. };
    let qerr = qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if del_count == 0 || del_count > t.partitions_count {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_PARTITIONS_COUNT, "delete partitions count exceeds existing partitions");
    }
    let keep = t.partitions_count - del_count;

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let key: i64[3] = [t.stream_id, t.topic_id, keep];
    let args: i64[4] = [keep, t.stream_id, t.topic_id, t.partitions_count];
    if !metadata_store::delete_matching(db, "kmq_segments WHERE stream_id=? AND topic_id=? AND partition_id>=?", key[..]) ||
       !metadata_store::delete_matching(db, "kmq_consumer_offsets WHERE stream_id=? AND topic_id=? AND partition_id>=?", key[..]) ||
       !metadata_store::delete_matching(db, "kmq_producer_state WHERE stream_id=? AND topic_id=? AND partition_id>=?", key[..]) ||
       metadata_store::execute_count(db, "DELETE FROM kmq_partitions WHERE stream_id=? AND topic_id=? AND partition_id>=?", key[..]) != del_count ||
       !metadata_store::update_one(db,
          "UPDATE kmq_topics SET partitions_count=? WHERE stream_id=? AND topic_id=? AND partitions_count=?", args[..]) {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed shrinking partition set");
    }
    for pid in keep..t.partitions_count {
        if !segment_gc::schedule(db, t.stream_id, t.topic_id, pid, -1) {
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed scheduling partition cleanup");
        }
    }

    let _, eop = schema::next_meta_op(db, "partitions.deleted", t.topic_id, t.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }

    for pid in keep..t.partitions_count {
        hot_engine::invalidate_partition(t.stream_id, t.topic_id, pid);
    }
    segment_gc::after_commit(db, data_dir);
    hot_engine::invalidate_topology_cache();
    return kboot_ddd::ok_err();
}

// Commit the index deletion, exact partition deltas and cleanup request
// together. A stale count must abort the whole operation, never be clamped.
fn retire_segment_tx(db: const kboot_orm::Db&, seg: const stream_ctx::SegmentMeta&) -> bool {
    if !stream_ctx::can_delete_segment(seg) || seg.start_offset > 0x7fffffffffffffff ||
       seg.size_bytes > 0x7fffffffffffffff || seg.messages_count > 0x7fffffffffffffff { return false; }
    let key: i64[4] = [seg.stream_id, seg.topic_id, seg.partition_id, seg.start_offset as! i64];
    let args: i64[5] = [seg.size_bytes as! i64, seg.messages_count as! i64, seg.stream_id, seg.topic_id, seg.partition_id];
    return metadata_store::update_one(db, """
        DELETE FROM kmq_segments
        WHERE stream_id=? AND topic_id=? AND partition_id=? AND start_offset=? AND sealed=1
        """, key[..]) &&
        metadata_store::update_one(db, """
        UPDATE kmq_partitions
        SET segments_count=segments_count-1, size_bytes=size_bytes-?1, messages_count=messages_count-?2
        WHERE stream_id=?3 AND topic_id=?4 AND partition_id=?5
          AND segments_count>1 AND size_bytes>=?1 AND messages_count>=?2
        """, args[..]) &&
        segment_gc::schedule(db, seg.stream_id, seg.topic_id, seg.partition_id, key[3]);
}

fn retire_candidates(db: const kboot_orm::Db&, st: u64, now_us: u64, expiry: bool,
                     retired: stream_ctx::SegmentMeta[>..]&) -> bool {
    if st == 0 { return false; }
    while true {
        let rc = kboot_orm::sqlite_step(st);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW { return false; }
        let seg = stream_ctx::SegmentMeta {
            stream_id: kboot_orm::sqlite_col_int(st, 0) as! u32,
            topic_id: kboot_orm::sqlite_col_int(st, 1) as! u32,
            partition_id: kboot_orm::sqlite_col_int(st, 2) as! u32,
            start_offset: kboot_orm::sqlite_col_int(st, 3) as! u64,
            size_bytes: kboot_orm::sqlite_col_int(st, 4) as! u64,
            messages_count: kboot_orm::sqlite_col_int(st, 5) as! u64,
            sealed: kboot_orm::sqlite_col_int(st, 6) == 1,
            last_timestamp_us: kboot_orm::sqlite_col_int(st, 7) as! u64,
            ..
        };
        if !expiry || stream_ctx::is_segment_expired(seg, kboot_orm::sqlite_col_int(st, 8) as! u64, now_us) {
            retired.push(seg);
        }
    }
    for seg in retired {
        if !retire_segment_tx(db, seg) { return false; }
    }
    return true;
}

// Delete oldest SEALED segments only (active open segment is NEVER deleted).
// Anchored in PartitionLogAndSegmentRoll.tla (`ActiveSegmentNeverDeleted`).
@kboot_ddd::CommandHandlerSync("stream.delete_segments")
fn cmd_delete_segments(db: const kboot_orm::Db&, data_dir: const u8[:],
                       stream_id: const stream_ctx::Identifier&, topic_id: const stream_ctx::Identifier&,
                       partition_id: u32, segments_count: u32, now_us: u64,
                       corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if segments_count == 0 { return kboot_ddd::ok_err(); }
    if !hot_engine::flush_all(db) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "partition checkpoint failed");
    }
    var t = stream_ctx::TopicAggregate { .. };
    let qerr = qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if partition_id >= t.partitions_count {
        return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_FOUND, "partition not found");
    }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var retired: stream_ctx::SegmentMeta[>..] = [];
    {
        using var candidates = kboot_orm::db_stmt_using(db, """
            SELECT stream_id, topic_id, partition_id, start_offset, size_bytes, messages_count, sealed, last_timestamp_us, 0
            FROM kmq_segments
            WHERE stream_id=? AND topic_id=? AND partition_id=? AND sealed=1 ORDER BY start_offset LIMIT ?
            """);
        let st = candidates.stmt;
        if st == 0 || kboot_orm::sqlite_bind_int(st, 1, t.stream_id) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(st, 2, t.topic_id) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(st, 3, partition_id) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(st, 4, segments_count) != kboot_orm::SQLITE_OK ||
           !retire_candidates(db, st, now_us, false, retired) {
            let _ = kboot_orm::db_rollback(db);
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed retiring sealed segments");
        }
    }
    let _, eop = schema::next_meta_op(db, "segments.deleted", partition_id, t.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }

    hot_engine::invalidate_partition(t.stream_id, t.topic_id, partition_id);
    segment_gc::after_commit(db, data_dir);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("stream.sweep_retention")
fn cmd_sweep_retention(db: const kboot_orm::Db&, data_dir: const u8[:], now_us: u64) -> i64 {
    if !hot_engine::flush_all(db) || kboot_ddd::is_err(kboot_orm::db_begin(db)) { return -1; }
    var committed = false;
    defer if !committed { let _ = kboot_orm::db_rollback(db); };
    var retired: stream_ctx::SegmentMeta[>..] = [];
    {
        using var candidates = kboot_orm::db_stmt_using(db, """
            SELECT s.stream_id, s.topic_id, s.partition_id, s.start_offset, s.size_bytes, s.messages_count,
                   s.sealed, s.last_timestamp_us, t.message_expiry_us
            FROM kmq_segments s JOIN kmq_topics t USING (stream_id, topic_id)
            WHERE s.sealed=1 AND t.message_expiry_us>0
            """);
        if !retire_candidates(db, candidates.stmt, now_us, true, retired) { return -1; }
    }
    if kboot_ddd::is_err(kboot_orm::db_commit(db)) { return -1; }
    committed = true;
    for seg in retired {
        hot_engine::invalidate_partition(seg.stream_id, seg.topic_id, seg.partition_id);
    }
    segment_gc::after_commit(db, data_dir);
    return retired.len;
}
