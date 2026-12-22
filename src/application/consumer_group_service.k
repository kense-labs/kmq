// Application Layer: Consumer Group & Cooperative Rebalancing Services
// Handles CRUD, Join, Leave, Sync (cooperative revocation + generation fencing),
// and automatic client disconnect membership cleanup.

namespace consumer_group_service;

import std;
import kboot_ddd;
import kboot_orm;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.consumer_group_ctx;
import src.domain.cluster_ctx;
import src.infrastructure.schema;
import src.infrastructure.metadata_store;
import src.application.topology_service;

fn col_str(stmt: u64, col: i32, out: u8[>..]&) {
    out.clear();
    kboot_orm::stmt_text(stmt, col, out);
}

fn encode_u32_csv(vals: const u32[:], count: i64, out: u8[>..]&) {
    out.clear();
    for i in count {
        if i > 0 { out.push(','); }
        format(out, vals[i]);
    }
}

fn decode_u32_csv(csv: const u8[:], dst: u32[256]&) -> i64 {
    var cnt: i64 = 0;
    var pos: i64 = 0;
    while pos < csv.len && cnt < 256 {
        let cm = find(csv[pos..], ",");
        let end = if cm < 0 { csv.len } else { pos + cm };
        let item = trim(csv[pos..end]);
        if item.len > 0 {
            let v, ok = parse_int(item, 10);
            if ok && v >= 0 {
                dst[cnt] = v as! u32;
                cnt += 1;
            }
        }
        if cm < 0 { break; }
        pos = end + 1;
    }
    return cnt;
}

fn load_cg_members(db: const kboot_orm::Db&, cg: consumer_group_ctx::ConsumerGroupAggregate&) {
    cg.member_count = 0;
    let st, err = kboot_orm::db_prepare(db,
        "SELECT client_id, session_id, generation, assigned_csv, revoked_csv FROM kmq_cg_members WHERE stream_id = ? AND topic_id = ? AND group_id = ? ORDER BY client_id ASC");
    if kboot_ddd::is_err(err) { return; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, cg.stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, cg.topic_id);
    let _ = kboot_orm::sqlite_bind_int(st, 3, cg.group_id);
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW && cg.member_count < consumer_group_ctx::MAX_CG_MEMBERS {
        var m = consumer_group_ctx::GroupMemberEntity {
            client_id: kboot_orm::sqlite_col_int(st, 0) as! u32,
            session_id: kboot_orm::sqlite_col_int(st, 1) as! u64,
            generation: kboot_orm::sqlite_col_int(st, 2) as! u32,
            ..
        };
        var acsv: u8[>..] = []; col_str(st, 3, acsv);
        var rcsv: u8[>..] = []; col_str(st, 4, rcsv);
        m.assigned_count = decode_u32_csv(acsv[..], m.assigned_partitions);
        m.revoked_count = decode_u32_csv(rcsv[..], m.revoked_partitions);
        cg.members[cg.member_count] = m;
        cg.member_count += 1;
    }
    kboot_orm::sqlite_finalize(st);
}

fn save_cg_state_tx(db: const kboot_orm::Db&, cg: const consumer_group_ctx::ConsumerGroupAggregate&) -> kboot_ddd::DomainError {
    let args: i64[5] = [cg.generation, if cg.rebalancing { 1 } else { 0 }, cg.stream_id, cg.topic_id, cg.group_id];
    if !metadata_store::update_one(db,
           "UPDATE kmq_consumer_groups SET generation=?, rebalancing=? WHERE stream_id=? AND topic_id=? AND group_id=?", args[..]) ||
       !metadata_store::delete_matching(db,
           "kmq_cg_members WHERE stream_id=? AND topic_id=? AND group_id=?", args[2..]) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed updating consumer group");
    }

    for i in cg.member_count {
        let m = cg.members[i];
        var acsv: u8[>..] = [];
        var rcsv: u8[>..] = [];
        encode_u32_csv(m.assigned_partitions[..], m.assigned_count, acsv);
        encode_u32_csv(m.revoked_partitions[..], m.revoked_count, rcsv);
        using var row = kboot_orm::db_stmt_using(db, """
            INSERT INTO kmq_cg_members
                (stream_id, topic_id, group_id, client_id, session_id, generation, assigned_csv, revoked_csv)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """);
        let ins = row.stmt;
        if ins == 0 || kboot_orm::sqlite_bind_int(ins, 1, cg.stream_id) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(ins, 2, cg.topic_id) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(ins, 3, cg.group_id) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(ins, 4, m.client_id) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(ins, 5, m.session_id as! i64) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_int(ins, 6, m.generation) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_text(ins, 7, acsv[..]) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_bind_text(ins, 8, rcsv[..]) != kboot_orm::SQLITE_OK ||
           kboot_orm::sqlite_step(ins) != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
            return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed writing consumer group membership");
        }
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("consumer_group.get_consumer_group")
fn qry_get_cg(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
              topic_id: const stream_ctx::Identifier&, group_id: const stream_ctx::Identifier&,
              out: consumer_group_ctx::ConsumerGroupAggregate&) -> kboot_ddd::DomainError {
    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    let sql: const u8[:] = if group_id.kind == stream_ctx::ID_KIND_NUMERIC {
        "SELECT group_id, agg_id, name, generation, rebalancing, created_at_us FROM kmq_consumer_groups WHERE stream_id = ? AND topic_id = ? AND group_id = ?"
    } else {
        "SELECT group_id, agg_id, name, generation, rebalancing, created_at_us FROM kmq_consumer_groups WHERE stream_id = ? AND topic_id = ? AND name = ?"
    };
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, t.topic_id);
    if group_id.kind == stream_ctx::ID_KIND_NUMERIC {
        let _ = kboot_orm::sqlite_bind_int(st, 3, group_id.num_id);
    } else {
        let _ = kboot_orm::sqlite_bind_text(st, 3, group_id.str_id[..]);
    }
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        let code = if group_id.kind == stream_ctx::ID_KIND_NUMERIC {
            identity_ctx::ERR_CG_ID_NOT_FOUND
        } else {
            identity_ctx::ERR_CG_NAME_NOT_FOUND
        };
        return identity_ctx::err_iggy(code, "consumer group not found");
    }
    let gid = kboot_orm::sqlite_col_int(st, 0) as! u32;
    var aid: u8[>..] = []; col_str(st, 1, aid);
    var nm: u8[>..] = []; col_str(st, 2, nm);
    let gen = kboot_orm::sqlite_col_int(st, 3) as! u32;
    let reb = kboot_orm::sqlite_col_int(st, 4) != 0;
    let cr = kboot_orm::sqlite_col_int(st, 5) as! u64;
    kboot_orm::sqlite_finalize(st);

    var cg = consumer_group_ctx::ConsumerGroupAggregate {
        meta: kboot_ddd::aggregate_reconstitute(aid[..], gen, (cr / 1000) as! i64, (cr / 1000) as! i64, 0),
        stream_id: t.stream_id,
        topic_id: t.topic_id,
        group_id: gid,
        name: kboot_ddd::clip(nm[..], 255),
        partitions_count: t.partitions_count,
        generation: gen,
        rebalancing: reb,
        ..
    };
    load_cg_members(db, cg);
    out = cg;
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("consumer_group.list_consumer_groups")
fn qry_list_cgs(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                topic_id: const stream_ctx::Identifier&, page: const cluster_ctx::PageQuery&,
                out: consumer_group_ctx::ConsumerGroupAggregate[>..]&,
                next_cursor: u8[>..]&) -> kboot_ddd::DomainError {
    next_cursor.clear();
    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }
    let lim = cluster_ctx::page_limit_clamped(page);
    var sql: u8[>..] = [];
    format(sql, "SELECT group_id, agg_id, name, generation, rebalancing, created_at_us FROM kmq_consumer_groups WHERE stream_id = ? AND topic_id = ? ORDER BY ",
           if page.order == cluster_ctx::PAGE_ORDER_CREATED { "created_at_us " } else { "group_id " },
           if page.descending { "DESC" } else { "ASC" });
    let st, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, t.topic_id);
    var raw: consumer_group_ctx::ConsumerGroupAggregate[>..] = [];
    var count: u32 = 0;
    var has_more = false;
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let gid = kboot_orm::sqlite_col_int(st, 0) as! u32;
        var aid: u8[>..] = []; col_str(st, 1, aid);
        var nm: u8[>..] = []; col_str(st, 2, nm);
        let gen = kboot_orm::sqlite_col_int(st, 3) as! u32;
        let reb = kboot_orm::sqlite_col_int(st, 4) != 0;
        let cr = kboot_orm::sqlite_col_int(st, 5) as! u64;
        if page.name_filter.len > 0 && find(nm[..], page.name_filter[..]) < 0 { continue; }
        if page.has_cursor {
            let skip = if page.descending { gid >= page.cursor_id } else { gid <= page.cursor_id };
            if skip { continue; }
        }
        if count >= lim { has_more = true; break; }
        raw.push(consumer_group_ctx::ConsumerGroupAggregate {
            meta: kboot_ddd::aggregate_reconstitute(aid[..], gen, (cr / 1000) as! i64, (cr / 1000) as! i64, 0),
            stream_id: t.stream_id, topic_id: t.topic_id, group_id: gid,
            name: kboot_ddd::clip(nm[..], 255), partitions_count: t.partitions_count,
            generation: gen, rebalancing: reb, ..
        });
        count += 1;
    }
    kboot_orm::sqlite_finalize(st);
    for i in raw.len {
        var cg = raw[i];
        load_cg_members(db, cg);
        out.push(cg);
    }
    if has_more && out.len > 0 {
        let last = out[out.len - 1];
        cluster_ctx::encode_cursor_str(cluster_ctx::CURSOR_KIND_ID, 0, last.group_id, next_cursor);
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("consumer_group.create_consumer_group")
fn cmd_create_cg(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                 topic_id: const stream_ctx::Identifier&, name: const u8[:], now_us: u64,
                 corr: const kboot_ddd::CorrelationContext&,
                 out: consumer_group_ctx::ConsumerGroupAggregate&) -> kboot_ddd::DomainError {
    var t = stream_ctx::TopicAggregate { .. };
    let terr = topology_service::qry_get_topic(db, stream_id, topic_id, t);
    if kboot_ddd::is_err(terr) { return terr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let id_st, _ = kboot_orm::db_prepare(db, "SELECT next_cg_id FROM kmq_topics WHERE stream_id = ? AND topic_id = ?");
    let _ = kboot_orm::sqlite_bind_int(id_st, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(id_st, 2, t.topic_id);
    var gid: u32 = 1;
    if kboot_orm::sqlite_step(id_st) == kboot_orm::SQLITE_ROW {
        gid = kboot_orm::sqlite_col_int(id_st, 0) as! u32;
    }
    kboot_orm::sqlite_finalize(id_st);
    let up_st, _ = kboot_orm::db_prepare(db, "UPDATE kmq_topics SET next_cg_id = next_cg_id + 1 WHERE stream_id = ? AND topic_id = ?");
    let _ = kboot_orm::sqlite_bind_int(up_st, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(up_st, 2, t.topic_id);
    let _ = kboot_orm::sqlite_step(up_st);
    kboot_orm::sqlite_finalize(up_st);

    var evs = kboot_ddd::EventCollector { .. };
    let cg, derr = consumer_group_ctx::cg_create(t.stream_id, t.topic_id, gid, name, t.partitions_count, evs, corr);
    if kboot_ddd::is_err(derr) { let _ = kboot_orm::db_rollback(db); return derr; }

    let st, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kmq_consumer_groups (stream_id, topic_id, group_id, agg_id, name, generation, rebalancing, created_at_us) VALUES (?, ?, ?, ?, ?, 1, 0, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, t.stream_id);
    let _ = kboot_orm::sqlite_bind_int(st, 2, t.topic_id);
    let _ = kboot_orm::sqlite_bind_int(st, 3, gid);
    let _ = kboot_orm::sqlite_bind_text(st, 4, cg.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 5, cg.name[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 6, now_us as! i64);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_CG_ALREADY_EXISTS, "consumer group already exists");
    }
    let _, eop = schema::next_meta_op(db, "consumer_group.created", gid, cg.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }
    out = cg;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("consumer_group.delete_consumer_group")
fn cmd_delete_cg(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                 topic_id: const stream_ctx::Identifier&, group_id: const stream_ctx::Identifier&,
                 now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
    let qerr = qry_get_cg(db, stream_id, topic_id, group_id, cg);
    if kboot_ddd::is_err(qerr) { return qerr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let d1, _ = kboot_orm::db_prepare(db, "DELETE FROM kmq_cg_members WHERE stream_id = ? AND topic_id = ? AND group_id = ?");
    let _ = kboot_orm::sqlite_bind_int(d1, 1, cg.stream_id);
    let _ = kboot_orm::sqlite_bind_int(d1, 2, cg.topic_id);
    let _ = kboot_orm::sqlite_bind_int(d1, 3, cg.group_id);
    let _ = kboot_orm::sqlite_step(d1);
    kboot_orm::sqlite_finalize(d1);

    let d2, _ = kboot_orm::db_prepare(db, "DELETE FROM kmq_consumer_groups WHERE stream_id = ? AND topic_id = ? AND group_id = ?");
    let _ = kboot_orm::sqlite_bind_int(d2, 1, cg.stream_id);
    let _ = kboot_orm::sqlite_bind_int(d2, 2, cg.topic_id);
    let _ = kboot_orm::sqlite_bind_int(d2, 3, cg.group_id);
    let _ = kboot_orm::sqlite_step(d2);
    kboot_orm::sqlite_finalize(d2);

    let _, eop = schema::next_meta_op(db, "consumer_group.deleted", cg.group_id, cg.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return schema::commit_uow(db, uow, evs);
}

// Anchored in ConsumerGroupRebalanceFencing.tla (`MemberJoinRebalances`).
@kboot_ddd::CommandHandlerSync("consumer_group.join_consumer_group")
fn cmd_join_cg(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
               topic_id: const stream_ctx::Identifier&, group_id: const stream_ctx::Identifier&,
               client_id: u32, session_id: u64, now_us: u64,
               corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
    let qerr = qry_get_cg(db, stream_id, topic_id, group_id, cg);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }

    let jerr = consumer_group_ctx::cg_join(cg, client_id, session_id);
    if kboot_ddd::is_err(jerr) { let _ = kboot_orm::db_rollback(db); return jerr; }

    let serr = save_cg_state_tx(db, cg);
    if kboot_ddd::is_err(serr) { let _ = kboot_orm::db_rollback(db); return serr; }
    let _, eop = schema::next_meta_op(db, "consumer_group.joined", cg.group_id, cg.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return schema::commit_uow(db, uow, evs);
}

@kboot_ddd::CommandHandlerSync("consumer_group.leave_consumer_group")
fn cmd_leave_cg(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
                topic_id: const stream_ctx::Identifier&, group_id: const stream_ctx::Identifier&,
                client_id: u32, now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
    let qerr = qry_get_cg(db, stream_id, topic_id, group_id, cg);
    if kboot_ddd::is_err(qerr) { let _ = kboot_orm::db_rollback(db); return qerr; }

    let lerr = consumer_group_ctx::cg_leave(cg, client_id);
    if kboot_ddd::is_err(lerr) { let _ = kboot_orm::db_rollback(db); return lerr; }

    let serr = save_cg_state_tx(db, cg);
    if kboot_ddd::is_err(serr) { let _ = kboot_orm::db_rollback(db); return serr; }
    let _, eop = schema::next_meta_op(db, "consumer_group.left", cg.group_id, cg.name[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return schema::commit_uow(db, uow, evs);
}

// Cooperative SyncConsumerGroup: returns current generation, state, assigned & revoked partitions,
// and acknowledges revocations for this member.
@kboot_ddd::CommandHandlerSync("consumer_group.sync_consumer_group")
fn cmd_sync_cg(db: const kboot_orm::Db&, stream_id: const stream_ctx::Identifier&,
               topic_id: const stream_ctx::Identifier&, group_id: const stream_ctx::Identifier&,
               client_id: u32, gen_out: u32&, state_out: u8&,
               assigned_out: u32[>..]&, revoked_out: u32[>..]&) -> kboot_ddd::DomainError {
    assigned_out.clear();
    revoked_out.clear();
    var cg = consumer_group_ctx::ConsumerGroupAggregate { .. };
    let qerr = qry_get_cg(db, stream_id, topic_id, group_id, cg);
    if kboot_ddd::is_err(qerr) { return qerr; }
    let idx = consumer_group_ctx::cg_find_member(cg, client_id);
    if idx < 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_CG_MEMBER_NOT_FOUND, "client is not a member of consumer group");
    }
    let m = cg.members[idx];
    let was_rebalancing = cg.rebalancing;
    // Clear this member's pending revocations once synced
    if m.revoked_count > 0 {
        cg.members[idx].revoked_count = 0;
        var any_left = false;
        for j in cg.member_count {
            if cg.members[j].revoked_count > 0 { any_left = true; break; }
        }
        cg.rebalancing = any_left;
        let eb = kboot_orm::db_begin(db);
        if kboot_ddd::is_err(eb) { return eb; }
        let save_err = save_cg_state_tx(db, cg);
        if kboot_ddd::is_err(save_err) { let _ = kboot_orm::db_rollback(db); return save_err; }
        let commit_err = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(commit_err) { let _ = kboot_orm::db_rollback(db); return commit_err; }
    }
    gen_out = cg.generation;
    state_out = if was_rebalancing { consumer_group_ctx::SYNC_STATE_REBALANCING } else { consumer_group_ctx::SYNC_STATE_STABLE };
    for i in m.assigned_count { assigned_out.push(m.assigned_partitions[i]); }
    for i in m.revoked_count { revoked_out.push(m.revoked_partitions[i]); }

    return kboot_ddd::ok_err();
}

// Disconnect cleanup: remove client from all joined consumer groups & trigger rebalance
fn cmd_remove_client_from_all_cgs(db: const kboot_orm::Db&, client_id: u32, now_us: u64) -> bool {
    var sids: u32[>..] = []; var tids: u32[>..] = []; var gids: u32[>..] = [];
    {
        using var rows = kboot_orm::db_stmt_using(db,
            "SELECT stream_id, topic_id, group_id FROM kmq_cg_members WHERE client_id=?");
        let st = rows.stmt;
        if st == 0 || kboot_orm::sqlite_bind_int(st, 1, client_id) != kboot_orm::SQLITE_OK { return false; }
        while true {
            let rc = kboot_orm::sqlite_step(st);
            if rc == kboot_orm::SQLITE_DONE { break; }
            if rc != kboot_orm::SQLITE_ROW { return false; }
            sids.push(kboot_orm::sqlite_col_int(st, 0) as! u32);
            tids.push(kboot_orm::sqlite_col_int(st, 1) as! u32);
            gids.push(kboot_orm::sqlite_col_int(st, 2) as! u32);
        }
    }
    let corr = kboot_ddd::correlation_new("system", "disconnect", "cg");
    for i in sids.len {
        let sid = stream_ctx::id_numeric(sids[i]);
        let tid = stream_ctx::id_numeric(tids[i]);
        let gid = stream_ctx::id_numeric(gids[i]);
        if kboot_ddd::is_err(cmd_leave_cg(db, sid, tid, gid, client_id, now_us, corr)) { return false; }
    }
    return true;
}
