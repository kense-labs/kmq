// Application Layer: Identity, Auth, RBAC, JWT & Personal Access Token Services
// Every mutation runs inside SQLite BEGIN IMMEDIATE + KBoot UnitOfWork + VSR Op Log + Outbox.

namespace identity_service;

import std;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import src.domain.identity_ctx;
import src.domain.stream_ctx;
import src.domain.cluster_ctx;
import src.domain.wire_ctx;
import src.infrastructure.crypto_kmq;
import src.infrastructure.schema;
import src.infrastructure.metadata_store;
import src.infrastructure.hot_engine;

fn col_str(stmt: u64, col: i32, out: u8[>..]&) {
    out.clear();
    kboot_orm::stmt_text(stmt, col, out);
}

fn encode_perms_hex(p: const identity_ctx::Permissions&, out: u8[>..]&) {
    out.clear();
    if !p.has_permissions { return; }
    var bin: u8[>..] = [];
    wire_ctx::write_wire_permissions(bin, p);
    kboot_auth::hex_encode(bin[..], out);
}

fn decode_perms_hex(hex: const u8[:]) -> identity_ctx::Permissions {
    if hex.len == 0 { return identity_ctx::Permissions { .. }; }
    var bin: u8[>..] = [];
    if !kboot_auth::hex_decode(hex, bin) { return identity_ctx::Permissions { .. }; }
    let p, ok = wire_ctx::read_wire_permissions(bin[..]);
    return if ok { p } else { identity_ctx::Permissions { .. } };
}

fn read_user_row(stmt: u64) -> identity_ctx::UserAggregate {
    let uid = kboot_orm::sqlite_col_int(stmt, 0) as! u32;
    var aid: u8[>..] = []; col_str(stmt, 1, aid);
    var uname: u8[>..] = []; col_str(stmt, 2, uname);
    var pwh: u8[>..] = []; col_str(stmt, 3, pwh);
    let st = kboot_orm::sqlite_col_int(stmt, 4) as! u8;
    let cr = kboot_orm::sqlite_col_int(stmt, 5) as! u64;
    let rev = kboot_orm::sqlite_col_int(stmt, 6) as! u64;
    var phex: u8[>..] = []; col_str(stmt, 7, phex);
    var opts: u8[>..] = []; col_str(stmt, 8, opts);
    let perms = if uid == identity_ctx::ROOT_USER_ID {
        identity_ctx::root_permissions()
    } else {
        decode_perms_hex(phex[..])
    };
    return identity_ctx::UserAggregate {
        meta: kboot_ddd::aggregate_reconstitute(aid[..], rev as! i64, (cr / 1000) as! i64, (cr / 1000) as! i64, 0),
        user_id: uid,
        username: kboot_ddd::clip(uname[..], 63),
        password_hash: kboot_ddd::clip(pwh[..], 255),
        status: st,
        created_at_us: cr,
        access_revision: rev,
        permissions: perms,
        options_json: kboot_ddd::clip(opts[..], 1023),
    };
}

let USER_COLS: const u8[:] = "user_id, agg_id, username, password_hash, status, created_at_us, access_revision, permissions_hex, options_json";

@kboot_ddd::QueryHandlerSync("identity.get_user_by_id")
fn qry_get_user_by_id(db: const kboot_orm::Db&, user_id: u32,
                      out: identity_ctx::UserAggregate&) -> bool, kboot_ddd::DomainError {
    if hot_engine::lookup_user_cache(db, user_id, out) {
        return true, kboot_ddd::ok_err();
    }
    var sql: u8[>..] = [];
    format(sql, "SELECT ", USER_COLS, " FROM kmq_users WHERE user_id = ?");
    let st, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, user_id);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        return false, kboot_ddd::ok_err();
    }
    out = read_user_row(st);
    kboot_orm::sqlite_finalize(st);
    hot_engine::put_user_cache(db, out);
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("identity.get_user_by_name")
fn qry_get_user_by_name(db: const kboot_orm::Db&, username: const u8[:],
                        out: identity_ctx::UserAggregate&) -> bool, kboot_ddd::DomainError {
    var sql: u8[>..] = [];
    format(sql, "SELECT ", USER_COLS, " FROM kmq_users WHERE username = ?");
    let st, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, username);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        return false, kboot_ddd::ok_err();
    }
    out = read_user_row(st);
    kboot_orm::sqlite_finalize(st);
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("identity.get_user")
fn qry_get_user(db: const kboot_orm::Db&, id: const stream_ctx::Identifier&,
                out: identity_ctx::UserAggregate&) -> kboot_ddd::DomainError {
    var found = false;
    var err = kboot_ddd::ok_err();
    if id.kind == stream_ctx::ID_KIND_NUMERIC {
        found, err = qry_get_user_by_id(db, id.num_id, out);
    } else {
        found, err = qry_get_user_by_name(db, id.str_id[..], out);
    }
    if kboot_ddd::is_err(err) { return err; }
    if !found { return identity_ctx::err_iggy(identity_ctx::ERR_USER_NOT_FOUND, "user not found"); }
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("identity.list_users")
fn qry_list_users(db: const kboot_orm::Db&, page: const cluster_ctx::PageQuery&,
                  out: identity_ctx::UserAggregate[>..]&, next_cursor: u8[>..]&) -> kboot_ddd::DomainError {
    next_cursor.clear();
    let lim = cluster_ctx::page_limit_clamped(page);
    var sql: u8[>..] = [];
    format(sql, "SELECT ", USER_COLS, " FROM kmq_users ORDER BY ",
           if page.order == cluster_ctx::PAGE_ORDER_CREATED { "created_at_us " } else { "user_id " },
           if page.descending { "DESC" } else { "ASC" });
    let st, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    var count: u32 = 0;
    var has_more = false;
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let u = read_user_row(st);
        if page.name_filter.len > 0 && find(u.username[..], page.name_filter[..]) < 0 { continue; }
        if page.has_cursor {
            let skip = if page.descending { u.user_id >= page.cursor_id } else { u.user_id <= page.cursor_id };
            if skip { continue; }
        }
        if count >= lim { has_more = true; break; }
        out.push(u);
        count += 1;
    }
    kboot_orm::sqlite_finalize(st);
    if has_more && out.len > 0 {
        let last = out[out.len - 1];
        cluster_ctx::encode_cursor_str(cluster_ctx::CURSOR_KIND_ID, last.created_at_us, last.user_id, next_cursor);
    }
    return kboot_ddd::ok_err();
}

// First-boot root user bootstrap (enforcing Apache Iggy non-empty credential policy).
// Anchored in AuthJwtPatAndRbacSafety.tla (`RootBootstrapRequiresCredentials`).
@kboot_ddd::CommandHandlerSync("identity.bootstrap_root_user")
fn cmd_bootstrap_root(db: const kboot_orm::Db&, username_arg: const u8[:], password_arg: const u8[:],
                      allow_defaults: bool, now_us: u64) -> kboot_ddd::DomainError {
    var existing = identity_ctx::UserAggregate { .. };
    let found, qerr = qry_get_user_by_id(db, identity_ctx::ROOT_USER_ID, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if found { return kboot_ddd::ok_err(); }

    let uname: const u8[:] = if username_arg.len > 0 { username_arg }
                             else if allow_defaults { identity_ctx::DEFAULT_ROOT_USERNAME }
                             else { "" };
    let pw: const u8[:]    = if password_arg.len > 0 { password_arg }
                             else if allow_defaults { identity_ctx::DEFAULT_ROOT_PASSWORD }
                             else { "" };
    if !identity_ctx::username_valid(uname) || !identity_ctx::password_valid(pw) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_CREDENTIALS,
            "first boot requires IGGY_ROOT_USERNAME/IGGY_ROOT_PASSWORD or --with-default-root-credentials");
    }

    var pwh: u8[>..] = [];
    crypto_kmq::hash_password(pw, pwh);
    let rperms = identity_ctx::root_permissions();
    var phex: u8[>..] = [];
    encode_perms_hex(rperms, phex);
    let corr = kboot_ddd::correlation_new("system", "bootstrap", "root");
    var evs = kboot_ddd::EventCollector { .. };
    let u, derr = identity_ctx::user_create(identity_ctx::ROOT_USER_ID, uname, pwh[..],
        identity_ctx::USER_STATUS_ACTIVE, rperms, now_us, evs, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let st, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kmq_users (user_id, agg_id, username, password_hash, status, created_at_us, access_revision, permissions_hex, options_json) VALUES (0, ?, ?, ?, 1, ?, 1, ?, '{}')");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, u.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 2, u.username[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 3, u.password_hash[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 4, now_us as! i64);
    let _ = kboot_orm::sqlite_bind_text(st, 5, phex[..]);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_USER_ALREADY_EXISTS, "root user already exists");
    }
    let _, eop = schema::next_meta_op(db, "user.created", 0, u.username[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return schema::commit_uow(db, uow, evs);
}

@kboot_ddd::CommandHandlerSync("identity.create_user")
fn cmd_create_user(db: const kboot_orm::Db&, username: const u8[:], password: const u8[:],
                   status: u8, perms: const identity_ctx::Permissions&, options_json: const u8[:],
                   now_us: u64, corr: const kboot_ddd::CorrelationContext&,
                   out: identity_ctx::UserAggregate&) -> kboot_ddd::DomainError {
    if !identity_ctx::username_valid(username) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_USERNAME, "invalid username");
    }
    if !identity_ctx::password_valid(password) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_PASSWORD, "invalid password");
    }
    var dup = identity_ctx::UserAggregate { .. };
    let found, qerr = qry_get_user_by_name(db, username, dup);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if found { return identity_ctx::err_iggy(identity_ctx::ERR_USER_ALREADY_EXISTS, "username already exists"); }

    var pwh: u8[>..] = [];
    crypto_kmq::hash_password(password, pwh);
    var phex: u8[>..] = [];
    encode_perms_hex(perms, phex);
    let opts: const u8[:] = if options_json.len > 0 { options_json } else { "{}" };

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let owner: i64[1] = [1];
    let uid = metadata_store::reserve_id(db, owner[..],
        "SELECT next_user_id FROM kmq_meta_state WHERE id=?",
        "UPDATE kmq_meta_state SET next_user_id=next_user_id+1 WHERE id=? AND next_user_id=?");
    if uid == 0 {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "failed allocating user id");
    }

    var evs = kboot_ddd::EventCollector { .. };
    var u, derr = identity_ctx::user_create(uid, username, pwh[..], status, perms, now_us, evs, corr);
    if kboot_ddd::is_err(derr) { let _ = kboot_orm::db_rollback(db); return derr; }
    u.options_json = kboot_ddd::clip(opts, 1023);

    let st, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kmq_users (user_id, agg_id, username, password_hash, status, created_at_us, access_revision, permissions_hex, options_json) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, uid);
    let _ = kboot_orm::sqlite_bind_text(st, 2, u.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 3, u.username[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 4, u.password_hash[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 5, u.status);
    let _ = kboot_orm::sqlite_bind_int(st, 6, now_us as! i64);
    let _ = kboot_orm::sqlite_bind_text(st, 7, phex[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 8, u.options_json[..]);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_USER_ALREADY_EXISTS, "username already exists");
    }
    let _, eop = schema::next_meta_op(db, "user.created", uid, u.username[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if kboot_ddd::is_err(ec) { return ec; }
    hot_engine::invalidate_auth_cache();
    out = u;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("identity.delete_user")
fn cmd_delete_user(db: const kboot_orm::Db&, id: const stream_ctx::Identifier&,
                   now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var u = identity_ctx::UserAggregate { .. };
    let qerr = qry_get_user(db, id, u);
    if kboot_ddd::is_err(qerr) { return qerr; }
    let verr = identity_ctx::validate_delete_user(u.user_id);
    if kboot_ddd::is_err(verr) { return verr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let st1, _ = kboot_orm::db_prepare(db, "DELETE FROM kmq_pats WHERE user_id = ?");
    let _ = kboot_orm::sqlite_bind_int(st1, 1, u.user_id);
    let _ = kboot_orm::sqlite_step(st1);
    kboot_orm::sqlite_finalize(st1);

    let st2, _ = kboot_orm::db_prepare(db, "DELETE FROM kmq_users WHERE user_id = ?");
    let _ = kboot_orm::sqlite_bind_int(st2, 1, u.user_id);
    let _ = kboot_orm::sqlite_step(st2);
    kboot_orm::sqlite_finalize(st2);

    let _, eop = schema::next_meta_op(db, "user.deleted", u.user_id, u.username[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::collector_record(evs, "identity.user_deleted", "User", u.meta, corr, "{}");
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if !kboot_ddd::is_err(ec) { hot_engine::invalidate_auth_cache(); }
    return ec;
}

@kboot_ddd::CommandHandlerSync("identity.update_user")
fn cmd_update_user(db: const kboot_orm::Db&, id: const stream_ctx::Identifier&,
                   new_name: const u8[:], has_name: bool, new_status: u8, has_status: bool,
                   options_json: const u8[:], has_opts: bool, now_us: u64,
                   corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var u = identity_ctx::UserAggregate { .. };
    let qerr = qry_get_user(db, id, u);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if has_name && !identity_ctx::username_valid(new_name) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_USERNAME, "invalid username");
    }
    if has_status && u.user_id == identity_ctx::ROOT_USER_ID && new_status != identity_ctx::USER_STATUS_ACTIVE {
        return identity_ctx::err_iggy(identity_ctx::ERR_CANNOT_CHANGE_PERMISSIONS, "cannot deactivate root user");
    }
    let uname: const u8[:] = if has_name { new_name } else { u.username[..] };
    let st_val: u8 = if has_status { new_status } else { u.status };
    let opts: const u8[:] = if has_opts { options_json } else { u.options_json[..] };
    let bump_rev: u64 = if has_status && st_val != u.status { 1 } else { 0 };

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let st, perr = kboot_orm::db_prepare(db,
        "UPDATE kmq_users SET username = ?, status = ?, options_json = ?, access_revision = access_revision + ? WHERE user_id = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, uname);
    let _ = kboot_orm::sqlite_bind_int(st, 2, st_val);
    let _ = kboot_orm::sqlite_bind_text(st, 3, opts);
    let _ = kboot_orm::sqlite_bind_int(st, 4, bump_rev as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 5, u.user_id);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_USER_ALREADY_EXISTS, "username already taken");
    }
    let _, eop = schema::next_meta_op(db, "user.updated", u.user_id, uname, now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::collector_record(evs, "identity.user_updated", "User", u.meta, corr, "{}");
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if !kboot_ddd::is_err(ec) { hot_engine::invalidate_auth_cache(); }
    return ec;
}

@kboot_ddd::CommandHandlerSync("identity.update_permissions")
fn cmd_update_permissions(db: const kboot_orm::Db&, id: const stream_ctx::Identifier&,
                          perms: const identity_ctx::Permissions&, now_us: u64,
                          corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var u = identity_ctx::UserAggregate { .. };
    let qerr = qry_get_user(db, id, u);
    if kboot_ddd::is_err(qerr) { return qerr; }
    let verr = identity_ctx::validate_change_permissions(u.user_id);
    if kboot_ddd::is_err(verr) { return verr; }
    var phex: u8[>..] = [];
    encode_perms_hex(perms, phex);

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let st, perr = kboot_orm::db_prepare(db,
        "UPDATE kmq_users SET permissions_hex = ?, access_revision = access_revision + 1 WHERE user_id = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, phex[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 2, u.user_id);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);

    let _, eop = schema::next_meta_op(db, "user.permissions_updated", u.user_id, u.username[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if !kboot_ddd::is_err(ec) { hot_engine::invalidate_auth_cache(); }
    return ec;
}

@kboot_ddd::CommandHandlerSync("identity.change_password")
fn cmd_change_password(db: const kboot_orm::Db&, id: const stream_ctx::Identifier&,
                       current_pw: const u8[:], new_pw: const u8[:], is_admin: bool,
                       now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if !identity_ctx::password_valid(new_pw) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_PASSWORD, "new password invalid");
    }
    var u = identity_ctx::UserAggregate { .. };
    let qerr = qry_get_user(db, id, u);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !is_admin && !crypto_kmq::verify_password(current_pw, u.password_hash[..]) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_CREDENTIALS, "current password mismatch");
    }
    if current_pw.len > 0 && !crypto_kmq::verify_password(current_pw, u.password_hash[..]) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_CREDENTIALS, "current password mismatch");
    }
    var pwh: u8[>..] = [];
    crypto_kmq::hash_password(new_pw, pwh);

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let st, perr = kboot_orm::db_prepare(db,
        "UPDATE kmq_users SET password_hash = ?, access_revision = access_revision + 1 WHERE user_id = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, pwh[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 2, u.user_id);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);

    let _, eop = schema::next_meta_op(db, "user.password_changed", u.user_id, u.username[..], now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::collector_record(evs, "identity.password_changed", "User", u.meta, corr, "{}");
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = schema::commit_uow(db, uow, evs);
    if !kboot_ddd::is_err(ec) { hot_engine::invalidate_auth_cache(); }
    return ec;
}

// ---------------------------------------------------------------------------
// Login, JWT Verification/Refresh/Logout (Revocation), & PATs
// ---------------------------------------------------------------------------

@kboot_ddd::CommandHandlerSync("identity.login_user")
fn cmd_login_user(db: const kboot_orm::Db&, username: const u8[:], password: const u8[:],
                  jwt_secret: const u8[:], now_sec: i64,
                  user_out: identity_ctx::UserAggregate&, token_out: u8[>..]&, expiry_out: u64&) -> kboot_ddd::DomainError {
    var u = identity_ctx::UserAggregate { .. };
    let found, qerr = qry_get_user_by_name(db, username, u);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_CREDENTIALS, "invalid username or password");
    }
    var cred_in: u8[>..] = [];
    cred_in.append(u.password_hash[..]);
    cred_in.push(0);
    cred_in.append(password);
    let cred_dig = kboot_auth::sha256(cred_in[..]);
    if !hot_engine::check_pw_cache(db, u.user_id, cred_dig[..]) {
        if !crypto_kmq::verify_password(password, u.password_hash[..]) {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_CREDENTIALS, "invalid username or password");
        }
        hot_engine::put_pw_cache(db, u.user_id, cred_dig[..]);
    }
    let aerr = identity_ctx::user_can_authenticate(u);
    if kboot_ddd::is_err(aerr) { return aerr; }
    var jti: u8[>..] = [];
    crypto_kmq::jwt_issue(u.user_id, u.access_revision, jwt_secret, now_sec, crypto_kmq::JWT_DEFAULT_TTL_SEC, token_out, expiry_out, jti);
    user_out = u;
    return kboot_ddd::ok_err();
}

fn is_jwt_revoked(db: const kboot_orm::Db&, jti: const u8[:]) -> bool {
    let st, err = kboot_orm::db_prepare(db, "SELECT 1 FROM kmq_revoked_jwts WHERE jti = ?");
    if kboot_ddd::is_err(err) { return true; } // fail closed
    let rev = kboot_orm::sqlite_bind_text(st, 1, jti) != kboot_orm::SQLITE_OK ||
        kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(st);
    return rev;
}

// Anchored in AuthJwtPatAndRbacSafety.tla (`RevokedOrExpiredJwtNeverAuthenticates`, `InactiveUserNeverAuthenticates`).
// Anchored in HotCacheCoherencyAndLogRecovery.tla (`AuthCacheInvalidatedOnRevocation`).
@kboot_ddd::QueryHandlerSync("identity.authenticate_jwt")
fn qry_authenticate_jwt(db: const kboot_orm::Db&, token: const u8[:], jwt_secret: const u8[:],
                        now_sec: i64, user_out: identity_ctx::UserAggregate&) -> kboot_ddd::DomainError {
    if hot_engine::lookup_jwt_cache(db, token, now_sec, user_out) {
        return kboot_ddd::ok_err();
    }
    var claims = crypto_kmq::JwtClaims { .. };
    let verr = crypto_kmq::jwt_verify(token, jwt_secret, now_sec, claims);
    if kboot_ddd::is_err(verr) { return verr; }
    if is_jwt_revoked(db, claims.jti[..]) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_JWT, "jwt token has been revoked");
    }
    var u = identity_ctx::UserAggregate { .. };
    let found, qerr = qry_get_user_by_id(db, claims.user_id, u);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return identity_ctx::err_iggy(identity_ctx::ERR_UNAUTHENTICATED, "token subject not found"); }
    let aerr = identity_ctx::user_can_authenticate(u);
    if kboot_ddd::is_err(aerr) { return aerr; }
    if claims.access_revision != u.access_revision {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_JWT, "jwt access revision invalidated");
    }
    hot_engine::put_jwt_cache(db, token, claims.exp, u);
    user_out = u;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("identity.logout_jwt")
fn cmd_logout_jwt(db: const kboot_orm::Db&, token: const u8[:], jwt_secret: const u8[:],
                  now_sec: i64) -> kboot_ddd::DomainError {
    var claims = crypto_kmq::JwtClaims { .. };
    let verr = crypto_kmq::jwt_verify(token, jwt_secret, now_sec, claims);
    if kboot_ddd::is_err(verr) { return verr; }
    let st, err = kboot_orm::db_prepare(db, "INSERT INTO kmq_revoked_jwts (jti, expires_at_sec) VALUES (?, ?) ON CONFLICT(jti) DO NOTHING");
    if kboot_ddd::is_err(err) { return err; }
    let done = kboot_orm::sqlite_bind_text(st, 1, claims.jti[..]) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_bind_int(st, 2, claims.exp) == kboot_orm::SQLITE_OK &&
        kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_DONE;
    let fresh = done && kboot_orm::sqlite_changes(db.handle) == 1;
    kboot_orm::sqlite_finalize(st);
    hot_engine::invalidate_auth_cache();
    if !done {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "token revocation failed");
    }
    if !fresh { return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_JWT, "token already revoked"); }
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("identity.refresh_jwt")
fn cmd_refresh_jwt(db: const kboot_orm::Db&, old_token: const u8[:], jwt_secret: const u8[:],
                   now_sec: i64, user_out: identity_ctx::UserAggregate&,
                   token_out: u8[>..]&, expiry_out: u64&) -> kboot_ddd::DomainError {
    var u = identity_ctx::UserAggregate { .. };
    let aerr = qry_authenticate_jwt(db, old_token, jwt_secret, now_sec, u);
    if kboot_ddd::is_err(aerr) { return aerr; }
    // Revoke old jti and issue fresh JWT
    let revoked = cmd_logout_jwt(db, old_token, jwt_secret, now_sec);
    if kboot_ddd::is_err(revoked) { return revoked; }
    var jti: u8[>..] = [];
    crypto_kmq::jwt_issue(u.user_id, u.access_revision, jwt_secret, now_sec, crypto_kmq::JWT_DEFAULT_TTL_SEC, token_out, expiry_out, jti);
    user_out = u;
    return kboot_ddd::ok_err();
}

// Personal Access Tokens (PAT)
@kboot_ddd::CommandHandlerSync("identity.create_pat")
fn cmd_create_pat(db: const kboot_orm::Db&, user_id: u32, name: const u8[:],
                  expiry_us: u64, now_us: u64, corr: const kboot_ddd::CorrelationContext&,
                  raw_token_out: u8[>..]&) -> kboot_ddd::DomainError {
    if !identity_ctx::pat_name_valid(name) {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_PAT, "pat name must be 3..30 valid chars");
    }
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let cnt_st, _ = kboot_orm::db_prepare(db, "SELECT COUNT(*) FROM kmq_pats WHERE user_id = ?");
    let _ = kboot_orm::sqlite_bind_int(cnt_st, 1, user_id);
    var cnt: i64 = 0;
    if kboot_orm::sqlite_step(cnt_st) == kboot_orm::SQLITE_ROW { cnt = kboot_orm::sqlite_col_int(cnt_st, 0); }
    kboot_orm::sqlite_finalize(cnt_st);
    if cnt >= identity_ctx::MAX_PATS_PER_USER {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_MAX_PATS_REACHED, "max personal access tokens reached");
    }

    var hash_hex: u8[>..] = [];
    if !crypto_kmq::generate_pat_token(raw_token_out, hash_hex) {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "unable to generate personal access token");
    }
    let exp_at: u64 = if expiry_us == 0 || expiry_us == 0xFFFFFFFFFFFFFFFF { 0 } else { now_us + expiry_us };

    let st, perr = kboot_orm::db_prepare(db,
        "INSERT INTO kmq_pats (user_id, name, token_hash, expiry_at_us, created_at_us) VALUES (?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, user_id);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    let _ = kboot_orm::sqlite_bind_text(st, 3, hash_hex[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 4, exp_at as! i64);
    let _ = kboot_orm::sqlite_bind_int(st, 5, now_us as! i64);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        raw_token_out.clear();
        return identity_ctx::err_iggy(identity_ctx::ERR_PAT_ALREADY_EXISTS, "personal access token name already exists");
    }
    let _, eop = schema::next_meta_op(db, "pat.created", user_id, name, now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return schema::commit_uow(db, uow, evs);
}

@kboot_ddd::QueryHandlerSync("identity.list_pats")
fn qry_list_pats(db: const kboot_orm::Db&, user_id: u32,
                 out: identity_ctx::PersonalAccessTokenEntity[>..]&) -> kboot_ddd::DomainError {
    let st, err = kboot_orm::db_prepare(db,
        "SELECT user_id, name, token_hash, expiry_at_us FROM kmq_pats WHERE user_id = ? ORDER BY name ASC");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, user_id);
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let uid = kboot_orm::sqlite_col_int(st, 0) as! u32;
        var nm: u8[>..] = []; col_str(st, 1, nm);
        var th: u8[>..] = []; col_str(st, 2, th);
        let ex = kboot_orm::sqlite_col_int(st, 3) as! u64;
        out.push(identity_ctx::PersonalAccessTokenEntity {
            user_id: uid,
            name: kboot_ddd::clip(nm[..], 31),
            token_hash: kboot_ddd::clip(th[..], 127),
            expiry_at_us: ex,
        });
    }
    kboot_orm::sqlite_finalize(st);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("identity.delete_pat")
fn cmd_delete_pat(db: const kboot_orm::Db&, user_id: u32, name: const u8[:],
                  now_us: u64, corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let chk, cerr = kboot_orm::db_prepare(db, "SELECT 1 FROM kmq_pats WHERE user_id = ? AND name = ?");
    if kboot_ddd::is_err(cerr) { let _ = kboot_orm::db_rollback(db); return cerr; }
    let _ = kboot_orm::sqlite_bind_int(chk, 1, user_id);
    let _ = kboot_orm::sqlite_bind_text(chk, 2, name);
    let exists = kboot_orm::sqlite_step(chk) == kboot_orm::SQLITE_ROW;
    kboot_orm::sqlite_finalize(chk);
    if !exists {
        let _ = kboot_orm::db_rollback(db);
        return identity_ctx::err_iggy(identity_ctx::ERR_PAT_NOT_FOUND, "personal access token not found");
    }

    let st, err = kboot_orm::db_prepare(db, "DELETE FROM kmq_pats WHERE user_id = ? AND name = ?");
    if kboot_ddd::is_err(err) { let _ = kboot_orm::db_rollback(db); return err; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, user_id);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    let _, eop = schema::next_meta_op(db, "pat.deleted", user_id, name, now_us);
    if kboot_ddd::is_err(eop) { let _ = kboot_orm::db_rollback(db); return eop; }
    var evs = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return schema::commit_uow(db, uow, evs);
}

// Anchored in AuthJwtPatAndRbacSafety.tla (`ExpiredOrDeletedPatNeverAuthenticates`).
@kboot_ddd::CommandHandlerSync("identity.login_with_pat")
fn cmd_login_with_pat(db: const kboot_orm::Db&, raw_token: const u8[:], jwt_secret: const u8[:],
                      now_us: u64, user_out: identity_ctx::UserAggregate&,
                      jwt_out: u8[>..]&, expiry_out: u64&) -> kboot_ddd::DomainError {
    if raw_token.len == 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_PAT, "empty personal access token");
    }
    var thash: u8[>..] = [];
    crypto_kmq::hash_pat_token(raw_token, thash);
    let st, err = kboot_orm::db_prepare(db,
        "SELECT user_id, name, token_hash, expiry_at_us FROM kmq_pats WHERE token_hash = ?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, thash[..]);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_PAT, "invalid personal access token");
    }
    let uid = kboot_orm::sqlite_col_int(st, 0) as! u32;
    var nm: u8[>..] = []; col_str(st, 1, nm);
    let exp_us = kboot_orm::sqlite_col_int(st, 3) as! u64;
    kboot_orm::sqlite_finalize(st);

    let pat = identity_ctx::PersonalAccessTokenEntity {
        user_id: uid, name: kboot_ddd::clip(nm[..], 31),
        token_hash: kboot_ddd::clip(thash[..], 127), expiry_at_us: exp_us,
    };
    let perr = identity_ctx::pat_is_valid_at(pat, now_us);
    if kboot_ddd::is_err(perr) { return perr; }

    var u = identity_ctx::UserAggregate { .. };
    let found, qerr = qry_get_user_by_id(db, uid, u);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return identity_ctx::err_iggy(identity_ctx::ERR_USER_NOT_FOUND, "pat owner not found"); }
    let aerr = identity_ctx::user_can_authenticate(u);
    if kboot_ddd::is_err(aerr) { return aerr; }
    var jti: u8[>..] = [];
    crypto_kmq::jwt_issue(u.user_id, u.access_revision, jwt_secret, (now_us / 1000000) as! i64,
        crypto_kmq::JWT_DEFAULT_TTL_SEC, jwt_out, expiry_out, jti);
    user_out = u;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("identity.sweep_expired_pats")
fn cmd_sweep_expired_pats(db: const kboot_orm::Db&, now_us: u64) -> i64 {
    let st, err = kboot_orm::db_prepare(db, "DELETE FROM kmq_pats WHERE expiry_at_us > 0 AND expiry_at_us <= ?");
    if kboot_ddd::is_err(err) { return 0; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, now_us as! i64);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    let st2, e2 = kboot_orm::db_prepare(db, "DELETE FROM kmq_revoked_jwts WHERE expires_at_sec <= ?");
    if !kboot_ddd::is_err(e2) {
        let _ = kboot_orm::sqlite_bind_int(st2, 1, (now_us / 1000000) as! i64);
        let _ = kboot_orm::sqlite_step(st2);
        kboot_orm::sqlite_finalize(st2);
    }
    return 1;
}
