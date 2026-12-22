// Bounded Context: Identity & Access (Users, RBAC Permissions, PATs, IggyError Codes)
// Strict DDD Domain Layer: ZERO I/O, ZERO SQL, ZERO HTTP, ZERO OS/FFI.

namespace identity_ctx;

import std;
import kboot_ddd;

@kboot_ddd::BoundedContext("identity", "1.0")
struct IdentityContext {}

// ---------------------------------------------------------------------------
// Apache Iggy Numeric Error Codes (exact parity with core/common/iggy_error.rs)
// ---------------------------------------------------------------------------

let ERR_OK: u32                           = 0;
let ERR_ERROR: u32                        = 1;
let ERR_INVALID_CONFIGURATION: u32        = 2;
let ERR_INVALID_COMMAND: u32              = 3;
let ERR_INVALID_FORMAT: u32               = 4;
let ERR_FEATURE_UNAVAILABLE: u32          = 5;
let ERR_INVALID_NUMBER_VALUE: u32         = 10;
let ERR_UNAUTHENTICATED: u32              = 40;
let ERR_UNAUTHORIZED: u32                 = 41;
let ERR_INVALID_CREDENTIALS: u32          = 42;
let ERR_INVALID_USERNAME: u32             = 43;
let ERR_INVALID_PASSWORD: u32             = 44;
let ERR_USER_ALREADY_EXISTS: u32          = 45;
let ERR_USER_NOT_FOUND: u32               = 46;
let ERR_USER_INACTIVE: u32                = 47;
let ERR_CANNOT_DELETE_USER: u32           = 48;
let ERR_CANNOT_CHANGE_PERMISSIONS: u32    = 49;
let ERR_INVALID_PAT: u32                  = 50;
let ERR_PAT_EXPIRED: u32                  = 51;
let ERR_PAT_ALREADY_EXISTS: u32           = 52;
let ERR_PAT_NOT_FOUND: u32                = 53;
let ERR_MAX_PATS_REACHED: u32             = 54;
let ERR_INVALID_ENCRYPTION_KEY: u32       = 65;
let ERR_CANNOT_ENCRYPT_DATA: u32          = 66;
let ERR_CANNOT_DECRYPT_DATA: u32          = 67;
let ERR_CLIENT_NOT_FOUND: u32             = 100;
let ERR_INVALID_CLIENT_ID: u32            = 101;
let ERR_CLIENT_DISCONNECTED: u32          = 106;
let ERR_SESSION_EXPIRED: u32              = 107;
let ERR_SNAPSHOT_FILE_ERROR: u32          = 210;
let ERR_CLUSTER_OP_CONFLICT: u32          = 230;
let ERR_METADATA_HISTORY_CHANGED: u32     = 231;
let ERR_NOT_LEADER: u32                   = 232;
let ERR_QUORUM_UNAVAILABLE: u32           = 233;
let ERR_RATE_LIMITED: u32                 = 429;
let ERR_STREAM_ID_NOT_FOUND: u32          = 1009;
let ERR_STREAM_NAME_NOT_FOUND: u32        = 1010;
let ERR_STREAM_ALREADY_EXISTS: u32        = 1011;
let ERR_INVALID_STREAM_NAME: u32          = 1012;
let ERR_INVALID_STREAM_ID: u32            = 1013;
let ERR_TOPIC_ID_NOT_FOUND: u32           = 2009;
let ERR_TOPIC_NAME_NOT_FOUND: u32         = 2010;
let ERR_TOPIC_ALREADY_EXISTS: u32         = 2011;
let ERR_INVALID_TOPIC_NAME: u32           = 2012;
let ERR_INVALID_TOPIC_ID: u32             = 2013;
let ERR_INVALID_REPLICATION_FACTOR: u32   = 2015;
let ERR_INVALID_COMPRESSION: u32          = 2017;
let ERR_MAX_TOPIC_SIZE_EXCEEDED: u32      = 2018;
let ERR_PARTITION_NOT_FOUND: u32          = 3007;
let ERR_INVALID_PARTITIONS_COUNT: u32     = 3008;
let ERR_PARTITION_NOT_OWNED: u32          = 3009;
let ERR_SEGMENT_NOT_FOUND: u32            = 4000;
let ERR_SEGMENT_CLOSED: u32               = 4001;
let ERR_INVALID_SEGMENT_SIZE: u32         = 4002;
let ERR_CANNOT_APPEND_MESSAGE: u32        = 4005;
let ERR_INVALID_MESSAGES_COUNT: u32       = 4007;
let ERR_INVALID_PAYLOAD_LENGTH: u32       = 4008;
let ERR_EMPTY_MESSAGE_PAYLOAD: u32        = 4009;
let ERR_TOO_BIG_MESSAGE_PAYLOAD: u32      = 4010;
let ERR_TOO_MANY_MESSAGES: u32            = 4011;
let ERR_INVALID_MESSAGE_CHECKSUM: u32     = 4012;
let ERR_INVALID_KEY_VALUE_LENGTH: u32     = 4013;
let ERR_INVALID_OFFSET: u32               = 4014;
let ERR_CONSUMER_OFFSET_NOT_FOUND: u32    = 4015;
let ERR_INVALID_CONSUMER_KIND: u32        = 4016;
let ERR_DEFERRED_POLL_CAPACITY: u32       = 4017;
let ERR_CG_ID_NOT_FOUND: u32              = 5000;
let ERR_CG_NAME_NOT_FOUND: u32            = 5001;
let ERR_CG_ALREADY_EXISTS: u32            = 5002;
let ERR_INVALID_CG_NAME: u32              = 5003;
let ERR_CG_MEMBER_NOT_FOUND: u32          = 5004;
let ERR_CG_MEMBER_ALREADY_JOINED: u32     = 5005;
let ERR_STALE_CG_GENERATION: u32          = 5006;
let ERR_CANNOT_CREATE_JWT: u32            = 6002;
let ERR_INVALID_JWT: u32                  = 6003;
let ERR_JWT_MISSING: u32                  = 6004;
let ERR_JWT_EXPIRED: u32                  = 6005;
let ERR_INVALID_OPTION_KEY: u32           = 6010;
let ERR_INVALID_OPTION_VALUE: u32         = 6011;

let ROOT_USER_ID: u32 = 0;
let DEFAULT_ROOT_USERNAME: const u8[:] = "iggy";
let DEFAULT_ROOT_PASSWORD: const u8[:] = "iggy";
let MAX_PATS_PER_USER: i64 = 100;

let USER_STATUS_ACTIVE: u8   = 1;
let USER_STATUS_INACTIVE: u8 = 2;

fn iggy_code_name(code: u32) -> const u8[:] {
    if code == ERR_OK { return "ok"; }
    if code == ERR_INVALID_COMMAND { return "invalid_command"; }
    if code == ERR_INVALID_FORMAT { return "invalid_format"; }
    if code == ERR_FEATURE_UNAVAILABLE { return "feature_unavailable"; }
    if code == ERR_UNAUTHENTICATED { return "unauthenticated"; }
    if code == ERR_UNAUTHORIZED { return "unauthorized"; }
    if code == ERR_INVALID_CREDENTIALS { return "invalid_credentials"; }
    if code == ERR_INVALID_USERNAME { return "invalid_username"; }
    if code == ERR_INVALID_PASSWORD { return "invalid_password"; }
    if code == ERR_USER_ALREADY_EXISTS { return "user_already_exists"; }
    if code == ERR_USER_NOT_FOUND { return "user_not_found"; }
    if code == ERR_USER_INACTIVE { return "user_inactive"; }
    if code == ERR_CANNOT_DELETE_USER { return "cannot_delete_user"; }
    if code == ERR_CANNOT_CHANGE_PERMISSIONS { return "cannot_change_permissions"; }
    if code == ERR_INVALID_PAT { return "invalid_personal_access_token"; }
    if code == ERR_PAT_EXPIRED { return "personal_access_token_expired"; }
    if code == ERR_PAT_ALREADY_EXISTS { return "personal_access_token_already_exists"; }
    if code == ERR_PAT_NOT_FOUND { return "personal_access_token_not_found"; }
    if code == ERR_MAX_PATS_REACHED { return "max_personal_access_tokens_reached"; }
    if code == ERR_CLIENT_NOT_FOUND { return "client_not_found"; }
    if code == ERR_SESSION_EXPIRED { return "session_expired"; }
    if code == ERR_STREAM_ID_NOT_FOUND { return "stream_id_not_found"; }
    if code == ERR_STREAM_NAME_NOT_FOUND { return "stream_name_not_found"; }
    if code == ERR_STREAM_ALREADY_EXISTS { return "stream_already_exists"; }
    if code == ERR_INVALID_STREAM_NAME { return "invalid_stream_name"; }
    if code == ERR_TOPIC_ID_NOT_FOUND { return "topic_id_not_found"; }
    if code == ERR_TOPIC_NAME_NOT_FOUND { return "topic_name_not_found"; }
    if code == ERR_TOPIC_ALREADY_EXISTS { return "topic_already_exists"; }
    if code == ERR_INVALID_TOPIC_NAME { return "invalid_topic_name"; }
    if code == ERR_MAX_TOPIC_SIZE_EXCEEDED { return "max_topic_size_exceeded"; }
    if code == ERR_PARTITION_NOT_FOUND { return "partition_not_found"; }
    if code == ERR_INVALID_PARTITIONS_COUNT { return "invalid_partitions_count"; }
    if code == ERR_SEGMENT_NOT_FOUND { return "segment_not_found"; }
    if code == ERR_INVALID_MESSAGES_COUNT { return "invalid_messages_count"; }
    if code == ERR_EMPTY_MESSAGE_PAYLOAD { return "empty_message_payload"; }
    if code == ERR_TOO_BIG_MESSAGE_PAYLOAD { return "too_big_message_payload"; }
    if code == ERR_INVALID_MESSAGE_CHECKSUM { return "invalid_message_checksum"; }
    if code == ERR_INVALID_OFFSET { return "invalid_offset"; }
    if code == ERR_CONSUMER_OFFSET_NOT_FOUND { return "consumer_offset_not_found"; }
    if code == ERR_INVALID_CONSUMER_KIND { return "invalid_consumer_kind"; }
    if code == ERR_DEFERRED_POLL_CAPACITY { return "deferred_poll_capacity_exceeded"; }
    if code == ERR_CG_ID_NOT_FOUND { return "consumer_group_id_not_found"; }
    if code == ERR_CG_NAME_NOT_FOUND { return "consumer_group_name_not_found"; }
    if code == ERR_CG_ALREADY_EXISTS { return "consumer_group_already_exists"; }
    if code == ERR_INVALID_CG_NAME { return "invalid_consumer_group_name"; }
    if code == ERR_CG_MEMBER_NOT_FOUND { return "consumer_group_member_not_found"; }
    if code == ERR_CG_MEMBER_ALREADY_JOINED { return "consumer_group_member_already_joined"; }
    if code == ERR_STALE_CG_GENERATION { return "stale_consumer_group_generation"; }
    if code == ERR_INVALID_JWT { return "invalid_jwt"; }
    if code == ERR_JWT_MISSING { return "jwt_missing"; }
    if code == ERR_JWT_EXPIRED { return "jwt_expired"; }
    if code == ERR_INVALID_OPTION_KEY { return "invalid_option_key"; }
    if code == ERR_INVALID_OPTION_VALUE { return "invalid_option_value"; }
    if code == ERR_CLUSTER_OP_CONFLICT { return "cluster_operation_conflict"; }
    if code == ERR_NOT_LEADER { return "not_leader"; }
    if code == ERR_QUORUM_UNAVAILABLE { return "quorum_unavailable"; }
    if code == ERR_RATE_LIMITED { return "rate_limited"; }
    return "error";
}

fn iggy_http_status(code: u32) -> i32 {
    if code == ERR_OK { return 200; }
    if code == ERR_ERROR || code == ERR_SNAPSHOT_FILE_ERROR || code == ERR_CANNOT_APPEND_MESSAGE { return 500; }
    if code == ERR_USER_NOT_FOUND || code == ERR_PAT_NOT_FOUND || code == ERR_CLIENT_NOT_FOUND ||
       code == ERR_STREAM_ID_NOT_FOUND || code == ERR_STREAM_NAME_NOT_FOUND ||
       code == ERR_TOPIC_ID_NOT_FOUND || code == ERR_TOPIC_NAME_NOT_FOUND ||
       code == ERR_PARTITION_NOT_FOUND || code == ERR_SEGMENT_NOT_FOUND ||
       code == ERR_CONSUMER_OFFSET_NOT_FOUND || code == ERR_CG_ID_NOT_FOUND ||
       code == ERR_CG_NAME_NOT_FOUND || code == ERR_CG_MEMBER_NOT_FOUND {
        return 404;
    }
    if code == ERR_UNAUTHENTICATED || code == ERR_INVALID_CREDENTIALS ||
       code == ERR_INVALID_JWT || code == ERR_JWT_MISSING || code == ERR_JWT_EXPIRED ||
       code == ERR_INVALID_PAT || code == ERR_PAT_EXPIRED || code == ERR_SESSION_EXPIRED {
        return 401;
    }
    if code == ERR_UNAUTHORIZED || code == ERR_USER_INACTIVE ||
       code == ERR_CANNOT_DELETE_USER || code == ERR_CANNOT_CHANGE_PERMISSIONS {
        return 403;
    }
    if code == ERR_USER_ALREADY_EXISTS || code == ERR_PAT_ALREADY_EXISTS ||
       code == ERR_STREAM_ALREADY_EXISTS || code == ERR_TOPIC_ALREADY_EXISTS ||
       code == ERR_CG_ALREADY_EXISTS || code == ERR_CG_MEMBER_ALREADY_JOINED ||
       code == ERR_STALE_CG_GENERATION || code == ERR_CLUSTER_OP_CONFLICT ||
       code == ERR_METADATA_HISTORY_CHANGED {
        return 409;
    }
    if code == ERR_RATE_LIMITED {
        return 429;
    }
    if code == ERR_DEFERRED_POLL_CAPACITY || code == ERR_NOT_LEADER || code == ERR_QUORUM_UNAVAILABLE {
        return 503;
    }
    return 400;
}

fn err_iggy(code: u32, msg: const u8[:]) -> kboot_ddd::DomainError {
    var code_s: u8[>..] = [];
    format(code_s, code);
    let st = iggy_http_status(code);
    if st == 404 { return kboot_ddd::err_not_found(code_s[..], msg); }
    if st == 401 {
        return kboot_ddd::DomainError {
            kind: kboot_ddd::ErrorKind.Unauthorized,
            code: kboot_ddd::clip(code_s[..], 63),
            message: kboot_ddd::clip(msg, 255),
            field: "",
        };
    }
    if st == 403 {
        return kboot_ddd::DomainError {
            kind: kboot_ddd::ErrorKind.Forbidden,
            code: kboot_ddd::clip(code_s[..], 63),
            message: kboot_ddd::clip(msg, 255),
            field: "",
        };
    }
    if st == 409 { return kboot_ddd::err_conflict(code_s[..], msg); }
    return kboot_ddd::DomainError {
        kind: kboot_ddd::ErrorKind.Validation,
        code: kboot_ddd::clip(code_s[..], 63),
        message: kboot_ddd::clip(msg, 255),
        field: "",
    };
}

fn domain_err_code(e: const kboot_ddd::DomainError&) -> u32 {
    if !kboot_ddd::is_err(e) { return ERR_OK; }
    let v, ok = parse_int(e.code[..], 10);
    if ok && v > 0 { return v as! u32; }
    return match e.kind {
        None => ERR_OK,
        NotFound => ERR_ERROR,
        Unauthorized => ERR_UNAUTHENTICATED,
        Forbidden => ERR_UNAUTHORIZED,
        Conflict => ERR_ERROR,
        _ => ERR_INVALID_FORMAT,
    };
}

// ---------------------------------------------------------------------------
// Value Objects & Validation Invariants
// ---------------------------------------------------------------------------

@kboot_ddd::Invariant("valid_username")
fn username_valid(name: const u8[:]) -> bool {
    if name.len < 3 || name.len > 50 { return false; }
    for c in name {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if !ok { return false; }
    }
    return true;
}

@kboot_ddd::Invariant("valid_password")
fn password_valid(pw: const u8[:]) -> bool {
    return pw.len >= 3 && pw.len <= 100;
}

@kboot_ddd::Invariant("valid_pat_name")
fn pat_name_valid(name: const u8[:]) -> bool {
    if name.len < 3 || name.len > 30 { return false; }
    for c in name {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if !ok { return false; }
    }
    return true;
}

// ---------------------------------------------------------------------------
// RBAC Permissions Value Object & Apache Iggy Implication Hierarchy
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("GlobalPermissions")
struct GlobalPermissions {
    manage_servers: bool = false,
    read_servers: bool = false,
    manage_users: bool = false,
    read_users: bool = false,
    manage_streams: bool = false,
    read_streams: bool = false,
    manage_topics: bool = false,
    read_topics: bool = false,
    poll_messages: bool = false,
    send_messages: bool = false,
}

@kboot_ddd::ValueObject("TopicPermissions")
struct TopicPermissions {
    topic_id: u32 = 0,
    manage_topic: bool = false,
    read_topic: bool = false,
    poll_messages: bool = false,
    send_messages: bool = false,
}

@kboot_ddd::ValueObject("StreamPermissions")
struct StreamPermissions {
    stream_id: u32 = 0,
    manage_stream: bool = false,
    read_stream: bool = false,
    manage_topics: bool = false,
    read_topics: bool = false,
    poll_messages: bool = false,
    send_messages: bool = false,
    topic_count: i64 = 0,
    topics: TopicPermissions[16] = [TopicPermissions { .. }; 16],
}

@kboot_ddd::ValueObject("Permissions")
struct Permissions {
    has_permissions: bool = false,
    global: GlobalPermissions = GlobalPermissions { .. },
    stream_count: i64 = 0,
    streams: StreamPermissions[16] = [StreamPermissions { .. }; 16],
}

fn root_permissions() -> Permissions {
    return Permissions {
        has_permissions: true,
        global: GlobalPermissions {
            manage_servers: true,
            read_servers: true,
            manage_users: true,
            read_users: true,
            manage_streams: true,
            read_streams: true,
            manage_topics: true,
            read_topics: true,
            poll_messages: true,
            send_messages: true,
        },
        ..
    };
}

fn find_stream_perm(p: const Permissions&, stream_id: u32) -> i64 {
    for i in p.stream_count {
        if p.streams[i].stream_id == stream_id { return i; }
    }
    return -1;
}

fn find_topic_perm(sp: const StreamPermissions&, topic_id: u32) -> i64 {
    for i in sp.topic_count {
        if sp.topics[i].topic_id == topic_id { return i; }
    }
    return -1;
}

@kboot_ddd::Policy("server", "manage")
fn can_manage_servers(user_id: u32, p: const Permissions&) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    return p.has_permissions && p.global.manage_servers;
}

@kboot_ddd::Policy("server", "read")
fn can_read_servers(user_id: u32, p: const Permissions&) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    return p.has_permissions && (p.global.manage_servers || p.global.read_servers);
}

@kboot_ddd::Policy("user", "manage")
fn can_manage_users(user_id: u32, p: const Permissions&) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    return p.has_permissions && p.global.manage_users;
}

@kboot_ddd::Policy("user", "read")
fn can_read_users(user_id: u32, p: const Permissions&) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    return p.has_permissions && (p.global.manage_users || p.global.read_users);
}

@kboot_ddd::Policy("stream", "manage_all")
fn can_manage_streams(user_id: u32, p: const Permissions&) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    return p.has_permissions && p.global.manage_streams;
}

@kboot_ddd::Policy("stream", "read_all")
fn can_read_streams(user_id: u32, p: const Permissions&) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    return p.has_permissions && (p.global.manage_streams || p.global.read_streams);
}

@kboot_ddd::Policy("stream", "manage")
fn can_manage_stream(user_id: u32, p: const Permissions&, stream_id: u32) -> bool {
    if can_manage_streams(user_id, p) { return true; }
    if !p.has_permissions { return false; }
    let si = find_stream_perm(p, stream_id);
    return si >= 0 && p.streams[si].manage_stream;
}

@kboot_ddd::Policy("stream", "read")
fn can_read_stream(user_id: u32, p: const Permissions&, stream_id: u32) -> bool {
    if can_read_streams(user_id, p) { return true; }
    if !p.has_permissions { return false; }
    let si = find_stream_perm(p, stream_id);
    return si >= 0 && (p.streams[si].manage_stream || p.streams[si].read_stream);
}

@kboot_ddd::Policy("topic", "manage")
fn can_manage_topic(user_id: u32, p: const Permissions&, stream_id: u32, topic_id: u32) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    if !p.has_permissions { return false; }
    if p.global.manage_streams || p.global.manage_topics { return true; }
    let si = find_stream_perm(p, stream_id);
    if si < 0 { return false; }
    if p.streams[si].manage_stream || p.streams[si].manage_topics { return true; }
    let ti = find_topic_perm(p.streams[si], topic_id);
    return ti >= 0 && p.streams[si].topics[ti].manage_topic;
}

@kboot_ddd::Policy("topic", "manage_in_stream")
fn can_manage_topics(user_id: u32, p: const Permissions&, stream_id: u32) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    if !p.has_permissions { return false; }
    if p.global.manage_streams || p.global.manage_topics { return true; }
    let si = find_stream_perm(p, stream_id);
    return si >= 0 && (p.streams[si].manage_stream || p.streams[si].manage_topics);
}

@kboot_ddd::Policy("topic", "read")
fn can_read_topic(user_id: u32, p: const Permissions&, stream_id: u32, topic_id: u32) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    if !p.has_permissions { return false; }
    if p.global.manage_streams || p.global.read_streams || p.global.manage_topics || p.global.read_topics {
        return true;
    }
    let si = find_stream_perm(p, stream_id);
    if si < 0 { return false; }
    if p.streams[si].manage_stream || p.streams[si].read_stream ||
       p.streams[si].manage_topics || p.streams[si].read_topics {
        return true;
    }
    let ti = find_topic_perm(p.streams[si], topic_id);
    return ti >= 0 && (p.streams[si].topics[ti].manage_topic || p.streams[si].topics[ti].read_topic);
}

@kboot_ddd::Policy("message", "poll")
fn can_poll_messages(user_id: u32, p: const Permissions&, stream_id: u32, topic_id: u32) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    if !p.has_permissions { return false; }
    if p.global.manage_streams || p.global.read_streams || p.global.manage_topics ||
       p.global.read_topics || p.global.poll_messages {
        return true;
    }
    let si = find_stream_perm(p, stream_id);
    if si < 0 { return false; }
    if p.streams[si].manage_stream || p.streams[si].read_stream ||
       p.streams[si].manage_topics || p.streams[si].read_topics ||
       p.streams[si].poll_messages {
        return true;
    }
    let ti = find_topic_perm(p.streams[si], topic_id);
    return ti >= 0 && (p.streams[si].topics[ti].manage_topic ||
                       p.streams[si].topics[ti].read_topic ||
                       p.streams[si].topics[ti].poll_messages);
}

@kboot_ddd::Policy("message", "send")
fn can_send_messages(user_id: u32, p: const Permissions&, stream_id: u32, topic_id: u32) -> bool {
    if user_id == ROOT_USER_ID { return true; }
    if !p.has_permissions { return false; }
    if p.global.manage_streams || p.global.manage_topics || p.global.send_messages {
        return true;
    }
    let si = find_stream_perm(p, stream_id);
    if si < 0 { return false; }
    if p.streams[si].manage_stream || p.streams[si].manage_topics || p.streams[si].send_messages {
        return true;
    }
    let ti = find_topic_perm(p.streams[si], topic_id);
    return ti >= 0 && (p.streams[si].topics[ti].manage_topic || p.streams[si].topics[ti].send_messages);
}

// ---------------------------------------------------------------------------
// Domain Aggregates, Entities & Events
// ---------------------------------------------------------------------------

@kboot_ddd::DomainEventMeta("identity.user_created", 1)
struct UserCreatedEvent { user_id: u32 = 0, username: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("identity.user_deleted", 1)
struct UserDeletedEvent { user_id: u32 = 0 }

@kboot_ddd::DomainEventMeta("identity.pat_created", 1)
struct PatCreatedEvent { user_id: u32 = 0, name: u8[..31] = "" }

@kboot_ddd::Aggregate("User", "identity")
struct UserAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    user_id: u32 = 0,
    username: u8[..63] = "",
    password_hash: u8[..255] = "",
    status: u8 = USER_STATUS_ACTIVE,
    created_at_us: u64 = 0,
    access_revision: u64 = 1,
    permissions: Permissions = Permissions { .. },
    options_json: u8[..1023] = "{}",
}

@kboot_ddd::Entity("PersonalAccessToken")
struct PersonalAccessTokenEntity {
    user_id: u32 = 0,
    name: u8[..31] = "",
    token_hash: u8[..127] = "",
    expiry_at_us: u64 = 0, // 0 = never expires
}

@kboot_ddd::Invariant("user_active_for_auth")
fn user_can_authenticate(u: const UserAggregate&) -> kboot_ddd::DomainError {
    if u.status != USER_STATUS_ACTIVE {
        return err_iggy(ERR_USER_INACTIVE, "user account is inactive");
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("pat_not_expired")
fn pat_is_valid_at(pat: const PersonalAccessTokenEntity&, now_us: u64) -> kboot_ddd::DomainError {
    if pat.expiry_at_us > 0 && now_us >= pat.expiry_at_us {
        return err_iggy(ERR_PAT_EXPIRED, "personal access token expired");
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("root_immutable_protection")
fn validate_delete_user(target_id: u32) -> kboot_ddd::DomainError {
    if target_id == ROOT_USER_ID {
        return err_iggy(ERR_CANNOT_DELETE_USER, "cannot delete root user");
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("root_permissions_immutable")
fn validate_change_permissions(target_id: u32) -> kboot_ddd::DomainError {
    if target_id == ROOT_USER_ID {
        return err_iggy(ERR_CANNOT_CHANGE_PERMISSIONS, "cannot change root user permissions");
    }
    return kboot_ddd::ok_err();
}

fn user_create(user_id: u32, username: const u8[:], pw_hash: const u8[:],
               status: u8, perms: const Permissions&, now_us: u64,
               events: kboot_ddd::EventCollector&,
               corr: const kboot_ddd::CorrelationContext&) -> UserAggregate, kboot_ddd::DomainError {
    if !username_valid(username) {
        return UserAggregate { .. }, err_iggy(ERR_INVALID_USERNAME, "username must be 3..50 valid chars");
    }
    if pw_hash.len == 0 {
        return UserAggregate { .. }, err_iggy(ERR_INVALID_PASSWORD, "password hash required");
    }
    let st = if status == USER_STATUS_INACTIVE { USER_STATUS_INACTIVE } else { USER_STATUS_ACTIVE };
    var u = UserAggregate {
        meta: kboot_ddd::aggregate_create("usr"),
        user_id: user_id,
        username: kboot_ddd::clip(username, 63),
        password_hash: kboot_ddd::clip(pw_hash, 255),
        status: st,
        created_at_us: now_us,
        access_revision: 1,
        permissions: perms,
        options_json: "{}",
    };
    var pl: u8[>..] = [];
    format(pl, "{\"user_id\":", user_id, ",\"username\":\"", u.username[..], "\"}");
    let _ = kboot_ddd::collector_record(events, "identity.user_created", "User", u.meta, corr, pl[..]);
    return u, kboot_ddd::ok_err();
}
