// Bounded Context: Consumer Group & Cooperative Rebalancing
// Strict DDD Domain Layer: ZERO I/O, ZERO SQL, ZERO HTTP, ZERO OS/FFI.

namespace consumer_group_ctx;

import std;
import kboot_ddd;
import src.domain.identity_ctx;
import src.domain.stream_ctx;

@kboot_ddd::BoundedContext("consumer_group", "1.0")
struct ConsumerGroupContext {}

let MAX_CG_MEMBERS: i64 = 64;
let MAX_ASSIGNED_PARTS: i64 = 256;

let SYNC_STATE_STABLE: u8      = 1;
let SYNC_STATE_REBALANCING: u8 = 2;

@kboot_ddd::Entity("GroupMember")
struct GroupMemberEntity {
    client_id: u32 = 0,
    session_id: u64 = 0,
    generation: u32 = 0,
    assigned_count: i64 = 0,
    assigned_partitions: u32[256] = [0; 256],
    revoked_count: i64 = 0,
    revoked_partitions: u32[256] = [0; 256],
}

@kboot_ddd::Aggregate("ConsumerGroup", "consumer_group")
struct ConsumerGroupAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    stream_id: u32 = 0,
    topic_id: u32 = 0,
    group_id: u32 = 0,
    name: u8[..255] = "",
    partitions_count: u32 = 0,
    generation: u32 = 1,
    rebalancing: bool = false,
    member_count: i64 = 0,
    members: GroupMemberEntity[64] = [GroupMemberEntity { .. }; 64],
}

@kboot_ddd::ValueObject("ConsumerOffsetInfo")
struct ConsumerOffsetInfo {
    partition_id: u32 = 0,
    current_offset: u64 = 0,
    stored_offset: u64 = 0,
}

fn cg_create(stream_id: u32, topic_id: u32, group_id: u32, name: const u8[:],
             partitions_count: u32, events: kboot_ddd::EventCollector&,
             corr: const kboot_ddd::CorrelationContext&) -> ConsumerGroupAggregate, kboot_ddd::DomainError {
    if !stream_ctx::resource_name_valid(name) {
        return ConsumerGroupAggregate { .. }, identity_ctx::err_iggy(identity_ctx::ERR_INVALID_CG_NAME, "invalid consumer group name");
    }
    var cg = ConsumerGroupAggregate {
        meta: kboot_ddd::aggregate_create("cg"),
        stream_id: stream_id,
        topic_id: topic_id,
        group_id: group_id,
        name: kboot_ddd::clip(name, 255),
        partitions_count: partitions_count,
        generation: 1,
        ..
    };
    var pl: u8[>..] = [];
    format(pl, "{\"stream_id\":", stream_id, ",\"topic_id\":", topic_id, ",\"group_id\":", group_id, "}");
    let _ = kboot_ddd::collector_record(events, "consumer_group.created", "ConsumerGroup", cg.meta, corr, pl[..]);
    return cg, kboot_ddd::ok_err();
}

fn cg_find_member(cg: const ConsumerGroupAggregate&, client_id: u32) -> i64 {
    for i in cg.member_count {
        if cg.members[i].client_id == client_id { return i; }
    }
    return -1;
}

// Deterministic cooperative rebalance:
// 1. Sorts active members by client_id ascending.
// 2. Computes target round-robin partition assignment: partition p -> member[p % member_count].
// 3. Any partition moving away from a member is recorded in `revoked_partitions`.
// 4. Bumps `generation` monotonically for cooperative fencing.
// Anchored in ConsumerGroupRebalanceFencing.tla (`DisjointPartitionOwnership`, `MonotonicGroupGeneration`).
@kboot_ddd::Invariant("cooperative_rebalance_disjoint")
fn cg_rebalance(cg: ConsumerGroupAggregate&) {
    cg.generation += 1;
    let mc = cg.member_count;
    if mc == 0 {
        cg.rebalancing = false;
        return;
    }
    // Sort members by client_id ascending for deterministic assignment across restarts/nodes
    for i in mc {
        var j = i + 1;
        while j < mc {
            if cg.members[j].client_id < cg.members[i].client_id {
                let tmp = cg.members[i];
                cg.members[i] = cg.members[j];
                cg.members[j] = tmp;
            }
            j += 1;
        }
    }
    let pcnt = if (cg.partitions_count as i64) > MAX_ASSIGNED_PARTS { MAX_ASSIGNED_PARTS } else { cg.partitions_count as i64 };
    var any_revoked = false;
    for mi in mc {
        var old_parts: u32[256] = [0; 256];
        let old_cnt = cg.members[mi].assigned_count;
        for k in old_cnt { old_parts[k] = cg.members[mi].assigned_partitions[k]; }

        cg.members[mi].assigned_count = 0;
        cg.members[mi].revoked_count = 0;
        cg.members[mi].generation = cg.generation;

        // Assign partitions p where (p % mc) == mi
        for p in pcnt {
            if (p % mc) == mi {
                let ac = cg.members[mi].assigned_count;
                cg.members[mi].assigned_partitions[ac] = p as! u32;
                cg.members[mi].assigned_count = ac + 1;
            }
        }
        // Compute revocations: in old_parts but not in new assigned_partitions
        for k in old_cnt {
            let op = old_parts[k];
            var still_owned = false;
            for a in cg.members[mi].assigned_count {
                if cg.members[mi].assigned_partitions[a] == op { still_owned = true; break; }
            }
            if !still_owned {
                let rc = cg.members[mi].revoked_count;
                cg.members[mi].revoked_partitions[rc] = op;
                cg.members[mi].revoked_count = rc + 1;
                any_revoked = true;
            }
        }
    }
    cg.rebalancing = any_revoked;
}

fn cg_join(cg: ConsumerGroupAggregate&, client_id: u32, session_id: u64) -> kboot_ddd::DomainError {
    if cg_find_member(cg, client_id) >= 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_CG_MEMBER_ALREADY_JOINED, "client already joined consumer group");
    }
    if cg.member_count >= MAX_CG_MEMBERS {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "consumer group member limit reached");
    }
    let idx = cg.member_count;
    cg.members[idx] = GroupMemberEntity {
        client_id: client_id,
        session_id: session_id,
        generation: cg.generation,
        ..
    };
    cg.member_count = idx + 1;
    cg_rebalance(cg);
    return kboot_ddd::ok_err();
}

fn cg_leave(cg: ConsumerGroupAggregate&, client_id: u32) -> kboot_ddd::DomainError {
    let idx = cg_find_member(cg, client_id);
    if idx < 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_CG_MEMBER_NOT_FOUND, "client is not a member of consumer group");
    }
    let last = cg.member_count - 1;
    if idx != last {
        cg.members[idx] = cg.members[last];
    }
    cg.members[last] = GroupMemberEntity { .. };
    cg.member_count = last;
    cg_rebalance(cg);
    return kboot_ddd::ok_err();
}

// Check cooperative fencing before allowing a consumer-group poll or commit on a partition.
// Anchored in ConsumerGroupRebalanceFencing.tla (`StaleGenerationFenced`).
@kboot_ddd::Invariant("cg_fencing_check")
fn cg_verify_member_ownership(cg: const ConsumerGroupAggregate&, client_id: u32,
                              claimed_generation: u32, partition_id: u32) -> kboot_ddd::DomainError {
    let idx = cg_find_member(cg, client_id);
    if idx < 0 {
        return identity_ctx::err_iggy(identity_ctx::ERR_CG_MEMBER_NOT_FOUND, "client not joined to consumer group");
    }
    if claimed_generation > 0 && claimed_generation != cg.generation {
        return identity_ctx::err_iggy(identity_ctx::ERR_STALE_CG_GENERATION, "stale consumer group generation");
    }
    let m = cg.members[idx];
    for i in m.assigned_count {
        if m.assigned_partitions[i] == partition_id {
            return kboot_ddd::ok_err();
        }
    }
    return identity_ctx::err_iggy(identity_ctx::ERR_PARTITION_NOT_OWNED, "partition is not assigned to this group member");
}

// Validate consumer offset store against partition bounds.
// Anchored in ConsumerOffsetMonotonicityAndCommit.tla (`StoredOffsetWithinBounds`).
@kboot_ddd::Invariant("consumer_offset_bounds")
fn validate_consumer_offset_store(has_messages: bool, current_offset: u64,
                                  new_offset: u64) -> kboot_ddd::DomainError {
    if !has_messages {
        if new_offset > 0 {
            return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_OFFSET, "cannot store non-zero offset on empty partition");
        }
        return kboot_ddd::ok_err();
    }
    if new_offset > current_offset {
        return identity_ctx::err_iggy(identity_ctx::ERR_INVALID_OFFSET, "consumer offset exceeds partition current_offset");
    }
    return kboot_ddd::ok_err();
}

fn cg_assignment_hash(m: const GroupMemberEntity&) -> u64 {
    var h: u64 = 14695981039346656037;
    h ^= m.generation as u64;
    h = h * 1099511628211;
    for i in m.assigned_count {
        h ^= m.assigned_partitions[i] as u64;
        h = h * 1099511628211;
    }
    return h;
}
