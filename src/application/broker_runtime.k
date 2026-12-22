// Runtime configuration and replication decisions shared by both transports.
namespace broker_runtime;

import kboot_ddd;
import src.domain.cluster_ctx;
import src.domain.identity_ctx;
import src.infrastructure.crypto_kmq;
import src.infrastructure.schema;
import src.infrastructure.vsr_replicator;
import src.application.system_service;

struct ServerCtx {
    data_dir: u8[..255] = "./local_data",
    db_path: u8[..255] = "./local_data/meta.db",
    jwt_secret: u8[..127] = "",
    start_time_us: u64 = 0,
    enc: crypto_kmq::EncryptionConfig = crypto_kmq::EncryptionConfig { .. },
    cluster: cluster_ctx::ClusterRuntimeConfig = cluster_ctx::ClusterRuntimeConfig { .. },
    root_user: u8[..63] = "iggy",
    root_pass: u8[..63] = "iggy",
    max_batch_bytes: u64 = 0,
    require_client_cert: bool = false,
}

fn local_node_role(db: const schema::BrokerStore&, cfg: const cluster_ctx::ClusterRuntimeConfig&) -> u8 {
    if cfg.peer_count == 0 && cfg.role == cluster_ctx::NODE_ROLE_LEADER {
        return cluster_ctx::NODE_ROLE_LEADER;
    }
    var vsr = cluster_ctx::VsrMetadataState { .. };
    if !system_service::qry_local_vsr_state(db.connection, vsr) { return cluster_ctx::NODE_ROLE_FOLLOWER; }
    return if vsr.primary_node_id == cfg.node_id { cluster_ctx::NODE_ROLE_LEADER } else { cluster_ctx::NODE_ROLE_FOLLOWER };
}

fn replicate_command(ctx: const ServerCtx&, db: const schema::BrokerStore&,
                      cmd_code: u32, body: const u8[:]) -> kboot_ddd::DomainError {
    if ctx.cluster.peer_count <= 0 { return kboot_ddd::ok_err(); }
    var vsr = cluster_ctx::VsrMetadataState { .. };
    if !system_service::qry_local_vsr_state(db.connection, vsr) {
        return identity_ctx::err_iggy(identity_ctx::ERR_ERROR, "cluster state unavailable");
    }
    return vsr_replicator::replicate_vsr_cmd(ctx.cluster, vsr.view, ctx.root_user[..], ctx.root_pass[..], cmd_code, body);
}
