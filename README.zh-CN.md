# KMQ — 100% 纯 K 语言企业级消息流中间件

[English](README.md) | 简体中文 · [架构与验证文档](ARCHITECTURE.md) · [GitHub Actions](https://github.com/kense-labs/kmq/actions/workflows/release.yml) · [Releases](https://github.com/kense-labs/kmq/releases/latest)

**基于 100% 纯 K 语言编写、单二进制交付、经 TLA+ 形式化验证的企业 GA 级 Apache Iggy 等价实现——严格遵循四层 KBoot DDD 架构，零 C 胶水、零 Rust、零 OpenSSL。**

> **1.0 MB 原生单二进制 · 12–20 ms 冷启动 · 33.5 MB 空闲内存 · 217 万+ msg/s TCP 拉取（超越 `iggy-server --release` 5.8 倍） · 同机实测 11/11 全维度胜出 · 161/161（100.00%）全平台实时 E2E 覆盖率 · 3 节点 Quorum 投票 VSR 高可用与未提交尾日志截断 · 有界流式冷读引擎 · 可配置 `--fsync-mode` · TLS 1.3 证书零中断热重载 · 13 份 TLA+ 形式化规约（50/50 不变量、50/50 变异体全杀、0 逃生舱）**

---

## 安装预编译二进制

前往 [GitHub Releases](https://github.com/kense-labs/kmq/releases/latest) 下载对应平台压缩包（`linux-x64`、`linux-arm64` 或 `macos-arm64`）：

```bash
# 示例：macOS ARM64（按需替换为 linux-x64 或 linux-arm64）
TAG=v0.13.0
PLATFORM=macos-arm64
curl -fsSLO "https://github.com/kense-labs/kmq/releases/download/${TAG}/kmq-${TAG}-${PLATFORM}.tar.gz"
curl -fsSLO "https://github.com/kense-labs/kmq/releases/download/${TAG}/SHA256SUMS"
grep "kmq-${TAG}-${PLATFORM}.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar xzf "kmq-${TAG}-${PLATFORM}.tar.gz"
./kmq-${TAG}-${PLATFORM}/kmq doctor
```

---

## 企业级特性与协议兼容性矩阵

| 能力面 | 默认端口 / 参数 | 详细说明 |
| :--- | :---: | :--- |
| **HTTP REST API** | `:3000` | 完整兼容 Apache Iggy REST 接口（52/52 路由）：`Iggy-View`、`Iggy-Durability`、`pg1_` 游标分页、JWT Bearer 与即时吊销、PAT 登录、**21 项 Prometheus `/metrics`**（含 `kmq_consumer_group_lag_total/max` 消费延迟、热缓存命中/回源数、fsync 与限流计数）、`--rate-limit-rps`（超限返回 `429` + `Retry-After`）、`--max-batch-bytes`、在线 SQLite `VACUUM INTO` 快照。 |
| **纯 K TLS 1.3** | `:3443` (`--enable-tls`) | 原生纯 K ECDSA P-256 X.509v3 证书签发与 TLS 1.3（`kense-labs/k-crypto-tls`），支持**服务端证书零中断热重载**。 |
| **TCP 256B VSR 二进制协议** | `:8090` | 标准 256 字节 VSR `RequestHeader`/`ReplyHeader`/`EvictionHeader`、Result-Framed 响应编码、61 条活跃命令、12 条废弃命令拒绝守卫、实时 `POLL_MESSAGES_DEFERRED`（`106`）与 `CANCEL_DEFERRED_REQUEST`（`108`，256 槽位）。 |
| **WebSocket 256B VSR** | `:8092` | RFC 6455 握手（`SHA-1` Accept Key）、掩码二进制 VSR 帧封装、`PING`/`PONG` 保活心跳。 |
| **存储引擎** | `--fsync-mode` + 热 Slab | Iggy 分段 `.log` + 24 字节稀疏 `.index` + **有界 64 KiB 流式稀疏索引冷读引擎** + `XxHash3_64` 位翻转校验 + 2×32 MiB 双缓冲热 Slab（256 热分区 O(1) 哈希 + LRU 淘汰）+ 可配置 `--fsync-mode`（`os` \| `interval` \| `always`）+ 日志优先崩溃恢复 + 可选 `KMQE1` Encrypt-then-MAC 落盘加密。 |
| **多节点 VSR 集群** | `--peers`、`--quorum`、`--auto-failover` | 物理 TCP 256B VSR 复制、从节点写围栏（`503 not_leader`）、**Quorum 投票 VSR View-Change（`vote_view` RPC + 持久化 `voted_view`/`voted_for`）**、少数派分区拒绝自选主、旧主重连高视图自动降级 + **未提交尾日志截断** + 增量追齐、多数派丢失写保护（`503 quorum_unavailable`）。 |
| **流式消息语义** | 全协议通用 | Balanced / PartitionId / MessagesKey（`xxhash32`）分区策略、7 种消费拉取策略、幂等生产者 Epoch 围栏与序列号去重、协同消费者组重平衡与 Generation 围栏。 |

---

## 同机实测性能对比 Apache Iggy（`--release`）

在 Apple Silicon macOS 上通过 `make bench`（[bench_vs_iggy.sh](tests/bench_vs_iggy.sh)）与上游 Rust `iggy-server`（`--release`）及 `iggy-bench` 同机背靠背实测：

| 对比维度 / 负载 | `iggy-server`（Rust `--release`） | **`kmq` v0.13.0（纯 K `-O2`）** | KMQ 领先优势 |
| :--- | :---: | :---: | :---: |
| **服务端二进制体积** | `40 MB` | **`1.0 MB`** | **缩小 40 倍** |
| **压测工具二进制体积** | `47 MB`（`iggy-bench`） | **`171 KB`**（`kmq-bench`） | **缩小 275 倍** |
| **全新编译耗时** | `6m 12s` | **`~6 s`** | **快 ~60 倍** |
| **冷启动就绪（`/ping`）** | `112–140 ms` | **`12.3–20.3 ms`** | **快 5.5×–11.4×** |
| **空闲 / 峰值内存 RSS** | `247.4 / 278.3 MB` | **`33.5 / 68.9–100.4 MB`** | **省 2.8×–7.4× 内存** |
| **HTTP 单条发送 `1×256B`** | `6,002 msg/s`（`p50 0.158ms`） | **`11,870 msg/s`（`p50 0.074ms`）** | **快 1.98 倍** |
| **HTTP 批量发送 `100×1KB`** | `171,263 msg/s`（`p50 0.559ms`） | **`389,154 msg/s`（`p50 0.242ms`）** | **快 2.27 倍** |
| **HTTP 批量拉取 `100×1KB`** | `312,780 msg/s`（`p50 0.318ms`） | **`803,633 msg/s`（`p50 0.114ms`）** | **快 2.57 倍** |
| **TCP 批量生产 `100×1KB`** | `653,740 msg/s`（`p50 0.14ms`） | **`1,024,983 msg/s`（`p50 0.091ms`）** | **快 1.57 倍** |
| **TCP 大批生产 `1000×1KB`** | `1,536,792 msg/s`（`p50 0.51ms`） | **`2,039,775 msg/s`（`p50 0.464ms`）** | **快 1.33 倍（1.99 GB/s）** |
| **TCP 批量拉取 `100×1KB`** | `373,217 msg/s`（`p50 0.24ms`） | **`2,173,913 msg/s`（`p50 0.042ms`）** | **快 5.82 倍（2.12 GB/s）** |

---

## 快速开始（源码构建与全套验证）

```bash
# 首次使用 K 0.8.5 及以上版本获取已锁定的依赖
k install --locked
# 一键运行依赖锁校验、安全审计、单元测试、离线锁定依赖 -O2 构建、
# 161/161（100%）全平台 E2E + 3 节点 VSR 集群 E2E 与 13 份 TLA+ 形式化验证
make all

# 常用分项命令
make test          # 四层 DDD 单元测试（domain / infrastructure / application / interfaces）
make build         # 编译 ./build/kmq 与 ./build/kmq-bench（-O2）
make bench         # 可复现同机压测对比上游 iggy-server & iggy-bench
make e2e           # 多协议 E2E + 3 节点 Quorum VSR 集群 E2E + 100% 覆盖率审计
make e2e-cluster   # 3 节点物理 VSR 复制、从节点围栏、Quorum 投票选主、重连追齐、少数派拒绝自选主
make e2e-coverage  # 全平台接口覆盖账本（52/52 HTTP、61/61 VSR、21/21 CLI、27/27 企业/混沌 = 161/161）
make verify        # 13 份 TLA+ 规约 / 50 条不变量（Base + +1 穷举 + 50/50 变异体全杀 + 0 逃生舱）
```

### 启动服务端与原生 CLI 操作

```bash
# 运行内置自检诊断
./build/kmq doctor

# 启动企业级多协议 Broker（强同步落盘 + 限流 + TLS 1.3 证书热重载）
./build/kmq server \
  --data-dir ./local_data \
  --with-default-root-credentials \
  --fsync-mode always \
  --rate-limit-rps 5000 \
  --max-batch-bytes 16777216 \
  --enable-tls --https-port 3443

# 原生 TCP VSR CLI 客户端命令
./build/kmq ping
./build/kmq stats
./build/kmq stream create --name orders
./build/kmq topic create --stream orders --name events --partitions 3
./build/kmq message send --stream orders --topic events --partition-id 0 --payload "hello kmq"
./build/kmq message poll --stream orders --topic events --partition-id 0
./build/kmq user list
./build/kmq cg create --stream orders --topic events --name billing
./build/kmq cluster members
./build/kmq cluster promote
```

---

## KMQ 与 `kboot_queue` 的定位区别

`kmq` 与 `kboot_queue`（`kense-labs/kboot-queue`）面向**不同且互补**的工程场景：

- **`kboot_queue`**：**进程内 SQLite 后台任务队列与定时调度器**（Sidekiq / Celery / River 模式），用于单个 KBoot 服务内部的点对点异步任务（租约、重试退避、死信队列、任务链、`@Scheduled` 定时任务）。
- **`kmq`**：**独立部署的多协议持久化事件流中间件**（Kafka / Redpanda / Apache Iggy 模式），用于跨服务解耦发布订阅、多分区只追加分段日志、历史偏移/时间戳回放、多独立消费者组协同重平衡、长轮询唤醒、幂等生产者、Quorum 投票 VSR 集群以及多租户 RBAC/JWT/PAT 隔离。

完整的四层 DDD 架构设计与 13 份 TLA+ 形式化验证矩阵请参阅 [ARCHITECTURE.md](ARCHITECTURE.md)。
