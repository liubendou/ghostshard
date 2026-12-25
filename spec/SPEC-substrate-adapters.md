# Spec: `substrate-adapters` (`ghostshard-substrates`) — V1

> 对应能力模块：`spec/capability-map.md` → `substrate-adapters`（依赖 `protocol-core`）

## 1. Objective

构建 GhostShard 的可插拔公海载体层与并发多路调度引擎 `ghostshard-substrates`。它实现 `ghostshard-core::SubstrateAdapter` 契约，将内核产出的 `n` 份恒定 **846 字节**随机噪声碎片并行散布至多个异构无主/免注册公网载体，并在接收端并发探针、早停重组（凑齐 `k` 份即刻返回），同时提供可精确注入故障的内存仿真载体用于 CI 对抗验证与上层实时可视化演练。

### 核心工程目标
1. **双异构公海零服务器互补**：
   - **纯 P2P UDP 无主公海（`MainlineDhtAdapter`）**：依托全球千万级节点的 BitTorrent Mainline DHT（BEP-44 可变项），零域名、零账号、由一次性 Ed25519 签名防覆盖投毒。
   - **TLS/WSS 穿透与 24h+ 过夜盲墙池（`BlindRelayPoolAdapter`）**：将多个独立免注册公开 NIP-01 WebSocket 中继当作无状态加密黑板，走 443 端口 TLS 100% 穿透严格对称 NAT 与企业防火墙，原生扛住过夜离线（≥24h），且每片使用独立一次性随机 `secp256k1` 密钥 + `kind: 30078`（不可被陌生人覆盖），不依赖任何单一中继。
2. **抗整载体失效的自动平衡路由（`ShardRouter`）**：
   - 默认 $k=3, n=9$ 双载体下按 `4 (BT DHT) + 5 (旋转公开盲墙池，每中继最多 1 片)` 分配：
     - **整个 BT DHT 被封/断网** → 仍存 `5 >= 3` 片 → **100% 送达**；
     - **全部公开盲墙被封/断网** → 仍存 `4 >= 3` 片 → **100% 送达**；
     - **任意 1–2 个公开中继被端或合谋** → 仅得 `< 3` 片 → **Shamir 门限泄露 0 比特**，且每次写片为独立随机公钥，无社交图谱关联。
   - 架构支持一键切换**纯 P2P 洁癖模式**（仅挂载 `MainlineDhtAdapter`，零 WebSocket 中继）或任意扩展 `M` 个载体。
3. **对抗仿真与可观测事件流**：
   - 提供 `MemoryFaultySubstrate` 支持动态开关整载体断网、丢包率、截断率、比特翻转投毒率与人为延迟；
   - 向上暴露脱敏 `RouterEvent` 供 `probe-cli` 和 `live-visualizer` 实时渲染每片去向、耗时与容灾状态。

---

## 2. Detailed Carrier & Router Design

### 2.1 `MainlineDhtAdapter` (`id = "bt-dht-bep44"`)
- 基于纯 Rust `mainline = "8.0.1"`（异步 `AsyncDht`），支持自定义 bootstrap 节点列表或默认公网 Mainline DHT 引导节点。
- **BEP-44 映射**：
  - `k`（32B Ed25519 公钥）= `req.write_auth.verifying_key()`
  - `salt`（16B）= `req.coordinate.bep44_salt()`
  - `seq` = `1`（对同一 `(coordinate, blob)` 幂等）
  - `v` = `req.blob.as_bytes()`（严格 `846` 字节，远低于 BEP-44 的 `1,000` 字节硬限）
  - `sig` = `req.write_auth.sign(&bep44_signable_bytes)`
- **边界保护**：写入前强检 `blob.len() <= 960`；读取返回所有候选 `FetchedShard`，绝不在载体层绕过 `protocol-core` 验真。
- **超时控制**：单次 `put_shard` / `get_shard` 严格受 `Duration` 超时约束（默认 `put = 12s`, `get = 8s`），避免慢节点拖死整轮调度。

### 2.2 `BlindRelayPoolAdapter` (`id = "blind-relay-pool"`)
- 基于 `tokio-tungstenite = "0.30.0"`（`rustls-tls-webpki-roots`，纯 Rust TLS，无 OpenSSL 系统依赖）与 `k256 = "0.14.0"`（BIP-340 Schnorr）。
- **无静态身份 + 抗覆盖事件封装（NIP-01 / NIP-78）**：
  - 每次 `put_shard` 现场生成一次性随机 `secp256k1` 密钥对（用完即 `zeroize` 销毁，绝不跨片复用）。
  - 构造标准事件：`kind = 30078`、`tags = [["d", hex(req.coordinate)]]`、`content = base64_standard(req.blob)`（`1,128` 字节纯 ASCII）、`created_at`（支持可选 ±60 秒随机模糊抖动防时序指纹）。
  - 因 NIP-33/78 替换键为 `(pubkey, kind, d)`，即使攻击者获知 `d` 也无法用其他公钥覆盖诚实碎片。
- **确定性轮换选路**：
  - 根据 `BLAKE3(req.substrate_route_seed || index)` 从配置池（默认 6–8 个独立公开中继，可完全自定义或替换为本地测试中继）确定性挑出 `fanout_per_shard`（默认 `2`）个不同中继并发写入；读取端按相同确定性索引并发下发 `["REQ", sub_id, {"kinds": [30078], "#d": [hex(coord)], "limit": 8}]`，收到 `EOSE` 或到达单请求超时即汇总全部候选 `FetchedShard` 返回。
- **连接与容错**：单个中继握手失败、拒绝事件或超时仅记录降级，不中断其余中继并发任务；单次写只要 ≥1 个目标中继回复 `["OK", event_id, true, ...]` 即视为该片写入成功。

### 2.3 `MemoryFaultySubstrate` (`id = "mem-faulty"`)
- 线程安全 `Arc<RwLock<...>>` 共享内存键值存储，带动态可调 `FaultProfile`：
  - `offline: bool`（一键整载体断网）
  - `drop_rate: f64`（读写随机丢包率 `0.0..=1.0`）
  - `poison_rate: f64`（返回随机比特翻转或伪造 846B 脏片概率）
  - `truncate_rate: f64`（返回截断残片概率）
  - `extra_latency_ms: u64`（人工网络延迟仿真）
  - `seed: u64`（确定性伪随机种子，保障 CI 测试 100% 可复现）
- 支持动态运行时热切换 `set_fault_profile(...)`，直接支撑后续 `live-visualizer` 的“点击掐断载体 / 一键投毒演练”交互！

### 2.4 `ShardRouter`（并发多路调度与早停聚合）
- **分配策略（`PlacementStrategy`）**：
  - `BalancedHeterogeneous`（默认）：当存在 2 个载体且 $n=9$ 时固定按 `4 + 5` 分配（通用 `M` 载体按均衡轮询分配），保证任意单个载体 100% 宕机后剩余分片数仍 $\ge k$。
  - `Weighted(Vec<(SubstrateId, usize)>)`：允许上层按策略自定义每载体切片配额。
- **并发发送（`dispatch_outbound`）**：
  - 并发派发全部 `n` 片写入；记录每片 `ShardDispatchStatus`（`Stored` / `Failed` / `TimedOut`、载体 ID、耗时）；写入总数 $\ge k$ 即判定本次发送达到最小可复原红线，并在短宽限期（默认 `2s`）内尽量等齐其余冗余片后返回 `DispatchReport`。
- **并发探针与早停接收（`poll_session`）**：
  - 从 `session.probe_requests()` 获取活跃滑窗槽位；并发向对应载体拉取候选分片并送入 `session.ingest_candidate_shard(...)`；**一旦某槽位凑齐 `k` 份验真分片并成功还原，立即取消该槽位其余在途探测任务**，减少冗余流量与延迟。

---

## 3. Tech Stack（已通过 crates.io 核验）

- `ghostshard-core = { path = "../ghostshard-core" }`
- `async-trait = "0.1"`
- `base64 = "0.23.1"`
- `blake3 = "1.8.9"`
- `futures-util = "0.3"`
- `hex = "0.4.3"`
- `k256 = { version = "0.14.0", features = ["schnorr", "getrandom"] }`
- `mainline = "8.0.1"`
- `serde = { version = "1.0", features = ["derive"] }`
- `serde_json = "1.0.157"`
- `sha2 = "0.11.3"`
- `thiserror = "2.0"`
- `tokio = { version = "1.55.0", features = ["rt-multi-thread", "macros", "time", "net", "sync"] }`
- `tokio-tungstenite = { version = "0.30.0", features = ["rustls-tls-webpki-roots"] }`
- `zeroize = "1.9.2"`

---

## 4. Commands

```bash
# 格式化与全仓静态审查（零警告门禁）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 确定性离线单测 + 本地 Loopback NIP-01/故障注入集成测试（CI 默认全绿）
cargo test -p ghostshard-substrates --all-targets

# 真实公网活体实测（BT Mainline DHT BEP-44 + 真实公开中继池端到端跨网测试）
cargo test -p ghostshard-substrates --test live_network -- --ignored --nocapture

# 文档生成校验
RUSTDOCFLAGS="-D warnings" cargo doc -p ghostshard-substrates --no-deps
```

---

## 5. Project Structure

```text
crates/ghostshard-substrates/
├── Cargo.toml
├── src/
│   ├── lib.rs               # 公开导出与默认公开中继池清单
│   ├── memory.rs            # MemoryFaultySubstrate（可动态热调故障/投毒仿真载体）
│   ├── dht.rs               # MainlineDhtAdapter（BitTorrent Mainline DHT BEP-44 可变项）
│   ├── blind_relay.rs       # BlindRelayPoolAdapter（NIP-01/78 旋转公开盲墙 + BIP-340 一次性签名）
│   └── router.rs            # ShardRouter（异构并发扇出、早停接收、DispatchReport & RouterEvent）
└── tests/
    ├── fault_tolerance.rs   # 双载体整网断链、50% 投毒、随机丢包、早停接收确定性测试
    ├── loopback_relay.rs    # 内置本地 WebSocket NIP-01 中继端到端真线缆协议测试
    └── live_network.rs      # #[ignore] 真实公网 BT DHT + 真实公开中继池双载体活体实测
```

---

## 6. Code Style

延续 workspace 级安全门禁（`unsafe_code = "forbid"`、`unwrap/expect/panic = "deny"`、`missing_docs = "deny"`）；所有外部网络帧（DHT 响应、Relay JSON）视作完全不可信输入，严格限长并在解析层过滤后交给 `RawShardBlob::new` 与 `Session::ingest_candidate_shard`：

```rust
let decoded = BASE64_STANDARD
    .decode(event.content.as_bytes())
    .map_err(|_| SubstrateError::ProtocolError("invalid base64 shard content".into()))?;
let blob = RawShardBlob::new(decoded)
    .map_err(|_| SubstrateError::ProtocolError("shard payload outside boundary bounds".into()))?;
```

---

## 7. Testing Strategy

- **确定性单元测试 & 故障注入（`tests/fault_tolerance.rs`）**：
  - 挂载 2 个 `MemoryFaultySubstrate`（模拟 DHT + BlindRelay，4+5 分配）：
    - 场景 1：一键掐断载体 A（100% 离线）→ 仍 100% 还原；
    - 场景 2：一键掐断载体 B（100% 离线）→ 仍 100% 还原；
    - 场景 3：双载体同时开启 40% 丢包 + 30% 脏片投毒 → 仍稳定剔除脏片并 100% 还原；
    - 场景 4：10 轮连续双向聊天自动触发后量子换钥 + 跳频坐标切换。
- **本地真 WebSocket 线缆测试（`tests/loopback_relay.rs`）**：
  - 在测试进程内拉起 3 个轻量 `tokio-tungstenite` NIP-01 内存模拟中继，验证真实 `BlindRelayPoolAdapter` 的 BIP-340 Schnorr 签名、事件 ID SHA-256、确定性轮换选路、`["EVENT"]` / `["OK"]` / `["REQ"]` / `["EOSE"]` 全套线缆交互，以及模拟关闭其中 1 个本地中继依然 100% 投递。
- **真实公网活体实测（`tests/live_network.rs`，`#[ignore]`）**：
  - 真实连接全球 BitTorrent Mainline DHT（BEP-44 写/读）与真实公开免费中继池，在当前机器网络环境下实测双载体写入成功率、拉取延迟与跨载体 3-of-9 还原率，输出真实数据报告（绝不造假，哪个公开中继不通或 DHT 受限于当前 NAT 直接如实打印实测数据！）。

---

## 8. Boundaries

- **Always（必须做到）**：
  - 所有网络调用设置显式超时，禁止无限阻塞；
  - 一次性 `secp256k1` 签名私钥用完即 `zeroize`；
  - 默认测试（`cargo test --workspace`）必须 100% 离线确定性通过，公网活体测试隔离在 `#[ignore]` 中按需触发。
- **Ask First**：
  - 更改默认公开盲墙中继池策略或引入任何需要账号/API Key 的第三方服务。
- **Never（绝对禁止）**：
  - 严禁在载体层硬编码任何自有中心服务器或必须注册的付费节点；
  - 严禁在网络日志或 `RouterEvent` 中打印明文内容或密钥字节；
  - 严禁把 `tokio` / 网络依赖反向泄露进 `ghostshard-core`。

---

## 9. Success Criteria（全部可机器自动验收）

1. `cargo fmt --all -- --check` 与 `cargo clippy --workspace --all-targets -- -D warnings` 零警告通过。
2. `cargo test --workspace --all-targets` 全部通过，包括：
   - 整载体断网（A 全挂 / B 全挂）容灾 100% 通过；
   - 混合丢包 + 脏片投毒对抗测试 100% 通过；
   - 本地 3 节点真 WebSocket NIP-01 中继端到端测试 100% 通过（含关闭 1 节点降级恢复）；
   - `ghostshard-core` 依赖树仍保持零网络依赖。
3. 运行真实公网活体实测 `cargo test -p ghostshard-substrates --test live_network -- --ignored --nocapture`，拿到当前网络环境下 **BT Mainline DHT BEP-44 与公开盲墙池的真实延迟、读写成功率与双载体 3-of-9 端到端实测数据**。

---

## 10. Out of Scope (Deferred to V2)

- **IPFS / libp2p Amino DHT 载体适配器**：架构已通过 `SubstrateAdapter` 留好接口，V2 接入。
- **IPv6 优先 QUIC 在线直连快路径**：V2 叠加，利用 V1 碎纸通道交换瞬时直连信令承接图片/大文件。
- **定时静默后台续租守护进程（针对纯 P2P 洁癖模式的 BEP-44 2h 续期）**：V2 按需在客户端常驻服务层实现。

---

## 11. Resolved Decisions（已确认）

1. **公开盲墙中继池配置方式**：已确认内置一组经真网实测验证可达的全球免注册公开中继作为默认盲墙池，允许用户通过配置/CLI 自由增删，或一键开启 `--pure-p2p` 模式彻底关闭盲墙仅运行纯 P2P 载体（BitTorrent Mainline DHT）。

