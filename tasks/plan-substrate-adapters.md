# Implementation Plan: `substrate-adapters` (`ghostshard-substrates`) — V1

Source spec: `spec/SPEC-substrate-adapters.md` (Capability Map: `spec/capability-map.md`)

## Overview
按 TDD 为 GhostShard 构建可插拔公海载体层 `ghostshard-substrates`，实现 `MemoryFaultySubstrate`（动态故障/投毒仿真）、`ShardRouter`（4+5 异构并发扇出与早停聚合）、`BlindRelayPoolAdapter`（NIP-01/78 一次性随机 BIP-340 签名 + TLS/rustls 旋转盲墙）与 `MainlineDhtAdapter`（BitTorrent Mainline DHT BEP-44 可变项），并通过离线容灾、本地 3 节点真 WebSocket 中继及真实公网活体实测验证。

## Task List

### Phase 1: Crate Setup & Fault-Tolerant Router
- [x] Task 1: 将 `ghostshard-substrates` 纳入 workspace、验证 crates.io 依赖与 `mainline 8.0.1` BEP-44 API
- [x] Task 2: TDD 实现 `MemoryFaultySubstrate` 与 `ShardRouter`（4+5 均衡分配、并发扇出、早停接收）及 `tests/fault_tolerance.rs`

### Checkpoint 1: Fault-Tolerant Router
- [x] 整载体断链（A 全挂 / B 全挂）、40% 丢包 + 30% 投毒与 10 轮后量子换钥全绿

### Phase 2: Real Public Substrates
- [x] Task 3: TDD 实现 `BlindRelayPoolAdapter`（BIP-340 一次性密钥 + `kind: 30078` + `rustls` WSS + HTTP CONNECT 代理 + 两级故障转移）及本地 3 节点 `tests/loopback_relay.rs`
- [x] Task 4: TDD 实现 `MainlineDhtAdapter`（BitTorrent Mainline DHT BEP-44 可变项 + 一次性 Ed25519 签名 + 本地 8 节点真 UDP 测试网验证）

### Phase 3: Live Public Internet Verification
- [x] Task 5: 编写并实际运行 `tests/live_network.rs`（`#[ignore]`），实测真实公网 BT DHT BEP-44 与公开盲墙池的双载体 3-of-9 端到端送达率与延迟，并按实测可达性校准默认盲墙池

### Checkpoint 2: Complete (`substrate-adapters` V1 Done)
- [x] `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace --all-targets`、`cargo doc` 全绿
- [x] 真实公网活体实测数据如实记录，确认 `ghostshard-core` 保持零网络依赖
