# Tasks: `substrate-adapters` (`ghostshard-substrates`) — V1

> Source plan: `tasks/plan-substrate-adapters.md` | Source spec: `spec/SPEC-substrate-adapters.md`

## Task 1: 初始化 `ghostshard-substrates` crate 并锁定纯 Rust 依赖
- **Acceptance**: workspace 编译通过，确认 `ghostshard-core` 保持零网络依赖，查明 `mainline 8.0.1` BEP-44 `MutableItem` 精确签名 API。
- **Verify**: `cargo check --workspace && cargo tree -p ghostshard-core --depth 1`
- **Files**: `Cargo.toml`, `crates/ghostshard-substrates/Cargo.toml`, `crates/ghostshard-substrates/src/lib.rs`

## Task 2: TDD 实现 `MemoryFaultySubstrate` 与 `ShardRouter` + 容灾测试
- **Acceptance**: 支持运行时热开关整载体断网/丢包/投毒/截断/延迟；双载体 4+5 分配下，单载体全挂、双载体 40% 丢包 + 30% 脏片投毒、10 轮双向自动后量子换钥均 100% 还原；早停机制验证生效。
- **Verify**: `cargo test -p ghostshard-substrates --test fault_tolerance`
- **Files**: `crates/ghostshard-substrates/src/memory.rs`, `crates/ghostshard-substrates/src/router.rs`, `crates/ghostshard-substrates/tests/fault_tolerance.rs`

## Task 3: TDD 实现 `BlindRelayPoolAdapter` + 本地 3 节点真 WebSocket 测试
- **Acceptance**: 每次写入使用一次性随机 `k256` BIP-340 Schnorr 签名与 `kind: 30078` + `["d", hex(coord)]` + Base64(846B)；确定性轮换选路；本地 3 个真 WebSocket 中继端到端（含停掉 1 个中继）100% 送达。
- **Verify**: `cargo test -p ghostshard-substrates --test loopback_relay`
- **Files**: `crates/ghostshard-substrates/src/blind_relay.rs`, `crates/ghostshard-substrates/tests/loopback_relay.rs`

## Task 4: TDD 实现 `MainlineDhtAdapter`（BitTorrent Mainline DHT BEP-44）
- **Acceptance**: 正确按 BEP-44 规范构造一次性 Ed25519 签名的 `MutableItem`（`k`, `salt`, `seq=1`, `v=846B`, `sig`），边界强检载荷 ≤960B，支持显式超时与自定义 bootstrap 节点。
- **Verify**: `cargo test -p ghostshard-substrates dht`
- **Files**: `crates/ghostshard-substrates/src/dht.rs`

## Task 5: 真实公网活体实测（BT Mainline DHT + 公开盲墙池 3-of-9）
- **Acceptance**: 实际运行 `live_network` 测试，拿到真实公网公开盲墙中继可达列表、BT DHT BEP-44 读写延迟与成功率、双载体跨网 3-of-9 端到端实测结果；全仓 `fmt` / `clippy` / `test` / `doc` 零警告通过。
- **Verify**: `cargo test -p ghostshard-substrates --test live_network -- --ignored --nocapture && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --all-targets`
- **Files**: `crates/ghostshard-substrates/tests/live_network.rs`, `crates/ghostshard-substrates/src/lib.rs`
