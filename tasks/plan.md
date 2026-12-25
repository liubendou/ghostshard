# Implementation Plan: `protocol-core` (`ghostshard-core`) — V1

Source spec: `spec/SPEC-protocol-core.md` (Capability Map: `spec/capability-map.md`)

## Overview
以严格 TDD（先写失败测试，再实现最小通过代码）自底向上构建纯 Rust、零网络 IO 的协议内核 `ghostshard-core`。完成后将具备混合后量子双棘轮（`X25519 + ML-KEM-768`）、无时钟漂移跳频坐标棘轮、恒定时间 GF(256) Shamir + SIMD Reed-Solomon 门限认证碎纸引擎（恒定 846 字节均匀随机噪声碎片）以及供载体层消费的 `SubstrateAdapter` 异步边界契约。

## Architecture Decisions
- **零外部三方 Shamir 依赖**：在 `src/shamir.rs` 内实现约 90 行可审计的恒定时间 GF(256)（不可约多项式 `0x11B`）多项式求值与拉格朗日插值，避免引入未审计小众加密库。
- **确定性恒定长度不变性**：所有线路碎片固定 `846` 字节（`24B nonce + 806B ciphertext + 16B Poly1305 tag`），普通消息与后量子换钥消息共享完全相同的 `k * 736` 字节内层包裹（默认 `k=3` 即 `2,208` 字节），杜绝长度与指纹侧信道。
- **抗时钟漂移坐标派生**：坐标由 `(coord_chain_key, ratchet_epoch, msg_seq, shard_idx)` 确定性派生而非墙上时钟；每次方向切换自动触发混合后量子换钥并推进 `ratchet_epoch` 与坐标链，配合前瞻滑动窗口（`W=8`）与乱序补洞缓存（最多 32 条）。
- **边界零信任验真**：`SubstrateAdapter::get_shard` 返回 `0..N` 候选字节流，全部在 `protocol-core` 边界层完成长度、一次性 AEAD AAD、Ed25519 签名与全包 BLAKE3 摘要校验后才允许参与重组。

## Dependency Graph
```text
Task 1: Workspace + error + types (ThresholdConfig, Branded Types, ProtocolEvent)
   │
   ├── Task 2: kdf + shamir (BLAKE3 KDF + GF(256) Shamir)
   │      │
   │      ├── Task 3: erasure (Shamir + Reed-Solomon + 846B AEAD 碎纸)
   │      │
   │      ├── Task 4: hopping (CoordinateRatchet + 前瞻滑动窗口)
   │      │
   │      └── Task 5: ratchet (PairingBundle + X25519 + ML-KEM-768 双棘轮)
   │             │
   └─────────────┴──► Task 6: substrate + session + 集成/对抗/向量测试
```

## Task List

### Phase 1: Foundation（数学与碎纸基座）
- [ ] Task 1: 初始化 Cargo Workspace、`ghostshard-core` 错误模型与脱敏 Branded Types
- [ ] Task 2: 实现领域隔离 `BLAKE3` KDF 与恒定时间 GF(256) Shamir $(k, n)$ 秘密共享
- [ ] Task 3: 实现门限纠删码 + 846 字节 IND$-CPA 认证碎纸编解码器

### Checkpoint 1: Foundation
- [ ] `cargo test -p ghostshard-core` 覆盖全部 $\binom{9}{3}=84$ 组合复原与 $<k$ 零信息测试
- [ ] `cargo clippy -p ghostshard-core --all-targets -- -D warnings` 零警告通过

### Phase 2: Ratchets & Hopping（跳频与后量子双棘轮）
- [ ] Task 4: 实现无时钟依赖 `CoordinateRatchet`、一次性 Ed25519 签验派生与前瞻滑动窗口
- [ ] Task 5: 实现 `PairingBundle` 与 `X25519 + ML-KEM-768` 混合后量子内容双棘轮（含方向切换自动换钥）

### Checkpoint 2: Ratchets & Hopping
- [ ] 连续丢失 7 条消息、乱序到达与多轮自动后量子换钥单测全部绿灯

### Phase 3: Session Assembly & Adversarial Verification（状态机合拢与对抗验收）
- [ ] Task 6: 实现 `SubstrateAdapter` 异步契约、`Session` 端到端状态机与 `roundtrip` / `adversarial` / `vectors` 全套集成测试

### Checkpoint 3: Complete (`protocol-core` V1 Done)
- [ ] `cargo fmt --all -- --check` 通过
- [ ] `cargo clippy -p ghostshard-core --all-targets -- -D warnings` 零警告
- [ ] `cargo test -p ghostshard-core --all-targets` 全部通过（含 6 片丢失 + 脏片投毒 + 重放 + 固定字节长验证）
- [ ] 核验 `ghostshard-core` 依赖树零网络 IO 库，`cargo doc` 无警告

## Risks and Mitigations
| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| `ml-kem 0.3.8` 与 `x25519-dalek 3.0.0` / `chacha20poly1305 0.11.0` 之间 `rand_core` 次版本不对齐 | Med | Task 1 初始化 `Cargo.toml` 时立刻 `cargo check` 锁定兼容特性集（均开启 `getrandom` 而非混用旧 `rand`） |
| `reed-solomon-simd` 要求分片字节对齐且不能出现重复分片索引 | High | 在 `erasure.rs` 边界强制去重 `shard_index`、校验固定 `736` 字节（64B 对齐）并用全 84 组合单测锁死 |
| 乱序到达时已推进 `ratchet_epoch` 导致旧 epoch 迟到碎片无法解开 | High | `rx_channel` 保留最近 2 个历史 `ratchet_epoch` 的只读坐标与消息链窗口，收齐或超出容量后自动 `zeroize` 销毁 |
| `Debug` 或报错文本意外泄露明文/私钥字节 | High | 全部秘密结构体手写脱敏 `Debug`（仅输出 `"[REDACTED]"`），并加专门单测断言 `format!("{:?}", ...)` 不含秘密字节 |

## Open Questions
- 无（规范阶段 2 项决议已全部确认并写入 `spec/SPEC-protocol-core.md`）。
