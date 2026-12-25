# Tasks: `protocol-core` (`ghostshard-core`) — V1

> Source plan: `tasks/plan.md` | Source spec: `spec/SPEC-protocol-core.md`

## Task 1: 初始化 Cargo Workspace、错误模型与脱敏 Branded Types

**Description:** 建立 Cargo workspace 根目录与 `crates/ghostshard-core` crate 骨架，验证已核验版本密码学依赖成功解析编译；实现统一错误枚举 `CoreError` / `SubstrateError`、边界校验的 `ThresholdConfig`、`ShardCoordinate`、`RawShardBlob`、`ProtocolEvent` 与脱敏 `Debug` 规范。

**Acceptance criteria:**
- [x] `ThresholdConfig::new(k, n)` 严格放行 `2 <= k < n <= 32`，拒绝一切非法组合并返回 `CoreError::InvalidParameters`
- [x] `RawShardBlob::try_from` 在边界校验长度范围，所有秘密类型实现 `ZeroizeOnDrop` 且 `Debug` 输出为 `[REDACTED]`
- [x] `ghostshard-core` 依赖树不含任何网络 IO 库（`tokio::net`/`reqwest` 等）

**Verification:**
- [x] Tests pass: `cargo test -p ghostshard-core types`
- [x] Build succeeds: `cargo clippy -p ghostshard-core --all-targets -- -D warnings`
- [x] Manual check: `cargo tree -p ghostshard-core` 确认无网络依赖

**Dependencies:** None

**Files likely touched:**
- `Cargo.toml`
- `crates/ghostshard-core/Cargo.toml`
- `crates/ghostshard-core/src/lib.rs`
- `crates/ghostshard-core/src/error.rs`
- `crates/ghostshard-core/src/types.rs`

**Estimated scope:** Medium (5 files)

---

## Task 2: 实现领域隔离 `BLAKE3` KDF 与恒定时间 GF(256) Shamir $(k, n)$

**Description:** 实现带统一 `ghostshard.v1.` 前缀的领域隔离密钥派生模块 `kdf.rs`，以及无查找表分支的恒定时间 GF(256)（不可约多项式 `0x11B`）Shamir $(k, n)$ 秘密分割与拉格朗日插值还原模块 `shamir.rs`。

**Acceptance criteria:**
- [x] 任意 32 字节秘密经 `split_secret(k, n)` 后，任意 $k$ 份组合（覆盖 $k=2..5, n=3..12$）100% 精确还原原秘密
- [x] 重复索引、索引为 0、不足 $k$ 份均返回明确 `CoreError`，永不 panic
- [x] GF(256) 乘法与逆元采用无秘密相关分支实现，并用属性测试验证分配律/逆元恒等式

**Verification:**
- [x] Tests pass: `cargo test -p ghostshard-core shamir`
- [x] Build succeeds: `cargo clippy -p ghostshard-core --all-targets -- -D warnings`
- [x] Manual check: 检查 `shamir.rs` 无查表侧信道与 `unwrap()`

**Dependencies:** Task 1

**Files likely touched:**
- `crates/ghostshard-core/src/kdf.rs`
- `crates/ghostshard-core/src/shamir.rs`
- `crates/ghostshard-core/src/lib.rs`

**Estimated scope:** Small (3 files)

---

## Task 3: 实现门限纠删码与 846 字节认证碎纸编解码器

**Description:** 基于 `reed-solomon-simd`、`shamir.rs` 与 `XChaCha20-Poly1305` 实现 `erasure.rs`：将固定 `k * 736` 字节包裹用一次性随机密钥 `K_msg` 掩码后切分为 $n$ 份，逐片封装为恒定 `846` 字节且 AAD 绑定坐标/序号的 `RawShardBlob`；解码端在边界验真去重并校验全包 `BLAKE3` 摘要后还原。

**Acceptance criteria:**
- [x] 默认 $(k=3, n=9)$ 全部 $\binom{9}{3}=84$ 种 3 片组合 100% 无损还原，每片严格等于 `846` 字节
- [x] 单比特篡改、截断、跨坐标搬运的碎片在 `unseal_shard` 阶段 100% 返回 `AuthenticationFailed`
- [x] 混入多份脏片 + 丢弃 6 片后，从剩余 3 份好片 100% 复原且脏片零污染；`< k` 份返回 `InsufficientShards`

**Verification:**
- [x] Tests pass: `cargo test -p ghostshard-core erasure`
- [x] Build succeeds: `cargo clippy -p ghostshard-core --all-targets -- -D warnings`
- [x] Manual check: 确认线路碎片无任何固定魔数字节前缀

**Dependencies:** Task 2

**Files likely touched:**
- `crates/ghostshard-core/src/erasure.rs`
- `crates/ghostshard-core/src/lib.rs`

**Estimated scope:** Small (2 files)

---

## Checkpoint 1: Foundation
- [x] `cargo test -p ghostshard-core` 全部通过（含 84 组合与抗篡改单测）
- [x] `cargo clippy -p ghostshard-core --all-targets -- -D warnings` 零警告
- [x] 已提交阶段性原子 commit

---

## Task 4: 实现无时钟依赖跳频坐标棘轮与滑动窗口

**Description:** 实现 `hopping.rs`：基于 `(coord_chain_key, ratchet_epoch, msg_seq, shard_idx)` 确定性派生每片的 `ShardCoordinate`、一次性 `Ed25519` 签验密钥对、`shard_aead_key` 与 `substrate_route_seed`；实现支持双向防碰撞、前瞻窗口（默认 `W=8`）、历史 2 个 epoch 乱序兼容与重放拦截的坐标接收跟踪器。

**Acceptance criteria:**
- [x] 双向信道（Initiator→Responder 与 Responder→Initiator）在同一 `(epoch, seq)` 下派生坐标与公钥完全隔离零碰撞
- [x] 连续跳过 7 条丢失消息后，第 8 条消息无需时钟同步即可被窗口直接命中；迟到旧消息与历史 1 个 epoch 的迟到包仍可正常还原
- [x] 同一 `(epoch, seq)` 重放被明确拒绝并返回 `CoreError::ReplayDetected`；`ratchet_epoch` 推进后所有未来坐标完全不可预测

**Verification:**
- [x] Tests pass: `cargo test -p ghostshard-core hopping`
- [x] Build succeeds: `cargo clippy -p ghostshard-core --all-targets -- -D warnings`
- [x] Manual check: 确认模块零系统时间依赖

**Dependencies:** Task 2

**Files likely touched:**
- `crates/ghostshard-core/src/hopping.rs`
- `crates/ghostshard-core/src/lib.rs`

**Estimated scope:** Small (2 files)

---

## Task 5: 实现 `PairingBundle` 与 `X25519 + ML-KEM-768` 混合后量子双棘轮

**Description:** 实现 `ratchet.rs`：支持零服务器带外配对码编码/解码；实现结合 `X25519` 与 FIPS 203 `ML-KEM-768` 的混合双棘轮，每次通信方向切换自动携带 `ML-KEM-768` 密文（1,088 B）或新封装公钥（1,184 B）完成泄露后恢复，并将普通消息与换钥消息统一填充加密至恒定 `k * 736` 字节包裹。

**Acceptance criteria:**
- [x] 1 字节明文、2,000 字节明文、携带 ML-KEM-768 CT 的换钥轮、携带 ML-KEM-768 EK 的公钥轮换轮，输出内层包裹长度完全一致（默认 `2,208` 字节）
- [x] 双方交替收发 ≥6 轮对话时自动触发混合后量子换钥，`ratchet_epoch` 正确推进且前后轮密钥均独立、旧链密钥被 `zeroize`
- [x] 超过容量上限的明文在加密前即被拒绝并返回 `CoreError::PayloadTooLarge`

**Verification:**
- [x] Tests pass: `cargo test -p ghostshard-core ratchet`
- [x] Build succeeds: `cargo clippy -p ghostshard-core --all-targets -- -D warnings`
- [x] Manual check: 检查 `PairingBundle` 编解码与版本校验逻辑

**Dependencies:** Task 2

**Files likely touched:**
- `crates/ghostshard-core/src/ratchet.rs`
- `crates/ghostshard-core/src/lib.rs`

**Estimated scope:** Small (2 files)

---

## Checkpoint 2: Ratchets & Hopping
- [x] `cargo test -p ghostshard-core` 全部通过（含丢包滑窗、乱序、自动后量子换钥）
- [x] `cargo clippy -p ghostshard-core --all-targets -- -D warnings` 零警告

---

## Task 6: 实现 `SubstrateAdapter` 契约、`Session` 状态机与完整对抗测试套件

**Description:** 定义供 `substrate-adapters` 消费的 `SubstrateAdapter` 异步边界 Trait（`src/substrate.rs`）；组装统一对外入口 `Session` 状态机（`src/session.rs`：`seal_message` / `pending_receive_targets` / `ingest_candidate_shard` / 状态快照导出导入 + 脱敏 `ProtocolEvent`）；编写 `tests/roundtrip.rs`、`tests/adversarial.rs`、`tests/vectors.rs` 覆盖全部 Spec 成功标准。

**Acceptance criteria:**
- [x] 端到端 1v1 多轮双向通信（含自动后量子换钥、乱序到达、连续丢 5 条消息）100% 还原
- [x] 对抗测试：丢弃 6 片 + 混入 ≥5 份伪造/篡改/跨坐标搬运/重放脏片仍 100% 无损还原；`< k` 片（1/2 片）确认无法恢复且相同明文两次封包输出碎片无模式泄露
- [x] `ProtocolEvent` 与 `Debug` 断言不包含明文与任何密钥字节；`cargo fmt --check`、`clippy -D warnings`、`test --all-targets`、`doc --no-deps` 全绿

**Verification:**
- [x] Tests pass: `cargo test -p ghostshard-core --all-targets`
- [x] Lint & Format: `cargo fmt --all -- --check && cargo clippy -p ghostshard-core --all-targets -- -D warnings`
- [x] Docs & Deps: `cargo doc -p ghostshard-core --no-deps && cargo tree -p ghostshard-core`

**Dependencies:** Task 3, Task 4, Task 5

**Files likely touched:**
- `crates/ghostshard-core/src/substrate.rs`
- `crates/ghostshard-core/src/session.rs`
- `crates/ghostshard-core/tests/roundtrip.rs`
- `crates/ghostshard-core/tests/adversarial.rs`
- `crates/ghostshard-core/tests/vectors.rs`

**Estimated scope:** Medium (5 files)

---

## Checkpoint 3: Complete (`protocol-core` V1 Done)
- [x] 全部 Spec 第 10 节 Success Criteria 均以实测命令绿灯验毕
- [x] 工作树干净，所有增量均已原子 commit
- [x] 向六本豆汇报验收结果，准备进入模块 2（`substrate-adapters` 规范与公海真网实测）
