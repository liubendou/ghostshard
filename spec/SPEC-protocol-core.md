# Spec: `protocol-core` (`ghostshard-core`) — V1

> 对应能力模块：`spec/capability-map.md` → `protocol-core`（零网络 IO、纯密码学与协议内核）

## 1. Objective

构建 GhostShard 的底层纯密码学与数据包协议内核 `ghostshard-core`。它完全不依赖中心服务器、永久用户 ID 或任何网络运行时，将一条明文消息转换为 **$n$ 份彼此无法关联、固定长度（846 字节）、与随机噪声不可区分的认证碎片**；接收方仅凭共享的跳频坐标棘轮，从异构公海载体中凑齐任意 $k$ 份（默认 $k=3, n=9$）即可 100% 还原明文，并在任意恶意节点注入篡改/重放脏片时零信任剔除。

### Formal Threat Model（形式化威胁模型）
- **明确防御的攻击面**：
  1. **单一/部分载体沦陷（$< k$ 片截获）**：攻击者接管整套单一公海载体或合谋窃取任意 $< k$ 份碎片 → 门限秘密共享（Shamir GF(256)）保证一次性消息密钥泄露 **0 比特**，且每片坐标独立跳频，无法关联到同一消息或同一对通信者。
  2. **全网捕获 + 未来量子解密（HNDL）**：攻击者即便截获全部 $n$ 份碎片并留存至未来量子计算机出现 → 内层采用 `X25519 + ML-KEM-768`（FIPS 203）混合后量子密钥交换 + `XChaCha20-Poly1305` 认证加密。
  3. **网络层元数据与指纹识别**：无固定公钥、无明文魔数（Magic Bytes）、无明文长度字段；所有在线碎片恒定 **846 字节**且经坐标掩码加密呈 `IND$-CPA` 均匀随机分布，消息内层统一填充至 **2,208 字节**，杜绝长度侧信道。
  4. **主动投毒 / 拜占庭节点覆盖攻击**：恶意 DHT 或中继节点在有效坐标处写入篡改/截断/重放脏片 → 每个坐标绑定一次性派生 Ed25519 签验密钥对 + 每片独立 `XChaCha20-Poly1305` AEAD 认证 + 全包 `BLAKE3` 承诺摘要，脏片在边界层即被 100% 剔除且不干扰其余好片重组。
  5. **设备状态阶段性泄露**：前向保密（Forward Secrecy，每条消息链密钥单向推进并 `zeroize` 擦除旧密钥）+ 泄露后恢复（Post-Compromise Security，双方通信轮换触发混合 `X25519 + ML-KEM-768` 棘轮换钥并同步轮换后续跳频坐标链）。
- **诚实声明的 V1 硬边界**：
  - 不防御终端设备本身被植入木马直接读取屏幕明文。
  - V1 不含恒定伪装背景噪声流（Cover Traffic），无法对抗监控通信双方全部 ISP 出口并做毫秒级全局时序关联的国家级对手（排入 V2）。

---

## 2. Protocol & Cryptographic Design

### 2.1 配对与会话初始化（Zero-Server Out-of-Band Pairing）
- 双方通过带外方式（二维码 / 一次性文本串）交换一次 `PairingBundle`（支持版本字节 `0x01`）：
  - `root_secret: [u8; 32]`：256-bit 预共享随机熵（原生具备抗量子对称安全强度）。
  - `peer_x25519_pk: [u8; 32]`：对方初始 X25519 公钥。
  - `peer_mlkem768_ek: [u8; 1184]`：对方初始 FIPS 203 ML-KEM-768 封装公钥。
- 双方根据 `role: PeerRole`（`Initiator` / `Responder`）使用领域隔离 BLAKE3 KDF 派生两条完全独立、互不碰撞的单向信道状态：
  - `tx_channel`: 发送方向的内容链密钥 `content_chain_key`、坐标链密钥 `coord_chain_key`、`ratchet_epoch = 0`、`msg_seq = 0`。
  - `rx_channel`: 接收方向对应链密钥与滑动窗口状态（`expected_seq = 0`, `lookahead_window = 8`, `skipped_slots`）。
- 全部领域隔离标签固定前缀 `ghostshard.v1.`：
  - `ghostshard.v1.init.i2r.content` / `ghostshard.v1.init.i2r.coord`
  - `ghostshard.v1.init.r2i.content` / `ghostshard.v1.init.r2i.coord`
  - `ghostshard.v1.ratchet.hybrid_mix`
  - `ghostshard.v1.msg.key` / `ghostshard.v1.msg.next_chain`
  - `ghostshard.v1.coord.derive` / `ghostshard.v1.coord.ed25519_seed` / `ghostshard.v1.coord.shard_aead` / `ghostshard.v1.coord.substrate_seed`

### 2.2 坐标跳频棘轮（Clock-Drift-Free Coordinate Hopping）
- **核心决策：坐标由 `(coord_chain_key, ratchet_epoch, msg_seq, shard_idx)` 确定性派生，不依赖墙上时钟！**
  - 彻底免疫跨设备时钟漂移（无论差几分钟还是几天）与 24h+ 过夜离线后的暴搜开销：接收方醒来后直接精确命中下一个 `expected_seq` 的 $n$ 个一次性坐标。
  - 每次混合后量子棘轮换钥成功推进 `ratchet_epoch += 1` 时，`coord_chain_key` 同步混入新的混合共享密钥，实现**坐标空间的前向保密与泄露后自愈**。
  - 接收方维护**前瞻滑动窗口**（默认 `W = 8`）与**乱序/补洞缓存**（最多保留最近 `32` 个未凑齐消息的已验真碎片集合）：即便连续丢失最多 7 条消息，第 8 条消息依然能被立刻发现并还原；迟到碎片随后补齐时也能完成乱序投递。
- 每个 `(ratchet_epoch, msg_seq, shard_idx)` 确定性派生出一个 `ShardTarget`：
  - `coordinate_id: ShardCoordinate([u8; 32])`（供各载体适配，例如 BEP-44 使用 `SHA-1(ed25519_pk || salt)`，其中 `salt` 为 `coordinate_id[0..16]`）
  - `ephemeral_signing_key: EphemeralSigningKey`（一次性 Ed25519 密钥对，用于签名外层写入请求防投毒）
  - `shard_aead_key: [u8; 32]`（用于把 806 字节明文碎片封装为 846 字节均匀随机密文）
  - `substrate_route_seed: [u8; 32]`（确定性挑选载体类型与轮换节点索引）

### 2.3 固定尺寸包裹与切片字节布局（Zero Length Leakage）

#### A. 加密内层包裹（`EncryptedEnvelope`，恒定 `2,208` 字节）
当默认门限 $k=3$ 时，每个 RS 数据分片长 `736` 字节（64 字节对齐，适配 SIMD），总包裹长度严格恒定为 $3 \times 736 = 2{,}208$ 字节：

```text
Offset   Size    Field
------   ----    -------------------------------------------------------
0        1       envelope_version (0x01)
1        1       flags (bit0: HAS_MLKEM_CT, bit1: HAS_MLKEM_EK_ROTATE)
2        4       ratchet_epoch (u32 BE)
6        8       msg_seq (u64 BE)
14       8       sent_unix_secs (u64 BE, 仅作 UX 排序与反重放参考)
22       32      sender_x25519_pk (当前棘轮公钥)
54       2       ext_len (u16 BE: 0 / 1088 / 1184)
56       2       plaintext_len (u16 BE)
58       ext_len optional PQ ratchet payload (ML-KEM-768 CT=1088B 或 EK=1184B)
58+ext   pt_len  UTF-8 明文消息
...      pad     CSPRNG 随机填充，使总明文体恒定为 2,168 字节
2168     24      envelope_nonce (CSPRNG 随机 24B XChaCha20 nonce)
2192     16      envelope_aead_tag (Poly1305, AAD = version..plaintext_len)
------------------------------------------------------------------------
Total = 2,208 bytes (内部先以 XChaCha20-Poly1305 用 per-message 密钥封装，
再对外层整包用独立一次性随机密钥 K_msg 做对称流加密 + Shamir 门限分割)
```
- 普通消息最大明文容量：**2,110 字节**（约 700 个汉字）。
- 携带 ML-KEM-768 密文（1,088 B）的后量子换钥轮最大明文容量：**1,022 字节**。
- 携带 ML-KEM-768 新公钥（1,184 B）的轮换轮最大明文容量：**926 字节**。
- 所有三类消息在线路与载体侧的字节长度**完全一致**，外部观察者无法区分普通消息与后量子换钥消息。

#### B. 门限秘密共享 + Reed-Solomon 认证切片（单碎片恒定 `846` 字节）
1. 为本条消息生成 32 字节一次性随机密钥 `K_msg`（CSPRNG），用 `XChaCha20`（零重用随机 nonce 附带在包内）对 `2,208` 字节内层包裹做外层不可分掩码，计算全包摘要 `envelope_digest = BLAKE3(masked_envelope)`。
2. 对 `K_msg` 执行 **GF(256) 恒定时间 Shamir $(k, n)$ 秘密共享**（不可约多项式 `0x11B`），得到 $n$ 份 32 字节密钥份额 `shamir_share_y[0..n]`（求值点 $x_i = i + 1$）。
3. 对 `masked_envelope`（`2,208` 字节）执行 **Reed-Solomon $(k, n)$ 纠删码编码**（`reed-solomon-simd`），得到 $k$ 份数据片 + $(n-k)$ 份校验片，每片恒定 `736` 字节。
4. 组装每份碎片明文（恒定 `806` 字节）：
   - `version: u8` (1 B) + `k: u8` (1 B) + `n: u8` (1 B) + `shard_index: u8` (1 B)
   - `envelope_len: u16 BE` (2 B, V1 固定 2208)
   - `shamir_share_y: [u8; 32]` (32 B)
   - `envelope_digest: [u8; 32]` (32 B)
   - `rs_chunk: [u8; 736]` (736 B)
5. 使用坐标棘轮派生的 `shard_aead_key` 与每片独立 CSPRNG 24 字节 `shard_nonce`，以 `XChaCha20-Poly1305`（AAD 绑定 `coordinate_id || ratchet_epoch || msg_seq || shard_index`）加密为 **`846` 字节**最终线路碎片：
   `RawShardBlob = shard_nonce(24 B) || shard_ciphertext(806 B) || shard_tag(16 B)`。
   - **安全保证**：`846` 字节原生满足 BEP-44 的 `1,000` 字节硬限；任何单比特篡改或把其他坐标/其他消息的合法碎片挪用到此处，都会因 AAD 校验失败在边界层瞬间被丢弃；凑齐任意 $k$ 个验真碎片后，先校验所有碎片 `envelope_digest` 一致，再拉格朗日插值还原 `K_msg` 并 RS 重建 `masked_envelope`，最后核验 `BLAKE3(masked_envelope) == envelope_digest` 后解开内层 `XChaCha20-Poly1305`！

---

## 3. Boundary Contracts（供 `substrate-adapters` 消费的契约）

遵循“契约前置 + 边界验真 + 一致错误语义 + 幂等语义”原则：
- **Branded Types（防参数串位）**：`ShardCoordinate([u8; 32])`、`SubstrateId(&'static str)`、`RawShardBlob`（构造时强制校验长度范围 `1..=960`）、`EphemeralKeypair`（`Drop` 时自动 `zeroize`）。
- **核心 Trait（dyn-compatible）**：
  ```rust
  #[async_trait::async_trait]
  pub trait SubstrateAdapter: Send + Sync {
      fn id(&self) -> SubstrateId;
      fn max_payload_bytes(&self) -> usize;
      /// Idempotent write for identical (coordinate, seq, blob).
      async fn put_shard(&self, req: PutShardRequest) -> Result<PutReceipt, SubstrateError>;
      /// Returns 0..N untrusted candidate blobs; protocol-core verifies & filters all candidates.
      async fn get_shard(&self, req: GetShardRequest) -> Result<Vec<FetchedShard>, SubstrateError>;
  }
  ```
- **统一错误类型**：
  - `CoreError`：`InvalidParameters` / `PayloadTooLarge` / `AuthenticationFailed` / `InsufficientShards { have, need }` / `DigestMismatch` / `ReplayDetected` / `InvalidPairingBundle` / `CryptoFailure`。
  - `SubstrateError`：`NotFound` / `Timeout` / `PayloadTooLarge { size, max }` / `RateLimited` / `TransportUnavailable(String)` / `ProtocolError(String)`。
- **可观测事件钩子（为 `probe-cli` 与 `live-visualizer` 预留只读只增结构）**：
  - `ProtocolEvent` 枚举（`ShardsSealed`、`ShardVerified`、`ShardRejected { reason }`、`MessageReconstructed { used_indices }`、`RatchetAdvanced { new_epoch }`），严格禁止在任何事件或 `Debug` 输出中泄露明文、密钥或私钥材料。

---

## 4. Tech Stack（已通过 crates.io 核验版本）

- **Language / Toolchain**：Rust Edition 2024（本机 `rustc 1.100.1 / cargo 1.100.1`）
- **Core Dependencies（`ghostshard-core` 零网络依赖）**：
  - `ml-kem = { version = "0.3.8", features = ["zeroize", "getrandom"] }`（FIPS 203 ML-KEM-768）
  - `x25519-dalek = { version = "3.0.0", features = ["static_secrets", "getrandom", "zeroize"] }`
  - `ed25519-dalek = { version = "3.0.0", features = ["zeroize"] }`
  - `chacha20poly1305 = { version = "0.11.0", features = ["zeroize", "getrandom"] }`
  - `blake3 = { version = "1.8.9", features = ["zeroize"] }`
  - `reed-solomon-simd = "3.1.0"`
  - `zeroize = { version = "1.9.2", features = ["derive"] }`
  - `getrandom = "0.4"`（或与上述 crypto crates 统一对齐的 `rand_core`）
  - `thiserror = "2"`、`serde = { version = "1", features = ["derive"] }`、`async-trait = "0.1"`
- **Dev Dependencies**：`proptest = "1"`（随机化属性测试与对抗模糊测试）

---

## 5. Commands

```bash
# 格式化检查
cargo fmt --all -- --check

# 编译核心库
cargo build -p ghostshard-core

# 静态审查（零警告门禁）
cargo clippy -p ghostshard-core --all-targets -- -D warnings

# 运行全部单元测试 + 属性测试 + 文档测试
cargo test -p ghostshard-core --all-targets

# 生成协议内核 API 文档
cargo doc -p ghostshard-core --no-deps
```

---

## 6. Project Structure

```text
ghostshard/
├── Cargo.toml                         # Cargo workspace 根配置
├── docs/
│   ├── intent/serverless-comm.md
│   └── ideas/ghostshard.md
├── spec/
│   ├── capability-map.md
│   └── SPEC-protocol-core.md
└── crates/
    └── ghostshard-core/
        ├── Cargo.toml
        ├── src/
        │   ├── lib.rs                 # 公开门面与版本常量
        │   ├── error.rs               # CoreError / SubstrateError 统一错误
        │   ├── types.rs               # Branded newtypes、配置、ProtocolEvent
        │   ├── kdf.rs                 # 领域隔离 BLAKE3 KDF 辅助函数
        │   ├── shamir.rs              # 恒定时间 GF(256) Shamir (k, n) 门限分割/插值
        │   ├── erasure.rs             # Reed-Solomon (k, n) + Shamir 认证碎纸编解码
        │   ├── ratchet.rs             # X25519 + ML-KEM-768 混合双棘轮与配对
        │   ├── hopping.rs             # 无时钟依赖 CoordinateRatchet 与滑动前瞻窗口
        │   ├── session.rs             # 端到端 Session 状态机（seal_message / ingest_shards）
        │   └── substrate.rs           # SubstrateAdapter 异步契约 Trait
        └── tests/
            ├── roundtrip.rs           # 正常收发、PQ 换钥、乱序与连续丢包恢复
            ├── adversarial.rs         # 投毒脏片、跨消息拼片、重放、截断、<k 片熵检
            └── vectors.rs             # 确定性测试向量与固定字节长不变性校验
```

---

## 7. Code Style

所有密钥类型必须 `#[derive(Zeroize, ZeroizeOnDrop)]` 且自定义脱敏 `Debug`；所有外部字节流在边界层立即验签/验 MAC 后再转为受信任内部类型：

```rust
/// Verifies an untrusted shard blob at the protocol boundary before any reconstruction.
pub fn unseal_shard(
    target: &ShardTarget,
    raw: &RawShardBlob,
) -> Result<VerifiedShard, CoreError> {
    if raw.as_bytes().len() != SHARD_WIRE_BYTES {
        return Err(CoreError::AuthenticationFailed);
    }
    let (nonce_bytes, ct) = raw.as_bytes().split_at(SHARD_NONCE_BYTES);
    let aad = build_shard_aad(target);
    let plaintext = decrypt_xchacha20(&target.shard_aead_key, nonce_bytes, &aad, ct)
        .map_err(|_| CoreError::AuthenticationFailed)?;
    VerifiedShard::parse_and_validate(&plaintext, target.shard_index)
}
```

- 命名规范：Rust 标准 `snake_case` / `UpperCamelCase`；协议常量全大写加单位后缀（如 `SHARD_WIRE_BYTES`, `ENVELOPE_FIXED_BYTES`）。
- 禁止在生产路径使用 `unwrap()` / `expect()` / `panic!()`；所有解析与解密错误返回 `Result<_, CoreError>`。
- 禁止在 `Debug` / `Display` / `ProtocolEvent` 中打印任何秘密字节或明文。

---

## 8. Testing Strategy

- **Unit Tests（模块内）**：
  - `shamir.rs`：验证 GF(256) 乘法结合律/逆元、任意 $k$ 份还原 100% 精确、任意 $k-1$ 份无法还原且独立随机。
  - `erasure.rs`：覆盖 $(k=3, n=9)$ 全部 $\binom{9}{3} = 84$ 种 3 片组合 100% 还原。
  - `hopping.rs`：验证双向零碰撞、前瞻窗口跳过 7 条死消息恢复、棘轮升代后坐标彻底变化。
- **Adversarial & Property Tests（`tests/adversarial.rs` + `proptest`）**：
  - 丢弃任意 $n-k=6$ 片 + 同时注入 10 份恶意伪造/比特翻转/跨坐标搬运脏片 → 100% 剔除脏片并无损还原原文。
  - 同一坐标重放已收消息 → 100% 触发 `ReplayDetected`。
  - 验证 1 字节明文、500 字节明文、PQ 换钥消息三者的输出碎片长度均为严格 **846 字节**，且连续两条相同明文输出碎片汉明距离接近 50%（无模式泄露）。
  - 验证不同角色/方向间配对、多轮交替聊天（含自动触发 ML-KEM-768 换钥轮）端到端无损闭环。

---

## 9. Boundaries

- **Always（必须做到）**：
  - 严格 TDD（先写失败测试再实现），每次提交前跑通 `cargo fmt --check`、`cargo clippy -- -D warnings`、`cargo test`。
  - 所有秘密材料实现 `ZeroizeOnDrop`，不在日志/事件/报错中泄露敏感字节。
  - 任何来自 `SubstrateAdapter` 的字节流全部视作恶意不可信输入，在边界验真。
- **Ask First（改动前必须先征询六本豆）**：
  - 修改任何密码原语选型（如更换 ML-KEM 参数集或 AEAD 算法）或破坏线缆格式版本号。
  - 为 `protocol-core` 新增任何非密码学外部依赖或提升单碎片字节上限超过 `900` 字节。
- **Never（绝对禁止）**：
  - 严禁在 `protocol-core` 中引入 `tokio::net`、`reqwest` 或任何网络 IO / 中心服务器地址。
  - 严禁在碎片线路格式中写入明文魔数、明文用户 ID 或明文消息长度。
  - 严禁删除或跳过失败的对抗测试来凑绿灯。

---

## 10. Success Criteria（全部可机器自动验收）

1. `cargo clippy -p ghostshard-core --all-targets -- -D warnings` 零警告通过。
2. `cargo test -p ghostshard-core --all-targets` 全部通过，包括：
   - $\binom{9}{3} = 84$ 种 3-of-9 子集组合还原 100% 成功；
   - 丢弃 6 片 + 混入 ≥5 份篡改/重放/跨消息脏片仍 100% 无损还原；
   - $< k$（1 片与 2 片）测试确认无法恢复密钥与明文；
   - 混合 `X25519 + ML-KEM-768` 棘轮在多轮双向对话中顺利完成换钥并推进 `ratchet_epoch` 与坐标链；
   - 连续丢失 5 条消息 + 乱序到达场景下滑动窗口自动恢复，不永久失步；
   - 所有输出碎片严格等于 `846` 字节，且不同明文长度产出完全相同的碎片字节数。
3. `protocol-core` 的 `Cargo.toml` 依赖树中零网络 IO 库。

---

## 11. Out of Scope (Deferred to V2)

- **长消息自动分块重组（>2 KB 文本 / 图片 / 文件）**：V1 先锁死单包 2,110 B 纯文本与信令，V2 叠加应用层分块或“碎纸信令 + IPv6/QUIC 直连快路径”。
- **恒定伪装背景噪声流（Cover Traffic）**：V2 作为高危隐私模式可选插件，避免 V1 复杂度爆炸。
- **群聊（MLS / 多方跳频坐标）**：V1 死磕 1v1 做到数学与实测双极致。
- **持久化加密本地数据库（SQLCipher / 状态落盘加密）**：`protocol-core` V1 提供可序列化的状态快照接口，具体本地落盘加密由上层 `probe-cli` / 客户端负责。

---

## 12. Resolved Decisions（已确认）

1. **ML-KEM-768 后量子换钥频率**：已确认采用**每次通信方向切换自动换钥**（收到对方消息后，我方下一次回复自动携带 `ML-KEM-768` 密文或新封装公钥完成全后量子泄露后恢复，并同步推进 `ratchet_epoch` 与坐标链）。
2. **自定义门限参数**：已确认默认 **$k=3, n=9$**，同时底层 `ThresholdConfig::new(k, n)` 支持任意合法参数 `2 <= k < n <= 32`（每片仍固定 `846` 字节，总内层包裹长度严格等于 `k * 736` 字节；当 `k=2` 时内层包裹 `1,472` 字节，可装普通消息及单轮 PQ 负载）。

