# GhostShard Open Protocol Specification (v1 / v1.5)

> **Status:** Experimental / Unaudited Open Wire Specification  
> **Reference Implementation:** `ghostshard-core` (Rust, `#![forbid(unsafe_code)]`, zero network/OS I/O)  
> **Cross-Language Test Vectors:** [`test-vectors/ghostshard-v1.json`](test-vectors/ghostshard-v1.json)

---

## 1. Design Goals & Non-Goals

GhostShard is a **zero-server, metadata-resistant, post-quantum hybrid** messaging protocol. Rather than relying on a dedicated messaging server or persistent overlay network, GhostShard encrypts every message into a **constant-size envelope** (`2,208 B` by default), masks it with a one-time key split via **GF(256) Shamir Secret Sharing**, erasure-codes it via **Reed-Solomon $(k, n-k)$** (default `3-of-9`), seals every shard into an **IND$-CPA uniform 846-byte wire blob**, and scatters those shards across **heterogeneous public or self-hosted untrusted substrates** (BitTorrent Mainline DHT BEP-44, blind NIP-01 relays, self-hosted zero-knowledge HTTP/HTTPS Blind Couriers, LAN multicast) at **one-time cryptographically derived coordinates** that advance monotonically without wall-clock synchronization.

### Security Properties
1. **Zero Server Trust:** No central server holds user accounts, social graphs, message history, or decryption keys.
2. **Threshold Survival & Zero-Knowledge Shards:** Any $k$ distinct shards (default $3$ of $9$) reconstruct the full envelope; any $< k$ shards reveal mathematically **0 bits** of the one-time envelope mask key (`k_msg`).
3. **Constant Wire Footprint (Traffic-Analysis Resistance):**
   - Every sealed envelope is strictly `k * 736` bytes (`2,208 B` for $k=3$), whether carrying a 1-byte text message, a 1,088-byte ML-KEM-768 ciphertext, or a 1,184-byte ML-KEM-768 encapsulation key advertisement.
   - Every wire shard is strictly **`846` bytes** with no magic header, no cleartext length, and ~7.8+ bits/byte Shannon entropy.
4. **Post-Quantum Hybrid Forward Secrecy & PCS:** Continuous bidirectional `X25519 + FIPS 203 ML-KEM-768` ratcheting combined with per-message one-way symmetric chains (`next_epoch_seed` domain-separated from `chain_key`).
5. **Untrusted Carrier Boundary:** Every shard is AEAD-authenticated (`XChaCha20-Poly1305`) against its exact `(coordinate, ratchet_epoch, msg_seq, shard_index)` AAD before entering erasure decoding, defeating poisoning, substitution, and cross-slot replay.

### Explicit Non-Goals (Honest Threat Model)
- GhostShard does **not** hide your IP address at the network layer unless routed through Tor/SOCKS5 (`GHOSTSHARD_SOCKS5_PROXY` / `ALL_PROXY`).
- GhostShard does **not** protect a compromised endpoint OS with an active keylogger/rootkit.
- GhostShard has **not** yet undergone a third-party formal cryptographic audit.

---

## 2. Cryptographic Primitives & Encoding Conventions

- **Endianness:** All multi-byte integers (`u16`, `u32`, `u64`) are encoded in **big-endian** byte order.
- **Hash / KDF / XOF:** `BLAKE3` (256-bit default output; `derive_key` mode for KDF; XOF mode for envelope masking).
- **AEAD:** `XChaCha20-Poly1305` (256-bit key, 192-bit / 24-byte random nonce, 128-bit / 16-byte tag).
- **Classical DH:** `X25519` (RFC 7748; contributory shared secret check mandatory).
- **Post-Quantum KEM:** `ML-KEM-768` (NIST FIPS 203; EK = `1,184 B`, CT = `1,088 B`, SS = `32 B`).
- **One-Time Carrier Signatures:**
  - `Ed25519` (RFC 8032) for BEP-44 mutable items and Blind Courier HTTP PUT authentication.
  - `BIP-340` secp256k1 Schnorr (`x-only` 32-byte pubkey) for blind NIP-01 relay author pinning.
- **Base64:** Invites (`gs1:` / `gs2:`) use **URL-safe Base64 without padding** (`base64url_nopad`, RFC 4648 §5).

### 2.1 Length-Prefixed Domain-Separated KDF (`derive_raw32`)

All GhostShard key and public-identifier derivations use `BLAKE3::new_derive_key(domain)` over unambiguous length-prefixed framing:

```text
derive_raw32(domain: utf8, ikm: bytes, context_parts: [bytes, ...]) -> [u8; 32]:
  H = BLAKE3_derive_key(domain)
  H.update(u64_be(len(ikm)))
  H.update(ikm)
  H.update(u64_be(len(context_parts)))
  for part in context_parts:
      H.update(u64_be(len(part)))
      H.update(part)
  return H.finalize()[0..32]
```

> **Note:** Length-prefixing both `ikm` and every context element guarantees collision-free boundaries (e.g., `["ab", "c"] != ["a", "bc"]`).

### 2.2 Complete Domain Separation Registry

| Constant | Domain String | Purpose |
| :--- | :--- | :--- |
| `DOMAIN_INIT_I2R_COORD` | `ghostshard.v1.init.i2r.coord` | Initiator→Responder Epoch-0 coordinate chain key |
| `DOMAIN_INIT_R2I_COORD` | `ghostshard.v1.init.r2i.coord` | Responder→Initiator Epoch-0 coordinate chain key |
| `DOMAIN_ADVANCE_EPOCH` | `ghostshard.v1.coord.advance_epoch` | Advance coordinate chain key to `next_epoch` |
| `DOMAIN_COORD_DERIVE` | `ghostshard.v1.coord.derive` | Derive 32B one-time `ShardCoordinate` |
| `DOMAIN_ED25519_SEED` | `ghostshard.v1.coord.ed25519_seed` | Derive 32B one-time Ed25519 signing seed |
| `DOMAIN_BIP340_SEED` | `ghostshard.v1.coord.bip340_seed` | Derive 32B one-time secp256k1 BIP-340 seed (with counter) |
| `DOMAIN_SHARD_AEAD` | `ghostshard.v1.coord.shard_aead` | Derive 32B per-shard XChaCha20-Poly1305 key |
| `DOMAIN_SUBSTRATE_SEED` | `ghostshard.v1.coord.substrate_seed` | Derive 32B carrier placement/routing seed |
| `DOMAIN_INIT_I2R_CONTENT` | `ghostshard.v1.init.i2r.content` | Initiator→Responder Epoch-0 content root |
| `DOMAIN_INIT_R2I_CONTENT` | `ghostshard.v1.init.r2i.content` | Responder→Initiator Epoch-0 content root |
| `DOMAIN_EPOCH_CHAIN_INIT` | `ghostshard.v1.epoch.chain_init` | Split Epoch root → initial message chain key |
| `DOMAIN_EPOCH_NEXT_SEED` | `ghostshard.v1.epoch.next_seed` | Split Epoch root → independent next-epoch seed |
| `DOMAIN_RATCHET_HYBRID_MIX` | `ghostshard.v1.ratchet.hybrid_mix` | Combine `X25519_ss \|\| ML-KEM-768_ss` |
| `DOMAIN_CONTENT_ADVANCE` | `ghostshard.v1.content.advance_epoch` | Advance content root using `next_epoch_seed` + `mix` |
| `DOMAIN_MSG_KEY` | `ghostshard.v1.msg.key` | Derive per-message envelope AEAD key |
| `DOMAIN_MSG_NEXT_CHAIN` | `ghostshard.v1.msg.next_chain` | Advance symmetric chain key by 1 step |
| `ENVELOPE_MASK_DOMAIN` | `ghostshard.v1.envelope_mask` | BLAKE3-XOF one-time mask before Reed-Solomon |
| `DOMAIN_EK_COMMITMENT` | `ghostshard.v2.ek_commitment` | 32B BLAKE3 commitment to 1,184B ML-KEM-768 EK (`gs2:`) |
| `DOMAIN_SAFETY_FINGERPRINT` | `ghostshard.v1.safety_fingerprint` | 30-digit (`6 × 5`) out-of-band safety number |

---

## 3. Out-of-Band Pairing (`gs1:` & `gs2:`) and Safety Numbers

Peers assign asymmetric roles (`Initiator` creates the invite; `Responder` accepts it) to eliminate directional coordinate/key collisions.

### 3.1 Full Pairing Bundle (`gs1:`, 1,249 bytes)

String format: `"gs1:" + base64url_nopad(bundle_bytes)` (~1,670 characters).

| Offset | Length | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `1` | `version` | `0x01` (`PROTOCOL_VERSION`) |
| `1` | `32` | `root_secret` | 256-bit OS CSPRNG symmetric post-quantum bootstrap secret |
| `33` | `32` | `initiator_x25519_pk` | Initiator's initial `ek_id = 0` X25519 public key |
| `65` | `1184` | `initiator_mlkem768_ek` | Initiator's initial `ek_id = 0` FIPS 203 ML-KEM-768 EK |

### 3.2 Compact QR Pairing Bundle (`gs2:`, 97 bytes — Recommended)

String format: `"gs2:" + base64url_nopad(bundle_bytes)` (**134 characters**, 12× shorter for low-density QR codes).

| Offset | Length | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `1` | `version` | `0x02` (`COMPACT_PAIRING_VERSION`) |
| `1` | `32` | `root_secret` | 256-bit pre-shared bootstrap secret |
| `33` | `32` | `initiator_x25519_pk` | Initiator's initial `ek_id = 0` X25519 public key |
| `65` | `32` | `ek_commitment` | `derive_raw32("ghostshard.v2.ek_commitment", initiator_mlkem768_ek, [])` |

**MITM Verification Rule for `gs2:`:** When the Initiator sends its first `FLAG_ADVERTISE_EK` (`ek_id = 0`) envelope, the Responder MUST verify:
1. `ext_id == 0`,
2. `sender_x25519_pk == invite.initiator_x25519_pk`, AND
3. `derive_raw32("ghostshard.v2.ek_commitment", ext_slice, []) == invite.ek_commitment`.
Any mismatch MUST fail with `AuthenticationFailed` without mutating state.

### 3.3 Shared 30-Digit Safety Number (`6 × 5`)

Both `gs1:` and `gs2:` produce the **exact same** human-verifiable safety number:

```text
digest = derive_raw32(
    "ghostshard.v1.safety_fingerprint",
    root_secret,
    [initiator_x25519_pk, ek_commitment]
)
for i in 0..6:
    group[i] = format("{:05}", u32_be(digest[4*i .. 4*i+4]) % 100_000)
safety_fingerprint = join(group, "-")   // e.g. "04128-92710-55301-84012-19384-66209"
```

---

## 4. Coordinate Hopping Ratchet

Each direction (`Initiator → Responder` and `Responder → Initiator`) maintains an independent coordinate chain key `coord_chain_key`, `ratchet_epoch: u32`, and monotonic `msg_seq: u64` (zero wall-clock dependency).

### 4.1 Initialization & Epoch Advance
- Epoch 0:
  - I2R: `coord_chain_key = derive_raw32("ghostshard.v1.init.i2r.coord", root_secret, [])`
  - R2I: `coord_chain_key = derive_raw32("ghostshard.v1.init.r2i.coord", root_secret, [])`
- Advancing from `epoch` to `next_epoch = epoch + 1` with `ratchet_mix_secret` (32 B):
  - `coord_chain_key = derive_raw32("ghostshard.v1.coord.advance_epoch", coord_chain_key, [u32_be(next_epoch), ratchet_mix_secret])`
  - Reset `msg_seq = 0`.

### 4.2 Per-Shard Target Derivation
For `(epoch: u32, seq: u64, shard_index: u8)` with `ctx = [u32_be(epoch), u64_be(seq), [shard_index]]`:
1. `coordinate = derive_raw32("ghostshard.v1.coord.derive", coord_chain_key, ctx)` (32 B).
   - BEP-44 salt (when using BitTorrent DHT) = `coordinate[0..16]`.
2. `ed25519_seed = derive_raw32("ghostshard.v1.coord.ed25519_seed", coord_chain_key, ctx)` → RFC 8032 Ed25519 keypair (`verifying_key: [u8; 32]`).
3. `bip340_seed`: Rejection-sampled over `counter = 0u32..256`:
   - `candidate = derive_raw32("ghostshard.v1.coord.bip340_seed", coord_chain_key, [u32_be(epoch), u64_be(seq), [shard_index], u32_be(counter)])`
   - Select the first `candidate` that is a valid secp256k1 scalar (`1 <= s < n`); derive its 32-byte BIP-340 x-only public key.
4. `shard_aead_key = derive_raw32("ghostshard.v1.coord.shard_aead", coord_chain_key, ctx)` (32 B).
5. `substrate_route_seed = derive_raw32("ghostshard.v1.coord.substrate_seed", coord_chain_key, ctx)` (32 B).

### 4.3 Receiver Lookahead & Replay Protection
- Receivers probe active epoch slots `next_expected_seq .. next_expected_seq + lookahead_window` (default `8`), up to `MAX_SKIPPED_SLOTS = 32` skipped out-of-order holes, and retain up to `MAX_HISTORY_EPOCHS = 2` previous epochs for late stragglers.
- Any `(epoch, seq)` already marked delivered MUST return `ReplayDetected`.

---

## 5. Hybrid Post-Quantum Content Ratchet & Fixed-Size Envelope

### 5.1 Epoch-0 Forward Secrecy Separation
Upon pairing, both peers compute their directional Epoch-0 roots and immediately split each into two **cryptographically independent** 32-byte keys, then erase `root_secret`:

```text
epoch_root       = derive_raw32(init_content_domain, root_secret, [])
chain_key        = derive_raw32("ghostshard.v1.epoch.chain_init", epoch_root, [u32_be(epoch)])
next_epoch_seed  = derive_raw32("ghostshard.v1.epoch.next_seed",  epoch_root, [u32_be(epoch)])
```

Per-message key derivation (`seq = 0, 1, ...`):
```text
msg_key    = derive_raw32("ghostshard.v1.msg.key",        chain_key, [u32_be(epoch), u64_be(seq)])
next_chain = derive_raw32("ghostshard.v1.msg.next_chain", chain_key, [u32_be(epoch), u64_be(seq)])
```

Hybrid PQ mix derivation when encapsulating/decapsulating against peer's receiver key `ek_id` for `target_epoch = sender_epoch + 1`:
```text
mix_secret = derive_raw32(
    "ghostshard.v1.ratchet.hybrid_mix",
    x25519_shared_secret || mlkem768_shared_secret,
    [u32_be(ek_id), u32_be(target_epoch)]
)
next_root = derive_raw32(
    "ghostshard.v1.content.advance_epoch",
    next_epoch_seed,
    [u32_be(target_epoch), mix_secret]
)
```

### 5.2 Constant-Size Wire Envelope Layout (`k * 736` bytes; `2,208 B` for `k = 3`)

- **Outer AEAD Framing:**
  - `nonce` (`24 B`, OS CSPRNG)
  - `ciphertext || poly1305_tag` (`envelope_bytes - 24` bytes, encrypting `body` of exact length `envelope_bytes - 40 = 2,168 B`).
- **Outer Envelope AAD (exact 29 bytes):**
  ```text
  b"ghostshard.v1.env" (17 B) || u32_be(epoch) (4 B) || u64_be(seq) (8 B)
  ```
- **Decrypted `body` Layout (`2,168 B` for `k = 3`):**

| Offset | Length | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `1` | `version` | `0x01` |
| `1` | `1` | `flag` | `0x00` (`NONE`), `0x01` (`KEM_CIPHERTEXT`), `0x02` (`ADVERTISE_EK`) |
| `2` | `4` | `sender_epoch` | Sender's active TX epoch (must equal `expected_epoch`) |
| `6` | `4` | `ack_peer_epoch` | Sender's active RX epoch (acknowledges peer's PQ epoch upgrade) |
| `10` | `8` | `msg_seq` | Sender's monotonic message sequence (must equal `expected_seq`) |
| `18` | `8` | `sent_unix_secs` | Advisory Unix timestamp (UX display only; never used for key/coord derivation) |
| `26` | `32` | `header_x25519_pk` | Ephemeral X25519 pubkey (if `flag=0x01`), own receiver X25519 pubkey (if `flag=0x02`), or zeroed (`0x00`) |
| `58` | `4` | `ext_id` | Target peer `ek_id` (`0x01`), advertised own `ek_id` (`0x02`), or `0` (`0x00`) |
| `62` | `2` | `ext_len` | `0` (`0x00`), `1088` (`0x01`, ML-KEM-768 CT), or `1184` (`0x02`, ML-KEM-768 EK) |
| `64` | `2` | `pt_len` | Exact byte length of `plaintext` |
| `66` | `ext_len` | `ext_bytes` | Extension bytes |
| `66 + ext_len` | `pt_len` | `plaintext` | Application payload (raw UTF-8 or `GSF1` chunk frame) |
| Remainder | padded to `2168` | `padding` | OS CSPRNG random padding bytes |

### 5.3 Atomic Receiver State Transition & Idempotent KEM Retry
1. All parsing, AEAD authentication, X25519 contributory check, ML-KEM-768 decapsulation, and `gs2:` commitment checks MUST complete **before** mutating any ratchet state.
2. When a sender proposes a PQ epoch upgrade (`pending_tx_upgrade`), the sender continues sending on the current epoch until receiving `ack_peer_epoch >= target_epoch`. If the peer replies twice with a stale `ack_peer_epoch < target_epoch`, the sender **retransmits the exact same `(eph_x25519_pk, mlkem_ct)`** (idempotent retry) rather than regenerating a conflicting KEM ciphertext.

---

## 6. Threshold Shredding & 846-Byte IND$-CPA Wire Shards

Given a fixed-size encrypted `envelope` of length `L = k * 736` bytes and validated `(k, n)` (`2 <= k < n <= 32`, default `k = 3, n = 9`):

### 6.1 One-Time Envelope Masking
1. Generate random 32-byte `k_msg` via OS CSPRNG.
2. Compute `mask = BLAKE3_derive_key_xof("ghostshard.v1.envelope_mask", k_msg)[0..L]`.
3. `masked_envelope = envelope XOR mask`.
4. `envelope_digest = BLAKE3(masked_envelope)` (32 B).

### 6.2 Constant-Time GF(256) Shamir Secret Sharing
- Finite field: $\text{GF}(2^8)$ with AES irreducible polynomial $x^8 + x^4 + x^3 + x + 1$ (`0x11B`).
- For each byte lane $b \in [0, 32)$, construct polynomial $f_b(x) = k_{\text{msg}}[b] + \sum_{d=1}^{k-1} c_{b,d} x^d$ with OS CSPRNG coefficients $c_{b,d}$.
- Share `idx` (`0 <= idx < n`) evaluates at non-zero coordinate **`x = idx + 1`** (`1..=n`) yielding `share_y[0..32]`.
- Reconstruction uses constant-time Lagrange interpolation at $x = 0$ with Fermat inversion $a^{-1} = a^{254}$.

### 6.3 Reed-Solomon `(k, n - k)` Systematic Erasure Coding
- Split `masked_envelope` into `k` contiguous chunks of exact length `RS_CHUNK_BYTES = 736` bytes (`chunk[0..k]`).
- Compute `n - k` parity chunks (`chunk[k..n]`, each `736` bytes) using systematic Reed-Solomon over $\text{GF}(2^{16})$ (compatible with `reed-solomon-simd` / Leopard-RS layout).

### 6.4 Per-Shard Plaintext (`806 B`) & Wire Blob (`846 B`)

| Offset | Length | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `1` | `version` | `0x01` |
| `1` | `1` | `k` | Threshold $k$ |
| `2` | `1` | `n` | Total shards $n$ |
| `3` | `1` | `shard_index` | `0..n` (must match slot's expected `shard_index`) |
| `4` | `2` | `envelope_len` | `u16_be(k * 736)` |
| `6` | `32` | `shamir_share_y` | `y`-values evaluated at `x = shard_index + 1` |
| `38` | `32` | `envelope_digest` | `BLAKE3(masked_envelope)` |
| `70` | `736` | `rs_chunk` | Systematic RS data (`0..k`) or parity (`k..n`) chunk |

**Shard AEAD Sealing (`XChaCha20-Poly1305`):**
- Key: `shard_aead_key` (32 B, derived per `(epoch, seq, shard_index)`).
- Nonce: `24 B` OS CSPRNG.
- **Shard AAD (exact 64 bytes):**
  ```text
  b"ghostshard.v1.shard" (19 B) || coordinate (32 B) || u32_be(epoch) (4 B) || u64_be(seq) (8 B) || u8(shard_index) (1 B)
  ```
- **Wire Blob (exact `846` bytes):**
  ```text
  nonce (24 B) || ciphertext (806 B) || poly1305_tag (16 B)
  ```

---

## 7. Multi-Envelope Chunking Framing (`GSF1`, v1.5)

To carry long texts, PNG/WebP/JPEG images, or binary attachments up to `MAX_TRANSFER_BYTES = 262,144 B` (256 KiB) without breaking constant-size envelopes or pausing ML-KEM-768 key rotation, application payloads MAY be framed inside `plaintext` with `GSF1`.

- **Backward Compatibility:** Any decrypted `plaintext` **not** starting with `b"GSF1"` is treated as a single-envelope legacy UTF-8 text message (`ContentKind::Text`).
- **Chunk Size:** `DEFAULT_CHUNK_DATA_BYTES = 768 B` (maximum frame size `63 + 64 + 768 = 895 B <= 918 B`, leaving guaranteed headroom for a simultaneous `1,184 B` ML-KEM-768 EK advertisement inside every `2,208 B` envelope).

| Offset | Length | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `4` | `magic` | `b"GSF1"` |
| `4` | `1` | `content_kind` | `0x01` Text, `0x02` PNG, `0x03` WebP, `0x04` JPEG, `0x05` Binary |
| `5` | `16` | `transfer_id` | Random 128-bit transfer identifier |
| `21` | `2` | `chunk_idx` | `0 .. total_chunks - 1` |
| `23` | `2` | `total_chunks` | Total envelopes in transfer (`>= 1`) |
| `25` | `4` | `total_len` | Full assembled payload byte length (`<= 262,144`) |
| `29` | `32` | `full_digest` | `BLAKE3(assembled_payload)` |
| `61` | `2` | `name_len` | UTF-8 basename length (`<= 64`; path separators stripped) |
| `63` | `name_len` | `filename` | Sanitized UTF-8 filename |
| `63 + name_len` | `<= 768` | `chunk_data` | Raw chunk slice |

---

## 8. Substrate Carrier Wire Bindings

### 8.1 Blind Courier HTTP/HTTPS Protocol (`ghostshard-courier-v1`)

- **Upload (`PUT /v1/shards/{coord_hex}`):**
  - Body: exact `846` bytes raw binary (`application/octet-stream`).
  - Header `X-GS-VK`: 64 lowercase hex chars (one-time Ed25519 verifying key).
  - Header `X-GS-Sig`: 128 lowercase hex chars (Ed25519 signature over the 89-byte `signable` buffer below).
  - **Canonical 89-byte `signable` buffer:**
    ```text
    b"ghostshard.v1.courier.put" (25 B) || coordinate (32 B) || BLAKE3(blob_bytes) (32 B)
    ```
  - Server MUST reject invalid length (`400`), invalid signature (`403`), or an overwrite attempt with a different `X-GS-VK` (`409`).
- **Fetch (`GET /v1/shards/{coord_hex}?vk={vk_hex}`):**
  - Returns `200 OK` + raw `846` bytes (`Cache-Control: no-store`, `X-GS-VK` header) if stored, non-expired, and matching optional `vk`; otherwise `404 Not Found`.

### 8.2 Blind NIP-01 Relay Binding (`blind-relay`)
- Event kind: `24242` (or configured ephemeral/replaceable kind), signed by the one-time **BIP-340** secp256k1 keypair derived for `(epoch, seq, shard_index)`.
- Tag `["d", coord_hex]`; `content` = Base64(846-byte shard).
- Receivers filter by **both** `#d = [coord_hex]` **and** `authors = [ephemeral_schnorr_xonly_hex]` to prevent third-party flooding at a known coordinate.

### 8.3 BitTorrent Mainline DHT Binding (`bt-dht-bep44`)
- Mutable item (`BEP-44`) signed by the one-time **Ed25519** keypair with `salt = coordinate[0..16]`, `seq = 1`, `v = 846-byte shard`.

---

## 9. Conformance Verification

Implementations claiming GhostShard V1/V1.5 compatibility MUST pass every test vector in [`test-vectors/ghostshard-v1.json`](test-vectors/ghostshard-v1.json), verified continuously in CI via:

```bash
cargo test -p ghostshard-core --test golden_vectors
```
