# Spec: live-visualizer (`crates/ghostshard-viz`)

## 1. Purpose & Boundary
`ghostshard-viz` delivers Module 4 (`live-visualizer`) from [capability-map.md](capability-map.md): a local-only, zero-external-CDN real-time web workbench that exposes GhostShard's cryptographic shredding (`3-of-9` constant 846-byte shards), one-time coordinate hopping, heterogeneous dual-carrier placement (`4x BT DHT` + `5x Blind Relays`), hostile fault/blackout/poisoning injection, and interactive `< k` threshold verification.

### Architectural Constraints
- Depends strictly on `ghostshard-core` and `ghostshard-substrates` (one-way acyclic).
- Strictly zero external CDN dependencies (all HTML, CSS, JS embedded at compile time via `include_str!` and served from same origin).
- Default bind address is strictly `127.0.0.1:8787` (never exposes to LAN/WAN unless `--bind` is explicitly overridden by the user).
- Workspace lints enforced (`unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`).

## 2. Security & Threat Model
| Threat | Mitigation |
| :--- | :--- |
| **XSS via chat messages or event strings** | Frontend renders all dynamic text strictly with `textContent` / `createTextNode` (zero `innerHTML` with API data); backend enforces `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`. |
| **Clickjacking / MIME sniffing** | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on `/api/*`. |
| **Secret leakage over HTTP** | Backend never serializes `root_secret`, `chain_key`, `next_epoch_seed`, ML-KEM decapsulation keys, or X25519 private keys. Only `SessionSummary`, truncated coordinate labels, raw public 846B wire shards, Shannon entropy, and sanitized `ProtocolEvent`s are exposed. |
| **SSRF via arbitrary relay URLs** | Live mode exclusively uses the hardcoded verified `DEFAULT_PUBLIC_BLIND_RELAYS` pool and `MainlineDhtAdapter`; HTTP API accepts no custom URLs. |
| **DoS / Oversized payloads** | Global request body cap (`16 KiB`); plaintext length validated `1..=2000` bytes; fault rates clamped/validated `0.0..=1.0`, latency `0..=5000ms`. |

## 3. HTTP API Contract
- `GET /` — Serves workbench HTML (`text/html; charset=utf-8`).
- `GET /assets/app.css` — Serves embedded stylesheet (`text/css; charset=utf-8`).
- `GET /assets/app.js` — Serves embedded script (`application/javascript; charset=utf-8`).
- `GET /api/state` — Returns full `WorkbenchSnapshot` JSON (mode, Alice & Bob `SessionSummary`, dual carrier fault profiles & telemetry counters, message history, latest 9-shard trace with 846B hex & Shannon entropy, sanitized audit events, latest carrier health report).
- `POST /api/send` — Body `{ "sender": "alice" | "bob", "text": String }`. Encrypts, shreds, dispatches across active carriers, polls recipient (with retry rounds under active poisoning in Sandbox mode), updates trace/history/events, and returns `SendRoundResponse`.
- `POST /api/faults` — Body `{ "carrier": "a" | "b", "offline": bool, "drop_rate": f64, "poison_rate": f64, "extra_latency_ms": u64 }`. Hot-updates Sandbox `MemoryFaultySubstrate` fault profile and returns updated snapshot.
- `POST /api/prove-threshold` — Body `{ "shard_indices": Vec<u8> }`. Runs real `ghostshard_core::erasure::reconstruct_envelope` on the selected verified shards from the latest message, returning exact pass/fail cryptographic proof (`InsufficientShards` when `< k`, verified envelope size + SHA/BLAKE3 digest match when `>= k`).
- `POST /api/mode` — Body `{ "mode": "sandbox" | "live" }`. Switches active router between deterministic fault-injectable Sandbox carriers and real public internet (`MainlineDhtAdapter` + `BlindRelayPoolAdapter`).
- `POST /api/health` — Probes real public blind relays and reports reachability + latency (non-blocking).
- `POST /api/reset` — Resets Alice & Bob to a fresh post-quantum pairing session and clears simulated carriers.

## 4. Verification Criteria
1. `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings.
2. Integration tests (`crates/ghostshard-viz/tests/api_e2e.rs`) verify:
   - Security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`) on `/` and `/api/state`.
   - `POST /api/send` roundtrip + XSS payload (`<img src=x onerror=alert(1)>`) preserved as raw text without server crash.
   - `POST /api/faults` killing Carrier A + 35% poisoning on Carrier B still delivers messages with `used_shard_indices` all from Carrier B (`4..=8`).
   - `POST /api/prove-threshold` with 2 shards fails (`reconstructed: false`) and with 3 shards succeeds (`reconstructed: true`).
3. Live browser visual and functional audit across desktop (`1440x900`) and mobile (`390x844`) confirms zero console errors, zero horizontal overflow, clean layout hierarchy, and interactive controls functioning end-to-end.
