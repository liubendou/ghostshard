# Spec: `probe-cli` (`ghostshard-cli`) — V1

> 对应能力模块：`spec/capability-map.md` → `probe-cli`（依赖 `protocol-core`, `substrate-adapters`）

## 1. Objective
交付面向开发者与真实跨网实测的命令行工具 `ghostshard`，覆盖零服务器带外配对、本地加密持久化会话管理（`0600` 权限 + 原子替换）、多模式收发（`live` / `relay-only` / `pure-p2p` / `lan`）、主机故障注入压测（`bench`）、实时载体健康检查（`health`）与 2h/8h/24h 过夜留存探针（`retention drop / check`），并统一支持人类可读输出与 `--json` 机器可读输出。

## 2. Commands & Interface
- `ghostshard pair init --out <file> [--k 3 --n 9] [--passphrase <p> | $GHOSTSHARD_PASSPHRASE] [--json]`
- `ghostshard pair join --invite <gs1:...> --out <file> [--k 3 --n 9] [--passphrase <p>] [--json]`
- `ghostshard inspect --state <file> [--passphrase <p>] [--json]`
- `ghostshard send --state <file> --message <text> [--mode live|relay-only|pure-p2p|lan] [--relays <csv>] [--json]`
- `ghostshard recv --state <file> [--mode live|relay-only|pure-p2p|lan] [--watch] [--interval-ms 3000] [--json]`
- `ghostshard bench [--rounds 10] [--mode sim|lan|live] [--drop 0.25] [--poison 0.30] [--kill-carrier a|b] [--json]`
- `ghostshard health [--relays <csv>] [--timeout-secs 6] [--json]`
- `ghostshard retention drop --out <probe.json> [--mode live|relay-only]` / `retention check --in <probe.json>`

## 3. Security & Reliability Boundaries
- **Always**：状态文件统一经 `Session::export_sealed_state` 加密落盘，Unix 下强制 `0600` 权限，写入采用临时文件 + `rename` 原子替换；优先读取 `GHOSTSHARD_PASSPHRASE` 环境变量减少命令行历史泄露；所有输出严禁打印私钥或原始种子。
- **Never**：禁止在未认证或明文状态下落盘会话状态；禁止生产路径使用 `unwrap()` / `expect()` / `panic!()`。

## 4. Success Criteria
1. `cargo clippy -p ghostshard-cli --all-targets -- -D warnings` 零警告通过。
2. 端到端 CLI 二进制集成测试验证 `pair init` → `pair join` → `inspect` → 错误口令拒绝 → `bench --mode sim --drop 0.25 --poison 0.30 --json` → `bench --mode lan --json` 全部通过。
3. 实际在终端运行 `ghostshard health` 与 `ghostshard bench --mode sim --rounds 10` 输出真实可验证指标。
