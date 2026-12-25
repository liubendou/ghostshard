# Capability Map: GhostShard — V1

本能力图定义 GhostShard V1 自底向上构建的 4 个无环能力模块、职责边界与严格依赖方向。各模块的详细规范位于同目录 `spec/SPEC-<module-id>.md`。

| Module ID | Responsibility | Depends on |
| :--- | :--- | :--- |
| `protocol-core` | 纯密码学与协议内核（零网络 IO）：混合后量子内容加密与双棘轮（`X25519 + ML-KEM-768` + `XChaCha20-Poly1305`）、一次性跳频坐标棘轮（含抗丢包前瞻窗口）、门限秘密共享 + Reed-Solomon $k$-of-$n$ 认证切片与重组、统一固定尺寸密文包裹格式、以及向载体层暴露的 `SubstrateAdapter` 异步边界契约 | — |
| `substrate-adapters` | 可插拔公海载体适配器与并发多路调度引擎：BitTorrent Mainline DHT（BEP-44 可变项）、旋转免注册公开盲墙中继池（TLS/WSS 穿透与 24h+ 过夜留存）、以及用于 CI/对抗测试的内存故障注入载体（支持丢包/篡改/整载体断网模拟） | `protocol-core` |
| `probe-cli` | 面向开发与真网实测的命令行工具：带外配对码生成/导入、1v1 收发消息、真实跨网多轮压测（`bench`）、2h/8h/24h 过夜存活探测与结构化事件流输出 | `protocol-core`, `substrate-adapters` |
| `live-visualizer` | 上层实时可视化面板：零外部云依赖的本地 Web 控制台，实时展示消息碎纸成 $n$ 片、跳频一次性坐标、多载体落点、手动掐断载体或注入篡改脏片对抗演练，以及凑齐 $k$ 片瞬间亮灯还原的全过程与 1v1 可视化收发 | `protocol-core`, `substrate-adapters` |

**Build order**: `protocol-core` → `substrate-adapters` → `probe-cli` → `live-visualizer`

## Architectural Rules
- **单向无环**：依赖箭头严格自上而下指向底层；`protocol-core` 严禁引入任何网络运行时、socket 或具体公海载体依赖。
- **契约前置**：跨模块数据格式与 `SubstrateAdapter` 边界契约由提供方（`protocol-core`）在其规范中定义并版本化，上层仅消费公开接口。
- **可替换载体**：新增或替换载体（如 V2 增加 IPFS/libp2p、盲人邮差熟人节点、蓝牙近场或无线电）不得改动 `protocol-core` 的既有密文与切片逻辑。
