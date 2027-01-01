# OpenWrt 透明 HTTPS 抓包插件设计

- 状态：已实现（v0.1.0）；实现差异见 14.4
- 版本：v2
- 形态：OpenWrt LuCI 插件 + 后台服务
- 项目名：`luci-capture-proxy`
- Go 模块：`github.com/mzzsfy/luci-capture-proxy`
- OpenWrt 包（设计）：`capture-proxy`、`luci-app-capture-proxy`；当前实现合并交付为单个 `luci-capture-proxy` IPK，见 14.4
- 目标 OpenWrt：24.10，x86_64

## 1. 目标与边界

### 1.1 目标

在 OpenWrt 路由器上按设备（MAC）进行透明 HTTPS 抓取：

- 选中设备的 IPv4 TCP HTTP/HTTPS 请求全部进入本地代理，不要求客户端配置代理。
- 只对策略命中的域名进行 TLS 解密；策略外流量原样直通。
- 对选中设备的明文 DNS 提供 fake-IP 映射路径；非策略查询保留原 DNS 上游。
- 对自定义 HTTPS DNS、拿到真实 IP 后直连的应用，通过 SNI/Host 识别；没有 SNI 时按设备选择 IP-SAN 证书兜底。
- 支持 HTTP/1.1 与 HTTP/2 的捕获、流式转发和 flow 记录。
- 支持按域名把上游连接交给 HTTP、HTTPS 或 SOCKS5 代理。
- 支持按设备启用的 TLS 兼容插件，处理近期证书链和 CA 信任变化引发的 HTTPS 故障。
- 支持编译期协议内容插件，只读解析 WebSocket 消息、SSE 事件等应用层内容，并把结构化记录写入 flow；后续可用同一扩展点加入自定义协议解析器。
- 通过 LuCI 管理设备、策略、flows、上游代理、插件与证书。
- 通过独立的只读 MCP 端点，让内网 AI 查询已捕获 flow 并分析对应请求；不提供写操作。

实现从零开始，传输层不沿用现有 `../proxySupport` 的正向代理模型。扩展能力采用第 10 节的 Go 编译期插件模型，不引入 JavaScript 或脚本引擎。

### 1.2 当前版本不做

- QUIC/HTTP/3：不解析、不支持，直接拒绝；依赖 TCP 回落。
- IPv6 捕获与 IPv6 QUIC 拒绝。
- HTTP/2 明文（h2c）与 HTTP/2 Extended CONNECT（WebSocket over h2）。
- 非 `proxy.capture_ports` 端口。
- HTTP 请求/响应改写插件。
- 协议内容改写、协议消息重放与压缩负载自动解压；协议内容插件只读观察，不改变转发字节。
- MCP 写操作、脚本执行、配置/证书管理、resources、prompts 与 stdio 传输；MCP 不按设备或域名分权，也不提供 TLS 终止。
- 证书 pinning 绕过、ECH 解密。
- CA 在线轮换与匿名公开证书下载端点。

### 1.3 硬前提与限制

- 客户端必须信任本插件的 CA，并接受其签发的证书。iOS 需要完成手动完全信任；Android 7 及以上应用默认不信任用户 CA，需要系统 CA、应用自身信任配置或其他前提。
- 启用证书 pinning 的应用无法被 MITM。
- 客户端发送 ECH 时不做 MITM，原样直通。
- 客户端解析器可能把 DNS TTL 钳制到自身最小值，服务端无法强制清除缓存。
- 只有进入 MITM 的连接才能被 TLS 兼容插件处理；原始直通流量不受插件影响。
- 协议内容插件同样只观察命中策略并进入 MITM 的 flow；原始直通流量不解析。插件解析失败、超过预算或被截断时，flow 内容不完整，但转发字节不受影响。

## 2. 术语

| 术语 | 含义 |
| --- | --- |
| 设备 | 被选中的 LAN 客户端，以 MAC 标识；每个设备有独立的本地监听端口 |
| 策略域名 | 归属某设备、需要抓取的域名模式（精确、通配或后缀） |
| fake IP | 策略域名 A 查询返回的虚拟 IPv4 地址 |
| fake 路径 | 目标地址属于 fake IP，通过映射直接确定 host 的路径 |
| 真实 IP 路径 | 目标地址是真实地址，需要解析 ClientHello 或 HTTP 请求的路径 |
| 策略命中 | 连接级 SNI 或请求级 authority 命中设备策略 |
| 原始直通 | 不终结 TLS、不做 HTTP 语义解析/记录/改写，直接转发字节；分类阶段允许读取首部 |
| IP-SAN | 无 SNI 时使用包含目标 IP 的证书完成 MITM 的兜底能力 |
| 上游路由 | 按域名选择直连或指定上游代理的规则 |
| 编译期插件 | 以 Go package 形式实现、由 build tag 决定是否进入 manager 二进制的扩展 |
| TLS 修复插件 | 在源站 TLS 校验阶段介入的编译期插件 |
| 协议内容插件 | 只读解析命中策略流量的应用层内容、由 build tag 编入的编译期插件 |
| 协议内容 | 协议内容插件按方向输出的结构化记录，存储在 flow 中，与请求/响应正文样本分开读取 |
| 插件数据 | 带版本号、随包分发、由插件读取的只读数据文件 |
| flow | 一条被记录的 HTTP 请求/响应或没有请求的连接记录；HTTP/2 下对应一个 stream，连接记录以 `scope=connection` 区分 |
| MCP | Model Context Protocol；本项目的只读分析端点，提供 `flows`、`status`、`devices`、`clients`、`plugins`、`diagnose` 六个只读工具 |
| 租约 | fake IP 与设备、host 的绑定在策略失效后的残留有效期，长度与 `dns.fake_ttl` 相同 |

## 3. 默认参数

文档其余部分引用下表中的键，不重复数值；实现以配置值为准。

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `dns.fake_prefix` | `198.18.0.0/16` | fake IPv4 地址池 |
| `dns.fake_ttl` | `30s` | fake A 记录 TTL；残留租约有效期同此值 |
| `dns.negative_ttl` | `0` | `AAAA`、`SVCB`、`HTTPS` 的 NODATA 负缓存 TTL，以及 SOA MINIMUM |
| `proxy.capture_ports` | TCP 80(http)、443(tls) | 捕获与重定向端口；每端口显式声明协议，自定义端口必须指定 |
| `proxy.sni_read_timeout` | `5s` | 读取 ClientHello 的上限 |
| `proxy.sni_read_limit` | `32 KiB` | ClientHello、MITM HTTP 请求与上游响应头最大缓存；不得超过默认值 |
| `proxy.port_base` | `15000` | 每设备透明代理本地端口基址，按设备槽位递增 |
| `dns.port_base` | `25000` | 每设备 DNS 本地端口基址，按设备槽位递增 |
| 设备对象 `ip_san` | `false` | 每个设备的 IP-SAN 开关默认值 |
| `route_defaults.fallback_direct` | `false` | 每条路由默认不在代理失败时回退直连 |
| `route_defaults.priority` | `0` | 设备作用域与域名明确度相同时的优先级；大者优先 |
| `plugins.default_enabled` | `false` | 除 eMudhra 安全基线外的 TLS 修复插件默认不启用 |
| `plugins.emudhra_guard.default_enabled` | `true` | 选中设备默认执行 eMudhra 平台封禁匹配 |
| `flows.body_sample_max` | `64 KiB` | flow 请求/响应体采样上限，同时作为每个 flow 的协议内容总数据预算；允许范围不超过 128 KiB |
| `flows.retention` | `24h` | flows 保留期 |
| `request_modification.enabled` | `false` | 请求修改总开关；默认规则为空，规则字段与限制见[请求修改](request-rewrite.md) |
| `mcp.enabled` | `false` | 只读 MCP 端点开关 |
| `mcp.listen` | `127.0.0.1:8787` | 只读 MCP 的 Streamable HTTP 监听；仅 IPv4 `host:port` |
| `mcp.token` | 空 | MCP Bearer 令牌；启用时必填、只写不读，长度与字符集由 `internal/config` 的常量约束 |
| `limits.websocket_idle_timeout` | `10m` | WebSocket 升级后双向空闲超时 |
| `limits.max_devices` | `256` | 可分配独立端口槽位的设备上限 |
| `limits.max_connections_per_device` | `1024` | 单设备并发连接上限 |
| `limits.max_connections_total` | `4096` | 全部设备并发连接上限 |
| `limits.max_h2_streams_per_connection` | `256` | 单客户端 h2 连接并发流上限 |
| `limits.max_dns_queries_per_second` | `256` | 单设备 DNS 查询速率上限 |
| `limits.flow_queue_size` | `1024` | flow 异步写入队列上限 |
| `limits.dial_timeout` | `10s` | 上游与代理建连超时 |

## 4. 总体架构

```text
LAN 客户端
   │
   ▼
nft（仅选中 MAC；IPv4 TCP HTTP/HTTPS、DNS、UDP 443）
   │
   ├─ TCP 捕获端口 ───────> 每设备透明代理端口 ──> 分类器
   │                                              ├─ fake 映射路径
   │                                              ├─ 真实 IP 解析路径
   │                                              ├─ IP-SAN 路径
   │                                              └─ 原始直通
   │                                                     │
   │                                                     ▼
   │                                          上游适配器（直连/HTTP/HTTPS/SOCKS5）
   │                                                     │
   │                                                     ▼
   │                                                  源站
   │
   └─ UDP/TCP 53 ──> 每设备 DNS 端口 ──> fake 应答 / 转发原 DNS 上游
```

组件：

- nft 规则管理器：维护自有表、每设备重定向、固定 QUIC 拒绝、清理与保护。
- 每设备 DNS：分配 fake IP，处理策略域名的特殊记录，其余转发到原始 DNS 上游。
- 每设备透明代理：按监听端口识别设备；读取原始目的地址；分类、MITM、h2、原始直通、上游路由。
- 上游适配器：直连、HTTP 代理、HTTPS 代理、SOCKS5 代理。
- 插件装配层：Go build tag 决定编译进 manager 的插件集合；TLS 修复插件按设备启用并在源站 TLS 校验阶段生效，协议内容插件编入后自动观察命中策略的流量。
- 请求修改：命中策略的 HTTP 请求在 MITM 后、选路上游前按有序规则修改；Host 修改会重新选路，Flow 记录规则结果与原始/转发差异。
- 策略与配置存储：持久分区；flows 默认放易失分区。
- CA 服务：根证书、叶子证书缓存、经认证的根证书下载。
- 后台进程：manager（配置/数据面/RPC）与 guard（看护与清理）。
- MCP 只读端点：独立 HTTP 监听，复用 manager 的 flow 查询与校验，按访问快照鉴权；默认关闭。
- LuCI：设备、flows、上游、插件、设置、诊断。

## 5. nft 数据面

### 5.1 规则

- 使用自有 `inet` 表；不 flush 其他表，不删除其他模块的 conntrack。
- 仅处理从 LAN 接口进入、源 MAC 属于选中设备的流量。
- 对 TCP 捕获端口与 UDP 443，排除 LAN 网段、本机地址与显式排除 CIDR，避免劫持路由器管理、NAS、同网段服务；DNS 规则不受此排除限制。
- 捕获端口按配置绑定 `http` 或 `tls`；默认 80 为 http、443 为 tls；自定义端口必须指定，同一端口不得声明两种协议。
- 目标为捕获端口的 TCP 流量 DNAT 到该设备对应的本地回环端口。
- 选中设备发往任意地址的 UDP/TCP 53 都 DNAT 到该设备的 DNS 端口，包括路由器自身和 LAN DNS。
- 目标为 IPv4 UDP 443 时一律 `reject`（带 ICMP port-unreachable）；不提供放行模式，不解析 QUIC。
- 本版不处理 IPv6；进入 IPv6 阶段后，QUIC 拒绝同步扩展到 IPv6。
- 启用 `route_localnet` 使本机回环 DNAT 可行；启动时记录原值，退出时恢复。
- 启动顺序：先监听代理与 DNS，再一次性应用 nft；退出时先撤销规则再关闭监听。
- 规则更新通过单事务重写自有链，规则计数、应用失败与回滚状态写入状态接口。

### 5.2 设备身份

- 设备在连接建立时由本地监听端口确定，不依赖 ARP、DHCP 或请求内容。
- 每个设备分配相互独立的代理端口与 DNS 端口。
- 设备增删改只影响新连接；已有连接按建立时的设备配置继续。

### 5.3 关闭与清理

- 全局捕获开关是总开关；关闭时所有设备停止捕获，设备级开关不生效；全局开启后可按设备单独关闭。
- 关闭全局抓包：移除真实 IP 流量重定向、DNS 重定向和 QUIC 拒绝；已存在的连接允许自然结束。
- 设备级关闭沿用同一清理流程，只作用于该设备；客户端已缓存的 fake IP 由 fake 池租约路径直通至到期。
- fake 池保留时间与 `dns.fake_ttl` 相同：保留期间只做“原始直通”，不记录、不分发新的 fake 应答；到期后撤销映射与规则。
- 服务崩溃或进程被终止：guard 撤销自有表并恢复 `route_localnet`；客户端在解析器缓存到期后重新查询。服务不可用时无法提供 fake 池直通租约。
- 修改抓包开关、策略或插件只影响之后建立的连接；h2 长连接的已建立流按连接建立时的插件集合与数据版本处理。

## 6. DNS 与 fake-IP

### 6.1 查询处理

- 选中设备的 DNS 查询只进入该设备的 DNS 端口；不改变非选中设备的 DNS。
- 策略域名的 `A`：返回所属设备的 fake IP，TTL 为 `dns.fake_ttl`。
- 策略域名的 `AAAA`、`SVCB`、`HTTPS`：返回 NOERROR/NODATA，TTL 与 SOA MINIMUM 使用 `dns.negative_ttl`。
- 其他类型、非策略域名：转发到 DNAT 记录的原始目的 DNS 服务器；设备原本使用路由器 dnsmasq 时仍到 dnsmasq，使用 LAN DNS 时仍到该 LAN DNS；不改写、不缓存上游结果。
- NODATA 只抑制新的 HTTPS/SVCB 配置发现，不能排除已缓存的 ECH；TLS 路径仍按 ClientHello 检查 ECH。
- 转发失败按 DNS 常规失败返回；不得把上游失败伪造为策略域名应答。
- 不支持 DNSSEC 的 fake 应答；对 fake 应答不保证 DNSSEC 通过。

### 6.2 fake 地址与映射

- fake 分配按设备隔离：同一 fake 地址在不同设备上可以映射不同 host；连接所属设备由端口确定。
- 映射记录 `(设备, fake IP, host)`、创建它的 A 查询的原始 DNS 服务器（地址/端口）、创建来源、最后 DNS 应答时间和租约状态。
- 同一设备/相同 host 的映射被再次命中时，沿用现有映射及其 DNS 服务器，不因客户端本次查询目标不同而更换真实解析器；映射重建时才记录新的 DNS 服务器。
- 代理侧需要真实连接 fake 映射的 host 时，使用该映射记录的 DNS 服务器解析，不使用系统默认解析器或本插件的 fake 监听；该内部查询从管理器发出，绕过 fake 应答逻辑。
- 该 DNS 服务器不可达或解析失败时，连接失败，不静默切换解析器。
- 策略仍有效时，映射持续有效，不依赖客户端是否再次查询。
- 池耗尽、无法分配或原始 DNS 服务器异常时 fail-open：向原始 DNS 服务器查询并返回真实 A（或按正常 DNS 失败），后续连接走真实 IP 路径。
- 映射持久化到策略存储，重启后可恢复；租约与连接状态按当前时间判断。

### 6.3 策略变更与租约

- 域名从设备策略移除或抓包关闭后，停止为它返回 fake，并停止收集新的 fake 应答。
- 对已发出的 fake IP，在租约有效期内按映射 host 做原始直通、不记录；命中上游路由时按路由转发且不做本地解析，否则用映射记录的 DNS 服务器真实解析后直连；租约到期后撤销映射并要求重查。
- 租约有效期采用 `dns.fake_ttl`，不设额外延长。
- 客户端解析器自行钳制 TTL 或使用内部缓存时，可能超出服务端租约；这是已知限制，服务端不能强制刷新。

### 6.4 绕过 DNS 的情况

- 客户端使用 DoH/DoT 或自定义 HTTPS DNS 时，fake IP 不生效；只要连接仍发往捕获端口，就由真实 IP 路径的 SNI/Host 识别。
- HTTP/3 被拒绝，故依赖 QUIC 的连接回落到 TCP，再进入代理。
- 无 SNI 且不使用系统 DNS 的客户端无法按域名匹配；只有设备启用 IP-SAN 时才可能通过 Host/authority 获得域名。

## 7. 流量分类与转发

### 7.1 通用步骤

1. 通过监听端口确定设备，读取原始目的地址、端口和端口声明的协议。
2. TLS 端口读取 ClientHello；HTTP 端口读取请求首部。fake 路径同样读取首部用于 ECH/ALPN 检测；其 host 仍取自映射，不依赖 SNI。
3. 所有 TLS 路径识别到 ECH 即原始直通，不进入 MITM；首部不完整、超时、超限或协议不匹配时同样直通。
4. fake 目的：查该设备的映射；策略有效则按映射 host 进入 MITM，租约有效则按映射 host 原始直通，映射缺失则关闭。
5. 真实目的：按 SNI（TLS）或 Host（HTTP）匹配策略与上游路由，进入 MITM 或原始直通。
6. 需要 MITM 时完成客户端 TLS，再按 HTTP/1.1 或 h2 处理请求。
7. HTTP 策略、flow 记录和上游路由基于请求级 host；TLS 插件集合按设备和连接确定。

ClientHello 读取受 `proxy.sni_read_timeout` 与 `proxy.sni_read_limit` 约束，必须支持跨 TLS record；fake 路径同样受此限制。

### 7.2 fake 路径（映射优先）

- 目的地址在 fake 池且映射存在。
- 策略仍有效：TLS 端口先读取 ClientHello 检测 ECH；没有 ECH 时使用映射 host 进入 TLS MITM，按映射 host 签发 DNS-SAN 证书，h2 使用 ALPN 协商；HTTP 端口进入明文 HTTP MITM。主机名不依赖 SNI。
- 策略仍有效但检测到 ECH：不终结 TLS；按映射 host 匹配上游路由，命中则经代理透传，否则用映射记录的 DNS 服务器真实解析映射 host 后直连；不记录。
- 策略已删除但租约有效：不进入 MITM；命中上游路由时按映射 host 经代理透传，否则用映射记录的 DNS 服务器真实解析后直连；不记录；到期前不捕获。
- 映射不存在或设备不匹配：RST/关闭。
- 请求级 authority 与映射 host 不同的情况按第 7.4 节处理；不得用映射 host 覆盖请求 authority 来做上游连接。

### 7.3 真实 IP 路径（慢路径）

- TLS：
  - 有 ECH：直通，不尝试按内层域名匹配。
  - 有 SNI 且命中策略：使用 SNI 签发证书并 MITM；按 ALPN 选择 h2 或 HTTP/1.1。
  - 有 SNI 但不命中策略：原始直通；若连接 SNI 命中上游路由，则经选定上游代理透传原始 TLS。
  - 无 SNI、无 ECH，且设备启用 IP-SAN：用包含原目的 IP 的证书完成客户端 TLS，读取 HTTP Host/`:authority` 后按请求判断；非 HTTP 协议做 TLS 桥接，不捕获；未启用的设备直通。
  - 其他情况：直通。
- 明文 HTTP：
  - 读取 Host；命中策略则做 HTTP/1.1 捕获，否则按 Host 判断上游路由后直通。
- 捕获端口声明的协议与首部不匹配（TLS 端口内容不是 ClientHello、HTTP 端口不是 HTTP 请求）或其他无法识别的载荷：直通。

IP-SAN 是设备级开关，默认关闭。启用后，该设备所有无 SNI 的 TLS 连接都会先完成本地 TLS 终结，之后才知道 Host；非策略请求照常转发但不记录。启用前必须在设备上明确提示这一隐私边界。

### 7.4 请求级 host 与连接合并

- 一条 TLS 连接可能承载多个 host（HTTP/1.1 keep-alive、HTTP/2 连接合并）。连接准入由 TLS 层的 SNI 或 fake 映射决定。
- 进入 MITM 后，每个 HTTP 请求以请求 authority（HTTP/1.1 的 Host，HTTP/2 的 `:authority`）作为 host，用于：策略匹配、flow 记录、上游路由与上游 connection pool 的键。
- 请求 authority 不命中策略时，照常转发但不记录、不执行改写；不得借同一连接记录策略外域名。
- 上游连接池按客户端连接隔离；同一客户端连接内按 `(路由, authority, 端口, 上游协议模式)` 复用，同一 authority 可复用，但不跨客户端连接、不跨 authority 共享 TLS 连接或会话。客户端连接合并不代表上游合并。这样客户端连接建立时固定的设备插件集合和数据版本不会被其他连接绕过。
- 上游协议模式取 `h1` 或 `h2`。WebSocket 请求不使用普通上游池：使用独占的 `h1` 连接，101 后永不归还，随客户端连接关闭；未升级成功也关闭，不回归池。
- 原始直通连接仅允许分类阶段读取首部，不再解析 HTTP、不按 authority 拆分或改路由；无 SNI 时不能按 authority 路由。

### 7.5 上游语义

- 直连：
  - 真实 IP 路径：拨原目的 IP 和端口；上游 TLS 的 ServerName 使用请求 authority；按 authority 校验证书。
  - fake 路径：用该连接 fake 映射记录的 DNS 服务器，按请求 authority 做真实解析；不使用 fake IP，不使用系统默认解析器。
  - IP-SAN/无 SNI 连接：复刻客户端的无 SNI 行为，直连源站 IP 并按 IP 校验；若该请求命中上游规则则按第 9 节走代理。
- 走自定义上游：
  - 使用请求 authority（或原始连接 SNI/Host）交给上游代理解析和连接；忽略原目的 IP。
- 上游协议：源站支持 h2 时优先 h2，否则 HTTP/1.1；源站只支持 h2 也可工作；HTTP/2 经过 CONNECT/SOCKS5 隧道后在隧道内协商 ALPN。
- 上游 TLS 必须验证；验证失败默认终止该请求。TLS 修复插件可在校验过程中提供额外中间证书或在校验后否决，具体见第 10 节。
- 不对线路内容强制解压、不因解压失败返回错误；转发原始字节。
- 非 HTTP 且已终结 TLS 的协议做 TLS 桥接：重新与源站建立 TLS 并转发解密后的流，不记录 HTTP flow。

### 7.6 原始直通

- 将已读取的首部字节回放给上游后按字节双向转发；当前版本使用用户态缓冲拷贝，零拷贝/`splice` 路径列入后续优化。
- 不缓存 body，不记录策略外 SNI/Host，不执行插件。
- 如果连接级 SNI 或 HTTP Host 命中上游路由，可经代理透传整个原始连接；这是未捕获域名的路由，不产生 flow。

## 8. HTTP/2

### 8.1 客户端侧

- TLS ALPN 同时提供 `h2` 与 `http/1.1`；客户端支持 h2 时使用 h2，否则使用 HTTP/1.1。
- 每个 h2 stream 独立作为一个 flow；同一连接内并发流按流处理，受每设备/全局 stream 与队列上限约束。
- 请求/响应 body 流式转发，支持流控背压、trailers、gRPC、SSE；不整包缓存。响应按上游可读块增量发送并立即刷新，协议内容解析在客户端写入与刷新之后执行，避免解析拖慢首块或持续流。编入 `protocol_sse` 时，对匹配的未压缩 `text/event-stream` 响应按事件只读解析；转发字节不变。
- 以 HTTP/1.1 Upgrade 支持 `ws`（明文 HTTP）与 `wss`（TLS）；h2 Extended CONNECT 不在本版范围。
- h2c（明文 HTTP/2）不在本版范围；服务端仅处理 TLS ALPN 协商出的 h2。

### 8.2 上游侧

- 到源站的 TLS 优先协商 h2；源站只支持 HTTP/1.1 时使用 HTTP/1.1。
- 经过上游代理时，先完成代理连接（CONNECT 或 SOCKS5），再在隧道内做源站 TLS 与 ALPN。
- 每个客户端连接维护独立的上游 Transport，并在该连接内按 `(路由, authority, 端口, 上游协议模式)` 复用；不同 authority 不共享 TLS 连接；同一 authority 可以复用 multiplex 连接。跨客户端连接不复用上游连接或 TLS 会话。
- AIA、eMudhra 等 TLS 插件对每次上游 TLS 校验生效；不因 h2 复用而跳过插件。

### 8.3 策略与并发

- 连接准入仍以 SNI/fake 映射判定；进入 MITM 后按请求 authority 判定。未命中策略的 authority 不记录。
- 每个 stream 独立取消；连接关闭时取消全部未完成流；当前版本不设置 stream 总响应超时，以免中断 gRPC/SSE 长流；建连与 TLS 握手仍受 `limits.dial_timeout` 约束。流控和 buffered body 计入资源限制。
- h2 连接建立时固定设备插件集合、参数与数据版本，并对该连接的所有源站 TLS 生效；修改设备插件只影响新客户端连接，该连接的上游池不与其他连接共享。

### 8.4 WebSocket（HTTP/1.1）

- 支持 `ws`（明文 HTTP 端口）与 `wss`（TLS 端口），二者都通过 HTTP/1.1 `Upgrade`；带 Upgrade 的请求使用不进入普通池的独占 HTTP/1.1 连接，不复用 h2 连接，即使源站支持 h2；101 后永不归还，随客户端连接关闭。
- 代理转发 `101 Switching Protocols`；升级完成后在客户端与源站的应用连接之间做双向字节隧道，TLS 或明文 TCP 对等处理，转发字节原样。flow 的 `protocol` 为 `websocket`（握手协议仍为 HTTP/1.1），记录握手头与累计字节；空闲超时使用 `limits.websocket_idle_timeout`，任一方向关闭、客户端断开、上下文取消或到达超时同时结束两侧并回收复制协程。非 101 响应走普通 HTTP 流式转发路径。
- 编入 `protocol_ws` 时，升级完成后解析器只读观察两个方向的帧流，按消息记录协议内容；未编入、`flows.body_sample_max` 为零或没有 flow 记录器时不解析。解析不修改帧或转发字节；协议内容在 flow 结束时写入。
- h2 Extended CONNECT 不在本版范围（见 1.2）。

### 8.5 流式转发与请求体解析

- HTTP/1.1 与 h2 响应共用同一增量转发路径：每次读取后先写客户端并刷新，再把独立字节副本交给协议内容插件；不等待上游结束、不按完整正文缓存。响应流不设置总时长超时，建连与 TLS 握手仍受 `limits.dial_timeout` 约束；读取、写入或客户端断开触发错误时关闭源站正文并结束该请求。长连接不因空闲被强制结束，结束依赖对端关闭、请求取消、传输错误或 h2 流重置，流控只施加背压。
- 响应与 WebSocket 隧道使用固定大小的可复用复制缓冲；单个请求的正文样本仍只保留 `flows.body_sample_max` 以内的前缀，没有 flow 记录器时不建立采样包装。协议内容插件的解析流返回独立副本，不能改变转发字节。
- 请求正文只在消费者确实需要时读取。统一媒体类型策略识别文本、JSON、XML、表单、multipart、二进制、SSE 与未知类型，处理媒体类型和参数大小写、charset、boundary、缺失、重复与格式异常；请求修改显式正文条件仍按原始字节匹配，不能仅凭客户端声明的类型绕过。正文动作对不兼容类型、流式类型、压缩正文、声明 Trailer、字符集不支持的 JSON/表单，以及已知超过 `rewrite.MaxBodyBytes` 的正文直接跳过读取；解析结果按正文版本复用。

## 9. 自定义上游

### 9.1 数据模型

**上游代理**

- 名称（用于 flow 展示，长度受配置校验限制）；方案：`http`、`https`、`socks5`；主机与端口。
- 可选认证；`https` 代理的 TLS 校验、可选自定义 CA、可选 SNI 覆盖、连接超时。
- 认证凭据只写入、不回显；日志和 flow 不输出密码、`Proxy-Authorization` 或 SOCKS5 认证数据。

**域名路由**

- 域名模式支持三种形式：精确 host；通配 `*.example.com`（匹配任意层级子域，不匹配 apex）；后缀 `.example.com`（匹配 apex 自身和所有子域）。匹配前归一化为小写、去尾点、IDNA A-label。
- 路由字段：模式、目标上游代理、启用状态、可选设备作用域、`fallback_direct`（默认 `route_defaults.fallback_direct`）与 `priority`（默认 `route_defaults.priority`）。
- 路由选择顺序：
  1. 只考虑已启用且匹配该设备的规则；设备作用域规则整体优先于全局规则。
  2. 同作用域内按模式固定部分的标签数从多到少（精确模式取完整 host，通配/后缀取去掉通配符与点后的后缀；通配符本身不计）；标签数相同，精确 > 通配 > 后缀。
  3. 以上都相同，按 `priority` 数值大者优先。
  4. 规范化后作用域、模式与优先级相同的规则，无论目标或 `fallback_direct` 是否相同，均视为配置冲突并在保存时拒绝。
- 匹配引擎与抓包策略共用；仅支持域名，不做 IP/CIDR 路由。
- 每个请求只选择一个上游；不做代理链。

### 9.2 协议行为

| 方案 | 到代理 | 到目标 | 解析与认证 |
| --- | --- | --- | --- |
| `http` | 明文 HTTP CONNECT | `CONNECT host:port` 后转发 | Basic `Proxy-Authorization`；目标由代理解析 |
| `https` | 先与代理建立 TLS | 同上；内外两层 TLS | 校验代理证书，支持自定义 CA/SNI；目标由代理解析 |
| `socks5` | SOCKS5 握手 | 以域名方式 CONNECT | 用户名/密码认证；目标由代理解析；仅 TCP |

- 目标主机名交给代理，不在本地解析目标域名，避免绕过代理的 DNS 与路由策略；AIA 取链的强制 IP 校验例外见第 10.2 节。
- HTTP/HTTPS 代理统一使用 CONNECT，包括明文 HTTP 路径；若代理不允许 CONNECT 到该端口，则该路径失败。
- SOCKS5 不支持 UDP ASSOCIATE、GSSAPI；代理本身的主机名由本地解析后连接。
- `https` 代理的外层证书必须校验；默认不允许跳过校验。自定义 CA 与 SNI 覆盖按代理配置。

### 9.3 匹配与作用范围

- 捕获连接（命中策略并做了 MITM）：按请求 authority 匹配；h2 下每个请求独立匹配。
- 未捕获连接：TLS 连接按 SNI 匹配；明文 HTTP 按 Host 匹配；无 SNI/ECH 无法获知域名，不能匹配。
- 来自 fake 映射且在原始直通阶段（策略删除后的租约，或策略有效但检测到 ECH）的连接：使用映射 host 匹配路由；不需要再从 ClientHello 取 SNI。
- 未命中任何路由时直连。
- 路由可以单独存在，不必把域名加入抓包策略：路由命中但未捕获的连接按原始字节经代理解析转发，不记录。
- 路由只作用于被选中设备进入代理的流量；路由器自身流量不受影响。
- 上游路由默认对全部选中设备生效，可加设备作用域。TLS 修复插件仍按设备启用/关闭，两者独立。

### 9.4 失败与回退

- 默认失败即失败：路由选定的代理不可用时，不回退直连，避免流量泄露。
- 只有路由的 `fallback_direct` 显式设为 true 才允许回退直连；这是唯一例外，且只适用于尚未向源站发送任何应用数据的阶段：连接代理、代理 TLS、CONNECT/SOCKS5 握手或建立目标隧道失败。
- 一旦隧道建立，后续源站 TLS 校验或握手失败、协议错误，或已发送请求/响应字节后的失败，一律不 fallback、不重放，避免重复非幂等请求和安全降级。
- fallback 直连遵循第 7.5 节：真实 IP 路径（无论是否原始直通）使用原目的 IP；fake 路径（包括检测到 ECH 的原始直通与租约期原始直通）使用映射记录的 DNS 服务器真实解析，绝不连接 fake IP。
- 直连与代理路径都失败时返回错误并记录原因；不得静默重解析为其他目标。
- AIA 取链请求复用当前目标实际使用的出口（直连，或选定的代理；发生 fallback 时用实际成功的出口）。

### 9.5 原始直通路由

- 路由命中但未捕获的 TLS 连接：将客户端原始 TLS 字节通过代理的 CONNECT/SOCKS5 隧道透传；不终结内层 TLS。
- 明文 HTTP：按 Host 判断路由后透传。
- 未终结的 h2 连接只按连接 SNI 路由，不能按流 authority 拆路由；这是保留原始字节的固有限制。
- 路由规则变更只影响新连接。

## 10. 插件体系与官方插件

### 10.1 插件模型

- 插件只用 Go 编写，是独立 Go package；通过 Go build tag 决定是否编译进 manager。不存在 JavaScript、脚本解释器、运行时源码编译、运行时加载 Go 代码、动态库或外部可执行插件。
- 插件注册表在构建期确定：每个插件包提供元数据与实现，由带 build tag 的注册文件加入全局注册表。官方构建使用 `plugin_tls_aia`、`plugin_tls_emudhra`、`plugin_protocol_ws`、`plugin_protocol_sse` 四个 tag；仓库构建入口（`scripts/build-ipk.sh` 与直接 `go build`）、测试入口与 OpenWrt 包必须使用同一默认 tag 集合。自定义构建可用不同 tag 集合选择插件子集或加入第三方 Go 插件包。
- 未编译进二进制的插件在状态接口与 UI 中标记为不可用；TLS 修复插件同时不能启用，协议内容插件不参与采集。被禁用或剔除的插件不会保留占位实现。构建信息（tag 集合、插件 ID、版本、来源）在启动时生成并暴露。
- 插件分为两类：TLS 修复插件在源站 TLS 校验阶段介入，按设备启用并可带参数；协议内容插件只读解析已捕获流量，由 build tag 编入后自动生效，没有设备级启停或配置。
- TLS 修复插件的启用粒度为设备：每台设备独立选择启用哪些修复插件及其参数。eMudhra 过渡插件是选中设备的默认安全基线（`plugins.emudhra_guard.default_enabled`），可显式关闭并确认风险；AIA 等其余修复插件默认不启用（`plugins.default_enabled`），由设备显式开启。
- TLS 修复已实现钩子：
  - 源站证书校验因缺链失败时提供额外中间证书；
  - 源站标准校验通过后附加约束或否决。
- TLS 修复插件的标准证书校验由宿主执行，插件只能为校验提供额外中间证书、在标准校验通过后附加约束或否决，不能把标准校验失败直接改成成功。AIA 补链后必须重新执行标准校验。
- TLS 修复插件的网络访问只能通过宿主注入的受控出口执行，以复用当前连接的实际上游路径以及第 10.2 节的 SSRF、固定 IP 和 TLS 校验规则；插件不能另行创建绕过这些约束的网络客户端。
- TLS 修复插件只在策略命中、进入 MITM 的上游 TLS 连接上执行；原始直通流量不进入 TLS 决策钩子。
- 连接建立时确定该设备启用的 TLS 修复插件集合、参数与数据版本；一次握手内允许在源站校验过程中补充证书和缓存，但不允许失败后重试第二次客户端握手、换插件或自动改走原始直通。
- 同一连接的 TLS 修复插件集合按固定注册顺序执行；AIA 补链先于校验后的约束/否决决策；插件之间不依赖未定义的执行顺序，不做 A 失败后换 B 的重试。
- 修改设备插件配置或插件数据版本只影响随后建立的客户端连接；该连接的上游池与 TLS 会话不与其他连接共享；失败时返回明确错误并计数，不静默降级。
- TLS 修复插件数据（如 CA/SPKI 列表、版本号、来源）为带版本号的只读数据文件，随包更新；插件运行时不得联网更新代码或数据。UI 显示版本、来源与当前二进制是否包含该插件。

### 10.2 AIA 补链插件

用途：源站只发送叶子证书、缺少中间证书时，由本插件在源站校验阶段从叶子证书的 AIA `caIssuers` 获取缺失中间证书，补链后完成校验。Apple 平台新版不再由客户端自动取 AIA，而本插件补的是代理这一侧的上游校验；客户端看到的是本地 CA 签发的完整链，不依赖客户端取链。

- 在标准校验返回 `UnknownAuthorityError` 时触发（缺少中间证书或根不受信任均属于此错误）；成功链不触发，补链后仍必须重新完整校验。
- 先使用缓存；AIA 请求设置独立超时、重定向次数、响应大小与证书数量上限。
- AIA URL 仅允许 HTTP(S)；主机名由路由器系统解析器解析（绕过本插件的 fake DNS 监听），校验全部解析结果，任一结果落在回环、链路本地、内网、组播或保留地址即拒绝。每个新目标（含每次重定向）解析并校验一次，随后连接固定使用该 IP，不再二次解析；AIA 服务器的 TLS SNI 与 HTTP Host 保留 URL 主机名。
- 经目标规则选定的上游代理时，AIA 取链是“目标主机名交给代理解析”规则的例外：本地校验 IP 后，HTTP/HTTPS 代理以 CONNECT 连接 `已校验 IP:端口`，SOCKS5 使用 IP 目标；隧道内请求使用 origin-form，HTTP Host 与 HTTPS AIA URL 时的 AIA 服务器 TLS SNI 为原 AIA 主机名；HTTPS 代理的外层 TLS 仍按代理主机名校验。代理不支持该端口或 IP 目标时取链失败，不得改为让代理侧解析 AIA 主机名。
- 直连取链同样连接已校验 IP 并保留 AIA 服务器的 SNI/Host；HTTPS AIA 取链必须校验 AIA 服务器证书链与 URL 主机名，固定 IP 不改变主机名校验；HTTP AIA 无此 TLS 认证。
- 下载的中间证书仍需按目标源站叶子链与信任锚校验；插件不得绕过目标 TLS 校验结果。
- 支持本地手工提供的中间证书 bundle 作为离线兜底；该 bundle 通过插件参数 `offline_bundle` 指向本地文件，不写入插件的 `data.json`。
- 当前证书解析只接受 PEM/DER 证书；`caIssuers` 返回 PKCS#7 `SignedData` 容器时拒绝补链并保留原始校验失败，不放行连接。
- 使用与目标相同的实际出口（直连或规则代理）；AIA URL 的解析器不随目标 fake 映射的 DNS 解析器变化。
- 只修 MITM 连接；非策略原始直通流量不被修复。

### 10.3 eMudhra 过渡插件

背景：eMudhra/emSign 部分从属 CA 的私钥使用弱随机数生成，私钥可恢复；平台已按 SPKI 拉黑中间 CA、移除部分根，并使部分证书链在当前客户端不可用。

- 插件使用版本化数据文件匹配被平台封禁的中间 CA SPKI 与被移除的根；不在代码中写死证书或 hash。数据文件只有 SPKI 列表，不含生效日期或范围，启用后对全部匹配项生效。
- 当前随包数据是固定版本：它不是 Microsoft 公告全部移除根的完整清单，只覆盖能核验 PEM 且位于 Mozilla/OpenWrt 信任路径中的根，也不包含 AAA Certificate Services 交叉根；个别根按公告整根封禁，可能比其他平台严格。运行时不会联网更新数据。
- 对全部选中设备默认启用，作为安全基线；可按设备显式关闭，关闭前必须确认风险。
- 默认行为：跟随平台封禁，链命中即拒绝，避免代理在浏览器已经不信任这些 CA 后重新充当信任绕过。
- 显式关闭该基线的设备不执行平台封禁匹配，按 Go 信任库校验；UI 与日志必须显示该设备的风险状态。
- 按域名开启兼容模式：允许命中链的源站通过；优先要求配置 leaf SPKI pin，校验 host、有效期和 pin。客户端只看到本地 CA，不看到 eMudhra 链。
- 没有 pin 的兼容必须显式标记 unsafe 并显示警告；pin 变更需手工更新。
- 兼容模式不用于“某个私有根不在系统信任库”或缺中间证书问题；此类情况使用额外信任锚或 AIA 补链。
- 兼容模式为设备级插件下的域名级列表。

### 10.4 协议内容插件

- 协议内容插件以独立 Go package 实现 `plugin.CapturePlugin` 契约：`OpenStream(CaptureMeta, CaptureLimits)` 根据流类型、协议、请求/响应头与额度决定是否创建解析流；`CaptureStream.Write` 增量接收原始字节；`Finish` 在流结束时返回 `CaptureRecord` 列表。宿主不内置特定协议的匹配或解析判断，但插件在记录额度为正、数据额度为零时仍须匹配并产出元数据记录。
- 采集只在命中策略、进入 MITM 且启用 flow 记录时建立。HTTP 响应体按 `server_to_client` 方向投喂；WebSocket 解析流只在 `101` 升级成功后分别为 `client_to_server` 与 `server_to_client` 建立。`flows.body_sample_max` 为零、没有 flow 记录器或没有已编译插件时不采集；非策略流量与原始直通不采集。
- 预算：每个 flow 的协议内容总数据预算为 `flows.body_sample_max`，总记录预算为 `plugin.MaxCaptureRecords`；WebSocket 的两个方向大致平分数据预算与记录预算。宿主再把所有方向、所有插件的记录汇总到同一全局预算：超过剩余字节的记录只保留前缀并标记 `truncated`，任一方向或全局达到记录上限即置 flow 的 `protocol_content_truncated`（无法确认是否还有后续记录）。插件在记录额度为正而数据额度为零时必须创建解析流并产出无数据负载的记录（标记记录截断）；只有记录额度不大于零时才能以额度不足拒绝匹配。宿主对元数据执行防御性上限：`Kind`、属性数量、属性键值长度与整个 flow 的属性总字节均有上限，超限内容被截断或省略并置 flow 截断。插件自身也必须按传入额度限流。
- 协议内容预算与请求/响应正文样本预算数值相同但分别计数，互不扣减。flow 增加 `protocol_content` 与 `protocol_content_truncated`：`get_flow` 为控制单条消息体积不返回数组，`get_flow_content` 单独返回；MCP `flows get` 投影为文本/二进制视图；LuCI Flows 详情展示方向、类型、插件、属性、内容与截断。
- 只读与隔离：插件只收到转发字节的独立副本，不能改变转发内容或其他插件看到的字节；打开、写入或结束阶段的 panic 由宿主恢复并记 warning，后续插件与转发继续，缺失内容置 flow 截断。插件遇到非法流可停止解析该方向；流结束时未完成的消息或事件丢弃。插件不应自行发起网络请求或依赖外部可变状态。

**官方 SSE 插件**

- `protocol_sse`（tag `plugin_protocol_sse`）只匹配 HTTP 响应：通过统一媒体类型策略识别唯一的 `text/event-stream`（允许媒体类型参数，类型和参数键大小写不敏感；缺失、重复或格式异常不匹配），`Content-Encoding` 为空或 `identity`；压缩响应不解析。
- 按事件流规则增量解析任意分块与 CR/LF/CRLF 行结尾，忽略流首 UTF-8 BOM；注释、`retry` 与未知字段忽略；多行 `data` 用换行连接；`event` 缺省为 `message`；`id` 跨事件持久、空 `id` 重置、含 NUL 的 `id` 不更新。每条完整事件输出 `kind=event` 记录，`text=true`，`data` 为连接后的内容，属性包含 `event` 与可选的 `id`；未完成尾部在结束时丢弃。字段与属性值按插件上限截断。

**官方 WebSocket 插件**

- `protocol_ws`（tag `plugin_protocol_ws`）匹配 WebSocket 两个方向的流，按 RFC 6455 增量解析帧头、7/16/64 位长度、掩码、扩展长度与任意分块边界；不要求按方向拒绝另一种掩码状态。
- 支持分片消息与控制帧穿插；ping/pong 忽略；文本、二进制与关闭消息分别输出 `kind=text`、`binary`、`close`。关闭记录的 `data` 为 reason，`code` 属性在存在关闭码时给出；`Text` 标记文本候选，二进制与带压缩位的文本为 false。RSV1 只标记 `compressed` 属性，不自动解压；非法帧终止该方向解析，未完成消息不输出。

**自定义协议扩展**

- 新增协议解析器只需新增独立 Go package：实现 `CapturePlugin` 与 `CaptureStream`，提供稳定的 ID、名称、版本、描述与来源，在初始化时通过 `plugin.RegisterCapture` 注册，并在 `pluginregistry` 增加带自定义 build tag 的注册文件空白导入该包。`CaptureDefinitions` 会把已编译定义交给代理，宿主捕获循环、flow 存储、管理面、MCP 与 LuCI 不需要按协议改动。
- 插件通过 `CaptureMeta` 与 `CaptureLimits` 判断是否匹配，并必须遵守额度；记录额度为正、数据额度为零时仍须匹配并保留记录元数据，只有记录额度不大于零时才可拒绝。从 `Write` 到 `Finish` 不得修改传入切片或声称未观察到的字节。新增构建 tag 选择使用同一构建期插件模型，不提供运行时加载。
- 状态接口的 `protocol_plugins` 列出已编译定义；官方目录还登记未编译的官方项及其构建标签与不可用原因，供插件页展示。自定义插件若需要未编入时的提示，可扩展同一协议目录；否则只在已编入时出现。

### 10.5 Apple 平台 TLS 配置

若问题指 iOS/iPadOS 27 对管理、注册、配置安装、App 安装与软件更新等系统进程实施的更严格 TLS 要求，则需要独立的客户端 TLS profile 插件，而不是 AIA 补链插件：

- 客户端侧满足要求的 TLS 版本、PFS 套件、TLS 1.2 的 EMS、证书密钥长度/签名算法与 SAN；
- 对 Apple 系统管理类域名配置绕过或审慎启用，因为系统进程是否信任用户 CA、是否 pinning 与普通浏览器不同；
- HTTP/2 已支持，不再因 h2 缺失而阻断；h2c 不在本版。

此项需确认目标问题后再立项；当前设计按 AIA 问题实现。

## 11. 管理面

### 11.1 后台进程与生命周期

- manager：加载策略、监听每设备端口、DNS、代理、RPC、FLOW 写入、上游连接、插件执行。
- guard：心跳检测 manager；异常时撤销自有 nft 表、恢复 `route_localnet`；manager 不在时不能维持抓包。
- 启动：加载持久配置 → 打开监听 → 应用 nft → 管理 RPC 就绪 → 按配置尝试启动 MCP。MCP 绑定失败只记录错误与运行状态，不阻止抓包核心启动。
- 停止：撤 nft → 关闭监听与 MCP → 恢复系统状态；崩溃清理由 guard 完成。
- 配置/策略更新采用事务；失败保留旧策略并报告。成功应用后更新运行中 MCP 的访问快照，令牌轮换与关闭访问立即生效；MCP 监听的启停或地址切换仍需重启。

### 11.2 存储

- 持久分区（`/etc`）：设备、策略域名、插件启用与参数、pin、上游代理与路由、设置、CA、fake 映射。
- 易失分区（`/var`，可配置）：flows、连接元数据、阶段、运行时统计、采样正文。
- CA 私钥文件权限 0600，所在目录 0700；私钥永不通过 RPC/UI 返回。
- 上游代理密码只写不读，RPC 只返回是否已设置，导出与日志默认剔除；eMudhra leaf SPKI pin 是公开校验值，属于配置并随 `get_config` 返回。
- MCP 令牌只写入持久配置，管理面只返回 `token_set`；不以明文进入日志或状态。
- `limits.flow_queue_size` 只影响启动时创建的异步 flow 队列，运行时保存该字段后需要重启 manager 才生效；flows 的保留期支持运行时更新。
- flows 与连接记录默认可丢弃；保留期与正文采样上限可配置，协议内容与正文样本同受保留期约束，协议内容另按 `flows.body_sample_max` 的数值使用独立的每 flow 总数据预算。flows 与 phases 按各自开始时间裁剪；连接元数据在自身开始时间过期且不再被任何保留的 flow 或 phase 引用时删除，因此长连接元数据可能晚于其 `started_at` 保留。

### 11.3 LuCI 页面

- **概览**：捕获开关、nft 状态、设备监听、MITM/直通/h2/IP-SAN/ECH/QUIC 拒绝计数、上游代理失败、CA 指纹、风险提示。
- **设备**：从 DHCP 租约/邻居表选择 MAC；策略域名；IP-SAN 开关；TLS 修复插件启用列表与参数；上游路由设备作用域；抓包开关；设备级抓包开关受全局总开关约束。
- **Flows**：设备、协议（HTTP/1.1、h2、websocket）、host 来源（fake/SNI/Host/IP-SAN）、上游（直连或代理名）、方法、路径、状态、耗时、上下行字节、请求/响应头、采样正文与协议内容；协议内容按方向、类型、插件、属性与截断提示展示；按设备/域名/时间/上游过滤。
- **上游**：代理列表、域名路由、优先级、设备作用域、`fallback_direct`、测试连接；凭据掩码。
- **插件**：当前二进制按 build tag 编译进来的 TLS 修复插件列表、构建 tag、数据版本与默认值（含 eMudhra 默认安全基线）；未编译插件显示为不可用；设备可覆盖；每插件命中/失败计数。另有协议内容插件目录，显示构建可用性、构建 tag、描述与不可用原因；协议内容插件没有设备级开关或参数。
- **设置**：LAN 接口、排除网段、端口基址、捕获端口协议声明、fake 池/参数、资源限制、flows 保留、MCP 启用/监听/令牌生成与运行状态/重启提示、CA 根证书下载与证书信息（经认证的 LuCI/rpcd）。
- **诊断**：输入设备、目的地址/端口、SNI/Host、ALPN、ECH 标记，输出路径判定（fake/SNI/IP-SAN/原始直通）、命中的策略、启用的插件、选定的上游。

### 11.4 RPC 与 ACL

- 管理 RPC 仅走本机 Unix socket + rpcd，配置读写分权；MCP 是独立的只读 HTTP 端点，不提供配置写方法。
- CA 根证书仅通过认证后的 LuCI/rpcd 下载；本版不提供匿名 LAN 端点；私钥永不通过 RPC/UI 返回。
- 配置应用记录操作日志；flows 清理、上游测试等辅助操作当前不写审计日志；不记录上游认证信息与采样正文以外的敏感内容。

### 11.5 MCP 只读端点

- 传输：无状态 Streamable HTTP，仅 `POST /mcp` 与 JSON 响应，不提供 GET SSE；请求要求 JSON 媒体类型，非 POST 返回 405，未知路径返回 404。客户端 POST 必须带 `Accept: application/json, text/event-stream`，否则 SDK 返回 400。HTTP 超时与请求体上限在 `internal/mcp` 中以常量约束。
- 认证：独立 `mcp.token` 通过 `Authorization: Bearer` 传入，常量时间比较；缺失、错误、关闭或监听配置不一致统一 401。令牌只写不读，长度与字符集由 `internal/config` 校验；令牌轮换和关闭立即生效，启用状态或监听地址变化后旧监听在重启前持续拒绝请求（即使配置改回原值），运行状态通过 `status.mcp` 暴露。
- 工具面：六个只读、幂等工具。`flows` 的 `action=list` 复用 `Manager.ListFlows` 的过滤、归一化与上限，返回轻量摘要，支持设备、Host、上游、方法、协议、状态、关键字与时间过滤；`action=get` 复用 `Manager.GetFlow`，返回头部、路由、正文样本、连接上下文与 `protocol_content` 数组；`action=stats` 复用 `Manager.FlowStats`，返回全部匹配 flow 的汇总。`status`、`devices`、`clients`、`plugins` 提供只读概览与目录，`diagnose` 按当前配置本地模拟路径。MCP 层只负责参数校验、正文预算、时间格式与输出投影，不重复 flow 存储、设备或路由业务校验。只有 `list` 接受分页参数；显式 `limit`、`body_bytes` 必须为正数。
- 正文：先按完整存储样本判定是否为压缩、有效 UTF-8 且控制字符符合阈值的文本，再按预算截断；压缩或二进制正文只报告类型、样本长度与截断标记，不返回 base64。`get` 支持 `body_bytes`，默认预算较小、可显式调大，最大不超过存储样本；存储样本本身受 `flows.body_sample_max` 限制。
- 协议内容：`get` 始终返回 `protocol_content` 数组，每条内容把存储字节投影为与正文样本相同的文本/二进制视图，不返回 base64；协议记录文本标记为 false 或字段不符合文本阈值时按二进制报告。请求、响应各使用一份 `body_bytes` 预算，全部协议内容合计共用另一份预算，互不扣减；协议记录的数据字节数与 flow 级截断标记原样保留。
- 访问控制：单个令牌可读取全部保留 flow，以及设备、客户端、插件指标、服务概览与诊断结果；不按设备、域名或调用者分权，也不返回令牌、密码哈希、上游凭据或 CA 私钥。端点默认仅监听回环，不自动修改防火墙；直连内网时必须显式改监听地址并自行限制来源。HTTP 明文传输，不提供 TLS。

## 12. 安全、隐私与性能

### 12.1 隐私边界

- 请求级 Flow 只记录策略命中且进入 MITM 的请求；非策略请求即使在同一 h2 连接中也不生成请求 Flow。进入捕获记录范围的连接失败（包括尚未确认策略的分类、客户端 TLS 解析失败）可生成不含请求正文的连接级 Flow，其中可能包含已解析的 Host、阶段与错误；成功策略外直通不记录。
- IP-SAN 会先解密无 SNI 的连接才能得知 Host；仅对显式启用的设备生效，非策略请求仍不生成请求 Flow，但已被本地终结，连接级失败按上一条规则记录。
- 原始直通不解密、不缓存 body、不执行插件。
- ECH 不尝试降级或 MITM。
- MCP 只读端点返回已捕获 flow 的头部、正文样本、协议内容、连接元数据、阶段错误与同连接请求摘要，以及设备、DHCP/ARP 客户端、插件运行指标、服务概览与诊断结果；持有令牌即等于读取保留期内全部捕获记录和这些运行信息，不按设备或域名隔离。默认关闭且仅监听回环，启用前应确认内网信任边界。

### 12.2 安全约束

- 不改变系统信任库；CA 仅由本插件管理并明确要求设备信任。
- 不自动绕过证书 pinning，不对上游 TLS 校验失败静默放行。
- AIA 下载受 SSRF、大小、超时和证书链校验约束；eMudhra 兼容需 pin 或显式 unsafe。
- eMudhra 平台封禁匹配是选中设备的默认安全基线；只有显式关闭并确认风险后才退回 Go 信任库校验。
- 上游代理默认不回退直连，凭据不回显；HTTPS 代理证书默认校验。
- MCP 令牌只写不回显、常量时间比较；缺失、错误、关闭或监听配置不一致统一 401。令牌轮换和关闭立即生效，旧监听释放或地址切换需要重启。
- MCP 端点不提供 TLS，Bearer 与捕获内容在 LAN 上以明文传输；直连内网时只允许可信来源访问并设置防火墙限制，禁止暴露到公网。
- 协议内容插件只读采样、不能改写转发；插件 panic 被隔离，预算耗尽或记录上限只造成 flow 内容截断。
- 不包含遥测、远程更新代码或时间炸弹。
- 仅操作自有 nft 表；不 flush 其他防火墙规则，不删除其他 conntrack。

### 12.3 性能与资源

- fake 路径仍需读取 ClientHello 检查 ECH/ALPN，但 host 取自映射，不依赖 SNI；真实 IP 路径才需要解析 SNI。
- 每个客户端连接维护独立上游池，牺牲部分跨客户端连接复用，换取插件校验与策略隔离。
- 选中设备的 HTTP/HTTPS 流量全部经过用户态代理是结构性成本；原始直通路径使用用户态缓冲转发；不额外解压。
- 修复插件只在源站 TLS 校验阶段按需触发；AIA 有缓存，正常链不产生下载。
- SNI 读取受 `proxy.sni_read_timeout`、`proxy.sni_read_limit` 约束；h2 流、连接、DNS 查询与队列受 `limits.*` 约束。
- flows 写入有界队列，队列满时采样/丢弃，不反压数据面。
- h2 复用减少连接数但增加并发流管理；并发流上限、流控与取消必须实现。
- 请求体读取受 `rewrite.MaxBodyBytes` 上限约束；已知超限或类型不兼容时在读取前跳过，不缓存完整大正文。流式响应与 WebSocket 复制使用固定大小缓冲池，不为每次转发单独分配大缓冲区。
- Content-Type 解析结果、JSON 基对象、表单值与 JSON 合并补丁在请求修改编译或单次请求内复用，避免每条规则重复反序列化或用字符串复制处理正文。

## 13. 行为验收（BDD）

以下场景使用第 3 节配置键，不以固定数值写入测试断言。

### 场景：fake 映射路径

- Given 设备已选择，策略包含 `example.com`
- When 设备通过明文 DNS 解析 `example.com` 并连接该 fake 地址，ClientHello 不含 ECH
- Then A 记录 TTL 为 `dns.fake_ttl`；代理检查 ECH 但以映射 host 签发证书并完成 MITM，不依赖 SNI 取 host
- And flow 标记 host 来源为 fake

### 场景：fake 映射的真实解析器

- Given 设备通过 LAN DNS 查询 `example.com` 得到 fake 映射，该 LAN DNS 对 `example.com` 的真实 A 与路由器默认解析器不同，且未配置上游路由
- When 设备连接该 fake 地址
- Then 代理用映射记录的 LAN DNS 解析真实 A 后直连
- And 不使用系统默认解析器，也不把策略域名的 fake 响应当成真实结果

### 场景：DNS 目的地为路由器或 LAN DNS

- Given 设备被选中，使用路由器 dnsmasq 或 LAN DNS 作为解析器
- When 设备查询策略域名 `example.com` 和非策略域名 `example.net`
- Then 策略域名的 A 返回 fake、AAAA/SVCB/HTTPS 返回 NODATA
- And `example.net` 转发到 DNAT 记录的原始目的 DNS 服务器，而不是固定转发到 dnsmasq
- And LAN/本机地址排除不作用于 DNS 重定向

### 场景：策略域名的 IPv6/ECH 抑制

- Given 策略包含 `example.com`
- When 设备查询 `AAAA`、`SVCB`、`HTTPS`
- Then 返回 NOERROR/NODATA，负缓存 TTL 为 `dns.negative_ttl`
- And 其他域名查询按原上游转发

### 场景：关闭抓包后的 fake 租约

- Given 设备已通过 fake IP 建立过连接
- When 关闭抓包或移除该域名
- Then 停止返回 fake 记录，保留 fake 池原始直通至 `dns.fake_ttl` 到期
- And 租约期间不记录 flow、不拦截 HTTP 内容；到期后撤销映射

### 场景：fake 租约命中上游路由

- Given 移除 `example.com` 后其 fake 租约仍有效，且存在匹配 `example.com` 的上游路由
- When 设备连接这个 fake 地址
- Then 不终结 TLS、不做本地解析，按映射 host 经上游代理原始透传
- And 不记录 flow

### 场景：fake 租约沿用映射的 DNS 服务器

- Given 设备通过 LAN DNS 查询 `example.com` 得到 fake 映射，随后移除该域名且租约有效
- When 设备连接该 fake 地址且未配置上游路由
- Then 代理用映射记录的 LAN DNS 解析真实地址后直连
- And 不记录 flow，不使用系统默认解析器

### 场景：自定义 HTTPS DNS 后直连真实 IP

- Given 设备使用自定义 HTTPS DNS，未使用系统 DNS
- When 应用拿到真实 IP 后以 SNI `example.com` 建立 TLS
- Then 通过真实 IP 路径的 SNI 命中策略并 MITM；上游拨原目的 IP

### 场景：无 SNI 的 TLS

- Given 设备的 `ip_san` 为 false，且目的地址为真实 IP、无 fake 映射
- When 建立无 SNI、无 ECH 的 TLS 连接
- Then 原始直通
- Given 设备的 `ip_san` 为 true，且目的地址为真实 IP、无 fake 映射
- When 建立新的无 SNI、无 ECH 的 TLS 连接
- Then 用 IP-SAN 证书完成客户端 TLS，按 Host/`:authority` 决定是否记录
- And 非 HTTP 或未命中策略的请求不记录

### 场景：ECH

- Given 客户端 TLS ClientHello 含 ECH 扩展
- When 连接到达代理
- Then 检测到 ECH 后原始直通，不执行 MITM

### 场景：fake 路径与 ECH

- Given 设备已获得 `example.com` 的 fake 映射，且策略有效
- When TLS ClientHello 含 ECH 并连接该 fake 地址
- Then 不进入 MITM；按映射 host 匹配上游路由，命中则经代理原始透传，否则用映射记录的 DNS 服务器真实解析后直连
- And 不记录 flow

### 场景：QUIC

- Given 设备已选择
- When 设备向非 LAN 地址发送合法 QUIC 请求
- Then 返回 ICMP port-unreachable，连接不走 QUIC
- And 应用若回落 TCP，则继续按 HTTP/1.1 或 HTTP/2 分类

### 场景：捕获端口协议声明

- Given 捕获端口声明 443 为 tls、80 为 http
- When 向 443 发送明文 HTTP（或向 80 发送 TLS ClientHello）
- Then 协议不匹配，原始直通，不进行对应协议的捕获

### 场景：HTTP/2 捕获

- Given 设备策略包含 `example.com`
- When 客户端通过 ALPN 协商 h2 并发送多个并发 stream
- Then 每个 stream 独立生成 flow，流式 body、trailers 和 gRPC 可正常转发
- And 上游按请求 authority 建立连接，不跨 authority 复用

### 场景：h2 连接合并中的策略外请求

- Given 一条 h2 连接由命中的 SNI 进入 MITM
- When 连接内出现未命中策略的 authority 请求
- Then 请求照常转发但不记录、不执行改写

### 场景：WebSocket（ws）

- Given 策略包含 `example.com`，客户端在明文 HTTP 端口通过 HTTP/1.1 `Upgrade` 发起 `ws`
- When 源站返回 `101 Switching Protocols`
- Then 明文应用连接之间双向透传字节，转发内容不变；flow 的 `protocol` 为 `websocket`
- And 该请求使用独立的 HTTP/1.1 上游连接，不复用 h2，即使源站支持 h2

### 场景：WebSocket（wss）

- Given 策略包含 `example.com`，客户端在 TLS 端口以 ALPN `http/1.1` 通过 `Upgrade` 发起 `wss`
- When 源站返回 `101 Switching Protocols`
- Then 客户端与源站的 TLS 应用连接之间双向透传字节，转发内容不变；flow 的 `protocol` 为 `websocket`
- And 该请求使用独立的 HTTP/1.1 上游连接，不复用 h2，即使源站支持 h2

### 场景：WebSocket 上游连接不复用

- Given 设备通过 `ws` 或 `wss` 完成 `example.com` 的升级，持有独占的 HTTP/1.1 上游连接
- When 设备以新的客户端连接请求同一 authority 的普通 HTTP/1.1
- Then 不复用已升级连接，建立新的上游连接
- And 已升级连接随原客户端连接关闭

### 场景：WebSocket 协议内容

- Given 构建编入 `protocol_ws` 且 `flows.body_sample_max` 大于零，设备策略包含 `example.com`
- When 客户端与源站完成升级并双向发送文本、二进制、分片消息与控制帧，其中一条文本带压缩位
- Then 转发字节不变；flow 的 `protocol_content` 包含两个方向的消息记录
- And 文本与二进制分别使用 `kind=text`、`binary`，分片合并为一条，ping/pong 不产生记录，关闭记录带 `code` 与 reason
- And 带压缩位的消息标记 `compressed` 且不自动解压；未编入插件或无预算时 flow 不产生协议内容

### 场景：WebSocket 升级被非 101 响应拒绝

- Given 构建编入响应协议插件，设备通过带升级头的请求访问策略域名
- When 源站返回普通 HTTP 响应且响应体匹配 HTTP 响应插件
- Then 响应字节原样转发，flow 仍按 WebSocket 协议记录，响应体按 `server_to_client` 交给 HTTP 响应插件

### 场景：SSE 协议内容

- Given 构建编入 `protocol_sse` 且 `flows.body_sample_max` 大于零，对策略内的 HTTP/1.1 或 h2 请求返回未压缩 `text/event-stream`
- When 源站分块发送包含多行 `data`、`event`、`id`、注释和跨块字符的 SSE 事件
- Then flow 记录每个完整事件，未完成尾部不记录；转发字节不变
- And `event` 缺省为 `message`，`id` 按事件继承与重置；压缩响应不解析

### 场景：SSE 增量转发与断开

- Given 源站发送首个 SSE 事件后保持连接仍未结束
- When 客户端读取事件后再读取后续事件
- Then 首个事件在上游完成前到达客户端，后续事件持续按块刷新，转发字节不变
- And 客户端断开后源站请求上下文取消，上游连接与请求资源释放，活跃连接归零

### 场景：请求正文按 Content-Type 按需读取

- Given 命中策略的请求带正文，正文动作需要 JSON、表单或文本替换
- When 请求类型为二进制、multipart、流式类型、缺失、重复、格式异常、非 UTF-8 结构化类型，或已知正文超过修改上限
- Then 规则跳过且不读取正文，原始请求按原字节转发；空正文缺失类型时允许创建默认 JSON 或表单
- And 显式正文条件仍按原始字节读取匹配；同一请求内后续规则复用已加载正文与解析结果

### 场景：协议内容预算与插件隔离

- Given 多个协议内容插件或 WebSocket 双向流同时产生记录，且某插件在打开、写入或结束阶段 panic
- When flow 结束
- Then panic 被记录且不影响转发，其他插件内容按预算保留，缺失内容的 flow 标记截断
- And 数据预算耗尽时记录只保留前缀并标记记录与 flow 截断；任一方向或全局记录达到上限时标记 flow 截断；零数据额度方向仍保留记录元数据
- And 内容种类、属性数量、属性键值长度或 flow 属性总字节超限时截断或省略并标记 flow 截断

### 场景：自定义协议内容插件

- Given 新增独立 Go 包实现 `CapturePlugin`，并通过自定义 build tag 的注册文件编入 manager
- When 构建启动并捕获命中策略的对应流
- Then 该插件自动收到流副本并写入 flow，无需修改捕获循环、flow、RPC、MCP 或 LuCI
- And 未编入该 tag 时构建不含该解析器，也不存在运行时加载或设备级开关

### 场景：上游连接不跨客户端连接复用

- Given 设备 A 和 B 使用不同的 TLS 插件集合，A 已建立到 `example.com` 的上游 TLS
- When B 建立新的客户端连接访问 `example.com`
- Then B 不复用 A 的上游连接或 TLS 会话，并按 B 的插件集合重新验证

### 场景：上游代理路由

- Given 设备启用路由，`example.com` 指向一个 HTTP/HTTPS/SOCKS5 上游代理
- When 捕获命中 `example.com`
- Then 代理以域名方式 CONNECT/SOCKS5 连接，目标域名不在本地解析，源站 TLS 在隧道内校验
- And flow 记录上游代理名称

### 场景：路由匹配顺序

- Given 全局路由 `.example.com` 指向代理 A，同模式的设备作用域路由指向代理 B
- When 该设备访问 `api.example.com`
- Then 选择代理 B
- And 同作用域内固定后缀标签更多的模式优先；标签数相同则精确 > 通配 > 后缀；仍相同则 `route_defaults.priority` 大者优先

### 场景：上游代理失败

- Given 路由的 `fallback_direct` 为 false（默认取 `route_defaults.fallback_direct`）
- When 代理在建立目标隧道前不可用
- Then 连接失败并计数，不直接连接源站

### 场景：fallback_direct 的适用范围

- Given 路由的 `fallback_direct` 为 true，目标隧道已建立
- When 源站 TLS 失败，或请求已经发送
- Then 不回退直连、不重放
- And 只有代理或隧道尚未建立且未向源站发送任何应用数据时，才允许直连一次

### 场景：fake 路径的 fallback 直连

- Given 设备持有 `example.com` 的 fake 映射（策略有效且检测到 ECH，或策略删除后租约有效），映射 host 命中路由且该路由的 `fallback_direct` 为 true
- When 代理在建立目标隧道前失败，且尚未向源站发送任何应用数据
- Then 允许直连一次，并从映射记录的 DNS 服务器真实解析 `example.com`
- And 不连接 fake IP，不把 fake 响应当作真实地址

### 场景：路由但未捕获

- Given `example.net` 不在抓包策略中，但存在上游路由
- When 设备以 SNI `example.net` 建立 TLS
- Then 连接经上游代理原始透传，不终结、不记录

### 场景：AIA 补链（按设备启用）

- Given 设备启用了 AIA 补链插件，源站只发送叶子证书
- When 上游校验因缺中间证书失败
- Then 插件从 AIA 获取缺失中间证书并补链验证，成功后继续转发
- And 若同一设备未启用该插件，失败不得被静默放行

### 场景：AIA 经代理取链

- Given 设备启用 AIA 补链，目标 `example.com` 使用上游代理，AIA URL 主机名经路由器系统解析器解析到公网地址
- When 上游校验缺中间证书，需要下载 AIA
- Then 使用目标实际出口的代理：HTTP/HTTPS 代理 CONNECT 已校验 IP，SOCKS5 使用 IP 目标
- And AIA 服务器的 TLS SNI 与 HTTP Host 保持 AIA 主机名；目标源站的 SNI 不变；代理不重新解析，AIA 不使用目标 fake 映射的 DNS 解析器

### 场景：AIA 经代理失败

- Given AIA URL 的本地校验通过，但选定代理不支持以已校验 IP 和该端口建立隧道
- When 插件尝试取链
- Then 取链失败，不回退为代理侧解析 AIA 主机名

### 场景：AIA 地址与重定向校验

- Given AIA URL 解析到回环、链路本地、内网、组播或保留地址，或公网 AIA URL 重定向到这些地址
- When 插件尝试取链
- Then 拒绝请求；每个重定向跳都重新校验解析后的 IP
- Given AIA 主机名的 A/AAAA 结果同时包含公网和链路本地或内网地址
- When 插件尝试取链
- Then 拒绝整个取链，不挑选公网地址继续
- Given AIA 主机名先解析为公网、之后解析为内网
- When 发起取链连接
- Then 连接使用已校验 IP，不重新解析，防止 DNS rebinding

### 场景：AIA HTTPS 服务器证书校验

- Given AIA URL 为 HTTPS，连接使用已校验 IP 且 AIA 服务器 SNI 为 AIA 主机名
- When 插件取链
- Then 校验 AIA 服务器证书链与 URL 主机名；主机名不匹配时取链失败

### 场景：eMudhra 默认拒绝与兼容 pin

- Given 选中设备未显式关闭 eMudhra 安全基线
- When 上游链命中被攻破的中间 CA
- Then 默认拒绝并告警
- Given 该域名显式开启兼容并配置 leaf SPKI pin
- When 源站链和 pin 校验通过
- Then 允许通过；pin 不匹配时拒绝
- Given 设备显式关闭 eMudhra 安全基线并确认风险
- When 上游链命中同一中间 CA
- Then 不执行平台封禁匹配，按 Go 信任库校验，UI 和日志显示风险状态

### 场景：全局捕获总开关

- Given 全局捕获开关关闭而设备开关开启
- When 设备访问策略域名或发送 QUIC
- Then 不进行新的捕获、不拒绝 QUIC；已缓存的 fake 租约按第 6.3 节直通

### 场景：LAN 排除（TCP）

- Given 设备已选择
- When 设备访问同网段 NAS 或路由器管理地址的 TCP 捕获端口
- Then 不进入抓包，不产生 flow

### 场景：LAN 排除（QUIC）

- Given 设备已选择
- When 设备向同网段地址或路由器地址发送 QUIC
- Then 不拒绝 QUIC，不进入代理

### 场景：崩溃清理

- Given 服务正在捕获
- When manager 被强制终止
- Then guard 撤销自有 nft 表并恢复 `route_localnet`
- And 新连接按普通路由处理

### 场景：MCP 默认关闭与最小工具面

- Given 默认配置
- When manager 启动
- Then 不创建 MCP 监听，`status.mcp.running=false` 且不需要重启
- Given 启用 MCP 并设置有效令牌
- When MCP 客户端初始化并列出工具
- Then 只列出只读、幂等的 `flows`、`status`、`devices`、`clients`、`plugins`、`diagnose` 六个工具，不提供 resources、prompts 或写工具

### 场景：AI 从问题定位请求

- Given 已捕获设备甲的 flow，用户询问该设备最近访问 `example.com` 的请求内容，AI 已知或已从列表获得设备 MAC
- When AI 调用 `flows list`，以设备 MAC、Host、方法、协议、状态或关键字过滤
- Then 返回不含头部与正文的摘要；过滤、归一化与分页上限沿用管理面，`limit` 省略时使用比管理面更小的默认页
- When 显式传入非正 `limit` 或 `body_bytes`
- Then 工具返回参数错误
- When AI 取摘要中的 ID 调用 `flows get`
- Then 返回头部、路由与正文样本，AI 可在两次工具调用内定位并分析该请求
- When AI 用相同条件调用 `flows stats`
- Then 返回全部匹配 flow 的计数、失败数、字节数、平均耗时、最大耗时与状态分布，不分页
- And 不修改配置、flow 或捕获状态

### 场景：MCP 鉴权与 HTTP 方法边界

- Given MCP 已启用
- When 请求未带令牌、令牌错误或访问已关闭
- Then 返回 401 与 `WWW-Authenticate: Bearer`，不返回 flow 数据
- When 使用 GET、PUT 或 DELETE 请求 `/mcp`
- Then 返回 405 并带 `Allow: POST`
- When 已鉴权但 POST 的媒体类型不是 JSON
- Then 返回 415
- When 已鉴权且媒体类型为 JSON，但 POST 缺少 `Accept` 双值
- Then 返回 400

### 场景：MCP 令牌校验与只写

- Given 配置启用 MCP
- When 未提供令牌、令牌短于最低长度或包含 RFC 6750 之外的字符
- Then 配置校验拒绝
- When 通过 `get_config` 或 `apply_config` 返回配置
- Then 不包含 `token`，只返回 `token_set`
- And 声明 `token_set=true` 且 `token` 为空时沿用旧令牌；旧配置不存在令牌时拒绝
- When 设置页提交清除已保存令牌
- Then 保存后 `token` 为空且 `token_set=false`；启用状态下继续提交会被拒绝

### 场景：MCP 令牌轮换与关闭立即生效

- Given manager 运行中，MCP 使用令牌 A
- When 应用包含令牌 B 的配置
- Then 旧令牌立即返回 401，新令牌可完成初始化并调用工具，且本次变化不要求重启
- When 应用关闭 MCP 的配置
- Then 所有 MCP 请求立即被拒绝，`status.mcp.restart_required` 为真直到重启释放监听
- When 在重启前把启用状态或监听地址改回原值或重新启用
- Then 旧监听仍拒绝所有请求，`restart_required` 保持为真

### 场景：MCP 监听变更与绑定失败

- Given MCP 已在地址 A 运行
- When 应用监听地址 B
- Then 地址 A 上的旧监听在重启前拒绝请求，`status.mcp` 报告实际地址 A、最近错误与需要重启
- When 重启 manager
- Then 地址 B 开始监听，状态不再要求重启
- Given MCP 端口已被占用
- When manager 启动
- Then 抓包核心与管理 RPC 仍启动，MCP 启动失败进入日志和 `status.mcp.last_error`

### 场景：MCP 正文分类与预算

- Given 一个文本 flow、一个压缩 flow 和一个二进制 flow
- When AI 调用 `flows get`，文本调用可指定 `body_bytes`
- Then 文本按预算截断并标记 `text_truncated`；存储样本小于 flow 字节数时标记 `sample_truncated`
- And 压缩或二进制正文只返回类型、样本长度与截断标记，不返回 base64 或内容

## 14. 阶段与未决事项

### 14.1 当前版本范围

- fake-IP、每设备 DNS、全部 IPv4 捕获端口重定向、QUIC 拒绝。
- 真实 IP SNI/Host 分类、IP-SAN、原始直通、ECH 处理。
- HTTP/1.1 与 HTTP/2（客户端和上游）、每流 flow。
- HTTP/1.1 WebSocket（ws/wss）。
- HTTP、HTTPS、SOCKS5 上游代理与域名路由；代理失败默认不回退。
- Go 编译期插件体系：Go build tag 选择插件集合；TLS 修复插件包含 eMudhra 过渡（官方构建默认安全基线）与 AIA 补链，按设备启用/关闭；协议内容插件包含 WebSocket 双向解析与 SSE 事件解析，编入后只读自动生效。
- 单个持久 CA 根与叶子证书缓存；不提供 CA 在线轮换。
- 只读 MCP 端点：`flows`（list/get/stats）、`status`、`devices`、`clients`、`plugins`、`diagnose` 六个工具，Bearer 令牌、默认回环监听、正文与协议内容文本预算；不提供写操作、resources、prompts、stdio 或按设备分权。
- LuCI 管理页、CA、flows、guard、nft、验收测试。

### 14.2 后续阶段

- HTTP 请求/响应改写插件（Go 编译期插件，h1/h2）。
- IPv6 捕获与 IPv6 QUIC 拒绝。
- 非捕获端口、h2c、h2 Extended CONNECT。
- 额外信任锚管理、凭证/代理健康检查增强。
- CA 在线轮换与匿名公开证书端点。
- 第三方插件的独立分发、版本约束、构建矩阵与插件数据更新机制。
- 更多应用层协议解析插件（如 gRPC 等）及其可选构建组合。
- 为设备/域名选择客户端 TLS profile、由插件声明域名绕过 MITM 的钩子。
- 原始直通零拷贝/`splice`、h2 stream 总响应超时、AIA PKCS#7 证书容器、可配置的叶子证书参数。

### 14.3 未决

- Apple 问题是否还包含 iOS 27 系统进程的 FCP_v2.1 严格 TLS；当前按 iOS 27.4 的 AIA 改动设计。
- h2 每请求 authority 路由是否需要设备级兼容关闭开关（当前固定按请求 authority 路由）。
- 是否与现有 capture 类插件共存。
- 路由是否在后续开放代理链、按路径或 IP 匹配。

### 14.4 实现交付与设计基线差异

- v0.1.0 将后台、rpcd 与 LuCI 合并为单个 `luci-capture-proxy` IPK，未拆分为 `capture-proxy` 与 `luci-app-capture-proxy` 两个包；不提供 OpenWrt SDK/feed package Makefile，使用仓库内 `scripts/build-ipk.sh` 生成 IPK。
- `limits.flow_queue_size` 只在 manager 启动时生效；运行时保存该字段后需要重启 manager 才改变队列容量。flows 保留期支持运行时更新。
- eMudhra leaf SPKI pin 是公开校验值，属于配置并随 `get_config` 返回；上游代理密码仍只写不读。
- eMudhra 随包数据不是 Microsoft 公告全部移除根的完整清单，只覆盖能核验 PEM 且在 Mozilla/OpenWrt 信任路径中的根，不含 AAA Certificate Services 交叉根，运行时不联网更新；具体见 10.3。
- 设置页不暴露叶子证书参数；根证书与叶子证书有效期、缓存规模使用内置常量。CA 仍只支持根证书下载与本地生成，不提供在线轮换。
- 原始直通使用用户态缓冲拷贝，未实现零拷贝/`splice`；h2 stream 随客户端取消或连接关闭而结束，不设总响应超时。
- TLS 修复插件钩子只覆盖补链与校验后约束；客户端 TLS profile 与插件声明绕过 MITM 未实现。AIA 只接受 PEM/DER 证书容器，不支持 PKCS#7 `SignedData`，遇到时拒绝补链并保留校验失败。
- 协议内容插件复用 `plugin.CapturePlugin` 契约与独立注册表，复用 `flows.body_sample_max` 作为每个 flow 的协议内容总数据预算，并使用 `plugin.MaxCaptureRecords` 作为记录上限；WebSocket 的两个方向大致平分数据与记录预算。协议内容预算与请求/响应正文样本预算分别计数。宿主另对 `Kind`、属性数量、属性键值长度与 flow 属性总字节设上限，共同约束 `get_flow_content` 的 ubus 响应体积。
- 官方协议内容插件为 `protocol_ws`（`plugin_protocol_ws`）与 `protocol_sse`（`plugin_protocol_sse`）。插件只读观察、不能改写转发；打开、写入、结束阶段 panic 被恢复并记 warning；宿主对多插件、多方向汇总执行数据与记录上限。SSE 只接受未压缩且 `Content-Type` 唯一的 `text/event-stream` 响应；WebSocket 压缩负载只标记、不自动解压。
- flow 新增 `protocol_content` 与 `protocol_content_truncated`。为控制单条消息体积，`get_flow` 剥离 `protocol_content`，`get_flow_content` 单独返回内容数组与截断标记，连接上下文也按独立条数上限与序列化体积预算裁剪；LuCI Flow 详情联合读取两者，MCP `flows get` 始终返回协议内容视图。协议内容视图复用正文样本的文本/二进制判定与截断语义，不返回 base64，`body_bytes` 对协议内容全部记录合计一份预算。插件打开、写入、结束异常均置 flow 截断；非 `101` 的 WebSocket 升级响应按 HTTP 响应交由响应插件处理。
- 协议内容插件通过状态接口 `protocol_plugins` 暴露编译可用性；官方目录登记未编译项及构建标签，自定义插件至少以已编译定义出现。插件页显示协议内容插件表，并说明其没有设备级开关；协议内容不进入设备插件启用列表。
- 审计日志只覆盖配置应用；flows 清理、上游测试等辅助操作不写审计日志。
- DNS TCP 监听默认每设备最多并发 64 个连接、空闲 30 秒、单连接最长 10 分钟；当前不暴露为配置项，超限或超时关闭并释放资源。
- 心跳周期写入失败时 manager 通过致命通道上报，命令行入口随即停止并清理；guard 仍只按心跳新鲜度清理，不以 `ManagerPID` 存活作为前置条件，避免心跳停摆后无法清理。
- 配置应用在 fake 映射事务持有 Catalog 锁期间执行 nft 应用；最坏情况下约在 nft 操作超时时间内阻塞该设备的 DNS 映射查询与租约更新，当前未解耦。
- 仓库测试入口为 `scripts/test.sh`，默认带四个官方 build tags；`GO_TAGS="" sh scripts/test.sh` 覆盖无插件构建。
- MCP 使用官方 Go SDK，当前升级至修复已知漏洞的 v1.4.1，配合 Go 1.27.5 工具链；采用无状态 Streamable HTTP 与 JSON 响应，不自行实现协议。
- MCP 监听在 manager 启动时按配置创建；启用状态与监听地址变化需要重启。令牌轮换和关闭通过访问快照立即生效，`status.mcp` 报告实际监听、最近错误与 `restart_required`。MCP 绑定失败只影响 MCP。
- MCP 提供只读 `flows`、`status`、`devices`、`clients`、`plugins`、`diagnose` 六个工具；`flows` 的 list/get/stats 分别复用 `Manager.ListFlows`/`Manager.GetFlow`/`Manager.FlowStats`，其他工具复用 `Manager.Status`、`Manager.ListClients` 与 `Manager.Diagnose`。正文与协议内容只返回可读文本，压缩或二进制仅报告元数据，不输出 base64；`body_bytes` 对请求、响应各一份预算，对协议内容全部记录合计一份预算；默认预算与列表默认值由 `internal/mcp` 常量约束。
- MCP 令牌只写不读，请求鉴权失败统一 401；单个令牌可读全部保留 flow，不按设备或域名分权，端点不提供 TLS。
- Flows 页列表通过不含 headers、正文样本与协议内容的轻量 `list_flows` 读取，进入详情时联合 `get_flow` 与 `get_flow_content`；列表对长文本摘要截断且分页上限与默认值一致，配置校验限制头部、正文采样上限与上游名称长度。`get_flow` 的 `connection` 阶段与同连接请求摘要分别受条数上限，连接上下文整体还受序列化体积预算，超出时从最旧条目裁剪并保留裁剪前总数与截断标记，避免详情响应随连接生命周期无限增长。
- flow 详情按 ID 扫描全表并解码完整记录，列表摘要同样解码完整记录后再裁剪字段；连接详情还会按连接前缀读取阶段并扫描 flows 收集同连接请求摘要。大记录集下的列表与详情延迟随保留集线性增长，当前未建立独立索引或摘要分桶；连接实例在存活期间保留未完成阶段的内存引用，连接结束后释放。
- flow 错误摘要写入时按 `flow.MaxErrorBytes` 截断；`get_flow` 的其余文本字段受请求读取上限、SNI 上限与配置上限约束。
- 连接生命周期独立于请求记录持久化：`connections` 桶保存连接元数据与最终状态，`phases` 桶按连接 ID 与递增序号追加阶段，`flows` 桶继续保存请求和无请求的连接记录。进入捕获记录范围的连接只生成一条连接元数据，多个请求共享 `connection_id`，成功策略外直通不记录；连接关闭时只追加关闭阶段，不覆盖先前阶段，活跃连接查询只包含已完成阶段。未形成请求的分类、TLS 或上游连接失败会生成连接级 Flow，并在详情中附带截至查询时已记录的阶段与错误。旧 Flow 没有 `connection_id` 时保持原有请求列表和详情行为。
- 连接阶段覆盖接受、首包分类、客户端 TLS、上游 `connect`、上游 TLS、请求发起、响应、升级后的双向流与关闭，其中 WebSocket 双向流归入 `response` 范围，非 HTTP TLS 桥接流归入 `connection` 范围；每个阶段独立记录成功、失败、取消、关闭及错误；请求只有在写入完成后才标记成功，`connect` 失败会把尚未发送的请求阶段标记为已取消，避免把连接错误误判为请求或响应失败。SSE、WebSocket 与 h2 仍复用原有增量转发和取消清理路径；阶段记录只在采样或存储队列允许时写入，不改变转发行为。
- 捕获排除项在 Start/Apply 时推导，并由 reaper 周期重读接口；运行期接口变化后先成功刷新 nft 再替换运行时排除项，接口读取失败保留上一次成功排除项并限频 warning。
- 配置应用在释放 Catalog 锁前发布新运行时状态，避免 DNS 在锁释放后读到新 revision 配旧快照；调整端口基址需先关闭冲突的旧监听器，成功前旧 nft 仍指向旧端口，设备连接可能短暂中断，绑定或 nft 失败会恢复旧监听器。
- 请求修改位于 MITM 解密后与选路上游之前，新增 `request_modification` 配置、`internal/rewrite` 执行器与 `preview_request_rules` 只读预览；仅修改策略命中的 HTTP/1.1/HTTP/2 请求，WebSocket 握手、响应与压缩负载不改写。Host 动作保留端口、按新 Host 重算路由，直连重定位仅 IPv4；规则与限制见[请求修改](request-rewrite.md)。
- DNS TCP 连接上限按设备独立计数，不设 manager 级全局上限；最大设备数与每设备上限相乘可超过 init 脚本的 nofile 配置。
- 未声明 Trailer 的 HTTP/1.1 与 h2 请求 trailer 仍可能丢失（库行为）；显式声明 Trailer 的请求已支持复制。

## 15. 参考资料

- [MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk)
- [Model Context Protocol](https://modelcontextprotocol.io/)
- [WHATWG HTML：Server-sent events](https://html.spec.whatwg.org/multipage/server-sent-events.html)
- [RFC 6455：The WebSocket Protocol](https://www.rfc-editor.org/rfc/rfc6455)
- [Chrome 安全公告：eMudhra 中间 CA 事件](https://blog.google/security/protecting-chrome-and-android-users-from-compromised-emudhra-intermediate-ca-certificates/)
- [Apple iOS 27.4 Beta 发布说明](https://developer.apple.com/documentation/ios-ipados-release-notes/ios-ipados-27_4-release-notes)
- [Apple：准备满足更严格网络安全的网络环境](https://support.apple.com/en-us/126655)
- [Apple MDM TLS 标准解读](https://www.iru.com/blog/apple-mdm-tls-standards)
- [Go build constraints](https://pkg.go.dev/cmd/go#hdr-Build_constraints)
