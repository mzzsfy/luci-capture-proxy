# luci-capture-proxy

面向 OpenWrt 24.10 x86_64 的透明 HTTP/TLS 抓包代理与 LuCI 管理界面。按 MAC 选择 LAN 设备，为每台设备建立独立的本地代理与 DNS 监听；策略域名进入 MITM，策略外流量原样直通。项目包含 fake-IP DNS、HTTP/1.1 与 HTTP/2、HTTP/1.1 WebSocket、HTTP/HTTPS/SOCKS5 上游代理、按域名路由与回退、bbolt flows、nft 规则、崩溃清理 guard、Unix socket 管理面、rpcd/LuCI、供内网 AI 使用的只读 MCP 端点，以及四个 Go build tag 插件：AIA 补链、eMudhra 安全基线、WebSocket 内容解析与 SSE 事件解析。

设计文档见 [docs/capture-plugin-design.md](docs/capture-plugin-design.md)，管理接口、错误码与 MCP 契约见 [docs/management-api.md](docs/management-api.md)。

## 快速安装

本工作目录的 `dist/` 中带有构建好的 IPK；`dist/` 不入版本库，从仓库复现请运行打包脚本。当前把后台、rpcd、ACL、菜单和 LuCI 视图合并为单个 IPK，不拆分为后台包与 LuCI 包：

```sh
sh scripts/build-ipk.sh
# dist/luci-capture-proxy_0.1.0-r1_x86_64.ipk
```

将 IPK 传到 OpenWrt 后：

```sh
opkg install /tmp/luci-capture-proxy_0.1.0-r1_x86_64.ipk
/etc/init.d/capture-proxy enable
/etc/init.d/capture-proxy start
```

安装会清理 LuCI 索引缓存并重载 rpcd。刷新 LuCI 后进入“抓包代理”页面。默认配置不捕获任何流量，也不会生成任何选中设备。

首次配置步骤：

1. 确认“设置 → LAN 接口”与路由器实际 LAN 接口一致，默认是 `br-lan`。如果设备没有 `br-lan` 或该接口没有 IPv4 地址，首次启动会失败；请编辑 `/etc/capture-proxy/config.json` 的 `network.lan_interface` 后重试。捕获端口和 UDP 443 会自动排除该 LAN 接口的 IPv4 子网、路由器全部本机 IPv4 地址，并追加 `network.exclude_cidrs`；接口地址在运行期变化时自动重算，读取失败保留上一份排除项；DNS 规则不受这个排除集合影响。
2. 在“设备”页添加要捕获的终端 MAC 和策略域名。
3. 在“设置”页或概览页启用全局捕获。也可以在设置页先调整 DNS、端口、资源限制和 flows 选项。
4. 在概览或设置页下载 CA 根证书，分发给客户端并设为受信根。iOS 还需要在证书信任设置中完成手动完全信任；Android 7 及以上默认不信任用户 CA，需要应用自身配置或其他前提。
5. 在“Flows”页确认请求记录；在“诊断”页可模拟某次连接的分类和路由结果。
6. 需要让内网 AI 分析已捕获请求时，在“设置 → MCP 只读分析”启用 MCP，设置监听地址与访问令牌并保存；启用状态或监听地址变更后按页面提示重启服务。默认只监听本机回环；局域网 AI 直连需显式改为路由器 LAN IP 或通配 IPv4 地址，并自行限制防火墙来源。

如路由器没有安装 `luci-base`、`rpcd`，IPK 的依赖会要求补装。IPK 依赖：`luci-base`、`rpcd`、`kmod-nft-core`、`kmod-nft-nat`、`nftables-json`、`ca-bundle`。

停止和卸载：

```sh
/etc/init.d/capture-proxy stop
/etc/init.d/capture-proxy disable
opkg remove luci-capture-proxy
```

`prerm` 会先停止 manager/guard。卸载不删除 `/etc/capture-proxy` 中的配置、fake 映射和 CA，便于保留或重新安装。

## 功能范围

- 按 MAC 的设备捕获、设备级策略域名、设备级 IP-SAN、设备级插件覆盖。
- 选中设备的 IPv4 DNS 查询重定向到每设备 DNS 监听；策略域名返回 fake IP，非策略查询转发到原 DNS 服务器。
- 策略命中的 TCP 捕获端口流量进入 MITM；策略外流量按原始连接透传。
- HTTP/1.1、HTTP/2（ALPN h2）、WebSocket（ws/wss），HTTP/2 按 stream 记录 flow。
- 上游代理支持 HTTP、HTTPS、SOCKS5；按域名路由，支持设备作用域、优先级和 `fallback_direct`。代理失败默认不回退直连；开启 `fallback_direct` 时仅允许在连接代理、代理 TLS、CONNECT/SOCKS5 握手或建立目标隧道的阶段回退一次。
- flows 记录头、状态、耗时、字节数，以及受上限约束的请求/响应正文样本；编入协议内容插件时，按方向与消息/事件记录 WebSocket、SSE 结构化内容，数据、记录与元数据均受宿主上限约束。按设备、Host、上游和时间过滤。
- nft 自有表 `inet capture_proxy` 统一管理重定向、QUIC 拒绝和 lease 保持；guard 在 manager 崩溃后清理自有表和 `route_localnet`。
- 捕获自动排除 LAN 网段与路由器本机地址；如需额外排除网段，在设置页填写 `network.exclude_cidrs`。
- 管理面通过本机 Unix socket 提供 JSON RPC；rpcd 包装、ACL 读写分权和 7 个 LuCI 页面。
- 只读 MCP 端点：单个 `flows` 工具，支持列表与详情；独立 Bearer 令牌，令牌只写不读；与抓包核心解耦，MCP 绑定失败不阻止抓包启动。
- Go 编译期插件：TLS 修复插件 AIA 补链（`plugin_tls_aia`）、eMudhra 安全基线（`plugin_tls_emudhra`）；协议内容插件 WebSocket 内容解析（`plugin_protocol_ws`）、SSE 事件解析（`plugin_protocol_sse`）。协议内容插件编入后自动生效，没有设备级开关；转发字节不被改写。

当前版本明确不做：

- IPv6 捕获、IPv6 QUIC 拒绝；
- h2c、HTTP/2 Extended CONNECT（WebSocket over h2）；
- 非 `proxy.capture_ports` 端口；
- 协议内容改写、协议消息重放与压缩负载自动解压；协议内容插件只读解析，不改变转发字节；
- QUIC/HTTP/3 解析，客户端发 ECH 时解密或降级；
- 运行时加载 Go 插件、脚本插件、JS 插件；
- MCP 写操作、脚本执行、配置/证书管理、resources、prompts 与 stdio 传输；MCP 不按设备或域名分权；
- MCP 自带 TLS 终止或反向代理；MCP 端点只提供明文 HTTP；
- 证书 pinning 绕过、CA 在线轮换、匿名公网证书下载端点。

## 构建与测试

需要 Go 1.23 或更高版本。`go.mod` 使用 Go 1.23.0。IPK 脚本需要 Linux 或 Git Bash 下的 GNU tar、GNU sort、gzip、sha256sum/shasum，并可访问 Go 模块缓存。

```sh
sh scripts/test.sh
GO_TAGS="" sh scripts/test.sh
go test -race -p 1 -tags "plugin_tls_aia plugin_tls_emudhra plugin_protocol_ws plugin_protocol_sse" ./...
sh scripts/build-ipk.sh
```

`scripts/test.sh` 默认用官方 build tags 运行 `go test`、`go vet` 和 `node scripts/test-ui.mjs`；Go 包串行执行，避免多个测试包同时探测/绑定本机端口造成偶发占用；`GO_TAGS=""` 运行无插件构建的测试。`scripts/test-ui.mjs` 是零外部依赖的 Node 静态与模拟测试，覆盖 rpcd list/call 白名单、ACL 覆盖、菜单与视图、init 启动/停止顺序、RPC 参数名一致性、风险确认重试、revision 冲突与真实页面刷新失败传播、密码语义、MAC/插件 JSON/正文解码、通知 API 兼容、弹窗作用域、诊断表单、MCP 令牌只写与设置页状态提示、捕获状态、协议内容插件目录与 Flow 协议内容展示；需从仓库根目录运行。

真实内核 nft 测试（Linux，需 `nft` 命令与 `NET_ADMIN` 能力）：

```sh
CAPTURE_PROXY_NFT_INTEGRATION=1 go test ./internal/nft -run TestIntegration_RealNFT_ApplyQueryClear -v
```

官方构建默认编入四个插件：

```sh
go build -trimpath -buildvcs=false \
  -tags "plugin_tls_aia plugin_tls_emudhra plugin_protocol_ws plugin_protocol_sse" \
  -ldflags "-s -w -X main.version=0.1.0" \
  -o capture-proxy ./cmd/capture-proxy
```

`sh scripts/build-ipk.sh` 同样默认四个 tag；`GO_TAGS=""` 可构建不带官方插件的二进制。IPK 脚本用 `CGO_ENABLED=0`、`GOOS=linux`、`GOARCH=amd64` 交叉编译，产物为静态 ELF。可通过 `VERSION`、`RELEASE`、`SOURCE_DATE_EPOCH` 覆盖包版本和可复现时间。

## 运行路径

| 路径 | 用途 |
| --- | --- |
| `/usr/bin/capture-proxy` | manager / guard / rpc CLI |
| `/etc/init.d/capture-proxy` | procd 服务，启动 manager 与 guard 两个实例 |
| `/etc/capture-proxy/config.json` | 持久配置，`0600` |
| `/etc/capture-proxy/fake-mappings.json` | 持久 fake 映射与租约 |
| `/etc/capture-proxy/ca/ca.crt`、`ca.key` | 本地 CA，目录 `0700`，私钥仅本地 |
| `/var/lib/capture-proxy/flows.db` | flows 数据库，`0600` |
| `/var/run/capture-proxy/manager.sock` | 管理 Unix socket，`0600` |
| `/var/run/capture-proxy/heartbeat.json`、`guard-state.json` | manager 心跳与 guard 清理状态 |
| `/usr/share/capture-proxy/plugins/*/data.json` | 插件版本化只读数据 |
| `/www/luci-static/resources/view/capture-proxy/` | LuCI 视图 |
| `/usr/share/rpcd/acl.d/`、`/usr/share/luci/menu.d/`、`/usr/libexec/rpcd/` | ACL、菜单与 rpcd 包装 |

在 OpenWrt 上 `/var` 是 tmpfs，因此 flows 数据库和运行状态在重启后丢失；配置、fake 映射和 CA 保存在 `/etc`。

## 管理面与 CLI

`capture-proxy rpc` 提供本机管理访问：

```sh
capture-proxy rpc status
capture-proxy rpc get_config
capture-proxy rpc --stdin apply_config < apply.json
capture-proxy rpc list_flows
capture-proxy rpc get_flow '{"id":"f-..."}'
capture-proxy rpc get_flow_content '{"id":"f-..."}'
```

`apply_config` 是整份配置替换，带 `expected_revision` 乐观并发；关闭设备 eMudhra 默认基线时必须显式确认风险。上游密码通过 RPC 永不回显，只返回 `password_set`；真实密码保存在权限受控的配置文件中并由服务端回填。eMudhra 的 leaf SPKI `pin_sha256` 是公开校验值，属于配置数据并随 `get_config` 返回。

`list_flows` 只返回不含 headers、正文样本与协议内容的轻量摘要，列表文本字段按摘要上限截断，分页上限为 100 条；Flows 页的详情通过 `get_flow` 按 ID 读取头部与样本，再通过 `get_flow_content` 单独读取协议内容与截断标记。`get_flow` 不返回 `protocol_content` 数组；`get_flow_content` 在无内容时返回空数组。为保证最大允许配置下的详情仍低于 ubus 单条消息上限，配置校验限制 `proxy.sni_read_limit` 与 `flows.body_sample_max` 的取值，且 `proxy.sni_read_limit` 同时约束 MITM 上游响应头；具体上限见设计文档的配置表。`get_flow` 与 `get_flow_content` 对不存在或已过期的 ID 返回 `not_found`。

7 个 LuCI 页面为：概览、设备、Flows、上游与路由、插件、设置、诊断。页面通过 rpcd ACL 分为只读方法（`status`、`get_config`、`list_flows`、`get_flow`、`get_flow_content`、`ca_cert`、`diagnose`、`list_clients`）和写入方法（`apply_config`、`clear_flows`、`test_upstream`）。完整方法、响应包和错误码见 [docs/management-api.md](docs/management-api.md)。

`limits.flow_queue_size` 只在 manager 启动时生效；运行时保存该字段不会改变已创建队列的容量，修改后需要重启 manager。flows 的 `retention` 支持运行时更新。

### MCP 只读分析

MCP 是独立于管理 RPC 的可选只读 HTTP 端点，配置键为 `mcp.enabled`、`mcp.listen`、`mcp.token` 与只写回显标记 `mcp.token_set`。默认关闭且仅监听回环地址；监听地址必须是 IPv4 `host:port`。启用时必须设置令牌，令牌只写入配置，`get_config` 只返回 `token_set`；令牌至少为 `config.MinMCPTokenBytes` 个 RFC 6750 b64token 字符。

传输为无状态 Streamable HTTP，只接受 `POST /mcp`，返回 JSON，不提供 GET SSE；其他方法返回 405，未知路径返回 404，鉴权失败返回 401 与 `WWW-Authenticate: Bearer`。客户端 POST 还必须带 `Accept: application/json, text/event-stream`（MCP SDK 通常自动处理），否则 Streamable HTTP 校验返回 400。端点只暴露一个只读工具 `flows`，`action=list` 返回不含头部、正文与协议内容的轻量摘要，`action=get` 按 ID 返回头部、路由信息、正文样本与 `protocol_content` 数组。正文与协议内容只返回符合文本阈值且未压缩的 UTF-8 文本；压缩或二进制内容不返回 `text`，只返回 `encoding`、`sample_bytes`、`sample_truncated` 与 `text_truncated`（false）元数据。`get` 可用 `body_bytes` 调整请求、响应各自与协议内容合计的文本预算，完整契约见 [管理接口文档](docs/management-api.md)。

令牌轮换和关闭 MCP 在 `apply_config` 成功后立即生效；启用状态或监听地址变更需要重启 manager 才能重建/释放监听。`status.mcp` 返回运行时监听、最近错误与 `restart_required`，设置页同步展示。MCP 监听绑定失败只记录日志，不阻止抓包核心启动。设置页与 LuCI 只通过认证后的管理面读写配置，MCP 本身不提供管理写操作。

在支持 Streamable HTTP 的 AI 客户端中新增 MCP 服务器。URL 形状为 `http://<路由器 LAN IPv4>:<端口>/mcp`，端口取 `mcp.listen`；主机必须填 AI 所在机器可达的路由器 LAN IPv4（例如占位地址 `192.0.2.10`），不能填监听通配地址 `0.0.0.0`；只有 AI 与路由器同机时才用 `127.0.0.1`。

认证使用 `Authorization: Bearer <令牌>`。客户端若提供“Bearer 令牌”字段，只填原始令牌；若改用自定义请求头，才填完整的 `Authorization: Bearer <令牌>`，两种方式不要同时使用，也不要重复添加前缀。DSH Connectors 中，自定义服务器的连接方式选择 URL（对应配置 `streamable-http`），认证选择“Bearer 令牌”并填原始令牌；只有没有该认证选项时才选择“无认证”并添加完整请求头。具体地址、端口和令牌不要写入共享脚本或文档。

## TLS 插件数据边界

- AIA 补链在标准校验返回 `UnknownAuthorityError` 时触发（缺少中间证书或根不受信任）；AIA URL 只允许 HTTP(S)，解析结果必须全部为公网地址，逐跳重新解析并固定 IP，限制重定向次数、证书数量和响应大小；HTTPS AIA 取链校验证书链与主机名。`offline_bundle` 可配置本地中间证书包作为离线兜底。当前未访问真实公网 AIA 端点，测试使用本地服务与受控注入。
- eMudhra 安全基线默认对全部选中设备启用；命中封禁 SPKI 即拒绝，设备显式关闭前必须确认风险，域名级兼容需要 leaf SPKI pin 或显式 `unsafe`。
- 当前随包的 eMudhra 移除根列表不是 Microsoft 公告全部移除根的完整清单，只覆盖能核验 PEM 且位于 Mozilla/OpenWrt 信任路径中的根，也不含 AAA Certificate Services 交叉根；个别根按 Microsoft 移除公告整根封禁，可能比其他平台更严格。数据由随包 `data.json` 固定版本提供，运行时不会联网更新。
- 两个插件都只影响进入 MITM 的连接；原始直通流量不执行插件。AIA 只接受 PEM/DER 证书，`caIssuers` 返回 PKCS#7 `SignedData` 时拒绝补链并保留校验失败。

## 安全与隐私

- 默认不启用捕获、不配置设备；安装不会自动开启全局开关。
- 管理 RPC 只通过路由器本机 Unix socket，目录 `0700`、socket `0600`；外部管理只通过 rpcd/LuCI ACL 访问。MCP 是单独启用的只读 HTTP 端点，不是管理 RPC 的 LAN 暴露；默认只监听回环，局域网直连需显式修改并自行设置防火墙来源限制。
- 上游密码与 MCP 令牌都只写不读；配置和 CA 私钥目录仅 root 可访问。二者均以明文保存在 `/etc/capture-proxy/config.json`（`0600`），依赖文件权限保护，备份时应按敏感文件处理。
- MCP 令牌缺失、错误或访问已关闭时统一 401；令牌可读取全部已捕获 flow 的头部与正文样本，没有按设备/域名分权。MCP 无 TLS，Bearer 令牌在 HTTP 明文传输，只应在可信内网使用；泄漏后应立即轮换或清除令牌并关闭 MCP，`status.mcp` 提示是否需要重启释放监听。
- flows 正文样本默认上限 64 KiB，同时按该数值提供独立的协议内容总数据预算；协议内容记录数受 `plugin.MaxCaptureRecords` 限制，WebSocket 双向各分得约一半数据与记录预算。样本、协议内容与保留期受配置校验约束，协议内容与正文样本处于同一隐私边界；请按隐私要求调整或清空。只记录策略命中且进入 MITM 的请求。
- 不改变系统根证书库；客户端必须主动信任本插件 CA。CA 仅本地生成，私钥不通过 RPC/UI 返回。
- eMudhra 默认拒绝是安全基线；关闭操作需要风险确认，概览页通过 `status.risks` 持续显示风险状态，配置应用和启动加载风险配置时记录 warning 日志。

## 已验证范围

以下验证在仓库当前交付版本上执行：

- Go 1.27（Windows）下 `sh scripts/test.sh`（四个默认 tags）与 `GO_TAGS="" sh scripts/test.sh` 均通过，覆盖全仓 `go test`、`go vet` 与 UI 测试；Go 1.23（Linux 容器）下四个官方 tags 的全仓 `go test -race -p 1` 与 `go vet` 通过；proxy 覆盖率为 88.8%，SSE 插件覆盖率 99.3%，WebSocket 插件覆盖率 96.4%。
- proxy 测试使用真实本地 TCP/TLS/HTTP/1.1/HTTP/2/WebSocket 服务、本地假 CONNECT/SOCKS5 代理、本地假 DNS 与可控 TLS 校验器，覆盖直通、MITM、fake 映射、上游/回退、AIA 安全、h2、并发与 flow。
- 协议内容插件测试覆盖 SSE 事件边界、空 `id` 重置、压缩响应跳过、数据/记录上限，WebSocket 7/16/64 位长度、掩码、分片、控制帧、关闭原因、压缩标记与非法帧停止，以及代理侧 HTTP/1.1、HTTP/2 SSE 与真实 WebSocket 隧道接入、宿主全局预算和插件 panic 隔离；MCP 覆盖协议内容文本/二进制视图与共享文本预算，LuCI 覆盖协议内容详情、错误降级与协议插件目录。
- 在 OpenWrt 24.10.0 x86_64 rootfs（`r28427-6df0e3d02a`）上用 opkg 实际安装 IPK：`capture-proxy version` 输出 `0.1.0`；启用捕获并配置一个设备时 manager 启动、RPC、rpcd/ubus 注册与调用通过；`list_flows`/`get_flow` 包装调用通过，rpcd schema 包含 `get_flow_content`；`status.build_tags` 显示四个官方 tag；真实 nft 规则包含自动推导的 LAN 网段排除，LAN 网关诊断返回 `not_captured`，非规范 MAC 形式仍能匹配设备并判定公开地址策略；真实 nft 表创建/撤销与 `route_localnet` 开启/恢复通过；正常停止清理通过；manager 被 SIGKILL 后 guard 清理通过。同一 rootfs 回归中启用 MCP：`status.mcp` 正确，无令牌返回 401，带令牌完成 initialize 与 `tools/list`，只暴露只读/幂等的 `flows`，GET 返回 405。
- 在 OpenWrt 24.10 rootfs 中运行真实 nft 集成测试（含捕获设备、lease 设备、QUIC 拒绝、其他表隔离和幂等清理），全部通过。
- `node scripts/test-ui.mjs` 39 组检查全部通过；8 个前端 JS 与测试脚本通过 `node --check`。
- Node `@modelcontextprotocol/sdk` 1.32.1 真实客户端联调通过：Bearer 初始化、`tools/list` 只有 `flows`、`list`/`get`、错误令牌 401、GET 405。
- 额外边界测试覆盖最大允许配置下的 `get_flow` 与 100 条最大文本 `list_flows` 响应体积、运行期接口变化后的排除项刷新与失败保留、跨类型端口复用，以及真实页面刷新失败时的冲突重载；两类响应均保持在 ubus 单条消息上限内。
- IPK 解包检查：control 字段、control scripts、数据归档条目和权限正确；二进制、init、rpcd 包装为可执行，数据与视图为 `0644`。

未验证或验证范围有限：

- 未在真实 OpenWrt 24.10 路由器/虚拟机上进行带真实终端的透明捕获端到端测试；真实内核 nft 规则和 manager/guard 已在 OpenWrt rootfs 环境验证，但 MAC 级流量、DHCP/DNS 客户端和浏览器行为未做硬件/VM 联调。
- 未在真实浏览器中渲染 LuCI；前端验证为 Node 模拟/静态测试与 rpcd/ubus 注册调用验证。
- 未在真实内网 AI 客户端/真实模型上验证从提问到 `flows list`→`get` 的完整分析路径；已用 Node SDK 客户端和 manager 集成测试验证协议、工具与真实 flow 读取。
- 未在真实路由器的 LAN 防火墙下验证 MCP 的局域网访问来源限制，也未做 TLS、公网暴露或多客户端并发压力测试；MCP 默认仅回环，改为 LAN 或通配监听后需自行限制来源。
- 未提供 OpenWrt SDK/feed 的 package Makefile，也未在 OpenWrt SDK 中构建；当前交付物通过 `scripts/build-ipk.sh` 生成标准 IPK。
- 未访问真实公网 AIA 端点；AIA 路径使用本地服务与可控注入，设备端仍需验证其实际出口网络。
- 未做长时间 soak、吞吐/内存基准和浏览器大响应压力测试。
- 设置页不暴露叶子证书参数，根/叶子有效期和缓存规模使用内置常量；CA 仅支持本地生成与根证书下载，不支持在线轮换。
- 原始直通使用用户态缓冲拷贝，未实现零拷贝/`splice`；h2 stream 随客户端取消或连接关闭结束，不设置总响应超时。

## 仓库结构

```text
cmd/capture-proxy/         CLI 入口与进程装配
internal/                  配置、DNS、CA、TLS、插件、代理、上游、flow、nft、guard、manager、RPC、MCP
root/                      init、rpcd、ACL、menu、LuCI 视图、插件数据
packaging/                 IPK control scripts
scripts/build-ipk.sh       静态 Linux 二进制与 IPK 构建
scripts/test.sh            默认 build tag 的 Go/vet 与 UI 测试入口
scripts/test-ui.mjs        UI 静态与模拟测试
docs/                      设计文档与管理 API
```

## 许可证

仓库当前未包含 `LICENSE` 文件，尚未声明开源许可证。IPK control 中的 `License: Proprietary` 只是未声明许可时的占位元数据；正式发布前由维护者确认并同步许可证、control 与 README。
