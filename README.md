# luci-capture-proxy

面向 OpenWrt 24.10 x86_64 的透明 HTTP/TLS 抓包代理，由 manager 托管独立 Web 管理控制台，LuCI 仅保留服务下的“抓包代理”单页（页面内容为基础设置）。按 MAC 选择 LAN 设备，为每台设备建立独立的本地代理与 DNS 监听；策略域名进入 MITM，策略外流量原样直通。项目包含 fake-IP DNS、HTTP/1.1 与 HTTP/2、HTTP/1.1 WebSocket、HTTP/HTTPS/SOCKS5 上游代理、按域名路由与回退、bbolt flows、nft 规则、崩溃清理 guard、Unix socket 管理面、独立 Web 控制台、rpcd/LuCI 基础设置、供内网 AI 使用的只读 MCP 端点，以及四个 Go build tag 插件：AIA 补链、eMudhra 安全基线、WebSocket 内容解析与 SSE 事件解析。

当前管理面见 [独立 Web 与精简 LuCI 设计](docs/standalone-web-design.md) 和 [管理接口、错误码与 MCP 契约](docs/management-api.md)；客户端的接入步骤见 [MCP 客户端接入教程](docs/mcp-client-setup.md)。[旧版抓包代理设计](docs/capture-plugin-design.md) 仅作数据面参考，其中的 LuCI 页面、rpcd 方法与证书下载方式已过时。

## 快速安装

本工作目录的 `dist/` 中带有构建好的 IPK；`dist/` 不入版本库，从仓库复现请运行打包脚本。当前把后台、rpcd、ACL、菜单和 LuCI 基础设置视图合并为单个 IPK，不拆分为后台包与 LuCI 包：

```sh
sh scripts/build-ipk.sh
# dist/luci-capture-proxy_0.1.0-r1_x86_64.ipk
```

**首次启动前注意日志保密。** 若配置中没有 Web 密码哈希，manager 会生成随机管理员密码，保存哈希后只在本次启动日志打印一次用户名与明文密码。请在路由器本机用 `logread` 查看，勿外发日志或截图。没有默认明文密码。

将 IPK 传到 OpenWrt 后安装：

```sh
opkg install /tmp/luci-capture-proxy_0.1.0-r1_x86_64.ipk
```

安装不会启动服务，也不会添加开机自启；升级时还会停止旧服务并移除已有自启链接。安装会清理 LuCI 索引缓存并重载 rpcd。默认配置不捕获任何流量，也不会生成任何选中设备。

需要使用时，在 LuCI“服务 → 抓包代理”页面点击“启动服务”，或执行 `/etc/init.d/capture-proxy start`。服务默认不启动，每次路由器重启后保持关闭；页面上的启动、停止和重启只控制当前运行，不设置开机自启。查看或刷新状态不会启动服务。

首次使用步骤：

1. **点击“启动服务”并检查启动日志。** 若默认 LAN 接口 `br-lan` 不存在或没有 IPv4 地址，manager 会在管理接口就绪前启动失败，LuCI 页面会提示启动未就绪。此时点击“停止服务”清理残留，离线编辑 `/etc/capture-proxy/config.json`，将 `network.lan_interface` 改为实际具有 IPv4 地址的 LAN 接口名，再点击“启动服务”。也可用 `logread` 查看启动错误。
2. **确认登录凭据。** 初次启动即使失败，也可能已经保存密码哈希；有哈希时重启不会重新生成或打印密码。服务就绪后页面会自动加载基础设置；若日志丢失或忘记密码，在此重置 Web 管理员密码。修改用户名或密码会使所有 Web 会话立即失效。
3. 服务就绪后，在 LuCI“服务 → 抓包代理”页面点击“打开独立 Web”，用首次日志中的凭据或重置后的凭据登录。LuCI 根据 `get_basic.web_status.bound_listen` 和当前 LuCI 主机生成入口；Web 未运行、实际监听地址无效，或仅监听回环而 LuCI 主机不是回环时，页面显示原因而不提供链接。控制台默认监听所有接口，使用 HTTP 明文，务必将访问限制在可信网络内。
4. 在独立 Web 设置页的“网络”区块确认 LAN 接口，在“设备”页添加获授权的终端 MAC 和策略域名；按需在“上游与路由”页配置上游代理与域名路由，在“设置”页调整 DNS、捕获端口、资源限制、Flows、插件默认值等业务选项。
5. 从已登录的独立 Web“概览”或“设置”页下载 CA 根证书，或打开页面上的“扫码下载 CA 根证书”，用手机扫描短时二维码下载。二维码链接只用于下载根证书，手机需能访问当前控制台使用的 LAN 地址；链接到期、重新生成二维码、退出登录、Web 凭据变更或重启 manager 后失效。下载后通过可信渠道分发给相关客户端，安装并设为受信根。iOS 还需在证书信任设置中手动开启完全信任；Android 7 及以上默认不信任用户 CA，需要应用自身配置或其他前提。
6. 确认客户端已信任 CA 后，回到 LuCI“服务 → 抓包代理”页面启用全局捕获并保存。
7. 在“Flows”页确认请求记录，在“诊断”页模拟某次连接的分类和路由结果。需要让内网 AI 分析已捕获请求时，在独立 Web 设置页的“MCP 只读分析”区块启用 MCP，设置监听地址与访问令牌并保存；启用状态或监听地址变更后按页面提示重启服务，在 LuCI 基础设置页概览的服务块确认“重启服务”，或执行 `/etc/init.d/capture-proxy restart`。默认只监听本机回环；局域网 AI 直连需显式改为路由器 LAN IP 或通配 IPv4 地址，并自行限制防火墙来源。设置页内提供可复制的接入教程，完整步骤与排错见 [MCP 客户端接入教程](docs/mcp-client-setup.md)。

如路由器没有安装 `luci-base`、`rpcd`，IPK 的依赖会要求补装。IPK 依赖：`luci-base`、`rpcd`、`kmod-nft-core`、`kmod-nft-nat`、`nftables-json`、`ca-bundle`。

停止和卸载：

```sh
/etc/init.d/capture-proxy stop
/etc/init.d/capture-proxy disable
opkg remove luci-capture-proxy
```

`prerm` 会先停止 manager/guard。卸载不删除 `/etc/capture-proxy` 中的配置、fake 映射和 CA，便于保留或重新安装。设备重启后默认仍为关闭，不会因之前启动过服务而自启。

## 功能范围

- 按 MAC 的设备捕获、设备级策略域名、设备级 IP-SAN、设备级插件覆盖。
- 选中设备的 IPv4 DNS 查询重定向到每设备 DNS 监听；策略域名返回 fake IP，非策略查询转发到原 DNS 服务器。
- 策略命中的 TCP 捕获端口流量进入 MITM；策略外流量按原始连接透传。
- HTTP/1.1、HTTP/2（ALPN h2）、WebSocket（ws/wss），HTTP/2 按 stream 记录请求 Flow；同一客户端连接下的多个请求共享连接上下文，并在 Flows 页当前页内合并展示。
- 上游代理支持 HTTP、HTTPS、SOCKS5；按域名路由，支持设备作用域、优先级和 `fallback_direct`。代理失败默认不回退直连；开启 `fallback_direct` 时仅允许在连接代理、代理 TLS、CONNECT/SOCKS5 握手或建立目标隧道的阶段回退一次。
- flows 记录头、状态、耗时、字节数，以及受上限约束的请求/响应正文样本；编入协议内容插件时，按方向与消息/事件记录 WebSocket、SSE 结构化内容，数据、记录与元数据均受宿主上限约束。管理 RPC 的 `list_flows` 支持按设备、Host、上游、时间、方法、协议、状态和关键词组合过滤。
- 进入捕获记录范围的连接（命中策略进入 MITM，或记录了分类/上游连接失败）独立记录元数据与追加式阶段时间线，覆盖接受、分类、客户端 TLS、上游 connect/TLS、请求发起、响应、升级后的双向流与关闭；每个阶段保留自己的成功、失败、取消、关闭状态、耗时和错误。连接失败且没有请求时生成连接级记录，仍在 Flows 页与详情中可见。`get_flow` 详情附带同一连接截至查询时已记录的阶段与请求摘要；未结束连接不预写未完成阶段，连接结束后才包含关闭阶段。Flows 页在当前页内按连接聚合行，并在概览中按顺序展示已记录阶段。
- SSE、WebSocket 与流式 HTTP：HTTP/1.1、HTTP/2 响应和已升级的 WebSocket 连接均按可用块增量转发；SSE 事件不等待上游结束即可到达客户端，响应写入客户端并刷新后才进行插件解析；客户端断开、上下文取消、空闲超时或任一侧关闭都会结束连接并释放资源，复制缓冲按需复用。流式请求正文不整包缓存。
- 请求修改：在 MITM 解密后、向上游选路前，对命中策略的 HTTP/1.1/HTTP/2 请求按有序规则修改方法、Host、路径、查询、头、Cookie 与文本/JSON/表单正文。独立 Web 提供规则编辑、排序、复制、启停、删除、未保存保护和只读测试预览；Host 修改会重算路由、保留端口，直连重定位仅使用 IPv4。WebSocket 握手与响应不改写，规则与边界见 [请求修改](docs/request-rewrite.md)。
- 请求体按需读取：统一 Content-Type 媒体类型策略区分文本、JSON、XML、表单、multipart、二进制、SSE 与未知类型，处理大小写、charset、boundary、缺失、重复和格式异常；正文动作在类型不兼容、已知超过上限、压缩、Trailer 或流式类型时跳过读取，JSON/表单解析结果与补丁在请求内复用。显式正文条件仍按原始字节读取，不能借声明类型绕过安全检查。
- nft 自有表 `inet capture_proxy` 统一管理重定向、QUIC 拒绝和 lease 保持；guard 在 manager 崩溃后清理自有表和 `route_localnet`。
- 捕获端口和 UDP 443 自动排除 LAN 接口的 IPv4 子网、路由器全部本机 IPv4 地址，以及独立 Web“设置 → 网络”中填写的 `network.exclude_cidrs`。接口地址变化时自动重算，读取失败保留上一份排除项；DNS 规则不受这个排除集合影响。
- 服务生命周期：安装与升级不自动启动，默认关闭且设备重启后保持关闭；LuCI 基础设置页提供服务状态与显式启动、停止、重启操作，停用时独立 Web、MCP、捕获和管理接口都不存在。rpcd 包装脚本自身不执行 Go CLI：`service_status` 直接查询 procd 实例状态（`active` 按实例条目存在性计算，包含等待重启的实例），停止期间仍可轮询且不启动 Go；`service_start` 由 init 启动 manager（Go），`service_stop` 停止 manager 与 guard。正常启动同步调用 init，停止与残留清理在后台执行；页面启动等待 manager 就绪，停止轮询到 manager 与 guard 实例清理完成，避免受 rpcd exec 插件执行时限影响。
- 管理面入口：本机 Unix socket 提供完整 JSON RPC；manager 托管的独立 Web 控制台通过登录会话 Cookie 与 CSRF 调用完整管理 RPC；rpcd/LuCI 只暴露 `get_basic`/`apply_basic` 基础设置以及服务状态/启停方法。
- 只读 MCP 端点：`flows`（列表、详情与统计）、`status`、`devices`、`clients`、`plugins`、`diagnose` 六个只读分析工具；独立 Bearer 令牌，令牌只写不读；与抓包核心解耦，MCP 绑定失败不阻止抓包启动。
- Go 编译期插件：TLS 修复插件 AIA 补链（`plugin_tls_aia`）、eMudhra 安全基线（`plugin_tls_emudhra`）；协议内容插件 WebSocket 内容解析（`plugin_protocol_ws`）、SSE 事件解析（`plugin_protocol_sse`）。协议内容插件编入后自动生效，没有设备级开关；转发字节不被改写。

当前版本明确不做：

- IPv6 捕获、IPv6 QUIC 拒绝；
- h2c、HTTP/2 Extended CONNECT（WebSocket over h2）；
- 非 `proxy.capture_ports` 端口；
- 响应修改、协议内容改写、协议消息重放与压缩负载自动解压；请求修改只改请求且不解压，协议内容插件仍只读解析，不改变转发字节；
- 正文不做 XML 树解析/编辑、字符集转码、二进制或压缩正文改写；流式正文不执行正文动作，显式正文条件读取仍受修改上限约束；
- QUIC/HTTP/3 解析，客户端发 ECH 时解密或降级；
- 运行时加载 Go 插件、脚本插件、JS 插件；
- MCP 写操作、脚本执行、配置/证书管理、resources、prompts 与 stdio 传输；MCP 不按设备或域名分权；
- MCP 自带 TLS 终止或反向代理；MCP 端点只提供明文 HTTP；
- 证书 pinning 绕过、CA 在线轮换、无凭证的匿名证书下载端点。页面下载需登录独立 Web；扫码下载使用登录后签发、短时有效的下载链接，仅返回 CA 根证书。本机 root 也可经 Unix socket 调用 `ca_cert` 读取根证书。

## 构建与测试

需要 Go 1.27.5 或更高版本。`go.mod` 使用 Go 1.27.5。Go 1.28 尚未发布，因此当前以官方最新稳定版 1.27.5 作为升级目标；1.28 发布后需再验证并更新工具链与文档。IPK 脚本需要 Linux 或 Git Bash 下的 GNU tar、GNU sort、gzip、sha256sum/shasum，并可访问 Go 模块缓存。

```sh
sh scripts/test.sh
GO_TAGS="" sh scripts/test.sh
go test -race -p 1 -tags "plugin_tls_aia plugin_tls_emudhra plugin_protocol_ws plugin_protocol_sse" ./...
go test ./internal/rewrite -run '^$' -bench 'Benchmark(JSONMergeChainCore|ApplyJSONMergeChain|LargeBodySkipDecision|ApplyLargeBodySkipped)' -benchmem
sh scripts/build-ipk.sh
sh scripts/verify-ipk.sh
npm ci
npx playwright install --with-deps chromium
node scripts/test-web-e2e.mjs
```

`scripts/test.sh` 默认用官方 build tags 运行 `go test`、`go vet` 和 `node scripts/test-ui.mjs`；Go 包串行执行，避免多个测试包同时探测/绑定本机端口造成偶发占用；`GO_TAGS=""` 运行无插件构建的测试。Go 测试覆盖 `internal/httpmedia` 的媒体类型与读取计划、请求修改的 Content-Type 跳过和解析复用、HTTP/1.1/HTTP/2 SSE 首事件实时到达与客户端断开取消、WebSocket 双向/空闲超时/非 101 响应、连接与阶段按序追加不覆盖、连接失败无请求、`connect` 失败、请求发起失败、响应失败、请求取消、同一连接多请求以及既有代理、管理面和插件测试；基准比较逐规则反序列化与缓存复用、读取大正文与按 Content-Length 跳过。`scripts/test-ui.mjs` 是零外部依赖的 Node 静态与模拟测试，覆盖独立 Web 运行时与视图（登录门禁、会话、页面路由与业务页面回归）、请求修改页的编辑/排序/复制/启停/保存/未保存保护/预览差异、Flows 工作区与内联检查器交互（含连接行合并、阶段时间线与无请求连接失败）、LuCI 基础设置页的概览/配置布局、就地反馈、响应式样式、显式启停、保存与重启交互、rpcd 基础设置/服务启停白名单、ACL 读写分离、安装脚本不自启、单页菜单和静态资源检查；需从仓库根目录运行。`scripts/test-web-e2e.mjs` 使用 Playwright Chromium、仓库内真实静态资源和合成 RPC 宿主，验证桌面/移动端请求修改页、预览、Flows 改写详情与连接生命周期及截图，不代表真实 OpenWrt 或真实数据面流量。

本机已有 Chrome 且不希望通过 Playwright 下载浏览器时，可用 `PLAYWRIGHT_CHANNEL=chrome node scripts/test-web-e2e.mjs` 复用本机 Chrome；CI 使用 `npx playwright install --with-deps chromium` 安装的 Chromium。

GitHub Actions 工作流在 push 到 `main`、pull request 与手动触发时运行，权限仅 `contents: read`，同一 ref 的新运行会取消旧运行。任务包括 `go-quality`（gofmt、模块校验与 `go mod tidy -diff`、默认与插件 tags 的 `go vet`）、`go-test`（插件 tags 与无 tags 的覆盖率测试）、`go-race`（四官方 tags 的 race）、`web-test`（JS 语法与零依赖 UI 测试）、`web-browser`（Playwright 真实 Chromium 回归并上传截图）、`ipk`（构建、校验并上传 IPK 与 SHA-256）与 `security`（`govulncheck` 扫描默认和插件构建）。Actions 固定到经核对的提交哈希；依赖更新由 Dependabot 配置跟踪。

依赖安全由 `security` 任务和 Dependabot 共同覆盖：`govulncheck` 对默认及插件构建执行符号级扫描；Dependabot 每周检查 Go 模块、npm 开发依赖与 GitHub Actions。当前已将 MCP Go SDK、`x/net`、`x/text`、`x/crypto`、`x/sys` 升级到修复版本，扫描结果无已知漏洞。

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

`sh scripts/build-ipk.sh` 同样默认四个 tag；`GO_TAGS=""` 可构建不带官方插件的二进制。IPK 脚本用 `CGO_ENABLED=0`、`GOOS=linux`、`GOARCH=amd64` 交叉编译，产物为静态 ELF。可通过 `VERSION`、`RELEASE`、`SOURCE_DATE_EPOCH` 覆盖包版本和可复现时间。`scripts/verify-ipk.sh` 在 Linux 上复核校验和、control 元数据与依赖、归档条目和权限、二进制为静态 x86-64 ELF、版本号、关键嵌入资源标记及 shell 脚本语法；`internal/web` 的测试逐字节核对嵌入资源与 `internal/web/assets` 源码一致。

## 运行路径

| 路径 | 用途 |
| --- | --- |
| `/usr/bin/capture-proxy` | manager / guard / rpc CLI |
| `/etc/init.d/capture-proxy` | procd 服务，启动 manager 与 guard 两个实例；默认不启用，设备重启后保持关闭 |
| `/etc/capture-proxy/config.json` | 持久配置，`0600` |
| `/etc/capture-proxy/fake-mappings.json` | 持久 fake 映射与租约 |
| `/etc/capture-proxy/ca/ca.crt`、`ca.key` | 本地 CA，目录 `0700`，私钥仅本地 |
| `/var/lib/capture-proxy/flows.db` | flows 数据库，`0600` |
| `/var/run/capture-proxy/manager.sock` | 管理 Unix socket，`0600` |
| `/var/run/capture-proxy/heartbeat.json`、`guard-state.json` | manager 心跳与 guard 清理状态 |
| `/usr/share/capture-proxy/plugins/*/data.json` | 插件版本化只读数据 |
| `internal/web/assets/`（嵌入 `/usr/bin/capture-proxy`） | 独立 Web 控制台静态资源，不单独安装 |
| `/www/luci-static/resources/view/capture-proxy/basic.js` | LuCI 基础设置单页 |
| `/usr/share/rpcd/acl.d/luci-capture-proxy.json`、`/usr/share/luci/menu.d/luci-capture-proxy.json`、`/usr/libexec/rpcd/luci-capture-proxy` | 基础设置与服务启停 ACL、菜单与 rpcd 白名单包装 |

在 OpenWrt 上 `/var` 是 tmpfs，因此 flows 数据库和运行状态在重启后丢失；配置、fake 映射和 CA 保存在 `/etc`。

## 管理面与 CLI

`capture-proxy rpc` 提供本机管理访问：

```sh
capture-proxy rpc status
capture-proxy rpc get_config
capture-proxy rpc --stdin apply_config < apply.json
capture-proxy rpc list_flows
capture-proxy rpc flow_stats '{"status":"failed"}'
capture-proxy rpc get_flow '{"id":"f-..."}'
capture-proxy rpc get_flow_content '{"id":"f-..."}'
```

`apply_config` 是整份配置替换，带 `expected_revision` 乐观并发；关闭设备 eMudhra 默认基线时必须显式确认风险。上游密码通过 RPC 永不回显，只返回 `password_set`；真实密码保存在权限受控的配置文件中并由服务端回填。eMudhra 的 leaf SPKI `pin_sha256` 是公开校验值，属于配置数据并随 `get_config` 返回。

`list_flows` 只返回不含 headers、正文样本与协议内容的轻量摘要，列表文本字段按摘要上限截断，分页上限为 100 条。Flows 页通过 `get_flow` 按 ID 读取头部、样本与连接阶段，再通过 `get_flow_content` 单独读取协议内容与截断标记。`get_flow` 不返回 `protocol_content` 数组；`get_flow_content` 在无内容时返回空数组。两者对不存在或已过期的 ID 返回 `not_found`。连接详情中的阶段与同连接请求摘要受条数和序列化体积预算约束，裁剪时保留最近条目；`phase_count`/`request_count` 给出裁剪前总数，截断标记说明返回列表不完整。

在 **Flows** 页可组合查询 Host 或路径关键字、方法、协议、状态码或类别（如 `5xx`），也可在当前浏览器保存常用筛选。等待查询时可继续编辑并提交新条件；清空成功后旧记录和统计立即失效。第一页可以直接开启自动刷新，无需先查询。“全部匹配统计”按上次成功查询的条件跨页汇总；排序、P95、瀑布图和统计 JSON 导出只针对当前页。新记录通过 `upstream_kind` 区分直连和同名代理，原有按 `upstream` 名称过滤的语义不变。同一页内相同 `connection_id` 的请求合并在同一连接行，连接详情展示截至查询时已记录的阶段和同一连接下的请求；没有请求的连接失败也会显示。

记录区采用紧凑工作区布局：除最左侧对比勾选列外，只保留请求、状态、时间、耗时、大小、上游与操作 7 个数据或操作列，长 Host 和路径单行截断，表头在记录区内部滚动时固定；矮视口回退到页面滚动。点击记录行或“详情”会在桌面右侧逐条展示检查器，窄屏则占满页面并隐藏列表；检查器默认“概览”，另有请求、响应和协议内容三个标签，可用方向键、Home、End 切换，请求头、响应头、正文样本和协议内容在有内容时可复制。概览按阶段序号展示已记录的连接生命周期、各阶段状态/耗时/请求信息/错误和同一连接下的请求。关闭后恢复触发按钮焦点，窄屏还恢复打开前滚动位置；详情读取失败可重试。自动刷新只更新记录区、高亮新记录，不覆盖筛选草稿或表格滚动位置；详情打开且焦点位于检查器、当前详情触发按钮或记录表容器时继续轮询并保留当前详情（重绘后恢复焦点），焦点在记录区其他控件时暂缓。本页只按当前分页结果合并连接；同一连接的请求跨页时会在不同页分别出现。

勾选同页两条记录，点“对比所选”查看基本信息、请求/响应头和正文样本的增删。对比包含耗时，不比较 ID、开始或完成时间，也不调用 `get_flow_content`。若两份可格式化的 JSON 对象或数组仅在字符串外的空白不同，对比会标明格式化后无差异并按原文比较。详见[使用示例与桌面抓包工具对比](docs/flow-analysis.md)。

在 **请求修改** 页可以编辑请求修改规则集：修改先进入页面草稿，点击“保存并应用”才提交完整配置；支持规则排序、启用/停用、复制、删除确认与未保存改动离开确认。规则编辑器覆盖设备、Host、方法、路径、查询、头和正文匹配，以及方法、Host、路径、查询、头、Cookie 和 replace / JSON Merge Patch / 表单正文动作；“测试规则”调用只读 `preview_request_rules`，展示原始与转发请求、规则结果和差异高亮，不访问网络、不写 Flow。Flows 列表与详情会标识已改写记录并展示规则结果及请求差异。规则语法、动作顺序、正文限制、Host 重路由和预览边界见[请求修改](docs/request-rewrite.md)。

详情拆分和 `proxy.sni_read_limit`、`flows.body_sample_max` 的配置上限沿用旧版 ubus 单条消息的体积预算；连接上下文另有条数与序列化体积预算，避免详情随连接生命周期增长。`proxy.sni_read_limit` 也约束 MITM 上游响应头。当前 rpcd/ubus 不提供 flow 查询，以上管理 RPC 仅通过本机 Unix socket 或已认证的独立 Web `/api/rpc` 调用。

LuCI 只保留一个“基础设置”页面，菜单入口位于“服务 → 抓包代理”；rpcd 包装与 ACL 暴露基础设置 `get_basic`/`apply_basic` 和只读 `service_status`、写入 `service_start`/`service_stop`。页面负责服务启停、捕获总开关、Web 监听地址、管理员用户名与可选的新密码，不能修改设备、上游、插件、路由、MCP 等业务配置；服务关闭时页面不读取基础设置，也不会触发 Go 启动。运行态服务块常驻“重启服务”；页面将服务与独立 Web 状态合并为概览面板（仅一个服务块时占满整行），配置在单一面板内按“全局捕获”“独立 Web 管理员”分组，字段以文字标签区分立即生效与需重启，完整约束默认折叠；保存、冲突和失败反馈位于配置底部操作行上方，不再以全局通知重复提示成功。停止与重启需二次确认，启动直接发起并显示进度；服务操作期间不显示可能过期的值，已读取失败后进入刷新也保持配置占位，保存后区分立即生效项和需要重启的 Web 监听，版本冲突时保留草稿并提供重新加载或确认覆盖。服务操作和刷新完成后焦点回到服务块。正常启动直接调用 init `start`；停止和残留清理由 rpcd 包装在后台执行。页面启动等待 manager 就绪，停止轮询到实例清理完成；重启按先停止、再启动的顺序复用现有服务方法。旧业务视图和旧 rpcd 方法已移除。完整管理方法、响应包与错误码见 [docs/management-api.md](docs/management-api.md)。

`limits.flow_queue_size` 只在 manager 启动时生效；运行时保存该字段不会改变已创建队列的容量，修改后需要重启 manager。flows 的 `retention` 支持运行时更新。

### 独立 Web 控制台

manager 启动时在抓包核心与 Unix socket 管理 RPC 之后启动内嵌的独立 Web 服务。修改 `web.listen` 后需重启 manager 生效。绑定失败不阻止抓包核心启动，`status.web` 会显示 `running=false` 与 `last_error`；即使 `restart_required=false`，排除绑定错误后也要重启 manager。控制台为 HTTP 明文，默认监听所有接口，仅应在可信网络内使用。LuCI 基础设置页根据 `get_basic.web_status.bound_listen` 中的实际地址和端口生成入口，通配监听时用当前 LuCI 主机名替换通配地址。

- 页面：登录后提供概览、设备、上游与路由、Flows、请求修改、插件、诊断与设置。设置页承载网络、DNS、代理/捕获端口、资源限制、Flows、插件默认值与 MCP；捕获总开关与 Web 凭据只在 LuCI 基础设置中修改。未登录时只显示登录页，所有管理数据都经认证 API 读取。
- 登录与会话：首次启动无密码哈希时生成随机管理员密码，仅在本次启动日志打印一次，配置只保存 bcrypt 哈希，没有默认明文密码；之后可在 LuCI 基础设置中修改或重置。管理员用户名或密码变化会使所有 Web 会话立即失效；会话只保存在 manager 内存，重启即全部失效。登录失败按远端地址限流，达到上限后返回 429 与 `Retry-After`，用户名错误与密码错误返回同一错误且耗时相近。
- API：`GET /` 与 `GET /assets/*` 提供应用壳与内嵌静态资源，无需登录且无目录列表；`GET /api/session` 查询会话；`POST /api/login` 登录；`POST /api/logout` 退出；`POST /api/rpc` 在会话 Cookie 与 `X-CSRF-Token` 校验后调用完整管理 RPC。认证错误使用 JSON 错误包。会话 Cookie 使用 `HttpOnly`、`SameSite=Strict`、`Path=/`，因 HTTP 不设置 `Secure`。接口不返回 CORS 允许头，依赖同源页面与 CSRF 令牌；响应带 CSP、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer` 与 `Cache-Control: no-store`。完整接口与错误码见管理接口文档。
- 证书：已登录的概览或设置页经 `/api/rpc` 调用 `ca_cert` 下载 CA 根证书，也可点击“扫码下载 CA 根证书”，由 `POST /api/certificate/qr` 生成短时下载链接与二维码。手机扫描后用 `GET /api/certificate/<token>` 下载 PEM，该请求不依赖 Cookie/CSRF，但只返回 CA 根证书，不提供任何管理方法；无效、过期、重新申请、退出登录、Web 凭据变更或重启 manager 后的链接统一返回 404。二维码响应包含带下载凭证的短时地址，不包含证书正文；服务端日志不记录凭证或证书正文。本机 root 可通过 Unix socket 执行 `capture-proxy rpc ca_cert` 读取证书 PEM 与指纹。rpcd 不提供该方法，也没有无凭证的匿名下载端点。

### MCP 只读分析

MCP 是独立于管理 RPC 的可选只读 HTTP 端点，配置键为 `mcp.enabled`、`mcp.listen`、`mcp.token` 与只写回显标记 `mcp.token_set`。默认关闭且仅监听回环地址；监听地址必须是 IPv4 `host:port`。启用时必须设置令牌，令牌只写入配置，`get_config` 只返回 `token_set`；令牌至少为 `config.MinMCPTokenBytes` 个 RFC 6750 b64token 字符。

完整接入步骤、Claude Code/Cursor/DSH Connectors 示例和排错见 [MCP 客户端接入教程](docs/mcp-client-setup.md)；设置页的“MCP 接入教程”也会根据当前监听地址生成可复制的地址与配置。

传输为无状态 Streamable HTTP，只接受 `POST /mcp`，返回 JSON，不提供 GET SSE；其他方法返回 405，未知路径返回 404，鉴权失败返回 401 与 `WWW-Authenticate: Bearer`。客户端 POST 还必须带 `Accept: application/json, text/event-stream`（MCP SDK 通常自动处理），否则 Streamable HTTP 校验返回 400。端点只暴露六个只读工具：`flows`、`status`、`devices`、`clients`、`plugins` 与 `diagnose`。`flows` 的 `action=list` 返回不含头部、正文与协议内容的轻量摘要，支持设备、Host、上游、方法、协议、状态、关键字与时间组合过滤；`action=get` 按 ID 返回头部、路由信息、正文样本、连接上下文（连接元数据、截至查询时已记录的阶段与同连接请求摘要）与 `protocol_content` 数组；`action=stats` 按同样的过滤条件返回跨页统计。`status`、`devices`、`clients`、`plugins` 返回服务概览、设备、客户端与插件信息，`diagnose` 按当前配置本地模拟连接路径，不访问网络。正文与协议内容只返回符合文本阈值且未压缩的 UTF-8 文本；压缩或二进制内容不返回 `text`，只返回 `encoding`、`sample_bytes`、`sample_truncated` 与 `text_truncated`（false）元数据。`get` 可用 `body_bytes` 调整请求、响应各自与协议内容合计的文本预算，完整契约见 [管理接口文档](docs/management-api.md)。

当 MCP 运行监听已与配置一致时，令牌轮换在 `apply_config` 成功后立即影响鉴权；停用 MCP 立即拒绝请求，但启用状态或监听地址变更需要重启 manager 才能重建/释放监听。启用 MCP 时不能清空令牌，须先停用并保存。`status.mcp` 返回运行时监听、最近错误与 `restart_required`，独立 Web 设置页同步展示。MCP 监听绑定失败只记录日志，不阻止抓包核心启动。独立 Web 设置页经已认证的 `/api/rpc`、LuCI 基础设置经 rpcd 的 `apply_basic` 读写配置，MCP 本身不提供管理写操作。

在支持 Streamable HTTP 的 AI 客户端中新增 MCP 服务器。URL 形状为 `http://<路由器 LAN IPv4>:<端口>/mcp`，端口取 `mcp.listen`；主机必须填 AI 所在机器可达的路由器 LAN IPv4（例如占位地址 `192.0.2.10`），不能填监听通配地址 `0.0.0.0`；只有 AI 与路由器同机时才用 `127.0.0.1`。服务关闭时独立 Web 与 MCP 都不存在，先在 LuCI“服务 → 抓包代理”页面或命令行手动启动服务。重启 manager 可在 LuCI 基础设置页概览的服务块确认“重启服务”，或执行 `/etc/init.d/capture-proxy restart`；重启会清空 Web 会话，已有证书二维码链接也会失效。

认证使用 `Authorization: Bearer <令牌>`。客户端若提供“Bearer 令牌”字段，只填原始令牌；若改用自定义请求头，才填完整的 `Authorization: Bearer <令牌>`，两种方式不要同时使用，也不要重复添加前缀。DSH 连接器（Connectors）中，在“插件”页的“连接器”标签添加 MCP 服务器（若未显示，先在“实验性插件”下启用“连接器”），连接方式选择 URL，认证选择“Bearer 令牌”并填原始令牌；只有认证选择“无”时才添加完整请求头。保存后用“测试连接”确认工具数为 6。具体地址、端口和令牌不要写入共享脚本或文档。

## TLS 插件数据边界

- AIA 补链在标准校验返回 `UnknownAuthorityError` 时触发（缺少中间证书或根不受信任）；AIA URL 只允许 HTTP(S)，解析结果必须全部为公网地址，逐跳重新解析并固定 IP，限制重定向次数、证书数量和响应大小；HTTPS AIA 取链校验证书链与主机名。`offline_bundle` 可配置本地中间证书包作为离线兜底。当前未访问真实公网 AIA 端点，测试使用本地服务与受控注入。
- eMudhra 安全基线默认对全部选中设备启用；命中封禁 SPKI 即拒绝，设备显式关闭前必须确认风险，域名级兼容需要 leaf SPKI pin 或显式 `unsafe`。
- 当前随包的 eMudhra 移除根列表不是 Microsoft 公告全部移除根的完整清单，只覆盖能核验 PEM 且位于 Mozilla/OpenWrt 信任路径中的根，也不含 AAA Certificate Services 交叉根；个别根按 Microsoft 移除公告整根封禁，可能比其他平台更严格。数据由随包 `data.json` 固定版本提供，运行时不会联网更新。
- 两个插件都只影响进入 MITM 的连接；原始直通流量不执行插件。AIA 只接受 PEM/DER 证书，`caIssuers` 返回 PKCS#7 `SignedData` 时拒绝补链并保留校验失败。

## 安全与隐私

- 默认不启动服务、不启用捕获、不配置设备；安装不会自动启用全局捕获或开机自启，设备重启后保持关闭。
- 管理 RPC 入口为：本机 Unix socket（目录 `0700`、socket `0600`，仅 root）、独立 Web 的已认证 `POST /api/rpc`（会话 Cookie + CSRF，HTTP 明文）与 rpcd/LuCI 的 `get_basic`/`apply_basic` 及服务状态/启停白名单；完整业务方法只经前两者。MCP 是单独启用的只读 HTTP 端点，不提供管理 RPC；默认只监听回环，局域网直连需显式修改并自行设置防火墙来源限制。
- Web 管理员密码只以 bcrypt 哈希保存在配置 `web` 中。配置与基础设置接口用 `password_set` 表示密码设置状态，不回显哈希或明文。启动时若没有哈希才生成随机密码，仅在本次启动日志打印一次，没有默认明文密码。Web 控制台为 HTTP 明文，默认监听所有接口，不得暴露到不可信网络；修改管理员用户名或密码会使所有 Web 会话失效。
- 上游密码与 MCP 令牌都只写不读；配置和 CA 私钥目录仅 root 可访问。二者均以明文保存在 `/etc/capture-proxy/config.json`（`0600`），依赖文件权限保护，备份时应按敏感文件处理。
- MCP 令牌缺失、错误或访问已关闭时统一 401；令牌可读取全部已捕获 flow 的头部、正文样本、连接元数据、阶段错误与同连接请求摘要，以及设备、DHCP/ARP 客户端、插件指标、服务概览与诊断结果，没有按设备/域名分权。MCP 无 TLS，Bearer 令牌在 HTTP 明文传输，只应在可信内网使用；泄漏后应立即轮换令牌，或停用 MCP 并按需清除令牌，`status.mcp` 提示是否需要重启释放监听。
- MCP 分析工具不原样回传内部错误：插件初始化失败使用固定公开原因并把原始错误写入服务日志，`status` 的 nft 错误字段只返回固定摘要，`clients` 读取错误不包含内部路径。
- flows 正文样本默认上限 64 KiB，同时按该数值提供独立的协议内容总数据预算；协议内容记录数受 `plugin.MaxCaptureRecords` 限制，WebSocket 双向各分得约一半数据与记录预算。样本、协议内容与保留期受配置校验约束，协议内容与正文样本处于同一隐私边界；请按隐私要求调整或清空。请求只记录策略命中且进入 MITM 的流量；连接级失败记录不包含请求正文，但会包含阶段错误、Host（若已解析）与连接元数据。成功策略外直通不写入连接记录；连接详情仅保留最近的阶段与同连接请求摘要，并受条数和序列化体积预算约束，计数与截断标记说明是否完整。
- 请求修改配置包含匹配与动作值，由 `get_config` 完整返回；规则可修改认证头、Cookie 与请求正文，也会把净修改的原始请求快照写入 Flow。启用前应按敏感数据评估配置访问、Flow 样本额度与保留期。规则只接受受控字段，禁止修改 `Host`（由专用 `host` 动作处理）、长度/传输/连接/编码等代理管理头；正文动作在压缩正文、Trailer、已知超过 1 MiB、类型不兼容、流式类型或字符集不支持时跳过并保持原样转发，显式正文条件在压缩或超过上限时跳过，校验错误不包含请求头或正文值。XML 仅作为文本类型参与替换，不提供结构化编辑；预览接口不访问网络、不改配置、不写 Flow。
- 不改变系统根证书库；客户端必须主动信任本插件 CA。CA 仅本地生成，私钥不通过 RPC/UI 返回；CA 根证书只在已认证的独立 Web 控制台或本机 Unix socket 取得，或通过登录后签发的短时下载链接经手机下载。下载链接仅返回 CA 根证书，到期、重新生成、退出登录、凭据变更或重启 manager 后失效，不提供无凭证的开放下载端点。
- eMudhra 默认拒绝是安全基线；关闭操作需要风险确认，概览页通过 `status.risks` 持续显示风险状态，配置应用和启动加载风险配置时记录 warning 日志。

## 已验证范围

独立 Web（含 Flows 抓包页）与 LuCI 基础设置的验证范围：

以下保留累计验证记录并区分证据来源：“当前轮（连接生命周期与阶段记录）”为本次验证；“此前（SSE 与按需请求解析）”“此前（CI、Go 升级与请求修改）”为前两轮功能验证；其后的“当前轮”指 Flows 抓包页界面与交互重构，“本轮”与“上一轮”指更早的 LuCI 基础设置轮次。以上历史记录仅作对照，不表示当前页面保留其中的提示文案或交互细节；未标注的为更早轮次验证。

- 当前轮（连接生命周期与阶段记录）最终：Go 1.27.5 下 `go mod verify`、`go mod tidy -diff`、默认与四个官方 tags 的 `go build ./...` 全部通过；受版本控制及未跟踪 Go 文件的 `gofmt -l` 无输出，`git diff --check` 通过。Linux 容器内四个官方 tags 的全仓 `go test -p 1 -count=1 ./...`、`go vet` 与 `go test -race -p 1 -count=1 ./...` 全部通过；`GO_TAGS="" sh scripts/test.sh` 在 Windows 下通过全仓测试、`go vet` 与 UI 检查。
- 当前轮最终：Windows 上直接执行四标签 `scripts/test.sh` 时，既有的 `TestLoadPluginCatalog_HidesBuildFailureDetails` 因 `slog` 转义 Windows 路径中的反斜杠而失败；同一测试与全仓四标签测试已在 Linux 容器通过。本机 `govulncheck` 由 Go 1.26 构建，无法分析 Go 1.27.5 源码，本轮未取得漏洞扫描结果。
- 当前轮最终：`node scripts/test-ui.mjs` 228 组检查全部通过，新增同一连接多请求合并为一行、阶段时间线按序号展示、无请求连接失败展示、活跃连接与截断提示，以及点击同连接请求切换、重绘和关闭回焦。Playwright 使用本机已安装 Chrome（`PLAYWRIGHT_CHANNEL=chrome`，未下载浏览器）与合成 RPC 宿主通过，新增连接生命周期与请求列表场景、桌面无横向溢出，并复跑原请求修改页与移动端场景。浏览器结果不代表真实 OpenWrt 或真实流量。
- 当前轮最终：新增 Go 测试覆盖连接元数据更新不覆盖既有阶段、阶段按序追加、请求摘要组装、按阶段自身保留期清理、连接元数据缺失时保留请求摘要、清空三桶、详情条数与序列化体积预算、摘要字段截断、同一 HTTP/1.1 连接多请求、HTTP/2 两请求共享连接、`connect` 失败、无请求连接失败、请求发起失败、响应失败、请求取消、分类错误与非法 Host 脱敏、请求写入重试不固化先前失败、成功空连接不生成连接级 Flow、无 ALPN 探测激活 HTTP/1.1 协议，以及 MCP 连接上下文透传。生命周期集成测试使用真实 bbolt `Store` 与本地源站，不包含真实 OpenWrt 或真实上游故障。
- 当前轮范围限制：未重建或安装 IPK，未在真实 OpenWrt、真实流量或真实长连接网络环境验证；无请求连接失败与各失败/取消分支由 Go 与 Node 测试覆盖，浏览器 E2E 仅覆盖带请求的连接生命周期展示。连接详情体积测试覆盖最大基础 Flow 与最大连接上下文组合，未覆盖与请求修改原始快照叠加的既有最大体积组合；清理与详情组装仍全表扫描，属未优化的性能债务。

- 此前（SSE 与按需请求解析）最终：Go 1.27.5（Linux 容器）下 `go mod verify`、`go mod tidy -diff`、默认与四个官方 tags 的 `go vet`、无 tags 与四个 tags 的全仓 `go test -p 1 -count=1 ./...`、四个 tags 的 `go test -race -p 1 -count=1 ./...` 以及默认与四个 tags 的 `go build ./...` 全部通过；受版本控制及未跟踪 Go 文件的 `gofmt -l` 无输出，`git diff --check` 通过。
- 此前（SSE 与按需请求解析）最终：`govulncheck v1.11.0`（以 Go 1.27.5 运行）对默认构建和四个官方 tags 构建均报告 `No vulnerabilities found`。
- 此前（SSE 与按需请求解析）最终：`node scripts/test-ui.mjs` 222 组检查全部通过；Playwright 使用本机已安装 Chrome（`PLAYWRIGHT_CHANNEL=chrome`，未下载浏览器）与合成 RPC 宿主复跑通过，覆盖现有请求修改与 Flows 页面回归。该轮后端优化未新增页面交互，浏览器结果不代表真实 OpenWrt 或真实流量。
- 此前（SSE 与按需请求解析）最终：新增 Go 测试覆盖 HTTP/1.1/HTTP/2 SSE 首事件先于上游完成到达、客户端断开取消源站、按 Content-Type 按需读取、JSON/表单缓存复用和预编译补丁。Linux 容器基准显示 JSON 合并核心旧实现约 962613 ns/op、6396 allocs/op，缓存并预编译补丁后约 359263 ns/op、2212 allocs/op；大正文跳过决策旧读取约 443550 ns/op、2236242 B/op，按 Content-Length 跳过约 4.328 ns/op、0 B/op。这些是本机微基准，不是真实网络吞吐或长连接压力测试。
- 此前（SSE 与按需请求解析）最终：`scripts/build-ipk.sh` 重建 `dist/luci-capture-proxy_0.1.0-r1_x86_64.ipk`，SHA-256 为 `74cd664b9a3608b9c560ffee4d8301805defcbf9326ecde38188d09f4a8d9b07`。`scripts/verify-ipk.sh` 在 Linux 容器中通过，覆盖 SHA-256、外层与数据归档、control 元数据与依赖、权限、版本、嵌入资源和脚本语法；该容器未能安装 `file`（`apt-get update` 卡住），验证时用通过 `readelf` 等价判断静态 ELF 的临时包装命令代替 `file`，因此“静态 x86-64 ELF”的判定依据是 `readelf` 而非 `file` 本体。
- 此前（SSE 与按需请求解析）范围限制：未在真实 OpenWrt、真实流量、真实长连接网络环境或 GitHub Actions 实际运行验证；GitHub Actions 工作流仅通过此前的本地 `actionlint` 与等价命令检查。

- 此前（CI、Go 升级与请求修改）最终：Go 1.27.5（Linux 容器）下 `go mod verify`、`go mod tidy -diff`、默认与四个官方 tags 的 `go vet`、默认与四个 tags 的全仓 `go test -p 1 -count=1 ./...`、四个 tags 的 `go test -race -p 1 -count=1 ./...` 以及默认与四个 tags 的 `go build ./...` 全部通过；受版本控制及未跟踪 Go 文件的 `gofmt -l` 无输出，`git diff --check` 通过。
- 此前最终：`govulncheck v1.11.0` 对默认构建和四个官方 tags 构建均报告 `No vulnerabilities found`；`go.mod` 与 `go.sum` 已升级到 Go 1.27.5 及修复后的 MCP/Go 依赖。
- 此前最终：`node scripts/test-ui.mjs` 的 222 组检查全部通过，包含请求修改页的编辑、排序、复制、启停、删除确认、未保存保护、只读预览差异，以及 Flows 改写摘要、规则结果与请求差异展示。`scripts/build-ipk.sh` 已重建 IPK，`scripts/verify-ipk.sh` 在安装 `file` 的 Linux 容器中验证通过，覆盖 SHA-256、外层与数据归档、control 元数据与依赖、文件权限、静态 x86-64 ELF、版本、关键嵌入资源和脚本语法。
- 此前最终：Playwright 使用本机已安装 Chrome（`PLAYWRIGHT_CHANNEL=chrome`，未下载 Playwright 浏览器）和仓库静态资源，在合成 RPC 宿主的桌面 1440×1000、移动 390×844 视口验证请求修改页、预览差异、Flows 改写详情与请求差异，未出现控制台错误、页面错误、失败请求、4xx/5xx 或页面横向溢出；截图见 `scripts/test-web-e2e.mjs` 的 `.work/e2e` 输出。另以 MCP `dev-browser` 对同一静态页面与合成宿主做了有头人工查看。这些浏览器验证不代表真实 OpenWrt、真实数据面流量、真实上游故障或 GitHub Actions 运行结果。
- 此前范围限制：GitHub Actions 工作流仅通过本地 `actionlint` 和等价命令验证，未提交或推送到 GitHub 实际运行；未在真实 OpenWrt 设备或 OpenWrt rootfs 中安装、启动该轮 IPK，也未发送真实网络流量。

- 当前轮：`node scripts/test-ui.mjs` 全部 216 组通过，覆盖 Flows 工作区结构与列定义（含对比勾选列与 7 个数据或操作列）、行点击与“详情”打开、勾选/按钮不误触、同一详情不重复请求、标签默认概览与方向键/Home/End 切换、复制请求头与正文样本并反馈、无样本不显示复制按钮、详情读取失败告警与重试、焦点在筛选输入框时 Esc 不关闭而空白焦点可关闭、详情读取在途时打开对比或清空确认不残留加载态、窄屏焦点移入与关闭后回滚/回焦（响应式样式由浏览器验收覆盖）、查询移除当前记录后自动关闭并清除行标记（自动刷新保留当前详情）、自动刷新新行高亮并保留草稿/滚动位置/当前详情、直接点击详情后自动刷新继续并恢复触发按钮焦点、矮视口回退静态样式检查；既有查询、排序、统计、瀑布图、常用筛选、对比、清空、导出与 LuCI 基础设置测试全部保持通过。
- 当前轮最终：Go 1.23（Linux 容器）下四个官方 tags 的全仓 `go test -p 1 -count=1 ./...`、`go vet` 与受版本控制 Go 文件的 `gofmt -l` 检查全部通过。
- 当前轮最终：重建 IPK 成功，打包脚本的权限与条目校验通过；逐字节核对安装树二进制内嵌的 12 个 Web 静态资源与源码一致（含修改后的 Flows 视图、脚本与样式），IPK 为 `dist/luci-capture-proxy_0.1.0-r1_x86_64.ipk`。
- 当前轮：在真实 manager、真实 bbolt flow store 与真实 Web 的集成测试环境中用有头 Chrome 验收新 Flows 界面；其中的 flows 由测试 harness 合成写入（含验证自动刷新时临时写入的新记录），**不是真实网络流量，也不是真实 OpenWrt 安装态验证**。桌面 1440×900 下页面总高 900、无横向溢出，记录表从约 427px 开始、行高 58px 并在表格内部滚动，长 Host/路径在单元格内单行截断；打开详情后右侧显示检查器，默认“概览”，标签键盘切换正常，点击关闭后焦点回到“详情”按钮。窄屏 390×844 下无横向溢出，打开详情后列表隐藏、检查器占满、滚动到顶部且焦点进入关闭按钮，按 Esc 关闭后滚动位置恢复。另验证了焦点在空白区域时 Esc 关闭、焦点在关键字输入框时 Esc 不关闭，以及详情打开且焦点离开记录区后自动刷新继续、保留当前详情、高亮合成新记录并保持表格滚动位置与筛选草稿。
- 当前轮：审查后的补修也在有头浏览器复核：直接点击“详情”后焦点留在触发按钮时自动刷新继续，合成新记录高亮、当前详情保留、`aria-current` 保留，重绘后焦点回到对应详情按钮；在运行时人为延迟 `get_flow`（**界面验证模拟，不是真实慢响应或故障**）制造详情读取在途，此时打开清空确认，详情到达后检查器正常显示四个标签且不残留加载态、确认框保持不变；844×390 矮视口下页面可滚动、表格高度约 242px、无横向溢出。详情在途时打开对比的分支由 Node 模拟测试覆盖。
- 当前轮：上述浏览器验收中，详情读取失败与重试由运行时临时替换 `get_flow` 调用人为注入模拟，**不是真实后端故障**；恢复调用后重试成功显示详情。复制按钮在自动化 Chrome 中可点击且可访问名称正确，但 `navigator.clipboard.writeText` 在权限授予后仍长期挂起、未观察到成功提示；该环境限制下的复制内容、成功反馈与回退路径由 Node 模拟测试覆盖。
- 当前轮：未验证真实 OpenWrt/实际流量下的 Flows 新界面；不表述为真实故障复现或实网流量结果。

- 本轮最终：Go 1.23（Linux 容器）下四个官方 tags 的全仓 `go test -p 1 -count=1 ./...`、`go vet` 与受版本控制 Go 文件的 `gofmt -l` 检查通过；此前还通过过 `go test -race -p 1`。
- 本轮最终：`node scripts/test-ui.mjs` 覆盖独立 Web 登录门禁、会话失效、模态框、七个业务页、自动刷新与暂停、跨标签页常用筛选、跨页统计、请求对比及弹窗乱序、证书扫码入口与回环/异常响应处理、MCP 教程地址推导与复制回退，以及菜单层级（仅在服务下注册抓包代理入口）、rpcd 和 ACL 白名单。LuCI 基础设置交互覆盖服务与 Web 概览及单块占满、单一配置面板与两个 fieldset、默认折叠约束、生效方式标签、ARIA 关联与字段警报、服务操作更新中占位与读取失败后的占位、保存期间服务状态色点与脚注保持、就地保存反馈与反馈聚焦、服务操作和刷新后的服务块焦点、无全局成功通知、显式启动/停止/重启与确认框、运行态常驻重启、重启异常恢复、残留实例和启停状态轮询、等待进入延时后跨截止时间仅发起一次 RPC、服务关闭时不读取配置、字段校验与只读及只读文案、未保存修改与离开提示、保存后立即生效和待重启反馈、Web 监听重启流程、版本冲突保留草稿与覆盖确认、冲突读取失败时的重试指引、刷新确认、保存/读取失败恢复、长文本换行、入口链接推导和重复操作阻止；另有 Go 空白语义对齐、服务状态接口契约、postinst 默认关闭与升级清理、MCP 六工具文档、diagnose 验证示例、DSH 六工具提示和文档同步断言，204 组全部通过。
- 本轮最终：有头浏览器在最终重建并强制重装的 IPK 上复验（OpenWrt 24.10.8 x86_64 容器）：停止态只显示概览服务块且不读取配置；启动服务后就绪并加载配置；保存 Web 监听后配置内反馈区获得焦点、显示待重启且服务块和反馈区都可进行重启，取消确认不改变监听；确认重启后重新读取配置并更新实际监听与 Web 入口；保存全局捕获修改立即生效、无待重启且不弹全局通知；确认停止后配置输入与 Web 入口移除，进程与监听无残留，再次启动回显持久化配置。桌面 1126×918 运行态初始页面总高 918，服务和配置及保存操作位于首屏；1440×900 下配置面板底部约在 561px 内结束；390×844 无横向溢出并自动单列。还用临时只读账号在最终 IPK 上验证只读说明、按钮与输入禁用、刷新可用，随后恢复测试容器账号。
- 本轮：版本冲突、非冲突保存失败、读取失败、服务启停/重启异常恢复与轮询跨截止时间分支由 Node 模拟测试覆盖，未在浏览器中人为注入这些故障；浏览器证据不表述为真实故障复现。
- 本轮最终：重建并强制重装 IPK；归档内与安装后的 `basic.js` 哈希与源码一致、权限 `0644`，二进制、init 和 rpcd 包装为可执行，安装后服务停止且无自启。
- 有头浏览器验证了独立 Web 登录、错误密码与限流、会话过期后重新登录、退出、七页导航、设备删除确认、键盘焦点、设置保存与窄屏布局；在通配监听的临时 manager 上经 LAN 地址验证了二维码弹窗、二维码内容解码、无 Cookie 证书下载、非安全上下文复制回退、关闭弹窗焦点恢复，以及 MCP 接入教程的地址、示例与窄屏布局。
- 上一轮早期构建：有头浏览器在 OpenWrt 24.10.8 x86_64 容器中实测 LuCI 基础设置完整流程：安装 IPK 后服务未运行且无 rc.d 自启，停止态只提供启动/刷新且不读取配置；点击“启动服务”后等待就绪并加载基础设置；无效监听保存被字段校验和摘要阻止；保存捕获与凭据后立即生效，旧独立 Web 会话失效且新凭据可登录；保存监听变更后显示待重启，确认重启后重新读取配置且待重启提示消失；刷新状态和确认停止均在页内完成，停止后 manager/guard、独立 Web 监听与 rc.d 无残留；再次启动后持久化的捕获、监听和用户名正确回显，并可再次修改保存。
- 上一轮最终：最终重建的 IPK 重装后再次用有头浏览器复验：健康运行态服务块只有一个常驻“重启服务”，重启确认框可取消且取消不触发操作，确认后等待并显示“服务已重启”并重新读取配置；随后确认停止，页面、`service_status`、进程、监听与 rc.d 均无残留。
- LuCI 菜单层级：本项目不再注册自建顶层菜单，只在既有 `admin/services` 下注册一个“抓包代理”视图入口（页面为基础设置，视图路径 `capture-proxy/basic`）。有头浏览器在新标签页中确认顶层菜单为 Status、System、Services、Network、Log out，Services（服务）下只有“抓包代理”，链接为 `/cgi-bin/luci/admin/services/capture-proxy`；旧标签页会复用 LuCI 会话菜单缓存，重新打开标签页后加载新菜单。
- 使用安装包和合成记录，在浏览器中验证了 LuCI 基础设置读取、重置密码、用新凭据登录独立 Web、跨页关键字查询、组合过滤、页内排序、P95、瀑布图、JSON 原文切换及长详情键盘滚动。LuCI 采用原版 Bootstrap 主题；测试容器只为缺失的系统板卡信息提供了模拟 `system.board` 响应，基础设置经真实 rpcd、ubus 和 manager 读写。
- 在合成会话上验证了 Flows 两条请求对比：实际勾选两条后弹窗展示状态、请求头与 JSON 正文的增删差异，相同的响应头折叠，勾选第三条被拦截，查询会清空选择；360px 视口下页面不横溢且表格可内部滚动。
- 在 OpenWrt 24.10.0 x86_64 rootfs 中用 opkg 安装 IPK，确认仅安装 LuCI 基础设置页，菜单只在“服务”下注册“抓包代理”单一入口、不产生自定义顶层菜单；安装后服务未启用且未运行，没有 manager 进程、manager socket 或 rc.d 自启链接；强制重装模拟升级时，已有自启链接被清除且服务保持停止。rpcd/ubus 仅注册 `get_basic`、`apply_basic` 以及 `service_status`、`service_start`、`service_stop`，其它方法被拒绝；临时移走 Go 二进制时 `service_status` 仍返回未运行。用首次启动日志中的随机密码登录，验证静态资源与响应头、匿名访问限制、会话和 CSRF 校验，并经已认证 Web `/api/rpc` 调用 `flow_stats` 确认统计字段返回。经 `apply_basic` 重置密码后，旧会话和旧密码失效，新密码可登录，注销后会话失效。
- 此前针对 rpcd exec 插件执行时限与实例状态契约：`service_stop` 只在后台安排 init 停止并立即返回 `stopping`；`service_status` 直接查询 procd 实例，避免停止流程持有 init 的 procd 锁时阻塞状态轮询，`active` 按 manager/guard 实例条目是否存在计算，等待 procd 重启的 `running=false` 实例不会误判为已停稳，查询前先校验 JSON；`service_start` 在仍有实例但 manager 未运行时后台清理并返回 `pending`。在 OpenWrt rootfs 中注入 35 秒停止延时后，`service_stop` RPC 在 0 秒返回，`service_status` 在停止期间持续可读，约 35 秒时 `running=false`、约 36 秒时 `active=false` 且无残留 capture-proxy 进程；当时页面的启停交互也已用有头浏览器验证。另在 rootfs 中杀死 manager 后，procd 等待自动重启的窗口内 `service_status` 返回 `running=false, active=true`，`service_start` 返回 `pending` 并最终恢复 manager 与 guard；同时杀死 manager 与 guard 后同样得到 `active=true`，`service_stop` 返回 `stopping`，约 15 秒后 `active=false`，再等待超过 procd 重启间隔仍无 capture-proxy 进程与监听。
- 上一轮最终：基础设置页使用覆盖 init 停止与 procd 强制终止预算的固定截止时间等待，过期后不再发起下一次轮询，单次在途 RPC 仍受 LuCI 超时约束；未重复注入 35 秒延时实验。停止确认、失败恢复与截止时间由 Node 测试覆盖；有头浏览器在该轮早期构建覆盖了正常启停与启动失败恢复，在最终重建后复验了正常启动、重启与停止。
- 同一 rootfs 中启用捕获并配置设备，验证 manager 启动、四个官方 tag、LAN 网段排除、网关诊断、MAC 规范化、真实 nft 表及 `route_localnet` 的设置和还原、正常停止与 SIGKILL 后 guard 清理。
- IPK 解包检查：control 字段、control scripts、数据归档条目和权限正确；二进制、init、rpcd 包装为可执行，数据与视图为 `0644`。
- 上一轮最终：重建 IPK 并确认归档内 LuCI 基础设置视图与源码一致且权限正确，页面包含显式启停、重启、保存反馈与版本冲突处理，通过 `service_start`/`service_stop` 控制服务；rpcd 包装与 ACL 包含服务状态/启停方法，二进制、init 与 rpcd 包装在归档中为可执行权限。此前已确认嵌入二进制的 Web 资源包含证书二维码路由与扫码入口、MCP 六工具接入教程及设置页说明。

代理与分析功能的测试覆盖及既有联调记录：

- proxy 测试使用真实本地 TCP/TLS/HTTP/1.1/HTTP/2/WebSocket 服务、本地假 CONNECT/SOCKS5 代理、本地假 DNS 与可控 TLS 校验器，覆盖直通、MITM、fake 映射、上游/回退、AIA 安全、h2、并发与 flow。
- 协议内容插件测试覆盖 SSE 事件边界、空 `id` 重置、压缩响应跳过、数据/记录上限，WebSocket 7/16/64 位长度、掩码、分片、控制帧、关闭原因、压缩标记与非法帧停止，以及代理侧 HTTP/1.1、HTTP/2 SSE 与真实 WebSocket 隧道接入、宿主全局预算和插件 panic 隔离；MCP 覆盖协议内容文本/二进制视图与共享文本预算，独立 Web 覆盖协议内容详情、错误降级与协议插件目录。
- 在 OpenWrt 24.10 rootfs 中运行真实 nft 集成测试（含捕获设备、lease 设备、QUIC 拒绝、其他表隔离和幂等清理），全部通过。
- Node `@modelcontextprotocol/sdk` 1.32.1 真实客户端在 MCP 接入轮连接安装态 manager：Bearer 初始化成功；`tools/list` 返回 `flows`、`status`、`devices`、`clients`、`plugins`、`diagnose` 六个工具且全部标注只读、幂等；`status` 未返回 Web/MCP/CA/令牌/密码字段；`clients` 返回容器 ARP 客户端，`plugins` 返回普通与协议插件；`flows list`/`stats` 与 `diagnose` 正常响应，`flows stats` 携带 `offset` 返回工具错误。错误令牌 401 与 GET 405 由 MCP 测试覆盖。
- 额外边界测试覆盖最大允许配置下的 `get_flow` 与 100 条最大文本 `list_flows` 响应体积、运行期接口变化后的排除项刷新与失败保留、跨类型端口复用，以及页面刷新失败时的冲突重载。

未验证或验证范围有限：

- 安装态 `flow_stats` 与 MCP `flows stats` 的真实运行验证针对空 flow 存储；MCP 的 `clients` 有容器 ARP 数据，但无已配置设备，`diagnose` 返回“设备未配置”。非空 flow 聚合、设备与诊断分支另用 Go 测试和本地 manager 的合成会话验证，未在路由器硬件上测量大库扫描开销。
- 未在真实 OpenWrt 24.10 路由器/虚拟机上进行带真实终端的透明捕获端到端测试；真实内核 nft 规则和 manager/guard 已在 OpenWrt rootfs 环境验证，但 MAC 级流量、DHCP/DNS 客户端和浏览器行为未做硬件/VM 联调。
- 未在真实内网 AI 客户端/真实模型上验证从提问到 `status`、`devices`、`flows`、`diagnose` 等六工具的完整分析路径；已用 Node SDK 客户端、安装态真实 MCP 和 Go 集成测试验证协议、工具、鉴权与真实 manager 调用。
- 未在真实路由器的 LAN 防火墙下验证 MCP 的局域网访问来源限制，也未做 TLS、公网暴露或多客户端并发压力测试；MCP 默认仅回环，改为 LAN 或通配监听后需自行限制来源。
- 未提供 OpenWrt SDK/feed 的 package Makefile，也未在 OpenWrt SDK 中构建；当前交付物通过 `scripts/build-ipk.sh` 生成标准 IPK。
- 未访问真实公网 AIA 端点；AIA 路径使用本地服务与可控注入，设备端仍需验证其实际出口网络。
- 未做长时间 soak、吞吐/内存基准和浏览器大响应压力测试。
- 设置页不暴露叶子证书参数，根/叶子有效期和缓存规模使用内置常量；CA 仅支持本地生成与根证书下载，不支持在线轮换。
- 原始直通使用用户态缓冲拷贝，未实现零拷贝/`splice`；h2 stream 随客户端取消或连接关闭结束，不设置总响应超时。

## 仓库结构

```text
cmd/capture-proxy/         CLI 入口与进程装配
internal/                  配置、DNS、CA、TLS、插件、代理、上游、flow、nft、guard、manager、RPC、MCP、独立 Web
root/                      init、rpcd、ACL、menu、LuCI 基础设置视图、插件数据
packaging/                 IPK control scripts
scripts/build-ipk.sh       静态 Linux 二进制与 IPK 构建
scripts/verify-ipk.sh      IPK 元数据、权限、二进制与嵌入资源验证
scripts/test.sh            默认 build tag 的 Go/vet 与 UI 测试入口
scripts/test-ui.mjs        UI 静态与模拟测试
scripts/test-web-e2e.mjs   Playwright 真实 Chromium 与合成宿主回归
docs/                      设计文档、请求修改、管理 API 与接入教程
.github/workflows/ci.yml   GitHub Actions 持续集成
```

## 许可证

仓库当前未包含 `LICENSE` 文件，尚未声明开源许可证。IPK control 中的 `License: Proprietary` 只是未声明许可时的占位元数据；正式发布前由维护者确认并同步许可证、control 与 README。
