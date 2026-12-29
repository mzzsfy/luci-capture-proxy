# 管理接口

管理 RPC 通过本机 Unix 套接字；MCP 是独立的可选只读 HTTP 端点，配置、运行时状态与事务语义见代码：

- `internal/manager/rpc.go`：协议、方法与 HTTP 状态映射。
- `internal/manager/status.go`：`status` 响应结构。
- `internal/manager/apply.go`：配置应用事务与错误码。
- `internal/manager/diagnose.go`：诊断输入与输出。
- `internal/manager/mcp.go`：MCP 启动、访问快照与运行状态。
- `internal/mcp/server.go`、`internal/mcp/tool.go`：MCP HTTP 鉴权、协议与 `flows` 工具。
- `internal/config/types.go`：完整配置结构。

## 1. 传输与包装

- 套接字默认 `/var/run/capture-proxy/manager.sock`，目录权限 `0700`，套接字权限 `0600`。
- 请求为 `POST /rpc`，`Content-Type: application/json`，请求体上限 `8 MiB`。
- 外层请求：

```json
{
  "method": "apply_config",
  "params": {}
}
```

- 成功响应始终为：

```json
{"result": {}}
```

- 失败响应为：

```json
{"error": {"code": "revision_conflict", "message": "...", "details": {}}}
```

HTTP 状态码用于粗粒度区分，调用方应以 `error.code` 为准。映射关系：

| code | HTTP |
|---|---|
| `bad_request`、`invalid_config`、`method_not_found` | 400 |
| `not_found` | 404 |
| `revision_conflict`、`risk_acknowledgement_required` | 409 |
| `not_ready` | 503 |
| `upstream_test_failed` | 502 |
| `apply_failed`、`internal_error` | 500 |

配置写入会校验已知字段，未知字段被拒绝。`get_config` 返回完整配置；`apply_config` 必须提交完整配置，不支持局部补丁。

## 2. 方法

### `status`

无参数。返回 `Status`：

- 版本、修订号、全局捕获开关、构建 tag、监听地址、LAN 接口。
- CA 指纹与证书时间。
- nft 是否已应用、规则统计、最近错误、QUIC 拒绝计数。
- 监听器数量、fake 映射条数（`mapping_count`）与存在租约的设备数（`lease_count`）；设备项内的 `lease_count` 是该设备租约条数。
- 设备运行时列表、插件可用性与命中/失败计数。
- 协议内容插件目录 `protocol_plugins`：`id`、名称、版本、来源、描述、`build_tag` 与 `available`；未编译项带 `reason`。该目录只反映构建可用性，协议内容插件没有设备级启停或配置，编入后自动用于命中策略的流量。
- 风险列表：`emudhra_disabled`、`unsafe_compat`。
- 计数器快照、连接数、上次配置应用结果。
- MCP 运行状态 `mcp`：`running`、实际监听 `listen`、最近一次启动/服务错误 `last_error`、配置与运行是否需要重启 `restart_required`。`last_error` 在配置修改后仍保留，成功启动后清空。令牌轮换不触发重启提示；配置启用状态或监听地址变化可能触发。

### `get_config`

无参数。返回：

```json
{"revision": 1, "config": {}}
```

`config` 是脱敏副本。上游 `password` 字段不返回（`omitempty`，按空处理）；`password_set=true` 表示服务端仍保存着旧密码。MCP 的 `token` 同样不返回；`token_set=true` 表示服务端仍保存着旧令牌。eMudhra 的 leaf SPKI `pin_sha256` 是公开校验值，不脱敏并随配置返回。插件数据是只读文件，不在此处返回。

### `apply_config`

参数：

```json
{
  "expected_revision": 1,
  "config": {},
  "risk_acknowledged": false
}
```

行为：

1. `expected_revision` 必须等于当前版本，否则 `revision_conflict`，`details.current_revision` 给出当前值。
2. 归一化、回填密码、分配新增设备槽位并编译配置。
3. 若本次关闭了设备的 eMudhra 默认安全基线，且未确认风险，返回 `risk_acknowledgement_required`，`details.devices` 列出涉及设备。
4. 绑定新增监听器、扩展 LAN sysctl、保存候选配置、开启 fake 映射事务、生成并应用 nft。
5. 任一步失败则回滚映射、配置文件、sysctl 与新增监听器，并保留旧运行时；回滚错误会包装在错误响应的 `message` 中，`details` 仅用于 `revision_conflict` 与 `risk_acknowledgement_required`。

成功返回：

```json
{"revision": 2, "config": {}}
```

错误 `details` 可能包含包装后的回滚错误。密码提交规则：

- 保留旧密码：保持 `password` 为空且 `password_set=true`。
- 设置新密码：提交非空 `password`。
- 清除密码：`password` 为空且 `password_set=false`。
- 给不存在的旧上游，或给旧配置中本来没有密码的上游声明 `password_set=true`，会被拒绝。

MCP 令牌提交规则：

- 保留旧令牌：`token` 为空且 `token_set=true`。
- 设置新令牌：提交非空 `token`；至少 `config.MinMCPTokenBytes` 个 RFC 6750 b64token 字符。
- 清除令牌：`token` 为空且 `token_set=false`；启用 MCP 时无令牌会被拒绝。
- 令牌轮换和关闭 MCP 在应用成功后立即影响鉴权；启用状态或监听地址变化需要重启 manager 才改变监听。运行中的旧监听会在重启前拒绝访问，`status.mcp.restart_required` 表示是否仍有差异。
- 一旦关闭或修改监听地址，即使重启前把配置改回原值，旧监听也继续拒绝访问，避免配置与运行状态不一致。

### `list_flows`

参数对应 `flow.Query`，所有字段可省略：

```json
{
  "device_mac": "aa:bb:cc:dd:ee:01",
  "host": "example.com",
  "upstream": "direct",
  "since": "2026-01-01T00:00:00Z",
  "until": "2026-01-02T00:00:00Z",
  "offset": 0,
  "limit": 100
}
```

- `since` 包含，`until` 不包含，时间格式为 RFC 3339。
- `limit` 省略或非正时使用默认值 100，上限 100。
- `device_mac` 与 `host` 精确匹配并忽略大小写；`upstream` 精确匹配。

返回：

```json
{"flows": []}
```

`flows` 的每个元素是轻量列表视图，只包含：

`id`、`device_mac`、`protocol`、`host_source`、`host`、`method`、`path`、`status`、`duration_ms`、`request_bytes`、`response_bytes`、`upstream`、`started_at`、`completed_at`、`error`。

列表不包含 `request_headers`、`response_headers`、`request_body_sample`、`response_body_sample`、`protocol_content`、`protocol_content_truncated` 与 `route_id`，并对 `host`、`method`、`path`、`upstream`、`error` 等摘要文本按列表上限截断，避免大字段进入列表；需要完整文本、头部、正文样本或路由时用 `get_flow` 按 ID 读取，协议内容用 `get_flow_content` 读取。

### `get_flow`

参数：

```json
{"id": "f-..."}
```

按 Flow ID 返回完整 flow：

```json
{"flow": {}}
```

- `id` 为空或只含空白字符时返回 `bad_request`（HTTP 400）。
- Flow 不存在时返回 `not_found`（HTTP 404）；不对 ID 格式做额外限制。
- `flow` 包含列表视图字段，以及 `route_id`、`request_headers`、`response_headers`、`request_body_sample`、`response_body_sample` 与可选的 `protocol_content_truncated`。`request_body_sample`、`response_body_sample` 是字节数组的 JSON base64 编码。为控制单条响应体积，`get_flow` 不返回 `protocol_content` 数组。
- `error` 在写入 flow 存储时按错误摘要上限截断；其他字段保持完整值。
- 完整详情包含头部与样本，其规模受 `proxy.sni_read_limit` 与 `flows.body_sample_max` 的配置校验上限约束；`proxy.sni_read_limit` 同时限制 MITM 上游响应头。上限值见 [设计文档的配置表](capture-plugin-design.md)，默认及最大允许配置下完整详情保持在 ubus 单条消息上限内。
- 列表分页或过期清理删除记录后，同一 ID 也可能返回 `not_found`。

### `get_flow_content`

参数：

```json
{"id": "f-..."}
```

按 Flow ID 返回协议内容插件记录的只读内容：

```json
{
  "protocol_content": [],
  "protocol_content_truncated": false
}
```

- `get_flow_content` 与 `get_flow` 使用相同的 ID 校验和 `not_found` 语义。没有协议内容时 `protocol_content` 仍为数组。
- 每条记录的字段：

```json
{
  "plugin": "protocol_sse",
  "direction": "server_to_client",
  "kind": "event",
  "text": true,
  "attributes": {"event": "message", "id": "7"},
  "data": "aGVsbG8=",
  "data_bytes": 5,
  "truncated": false
}
```

- `plugin` 为编译进二进制的协议内容插件 ID；`direction` 为 `client_to_server` 或 `server_to_client`；`kind` 由插件定义（官方插件使用 `event`、`text`、`binary`、`close`）。
- `text` 表示插件是否把内容标记为文本；`data` 是已保留字节的 JSON base64 编码；`data_bytes` 是插件报告的原始数据字节数；`truncated` 表示该记录的数据或元数据因插件、宿主预算或上限被截断。
- `text`、`attributes`、`data` 与 `truncated` 在零值或空值时可能省略；读取方按 `false`、空属性、空数据与未截断处理。
- `protocol_content_truncated` 表示该 flow 的协议内容整体因数据预算、方向额度、元数据上限、记录上限或插件执行失败而未完整记录。
- 协议内容的每条记录与 `protocol_content_truncated` 都算入 flow 的隐私与体积边界；管理面读取不改变捕获数据。
- 协议内容使用 `flows.body_sample_max` 作为每个 flow 的总数据预算；WebSocket 双向大致平分数据与记录额度。`get_flow_content` 与 `get_flow` 分开返回，避免最大允许配置下的单个详情响应越过 ubus 单条消息上限。

### `clear_flows`

无参数。成功返回 `{"cleared": true}`。

### `ca_cert`

无参数。成功返回：

```json
{"pem": "-----BEGIN CERTIFICATE-----...", "fingerprint_sha256": "..."}
```

只返回根证书公钥材料；私钥永不通过 RPC 返回。

### `diagnose`

参数：

```json
{
  "device_mac": "aa:bb:cc:dd:ee:01",
  "destination_ip": "93.184.216.34",
  "port": 443,
  "sni": "example.com",
  "host": "example.com",
  "method": "GET",
  "alpn": ["h2", "http/1.1"],
  "ech": false
}
```

`diagnose` 只模拟当前配置，不访问网络、不改变映射。输出：

- `path`：`close`、`raw`、`mitm_tls`、`mitm_http`、`dns`、`not_captured`。
- `reason`、`protocol`、`host`、`host_source`、策略命中、捕获开关、ECH。
- fake 映射是否存在、租约到期时间。
- 设备启用的插件与预计应用插件。
- 上游路由选择。

对进入 MITM 的连接，最终上游路由以解密后的请求 authority 为准；初始 `route` 字段是按当前可用于分类的 host（SNI、映射或 IP）计算的预判。IPv6 目的地址当前固定返回 `not_captured`。

捕获路径的判断使用与 nft 相同的有效排除集合：LAN 接口 IPv4 子网、本机全部 IPv4 地址与 `network.exclude_cidrs`；目的地址命中时返回 `not_captured`。DNS 端口 53 不受该排除影响，仍按 DNS 路径判断。

### `test_upstream`

参数：

```json
{"upstream_id": "local", "target_host": "example.com", "target_port": 80}
```

经指定上游建立到目标的隧道后立即关闭，不发送应用数据。返回上游名称、方案、目标与耗时（毫秒）；失败返回 `upstream_test_failed`，未知上游返回 `not_found`。

### `list_clients`

无参数。合并 `/tmp/dhcp.leases` 与 `/proc/net/arp`，返回：

```json
{"clients": [{"mac": "...", "ip": "...", "hostname": "...", "sources": ["lease"], "configured": false}]}
```

`sources` 的取值为 `lease`（DHCP 租约）与 `arp`（ARP 邻居），同时命中时为排序后的两项。任一来源不存在视为空；其他读取错误返回 `internal_error`。

## 3. MCP 只读端点

MCP 不改变上面的 RPC 方法，也不通过 Unix socket；它是可选的、独立的只读 HTTP 端点。配置位于顶层 `mcp`：

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | `false` | 是否在 manager 启动时创建监听 |
| `listen` | 回环 IPv4 `host:port` | 仅 IPv4；直连内网时显式改为路由器 LAN IP 或通配地址 |
| `token` | 空 | 仅写入；启用时必填，至少 `config.MinMCPTokenBytes` 字节，字符集对齐 RFC 6750 b64token |
| `token_set` | `false` | 脱敏输出标记，不持久化到运行配置 |

监听地址和启用状态在 manager 启动时应用；绑定失败只记录日志，不影响抓包核心，`status.mcp` 报告错误。即使配置已关闭、改为其他地址或在重启前改回原值，旧监听在重启前仍可能保持已绑定状态；一旦配置关闭 MCP 或修改监听地址，端点会锁存重启需求并拒绝所有请求。

### 3.1 传输与认证

- 仅 `POST /mcp`；Streamable HTTP，无状态，JSON 响应，不提供 GET SSE。其他方法返回 `405` 并带 `Allow: POST`；其他路径返回 `404`；已鉴权后非 JSON 媒体类型返回 `415`。
- 客户端 POST 必须带 `Accept: application/json, text/event-stream`（`*/*` 也可）；官方 SDK 自动设置。缺少该头由 Streamable HTTP 处理返回 `400`；不支持的 `MCP-Protocol-Version` 或无法解析的 JSON-RPC 报文也返回 `400`。
- 请求必须有 `Authorization: Bearer <mcp.token>`。未带、错误、已关闭或配置监听与运行监听不一致时统一返回 `401`，并带 `WWW-Authenticate: Bearer`。鉴权使用常量时间比较；不记录 Authorization 或令牌。
- 请求体上限与 HTTP 超时由 `internal/mcp` 固定常量和 HTTP server 约束；端点不提供 CORS，不主动修改防火墙。
- 服务端只暴露一个只读工具 `flows`，不提供 resources、prompts 或写工具。工具注解为只读、幂等。

### 3.2 `flows` 工具

输入 schema：

| 字段 | 类型 | 适用 | 说明 |
| --- | --- | --- | --- |
| `action` | string | list/get | 必填，只能是 `list` 或 `get` |
| `id` | string | get | flow ID |
| `device_mac`、`host`、`upstream` | string | list | 与管理面 `list_flows` 同语义、同归一化 |
| `since`、`until` | string | list | RFC 3339；左闭右开 |
| `offset` | integer | list | 默认 0 |
| `limit` | integer | list | 省略时使用 `internal/mcp` 的默认页，小于管理面 `list_flows` 的默认页；显式值必须为正，上限和归一化沿用管理面 |
| `body_bytes` | integer | get | 请求与响应各侧返回的文本预算，同时也是全部协议内容记录合计的文本预算；省略时使用 `internal/mcp` 的默认预算；显式值必须为正 |

`list` 调用 `Manager.ListFlows`，返回 `{"flows": [...]}`；元素为不含头部、正文、协议内容与 `route_id` 的摘要。没有 `next_offset`；调用方用 `offset + len(flows)` 继续。`get` 调用 `Manager.GetFlow`，返回 `{"flow": {...}}`，包含头部、路由、正文样本与 `protocol_content` 数组。

正文样本不再是管理面 `get_flow` 的 base64 字节数组，而是：

```json
{
  "encoding": "text",
  "text": "sample prefix",
  "sample_bytes": 11,
  "sample_truncated": false,
  "text_truncated": true
}
```

- `encoding` 为 `text`、`binary` 或 `empty`。
- 先按完整存储样本判定：仅当没有非 identity 的 `Content-Encoding`、样本可解释为 UTF-8 且控制字符符合文本阈值时返回 `text`；存储样本因采样上限被截断且尾部只缺一个不完整 UTF-8 编码时，允许去掉该尾部后判定，未截断样本中的非法 UTF-8 视为二进制。判定后再按 `body_bytes` 截断，尾部被切断的不完整 UTF-8 字符会被裁掉。
- 压缩正文与二进制正文不返回 `text`，报告 `encoding`、`sample_bytes`、`sample_truncated` 与 `text_truncated`（false）；不返回 base64。
- `sample_bytes` 是存储样本的字节数；`sample_truncated=true` 表示 flow 的 `request_bytes`/`response_bytes` 大于存储样本，样本不是完整正文。
- `text_truncated=true` 表示返回文本短于存储样本，可用更大的 `body_bytes` 重试（上限仍为存储样本）。
- 工具参数、flow 不存在等返回 MCP 工具错误（`isError=true`）；schema 校验失败由 MCP 协议错误返回。

协议内容在 MCP `get` 中始终返回 `protocol_content` 数组。其元素为：

```json
{
  "plugin": "protocol_ws",
  "direction": "client_to_server",
  "kind": "close",
  "attributes": {"code": "1000"},
  "data_bytes": 3,
  "truncated": false,
  "data": {
    "encoding": "text",
    "text": "bye",
    "sample_bytes": 3,
    "sample_truncated": false,
    "text_truncated": false
  }
}
```

- `data` 沿用正文样本视图；插件把记录标记为文本时，仍按存储样本的 UTF-8 与控制字符阈值判定 `text` 或 `binary`；标记为非文本、压缩或二进制内容时不返回内容。MCP 不返回协议内容的 base64。
- `data_bytes` 是插件报告的原始消息数据字节数；`truncated` 表示该记录在存储时被截断；flow 级 `protocol_content_truncated` 表示存在数据、方向、元数据、记录上限或插件失败造成的省略。
- 协议内容的全部记录共享 `body_bytes` 的文本预算，按记录顺序分配；请求、响应与协议内容三部分互不占用对方预算。二进制或空内容不消耗文本预算。
- `protocol_content` 为空时返回 `[]`，不省略该字段。

### 3.3 安全边界

一个 MCP 令牌即可读取当前保留期内所有已捕获 flow 的头部与正文样本，包括可能的 Cookie、Authorization 与业务数据；没有按设备、域名或调用者的细粒度授权。端点不提供 TLS，Bearer 令牌与返回内容均为明文 HTTP。默认回环监听不暴露到 LAN；改为 LAN 地址或通配地址后，必须用防火墙只允许可信内网来源。令牌只写不回显，轮换、清除与关闭立即生效；若需要完整释放旧监听，按 `restart_required` 重启 manager。令牌与上游密码一样以明文保存在权限受控的配置文件中。

## 4. 命令行与 rpcd

CLI：

```sh
capture-proxy rpc status
capture-proxy rpc get_config
capture-proxy rpc --stdin apply_config < apply.json
capture-proxy rpc --socket /var/run/capture-proxy/manager.sock list_flows
capture-proxy rpc get_flow '{"id":"f-..."}'
capture-proxy rpc get_flow_content '{"id":"f-..."}'
```

- 方法名必填；参数可为 JSON 字符串或通过 `--stdin` 提供。
- 只要收到管理接口的 JSON 响应，应用层错误也以退出码 0 输出，便于 rpcd/LuCI 读取 `error`。
- 传输失败、参数解析失败或非 JSON 响应返回非 0。

rpcd 包装脚本 `/usr/libexec/rpcd/luci-capture-proxy`：

- `list` 输出方法及参数名。
- `call <method>` 原样转发标准输入和标准输出，不做 JSON 解析。
- rpcd 对象名为 `luci-capture-proxy`，ACL 位于 `/usr/share/rpcd/acl.d/luci-capture-proxy.json`。

## 5. 安全边界

- 管理 RPC 仅 root 通过本机 Unix 套接字访问；LuCI 侧由 rpcd ACL 控制读写方法；MCP 是单独启用的只读 HTTP 端点，认证为 `mcp.token`。
- 不记录上游密码；配置日志和错误尽量不包含敏感值。
- MCP 令牌不记录、不回显；错误日志不包含 Authorization 或令牌。MCP 不把请求内容写入日志，但持有令牌即可读取已捕获的头部与样本正文。
- MCP 令牌与上游密码均以明文保存于 `/etc/capture-proxy/config.json`（仅 root 可读）；备份和导出时按敏感文件处理。
- 正文采样与协议内容只存在于本机 FLOW 存储，大小受配置限制。
- CA 私钥文件权限 `0600`，目录 `0700`，不进入 RPC 响应。
