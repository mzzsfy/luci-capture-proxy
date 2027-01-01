# 管理接口

管理入口包括本机 Unix 套接字（完整管理 RPC）、manager 托管的独立 Web 控制台经已认证的 `POST /api/rpc`（会话 Cookie + `X-CSRF-Token`，完整管理 RPC），以及 rpcd/LuCI 的基础设置与服务启停（基础设置 RPC 仅 `get_basic` 与 `apply_basic`；服务状态直接查询 procd；正常启动同步调用 init start，停止与残留清理异步调用 init）。MCP 是独立的可选只读 HTTP 端点。配置、运行时状态与事务语义见代码：

- `internal/manager/rpc.go`：协议、方法分发与 HTTP 状态映射。
- `internal/manager/basic.go`：基础设置 `get_basic` / `apply_basic`。
- `internal/manager/web.go`：独立 Web 监听生命周期、凭据同步与运行状态。
- `internal/web/`：独立 Web 路由、认证会话、登录限流、CSRF 与安全响应头；`assets/` 为内嵌静态资源。
- `internal/config/web.go`、`internal/config/secrets.go`：Web 凭据校验、密码哈希与脱敏。
- `internal/manager/status.go`：`status` 响应结构。
- `internal/manager/apply.go`：配置应用事务与错误码。
- `internal/manager/diagnose.go`：诊断输入与输出。
- `internal/manager/mcp.go`：MCP 启动、访问快照与运行状态。
- `internal/mcp/server.go`、`internal/mcp/tool.go`、`internal/mcp/analysis.go`：MCP HTTP 鉴权、协议、`flows` 与分析工具。
- `internal/config/types.go`：完整配置结构。

## 1. 传输与包装

- 本机 Unix 套接字默认 `/var/run/capture-proxy/manager.sock`，目录权限 `0700`，套接字权限 `0600`。仅此入口使用 `POST /rpc`，请求按 `Content-Type: application/json` 发送。
- 独立 Web 控制台使用 manager 内置 HTTP 服务；其认证后的 `POST /api/rpc` 复用同一 `{method, params}` 包装与完整方法集，要求会话 Cookie 与 `X-CSRF-Token`，请求同样为 `application/json`，详见第 3 节。
- rpcd 包装与 LuCI ACL 只接受 `get_basic`、`apply_basic`、`service_status`、`service_start`、`service_stop`；其它方法在 rpcd 包装脚本层即以 `method_not_found` 拒绝。前两个是 manager RPC；后三个由包装脚本处理：`service_status` 直接查询 procd 实例且不启动 Go；没有实例时 `service_start` 同步调用 init `start`，仅残留实例时后台清理后再启动并返回 `pending`；`service_stop` 在后台调用 init 停止并立即返回 `stopping`。启停不在插件进程内等待完整清理，调用方轮询状态，避免受 rpcd exec 插件的执行时限影响。完整管理方法集仍通过 Unix socket 与已认证的 `/api/rpc` 提供。
- Unix socket 与独立 Web 的 RPC 请求体上限均为 `8 MiB`。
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

独立 Web 的认证、CSRF 与登录限流错误由 Web 层返回独立错误包与状态码，不经过上表；进入 `/api/rpc` 的业务方法后仍使用上表映射，详见第 3 节。

配置写入会校验已知字段，未知字段被拒绝。`get_config` 返回完整配置；`apply_config` 必须提交完整配置，不支持局部补丁。

## 2. 方法

### `status`

无参数。返回 `Status`：

- 版本、修订号、全局捕获开关、构建 tag、监听地址、LAN 接口。
- CA 指纹与证书时间。
- nft 是否已应用、规则统计、最近错误、QUIC 拒绝计数。
- 监听器数量、fake 映射条数（`mapping_count`）与存在租约的设备数（`lease_count`）；设备项内的 `lease_count` 是该设备租约条数。
- 设备运行时列表、插件可用性与命中/失败计数。
- 协议内容插件目录 `protocol_plugins`：`id`、名称、版本、来源、描述、`build_tag` 与 `available`；未编译项带 `reason`。该目录只反映构建可用性，协议内容插件没有设备级启停或配置，编入后自动用于命中策略的流量。普通插件初始化失败时 `reason` 为固定公开文案，原始错误只写入服务日志。
- 风险列表：`emudhra_disabled`、`unsafe_compat`。
- 计数器快照、连接数、上次配置应用结果。
- MCP 运行状态 `mcp`：`running`、实际监听 `listen`、最近一次启动/服务错误 `last_error`、配置与运行是否需要重启 `restart_required`。`last_error` 在配置修改后仍保留，成功启动后清空。令牌轮换不触发重启提示；配置启用状态或监听地址变化可能触发。
- Web 运行状态 `web`：`running`、实例启动时的配置地址 `listen`、实际套接字地址 `bound_listen`、最近错误 `last_error`、监听变更标志 `restart_required`。不含 `password_set`。
  - 仅当 Web 实例存在且已保存的 `web.listen` 与实例的 `listen` 不同时，`restart_required` 才为 `true`。不与 `bound_listen` 比较，例如系统分配了实际端口不构成配置变更。
  - 绑定失败时没有实例，`running=false`、`last_error` 非空，不返回 `listen` 和 `bound_listen`。即使 `restart_required=false`，排除绑定错误后仍需重启 manager。运行中的服务异常结束也会报告 `running=false` 和 `last_error`，判断可用性应同时查看这两项。

### `get_config`

无参数。返回：

```json
{"revision": 1, "config": {}}
```

`config` 是脱敏副本。上游 `password` 字段不返回（`omitempty`，按空处理）；`password_set=true` 表示服务端仍保存着旧密码。MCP 的 `token` 同样不返回；`token_set=true` 表示服务端仍保存着旧令牌。Web 管理员密码保存在 `web` 配置的 bcrypt 哈希字段中；`web.password_hash` 不返回，`web.password_set=true` 表示已设置管理员密码，`web.listen` 与 `web.username` 正常返回。eMudhra 的 leaf SPKI `pin_sha256` 是公开校验值，不脱敏并随配置返回。`request_modification` 完整返回总开关与规则（包含匹配和动作值），属于敏感管理配置；字段与边界见[请求修改](request-rewrite.md)。插件数据是只读文件，不在此处返回。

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
5. 发布新配置前若应用失败，按已执行的步骤回滚映射、配置文件、sysctl 与监听器，保留旧运行时。回滚错误仅合并到 `error.message`，不写入 `error.details`；本方法只有 `revision_conflict` 与 `risk_acknowledgement_required` 返回 `details`。

成功返回：

```json
{"revision": 2, "config": {}}
```

上游密码提交规则：

- 保留旧密码：保持 `password` 为空且 `password_set=true`。
- 设置新密码：提交非空 `password`。
- 清除密码：`password` 为空且 `password_set=false`。
- 给不存在的旧上游，或给旧配置中本来没有密码的上游声明 `password_set=true`，会被拒绝。

MCP 令牌提交规则：

- 保留旧令牌：`token` 为空且 `token_set=true`。
- 设置新令牌：提交非空 `token`；至少 `config.MinMCPTokenBytes` 个 RFC 6750 b64token 字符。
- 清除令牌：`token` 为空且 `token_set=false`；启用 MCP 时无令牌会被拒绝。
- MCP 运行监听与配置一致时，令牌轮换在应用成功后立即影响鉴权；停用 MCP 立即拒绝请求，但启用状态或监听地址变化需要重启 manager 才改变/释放监听。启用 MCP 时不能提交空令牌清除，须先停用并保存。运行中的旧监听会在重启前拒绝访问，`status.mcp.restart_required` 表示是否仍有差异。
- 一旦关闭或修改监听地址，即使重启前把配置改回原值，旧监听也继续拒绝访问，避免配置与运行状态不一致。

Web 凭据规则：

- `apply_config` 提交非空且与当前不同的 `web.password_hash` 会被拒绝（`invalid_config`），当前哈希保持不变；提交 `web.password_set=true` 但当前没有密码哈希同样被拒绝。Web 密码只能通过 `apply_basic` 的新密码字段设置或重置。
- `apply_config` 可更新 `web.listen` 与 `web.username`。只改用户名时密码不变，所有 Web 会话立即失效。监听地址变化在重启 manager 后才生效；`status.web.restart_required` 仅在已有实例且其监听配置与保存值不同时为 `true`。绑定失败时应结合 `running` 与 `last_error` 排查，修复后仍需重启。

### `preview_request_rules`

在内存中按候选请求修改规则执行一次预览，不访问网络、不修改配置、不写入 Flow。参数：

```json
{
  "request_modification": {
    "enabled": false,
    "rules": [
      {
        "id": "orders",
        "name": "改写订单",
        "enabled": true,
        "match": { "host": "example.com", "methods": ["POST"] },
        "action": { "method": "PUT", "path": "/api/changed" }
      }
    ]
  },
  "method": "POST",
  "url": "https://example.com/api/orders?source=client",
  "headers": {"Content-Type": ["application/json"]},
  "body": "{\"name\":\"client\"}",
  "device_mac": "AA:BB:CC:DD:EE:01"
}
```

- `request_modification` 是候选规则集，校验规则与 `apply_config` 相同；未提交时按空规则预览。
- `url` 必须是带主机的 `http` 或 `https` 地址；`method` 省略时使用 `GET`。
- `headers` 是名称到字符串数组的映射；名称和值必须能通过 HTTP 字段校验，`Host`、`Content-Length`、`Transfer-Encoding` 会被丢弃。
- `device_mac` 可省略；提交时按配置 MAC 规则归一化，非法值返回 `bad_request`。
- 总开关被忽略，单条规则的 `enabled` 仍生效。执行结果包含 `applied`、`no_change` 或 `skipped`，未匹配的规则不列出。

响应：

```json
{
  "modified": true,
  "body_modified": false,
  "effective_host": "example.com",
  "rules": [{"id": "orders", "name": "改写订单", "outcome": "applied"}],
  "original": {
    "method": "POST",
    "url": "https://example.com/api/orders?source=client",
    "host": "example.com",
    "headers": {"Content-Type": ["application/json"]},
    "body": "{\"name\":\"client\"}",
    "body_bytes": 17
  },
  "forwarded": {
    "method": "PUT",
    "url": "https://example.com/api/changed",
    "host": "example.com",
    "headers": {"Content-Type": ["application/json"]},
    "body": "{\"name\":\"client\"}",
    "body_bytes": 17
  }
}
```

- `original` 与 `forwarded` 的正文最多展示 `previewBodyLimit`（128 KiB），截断时设置 `body_truncated=true`；规则执行本身的正文上限见[请求修改](request-rewrite.md)。
- 规则校验失败返回 `invalid_config`；URL、方法、头、MAC 或执行输入非法返回 `bad_request`。预览不要求先保存配置，也不改变运行中的规则程序。
- 预览不读取旧 Flow，也不产生可用于后续查询的 Flow 记录；仅用于页面测试和人工核对。

### `get_basic`

无参数。返回基础设置与 Web 运行状态：

- `revision`、`capture_enabled`。
- `web`：`listen`、`username`、`password_set`；不返回 `password_hash` 或明文密码。
- `web_status`：`running`、`listen`、`bound_listen`、`last_error`、`restart_required`，语义与 `status.web` 相同。

### `apply_basic`

这是**整组基础设置替换，不是局部补丁**。先读 `get_basic`，用 `revision` 填写 `expected_revision`，再提交 `capture_enabled`、`web.listen`、`web.username` 和可选的 `web.password`。即使只重置密码，也要带上当前开关、已保存的监听地址和用户名；漏传 `capture_enabled` 会被当作 `false`，漏传监听地址或用户名会校验失败。不要原样回传 `get_basic` 结果：`revision`、`web_status` 和 `web.password_set` 是只读字段，传入会返回 `bad_request`。

参数示例（用实际版本和期望值替换）：

```json
{
  "expected_revision": 1,
  "capture_enabled": false,
  "web": {"listen": "<host:port>", "username": "<管理员用户名>", "password": ""}
}
```

行为：

1. `web.password` 省略或为空字符串时保留原密码；非空时先校验并生成新哈希，不符合密码策略时返回 `invalid_config`，配置保持原版本。未知字段被拒绝。
2. 以当前完整配置为底稿，只替换基础设置，其他配置保持不变。`expected_revision` 必须等于当前版本，否则返回 `revision_conflict`（`details.current_revision`）。
3. 沿用 `apply_config` 的归一化、校验、持久化、设备监听与 nft 事务及回滚；不提供 `risk_acknowledged`，也不修改设备、插件、上游、路由、网络、限制或 MCP，因此不会触发 eMudhra 风险确认。
4. 成功返回与 `get_basic` 相同的结构：递增后的 `revision`、`capture_enabled`、已保存的 `web`（`listen`、`username`、`password_set`）以及当前运行状态 `web_status`。不返回密码明文或哈希。
5. 用户名或密码哈希变化会使所有 Web 会话立即失效。不会热切换监听；仅当实例存在且其监听配置与保存值不同时，`web_status.restart_required` 才为 `true`。绑定失败时检查 `web_status.running` 和 `web_status.last_error`，排除错误后仍需重启 manager。

`get_basic` 与 `apply_basic` 是 rpcd/LuCI 暴露的仅有两个 manager RPC 方法；完整方法集仍由 Unix socket 与已认证的 `/api/rpc` 提供。

### 服务状态与启停（仅 rpcd）

以下方法由 `/usr/libexec/rpcd/luci-capture-proxy` 直接处理，不进入 manager RPC，因此服务关闭时也能使用。Unix socket 与独立 Web 的 `/api/rpc` 没有这些方法。

- `service_status` 无参数，返回 `{"result":{"running":true|false,"active":true|false}}`。`running` 表示 manager 实例是否运行；`active` 表示 manager 或 guard 的 procd 实例条目仍存在，包括进程暂未运行、正在等待 procd 重启的实例。它直接查询 procd 服务实例，不执行 init 脚本（停止流程会持有 init 的 procd 锁），因此停止期间仍可轮询；查询使用有界 ubus 超时，不启动 Go，并先校验实例 JSON 可解析。`running=false`、`active=true` 可能表示仅剩 guard，或 manager/guard 正在等待重启，调用方不得只凭 `running` 判断停稳。它是只读方法，对应 ACL 读权限。
- `service_start` 无参数。已经运行时不重复启动，返回 `{"result":{"started":true,"already_running":true}}`；没有实例时（`running=false` 且 `active=false`）同步调用 init `start` 并快速返回 `{"result":{"started":true}}`，manager 仍可能在启动中；仍有实例但 manager 未运行时（如仅剩 guard 或等待 procd 重启的实例），由后台先清理再启动，返回 `{"result":{"started":true,"pending":true}}`。它不调用 `enable`，不会设置开机自启。对应 ACL 写权限。
- `service_stop` 无参数。没有任何实例时（`running=false` 且 `active=false`）幂等返回 `{"result":{"stopped":true,"already_stopped":true}}`；仍有实例时在后台启动 init 停止流程并立即返回 `{"result":{"stopping":true}}`，其中也包括清理等待 procd 重启的实例并取消其待重启状态。调用方必须轮询 `service_status`，直到 `running` 与 `active` 都为 `false`；manager 与 guard 的清理都在该后台流程中完成。对应 ACL 写权限。
- rpcd 对 exec 插件有执行时限，停止等待可能超过该时限，因此 `service_start` 的残留清理与 `service_stop` 都不在插件进程内同步等待；无实例的正常启动直接调用 init `start`。LuCI 基础设置页为启停请求设置显式 RPC 超时，并以覆盖 init 的 manager 停止等待、guard 清理等待与 procd `term_timeout` 的状态轮询窗口等待；自动测试校验该窗口大于这些 init 常量之和。
- 同一时间仅应执行一个启停操作：LuCI 页面在操作期间禁用启停与保存，并同时阻止方法入口重复触发；直接调用 rpcd 的客户端应轮询到终态后再发起下一次操作。停止尚未完成时调用 `service_start` 可能因 manager 仍运行而返回 `already_running`，但停止流程会继续，不能据此认定服务会保持运行。
- 失败响应沿用 `{"error":{"code","message"}}`，可能为 `service_unavailable`（init 脚本不可用、procd 状态查询失败或 JSON 解析失败）或 `service_start_failed`（无实例时启动失败）。后台清理、后台停止或 `pending` 路径后台启动的失败不通过该响应返回，页面在状态轮询失败或超时后显示错误。这些方法不返回日志或配置。
- `service_start` 的普通与 `pending` 返回、`service_stop` 的 `stopping` 返回只表示 init 启动/停止请求已被接受或后台任务已安排；manager 或 guard 仍可能在处理中或随后失败。基础设置页在启动后轮询状态与 `get_basic`，管理接口就绪后才显示表单；停止后独立 Web、MCP 与捕获均不可用。页面的“重启服务”由停止和启动两个方法顺序组成，不新增重启 RPC；运行态服务状态块常驻该动作并需确认，保存结果中的重启动作复用同一流程；保存成功后会列出立即生效项和待重启项，Web 监听变化时先确认再重启，重启完成后重新读取配置。

安装脚本不调用包管理器的默认 postinst helper，避免它自动 `enable` 并 `start` 服务；安装或升级时先停止旧服务，再执行 `disable` 清除已有 rc.d 自启链接，随后清理 LuCI 缓存并重载 rpcd。页面上的启停操作与安装流程都不写开机自启，设备重启后服务保持关闭。

### `list_flows`

参数对应 `flow.Query`，所有字段可省略：

```json
{
  "device_mac": "aa:bb:cc:dd:ee:01",
  "host": "example.com",
  "upstream": "direct",
  "method": "GET",
  "protocol": "h2",
  "status": "4xx",
  "keyword": "/items",
  "since": "2026-01-01T00:00:00Z",
  "until": "2026-01-02T00:00:00Z",
  "offset": 0,
  "limit": 100
}
```

所有启用的过滤条件按 **AND** 组合，先匹配存储记录，再分页并截断摘要文本。因此，即使匹配的关键词位于列表未显示的路径后缀，也能命中该记录。

- 时间过滤和排序以请求开始时间 `started_at` 为准，最新的记录在前。`since` 包含，`until` 不包含，时间格式为 RFC 3339。
- `offset` 为跳过的匹配记录数，默认 0；`limit` 省略或非正时使用默认值 100，上限 100。负 `offset` 或超出上限的 `limit` 返回 `bad_request`。
- `device_mac` 与 `host` 归一化后精确匹配并忽略大小写；`upstream` 精确匹配。

`method`、`protocol`、`status`、`keyword` 均为可省略的字符串。先去除首尾空白（trim），空字符串不参与过滤，匹配不区分大小写。

| 字段 | 匹配规则 |
|---|---|
| `method` | 精确匹配请求方法，例如 `GET`。 |
| `protocol` | 仅接受 `http1`、`h2`、`websocket`，精确匹配相应协议。 |
| `status` | 三位状态码字符串 `"100"` 至 `"599"` 精确匹配；`1xx` 至 `5xx` 匹配对应类别。`error` 表示 `error` 字段非空；`failed` 表示 `error` 非空或状态码属于 `4xx`/`5xx`。 |
| `keyword` | 在 `host` 或 `path` 中匹配字面子串，不解析正则表达式或通配符。 |

非法的 `protocol` 或 `status` 返回 `bad_request`（HTTP 400）。查询参数 `status` 是字符串，响应摘要的 `status` 仍是数字。

返回：

```json
{"flows": []}
```

`flows` 的每个元素是轻量列表视图，只包含：

`id`、`device_mac`、`protocol`、`host_source`、`host`、`method`、`path`、`status`、`duration_ms`、`request_bytes`、`response_bytes`、`upstream`、可选的 `upstream_kind`、可选的 `rewritten`、`started_at`、`completed_at`、`error`、可选的 `connection_id` 与 `scope`。

`scope` 缺省或为 `request` 表示请求记录；`scope` 为 `connection` 表示没有形成请求的连接记录。同一 `connection_id` 的请求记录与连接记录共同属于一个连接，Flows 页据此在当前页内合并为单一连接行。连接记录没有请求方法、路径和状态码，错误与阶段仍保留在详情中。

`upstream_kind` 按请求使用的连接区分 `direct`（包括代理失败后回退直连）和 `proxy`（使用代理）。旧记录或没有取得连接的请求可能缺少此字段；缺失不等于直连。`upstream` 保持原值，按名称过滤仍是精确匹配，`upstream: "direct"` 也会匹配名称恰好为 `direct` 的代理。需要区分时同时检查出站类型，不能从名称、当前配置或 `route_id` 推断历史连接。

列表不包含 `request_headers`、`response_headers`、`request_body_sample`、`response_body_sample`、`protocol_content`、`protocol_content_truncated` 与 `route_id`，并对 `host`、`method`、`path`、`upstream`、`error` 等摘要文本按列表上限截断，避免大字段进入列表；需要完整文本、头部、正文样本或路由时用 `get_flow` 按 ID 读取，协议内容用 `get_flow_content` 读取。

### `flow_stats`

手动统计全部匹配记录。参数与 `list_flows` 的筛选项一致，不传分页参数；非零 `offset` 或 `limit` 返回 `bad_request`。例如 `{"status":"failed","protocol":"h2"}`。在单个只读快照中扫描并累加，不返回会话明细。数据量大时请限定时间范围。此方法不经过 LuCI 或 rpcd；同等统计能力由 MCP `flows` 的 `action=stats` 提供。

结果示例：

```json
{"count":3,"failed":3,"request_bytes":120,"response_bytes":340,"mean_ms":16.7,"max_ms":30,"statuses":{"4xx":1,"5xx":1,"none":1}}
```

`count` 为匹配总数，`failed` 按同名筛选规则计数，不重复。`statuses` 只包含实际出现的状态组（`1xx` 至 `5xx`，`none` 表示没有状态码，`other` 表示其他非零状态码），空结果为 `{}`。`mean_ms` 和 `max_ms` 只统计非负耗时，平均值四舍五入至一位小数；没有有效耗时时二者均为 `null`。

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
- `flow` 包含列表视图字段，以及 `route_id`、`request_headers`、`response_headers`、`request_body_sample`、`response_body_sample`、可选的 `protocol_content_truncated`、可选的 `rewritten` 与 `request_rewrite`。请求头、响应头是名称到字符串数组的映射；请求与响应样本是 base64 字符串。未记录时这四个字段均可能为 `null`，空映射与空字节串则分别为 `{}` 和 `""`。为控制单条响应体积，`get_flow` 不返回 `protocol_content` 数组。
- `connection` 是详情组装的可选连接上下文：旧 Flow 没有 `connection_id` 时不返回该字段。对象包含 `id`、`device_mac`、`protocol`、`host_source`、`host`、`started_at`、`completed_at`、`duration_ms`、可选的 `status` 与 `error`、可选的 `phases` 与 `requests`，以及裁剪前的总数与截断标记 `phase_count`、`request_count`、`phases_truncated`、`requests_truncated`。`status` 在连接未结束时省略；`completed_at` 在未结束时为零值时间；`phases` 只包含截至查询时已记录的阶段并保留最近条目，按 `sequence` 排序，连接结束后才包含关闭阶段；`requests` 是同一连接下请求的摘要，元素与 `list_flows` 的 `flows` 元素同结构，也保留最近条目。阶段与请求摘要分别受条数上限，连接上下文整体还受序列化体积预算；裁剪从最旧条目开始，裁剪后列表可能为空并在 JSON 中省略，`phase_count`/`request_count` 给出裁剪前总数，截断标记为 true 表示返回列表不完整。`phase_count` 与 `request_count` 为零时省略，读取时按 0 处理；`phases_truncated` 与 `requests_truncated` 为 false 时省略，读取时按 false 处理。每个阶段包含 `id`、`connection_id`、可选的 `request_id`、`scope`（`connection`、`request`、`response`）、`kind`、`status`（`success`、`failed`、`cancelled`、`closed`）、`sequence`、`started_at`、`completed_at`、`duration_ms`、可选的独立 `error`，以及可选的 Host、方法、路径、状态码、请求/响应字节、上游与路由。连接失败但没有请求时，连接记录仍可通过 `get_flow` 返回该对象。连接元数据、阶段和请求摘要分别持久化，后续阶段不会覆盖已有阶段。
- `request_rewrite` 保存规则结果和请求修改前快照：`rules`（`id`、`name`、`outcome`、可选的 `message`）、可选的 `original`（`host`、`method`、`path`、`request_headers`、可选的 `request_body_sample`、`request_body_bytes`）与可选的 `body_modified`。`original` 只在存在净修改时出现，原始正文样本只在正文被修改时记录；实际转发的请求仍在常规 Flow 请求字段中。旧 Flow 缺少这些字段时按未改写处理，详见[请求修改](request-rewrite.md)。
- `error` 在写入 flow 存储时按错误摘要上限截断，Flow、连接与阶段错误均适用。连接上下文的 `host` 在写入时按摘要字段上限截断；阶段的 `host`、`method`、`path`、`upstream` 也按摘要字段上限截断；同连接请求摘要沿用列表摘要的字段截断。其余 Flow 字段保持完整值。
- 头部与样本的规模受 `proxy.sni_read_limit` 与 `flows.body_sample_max` 约束；前者同时限制 MITM 上游响应头。上限见 [旧版数据面配置表](capture-plugin-design.md)。连接上下文中的阶段与同连接请求摘要受条数上限，整体序列化超过预算时继续裁剪最旧条目，避免 `get_flow` 与 MCP `flows get` 的响应随连接生命周期无限增长。当前 rpcd/ubus 不提供 flow 查询。
- 从列表取得 ID 后，若记录已过期清理或被清空，读取详情也会返回 `not_found`。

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
- 协议内容使用 `flows.body_sample_max` 作为每个 flow 的总数据预算；WebSocket 双向大致平分数据与记录额度。`get_flow_content` 与 `get_flow` 分开返回，其字段预算沿用历史 ubus 单条消息体积预算的设计依据；这两个管理方法只通过 Unix socket 或已认证的独立 Web `/api/rpc` 提供。

### `clear_flows`

无参数。成功返回 `{"cleared": true}`。清空与异步记录写入按入队顺序执行，清空前已接收的记录不会随后重新写回。清空不暂停捕获；之后入队的记录（包括稍后才完成的请求）仍会保存。

### `ca_cert`

无参数。成功返回：

```json
{"pem": "-----BEGIN CERTIFICATE-----...", "fingerprint_sha256": "..."}
```

只返回根证书 PEM 与 SHA-256 指纹；私钥永不通过 RPC 返回。本机 root 可通过 Unix socket 调用 `ca_cert`；独立 Web 的概览或设置页通过已认证的 `/api/rpc` 调用同一方法下载证书。扫码下载走第 3 节的证书二维码接口，不复用 `ca_cert`。`ca_cert` 不在 rpcd/ACL 白名单中，不提供无凭证的匿名下载端点。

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

`sources` 的取值为 `lease`（DHCP 租约）与 `arp`（ARP 邻居），同时命中时为排序后的两项。任一来源不存在视为空；其他读取错误返回 `internal_error`，错误消息不包含内部路径，原始错误写入服务日志。

## 3. 独立 Web HTTP API

manager 启动时在抓包核心与 Unix socket RPC 之后启动内嵌 Web 服务。`web.listen` 为监听配置，修改后需重启 manager；绑定失败会记录日志并在 `status.web.last_error` 体现，抓包核心与 Unix socket 继续运行。控制台使用 HTTP 明文，默认监听所有接口，不得暴露到不可信网络。

| 方法与路径 | 认证 | 说明 |
|---|---|---|
| `GET /`、`GET /assets/*` | 无 | 返回应用壳与内嵌静态资源；只服务明确文件，无目录列表。`HEAD` 可用于这些路径。 |
| `GET /api/session` | 无 | 未登录返回 `{"authenticated":false}`；已登录返回 `authenticated=true`、`username` 与 `csrf_token`。 |
| `POST /api/login` | 无 | 提交含 `username`、`password` 的 JSON 对象；成功返回 `username`、`csrf_token` 并签发会话 Cookie。用户名或密码错误返回 401 `invalid_credentials`，不签发 Cookie。 |
| `POST /api/logout` | 会话 + CSRF | 删除当前会话、清除 Cookie，返回 `{"logged_out":true}`。 |
| `POST /api/certificate/qr` | 会话 + CSRF | 申请仅用于下载 CA 根证书的短时下载链接；请求体必须是 JSON 空对象，返回链接、PNG 二维码与 `expires_at`。 |
| `GET /api/certificate/<token>` | 下载凭证 | 使用有效下载凭证返回 CA 根证书；不依赖会话 Cookie，不提供任何管理 RPC。 |
| `POST /api/rpc` | 会话 + CSRF | 接受 `application/json` 的 `{method, params}`，调用完整管理 RPC 并返回第 1 节的 `{result}`/`{error}` 包装。 |

- 静态入口无需登录只返回应用壳；页面数据均通过已认证接口读取。未知 `/api/*` 返回 404。
- 登录失败按连接远端地址计数；时间窗内达到上限后，即使凭据正确也返回 429 `login_rate_limited` 并带 `Retry-After`，锁定期间不签发 Cookie；成功登录清除该地址的失败计数。用户名错误与密码错误返回相同错误码与消息，密码校验始终执行以保持耗时相近。
- 会话 Cookie 为 `HttpOnly`、`SameSite=Strict`、`Path=/`，因 HTTP 明文不设置 `Secure`。Cookie 由浏览器按 `Expires` 和 `Max-Age` 自然过期；会话过期后的 401 不额外清除 Cookie，成功退出则显式清除。会话标识与 CSRF 令牌随机生成，服务端仅存于 manager 内存，固定有效期后过期；manager 重启或修改 Web 用户名、密码哈希会使所有会话立即失效。登录响应与已认证的 `/api/session` 返回 CSRF 令牌，`/api/rpc` 与 `/api/logout` 必须通过 `X-CSRF-Token` 请求头提交。
- 认证层错误示例：`{"error":{"code":"unauthorized","message":"未登录或会话已过期"}}`。未登录返回 401 `unauthorized`，CSRF 校验失败 403 `csrf_failed`，登录失败 401 `invalid_credentials`，登录限流 429 `login_rate_limited`，非允许方法 405 `method_not_allowed`（带 `Allow`），非 JSON 请求 415 `unsupported_media_type`，登录请求体过大 413 `payload_too_large`，解析失败 400 `bad_request`，未知路径 404 `not_found`。进入 `/api/rpc` 后的业务错误沿用第 1 节的状态码映射。
- 当前页面的 RPC 或退出请求收到 401 `unauthorized` 或 403 `csrf_failed` 时，独立 Web 会清空当前管理视图并回到登录页，不自动重放写入。切页后忽略旧页面在途 RPC 的响应，退出后忽略旧会话的迟到响应；这不撤销服务端已执行的操作。
- 登录与 RPC 请求必须为 `application/json`；登录请求体有大小上限。Web 服务使用读头、读写与空闲超时；退出时在超时内关闭服务。
- 证书二维码申请必须同时通过会话、CSRF 与 `application/json` 校验，请求体只允许空对象，未知字段返回 400；其他方法返回 405 并带 `Allow: POST`，非 JSON 返回 415。成功响应：

```json
{"url": "http://<当前请求 Host>/api/certificate/<token>", "qr_png": "data:image/png;base64,...", "expires_at": "<RFC 3339 时间>"}
```

- 二维码响应只包含下载地址、本地生成的 PNG data URI 与服务端到期时间，不包含证书正文；二维码由服务端本地生成，不依赖第三方服务。下载地址的 Host 取当前请求，拒绝空值、带路径、查询、用户信息或空白字符的 Host。
- 下载凭证为加密随机值，仅存于 manager 内存，有效期短于会话固定有效期；同一会话重新申请二维码会使该会话旧凭证失效。退出登录、修改 Web 用户名或密码哈希、重启 manager 会撤销相关凭证；服务端按自身时钟判断过期。持有效凭证可不带 Cookie/CSRF 重复下载，因此可给多台设备扫描，但链接在到期前等同于 CA 根证书的读取凭证，不要发给无关人员。
- `GET /api/certificate/<token>` 只返回 CA 根证书，成功时 `Content-Type: application/x-x509-ca-cert`、`Content-Disposition: attachment; filename="capture-proxy-ca.crt"`。无效、过期、重新申请、退出登录、凭据变更或重启 manager 后的凭证统一返回 404，不区分原因；该方法外的方法返回 405。下载响应仍带统一安全头与 `Cache-Control: no-store`，不设置 Cookie；凭证不写入日志。
- 所有响应带 CSP（脚本仅同源、禁止内联脚本与 eval、禁止被框架嵌入）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer` 与 `Cache-Control: no-store`。登录、退出与 RPC 不返回 `Access-Control-Allow-*`，依赖同源页面、`SameSite=Strict` 会话 Cookie 与 CSRF 令牌。
- Web 管理员用户名与密码哈希保存在配置 `web` 中；配置和基础设置响应以 `password_set` 表示密码设置状态，不返回哈希或明文。首次启动无哈希时生成随机密码、保存哈希，并在本次启动日志打印一次明文；已有哈希时不再生成或打印。密码策略、哈希与启动流程见 [standalone-web-design.md](standalone-web-design.md) 与 `internal/config/web.go`。普通 `apply_config` 不能修改或清除密码哈希；Web 密码只能经 `apply_basic` 的新密码字段设置或重置。

## 4. MCP 只读端点

MCP 不改变上面的 RPC 方法，也不通过 Unix socket；它是可选的、独立的只读 HTTP 端点。MCP 由 manager 托管，因此服务未启动时不存在；设备重启后服务默认关闭，需要先在 LuCI 基础设置中手动启动服务。配置位于顶层 `mcp`：

客户端配置步骤、Claude Code/Cursor/DSH Connectors 示例、验证与排错见 [MCP 客户端接入教程](mcp-client-setup.md)。设置页内提供同一流程的精简版本。

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | `false` | 是否在 manager 启动时创建监听 |
| `listen` | 回环 IPv4 `host:port` | 仅 IPv4；直连内网时显式改为路由器 LAN IP 或通配地址 |
| `token` | 空 | 仅写入；启用时必填，至少 `config.MinMCPTokenBytes` 字节，字符集对齐 RFC 6750 b64token |
| `token_set` | `false` | 脱敏输出标记，不持久化到运行配置 |

监听地址和启用状态在 manager 启动时应用；绑定失败只记录日志，不影响抓包核心，`status.mcp` 报告错误。即使配置已关闭、改为其他地址或在重启前改回原值，旧监听在重启前仍可能保持已绑定状态；一旦配置关闭 MCP 或修改监听地址，端点会锁存重启需求并拒绝所有请求。

### 4.1 传输与认证

- 仅 `POST /mcp`；Streamable HTTP，无状态，JSON 响应，不提供 GET SSE。其他方法返回 `405` 并带 `Allow: POST`；其他路径返回 `404`；已鉴权后非 JSON 媒体类型返回 `415`。
- 客户端 POST 必须带 `Accept: application/json, text/event-stream`（`*/*` 也可）；官方 SDK 自动设置。缺少该头由 Streamable HTTP 处理返回 `400`；不支持的 `MCP-Protocol-Version` 或无法解析的 JSON-RPC 报文也返回 `400`。
- 请求必须有 `Authorization: Bearer <mcp.token>`。未带、错误、已关闭或配置监听与运行监听不一致时统一返回 `401`，并带 `WWW-Authenticate: Bearer`。鉴权使用常量时间比较；不记录 Authorization 或令牌。
- 请求体上限与 HTTP 超时由 `internal/mcp` 固定常量和 HTTP server 约束；端点不提供 CORS，不主动修改防火墙。
- 服务端只暴露 `flows`、`status`、`devices`、`clients`、`plugins`、`diagnose` 六个只读工具，不提供 resources、prompts 或写工具。所有工具注解均为只读、幂等。
- 官方客户端示例中的 URL 主机必须填 AI 所在机器可达的路由器 LAN IPv4，端口取 `mcp.listen`；通配监听地址 `0.0.0.0` 只用于绑定，不能作为客户端地址。令牌通过 Bearer 字段或 `Authorization` 请求头提交，不通过 URL 查询参数传输。

### 4.2 `flows` 工具

输入 schema：

| 字段 | 类型 | 适用 | 说明 |
| --- | --- | --- | --- |
| `action` | string | list/get/stats | 必填，只能是 `list`、`get` 或 `stats` |
| `id` | string | get | flow ID |
| `device_mac`、`host`、`upstream`、`method`、`protocol`、`status`、`keyword` | string | list/stats | 与管理面 `list_flows`/`flow_stats` 同语义、同归一化；`protocol` 只接受 `http1`、`h2`、`websocket` |
| `since`、`until` | string | list/stats | RFC 3339；左闭右开 |
| `offset` | integer | list | 默认 0 |
| `limit` | integer | list | 省略时使用 `internal/mcp` 的默认页，小于管理面 `list_flows` 的默认页；显式值必须为正，上限和归一化沿用管理面 |
| `body_bytes` | integer | get | 请求与响应各侧返回的文本预算，同时也是全部协议内容记录合计的文本预算；省略时使用 `internal/mcp` 的默认预算；显式值必须为正 |

`list` 调用 `Manager.ListFlows`，返回 `{"flows": [...]}`；元素为不含头部、正文、协议内容与 `route_id` 的摘要，包含可选的 `connection_id` 与 `scope`。没有 `next_offset`；调用方用 `offset + len(flows)` 继续。`get` 调用 `Manager.GetFlow`，返回 `{"flow": {...}}`，包含头部、路由、正文样本、连接上下文与 `protocol_content` 数组。`stats` 调用 `Manager.FlowStats`，返回 `{"stats": {...}}`，字段为 `count`、`failed`、`request_bytes`、`response_bytes`、`mean_ms`、`max_ms`、`statuses`，统计全部匹配记录。

只有 `list` 接受 `offset` 和 `limit`；`get` 与 `stats` 只要出现非零 `offset` 或非空 `limit` 就返回工具错误，不会悄悄忽略分页参数。过滤条件只影响所属动作，`get` 只使用 `id` 与 `body_bytes`。工具参数错误、flow 不存在或管理接口错误返回 MCP 工具错误（`isError=true`）；schema 枚举、必填项等协议级校验失败由 MCP 返回协议错误。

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

### 4.3 分析工具

除 `flows` 外还有五个工具：`status`、`devices`、`clients`、`plugins` 与 `diagnose`。它们没有参数（`diagnose` 除外），结果均为单个 JSON 对象，空数组输出 `[]`、空对象输出 `{}`。这些工具不返回 Web/MCP 令牌、密码哈希、上游凭据、CA 私钥、启动日志或插件数据文件路径。

- `status`：返回 `version`、`revision`、`capture_enabled`、`build_tags`、`lan_interface`、`listen_address`、`listeners`、`mapping_count`、`lease_count`、`device_count`、`capturing_device_count`，以及 `nft`、`connections`、`metrics` 与 `risks`。`nft` 包含 `table`、`applied`、`rules`、`active_devices`、`lease_devices`、`capture_port_count`、`last_attempt_at`、`last_success_at`、`quic_rejected`，有错误时附带固定公开提示 `last_error` 或 `quic_rejected_error`，不包含原始错误详情。`connections` 包含 `total` 与 `per_device`；`risks` 元素包含 `level`、`code`、`message` 及可选的 `device_mac`、`pattern`。不包含 `web`、`mcp`、`ca` 和 `last_apply`。
- `devices`：返回 `{"devices":[...]}`。设备字段为 `name`、`mac`、`slot`、`enabled`、`ip_san`、`policies`、`proxy_port`、`dns_port`、`capture_active`、`has_lease`、`lease_count` 与 `plugins`；`plugins` 是该设备运行时启用的插件 ID。
- `clients`：复用管理器 DHCP 租约与 ARP 合并结果，返回 `{"clients":[...]}`。字段为 `mac`、可选的 `ip`/`hostname`、`sources` 与 `configured`；不进行主动扫描或网络请求。
- `plugins`：返回 `{"plugins":[...],"protocol_plugins":[...],"build_tags":[...]}`。普通插件字段为 `id`、`name`、`version`、`description`、`available`、`default_enabled`、`reason`、`hits`、`failures`；协议插件字段为 `id`、`name`、`version`、`description`、`available`、`build_tag`、`reason`。`reason` 只使用未编译或固定初始化失败文案，原始错误只写入服务日志。内部数据文件路径与数据来源字段不返回。
- `diagnose`：必填 `device_mac`、`destination_ip`、`port`；可选 `sni`、`host`、`method`、`alpn`、`ech`。返回 `path`、`reason`、可选的 `protocol`/`host`/`host_source`/`lease_until`、`policy_hit`、`capture_active`、`ech`、`alpn`、`mapping_found`、`enabled_plugins`、`applied_plugins` 与 `route`（`matched`、`fallback_direct`，以及未命中时省略的 `route_id`/`upstream_id`/`upstream_name`）。它只按当前配置和 fake 映射做本地模拟，不访问网络、不做 DNS 查询、不连接客户端或上游；非法目的 IP/端口返回工具错误。

### 4.4 安全边界

一个 MCP 令牌即可读取当前保留期内所有已捕获 flow 的头部与正文样本，包括可能的 Cookie、Authorization 与业务数据；还可读取连接元数据、阶段错误、同连接请求摘要、设备、DHCP/ARP 客户端、插件运行指标、服务概览与诊断结果。没有按设备、域名或调用者的细粒度授权。端点不提供 TLS，Bearer 令牌与返回内容均为明文 HTTP。默认回环监听不暴露到 LAN；改为 LAN 地址或通配地址后，必须用防火墙只允许可信内网来源。令牌只写不回显；运行监听与配置一致时轮换令牌立即影响鉴权，停用 MCP 立即拒绝请求但释放监听需要重启；启用时不能清除令牌，须先停用。令牌与上游密码一样以明文保存在权限受控的配置文件中。

## 5. 命令行与 rpcd

CLI：

```sh
capture-proxy rpc status
capture-proxy rpc get_config
capture-proxy rpc --stdin apply_config < apply.json
capture-proxy rpc --socket /var/run/capture-proxy/manager.sock list_flows
capture-proxy rpc flow_stats '{"status":"failed","protocol":"h2"}'
capture-proxy rpc get_flow '{"id":"f-..."}'
capture-proxy rpc get_flow_content '{"id":"f-..."}'
```

- 方法名必填；参数可为 JSON 字符串或通过 `--stdin` 提供。
- 只要收到管理接口的 JSON 响应，应用层错误也以退出码 0 输出，便于 rpcd/LuCI 读取 `error`。
- 传输失败、参数解析失败或非 JSON 响应返回非 0。

rpcd 包装脚本 `/usr/libexec/rpcd/luci-capture-proxy`：

- `list` 只输出 `get_basic`、`apply_basic`、`service_status`、`service_start`、`service_stop` 及参数名。
- `call get_basic` 与 `call apply_basic` 执行 `capture-proxy rpc --rpcd <method>`。此专用模式从标准输入读取 JSON 参数，只移除顶层 `ubus_rpc_session`，再经 Unix socket 调用 manager。其余字段仍按方法严格校验，未知字段（包括嵌套在 `web` 中的 `ubus_rpc_session`）返回 `bad_request`。普通 `rpc --stdin` 行为不变，不剥离任何字段。
- `call service_status` 不启动 Go；`call service_start` 与 `call service_stop` 调用 init（正常启动同步，停止与残留清理异步）并输出相同的 JSON 响应包，调用方按“服务状态与启停”轮询 `running` 与 `active`。
- 其它方法（包括旧的业务方法）在包装层返回 `method_not_found`，不会调用 manager。完整管理方法集仍通过 Unix socket 与已认证的独立 Web `/api/rpc` 可达。
- rpcd 对象名为 `luci-capture-proxy`，ACL 位于 `/usr/share/rpcd/acl.d/luci-capture-proxy.json`：读方法为 `get_basic`、`service_status`，写方法为 `apply_basic`、`service_start`、`service_stop`；LuCI 菜单只在“服务”下注册“抓包代理”入口（页面为基础设置，视图路径 `capture-proxy/basic`）。

## 6. 安全边界

- Unix socket 仅本机 root 可访问；独立 Web `/api/rpc` 需要已认证会话与 CSRF 令牌；rpcd/LuCI 只暴露 `get_basic`、`apply_basic` 与服务状态/启停方法，完整业务方法不经过 LuCI ACL。服务启停需要 ACL 写权限，只读用户只能查询状态。MCP 是单独启用的只读 HTTP 端点，认证为 `mcp.token`。证书扫码下载使用独立、短时、仅能读取 CA 根证书的下载凭证，不是管理会话替代品。
- Web 管理员密码只保存 bcrypt 哈希，管理接口不返回哈希或明文。启动时若没有哈希才生成随机密码并仅在本次启动日志打印一次；修改用户名或密码会使所有 Web 会话失效。Web 控制台为 HTTP 明文且默认监听所有接口，不得暴露到不可信网络；会话仅存内存，重启后需重新登录。
- 不记录上游密码；配置日志和错误尽量不包含敏感值。
- MCP 令牌不记录、不回显；错误日志不包含 Authorization 或令牌。MCP 不把请求内容写入日志，但持有令牌即可读取已捕获的头部与样本正文。
- 证书下载凭证与生成的链接不记录；凭证只返回 CA 根证书，不能用于管理 RPC。持有有效链接的任何设备都可下载根证书，因此链接按短时凭证管理，不能当作访问令牌使用。
- MCP 令牌与上游密码均以明文保存于 `/etc/capture-proxy/config.json`（仅 root 可读）；备份和导出时按敏感文件处理。
- 正文采样与协议内容只存在于本机 FLOW 存储，大小受配置限制；连接元数据、已记录阶段错误与同连接请求摘要同样持久化在本地 FLOW 存储。查询详情时阶段与请求摘要受条数和序列化体积预算约束，只返回最近条目。
- CA 根证书只在已认证的独立 Web 控制台、本机 Unix socket 或登录后签发的短时扫码链接取得，不提供无凭证的开放下载端点；CA 私钥文件权限 `0600`，目录 `0700`，不进入 RPC 或二维码响应。
