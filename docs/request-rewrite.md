# 请求修改

请求修改在本地 MITM 终止客户端 TLS 之后、向上游选路和发送请求之前，修改命中设备策略的 HTTP 请求。它只修改请求，不修改响应，也不修改 WebSocket 握手或已升级连接中的帧。

## 作用范围

- 只处理命中设备策略的 HTTP/1.1 与 HTTP/2 请求；策略外直通、未启用捕获、未命中设备策略、CONNECT 隧道与 WebSocket 握手不执行规则。
- 规则在读取并解析客户端请求之后、按最终 Host 重新选路之前执行。`request_modification.enabled` 为总开关，规则数组按顺序执行；每条规则前先匹配，再应用动作。
- 规则不访问网络、不执行脚本、不做正文解压、不做响应改写，也不重放请求。
- 设备 MAC 只用于筛选请求，不代表独立鉴权；能修改配置的管理员可为任意设备配置规则。

## 配置模型

请求修改位于完整配置的 `request_modification` 字段，随 `get_config` / `apply_config` 整份读写，默认关闭且规则为空。未知字段、重复规则 ID、非法匹配或非法动作会被配置校验拒绝；校验错误不回显请求头或正文值。

```json
{
  "request_modification": {
    "enabled": true,
    "rules": [
      {
        "id": "orders-v2",
        "name": "订单接口改写",
        "enabled": true,
        "match": {
          "device_mac": "AA:BB:CC:DD:EE:01",
          "host": "api.example.com",
          "methods": ["POST"],
          "path": { "mode": "prefix", "value": "/api/orders" },
          "query": [{ "name": "source", "mode": "exact", "value": "client" }],
          "headers": [{ "name": "X-Feature", "mode": "exists" }],
          "body": { "mode": "contains", "value": "\"debug\":true" }
        },
        "action": {
          "method": "PUT",
          "host": "backend.example.com",
          "path": "/v2/orders",
          "query": [
            { "op": "set", "name": "source", "value": "proxy" },
            { "op": "remove", "name": "legacy" }
          ],
          "headers": [
            { "op": "set", "name": "X-Forwarded-By", "value": "capture-proxy" },
            { "op": "remove", "name": "X-Debug" }
          ],
          "cookies": [{ "op": "set", "name": "env", "value": "test" }],
          "body": {
            "mode": "json_merge",
            "value": "{\"debug\":false,\"tags\":[\"proxy\"]}",
            "content_type": "application/json"
          }
        }
      }
    ]
  }
}
```

规则字段：

- `id` 必填，匹配 `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`，整份配置内唯一；`name` 必填，长度受 `rewrite.MaxRuleNameBytes` 限制。
- 规则数受 `rewrite.MaxRules` 限制；`enabled=false` 的规则不执行，预览也只跳过停用规则。
- 规则按数组顺序执行，后一条规则看到前一条已做的修改，因此可先把请求改到某路径，再由后续规则匹配并继续修改。
- 单条规则使用快照执行；规则遇到无法解析的查询字符串、无法解析的正文或不支持的正文类型时整条跳过，并继续执行后续规则。没有净修改的规则记为 `no_change`。

## 匹配条件

所有给出的条件按 AND 组合；省略的条件不限制。方法、路径、查询、头和正文条件匹配当前已执行的规则状态。

| 字段 | 说明 |
|---|---|
| `device_mac` | 设备 MAC，支持常见分隔写法，归一化为小写冒号形式；不匹配时规则不执行。 |
| `host` | 同设备策略的域名模式：精确域名、`*.example.com`（仅子域）、`.example.com`（根域及子域）；不接受 IP、端口、路径或任意位置的通配符。域名按 IDNA 归一化并忽略大小写与尾部根点。 |
| `methods` | 请求方法数组，归一化为大写并去重；空数组表示不限制。 |
| `path` | 匹配解码后的 URL 路径（不含查询），支持 `exact`、`contains`、`prefix`、`suffix`、`regex`；`ignore_case` 控制大小写。 |
| `query` | 查询参数条件数组；名称精确匹配参数名，值支持 `exact`、`contains`、`prefix`、`suffix`、`regex`、`exists`、`absent`。查询串无法解析时条件不匹配。 |
| `headers` | 请求头条件数组，行为同查询参数；头条件不能匹配 `Host`、`Content-Length`、`Transfer-Encoding`，应使用对应的专用匹配或动作。 |
| `body` | 正文文本条件，支持 `exact`、`contains`、`prefix`、`suffix`、`regex`。只有其余条件已匹配时才会读取正文；正则使用 Go 的 RE2 语法。显式正文条件不依赖 Content-Type，避免客户端通过声明类型绕过安全检查；压缩正文、超过上限或读取失败时规则跳过。 |

`regex` 不会回显匹配值。匹配值的校验与错误文案只说明哪一类条件非法，不把敏感值写入错误或日志。

## 动作与执行顺序

每条规则的动作按固定阶段执行：`method` → `host` → `path` → `query` → `headers` → `cookies` → `body`。同一阶段内的数组动作按数组顺序执行。至少需要一个动作。

- `method`：替换请求方法；必须是合法 HTTP token。
- `host`：替换请求 Host/authority 的主机名，保留原始端口，不能修改端口或 scheme。目标是合法主机名或 IP 字面量。修改 Host 后重新按新 Host 选择上游路由；TLS SNI 与证书校验也使用新 Host。
- `path`：替换路径；必须以 `/` 开头，不能包含查询分隔符、片段或控制字符。
- `query`：`set` 覆盖同名参数，`add` 追加同名参数，`remove` 删除同名参数。实际发生修改时查询串会重新编码，参数顺序可能改变。
- `headers`：`set` 覆盖同名头，`add` 追加值，`remove` 删除同名头。`Host`、`Content-Length`、`Transfer-Encoding`、`Connection`、`Keep-Alive`、`TE`、`Trailer`、`Upgrade`、`Content-Encoding` 与代理认证/连接类头由代理管理，不能通过普通头动作修改。
- `cookies`：从 `Cookie` 请求头解析键值，`set` 覆盖同名项，`add` 追加，`remove` 删除；修改后重新序列化为一个 `Cookie` 头。
- `body`：支持三种模式，见下节。正文发生净修改时重新计算 `Content-Length`，并移除 `Transfer-Encoding`、`Trailer` 与 `GetBody`。

### 正文修改

`internal/httpmedia` 统一解析 Content-Type 并按消费者需求决定是否读取、解析正文。媒体类型与参数键按大小写不敏感处理；缺失、重复（即使值相同）或格式异常的 Content-Type 不会被猜测为可解析类型。`multipart/*` 缺少或带空 boundary 时视为格式异常。媒体类型被归一化为文本、JSON、XML、表单、multipart、二进制、SSE 与未知类型，`charset` 与 `boundary` 作为附加参数保留。

正文动作受 `rewrite.MaxBodyBytes`（1 MiB）约束，只处理未压缩且没有声明 Trailer 的请求。已知 `Content-Length` 超过上限时在读取前直接跳过规则；长度未知时最多读取上限加一个字节，超限后跳过并保留原始读取流，不截断转发。读取失败同样跳过该规则。解析缓存只在正文内容变化时失效。

- `replace`：把正文替换为 `value`。当前 `Content-Type` 必须缺失、合法文本类（`text/*`、JSON、`+json`、表单、XML、`+xml`）且不是流式类型。可同时在 `content_type` 中指定目标类型，目标必须是合法、非流式的文本类媒体类型。替换不解析当前正文，也不转换字符集。
- `json_merge`：按 RFC 7396 JSON Merge Patch 合并 `value`。当前正文必须为空或声明为 JSON 类媒体类型（`application/json`、`text/json`、`*+json`）且字符集为空或 UTF-8/US-ASCII；空正文且缺失 Content-Type 时可按 JSON 创建。合并前使用 `json.Number` 保留 JSON 大整数，`null` 删除对象成员，数组作为整体替换，结果重新序列化。`value` 必须是合法 JSON，编译规则时预解析补丁；`content_type` 可为任意合法 JSON 媒体类型。
- `form`：对 `application/x-www-form-urlencoded` 正文按 `form` 数组执行 `set`/`add`/`remove`；结果重新编码。空正文且缺失 Content-Type 时可按表单创建；非空正文缺失类型或字符集不支持时跳过。表单动作不接受原始 `value`，至少需要一个字段操作。

不支持正文动作的类型会被跳过：二进制、文件上传（`multipart/*`）、SSE、gRPC、NDJSON、JSON-SEQ 等流式类型、未知类型、格式异常、重复或非 UTF-8 的 JSON/表单。XML 仅按文本识别，可用于 `replace`，不提供 XML 树解析或节点编辑。动作按 `method` → `host` → `path` → `query` → `headers` → `cookies` → `body` 的顺序执行，因此前面的头动作修改 `Content-Type` 后，正文动作按修改后的类型重新判断。

同一请求内，Content-Type 解析结果和已加载的 JSON/表单解析结果会按正文版本复用；JSON 基对象不重复反序列化，表单 `url.Values` 不重复解析，跳过规则不会污染缓存。正文条件按原始字节匹配，不额外限制 Content-Type；是否允许正文动作仍由动作阶段判断。上述读取与解析策略只影响请求修改，不改变 Flow 样本、协议内容插件的只读观测或实际转发字节。

## Host 重路由

Host 修改不仅改变 `Host` 头，还会改变连接目标和路由：

- 按新 Host 重新选择上游路由；上游代理收到新 Host 的 CONNECT/目标。
- 直连时通过 fake 映射解析或系统 IPv4 解析得到新目标，只使用 IPv4；拒绝未指定地址与当前 fake 前缀中的地址。IPv6 目标不用于重路由直连。
- 重路由连接与原始请求的连接池隔离，不会复用发给旧目标的已建立连接。
- 原始目的地 IP 的 IP-SAN 覆盖不用于重路由后的 TLS 校验；客户端必须信任新 Host 的证书链，否则新请求失败。

## Web 管理页

独立 Web 的 **请求修改** 页（`#/rewrites`）编辑完整规则集：

- 总开关与规则列表；支持顺序上移/下移、编辑、启用/停用、复制（副本默认停用）与删除确认。
- 修改先写入页面草稿；“保存并应用”才调用 `apply_config`，存在未保存修改时离开页面前需要确认。
- 规则编辑器支持全部匹配与动作字段，包括查询/头/Cookie 与表单的多行动作。规则 ID 在编辑已有规则时不可修改。
- “测试规则”面板调用只读预览接口，展示原始/转发方法、URL、Host、请求头、正文与规则结果，并高亮差异。预览不访问网络、不写 Flow、不修改配置；总开关关闭时仍按单条规则启用状态预览。
- Flows 列表以“已改写”标记净修改的记录；详情概览展示规则结果，请求标签页对原始请求与实际转发请求展示请求行、请求头和（发生正文修改时）正文样本差异。

## 预览接口

管理 RPC `preview_request_rules` 是只读的规则测试入口，详见[管理接口](management-api.md)。预览接口支持 `method`、`url`、`headers`、`body`、`device_mac` 与 `request_modification`，返回 `modified`、`body_modified`、`effective_host`、`rules`、`original` 与 `forwarded`。

预览与真实代理共用规则执行器，但有以下差异：

- 忽略 `request_modification.enabled` 总开关，只遵循单条规则的 `enabled`。
- 只接受 `http` 或 `https` URL；头名称和值必须合法，`Host`、`Content-Length`、`Transfer-Encoding` 由预览构造请求，不接受客户端伪造。
- 展示正文上限为 `previewBodyLimit`（128 KiB），超出时标记 `body_truncated`；规则执行仍受 `rewrite.MaxBodyBytes` 限制。
- 不建立上游连接，不记录 Flow，不改变运行中配置或规则程序。

## Flow 观测

`Flow` 与列表摘要新增可选字段：

- `rewritten`：实际转发请求与客户端原始请求存在净差异时为 `true`，否则省略。
- `request_rewrite.rules`：按顺序记录实际执行或跳过的规则（`applied`、`no_change`、`skipped`），包含 ID、名称与说明；未匹配的规则不列出。
- `request_rewrite.body_modified`：正文存在净差异。
- `request_rewrite.original`：仅净修改时保存；包含原始 Host、方法、路径、请求头，以及正文被修改时的正文样本与字节数。实际转发内容保存在 Flow 的常规请求字段中。

原始请求头会移除 `Proxy-Authorization` 与 `Proxy-Connection`；其余头与正文样本沿用 Flow 当前隐私边界，请求体样本受 `flows.body_sample_max` 限制。旧 Flow JSON 缺少这些字段时仍可读取。

## 限制与安全边界

- 规则数量、名称、动作与正文上限由 `rewrite` 包常量约束；不能在单条规则中修改响应、WebSocket 帧、HTTP/2 伪头或 TLS 参数。
- 不支持正文解压、字符集转码、正文二进制替换或非文本负载；压缩正文、Trailer、超过上限的正文和字符集不支持的 JSON/表单按规则跳过，不会把解压或截断后的内容写回。
- 只有 `replace`、`json_merge` 与表单动作；XML 不提供结构化树编辑。流式请求正文不执行正文动作，显式二进制正文条件仍可读取原始字节用于匹配。
- Host 动作只修改主机名，保留原始端口，不支持修改端口或 scheme；直连重定位只使用 IPv4，IPv6 目标不用于重路由直连。
- Host 动作可按管理员配置把流量导向其它主机名或 IPv4 目标（未指定地址与当前 fake 前缀除外），没有额外的目标白名单；只应配置可信规则。
- 请求修改配置和 Flow 原始快照可能包含敏感请求头与正文；配置由管理员通过受保护的管理面维护，配置与 Flow 数据应按敏感数据处理。
- 规则校验不把敏感值写入错误；但成功执行的规则与 Flow 差异会展示修改内容，只有需要的管理员才应启用。

## 测试入口

```sh
go test ./internal/httpmedia -count=1
go test ./internal/rewrite -count=1
go test ./internal/config -run TestRequestModification -count=1
go test ./internal/flow -run TestFlow_RequestRewrite -count=1
go test ./internal/proxy -run TestRequestRewrite -count=1
go test ./internal/proxy -run 'TestSSE_FirstEventArrivesBeforeOriginCompletes|TestSSE_ClientDisconnectCancelsOrigin' -count=1
go test ./internal/manager -run 'TestPreviewRequestRules|TestManager_ApplyConfig_RequestRewriteHotReload' -count=1
go test ./internal/rewrite -run '^$' -bench 'Benchmark(JSONMergeChainCore|ApplyJSONMergeChain|LargeBodySkipDecision|ApplyLargeBodySkipped)' -benchmem
node scripts/test-ui.mjs
```

真实浏览器回归使用 `scripts/test-web-e2e.mjs`（Playwright + 合成 RPC 宿主），CI 的 `web-browser` 任务负责执行；本机可用 MCP `dev-browser` 对同一静态页面和模拟宿主手工验证。该脚本不是真实 OpenWrt 或真实数据面流量验证。
