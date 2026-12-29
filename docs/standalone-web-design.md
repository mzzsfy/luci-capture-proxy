# 独立 Web 控制台与精简 LuCI 设计

## 目标

将设备、上游、路由、Flows、插件、诊断与业务抓包参数迁入 manager 进程内托管的独立 Web 控制台，登录后才能管理。LuCI 只保留一个“基础设置”页面：服务启动开关、捕获总开关、Web 监听地址、管理员用户名与密码、打开独立 Web 的入口。服务安装后不自动启动，每次路由器重启后保持关闭；启动开关只控制当前运行，不设置开机自启。

Web 管理员密码由 LuCI 管理。配置只保存 bcrypt 哈希；未配置密码时 manager 启动生成随机密码，只在本次启动日志打印一次明文。后续启动不再打印，任何管理接口都不能读回密码或哈希。

## 范围

- 独立 Web：概览、设备、上游与路由、Flows、插件、诊断、业务设置（网络、DNS、代理、限制、Flows、插件默认值、MCP）。
- 独立 Web：登录、退出、会话、密码/用户名变更后的会话失效。
- LuCI：一个基础设置页面，提供服务状态/启停、捕获总开关、Web 凭据与打开独立 Web 的入口。
- 服务生命周期：默认不启动；LuCI 启动开关只控制当前运行，不写入开机自启；安装与升级后移除已有 rc.d 自启链接。
- 管理面：保留 Unix socket JSON RPC，供 `capture-proxy rpc` 与外部本地管理使用；独立 Web 迁移不改变原有业务方法、MCP 的接入方式、鉴权与安全边界，MCP 工具面以本文更新后的清单为准。
- 打包：Web 静态资源嵌入 manager 二进制，不增加常驻进程，不修改 init 启停顺序。

不在本次范围：Web HTTPS 与 Web 服务器证书管理、反向代理子路径、多管理员/多角色、运行时加载协议插件、LuCI 继续承载业务页面。

## 架构

```text
浏览器
  ├─ LuCI 基础设置页（LuCI 会话）
  │    ├─ rpcd 白名单 get_basic / apply_basic
  │    │    └─ /usr/bin/capture-proxy rpc --rpcd <method> ──> Unix socket POST /rpc
  │    └─ rpcd 服务方法 service_status / service_start / service_stop
  │         └─ /etc/init.d/capture-proxy（状态查询直接读 procd 且不启动 Go；正常启动同步交给 init，停止与残留清理后台执行）
  └─ 独立 Web 控制台（Web 会话 Cookie + CSRF）
       ├─ 静态资源（manager 内嵌）
       ├─ 认证接口 /api/login /api/logout /api/session
       └─ POST /api/rpc ──> manager 既有 JSON RPC 分发

manager
  ├─ 配置与哈希（internal/config）
  ├─ 认证会话与 HTTP 服务（internal/web）
  └─ 既有抓包核心、flow、MCP、Unix socket RPC
```

`internal/config` 负责 Web 配置字段、密码策略、bcrypt 哈希与脱敏；`internal/web` 只负责 HTTP、登录、会话、CSRF、安全响应头与静态资源，不包含业务逻辑；`internal/manager` 负责线程安全地托管 Web 监听、复用既有 RPC 分发、把凭据变更同步给 Web 会话，并在状态与管理接口中暴露脱敏数据。

rpcd 专用的 `rpc --rpcd` 从标准输入读取 JSON 参数，只剥离顶层 `ubus_rpc_session`。其余字段仍由 manager 严格校验，未知字段（包括嵌套的同名字段）会被拒绝。普通 `rpc --stdin` 不做该处理。

新增依赖 `golang.org/x/crypto`（bcrypt）；不复用或手写密码哈希、不引入前端构建工具或不必要的框架。

## 配置模型

`Config` 新增：

```text
web:
  listen         string  默认 ":9876"
  username       string  默认 "admin"
  password_hash  string  仅持久化与内部校验，API 永不返回
  password_set   bool    仅 API 派生字段，不持久化
```

规则：

- `listen` 允许空主机（绑定全部地址）、`localhost` 或 IPv4/IPv6 字面量，端口范围 0–65535；`0` 表示系统分配端口，状态接口返回实际监听地址。默认值是 `:9876`。
- `username` 去除首尾空白后为 1–64 字节合法 UTF-8，不含控制字符。
- 新密码至少 8 个字符、最多 72 字节、合法 UTF-8、不含控制字符且不能全为空白。使用 bcrypt 默认成本生成哈希；明文不写入配置。
- 启动时若 `password_hash` 为空：生成随机密码（加密随机源，base64url），生成哈希，保存配置，然后以 warning 日志打印一次用户名、密码与监听地址。保存失败则启动失败，避免输出未保存的密码。已有哈希时不再生成、不再打印。
- `get_config`、`apply_config` 的 `config.web` 和 `get_basic`、`apply_basic` 的 `web` 用 `password_set` 表示是否已设置密码。响应中省略 `password_hash`，不返回空哈希或明文。`status.web` 与基础设置的 `web_status` 只描述运行状态，不含 `password_set`。
- 普通 `apply_config` 不能改变 Web 密码哈希：提交的 `password_hash` 若非空且与当前不同则拒绝，否则保留当前值。密码只能通过基础设置提交的新密码明文路径设置。
- 基础设置提交时密码留空表示保持当前哈希；非空表示替换为新密码。用户名或哈希变化后，所有 Web 会话立即失效。
- 旧配置文件没有 `web` 字段时按默认值解码，随后在首次启动生成随机密码并保存。

## 管理接口

### 基础设置专用方法

`get_basic` 无参数，返回：

```text
revision, capture_enabled,
web: { listen, username, password_set },
web_status: { running, listen, bound_listen, last_error, restart_required }
```

`apply_basic` 参数：

```text
expected_revision, capture_enabled,
web: { listen, username, password }
```

`apply_basic` 替换整组基础设置，不是局部补丁。用 `get_basic` 的 `revision` 填写 `expected_revision`，提交捕获总开关、已保存的 Web 监听地址、用户名与可选新密码；不修改的项也要带上原值，密码除外。不要回传只读字段 `revision`、`web.password_set` 或 `web_status`。成功返回更新后的 `get_basic` 结构。

manager 以当前完整配置为底稿，沿用既有配置事务、版本冲突与持久化流程。基础设置不能修改设备、插件、网络等其它字段，因此关闭安全基线等风险确认不会经由 LuCI 基础页触发。

`get_basic` 与 `apply_basic` 加入 manager RPC，并进入 rpcd 包装脚本与 LuCI ACL；独立 Web 的认证会话中的 `/api/rpc` 可调用完整管理 RPC，Unix socket 保持完整方法集。

### 服务状态与启停

服务控制是 rpcd 包装脚本的独立方法，不是 manager RPC，因此服务未启动时也能查询和启动。ACL 读权限允许 `get_basic`、`service_status`，写权限允许 `apply_basic`、`service_start`、`service_stop`。

- `service_status`：无参数。直接查询 procd 实例状态，不执行 init 脚本且不启动 Go；返回 `running` 与 `active`。`running` 表示 manager 实例运行，`active` 表示 manager 或 guard 的 procd 实例条目仍存在，包括 `running=false` 的等待重启实例，供停止与残留清理期间轮询。停止流程执行 init 时会持有 procd 锁，因此状态查询不能复用 init 的 `running` 动作，否则轮询会被正在进行的停止阻塞；实例 JSON 无法解析时查询失败。
- `service_start`：无参数。manager 已运行时幂等返回 `started=true` 与 `already_running=true`；没有实例时（`running=false` 且 `active=false`）同步调用 init `start` 并快速返回 `started=true`；仍有实例但 manager 未运行时（如仅 guard 残留或等待 procd 重启）由后台先停止再启动，返回 `started=true` 与 `pending=true`。它不调用 `enable`，不改变 rc.d 开关。
- `service_stop`：无参数。没有任何实例时幂等返回 `stopped=true` 与 `already_stopped=true`；仍有实例时在后台调用 init 停止并立即返回 `stopping=true`，调用方轮询 `running` 与 `active` 都为 `false` 才视为停稳；这也会清理等待 procd 重启的实例并取消其待重启状态。
- rpcd 的 exec 插件有执行时限，停止等待可能超过该时限；启停类方法不得在插件进程内同步等待 manager 与 guard 清理，正常启动的无实例分支直接调用 init `start`。基础设置页为启停请求保留显式 RPC 超时，并用覆盖 init 的 manager 停止等待、guard 清理等待与 procd `term_timeout` 的状态轮询窗口等待停稳；自动测试校验该窗口大于这些 init 常量之和。
- 同一时间仅进行一次启停操作；页面在操作期间禁用开关，直接调用方应轮询到终态后再发起下一次操作。停止尚未完成时调用 `service_start` 可能因 manager 仍在运行而返回 `already_running`，不能据此认为服务保持运行。
- 不可用或失败时沿用 `{"error":{"code","message"}}`，可能的代码为 `service_unavailable`（init 脚本不可用、procd 查询失败或 JSON 解析失败）、`service_start_failed`。后台清理、后台停止或残留清理后的后台启动失败由轮询超时反映；响应不包含运行日志、令牌或配置。

安装脚本不再调用会自动 `enable` 并 `start` 服务的包管理 helper；安装或升级时先停止运行中的旧服务，再执行 `disable` 清除 rc.d 自启链接，之后重载 rpcd。否则旧版本遗留的 rc.d 链接会让升级后仍自动启动。服务开关不写开机自启，重启后必须再次手动启动。

### 独立 Web HTTP API

接口错误返回 JSON，例如 `{"error":{"code":"unauthorized","message":"未登录或会话已过期"}}`。业务 RPC 沿用 manager 的既有状态码映射，详见 [管理接口](management-api.md)。

| 方法与路径 | 认证 | 说明 |
|---|---|---|
| `GET /`、`GET /assets/*` | 无 | 登录页/应用壳与静态资源；禁止目录列表 |
| `GET /api/session` | 无 | 已登录返回用户名与 CSRF 令牌，未登录返回 `authenticated=false` |
| `POST /api/login` | 无 | 校验用户名密码，签发会话 Cookie 与 CSRF 令牌；受失败限流 |
| `POST /api/logout` | 会话 + CSRF | 删除当前会话并清除 Cookie |
| `POST /api/certificate/qr` | 会话 + CSRF | 签发仅用于下载 CA 根证书的短时链接，返回链接、二维码 PNG data URI 与到期时间 |
| `GET /api/certificate/<token>` | 下载凭证 | 返回 CA 根证书 PEM；凭证无效、过期或被撤销时统一 404 |
| `POST /api/rpc` | 会话 + CSRF | 复用 manager JSON RPC；调用方不需要 Unix socket |

安全约束：

- Cookie：`HttpOnly`、`SameSite=Strict`、`Path=/`。浏览器按 `Expires` 与 `Max-Age` 自然过期；成功退出时服务端显式清除 Cookie。当前 Web 为 HTTP 明文，不设置 `Secure`，不得暴露到不可信网络。
- 会话：随机 256 位标识，仅存于 manager 内存；固定有效期（24 小时），重启即全部失效。CSRF 令牌随会话生成，只能通过同源已认证接口读取。
- 失败限流：按连接远端地址计数，短时间多次失败后返回 429 与 `Retry-After`，成功登录清除计数；用户名错误与密码错误返回同一错误与相近耗时。
- 登录、RPC、退出均不使用 `Access-Control-Allow-*`。禁止缓存 API 与登录响应。
- HTTP 服务设置读头超时、读写超时与空闲超时；登录请求限制请求体大小，避免占用资源。
- 所有响应附加 CSP（脚本仅同源，禁止内联脚本与 eval）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`。
- 证书下载凭证由加密随机数生成，只在内存保存，按短时有效期失效；同一会话重新申请二维码、退出登录、Web 用户名或密码变更、manager 重启时撤销。凭证不是登录会话，不能调用管理 RPC。二维码申请响应只返回本次签发的短时下载地址（含下载凭证，按敏感信息处理）、二维码与到期时间，不包含证书正文；服务端日志不记录凭证或证书正文。下载响应仍使用 `no-store` 与统一安全头。
- 证书下载路径严格匹配 `/api/certificate/<token>`；无效、过期、重新申请、退出登录、凭据变更或重启 manager 后的凭证都返回 404，不区分失败原因。二维码仅编码带下载凭证的短时下载地址，不是管理会话；PNG 以 data URI 展示，不引入第三方二维码服务或内联 SVG。
- 静态资源嵌入二进制；服务端只服务明确文件，不暴露目录，不缓存 HTML/API。

## 监听生命周期

- 服务未启动时 manager、独立 Web 与 MCP 均不存在；LuCI 基础设置页只调用服务方法，不调用 `get_basic`，因此不会为了读取页面而启动 Go。启动成功并等待 manager 管理接口就绪后，页面才读取基础设置并显示捕获与 Web 状态。
- manager 启动时在抓包核心与管理 RPC 之后启动 Web 监听；绑定失败只记录错误并在状态中显示，不阻止抓包启动。独立 Web 是功能入口，但抓包与管理可用性不因端口冲突整体失效。
- `status.web.listen` 是实例启动时采用的配置，`status.web.bound_listen` 是实际套接字地址（配置端口为 0 时用系统分配的端口）。仅当实例存在且其 `listen` 与已保存的 `web.listen` 不同时，`restart_required` 才为 `true`。绑定失败时没有实例，标志为 `false`；应根据 `running=false` 和 `last_error` 排查，修复后仍需重启 manager。
- 修改 Web 监听地址不热迁移监听器，保存后需要重启 manager；用户名或密码哈希变化时即时更新 Web 凭据并使旧会话失效。启动时读取当前配置监听。
- manager 停止时先停止接收新请求，再在超时内关闭 Web 服务；进程退出不保留会话。

## 独立 Web 前端

- 保留现有原生 JS DOM 代码作为业务页基础，去掉 LuCI `require` 与 LuCI 全局依赖。新增自有轻量运行时提供元素构造、DOM 内容替换、通知、可访问模态框和页面视图注册；页面脚本作为自包含静态文件加载。
- 不引入前端框架、TypeScript 构建链或打包器。静态资源嵌入 Go 二进制，Web 由 manager 托管，不新增 Web 进程；procd 仍启动 manager 和 guard 两个实例。Node 仅用于测试。
- `common.js` 通过同源 `/api/rpc` 发送 `{method, params}`，请求头带 `X-CSRF-Token`。页面启动时通过 `/api/session` 检查会话，未认证则显示登录页。会话自然过期或凭据变化不会主动通知已打开的页面；下一次当前视图的 RPC 或退出请求收到 401 `unauthorized` 或 403 `csrf_failed` 时，清空管理视图并回到登录页，不自动重放写入。
- 切页时按视图版本隔离在途 RPC，退出或切换会话后忽略旧会话的迟到响应。旧页面的结果或错误不能覆盖当前页面、重新打开弹窗或使新会话退出；忽略响应不代表撤销服务端已执行的操作。
- 概览与设置页的 CA 区块提供普通下载和“扫码下载 CA 根证书”。扫码弹窗展示二维码、到期时间、可复制的下载地址及 iOS/Android 信任前提；当前页面经回环地址打开时不申请手机不可访问的链接，而是提示改用 LAN 地址。二维码申请按视图版本隔离，切页后的迟到响应不能打开弹窗。
- 设置页的“MCP 只读分析”区块内嵌折叠式接入教程，按已保存监听推导 MCP 地址，处理通配监听、回环监听和重启提示，并提供 Claude Code、Cursor 与 DSH Connectors 配置。教程只展示不可用的占位令牌，不回显已保存令牌；复制地址或配置通过 Clipboard API 或本地回退完成。
- 登录页不显示默认密码或当前密码，只提供用户名/密码输入，并说明忘记密码需在路由器 LuCI“服务 → 抓包代理”页面中重置。成功退出后返回登录页。
- 顶部提供控制台导航、当前用户名与退出；使用哈希路由 `/#/overview`、`/#/devices`、`/#/upstreams`、`/#/flows`、`/#/plugins`、`/#/diagnose`、`/#/settings`，刷新可恢复页面。
- 独立 Web 设置页保留业务配置，不含捕获总开关、Web 监听、用户名或密码；概览移除全局捕获开关，只保留状态展示。
- 视图模块保持“加载数据 → 构建 DOM”的职责划分；错误态使用页面内提示并提供重载动作；删除/关闭安全基线等危险操作继续要求确认。

## LuCI 精简

- LuCI 菜单只在“服务”下注册一个“抓包代理”入口（视图路径 `capture-proxy/basic`，页面内容为基础设置）；不创建自定义顶层菜单。页面展示服务启动开关与服务状态、捕获总开关、Web 监听地址、管理员用户名、密码设置状态与密码输入、Web 运行状态与“打开独立 Web”链接。
- 页面先查询 `service_status`。服务关闭时不构建基础设置表单，不发送 `get_basic`；只展示服务开关和未启动说明。开关按钮不会设置开机自启，页面明确提示设备重启后保持关闭。
- 打开开关调用 `service_start` 后，在有限时间内轮询 `service_status` 与 `get_basic`，直到 manager 就绪并可读取基础设置；返回 `pending` 的残留清理使用覆盖 init 停止与 procd 强制终止预算的更长轮询窗口。启动失败或超时会重新同步服务状态，展示错误和恢复入口；此时仍可关闭服务。
- 关闭开关调用 `service_stop` 后轮询 `service_status` 的 `running` 与 `active`，两者都为 `false`（实例清理完成）才清除页面中的配置与 Web 入口。停止过程可能等待 init 脚本清理网络规则，期间开关与保存操作禁用并显示停止中；后台停止不占用 rpcd 插件的同步执行时限。
- 如果服务已启动但读取基础设置失败，页面保留服务开关并显示配置读取错误和“重新加载”，允许直接停止服务。
- 密码输入留空不修改；显示 `password_set` 状态，不读取或回显密码。监听地址变化保存后提示需重启 manager；运行中的 Web 监听地址与已保存值不一致时也显示该提示。
- “打开独立 Web”链接使用 `get_basic.web_status.bound_listen` 的实际地址与端口；通配监听时使用当前 LuCI 主机名。Web 未运行、实际监听地址无效、无法确定主机名，或仅监听回环而当前 LuCI 主机不是回环时，显示原因而不提供链接。
- 旧 LuCI 功能视图、菜单、rpcd/ACL 业务方法移除，旧文件先用 `mv` 备份到任务工作区再删除；静态测试同步改为断言仅一个基础设置页，rpcd 只列基础设置与服务启停方法。
- 独立 Web 的所有页面即使绕过 LuCI 直接访问也必须经过 Web 会话认证。

## BDD 验收场景

### WEB-01 首次启动生成随机密码

- Given 配置文件没有 Web 密码哈希
- When manager 启动
- Then 配置文件中保存的是有效 bcrypt 哈希且不含明文
- And 启动日志只打印一次用户名与随机密码，日志中的密码可用于登录
- And `get_config` 返回 `config.web.password_set=true`，不包含 `password_hash` 字段；`status.web` 不包含 `password_set`

### WEB-02 后续启动不重复打印

- Given 配置文件已有 Web 密码哈希
- When 再次启动 manager
- Then 不生成新密码、日志不出现生成密码记录，原密码仍可登录

### WEB-03 登录与会话

- Given Web 服务已启动且配置了已知用户名和密码
- When 用正确用户名密码调用登录接口
- Then 返回 HttpOnly、SameSite=Strict 会话 Cookie 与 CSRF 令牌
- And 会话接口返回当前用户，错密码返回统一 401 且不签发 Cookie
- And 多次失败后返回 429 与重试时间，成功登录后清除失败计数

### WEB-04 认证与 CSRF 边界

- Given 未登录或 CSRF 令牌缺失/错误
- When 调用 `/api/rpc` 或退出接口
- Then 未登录返回 401，已登录但 CSRF 错误返回 403，不执行管理方法
- And 合法会话与 CSRF 可从 `/api/rpc` 调用既有管理方法并得到原有结果

### WEB-05 凭据变更与失效

- Given 已有有效 Web 会话
- When 通过 `apply_basic` 或 `apply_config` 只改用户名
- Then 旧会话立即失效，旧用户名不能登录，新用户名配合原密码可登录
- When 通过 `apply_basic` 把密码改成不同的新密码
- Then 旧会话立即失效，当前用户名配合旧密码不能登录，配合新密码可登录
- And 仅修改其它配置不会使有效会话失效

### WEB-06 会话过期与退出

- Given 已登录会话
- When 超过会话有效期
- Then Cookie 自然过期，`/api/session` 返回 `authenticated=false`，后续 RPC 返回 401，不额外发送清除 Cookie 的响应头
- When 有效会话携带正确 CSRF 令牌主动退出
- Then 服务端删除当前会话并显式清除 Cookie，前端立即回到登录页，再用旧会话调用 RPC 返回 401

### WEB-07 启动绑定失败

- Given 配置的 Web 监听地址已被占用
- When manager 启动
- Then 抓包核心与管理 RPC 继续就绪，Web 未运行
- And `running=false`、`last_error` 非空且 `restart_required=false`，基础设置页显示错误；排除绑定错误后仍需重启 manager

### WEB-08 监听变更需重启

- Given Web 已在旧地址监听
- When 保存新的 Web 监听地址
- Then 当前监听地址不变，状态标记需要重启，重启 manager 后使用新地址

### WEB-09 密码只存哈希且不可经普通配置改写

- Given Web 已有密码哈希
- When 通过 `get_config` 读取或提交不含新密码的完整配置
- Then 响应不包含哈希，密码哈希保持不变
- And 提交不同的 `password_hash` 被拒绝
- And 基础设置提交新密码后配置只保存新哈希，Web 登录使用新密码

### WEB-10 基础设置权限收窄

- Given rpcd 与 ACL 配置
- When LuCI 查询方法列表或执行基础设置保存
- Then 只暴露 `get_basic`、`apply_basic` 与 `service_status`、`service_start`、`service_stop`，其它管理方法不可经由 rpcd 调用
- And 服务状态方法只读，服务启停方法需要写权限
- And 基础设置保存不能改变设备、插件、上游或 MCP 配置

### WEB-11 LuCI 单页与独立 Web 入口

- Given manager 已就绪
- When 打开 LuCI“服务 → 抓包代理”页面
- Then 菜单只在“服务”下注册一个“抓包代理”入口，不创建自定义顶层菜单，且只有一个基础设置页，展示服务开关、捕获开关、Web 监听、用户名、密码设置状态和运行状态
- And Web 运行且可推导入口时，链接使用实际绑定的端口，通配监听使用当前 LuCI 主机名
- And 监听地址或用户名变化后保存成功，密码留空不改变原密码
- And Web 未运行、实际监听地址无效、无法确定主机名，或仅监听回环而 LuCI 主机不是回环时，显示原因而不提供链接

### WEB-12 静态资源与安全头

- Given Web 服务运行
- When 请求首页、脚本资源与 API
- Then 首页与脚本可用、目录不可列出、API 与 HTML 禁止缓存
- And 响应包含 CSP、nosniff、禁止 iframe 与 no-referrer

### WEB-13 独立 Web 页面与登录门禁

- Given 未登录的浏览器
- When 访问独立 Web 页面或直接访问页面路由
- Then 先显示登录页，不展示管理数据
- And 登录后可进入概览、设备、上游、Flows、插件、诊断与设置页，退出后返回登录页
- And 当前视图下一次 RPC 或退出请求返回 401 `unauthorized` 或 403 `csrf_failed` 时，清空管理内容并回到登录页，不重放写入
- And 切页或退出后，旧页面或旧会话的在途 RPC 返回时不再显示其内容或错误

### WEB-14 业务功能不丢失

- Given 已登录独立 Web
- When 打开原有七个业务页面并执行既有操作
- Then 原有 Flows 协议内容展示、风险确认、版本冲突重载、MCP 令牌只写、上游密码保留等行为保持可用

### WEB-15 监听异常与服务关闭

- Given manager 正在运行并托管 Web
- When manager 正常停止
- Then 不再接受 Web 连接，服务等待在途请求退出，监听与 goroutine 释放

### WEB-16 短时二维码下载根证书

- Given 已登录独立 Web 且服务可读取 CA 根证书
- When 概览或设置页申请证书二维码，并用手机扫描下载
- Then 二维码响应包含短时下载地址、可解码 PNG 数据 URI 和到期时间，不包含证书正文
- And 有效凭证可在无 Cookie 情况下重复下载 CA 根证书，响应为证书类型、附件文件名并带 `no-store` 与统一安全头
- And 凭证过期、同会话重新申请、退出登录、Web 凭据变更或重启 manager 后都返回 404，未知或畸形凭证同样不泄露状态
- And 未登录、缺少正确 CSRF、非 POST 或带未知字段的申请均被拒绝
- And 控制台在回环地址打开时不申请不可达链接并提示改用局域网地址

### WEB-17 MCP 接入教程

- Given 设置页已保存 MCP 启用状态与监听地址
- When 用户展开“MCP 接入教程”
- Then 页面展示可推导的 Streamable HTTP 地址、Bearer 认证要求、启用/监听变更需重启的提示、常见问题，以及 Claude Code、Cursor、DSH Connectors 的配置示例与复制操作
- And 通配监听在 LAN 页面使用当前主机名，在回环页面显示需替换的 LAN 地址占位符；回环监听提示仅同机可访问
- And 示例只使用占位令牌，不回显已保存令牌；未启用或未监听时明确提示先保存并重启
- And 教程列出 `status`、`devices`、`clients`、`plugins`、`flows`、`diagnose` 六个只读工具及用途；验证示例覆盖状态/设备查询、flows 过滤与统计、诊断，DSH 连接测试提示为上述六个只读工具
- And 独立文档列出客户端接入步骤、验证、401/400/404/405/连接失败排错和令牌轮换安全边界

### WEB-18 服务启动开关

- Given 安装包刚安装且设备已重启
- When 打开 LuCI 基础设置页
- Then 服务处于关闭状态，不监听独立 Web 与 MCP，也不存在 manager 进程
- And 页面只查询服务状态，不调用会启动 Go 的 `get_basic`
- When 打开“运行服务”开关
- Then 服务启动，页面在管理接口就绪后加载基础设置并显示独立 Web 入口
- When 关闭开关
- Then manager 与 guard 在 init 脚本的清理流程后停止，独立 Web 与 MCP 不再监听，页面回到未启动状态
- And 停止与残留清理异步安排 init 操作并快速返回；正常启动调用 init `start`
- And 页面轮询 `running` 与 `active` 直到实例清理完成；`active` 按 manager/guard 实例条目是否存在计算，覆盖等待 procd 重启的实例；等待窗口覆盖 init 停止与 procd 强制终止预算且不依赖 rpcd 插件同步执行
- And 该开关不创建 rc.d 自启链接；设备重启后服务仍保持关闭

## 测试与交付

- Go 单元测试：配置默认值/校验/哈希与脱敏、会话与限流、HTTP 认证/CSRF/头/静态资源/并发、证书二维码签发/下载/撤销/过期/请求校验、manager 启停与状态。
- 集成测试：真实 manager 启动后通过 HTTP 登录并调用 RPC；密码变更导致旧会话失效；绑定失败降级；生成密码只打印一次。
- Node 静态与模拟测试：rpcd/ACL/单页菜单、服务关闭时不读取配置、开关启停与就绪轮询、服务状态按实例条目存在性计算 `active`、启停等待窗口覆盖 init 停止与 procd 终止预算、安装脚本禁止自动启动、基础设置交互、独立 Web 运行时、证书扫码弹窗与迟到响应隔离、MCP 六工具与教程地址推导及复制回退、现有页面行为回归。
- 登录与浏览器验收：在隔离的 OpenWrt rootfs 内用首次随机密码通过 HTTP 登录，避免将启动日志中的明文带入浏览器录制。另用有头浏览器验证 LuCI 重置密码、新凭据登录独立 Web、主要页面和移动端宽度。
- 打包与运行回归：重建 IPK，验证嵌入 Web 资源的安装文件、权限与 OpenWrt rootfs 下 manager 启动/停止、Web 登录、数据面清理。
- 提交前执行默认与无标签全仓测试、Go 1.23 容器四标签 race/vet、独立审查；只提交计划内文件。

## 已知边界

- Web 使用 HTTP；管理员密码在局域网明文传输。默认监听所有接口，部署者需确保 9876 不被暴露到不受信网络。
- 用户名或密码变更导致所有会话失效，包括当前浏览器之外的会话；监听地址变更需要重启 manager。
- 会话仅存内存，manager 重启或崩溃后需要重新登录。
- 基础设置通过 rpcd 调用 manager；manager 未运行时服务开关仍可查询和操作，但配置只能启动服务后再读写，或离线编辑配置文件。
