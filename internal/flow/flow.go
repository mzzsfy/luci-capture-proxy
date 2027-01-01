// Package flow 定义抓包 flow 模型与带保留期的异步持久化存储。
package flow

import (
	"net/http"
	"time"
)

// Protocol 是 flow 的传输协议。
type Protocol string

const (
	// ProtocolHTTP1 表示 HTTP/1.1。
	ProtocolHTTP1 Protocol = "http1"
	// ProtocolH2 表示 HTTP/2。
	ProtocolH2 Protocol = "h2"
	// ProtocolWebSocket 表示 WebSocket。
	ProtocolWebSocket Protocol = "websocket"
)

// Scope 表示一条 Flow 记录是请求记录还是无请求的连接记录。
type Scope string

const (
	// ScopeRequest 表示一次 HTTP 请求/响应记录。
	ScopeRequest Scope = "request"
	// ScopeConnection 表示没有请求且失败或取消的连接记录。
	ScopeConnection Scope = "connection"
)

// PhaseScope 表示阶段属于连接、请求还是响应。
type PhaseScope string

const (
	// PhaseScopeConnection 表示连接建立或上游连接阶段。
	PhaseScopeConnection PhaseScope = "connection"
	// PhaseScopeRequest 表示请求发起阶段。
	PhaseScopeRequest PhaseScope = "request"
	// PhaseScopeResponse 表示响应接收阶段。
	PhaseScopeResponse PhaseScope = "response"
)

// PhaseKind 表示阶段的具体动作。
type PhaseKind string

const (
	// PhaseAccept 表示接受客户端连接。
	PhaseAccept PhaseKind = "accept"
	// PhaseClassify 表示首包分类。
	PhaseClassify PhaseKind = "classify"
	// PhaseClientTLS 表示客户端 TLS 握手。
	PhaseClientTLS PhaseKind = "client_tls"
	// PhaseConnect 表示向上游建立连接。
	PhaseConnect PhaseKind = "connect"
	// PhaseUpstreamTLS 表示上游 TLS 握手。
	PhaseUpstreamTLS PhaseKind = "upstream_tls"
	// PhaseRequest 表示请求发起与发送。
	PhaseRequest PhaseKind = "request"
	// PhaseResponse 表示响应读取与转发。
	PhaseResponse PhaseKind = "response"
	// PhaseStream 表示升级后的双向流。
	PhaseStream PhaseKind = "stream"
	// PhaseClose 表示连接关闭。
	PhaseClose PhaseKind = "close"
)

// PhaseStatus 表示阶段结果。
type PhaseStatus string

const (
	// PhaseSuccess 表示阶段成功。
	PhaseSuccess PhaseStatus = "success"
	// PhaseFailed 表示阶段失败。
	PhaseFailed PhaseStatus = "failed"
	// PhaseCancelled 表示阶段被取消。
	PhaseCancelled PhaseStatus = "cancelled"
	// PhaseClosed 表示连接正常关闭或中途关闭。
	PhaseClosed PhaseStatus = "closed"
)

// Phase 是一次连接或请求生命周期中的单个阶段；同一连接内按 Sequence 递增。
type Phase struct {
	ID            string      `json:"id"`
	ConnectionID  string      `json:"connection_id"`
	RequestID     string      `json:"request_id,omitempty"`
	Scope         PhaseScope  `json:"scope"`
	Kind          PhaseKind   `json:"kind"`
	Status        PhaseStatus `json:"status"`
	Sequence      uint64      `json:"sequence"`
	StartedAt     time.Time   `json:"started_at"`
	CompletedAt   time.Time   `json:"completed_at"`
	DurationMS    int64       `json:"duration_ms"`
	Error         string      `json:"error,omitempty"`
	Host          string      `json:"host,omitempty"`
	Method        string      `json:"method,omitempty"`
	Path          string      `json:"path,omitempty"`
	StatusCode    int         `json:"status_code,omitempty"`
	RequestBytes  int64       `json:"request_bytes,omitempty"`
	ResponseBytes int64       `json:"response_bytes,omitempty"`
	Upstream      string      `json:"upstream,omitempty"`
	RouteID       string      `json:"route_id,omitempty"`
}

// Connection 是一条客户端连接的元数据、阶段时间线与请求摘要。
type Connection struct {
	ID          string      `json:"id"`
	DeviceMAC   string      `json:"device_mac"`
	Protocol    Protocol    `json:"protocol"`
	HostSource  HostSource  `json:"host_source"`
	Host        string      `json:"host"`
	StartedAt   time.Time   `json:"started_at"`
	CompletedAt time.Time   `json:"completed_at"`
	DurationMS  int64       `json:"duration_ms"`
	Status      PhaseStatus `json:"status,omitempty"`
	Error       string      `json:"error,omitempty"`
	Phases      []Phase     `json:"phases,omitempty"`
	Requests    []Summary   `json:"requests,omitempty"`
	// PhaseCount 与 RequestCount 是截断前的总条数；仅详情组装时填充。
	PhaseCount        int  `json:"phase_count,omitempty"`
	RequestCount      int  `json:"request_count,omitempty"`
	PhasesTruncated   bool `json:"phases_truncated,omitempty"`
	RequestsTruncated bool `json:"requests_truncated,omitempty"`
}

// ContentDirection 是协议内容在客户端与源站之间的方向。
type ContentDirection string

const (
	// ContentClientToServer 表示客户端到源站。
	ContentClientToServer ContentDirection = "client_to_server"
	// ContentServerToClient 表示源站到客户端。
	ContentServerToClient ContentDirection = "server_to_client"
)

// HostSource 是 flow 主机名的来源。
type HostSource string

const (
	// HostSourceFake 表示来自 fake 映射。
	HostSourceFake HostSource = "fake"
	// HostSourceSNI 表示来自 TLS SNI。
	HostSourceSNI HostSource = "sni"
	// HostSourceHost 表示来自 HTTP Host 或 authority。
	HostSourceHost HostSource = "host"
	// HostSourceIPSAN 表示来自 IP-SAN 解密后的 Host 或 authority。
	HostSourceIPSAN HostSource = "ip_san"
)

// UpstreamDirect 表示 flow 未经代理直连上游。
const UpstreamDirect = "direct"

// UpstreamProxy 标记实际经由代理的连接，与用户配置的名称无关。
const UpstreamProxy = "proxy"

// MaxErrorBytes 是错误摘要的存储上限，避免错误文本放大 flow 响应。
const MaxErrorBytes = 4 << 10

// ProtocolContent 是协议内容插件解析出的一条结构化内容。
type ProtocolContent struct {
	Plugin     string            `json:"plugin"`
	Direction  ContentDirection  `json:"direction"`
	Kind       string            `json:"kind"`
	Text       bool              `json:"text,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Data       []byte            `json:"data,omitempty"`
	DataBytes  int64             `json:"data_bytes"`
	Truncated  bool              `json:"truncated,omitempty"`
}

// 列表摘要的文本上限，用于约束管理面分页响应体积。
const (
	summaryMaxHostBytes     = 255
	summaryMaxMethodBytes   = 32
	summaryMaxPathBytes     = 512
	summaryMaxUpstreamBytes = 128
	summaryMaxErrorBytes    = 256
)

// 连接详情只保留最近的阶段与请求摘要，避免长连接响应无限增长。
const (
	connectionDetailPhaseLimit   = 64
	connectionDetailRequestLimit = 50
	connectionDetailMaxBytes     = 64 << 10
)

// Flow 是一条被记录的请求/响应；h2 下对应一个 stream。连接级 Flow 表示没有请求且失败或取消的连接。
type Flow struct {
	ID                 string            `json:"id"`
	DeviceMAC          string            `json:"device_mac"`
	Protocol           Protocol          `json:"protocol"`
	HostSource         HostSource        `json:"host_source"`
	Host               string            `json:"host"`
	Method             string            `json:"method"`
	Path               string            `json:"path"`
	Status             int               `json:"status"`
	DurationMS         int64             `json:"duration_ms"`
	RequestBytes       int64             `json:"request_bytes"`
	ResponseBytes      int64             `json:"response_bytes"`
	RequestHeaders     http.Header       `json:"request_headers"`
	ResponseHeaders    http.Header       `json:"response_headers"`
	RequestBodySample  []byte            `json:"request_body_sample"`
	ResponseBodySample []byte            `json:"response_body_sample"`
	Upstream           string            `json:"upstream"`
	UpstreamKind       string            `json:"upstream_kind,omitempty"`
	RouteID            string            `json:"route_id"`
	StartedAt          time.Time         `json:"started_at"`
	CompletedAt        time.Time         `json:"completed_at"`
	Error              string            `json:"error"`
	ProtocolContent    []ProtocolContent `json:"protocol_content,omitempty"`
	// ProtocolContentTruncated 表示协议内容因数据预算或记录上限未完整记录。
	ProtocolContentTruncated bool `json:"protocol_content_truncated,omitempty"`
	// Rewritten 表示发给上游的请求与客户端原始请求存在净差异。
	Rewritten bool `json:"rewritten,omitempty"`
	// RequestRewrite 记录命中的规则和原始请求快照，仅在规则命中或请求被修改时存在。
	RequestRewrite *RequestRewrite `json:"request_rewrite,omitempty"`
	// ConnectionID 关联同一客户端连接下的请求、连接记录与阶段。
	ConnectionID string `json:"connection_id,omitempty"`
	// Scope 区分请求记录与无请求的连接记录。
	Scope Scope `json:"scope,omitempty"`
	// Connection 仅在详情查询时组装，不写入 flows 桶。
	Connection *Connection `json:"connection,omitempty"`
}

// RequestRewriteRule 是单条规则的执行结果。
type RequestRewriteRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Outcome string `json:"outcome"`
	Message string `json:"message,omitempty"`
}

// OriginalRequest 是修改前的请求快照；实际转发内容保存在 Flow 的请求字段中。
type OriginalRequest struct {
	Host              string      `json:"host"`
	Method            string      `json:"method"`
	Path              string      `json:"path"`
	RequestHeaders    http.Header `json:"request_headers"`
	RequestBodySample []byte      `json:"request_body_sample,omitempty"`
	RequestBodyBytes  int64       `json:"request_body_bytes,omitempty"`
}

// RequestRewrite 保存规则结果和原始请求差异，避免为未修改请求复制快照。
type RequestRewrite struct {
	Rules        []RequestRewriteRule `json:"rules,omitempty"`
	Original     *OriginalRequest     `json:"original,omitempty"`
	BodyModified bool                 `json:"body_modified,omitempty"`
}

// Summary 是 flow 列表的轻量视图，不包含头部与正文采样。
type Summary struct {
	ID            string     `json:"id"`
	DeviceMAC     string     `json:"device_mac"`
	Protocol      Protocol   `json:"protocol"`
	HostSource    HostSource `json:"host_source"`
	Host          string     `json:"host"`
	Method        string     `json:"method"`
	Path          string     `json:"path"`
	Status        int        `json:"status"`
	DurationMS    int64      `json:"duration_ms"`
	RequestBytes  int64      `json:"request_bytes"`
	ResponseBytes int64      `json:"response_bytes"`
	Upstream      string     `json:"upstream"`
	UpstreamKind  string     `json:"upstream_kind,omitempty"`
	StartedAt     time.Time  `json:"started_at"`
	CompletedAt   time.Time  `json:"completed_at"`
	Error         string     `json:"error"`
	Rewritten     bool       `json:"rewritten,omitempty"`
	ConnectionID  string     `json:"connection_id,omitempty"`
	Scope         Scope      `json:"scope,omitempty"`
}

// Query 是 flow 查询条件；零值过滤器不参与过滤。
// DeviceMAC、Host 与 Method 忽略大小写并精确匹配，Upstream 精确匹配；
// Status 匹配状态码、状态类别或错误条件，Keyword 只搜索 Host 与 Path；
// Since 包含边界，Until 不包含边界；非正 Limit 不限制数量。
type Query struct {
	DeviceMAC string    `json:"device_mac,omitempty"`
	Host      string    `json:"host,omitempty"`
	Upstream  string    `json:"upstream,omitempty"`
	Method    string    `json:"method,omitempty"`
	Protocol  Protocol  `json:"protocol,omitempty"`
	Status    string    `json:"status,omitempty"`
	Keyword   string    `json:"keyword,omitempty"`
	Since     time.Time `json:"since,omitempty"`
	Until     time.Time `json:"until,omitempty"`
	Offset    int       `json:"offset,omitempty"`
	Limit     int       `json:"limit,omitempty"`
}
