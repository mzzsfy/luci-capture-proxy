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

// MaxErrorBytes 是错误摘要的存储上限，避免错误文本放大 flow 响应。
const MaxErrorBytes = 4 << 10

// 列表摘要的文本上限，用于约束管理面分页响应体积。
const (
	summaryMaxHostBytes     = 255
	summaryMaxMethodBytes   = 32
	summaryMaxPathBytes     = 512
	summaryMaxUpstreamBytes = 128
	summaryMaxErrorBytes    = 256
)

// Flow 是一条被记录的请求/响应；h2 下对应一个 stream。
type Flow struct {
	ID                 string      `json:"id"`
	DeviceMAC          string      `json:"device_mac"`
	Protocol           Protocol    `json:"protocol"`
	HostSource         HostSource  `json:"host_source"`
	Host               string      `json:"host"`
	Method             string      `json:"method"`
	Path               string      `json:"path"`
	Status             int         `json:"status"`
	DurationMS         int64       `json:"duration_ms"`
	RequestBytes       int64       `json:"request_bytes"`
	ResponseBytes      int64       `json:"response_bytes"`
	RequestHeaders     http.Header `json:"request_headers"`
	ResponseHeaders    http.Header `json:"response_headers"`
	RequestBodySample  []byte      `json:"request_body_sample"`
	ResponseBodySample []byte      `json:"response_body_sample"`
	Upstream           string      `json:"upstream"`
	RouteID            string      `json:"route_id"`
	StartedAt          time.Time   `json:"started_at"`
	CompletedAt        time.Time   `json:"completed_at"`
	Error              string      `json:"error"`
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
	StartedAt     time.Time  `json:"started_at"`
	CompletedAt   time.Time  `json:"completed_at"`
	Error         string     `json:"error"`
}

// Query 是 flow 查询条件；零值过滤器不参与过滤。
// DeviceMAC 与 Host 忽略大小写并精确匹配，Upstream 精确匹配；
// Since 包含边界，Until 不包含边界；非正 Limit 不限制数量。
type Query struct {
	DeviceMAC string    `json:"device_mac,omitempty"`
	Host      string    `json:"host,omitempty"`
	Upstream  string    `json:"upstream,omitempty"`
	Since     time.Time `json:"since,omitempty"`
	Until     time.Time `json:"until,omitempty"`
	Offset    int       `json:"offset,omitempty"`
	Limit     int       `json:"limit,omitempty"`
}
