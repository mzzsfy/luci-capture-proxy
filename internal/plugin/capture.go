package plugin

import (
	"fmt"
	"net/http"
	"sort"
	"sync"
)

const (
	// MaxCaptureRecords 是单条 flow 内协议内容记录的硬上限。
	MaxCaptureRecords = 256
	// MaxCaptureKindBytes 是宿主保留的单条内容种类字符串长度上限。
	MaxCaptureKindBytes = 64
	// MaxCaptureAttributeCount 是宿主保留的单条内容属性数量上限。
	MaxCaptureAttributeCount = 16
	// MaxCaptureAttributeKeyBytes 是宿主保留的属性键长度上限。
	MaxCaptureAttributeKeyBytes = 64
	// MaxCaptureAttributeValueBytes 是宿主保留的属性值长度上限。
	MaxCaptureAttributeValueBytes = 256
	// MaxCaptureMetadataBytes 是单条 flow 所有协议内容属性的总字节上限。
	MaxCaptureMetadataBytes = 32 << 10
)

// CaptureStreamKind 标识宿主提供给协议内容插件的流。
type CaptureStreamKind string

const (
	// CaptureStreamHTTPResponse 是 HTTP/1.1 或 HTTP/2 的响应体。
	CaptureStreamHTTPResponse CaptureStreamKind = "http_response"
	// CaptureStreamWebSocketClientToServer 是 WebSocket 握手后的客户端到源站字节流。
	CaptureStreamWebSocketClientToServer CaptureStreamKind = "websocket_client_to_server"
	// CaptureStreamWebSocketServerToClient 是 WebSocket 握手后的源站到客户端字节流。
	CaptureStreamWebSocketServerToClient CaptureStreamKind = "websocket_server_to_client"
)

// CaptureMeta 是宿主在打开协议内容流时提供的只读上下文。
type CaptureMeta struct {
	Kind            CaptureStreamKind
	Protocol        string
	DeviceMAC       string
	Host            string
	Method          string
	Path            string
	Status          int
	RequestHeaders  http.Header
	ResponseHeaders http.Header
}

// CaptureLimits 是单个协议内容流可使用的资源额度。
type CaptureLimits struct {
	// MaxDataBytes 为零且 MaxRecords 为正时仍须创建解析流并保留无数据负载的记录。
	MaxDataBytes int
	MaxRecords   int
}

// CaptureRecord 是协议内容插件解析出的一条结构化内容。
type CaptureRecord struct {
	Kind       string
	Text       bool
	Attributes map[string]string
	Data       []byte
	DataBytes  int64
	Truncated  bool
}

// CaptureStream 接收宿主投喂的只读字节流，并在 Finish 时返回已解析内容。
type CaptureStream interface {
	Write(p []byte)
	Finish() []CaptureRecord
}

// CapturePlugin 判断自己的协议类型并创建只读内容流；不匹配或记录额度为零时返回 nil。
// 数据额度为零但记录额度为正不是拒绝匹配的理由。
type CapturePlugin interface {
	OpenStream(meta CaptureMeta, limits CaptureLimits) CaptureStream
}

// CaptureDefinition 描述一个编译进二进制的协议内容插件。
type CaptureDefinition struct {
	ID          string
	Name        string
	Version     string
	Description string
	Source      string
	Plugin      CapturePlugin
}

var (
	captureRegistryMu sync.Mutex
	captureRegistry   = make(map[string]CaptureDefinition)
)

// Validate 检查协议内容插件元数据与实例。
func (d CaptureDefinition) Validate() error {
	switch {
	case !pluginIDPattern.MatchString(d.ID):
		return fmt.Errorf("插件 ID 非法: %q", d.ID)
	case d.Name == "":
		return fmt.Errorf("插件 %s 缺少名称", d.ID)
	case d.Version == "":
		return fmt.Errorf("插件 %s 缺少版本", d.ID)
	case d.Description == "":
		return fmt.Errorf("插件 %s 缺少描述", d.ID)
	case d.Source == "":
		return fmt.Errorf("插件 %s 缺少来源", d.ID)
	case d.Plugin == nil:
		return fmt.Errorf("插件 %s 缺少协议内容实现", d.ID)
	}
	return nil
}

// RegisterCapture 注册编译期协议内容插件；重复或非法定义视为编程错误。
func RegisterCapture(def CaptureDefinition) {
	if err := def.Validate(); err != nil {
		panic("plugin: " + err.Error())
	}
	captureRegistryMu.Lock()
	defer captureRegistryMu.Unlock()
	if _, exists := captureRegistry[def.ID]; exists {
		panic("plugin: 重复注册 " + def.ID)
	}
	captureRegistry[def.ID] = def
}

// CaptureBuiltins 返回按 ID 排序的协议内容插件只读快照。
func CaptureBuiltins() []CaptureDefinition {
	captureRegistryMu.Lock()
	defer captureRegistryMu.Unlock()
	out := make([]CaptureDefinition, 0, len(captureRegistry))
	for _, def := range captureRegistry {
		out = append(out, def)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
