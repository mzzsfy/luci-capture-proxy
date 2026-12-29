package mcp

import (
	"context"
	"fmt"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	statusToolName   = "status"
	devicesToolName  = "devices"
	clientsToolName  = "clients"
	pluginsToolName  = "plugins"
	diagnoseToolName = "diagnose"
)

// Status 是 MCP 暴露的抓包服务概览，不包含令牌、私钥与启动日志。
type Status struct {
	Version              string           `json:"version"`
	Revision             uint64           `json:"revision"`
	CaptureEnabled       bool             `json:"capture_enabled"`
	BuildTags            []string         `json:"build_tags"`
	LANInterface         string           `json:"lan_interface"`
	ListenAddress        string           `json:"listen_address"`
	Listeners            int              `json:"listeners"`
	MappingCount         int              `json:"mapping_count"`
	LeaseCount           int              `json:"lease_count"`
	DeviceCount          int              `json:"device_count"`
	CapturingDeviceCount int              `json:"capturing_device_count"`
	NFT                  NFTStatus        `json:"nft"`
	Connections          Connections      `json:"connections"`
	Metrics              map[string]int64 `json:"metrics"`
	Risks                []Risk           `json:"risks"`
}

// NFTStatus 是 nftables 应用状态。
type NFTStatus struct {
	Table             string    `json:"table"`
	Applied           bool      `json:"applied"`
	Rules             int       `json:"rules"`
	ActiveDevices     int       `json:"active_devices"`
	LeaseDevices      int       `json:"lease_devices"`
	CapturePorts      int       `json:"capture_port_count"`
	LastError         string    `json:"last_error,omitempty"`
	LastAttemptAt     time.Time `json:"last_attempt_at"`
	LastSuccessAt     time.Time `json:"last_success_at"`
	QuicRejected      uint64    `json:"quic_rejected"`
	QuicRejectedError string    `json:"quic_rejected_error,omitempty"`
}

// Connections 是当前活动连接统计。
type Connections struct {
	Total     int            `json:"total"`
	PerDevice map[string]int `json:"per_device"`
}

// Risk 是配置风险项。
type Risk struct {
	Level     string `json:"level"`
	Code      string `json:"code"`
	Message   string `json:"message"`
	DeviceMAC string `json:"device_mac,omitempty"`
	Pattern   string `json:"pattern,omitempty"`
}

// Device 是已配置设备的只读视图。
type Device struct {
	Name          string   `json:"name"`
	MAC           string   `json:"mac"`
	Slot          int      `json:"slot"`
	Enabled       bool     `json:"enabled"`
	IPSAN         bool     `json:"ip_san"`
	Policies      []string `json:"policies"`
	ProxyPort     int      `json:"proxy_port"`
	DNSPort       int      `json:"dns_port"`
	CaptureActive bool     `json:"capture_active"`
	HasLease      bool     `json:"has_lease"`
	LeaseCount    int      `json:"lease_count"`
	Plugins       []string `json:"plugins"`
}

// Client 是局域网客户端视图。
type Client struct {
	MAC        string   `json:"mac"`
	IP         string   `json:"ip,omitempty"`
	Hostname   string   `json:"hostname,omitempty"`
	Sources    []string `json:"sources"`
	Configured bool     `json:"configured"`
}

// Plugin 是插件目录与运行指标视图。
type Plugin struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	Description    string `json:"description"`
	Available      bool   `json:"available"`
	DefaultEnabled bool   `json:"default_enabled"`
	Reason         string `json:"reason"`
	Hits           int64  `json:"hits"`
	Failures       int64  `json:"failures"`
}

// ProtocolPlugin 是协议内容插件视图。
type ProtocolPlugin struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Available   bool   `json:"available"`
	BuildTag    string `json:"build_tag"`
	Reason      string `json:"reason"`
}

// Overview 是 MCP 分析工具共用的只读快照。
type Overview struct {
	Status          Status
	Devices         []Device
	Plugins         []Plugin
	ProtocolPlugins []ProtocolPlugin
}

// DiagnoseRequest 是本地路径诊断输入。
type DiagnoseRequest struct {
	DeviceMAC     string   `json:"device_mac"`
	DestinationIP string   `json:"destination_ip"`
	Port          int      `json:"port"`
	SNI           string   `json:"sni,omitempty"`
	Host          string   `json:"host,omitempty"`
	Method        string   `json:"method,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
	ECH           bool     `json:"ech,omitempty"`
}

// DiagnoseRoute 是路径诊断的路由选择结果。
type DiagnoseRoute struct {
	Matched        bool   `json:"matched"`
	RouteID        string `json:"route_id,omitempty"`
	UpstreamID     string `json:"upstream_id,omitempty"`
	UpstreamName   string `json:"upstream_name,omitempty"`
	FallbackDirect bool   `json:"fallback_direct"`
}

// DiagnoseResult 是本地路径诊断结果。
type DiagnoseResult struct {
	Path           string        `json:"path"`
	Reason         string        `json:"reason"`
	Protocol       string        `json:"protocol,omitempty"`
	Host           string        `json:"host,omitempty"`
	HostSource     string        `json:"host_source,omitempty"`
	PolicyHit      bool          `json:"policy_hit"`
	CaptureActive  bool          `json:"capture_active"`
	ECH            bool          `json:"ech"`
	ALPN           []string      `json:"alpn,omitempty"`
	MappingFound   bool          `json:"mapping_found"`
	LeaseUntil     *time.Time    `json:"lease_until,omitempty"`
	EnabledPlugins []string      `json:"enabled_plugins"`
	AppliedPlugins []string      `json:"applied_plugins"`
	Route          DiagnoseRoute `json:"route"`
}

// Analysis 是 MCP 工具需要的只读分析能力。
type Analysis interface {
	Overview(ctx context.Context) (Overview, error)
	Clients(ctx context.Context) ([]Client, error)
	Diagnose(ctx context.Context, request DiagnoseRequest) (DiagnoseResult, error)
}

type emptyInput struct{}

type diagnoseToolInput struct {
	DeviceMAC     string   `json:"device_mac" jsonschema:"必填：设备 MAC，可使用大小写、连字符或点分格式"`
	DestinationIP string   `json:"destination_ip" jsonschema:"必填：目的 IPv4 地址"`
	Port          int      `json:"port" jsonschema:"必填：目的端口"`
	SNI           string   `json:"sni,omitempty" jsonschema:"TLS 可选：SNI 主机名"`
	Host          string   `json:"host,omitempty" jsonschema:"HTTP 可选：请求 authority 或 Host"`
	Method        string   `json:"method,omitempty" jsonschema:"HTTP 可选：请求方法，CONNECT 按原始直通分类"`
	ALPN          []string `json:"alpn,omitempty" jsonschema:"TLS 可选：ALPN 列表"`
	ECH           bool     `json:"ech,omitempty" jsonschema:"TLS 可选：是否检测到 ECH"`
}

type devicesResult struct {
	Devices []Device `json:"devices"`
}

type clientsResult struct {
	Clients []Client `json:"clients"`
}

type pluginsResult struct {
	Plugins         []Plugin         `json:"plugins"`
	ProtocolPlugins []ProtocolPlugin `json:"protocol_plugins"`
	BuildTags       []string         `json:"build_tags"`
}

func readOnlyAnnotations() *sdk.ToolAnnotations {
	return &sdk.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true}
}

func statusToolDescription() string {
	return "只读抓包服务概览：版本、抓包开关、监听与映射计数、nftables、连接、指标与配置风险。不返回 Web/MCP 令牌、CA 私钥或启动日志。"
}

func devicesToolDescription() string {
	return "只读列出已配置设备及其槽位、端口、策略、捕获与租约状态。"
}

func clientsToolDescription() string {
	return "只读列出 DHCP 租约与 ARP 邻居合并后的局域网客户端。"
}

func pluginsToolDescription() string {
	return "只读列出插件目录、协议内容插件可用性、构建标签与运行指标。"
}

func diagnoseToolDescription() string {
	return "只读模拟给定连接在当前配置下的路径、原因、策略命中、捕获状态、插件与路由结果。仅本地模拟，不访问网络、不做 DNS 查询或连接测试。"
}

func emptyInputSchema() (*jsonschema.Schema, error) {
	schema, err := jsonschema.For[emptyInput](nil)
	if err != nil {
		return nil, fmt.Errorf("生成空参数工具 schema: %w", err)
	}
	return schema, nil
}

func diagnoseToolInputSchema() (*jsonschema.Schema, error) {
	schema, err := jsonschema.For[diagnoseToolInput](nil)
	if err != nil {
		return nil, fmt.Errorf("生成 diagnose 工具 schema: %w", err)
	}
	return schema, nil
}

func (s *Server) handleStatus(ctx context.Context, _ *sdk.CallToolRequest, _ emptyInput) (*sdk.CallToolResult, any, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	overview, err := s.analysis.Overview(ctx)
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(normalizeStatus(overview.Status))
}

func (s *Server) handleDevices(ctx context.Context, _ *sdk.CallToolRequest, _ emptyInput) (*sdk.CallToolResult, any, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	overview, err := s.analysis.Overview(ctx)
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(devicesResult{Devices: normalizeDevices(overview.Devices)})
}

func (s *Server) handleClients(ctx context.Context, _ *sdk.CallToolRequest, _ emptyInput) (*sdk.CallToolResult, any, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	clients, err := s.analysis.Clients(ctx)
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(clientsResult{Clients: normalizeClients(clients)})
}

func (s *Server) handlePlugins(ctx context.Context, _ *sdk.CallToolRequest, _ emptyInput) (*sdk.CallToolResult, any, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	overview, err := s.analysis.Overview(ctx)
	if err != nil {
		return nil, nil, err
	}
	return jsonToolResult(pluginsResult{
		Plugins:         nonNil(overview.Plugins),
		ProtocolPlugins: nonNil(overview.ProtocolPlugins),
		BuildTags:       nonNil(overview.Status.BuildTags),
	})
}

func (s *Server) handleDiagnose(ctx context.Context, _ *sdk.CallToolRequest, input diagnoseToolInput) (*sdk.CallToolResult, any, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	result, err := s.analysis.Diagnose(ctx, DiagnoseRequest{
		DeviceMAC:     input.DeviceMAC,
		DestinationIP: input.DestinationIP,
		Port:          input.Port,
		SNI:           input.SNI,
		Host:          input.Host,
		Method:        input.Method,
		ALPN:          input.ALPN,
		ECH:           input.ECH,
	})
	if err != nil {
		return nil, nil, err
	}
	result.ALPN = nonNil(result.ALPN)
	result.EnabledPlugins = nonNil(result.EnabledPlugins)
	result.AppliedPlugins = nonNil(result.AppliedPlugins)
	return jsonToolResult(result)
}

func normalizeStatus(status Status) Status {
	status.BuildTags = nonNil(status.BuildTags)
	status.Risks = nonNil(status.Risks)
	status.Metrics = nonNilMap(status.Metrics)
	status.Connections.PerDevice = nonNilMap(status.Connections.PerDevice)
	return status
}

func normalizeDevices(devices []Device) []Device {
	out := make([]Device, 0, len(devices))
	for _, device := range devices {
		device.Policies = nonNil(device.Policies)
		device.Plugins = nonNil(device.Plugins)
		out = append(out, device)
	}
	return out
}

func normalizeClients(clients []Client) []Client {
	out := make([]Client, 0, len(clients))
	for _, client := range clients {
		client.Sources = nonNil(client.Sources)
		out = append(out, client)
	}
	return out
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

func nonNilMap[K comparable, V any](values map[K]V) map[K]V {
	if values == nil {
		return map[K]V{}
	}
	return values
}
