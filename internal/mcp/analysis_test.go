package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func decodeToolJSON[T any](t *testing.T, result *sdk.CallToolResult) T {
	t.Helper()
	var value T
	if err := json.Unmarshal([]byte(toolText(t, result)), &value); err != nil {
		t.Fatalf("解析工具结果: %v", err)
	}
	return value
}

func TestServer_StatusReturnsSafeOverview(t *testing.T) {
	// Given 完整的服务概览
	attemptAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	successAt := attemptAt.Add(time.Second)
	expected := Status{
		Version:              "v1.2.3",
		Revision:             7,
		CaptureEnabled:       true,
		BuildTags:            []string{"plugin_protocol_ws"},
		LANInterface:         "br-lan",
		ListenAddress:        "127.0.0.1:8787",
		Listeners:            2,
		MappingCount:         3,
		LeaseCount:           1,
		DeviceCount:          1,
		CapturingDeviceCount: 1,
		NFT: NFTStatus{
			Table:         "capture_proxy",
			Applied:       true,
			Rules:         4,
			ActiveDevices: 1,
			LeaseDevices:  1,
			CapturePorts:  2,
			LastAttemptAt: attemptAt,
			LastSuccessAt: successAt,
			QuicRejected:  5,
		},
		Connections: Connections{
			Total:     2,
			PerDevice: map[string]int{"aa:bb:cc:dd:ee:01": 2},
		},
		Metrics: map[string]int64{"flows": 9},
		Risks: []Risk{{
			Level:     "warning",
			Code:      "emudhra_disabled",
			Message:   "eMudhra 安全基线已关闭",
			DeviceMAC: "aa:bb:cc:dd:ee:01",
		}},
	}
	fake := &fakeAnalysis{overview: Overview{Status: expected}}
	server := startTestServerWithAnalysis(t, &fakeFlows{}, fake)
	session := connectTestClient(t, server, testToken)

	// When 调用 status
	result := callNamedTool(t, session, statusToolName, nil)
	if result.IsError {
		t.Fatalf("status 返回错误: %s", toolText(t, result))
	}

	// Then 仅返回只读概览字段，且不夹带令牌、私钥或运行日志
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(toolText(t, result)), &fields); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"version", "revision", "capture_enabled", "build_tags", "lan_interface",
		"listen_address", "listeners", "mapping_count", "lease_count", "device_count",
		"capturing_device_count", "nft", "connections", "metrics", "risks",
	} {
		if _, ok := fields[field]; !ok {
			t.Fatalf("status 缺少字段 %q", field)
		}
	}
	for _, field := range []string{"mcp", "web", "ca", "token", "password_hash", "logs"} {
		if _, ok := fields[field]; ok {
			t.Fatalf("status 暴露了字段 %q: %s", field, toolText(t, result))
		}
	}
	if strings.Contains(toolText(t, result), "PRIVATE KEY") || strings.Contains(toolText(t, result), testToken) {
		t.Fatalf("status 泄露敏感信息: %s", toolText(t, result))
	}

	got := decodeToolJSON[Status](t, result)
	if got.Version != expected.Version || got.Revision != expected.Revision ||
		got.CaptureEnabled != expected.CaptureEnabled || got.LANInterface != expected.LANInterface ||
		got.ListenAddress != expected.ListenAddress || got.Listeners != expected.Listeners ||
		got.MappingCount != expected.MappingCount || got.LeaseCount != expected.LeaseCount ||
		got.DeviceCount != expected.DeviceCount || got.CapturingDeviceCount != expected.CapturingDeviceCount {
		t.Fatalf("status 标量字段 = %+v", got)
	}
	if !reflect.DeepEqual(got.BuildTags, expected.BuildTags) ||
		!reflect.DeepEqual(got.Connections, expected.Connections) ||
		!reflect.DeepEqual(got.Metrics, expected.Metrics) ||
		!reflect.DeepEqual(got.Risks, expected.Risks) {
		t.Fatalf("status 集合字段 = %+v", got)
	}
	if got.NFT.Table != expected.NFT.Table || got.NFT.Applied != expected.NFT.Applied ||
		got.NFT.Rules != expected.NFT.Rules || got.NFT.ActiveDevices != expected.NFT.ActiveDevices ||
		got.NFT.LeaseDevices != expected.NFT.LeaseDevices || got.NFT.CapturePorts != expected.NFT.CapturePorts ||
		got.NFT.QuicRejected != expected.NFT.QuicRejected ||
		!got.NFT.LastAttemptAt.Equal(expected.NFT.LastAttemptAt) ||
		!got.NFT.LastSuccessAt.Equal(expected.NFT.LastSuccessAt) {
		t.Fatalf("nft 字段 = %+v", got.NFT)
	}
}

func TestServer_DevicesReturnsList(t *testing.T) {
	// Given 一台字段完整的设备
	expected := []Device{{
		Name:          "测试设备",
		MAC:           "aa:bb:cc:dd:ee:01",
		Slot:          2,
		Enabled:       true,
		IPSAN:         true,
		Policies:      []string{"example.com"},
		ProxyPort:     18080,
		DNSPort:       15353,
		CaptureActive: true,
		HasLease:      true,
		LeaseCount:    1,
		Plugins:       []string{"protocol_ws"},
	}}
	fake := &fakeAnalysis{overview: Overview{Devices: expected}}
	server := startTestServerWithAnalysis(t, &fakeFlows{}, fake)
	session := connectTestClient(t, server, testToken)

	// When 调用 devices
	result := callNamedTool(t, session, devicesToolName, nil)
	if result.IsError {
		t.Fatalf("devices 返回错误: %s", toolText(t, result))
	}

	// Then 返回 devices 包裹的完整设备列表
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(toolText(t, result)), &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 1 || fields["devices"] == nil {
		t.Fatalf("devices 顶层字段 = %s", toolText(t, result))
	}
	got := decodeToolJSON[devicesResult](t, result)
	if !reflect.DeepEqual(got.Devices, expected) {
		t.Fatalf("devices = %+v，期望 %+v", got.Devices, expected)
	}
}

func TestServer_ClientsReturnsList(t *testing.T) {
	// Given 一个客户端
	expected := []Client{{
		MAC:        "aa:bb:cc:dd:ee:01",
		IP:         "192.168.1.10",
		Hostname:   "laptop",
		Sources:    []string{"arp", "lease"},
		Configured: true,
	}}
	fake := &fakeAnalysis{clients: expected}
	server := startTestServerWithAnalysis(t, &fakeFlows{}, fake)
	session := connectTestClient(t, server, testToken)

	// When 调用 clients
	result := callNamedTool(t, session, clientsToolName, nil)
	if result.IsError {
		t.Fatalf("clients 返回错误: %s", toolText(t, result))
	}

	// Then 返回 clients 包裹的完整列表
	got := decodeToolJSON[clientsResult](t, result)
	if !reflect.DeepEqual(got.Clients, expected) {
		t.Fatalf("clients = %+v，期望 %+v", got.Clients, expected)
	}
}

func TestServer_PluginsReturnsCatalog(t *testing.T) {
	// Given 插件、协议插件与构建标签
	expected := pluginsResult{
		Plugins: []Plugin{{
			ID:             "tls_aia",
			Name:           "AIA 补链",
			Version:        "1.0.0",
			Description:    "补充中间证书",
			Available:      false,
			DefaultEnabled: true,
			Reason:         "当前二进制未编译该插件",
			Hits:           3,
			Failures:       1,
		}},
		ProtocolPlugins: []ProtocolPlugin{{
			ID:          "protocol_ws",
			Name:        "WebSocket 内容解析",
			Version:     "1.0.0",
			Description: "解析 WebSocket 消息",
			Available:   true,
			BuildTag:    "plugin_protocol_ws",
		}},
		BuildTags: []string{"plugin_protocol_ws"},
	}
	fake := &fakeAnalysis{overview: Overview{
		Status:          Status{BuildTags: expected.BuildTags},
		Plugins:         expected.Plugins,
		ProtocolPlugins: expected.ProtocolPlugins,
	}}
	server := startTestServerWithAnalysis(t, &fakeFlows{}, fake)
	session := connectTestClient(t, server, testToken)

	// When 调用 plugins
	result := callNamedTool(t, session, pluginsToolName, nil)
	if result.IsError {
		t.Fatalf("plugins 返回错误: %s", toolText(t, result))
	}

	// Then 返回完整目录，且不泄露本地数据文件字段
	got := decodeToolJSON[pluginsResult](t, result)
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("plugins = %+v，期望 %+v", got, expected)
	}
	text := toolText(t, result)
	for _, field := range []string{"data_file", "data_source", "data_version", `"source"`} {
		if strings.Contains(text, field) {
			t.Fatalf("plugins 暴露内部字段 %q: %s", field, text)
		}
	}
}

func TestServer_AnalysisOutputsEmptyArrays(t *testing.T) {
	// Given 零值分析数据
	fake := &fakeAnalysis{}
	server := startTestServerWithAnalysis(t, &fakeFlows{}, fake)
	session := connectTestClient(t, server, testToken)

	// When/Then 每个工具的空集合都编码为数组或对象而非 null
	assertRawFields := func(t *testing.T, tool string, arguments map[string]any, want map[string]string) {
		t.Helper()
		result := callNamedTool(t, session, tool, arguments)
		if result.IsError {
			t.Fatalf("%s 返回错误: %s", tool, toolText(t, result))
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(toolText(t, result)), &fields); err != nil {
			t.Fatal(err)
		}
		for field, expected := range want {
			raw, ok := fields[field]
			if !ok {
				t.Fatalf("%s 缺少字段 %q: %s", tool, field, toolText(t, result))
			}
			if string(raw) != expected {
				t.Fatalf("%s 字段 %q = %s，期望 %s", tool, field, raw, expected)
			}
		}
	}

	assertRawFields(t, statusToolName, nil, map[string]string{
		"build_tags": "[]",
		"risks":      "[]",
		"metrics":    "{}",
	})
	statusResult := callNamedTool(t, session, statusToolName, nil)
	var statusFields struct {
		Connections map[string]json.RawMessage `json:"connections"`
	}
	if err := json.Unmarshal([]byte(toolText(t, statusResult)), &statusFields); err != nil {
		t.Fatal(err)
	}
	if string(statusFields.Connections["per_device"]) != "{}" {
		t.Fatalf("connections.per_device = %s", statusFields.Connections["per_device"])
	}
	assertRawFields(t, devicesToolName, nil, map[string]string{"devices": "[]"})
	assertRawFields(t, clientsToolName, nil, map[string]string{"clients": "[]"})
	assertRawFields(t, pluginsToolName, nil, map[string]string{
		"plugins":          "[]",
		"protocol_plugins": "[]",
		"build_tags":       "[]",
	})
	assertRawFields(t, diagnoseToolName, map[string]any{
		"device_mac":     "aa:bb:cc:dd:ee:01",
		"destination_ip": "93.184.216.34",
		"port":           443,
	}, map[string]string{
		"enabled_plugins": "[]",
		"applied_plugins": "[]",
	})
}

func TestServer_AnalysisErrorsPropagate(t *testing.T) {
	// Given 分析依赖全部返回错误
	fake := &fakeAnalysis{
		overviewErr: errors.New("概览读取失败"),
		clientsErr:  errors.New("客户端读取失败"),
		diagnoseErr: errors.New("诊断失败"),
	}
	server := startTestServerWithAnalysis(t, &fakeFlows{}, fake)
	session := connectTestClient(t, server, testToken)
	tests := []struct {
		name      string
		tool      string
		arguments map[string]any
		contains  string
	}{
		{name: "status", tool: statusToolName, contains: "概览读取失败"},
		{name: "devices", tool: devicesToolName, contains: "概览读取失败"},
		{name: "plugins", tool: pluginsToolName, contains: "概览读取失败"},
		{name: "clients", tool: clientsToolName, contains: "客户端读取失败"},
		{
			name: "diagnose",
			tool: diagnoseToolName,
			arguments: map[string]any{
				"device_mac":     "aa:bb:cc:dd:ee:01",
				"destination_ip": "93.184.216.34",
				"port":           443,
			},
			contains: "诊断失败",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// When 调用工具
			result := callNamedTool(t, session, tt.tool, tt.arguments)

			// Then 错误作为工具错误透传
			if !result.IsError {
				t.Fatalf("期望工具错误，得到内容: %s", toolText(t, result))
			}
			if text := toolText(t, result); !strings.Contains(text, tt.contains) {
				t.Fatalf("错误文本 = %q，期望包含 %q", text, tt.contains)
			}
		})
	}
}

func TestServer_DiagnoseForwardsRequestAndReturnsResult(t *testing.T) {
	// Given 完整的诊断结果
	leaseUntil := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	expected := DiagnoseResult{
		Path:           "mitm_tls",
		Reason:         "SNI 命中策略，进入 TLS MITM",
		Protocol:       "tls",
		Host:           "example.com",
		HostSource:     "sni",
		PolicyHit:      true,
		CaptureActive:  true,
		ECH:            true,
		ALPN:           []string{"h2", "http/1.1"},
		MappingFound:   true,
		LeaseUntil:     &leaseUntil,
		EnabledPlugins: []string{"protocol_ws"},
		AppliedPlugins: []string{"protocol_ws"},
		Route: DiagnoseRoute{
			Matched:        true,
			RouteID:        "route-1",
			UpstreamID:     "upstream-1",
			UpstreamName:   "proxy",
			FallbackDirect: false,
		},
	}
	fake := &fakeAnalysis{diagnose: expected}
	server := startTestServerWithAnalysis(t, &fakeFlows{}, fake)
	session := connectTestClient(t, server, testToken)

	// When 携带全部参数调用 diagnose
	result := callNamedTool(t, session, diagnoseToolName, map[string]any{
		"device_mac":     "AA-BB-CC-DD-EE-01",
		"destination_ip": "93.184.216.34",
		"port":           443,
		"sni":            "example.com",
		"host":           "example.com",
		"method":         "CONNECT",
		"alpn":           []string{"h2", "http/1.1"},
		"ech":            true,
	})
	if result.IsError {
		t.Fatalf("diagnose 返回错误: %s", toolText(t, result))
	}

	// Then 参数完整透传
	wantRequest := DiagnoseRequest{
		DeviceMAC:     "AA-BB-CC-DD-EE-01",
		DestinationIP: "93.184.216.34",
		Port:          443,
		SNI:           "example.com",
		Host:          "example.com",
		Method:        "CONNECT",
		ALPN:          []string{"h2", "http/1.1"},
		ECH:           true,
	}
	if len(fake.diagnoseRequests) != 1 || !reflect.DeepEqual(fake.diagnoseRequests[0], wantRequest) {
		t.Fatalf("diagnose 请求 = %+v，期望 %+v", fake.diagnoseRequests, wantRequest)
	}

	// And 返回完整诊断结果
	got := decodeToolJSON[DiagnoseResult](t, result)
	if got.Path != expected.Path || got.Reason != expected.Reason || got.Protocol != expected.Protocol ||
		got.Host != expected.Host || got.HostSource != expected.HostSource ||
		got.PolicyHit != expected.PolicyHit || got.CaptureActive != expected.CaptureActive ||
		got.ECH != expected.ECH || got.MappingFound != expected.MappingFound {
		t.Fatalf("diagnose 结果 = %+v", got)
	}
	if !reflect.DeepEqual(got.ALPN, expected.ALPN) ||
		!reflect.DeepEqual(got.EnabledPlugins, expected.EnabledPlugins) ||
		!reflect.DeepEqual(got.AppliedPlugins, expected.AppliedPlugins) ||
		!reflect.DeepEqual(got.Route, expected.Route) {
		t.Fatalf("diagnose 集合与路由 = %+v", got)
	}
	if got.LeaseUntil == nil || !got.LeaseUntil.Equal(leaseUntil) {
		t.Fatalf("diagnose 租约时间 = %v", got.LeaseUntil)
	}
}

func TestServer_DiagnoseRequiresRequiredInputs(t *testing.T) {
	// Given 一个可调用的 diagnose 工具
	fake := &fakeAnalysis{}
	server := startTestServerWithAnalysis(t, &fakeFlows{}, fake)
	session := connectTestClient(t, server, testToken)

	// When 缺少必填的目的 IP
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := session.CallTool(ctx, &sdk.CallToolParams{
		Name: diagnoseToolName,
		Arguments: map[string]any{
			"device_mac": "aa:bb:cc:dd:ee:01",
			"port":       443,
		},
	})

	// Then schema 拒绝调用且不触达分析依赖
	if err == nil {
		t.Fatalf("期望 schema 校验错误，得到结果: %+v", result)
	}
	if len(fake.diagnoseRequests) != 0 {
		t.Fatalf("非法输入仍调用诊断: %+v", fake.diagnoseRequests)
	}
}
