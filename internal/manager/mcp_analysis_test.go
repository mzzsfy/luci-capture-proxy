package manager

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func TestManager_MCP_ExposesAndCallsAnalysisTools(t *testing.T) {
	// Given 启用 MCP 且配置了一台设备的运行中 manager
	cfg := testBaseConfig(t)
	port := freeMCPPort(t)
	cfg.MCP.Enabled = true
	cfg.MCP.Listen = mcpListenForPort(port)
	cfg.MCP.Token = "mcp-token-analysis-0123456789"
	cfg.Devices = []config.Device{testDevice("测试设备", "example.com")}
	startTestManager(t, cfg)
	session := connectManagerMCP(t, cfg.MCP.Listen, cfg.MCP.Token)

	// When 列出 MCP 工具
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("列出 manager MCP 工具: %v", err)
	}

	// Then 六个只读且幂等的工具全部可见
	wantNames := []string{"flows", "status", "devices", "clients", "plugins", "diagnose"}
	tools := make(map[string]bool, len(list.Tools))
	for _, tool := range list.Tools {
		tools[tool.Name] = true
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || !tool.Annotations.IdempotentHint {
			t.Fatalf("工具 %s 注解 = %+v", tool.Name, tool.Annotations)
		}
	}
	for _, name := range wantNames {
		if !tools[name] {
			t.Fatalf("缺少工具 %q，实际工具 = %v", name, tools)
		}
	}
	if len(list.Tools) != len(wantNames) {
		t.Fatalf("工具数量 = %d，实际工具 = %v", len(list.Tools), tools)
	}

	// When 调用 status
	rawStatus := managerMCPTool(t, session, "status", nil)
	var status struct {
		Version              string   `json:"version"`
		Revision             uint64   `json:"revision"`
		CaptureEnabled       bool     `json:"capture_enabled"`
		BuildTags            []string `json:"build_tags"`
		LANInterface         string   `json:"lan_interface"`
		ListenAddress        string   `json:"listen_address"`
		Listeners            int      `json:"listeners"`
		MappingCount         int      `json:"mapping_count"`
		LeaseCount           int      `json:"lease_count"`
		DeviceCount          int      `json:"device_count"`
		CapturingDeviceCount int      `json:"capturing_device_count"`
		NFT                  struct {
			Applied bool `json:"applied"`
		} `json:"nft"`
		Connections struct {
			PerDevice map[string]int `json:"per_device"`
		} `json:"connections"`
		Metrics map[string]int64  `json:"metrics"`
		Risks   []json.RawMessage `json:"risks"`
	}
	if err := json.Unmarshal([]byte(rawStatus), &status); err != nil {
		t.Fatalf("解析 status: %v", err)
	}

	// Then 概览映射自真实 manager 且不泄露令牌、口令哈希或私钥
	if status.Version != "test" || status.Revision != 1 || !status.CaptureEnabled ||
		status.DeviceCount != 1 || status.CapturingDeviceCount != 1 || !status.NFT.Applied {
		t.Fatalf("status = %s", rawStatus)
	}
	if status.BuildTags == nil || status.Connections.PerDevice == nil || status.Metrics == nil || status.Risks == nil {
		t.Fatalf("status 空集合为 null: %s", rawStatus)
	}
	var statusFields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(rawStatus), &statusFields); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"mcp", "web", "ca", "token", "password_hash"} {
		if _, ok := statusFields[field]; ok {
			t.Fatalf("status 暴露字段 %q: %s", field, rawStatus)
		}
	}
	for _, secret := range []string{cfg.MCP.Token, testWebPassword, cfg.Web.PasswordHash, "PRIVATE KEY"} {
		if strings.Contains(rawStatus, secret) {
			t.Fatalf("status 泄露敏感内容 %q", secret)
		}
	}

	// When 调用 devices
	rawDevices := managerMCPTool(t, session, "devices", nil)
	var devices struct {
		Devices []struct {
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
		} `json:"devices"`
	}
	if err := json.Unmarshal([]byte(rawDevices), &devices); err != nil {
		t.Fatalf("解析 devices: %v", err)
	}

	// Then 设备视图包含真实配置字段
	if len(devices.Devices) != 1 {
		t.Fatalf("devices = %s", rawDevices)
	}
	device := devices.Devices[0]
	if device.Name != "测试设备" || device.MAC != testDeviceMAC || device.Slot != 0 ||
		!device.Enabled || device.IPSAN || len(device.Policies) != 1 || device.Policies[0] != "example.com" ||
		device.ProxyPort <= 0 || device.DNSPort <= 0 || !device.CaptureActive ||
		device.HasLease || device.LeaseCount != 0 || device.Plugins == nil {
		t.Fatalf("device = %+v", device)
	}

	// When 调用 clients
	rawClients := managerMCPTool(t, session, "clients", nil)
	var clients struct {
		Clients []json.RawMessage `json:"clients"`
	}
	if err := json.Unmarshal([]byte(rawClients), &clients); err != nil {
		t.Fatalf("解析 clients: %v", err)
	}

	// Then 客户端列表为空集合时返回数组而非 null
	if clients.Clients == nil {
		t.Fatalf("clients = %s", rawClients)
	}

	// When 调用 plugins
	rawPlugins := managerMCPTool(t, session, "plugins", nil)
	var plugins struct {
		Plugins         []map[string]json.RawMessage `json:"plugins"`
		ProtocolPlugins []map[string]json.RawMessage `json:"protocol_plugins"`
		BuildTags       []string                     `json:"build_tags"`
	}
	if err := json.Unmarshal([]byte(rawPlugins), &plugins); err != nil {
		t.Fatalf("解析 plugins: %v", err)
	}

	// Then 插件目录包含安全字段且不包含本地数据文件信息
	if len(plugins.Plugins) == 0 || len(plugins.ProtocolPlugins) == 0 || plugins.BuildTags == nil {
		t.Fatalf("plugins = %s", rawPlugins)
	}
	for _, field := range []string{"id", "name", "version", "description", "available", "default_enabled", "reason", "hits", "failures"} {
		if _, ok := plugins.Plugins[0][field]; !ok {
			t.Fatalf("plugins[0] 缺少字段 %q: %s", field, rawPlugins)
		}
	}
	for _, field := range []string{"id", "name", "version", "description", "available", "build_tag", "reason"} {
		if _, ok := plugins.ProtocolPlugins[0][field]; !ok {
			t.Fatalf("protocol_plugins[0] 缺少字段 %q: %s", field, rawPlugins)
		}
	}
	for _, field := range []string{"data_file", "data_source", "data_version", `"source"`} {
		if strings.Contains(rawPlugins, field) {
			t.Fatalf("plugins 暴露内部字段 %q: %s", field, rawPlugins)
		}
	}

	// When 调用 diagnose
	rawDiagnose := managerMCPTool(t, session, "diagnose", map[string]any{
		"device_mac":     strings.ToUpper(testDeviceMAC),
		"destination_ip": "93.184.216.34",
		"port":           443,
		"sni":            "example.com",
		"alpn":           []string{"h2"},
	})
	var diagnose struct {
		Path           string   `json:"path"`
		Reason         string   `json:"reason"`
		Protocol       string   `json:"protocol"`
		Host           string   `json:"host"`
		HostSource     string   `json:"host_source"`
		PolicyHit      bool     `json:"policy_hit"`
		CaptureActive  bool     `json:"capture_active"`
		ALPN           []string `json:"alpn"`
		EnabledPlugins []string `json:"enabled_plugins"`
		AppliedPlugins []string `json:"applied_plugins"`
		Route          struct {
			Matched bool `json:"matched"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(rawDiagnose), &diagnose); err != nil {
		t.Fatalf("解析 diagnose: %v", err)
	}

	// Then 诊断结果经真实 manager 计算并保持字段完整
	if diagnose.Path != PathMITMTLS || diagnose.Reason == "" || diagnose.Protocol != config.ProtocolTLS ||
		diagnose.Host != "example.com" || diagnose.HostSource != "sni" ||
		!diagnose.PolicyHit || !diagnose.CaptureActive {
		t.Fatalf("diagnose = %s", rawDiagnose)
	}
	if len(diagnose.ALPN) != 1 || diagnose.ALPN[0] != "h2" ||
		diagnose.EnabledPlugins == nil || diagnose.AppliedPlugins == nil {
		t.Fatalf("diagnose 集合 = %s", rawDiagnose)
	}
}

func TestMCPOverview_HidesNFTErrorDetails(t *testing.T) {
	overview := mcpOverview(&Status{
		NFT: nftStatus{
			LastError:         "open /tmp/capture-proxy-nft.rules: permission denied",
			QuicRejectedError: "读取 /proc/sys/net/ipv4/route_localnet 失败",
		},
	})

	raw, err := json.Marshal(overview)
	if err != nil {
		t.Fatal(err)
	}
	if overview.Status.NFT.LastError != "nft 应用存在错误" ||
		overview.Status.NFT.QuicRejectedError != "QUIC 拒绝状态查询失败" {
		t.Fatalf("NFT 错误 = %+v", overview.Status.NFT)
	}
	if strings.Contains(string(raw), "/tmp/") || strings.Contains(string(raw), "/proc/") {
		t.Fatalf("概览泄露内部路径: %s", raw)
	}
}
