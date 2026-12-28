package manager

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

const (
	PathClose       = "close"
	PathRaw         = "raw"
	PathMITMTLS     = "mitm_tls"
	PathMITMHTTP    = "mitm_http"
	PathDNS         = "dns"
	PathNotCaptured = "not_captured"
)

// DiagnoseRequest 是路径诊断输入。
type DiagnoseRequest struct {
	DeviceMAC     string   `json:"device_mac"`
	DestinationIP string   `json:"destination_ip"`
	Port          int      `json:"port"`
	SNI           string   `json:"sni"`
	Host          string   `json:"host"`
	Method        string   `json:"method"`
	ALPN          []string `json:"alpn"`
	ECH           bool     `json:"ech"`
}

type diagnoseRoute struct {
	Matched        bool   `json:"matched"`
	RouteID        string `json:"route_id,omitempty"`
	UpstreamID     string `json:"upstream_id,omitempty"`
	UpstreamName   string `json:"upstream_name,omitempty"`
	FallbackDirect bool   `json:"fallback_direct"`
}

// DiagnoseResult 是路径诊断结果。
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
	Route          diagnoseRoute `json:"route"`
}

// Diagnose 按当前配置与映射模拟连接分类，不访问网络。
func (m *Manager) Diagnose(request DiagnoseRequest) (DiagnoseResult, error) {
	destination, err := netip.ParseAddr(strings.TrimSpace(request.DestinationIP))
	if err != nil {
		return DiagnoseResult{}, newApplyError(CodeInvalidConfig, fmt.Sprintf("目的 IP 非法: %q", request.DestinationIP), nil)
	}
	if request.Port <= 0 || request.Port > 65535 {
		return DiagnoseResult{}, newApplyError(CodeInvalidConfig, fmt.Sprintf("目的端口非法: %d", request.Port), nil)
	}
	if !destination.Is4() {
		return DiagnoseResult{Path: PathNotCaptured, Reason: "本版本不处理 IPv6"}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.state.Load()
	if state == nil {
		return DiagnoseResult{}, newApplyError(CodeNotReady, "manager 未在运行", nil)
	}
	cfg := state.compiled
	deviceMAC := strings.TrimSpace(request.DeviceMAC)
	if deviceMAC != "" {
		// 兼容大小写、连字符与点分格式；非法输入按未配置设备处理，避免 500。
		normalized, err := config.NormalizeMAC(deviceMAC)
		if err != nil {
			return DiagnoseResult{Path: PathNotCaptured, Reason: "设备未配置"}, nil
		}
		deviceMAC = normalized
	}
	device, ok := cfg.DeviceByMAC(deviceMAC)
	if !ok {
		return DiagnoseResult{Path: PathNotCaptured, Reason: "设备未配置"}, nil
	}
	runtime, ok := state.devices[device.MAC]
	if !ok {
		return DiagnoseResult{Path: PathNotCaptured, Reason: "设备未加载"}, nil
	}
	result := DiagnoseResult{
		CaptureActive:  cfg.CaptureActive(device.MAC),
		ECH:            request.ECH,
		ALPN:           append([]string(nil), request.ALPN...),
		EnabledPlugins: append([]string(nil), runtime.enabledPluginID...),
		AppliedPlugins: make([]string, 0),
	}
	if request.Port == 53 {
		if result.CaptureActive {
			result.Path = PathDNS
			result.Reason = "DNS 查询被重定向到本设备 DNS 监听"
			result.Protocol = "dns"
		} else {
			result.Path = PathNotCaptured
			result.Reason = "设备未开启捕获，DNS 不重定向"
		}
		return result, nil
	}
	protocol, protocolOK := cfg.PortProtocol(request.Port)
	if !protocolOK {
		result.Path = PathNotCaptured
		result.Reason = "目的端口不在捕获端口列表"
		return result, nil
	}
	result.Protocol = protocol
	fakePrefix := cfg.FakePrefix()
	isFake := destination.Is4() && fakePrefix.Contains(destination)
	if !result.CaptureActive {
		if !isFake {
			result.Path = PathNotCaptured
			result.Reason = "设备未开启捕获，真实 IP 流量不重定向"
			return result, nil
		}
		hasLease := false
		for _, mac := range m.catalog.DevicesWithLeases() {
			if mac == device.MAC {
				hasLease = true
				break
			}
		}
		if !hasLease {
			result.Path = PathNotCaptured
			result.Reason = "设备未开启捕获且没有 fake 租约，流量不重定向"
			return result, nil
		}
	}
	if destinationExcluded(state.excludes, destination) {
		result.Path = PathNotCaptured
		result.Reason = "目的地址命中排除网段"
		return result, nil
	}
	if isFake {
		return m.diagnoseFakeLocked(result, cfg, device, destination, protocol, request)
	}
	return m.diagnoseReal(result, cfg, device, destination, protocol, request), nil
}

func (m *Manager) diagnoseFakeLocked(result DiagnoseResult, cfg *config.Compiled, device config.Device, destination netip.Addr, protocol string, request DiagnoseRequest) (DiagnoseResult, error) {
	mapping, found := m.lookupMapping(device.MAC, destination)
	if !found {
		result.Path = PathClose
		result.Reason = "fake 映射不存在"
		return result, nil
	}
	host, err := domain.NormalizeHost(mapping.Host)
	if err != nil {
		result.Path = PathClose
		result.Reason = "fake 映射 host 非法"
		return result, nil
	}
	result.MappingFound = true
	result.LeaseUntil = mapping.LeaseUntil
	result.Host = host
	result.HostSource = string(flow.HostSourceFake)
	result.PolicyHit = cfg.MatchPolicy(device.MAC, host)
	if !result.PolicyHit {
		if mapping.LeaseUntil == nil || !m.now().Before(*mapping.LeaseUntil) {
			result.Path = PathClose
			result.Reason = "fake 映射策略已失效且租约到期"
			return result, nil
		}
		result.Path = PathRaw
		result.Reason = "策略已失效但租约有效，按映射 host 原始直通"
		result.Route = m.routeFor(cfg, device.MAC, host)
		return result, nil
	}
	switch protocol {
	case config.ProtocolTLS:
		if request.ECH {
			result.Path = PathRaw
			result.Reason = "策略有效但检测到 ECH，不终结 TLS，按映射 host 原始直通"
			result.Route = m.routeFor(cfg, device.MAC, host)
			return result, nil
		}
		result.Path = PathMITMTLS
		result.Reason = "策略有效，TLS 解密后按请求 authority 处理"
		result.Route = m.routeFor(cfg, device.MAC, host)
		result.AppliedPlugins = append(result.AppliedPlugins, result.EnabledPlugins...)
	case config.ProtocolHTTP:
		if strings.EqualFold(strings.TrimSpace(request.Method), http.MethodConnect) {
			result.Path = PathRaw
			result.Reason = "HTTP CONNECT 不进入 MITM，原始直通"
			result.Route = m.routeFor(cfg, device.MAC, host)
			return result, nil
		}
		result.Path = PathMITMHTTP
		result.Reason = "策略有效，HTTP 请求按 authority 匹配"
		result.Route = m.routeFor(cfg, device.MAC, host)
	default:
		result.Path = PathClose
		result.Reason = "端口协议未知"
	}
	return result, nil
}

func (m *Manager) diagnoseReal(result DiagnoseResult, cfg *config.Compiled, device config.Device, destination netip.Addr, protocol string, request DiagnoseRequest) DiagnoseResult {
	switch protocol {
	case config.ProtocolTLS:
		if request.ECH {
			result.Path = PathRaw
			result.Reason = "检测到 ECH，不终结 TLS"
			if host, ok := normalizeDiagnoseHost(request.SNI); ok {
				result.Host = host
				result.HostSource = string(flow.HostSourceSNI)
				result.Route = m.routeFor(cfg, device.MAC, host)
			}
			return result
		}
		if strings.TrimSpace(request.SNI) != "" {
			host, err := domain.NormalizeHost(request.SNI)
			if err != nil {
				result.Path = PathRaw
				result.Reason = "SNI 主机名非法，原始直通"
				return result
			}
			result.Host = host
			result.HostSource = string(flow.HostSourceSNI)
			result.PolicyHit = cfg.MatchPolicy(device.MAC, host)
			result.Route = m.routeFor(cfg, device.MAC, host)
			if result.PolicyHit {
				result.Path = PathMITMTLS
				result.Reason = "SNI 命中策略，进入 TLS MITM"
				result.AppliedPlugins = append(result.AppliedPlugins, result.EnabledPlugins...)
			} else {
				result.Path = PathRaw
				result.Reason = "SNI 未命中策略，原始直通"
			}
			return result
		}
		if device.IPSAN && cfg.CaptureActive(device.MAC) {
			result.Path = PathMITMTLS
			result.Reason = "无 SNI，设备启用 IP-SAN 捕获"
			result.Host = destination.String()
			result.HostSource = string(flow.HostSourceIPSAN)
			result.Route = m.routeFor(cfg, device.MAC, result.Host)
			result.AppliedPlugins = append(result.AppliedPlugins, result.EnabledPlugins...)
			return result
		}
		result.Path = PathRaw
		result.Reason = "无 SNI 且未启用 IP-SAN，原始直通"
		return result
	case config.ProtocolHTTP:
		host, _, err := domain.NormalizeAuthority(request.Host)
		if err != nil {
			result.Path = PathRaw
			result.Reason = "请求 authority 非法或缺失，无法按策略分类"
			return result
		}
		result.Host = host
		result.HostSource = string(flow.HostSourceHost)
		result.PolicyHit = cfg.MatchPolicy(device.MAC, host)
		result.Route = m.routeFor(cfg, device.MAC, host)
		if result.PolicyHit {
			result.Path = PathMITMHTTP
			result.Reason = "HTTP authority 命中策略"
		} else {
			result.Path = PathRaw
			result.Reason = "HTTP authority 未命中策略，原始直通"
		}
		return result
	default:
		result.Path = PathClose
		result.Reason = "端口协议未知"
		return result
	}
}

func (m *Manager) routeFor(cfg *config.Compiled, mac, host string) diagnoseRoute {
	decision := cfg.SelectRoute(mac, host)
	return diagnoseRoute{
		Matched:        decision.Matched,
		RouteID:        decision.RouteID,
		UpstreamID:     decision.UpstreamID,
		UpstreamName:   decision.UpstreamName,
		FallbackDirect: decision.FallbackDirect,
	}
}

func normalizeDiagnoseHost(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return "", false
	}
	host, err := domain.NormalizeHost(raw)
	if err != nil {
		return "", false
	}
	return host, true
}
