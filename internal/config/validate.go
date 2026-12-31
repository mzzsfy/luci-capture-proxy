package config

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

var interfacePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

var mcpTokenPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

func (c Config) Validate() error {
	if c.SchemaVersion != DefaultSchemaVersion {
		return fmt.Errorf("不支持的配置版本 %d", c.SchemaVersion)
	}
	if !interfacePattern.MatchString(c.Network.LANInterface) {
		return fmt.Errorf("LAN 接口非法: %q", c.Network.LANInterface)
	}
	for _, cidr := range c.Network.ExcludeCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || !prefix.Addr().Is4() {
			return fmt.Errorf("排除网段必须为 IPv4 CIDR: %q", cidr)
		}
	}
	if err := validateDNS(c); err != nil {
		return err
	}
	if err := validatePortsAndLimits(c); err != nil {
		return err
	}
	if err := validateDevices(c); err != nil {
		return err
	}
	if err := validateUpstreams(c); err != nil {
		return err
	}
	if err := validateRoutes(c); err != nil {
		return err
	}
	if err := rewrite.Validate(c.RequestModification); err != nil {
		return err
	}
	if c.Flows.BodySampleMax < 0 {
		return fmt.Errorf("flows.body_sample_max 不能为负")
	}
	if c.Flows.BodySampleMax > MaxBodySampleMax {
		return fmt.Errorf("flows.body_sample_max 不能超过 %d", MaxBodySampleMax)
	}
	if time.Duration(c.Flows.Retention) <= 0 {
		return fmt.Errorf("flows.retention 必须为正")
	}
	if err := validateMCP(c); err != nil {
		return err
	}
	if err := validateWeb(c); err != nil {
		return err
	}
	return nil
}

func parseMCPListen(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	host, portText, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("mcp.listen 必须为 IPv4 host:port: %q", trimmed)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("mcp.listen 主机必须为 IPv4 地址: %q", host)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("mcp.listen 端口非法: %q", portText)
	}
	return net.JoinHostPort(addr.String(), strconv.Itoa(port)), nil
}

func validateMCP(c Config) error {
	if _, err := parseMCPListen(c.MCP.Listen); err != nil {
		return err
	}
	if c.MCP.Token != "" {
		if len(c.MCP.Token) < MinMCPTokenBytes {
			return fmt.Errorf("mcp.token 至少需要 %d 字节", MinMCPTokenBytes)
		}
		if !mcpTokenPattern.MatchString(c.MCP.Token) {
			return fmt.Errorf("mcp.token 包含 RFC 6750 之外的字符")
		}
	}
	if c.MCP.Enabled && c.MCP.Token == "" {
		return fmt.Errorf("启用 MCP 需要设置 mcp.token")
	}
	return nil
}

func validateDNS(c Config) error {
	prefix, err := netip.ParsePrefix(c.DNS.FakePrefix)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 {
		return fmt.Errorf("fake 前缀必须为合法 IPv4 CIDR: %q", c.DNS.FakePrefix)
	}
	if time.Duration(c.DNS.FakeTTL) <= 0 {
		return fmt.Errorf("dns.fake_ttl 必须为正")
	}
	if time.Duration(c.DNS.NegativeTTL) < 0 {
		return fmt.Errorf("dns.negative_ttl 不能为负")
	}
	if time.Duration(c.Proxy.SNIReadTimeout) <= 0 {
		return fmt.Errorf("proxy.sni_read_timeout 必须为正")
	}
	if c.Proxy.SNIReadLimit <= 0 {
		return fmt.Errorf("proxy.sni_read_limit 必须为正")
	}
	if c.Proxy.SNIReadLimit > MaxSNIReadLimit {
		return fmt.Errorf("proxy.sni_read_limit 不能超过 %d", MaxSNIReadLimit)
	}
	return nil
}

func validatePortsAndLimits(c Config) error {
	limits := c.Limits
	if limits.MaxDevices <= 0 {
		return fmt.Errorf("limits.max_devices 必须为正")
	}
	if time.Duration(limits.WebSocketIdleTimeout) <= 0 {
		return fmt.Errorf("limits.websocket_idle_timeout 必须为正")
	}
	if limits.MaxConnectionsPerDevice <= 0 || limits.MaxConnectionsTotal <= 0 {
		return fmt.Errorf("连接上限必须为正")
	}
	if limits.MaxH2StreamsPerConn <= 0 {
		return fmt.Errorf("h2 并发流上限必须为正")
	}
	if limits.MaxDNSQueriesPerSecond <= 0 {
		return fmt.Errorf("DNS 速率上限必须为正")
	}
	if limits.FlowQueueSize <= 0 {
		return fmt.Errorf("flow 队列上限必须为正")
	}
	if time.Duration(limits.DialTimeout) <= 0 {
		return fmt.Errorf("limits.dial_timeout 必须为正")
	}
	proxyStart, proxyEnd, err := portRange(c.Proxy.PortBase, limits.MaxDevices)
	if err != nil {
		return fmt.Errorf("代理端口范围: %w", err)
	}
	dnsStart, dnsEnd, err := portRange(c.DNS.PortBase, limits.MaxDevices)
	if err != nil {
		return fmt.Errorf("DNS 端口范围: %w", err)
	}
	if rangesOverlap(proxyStart, proxyEnd, dnsStart, dnsEnd) {
		return fmt.Errorf("代理端口范围与 DNS 端口范围重叠")
	}
	if rangeContains(proxyStart, proxyEnd, 53) || rangeContains(dnsStart, dnsEnd, 53) {
		return fmt.Errorf("设备端口范围不能包含 DNS 标准端口")
	}
	seen := make(map[int]struct{}, len(c.Proxy.CapturePorts))
	for _, capture := range c.Proxy.CapturePorts {
		if capture.Port <= 0 || capture.Port > 65535 {
			return fmt.Errorf("捕获端口非法: %d", capture.Port)
		}
		if capture.Protocol != ProtocolHTTP && capture.Protocol != ProtocolTLS {
			return fmt.Errorf("捕获端口 %d 的协议非法: %q", capture.Port, capture.Protocol)
		}
		if _, exists := seen[capture.Port]; exists {
			return fmt.Errorf("捕获端口重复: %d", capture.Port)
		}
		seen[capture.Port] = struct{}{}
		if capture.Port == 53 {
			return fmt.Errorf("捕获端口不能与 DNS 端口相同")
		}
		if rangeContains(proxyStart, proxyEnd, capture.Port) || rangeContains(dnsStart, dnsEnd, capture.Port) {
			return fmt.Errorf("捕获端口 %d 与设备端口范围重叠", capture.Port)
		}
	}
	return nil
}

func validateDevices(c Config) error {
	seenMAC := make(map[string]struct{}, len(c.Devices))
	seenSlot := make(map[int]struct{}, len(c.Devices))
	if len(c.Devices) > c.Limits.MaxDevices {
		return fmt.Errorf("设备数量超过 limits.max_devices")
	}
	for _, device := range c.Devices {
		mac, err := NormalizeMAC(device.MAC)
		if err != nil {
			return err
		}
		if _, exists := seenMAC[mac]; exists {
			return fmt.Errorf("重复设备 MAC %s", mac)
		}
		seenMAC[mac] = struct{}{}
		if device.Slot < 0 || device.Slot >= c.Limits.MaxDevices {
			return fmt.Errorf("设备 %s 的槽位非法: %d", mac, device.Slot)
		}
		if _, exists := seenSlot[device.Slot]; exists {
			return fmt.Errorf("设备槽位重复: %d", device.Slot)
		}
		seenSlot[device.Slot] = struct{}{}
		if len(device.Name) > 80 {
			return fmt.Errorf("设备 %s 名称过长", mac)
		}
		seenPolicy := make(map[string]struct{}, len(device.Policies))
		for _, raw := range device.Policies {
			pattern, err := domain.ParsePattern(raw)
			if err != nil {
				return fmt.Errorf("设备 %s 策略非法: %w", mac, err)
			}
			canonical := pattern.String()
			if _, exists := seenPolicy[canonical]; exists {
				return fmt.Errorf("设备 %s 策略重复: %s", mac, canonical)
			}
			seenPolicy[canonical] = struct{}{}
		}
		seenPlugin := make(map[string]struct{}, len(device.Plugins))
		for _, plugin := range device.Plugins {
			if !identifierPattern.MatchString(plugin.ID) {
				return fmt.Errorf("设备 %s 插件 ID 非法: %q", mac, plugin.ID)
			}
			if _, exists := seenPlugin[plugin.ID]; exists {
				return fmt.Errorf("设备 %s 插件重复: %s", mac, plugin.ID)
			}
			seenPlugin[plugin.ID] = struct{}{}
			if len(plugin.Params) > 0 && !json.Valid(plugin.Params) {
				return fmt.Errorf("设备 %s 插件 %s 参数不是合法 JSON", mac, plugin.ID)
			}
		}
	}
	return nil
}

func validateUpstreams(c Config) error {
	seenID := make(map[string]struct{}, len(c.Upstreams))
	seenName := make(map[string]struct{}, len(c.Upstreams))
	for _, upstream := range c.Upstreams {
		if !identifierPattern.MatchString(upstream.ID) {
			return fmt.Errorf("上游 ID 非法: %q", upstream.ID)
		}
		if _, exists := seenID[upstream.ID]; exists {
			return fmt.Errorf("上游 ID 重复: %s", upstream.ID)
		}
		seenID[upstream.ID] = struct{}{}
		if upstream.Name == "" {
			return fmt.Errorf("上游 %s 缺少名称", upstream.ID)
		}
		if len(upstream.Name) > MaxUpstreamNameBytes {
			return fmt.Errorf("上游 %s 名称过长", upstream.ID)
		}
		if _, exists := seenName[upstream.Name]; exists {
			return fmt.Errorf("上游名称重复: %s", upstream.Name)
		}
		seenName[upstream.Name] = struct{}{}
		if upstream.Scheme != SchemeHTTP && upstream.Scheme != SchemeHTTPS && upstream.Scheme != SchemeSOCKS5 {
			return fmt.Errorf("上游 %s 方案非法: %q", upstream.ID, upstream.Scheme)
		}
		if _, err := domain.NormalizeHost(upstream.Host); err != nil {
			return fmt.Errorf("上游 %s 主机非法: %w", upstream.ID, err)
		}
		if upstream.Port <= 0 || upstream.Port > 65535 {
			return fmt.Errorf("上游 %s 端口非法: %d", upstream.ID, upstream.Port)
		}
		if time.Duration(upstream.DialTimeout) < 0 {
			return fmt.Errorf("上游 %s 连接超时不能为负", upstream.ID)
		}
		if upstream.TLS.CA != "" || upstream.TLS.ServerName != "" {
			if upstream.Scheme != SchemeHTTPS {
				return fmt.Errorf("上游 %s 仅 HTTPS 代理支持 TLS 配置", upstream.ID)
			}
		}
		if upstream.TLS.CA != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(upstream.TLS.CA)) {
				return fmt.Errorf("上游 %s 自定义 CA 不是合法 PEM", upstream.ID)
			}
		}
		if upstream.TLS.ServerName != "" {
			if _, err := domain.NormalizeHost(upstream.TLS.ServerName); err != nil {
				return fmt.Errorf("上游 %s TLS SNI 非法: %w", upstream.ID, err)
			}
		}
	}
	return nil
}

func validateRoutes(c Config) error {
	devices := make(map[string]struct{}, len(c.Devices))
	for _, device := range c.Devices {
		devices[device.MAC] = struct{}{}
	}
	upstreams := make(map[string]struct{}, len(c.Upstreams))
	for _, upstream := range c.Upstreams {
		upstreams[upstream.ID] = struct{}{}
	}
	seenID := make(map[string]struct{}, len(c.Routes))
	seenKey := make(map[string]struct{}, len(c.Routes))
	for _, route := range c.Routes {
		if !identifierPattern.MatchString(route.ID) {
			return fmt.Errorf("路由 ID 非法: %q", route.ID)
		}
		if _, exists := seenID[route.ID]; exists {
			return fmt.Errorf("路由 ID 重复: %s", route.ID)
		}
		seenID[route.ID] = struct{}{}
		pattern, err := domain.ParsePattern(route.Pattern)
		if err != nil {
			return fmt.Errorf("路由 %s 模式非法: %w", route.ID, err)
		}
		if _, exists := upstreams[route.UpstreamID]; !exists {
			return fmt.Errorf("路由 %s 引用了不存在的上游 %s", route.ID, route.UpstreamID)
		}
		deviceMAC := ""
		if route.DeviceMAC != "" {
			mac, err := NormalizeMAC(route.DeviceMAC)
			if err != nil {
				return fmt.Errorf("路由 %s: %w", route.ID, err)
			}
			if _, exists := devices[mac]; !exists {
				return fmt.Errorf("路由 %s 引用了不存在的设备 %s", route.ID, mac)
			}
			deviceMAC = mac
		}
		priority := c.RouteDefaults.Priority
		if route.Priority != nil {
			priority = *route.Priority
		}
		key := fmt.Sprintf("%s|%s|%d", deviceMAC, pattern.String(), priority)
		if _, exists := seenKey[key]; exists {
			return fmt.Errorf("路由冲突: 作用域=%s 模式=%s 优先级=%d", deviceMAC, pattern.String(), priority)
		}
		seenKey[key] = struct{}{}
	}
	return nil
}

func portRange(base, count int) (int, int, error) {
	if count <= 0 {
		return 0, 0, fmt.Errorf("数量必须为正")
	}
	if base <= 0 || base > 65535 {
		return 0, 0, fmt.Errorf("基址非法: %d", base)
	}
	end := int64(base) + int64(count) - 1
	if end > 65535 {
		return 0, 0, fmt.Errorf("范围越过 65535")
	}
	return base, int(end), nil
}

func rangesOverlap(aStart, aEnd, bStart, bEnd int) bool {
	return aStart <= bEnd && bStart <= aEnd
}

func rangeContains(start, end, port int) bool {
	return port >= start && port <= end
}

func joinRouteKey(parts ...string) string {
	return strings.Join(parts, "|")
}
