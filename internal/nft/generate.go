package nft

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	familyName                = "inet"
	chainPrerouting           = "prerouting"
	chainForward              = "forward"
	natHookPriority           = "dstnat"
	filterHookPriority        = "filter"
	loopbackIPv4              = "127.0.0.1"
	dnsPort            uint16 = 53
	quicPort           uint16 = 443

	ethernetMACLength = 6
	// maxInterfaceNameLen 与配置校验的接口名长度上限一致。
	maxInterfaceNameLen = 64
	scriptHeader        = "# 自有表，由 luci-capture-proxy 管理，不修改其他表\n"
	scriptIndent        = "  "
	scriptRuleIndent    = "    "
	quicRejectStatement = "reject with icmp type port-unreachable"
	// QuicRejectedCounter 是 QUIC 拒绝计数器的名称。
	QuicRejectedCounter = "quic_rejected"
)

var (
	tableNamePattern     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	interfaceNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)
)

// Generate 根据规格生成单事务替换自有表的 nft 脚本，只包含自有表的销毁与重建。
func Generate(spec Spec) (string, error) {
	if err := validateSpec(spec); err != nil {
		return "", err
	}
	var builder strings.Builder
	builder.WriteString(scriptHeader)
	fmt.Fprintf(&builder, "destroy table %s %s\n", familyName, spec.Table)
	fmt.Fprintf(&builder, "table %s %s {\n", familyName, spec.Table)
	fmt.Fprintf(&builder, "%scounter %s {}\n", scriptIndent, QuicRejectedCounter)

	fmt.Fprintf(&builder, "%schain %s {\n", scriptIndent, chainPrerouting)
	fmt.Fprintf(&builder, "%stype nat hook prerouting priority %s; policy accept;\n", scriptRuleIndent, natHookPriority)
	writePreroutingRules(&builder, spec)
	fmt.Fprintf(&builder, "%s}\n", scriptIndent)

	fmt.Fprintf(&builder, "%schain %s {\n", scriptIndent, chainForward)
	fmt.Fprintf(&builder, "%stype filter hook forward priority %s; policy accept;\n", scriptRuleIndent, filterHookPriority)
	writeForwardRules(&builder, spec)
	fmt.Fprintf(&builder, "%s}\n", scriptIndent)
	builder.WriteString("}\n")
	return builder.String(), nil
}

// writePreroutingRules 按 DNS、捕获、租约的顺序写入重定向规则。
func writePreroutingRules(builder *strings.Builder, spec Spec) {
	for _, device := range spec.Devices {
		if !device.CaptureActive {
			continue
		}
		base := ruleBase(spec.LANInterface, device.MAC)
		writeRule(builder, base, transportMatch("udp", dnsPort), dnatTarget(device.DNSPort))
		writeRule(builder, base, transportMatch("tcp", dnsPort), dnatTarget(device.DNSPort))
	}
	for _, device := range spec.Devices {
		if !device.CaptureActive || len(spec.CapturePorts) == 0 {
			continue
		}
		writeRule(builder,
			ruleBase(spec.LANInterface, device.MAC),
			excludeCondition(spec.ExcludePrefixes),
			capturePortMatch(spec.CapturePorts),
			dnatTarget(device.ProxyPort),
		)
	}
	for _, device := range spec.Devices {
		if device.CaptureActive || !device.HasLease || len(spec.CapturePorts) == 0 {
			continue
		}
		writeRule(builder,
			ruleBase(spec.LANInterface, device.MAC),
			fakeAddressMatch(spec.FakePrefix),
			excludeCondition(spec.ExcludePrefixes),
			capturePortMatch(spec.CapturePorts),
			dnatTarget(device.ProxyPort),
		)
	}
}

// writeForwardRules 写入仅针对捕获设备的 QUIC 拒绝与计数规则。
func writeForwardRules(builder *strings.Builder, spec Spec) {
	for _, device := range spec.Devices {
		if !device.CaptureActive {
			continue
		}
		writeRule(builder,
			ruleBase(spec.LANInterface, device.MAC),
			excludeCondition(spec.ExcludePrefixes),
			transportMatch("udp", quicPort),
			fmt.Sprintf("counter name %q", QuicRejectedCounter),
			quicRejectStatement,
		)
	}
}

func writeRule(builder *strings.Builder, parts ...string) {
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			kept = append(kept, part)
		}
	}
	builder.WriteString(scriptRuleIndent)
	builder.WriteString(strings.Join(kept, " "))
	builder.WriteString("\n")
}

func ruleBase(lanInterface string, mac net.HardwareAddr) string {
	return fmt.Sprintf("iifname %q ether saddr %s meta nfproto ipv4", lanInterface, mac.String())
}

func transportMatch(protocol string, port uint16) string {
	return fmt.Sprintf("%s dport %d", protocol, port)
}

func capturePortMatch(ports []uint16) string {
	values := make([]string, 0, len(ports))
	for _, port := range ports {
		values = append(values, strconv.FormatUint(uint64(port), 10))
	}
	return "tcp dport { " + strings.Join(values, ", ") + " }"
}

func dnatTarget(port uint16) string {
	return fmt.Sprintf("dnat ip to %s:%d", loopbackIPv4, port)
}

func fakeAddressMatch(prefix netip.Prefix) string {
	return fmt.Sprintf("ip daddr %s", prefix.Masked())
}

func excludeCondition(prefixes []netip.Prefix) string {
	if len(prefixes) == 0 {
		return ""
	}
	values := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		values = append(values, prefix.Masked().String())
	}
	return "ip daddr != { " + strings.Join(values, ", ") + " }"
}

func validateSpec(spec Spec) error {
	if !validTableName(spec.Table) {
		return fmt.Errorf("nft 表名非法: %q", spec.Table)
	}
	if !validInterfaceName(spec.LANInterface) {
		return fmt.Errorf("LAN 接口名非法: %q", spec.LANInterface)
	}
	if err := validateIPv4Prefix("fake 前缀", spec.FakePrefix); err != nil {
		return err
	}
	for _, prefix := range spec.ExcludePrefixes {
		if err := validateIPv4Prefix("排除前缀", prefix); err != nil {
			return err
		}
	}
	for _, port := range spec.CapturePorts {
		if port == 0 {
			return fmt.Errorf("捕获端口非法: %d", port)
		}
	}
	for _, device := range spec.Devices {
		if !device.CaptureActive && !device.HasLease {
			continue
		}
		if len(device.MAC) != ethernetMACLength {
			return fmt.Errorf("设备 MAC 非法: %q", device.MAC)
		}
		if device.ProxyPort == 0 {
			return fmt.Errorf("设备 %s 代理端口非法", device.MAC)
		}
		if device.CaptureActive && device.DNSPort == 0 {
			return fmt.Errorf("设备 %s DNS 端口非法", device.MAC)
		}
	}
	return nil
}

func validTableName(name string) bool {
	return tableNamePattern.MatchString(name)
}

func validInterfaceName(name string) bool {
	return len(name) <= maxInterfaceNameLen && interfaceNamePattern.MatchString(name)
}

func validateIPv4Prefix(label string, prefix netip.Prefix) error {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return fmt.Errorf("%s必须为 IPv4 前缀: %s", label, prefix)
	}
	return nil
}
