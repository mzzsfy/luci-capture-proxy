package manager

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

const ipv4AddressBits = 32

// InterfaceSnapshot 是单个网络接口的 IPv4 前缀快照。
type InterfaceSnapshot struct {
	// Name 是接口名。
	Name string
	// Prefixes 是接口上的 IPv4 地址前缀，保留接口地址的主机位用于推导本机 /32。
	Prefixes []netip.Prefix
}

// InterfaceProvider 读取本机接口与 IPv4 地址，测试可注入替代实现。
type InterfaceProvider interface {
	// Interfaces 返回当前本机接口快照。
	Interfaces() ([]InterfaceSnapshot, error)
}

type netInterfaceProvider struct{}

func (netInterfaceProvider) Interfaces() ([]InterfaceSnapshot, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("列出网络接口: %w", err)
	}
	snapshots := make([]InterfaceSnapshot, 0, len(interfaces))
	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("读取接口 %s 地址: %w", iface.Name, err)
		}
		prefixes := make([]netip.Prefix, 0, len(addrs))
		for _, addr := range addrs {
			prefix, ok := ipv4Prefix(addr)
			if !ok {
				continue
			}
			prefixes = append(prefixes, prefix)
		}
		snapshots = append(snapshots, InterfaceSnapshot{Name: iface.Name, Prefixes: prefixes})
	}
	return snapshots, nil
}

// ipv4Prefix 将接口地址转换为 IPv4 前缀，忽略 IPv6。
func ipv4Prefix(addr net.Addr) (netip.Prefix, bool) {
	var ip net.IP
	var bits int
	switch value := addr.(type) {
	case *net.IPNet:
		ones, total := value.Mask.Size()
		if total != ipv4AddressBits {
			return netip.Prefix{}, false
		}
		ip = value.IP
		bits = ones
	case *net.IPAddr:
		ip = value.IP
		bits = ipv4AddressBits
	default:
		return netip.Prefix{}, false
	}
	ipv4 := ip.To4()
	if ipv4 == nil {
		return netip.Prefix{}, false
	}
	address, ok := netip.AddrFromSlice(ipv4)
	if !ok {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address, bits), true
}

// resolveExcludePrefixes 使用候选配置与本机接口快照推导有效排除前缀。
func (m *Manager) resolveExcludePrefixes(compiled *config.Compiled) ([]netip.Prefix, error) {
	if compiled == nil {
		return nil, errors.New("缺少配置")
	}
	interfaces, err := m.interfaces.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("读取本机接口地址: %w", err)
	}
	return buildExcludePrefixes(compiled.Config(), interfaces)
}

// buildExcludePrefixes 合并 LAN 子网、本机 IPv4 地址与显式排除 CIDR，去重并规范化。
func buildExcludePrefixes(cfg config.Config, interfaces []InterfaceSnapshot) ([]netip.Prefix, error) {
	lan := cfg.Network.LANInterface
	seen := make(map[netip.Prefix]struct{})
	lanFound := false
	for _, iface := range interfaces {
		for _, prefix := range iface.Prefixes {
			if !prefix.IsValid() || !prefix.Addr().Is4() {
				continue
			}
			seen[netip.PrefixFrom(prefix.Addr(), ipv4AddressBits)] = struct{}{}
			if iface.Name == lan {
				lanFound = true
				seen[prefix.Masked()] = struct{}{}
			}
		}
	}
	if !lanFound {
		return nil, fmt.Errorf("LAN 接口 %q 不存在或没有 IPv4 地址，无法推导排除网段", lan)
	}
	for _, raw := range cfg.Network.ExcludeCIDRs {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("排除网段必须为 IPv4 CIDR: %q", raw)
		}
		seen[prefix.Masked()] = struct{}{}
	}
	prefixes := make([]netip.Prefix, 0, len(seen))
	for prefix := range seen {
		prefixes = append(prefixes, prefix)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if comparison := prefixes[i].Addr().Compare(prefixes[j].Addr()); comparison != 0 {
			return comparison < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
	return prefixes, nil
}

// destinationExcluded 判断目标地址是否命中有效排除前缀。
func destinationExcluded(prefixes []netip.Prefix, destination netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(destination) {
			return true
		}
	}
	return false
}
