// Package nft 生成并应用捕获代理的自有 nftables 表。
package nft

import (
	"net"
	"net/netip"
)

// TableName 是本服务独占的 nftables 表名。
const TableName = "capture_proxy"

// Spec 描述一次规则生成的完整输入。
type Spec struct {
	// Table 是自有 inet 表名。
	Table string
	// LANInterface 是 LAN 入口接口名。
	LANInterface string
	// ExcludePrefixes 是不进入捕获与 QUIC 拒绝的目标 IPv4 前缀；DNS 不受限。
	ExcludePrefixes []netip.Prefix
	// CapturePorts 是 TCP 捕获端口列表。
	CapturePorts []uint16
	// FakePrefix 是 fake 地址池 IPv4 前缀。
	FakePrefix netip.Prefix
	// Devices 是设备规则列表；关闭且无租约的设备被跳过。
	Devices []Device
}

// Device 描述一台设备的规则输入。
type Device struct {
	// MAC 是设备以太网 MAC。
	MAC net.HardwareAddr
	// ProxyPort 是设备透明代理本地端口。
	ProxyPort uint16
	// DNSPort 是设备 DNS 本地端口，捕获设备必填。
	DNSPort uint16
	// CaptureActive 是全局开关与设备开关合并后的捕获状态。
	CaptureActive bool
	// HasLease 表示设备存在仍有效的 fake 租约。
	HasLease bool
}
