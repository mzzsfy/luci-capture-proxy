// Package origdst 提取透明重定向前客户端访问的原始目的地址。
package origdst

import (
	"errors"
	"net"
	"net/netip"
)

var (
	// ErrUnsupported 表示当前平台不支持原始目的地址提取。
	ErrUnsupported = errors.New("origdst: 平台不支持原始目的地址")
	// ErrNotFound 表示控制消息中没有原始目的地址。
	ErrNotFound = errors.New("origdst: 控制消息缺少原始目的地址")
	// ErrInvalid 表示原始目的地址数据格式非法。
	ErrInvalid = errors.New("origdst: 原始目的地址格式非法")
	// ErrUnsupportedConn 表示连接类型无法提取原始目的地址。
	ErrUnsupportedConn = errors.New("origdst: 连接不支持原始目的地址")
)

// Resolver 提供 UDP 控制消息与 TCP socket 的原始目的地址。
type Resolver interface {
	UDPControlMessage(oob []byte) (netip.AddrPort, error)
	TCPSocket(conn net.Conn) (netip.AddrPort, error)
}

// SystemResolver 使用内核提供的原始目的地址接口。
type SystemResolver struct{}

// Default 是系统默认的 Resolver。
var Default Resolver = SystemResolver{}
