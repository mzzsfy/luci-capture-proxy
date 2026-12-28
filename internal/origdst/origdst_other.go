//go:build !linux

package origdst

import (
	"net"
	"net/netip"
)

// UDPControlMessage 在非 Linux 平台不可用。
func (SystemResolver) UDPControlMessage([]byte) (netip.AddrPort, error) {
	return netip.AddrPort{}, ErrUnsupported
}

// TCPSocket 在非 Linux 平台不可用。
func (SystemResolver) TCPSocket(net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, ErrUnsupported
}

// EnableUDP 在非 Linux 平台不可用。
func EnableUDP(*net.UDPConn) error {
	return ErrUnsupported
}
