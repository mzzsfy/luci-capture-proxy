//go:build linux

package origdst

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	sockaddrInetSize = 16
	enableOption     = 1
)

// UDPControlMessage 解析 IP_RECVORIGDSTADDR 控制消息。
func (SystemResolver) UDPControlMessage(oob []byte) (netip.AddrPort, error) {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, message := range messages {
		if message.Header.Level != unix.SOL_IP || message.Header.Type != unix.IP_ORIGDSTADDR {
			continue
		}
		return parseSockaddrInet(message.Data)
	}
	return netip.AddrPort{}, ErrNotFound
}

// TCPSocket 通过 SO_ORIGINAL_DST 获取 IPv4 原始目的地址。
func (SystemResolver) TCPSocket(conn net.Conn) (netip.AddrPort, error) {
	syscallConn, ok := conn.(syscall.Conn)
	if !ok {
		return netip.AddrPort{}, ErrUnsupportedConn
	}
	raw, err := syscallConn.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var result netip.AddrPort
	var callErr error
	if err := raw.Control(func(fd uintptr) {
		var buffer [sockaddrInetSize]byte
		length := uint32(len(buffer))
		_, _, errno := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			unix.SOL_IP,
			unix.SO_ORIGINAL_DST,
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(unsafe.Pointer(&length)),
			0,
		)
		if errno != 0 {
			callErr = errno
			return
		}
		parsed, parseErr := parseSockaddrInet(buffer[:length])
		if parseErr != nil {
			callErr = parseErr
			return
		}
		result = parsed
	}); err != nil {
		return netip.AddrPort{}, err
	}
	if callErr != nil {
		return netip.AddrPort{}, callErr
	}
	if !result.IsValid() {
		return netip.AddrPort{}, ErrInvalid
	}
	return result, nil
}

// EnableUDP 启用 UDP socket 接收原始目的地址控制消息。
func EnableUDP(conn *net.UDPConn) error {
	if conn == nil {
		return ErrUnsupportedConn
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var callErr error
	if err := raw.Control(func(fd uintptr) {
		callErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, enableOption)
	}); err != nil {
		return err
	}
	return callErr
}

func parseSockaddrInet(data []byte) (netip.AddrPort, error) {
	if len(data) < sockaddrInetSize {
		return netip.AddrPort{}, ErrInvalid
	}
	if binary.NativeEndian.Uint16(data[0:2]) != uint16(unix.AF_INET) {
		return netip.AddrPort{}, ErrInvalid
	}
	port := binary.BigEndian.Uint16(data[2:4])
	var raw [4]byte
	copy(raw[:], data[4:8])
	return netip.AddrPortFrom(netip.AddrFrom4(raw), port), nil
}
