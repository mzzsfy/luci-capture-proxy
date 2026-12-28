//go:build linux

package origdst

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func origDstControlMessage(ip [4]byte, port uint16) []byte {
	data := make([]byte, sockaddrInetSize)
	binary.NativeEndian.PutUint16(data[0:2], uint16(unix.AF_INET))
	binary.BigEndian.PutUint16(data[2:4], port)
	copy(data[4:8], ip[:])
	buf := make([]byte, unix.CmsgSpace(len(data)))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&buf[0]))
	header.Level = unix.SOL_IP
	header.Type = unix.IP_ORIGDSTADDR
	header.SetLen(unix.CmsgLen(len(data)))
	copy(buf[unix.CmsgLen(0):], data)
	return buf
}

func TestSystemResolver_UDPControlMessage(t *testing.T) {
	resolver := SystemResolver{}
	got, err := resolver.UDPControlMessage(origDstControlMessage([4]byte{192, 0, 2, 53}, 53))
	if err != nil {
		t.Fatalf("parse control message: %v", err)
	}
	if want := netip.MustParseAddrPort("192.0.2.53:53"); got != want {
		t.Fatalf("address = %s, want %s", got, want)
	}
	if _, err := resolver.UDPControlMessage(nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty control message err = %v, want ErrNotFound", err)
	}
	badFamily := origDstControlMessage([4]byte{192, 0, 2, 53}, 53)
	offset := unix.CmsgLen(0)
	binary.NativeEndian.PutUint16(badFamily[offset:offset+2], uint16(unix.AF_INET6))
	if _, err := resolver.UDPControlMessage(badFamily); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad family err = %v, want ErrInvalid", err)
	}
}

func TestSystemResolver_TCPSocketLoopback(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()
	got, err := SystemResolver{}.TCPSocket(server)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOPROTOOPT) {
			t.Skipf("当前内核无 conntrack 原始目的地址: %v", err)
		}
		t.Fatalf("TCPSocket: %v", err)
	}
	want := netip.MustParseAddrPort(listener.Addr().String())
	if got != want {
		t.Fatalf("TCPSocket = %s, want %s", got, want)
	}
}

func TestEnableUDP(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer conn.Close()
	if err := EnableUDP(conn); err != nil {
		t.Fatalf("EnableUDP: %v", err)
	}
}
