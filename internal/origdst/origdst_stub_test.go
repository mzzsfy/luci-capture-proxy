//go:build !linux

package origdst

import (
	"errors"
	"net"
	"testing"
)

func TestSystemResolverUnsupported(t *testing.T) {
	resolver := SystemResolver{}
	if _, err := resolver.UDPControlMessage(make([]byte, 32)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("UDPControlMessage err = %v, want ErrUnsupported", err)
	}
	if _, err := resolver.TCPSocket(nil); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("TCPSocket err = %v, want ErrUnsupported", err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer conn.Close()
	if err := EnableUDP(conn); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("EnableUDP err = %v, want ErrUnsupported", err)
	}
}
