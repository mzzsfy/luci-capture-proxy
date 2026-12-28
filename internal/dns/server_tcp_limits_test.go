package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestServer_TCPDefaultsAreBounded(t *testing.T) {
	srv := NewServer(nil, nil)
	if srv.TCPIdleTimeout != DefaultTCPIdleTimeout {
		t.Fatalf("TCPIdleTimeout = %v, want %v", srv.TCPIdleTimeout, DefaultTCPIdleTimeout)
	}
	if srv.TCPMaxLifetime != DefaultTCPMaxLifetime {
		t.Fatalf("TCPMaxLifetime = %v, want %v", srv.TCPMaxLifetime, DefaultTCPMaxLifetime)
	}
	if srv.TCPMaxConnections != DefaultTCPMaxConnections {
		t.Fatalf("TCPMaxConnections = %d, want %d", srv.TCPMaxConnections, DefaultTCPMaxConnections)
	}
	if DefaultTCPIdleTimeout <= 0 || DefaultTCPMaxLifetime <= 0 || DefaultTCPMaxConnections <= 0 {
		t.Fatal("TCP 限制默认值必须为正数")
	}
	srv.TCPIdleTimeout = 0
	srv.TCPMaxLifetime = -time.Second
	srv.TCPMaxConnections = 0
	limits := srv.effectiveTCPLimits()
	if limits.idleTimeout != DefaultTCPIdleTimeout {
		t.Fatalf("零值空闲超时 = %v, want 默认值", limits.idleTimeout)
	}
	if limits.maxLifetime != DefaultTCPMaxLifetime {
		t.Fatalf("零值最大寿命 = %v, want 默认值", limits.maxLifetime)
	}
	if limits.maxConnections != DefaultTCPMaxConnections {
		t.Fatalf("零值并发上限 = %d, want 默认值", limits.maxConnections)
	}
}

func startTCPTestServer(t *testing.T, idleTimeout, maxLifetime time.Duration, maxConnections int) (*Server, string) {
	t.Helper()
	clock := newTestClock()
	handler, _ := newTestHandler(t, testConfig(t, nil), newMemoryCatalog(t, clock), clock, time.Second)
	srv := NewServer(handler, &fakeOrigDstResolver{dest: netip.MustParseAddrPort(testDNSServer)})
	srv.TCPIdleTimeout = idleTimeout
	srv.TCPMaxLifetime = maxLifetime
	srv.TCPMaxConnections = maxConnections
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeTCP(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("serve tcp: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("serve tcp 未在期限内停止")
		}
	})
	return srv, listener.Addr().String()
}

func TestServer_TCPTimeoutReleasesConnection(t *testing.T) {
	const (
		shortTimeout = 250 * time.Millisecond
		longTimeout  = 5 * time.Second
	)
	tests := []struct {
		name        string
		idleTimeout time.Duration
		maxLifetime time.Duration
	}{
		{name: "空闲超时", idleTimeout: shortTimeout, maxLifetime: longTimeout},
		{name: "最大寿命", idleTimeout: longTimeout, maxLifetime: shortTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, addr := startTCPTestServer(t, tt.idleTimeout, tt.maxLifetime, 1)
			first, err := net.Dial("tcp4", addr)
			if err != nil {
				t.Fatalf("dial first: %v", err)
			}
			defer first.Close()
			if err := first.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatalf("set read deadline: %v", err)
			}
			var buf [1]byte
			if _, err := first.Read(buf[:]); err == nil {
				t.Fatal("超时连接不应收到数据")
			} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				t.Fatalf("连接应在服务端超时后关闭: %v", err)
			}

			if got := tcpConnCount(srv); got != 0 {
				t.Fatalf("超时连接计数 = %d, want 0", got)
			}
			second, err := net.Dial("tcp4", addr)
			if err != nil {
				t.Fatalf("超时连接释放后应可再连: %v", err)
			}
			defer second.Close()
			if err := second.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			dc := &dns.Conn{Conn: second}
			query := new(dns.Msg)
			query.SetQuestion("example.com.", dns.TypeA)
			if err := dc.WriteMsg(query); err != nil {
				t.Fatalf("write query: %v", err)
			}
			response, err := dc.ReadMsg()
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			if len(response.Answer) != 1 {
				t.Fatalf("answer = %v", response.Answer)
			}
		})
	}
}

func TestServer_TCPConnectionLimitRejectsAndRecovers(t *testing.T) {
	srv, addr := startTCPTestServer(t, 5*time.Second, 10*time.Second, 1)
	first, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatalf("dial first: %v", err)
	}
	if err := first.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set first deadline: %v", err)
	}
	firstDNS := &dns.Conn{Conn: first}
	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)
	if err := firstDNS.WriteMsg(query); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if _, err := firstDNS.ReadMsg(); err != nil {
		t.Fatalf("first read: %v", err)
	}

	second, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatalf("dial second: %v", err)
	}
	defer second.Close()
	if err := second.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set second deadline: %v", err)
	}
	secondDNS := &dns.Conn{Conn: second}
	if err := secondDNS.WriteMsg(query); err == nil {
		if _, err := secondDNS.ReadMsg(); err == nil {
			t.Fatal("超过并发上限的连接不应收到 DNS 应答")
		} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			t.Fatalf("超过并发上限的连接应立即关闭: %v", err)
		}
	}
	if got := tcpConnCount(srv); got != 1 {
		t.Fatalf("拒绝超限连接后计数 = %d, want 1", got)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("close first: %v", err)
	}
	waitTCPConnCount(t, srv, 0)

	third, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatalf("连接释放后应可再连: %v", err)
	}
	defer third.Close()
	if err := third.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set third deadline: %v", err)
	}
	thirdDNS := &dns.Conn{Conn: third}
	if err := thirdDNS.WriteMsg(query); err != nil {
		t.Fatalf("third write: %v", err)
	}
	response, err := thirdDNS.ReadMsg()
	if err != nil {
		t.Fatalf("third read: %v", err)
	}
	if len(response.Answer) != 1 {
		t.Fatalf("third answer = %v", response.Answer)
	}
}

func tcpConnCount(srv *Server) int {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	return srv.tcpConns
}

func waitTCPConnCount(t *testing.T, srv *Server, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got := tcpConnCount(srv); got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("TCP 连接计数 = %d, want %d", tcpConnCount(srv), want)
		}
		time.Sleep(time.Millisecond)
	}
}
