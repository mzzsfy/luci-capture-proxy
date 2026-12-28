package dns

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

type fakeOrigDstResolver struct {
	dest     netip.AddrPort
	err      error
	udpCalls atomic.Int32
	tcpCalls atomic.Int32
}

func (f *fakeOrigDstResolver) UDPControlMessage([]byte) (netip.AddrPort, error) {
	f.udpCalls.Add(1)
	if f.err != nil {
		return netip.AddrPort{}, f.err
	}
	return f.dest, nil
}

func (f *fakeOrigDstResolver) TCPSocket(net.Conn) (netip.AddrPort, error) {
	f.tcpCalls.Add(1)
	if f.err != nil {
		return netip.AddrPort{}, f.err
	}
	return f.dest, nil
}

func waitServer(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("DNS 服务未在期限内停止")
		return nil
	}
}

func startUDPServer(t *testing.T, srv *Server, ctx context.Context) (*net.UDPConn, <-chan error) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeUDP(ctx, conn) }()
	return conn, done
}

func TestServer_UDPFakeAndForward(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 45 * time.Second
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
	})
	catalog := newMemoryCatalog(t, clock)
	upstream := startUDPUpstream(t, func(query []byte) []byte {
		return realAReply(query, net.ParseIP(testRealIPv4), 60)
	})
	handler, _ := newTestHandler(t, compiled, catalog, clock, time.Second)
	resolver := &fakeOrigDstResolver{dest: netip.MustParseAddrPort(upstream.addr)}
	srv := NewServer(handler, resolver)
	ctx := context.Background()
	conn, done := startUDPServer(t, srv, ctx)

	client, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, dns.MaxMsgSize)

	query := newQuery(t, "example.com", dns.TypeA)
	if _, err := client.Write(query); err != nil {
		t.Fatalf("write: %v", err)
	}
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read fake: %v", err)
	}
	fake := unpackMsg(t, buf[:n])
	record := requireARecord(t, fake)
	if record.Hdr.Ttl != secondsOf(fakeTTL) {
		t.Fatalf("TTL = %d, want %d", record.Hdr.Ttl, secondsOf(fakeTTL))
	}
	prefix := fakePrefixOf(t, compiled)
	ip, _ := netip.AddrFromSlice(record.A)
	if !prefix.Contains(ip) {
		t.Fatalf("UDP 应返回 fake A, got %v", record.A)
	}

	forwardQuery := newQuery(t, "example.net", dns.TypeA)
	if _, err := client.Write(forwardQuery); err != nil {
		t.Fatalf("write forward: %v", err)
	}
	n, err = client.Read(buf)
	if err != nil {
		t.Fatalf("read forward: %v", err)
	}
	forwarded := unpackMsg(t, buf[:n])
	realRecord := requireARecord(t, forwarded)
	if !realRecord.A.Equal(net.ParseIP(testRealIPv4)) {
		t.Fatalf("UDP 转发应返回上游真实地址, got %v", realRecord.A)
	}
	if resolver.udpCalls.Load() != 2 {
		t.Fatalf("原始目的地址解析次数 = %d, want 2", resolver.udpCalls.Load())
	}
	if upstream.queries.Load() != 1 {
		t.Fatalf("上游查询次数 = %d, want 1", upstream.queries.Load())
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("close server: %v", err)
	}
	if err := waitServer(t, done); err != nil {
		t.Fatalf("serve udp: %v", err)
	}
}

func TestServer_UDPContextCancel(t *testing.T) {
	compiled := testConfig(t, nil)
	clock := newTestClock()
	handler, _ := newTestHandler(t, compiled, newMemoryCatalog(t, clock), clock, time.Second)
	srv := NewServer(handler, &fakeOrigDstResolver{dest: netip.MustParseAddrPort("192.0.2.53:53")})
	ctx, cancel := context.WithCancel(context.Background())
	_, done := startUDPServer(t, srv, ctx)
	cancel()
	if err := waitServer(t, done); err != nil {
		t.Fatalf("context 取消后 ServeUDP 应正常返回: %v", err)
	}
}

func TestServer_TCPMultipleQueriesAndConcurrentConnections(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 45 * time.Second
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
	})
	catalog := newMemoryCatalog(t, clock)
	upstream := startTCPUpstream(t, func(query []byte) []byte {
		return realAReply(query, net.ParseIP(testRealIPv4), 60)
	})
	handler, _ := newTestHandler(t, compiled, catalog, clock, time.Second)
	resolver := &fakeOrigDstResolver{dest: netip.MustParseAddrPort(upstream.addr)}
	srv := NewServer(handler, resolver)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ServeTCP(ctx, listener) }()

	conn, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	dnsConn := &dns.Conn{Conn: conn}

	send := func(name string, qtype uint16) *dns.Msg {
		t.Helper()
		query := new(dns.Msg)
		query.SetQuestion(dns.Fqdn(name), qtype)
		if err := dnsConn.WriteMsg(query); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		response, err := dnsConn.ReadMsg()
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return response
	}

	fake := send("example.com", dns.TypeA)
	record := requireARecord(t, fake)
	if record.Hdr.Ttl != secondsOf(fakeTTL) {
		t.Fatalf("TCP fake TTL = %d, want %d", record.Hdr.Ttl, secondsOf(fakeTTL))
	}
	reala := send("example.net", dns.TypeA)
	if got := requireARecord(t, reala); !got.A.Equal(net.ParseIP(testRealIPv4)) {
		t.Fatalf("TCP 转发 A = %v", got.A)
	}
	negative := send("example.com", dns.TypeAAAA)
	if negative.Rcode != dns.RcodeSuccess || len(negative.Answer) != 0 || len(negative.Ns) != 1 {
		t.Fatalf("TCP NODATA 应答异常: %+v", negative)
	}
	if _, ok := negative.Ns[0].(*dns.SOA); !ok {
		t.Fatalf("TCP NODATA authority = %T", negative.Ns[0])
	}
	if resolver.tcpCalls.Load() != 1 {
		t.Fatalf("TCP 原始目的地址应每连接解析一次, got %d", resolver.tcpCalls.Load())
	}
	if upstream.queries.Load() != 1 {
		t.Fatalf("TCP 上游查询次数 = %d, want 1", upstream.queries.Load())
	}
	_ = conn.Close()

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client, err := net.Dial("tcp4", listener.Addr().String())
			if err != nil {
				t.Errorf("concurrent dial: %v", err)
				return
			}
			defer client.Close()
			if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Errorf("concurrent deadline: %v", err)
				return
			}
			dc := &dns.Conn{Conn: client}
			query := new(dns.Msg)
			query.SetQuestion("example.com.", dns.TypeA)
			if err := dc.WriteMsg(query); err != nil {
				t.Errorf("concurrent write: %v", err)
				return
			}
			response, err := dc.ReadMsg()
			if err != nil {
				t.Errorf("concurrent read: %v", err)
				return
			}
			if len(response.Answer) != 1 {
				t.Errorf("concurrent answer = %v", response.Answer)
			}
		}()
	}
	wg.Wait()
	if resolver.tcpCalls.Load() != 3 {
		t.Fatalf("并发连接原始目的地址解析次数 = %d, want 3", resolver.tcpCalls.Load())
	}

	cancel()
	if err := waitServer(t, done); err != nil {
		t.Fatalf("serve tcp: %v", err)
	}
}

func TestServer_ListenHelpersStopOnCancel(t *testing.T) {
	compiled := testConfig(t, nil)
	handler, _ := newTestHandler(t, compiled, newMemoryCatalog(t, newTestClock()), newTestClock(), time.Second)
	srv := NewServer(handler, &fakeOrigDstResolver{dest: netip.MustParseAddrPort("192.0.2.53:53")})
	ctx, cancel := context.WithCancel(context.Background())
	udpDone := make(chan error, 1)
	tcpDone := make(chan error, 1)
	go func() { udpDone <- srv.ListenUDP(ctx, "127.0.0.1:0") }()
	go func() { tcpDone <- srv.ListenTCP(ctx, "127.0.0.1:0") }()
	cancel()
	if err := waitServer(t, udpDone); err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	if err := waitServer(t, tcpDone); err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
}

func TestServer_OriginalDestErrorDropsQuery(t *testing.T) {
	compiled := testConfig(t, nil)
	handler, _ := newTestHandler(t, compiled, newMemoryCatalog(t, newTestClock()), newTestClock(), time.Second)
	resolver := &fakeOrigDstResolver{err: context.Canceled}
	srv := NewServer(handler, resolver)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn, done := startUDPServer(t, srv, ctx)
	client, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := client.Write(newQuery(t, "example.com", dns.TypeA)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, dns.MaxMsgSize)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("无法获取原始目的地址时不应响应")
	}
	cancel()
	if err := waitServer(t, done); err != nil {
		t.Fatalf("serve udp: %v", err)
	}
}
