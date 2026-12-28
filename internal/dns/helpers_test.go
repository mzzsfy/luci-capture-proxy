package dns

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

const (
	testMAC      = "aa:bb:cc:dd:ee:01"
	testMAC2     = "aa:bb:cc:dd:ee:02"
	testRealIPv4 = "203.0.113.7"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func compileConfig(t *testing.T, cfg config.Config) *config.Compiled {
	t.Helper()
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("normalize config: %v", err)
	}
	compiled, err := config.Compile(cfg)
	if err != nil {
		t.Fatalf("compile config: %v", err)
	}
	return compiled
}

func testConfig(t *testing.T, mutate func(*config.Config)) *config.Compiled {
	t.Helper()
	cfg := config.Default()
	cfg.CaptureEnabled = true
	cfg.Devices = []config.Device{{
		Name:     "test",
		MAC:      testMAC,
		Slot:     0,
		Enabled:  true,
		Policies: []string{"example.com"},
	}}
	if mutate != nil {
		mutate(&cfg)
	}
	return compileConfig(t, cfg)
}

func mustPack(t *testing.T, msg *dns.Msg) []byte {
	t.Helper()
	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack dns msg: %v", err)
	}
	return raw
}

func newQuery(t *testing.T, name string, qtype uint16) []byte {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	return mustPack(t, msg)
}

func unpackMsg(t *testing.T, raw []byte) *dns.Msg {
	t.Helper()
	msg := new(dns.Msg)
	if err := msg.Unpack(raw); err != nil {
		t.Fatalf("unpack dns msg: %v", err)
	}
	return msg
}

func newMemoryCatalog(t *testing.T, clock *testClock) *Catalog {
	t.Helper()
	catalog, err := NewCatalog("", clock.Now)
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	return catalog
}

func fakePrefixOf(t *testing.T, compiled *config.Compiled) netip.Prefix {
	t.Helper()
	prefix, err := netip.ParsePrefix(compiled.Config().DNS.FakePrefix)
	if err != nil {
		t.Fatalf("parse fake prefix: %v", err)
	}
	return prefix
}

func newTestHandler(t *testing.T, compiled *config.Compiled, catalog *Catalog, clock *testClock, timeout time.Duration) (*Handler, *atomic.Pointer[config.Compiled]) {
	t.Helper()
	box := new(atomic.Pointer[config.Compiled])
	box.Store(compiled)
	handler := NewHandler(HandlerConfig{
		MAC:       testMAC,
		Catalog:   catalog,
		Config:    box.Load,
		Forwarder: &Forwarder{Timeout: timeout},
		Now:       clock.Now,
	})
	return handler, box
}

func realAReply(query []byte, ip net.IP, ttl uint32) []byte {
	request := new(dns.Msg)
	if err := request.Unpack(query); err != nil {
		return nil
	}
	reply := new(dns.Msg).SetReply(request)
	reply.RecursionAvailable = true
	if len(request.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		return mustPackNoT(reply)
	}
	reply.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   ip,
	}}
	return mustPackNoT(reply)
}

func refusedReply(query []byte) []byte {
	request := new(dns.Msg)
	if err := request.Unpack(query); err != nil {
		return nil
	}
	reply := new(dns.Msg).SetReply(request)
	reply.Rcode = dns.RcodeRefused
	return mustPackNoT(reply)
}

func mustPackNoT(msg *dns.Msg) []byte {
	raw, err := msg.Pack()
	if err != nil {
		return nil
	}
	return raw
}

type udpUpstream struct {
	addr     string
	queries  *atomic.Int32
	received chan []byte
}

func startUDPUpstream(t *testing.T, respond func(query []byte) []byte) *udpUpstream {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp upstream: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	upstream := &udpUpstream{
		addr:     conn.LocalAddr().String(),
		queries:  new(atomic.Int32),
		received: make(chan []byte, 16),
	}
	go func() {
		buf := make([]byte, dns.MaxMsgSize)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			upstream.queries.Add(1)
			select {
			case upstream.received <- query:
			default:
			}
			if respond == nil {
				continue
			}
			if response := respond(query); response != nil {
				_, _ = conn.WriteToUDP(response, addr)
			}
		}
	}()
	return upstream
}

type tcpUpstream struct {
	addr     string
	queries  *atomic.Int32
	received chan []byte
}

func startTCPUpstream(t *testing.T, respond func(query []byte) []byte) *tcpUpstream {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp upstream: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	upstream := &tcpUpstream{
		addr:     listener.Addr().String(),
		queries:  new(atomic.Int32),
		received: make(chan []byte, 16),
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var length [2]byte
					if _, err := io.ReadFull(conn, length[:]); err != nil {
						return
					}
					size := binary.BigEndian.Uint16(length[:])
					if size == 0 {
						return
					}
					query := make([]byte, int(size))
					if _, err := io.ReadFull(conn, query); err != nil {
						return
					}
					upstream.queries.Add(1)
					select {
					case upstream.received <- query:
					default:
					}
					if respond == nil {
						continue
					}
					response := respond(query)
					if response == nil {
						continue
					}
					frame := make([]byte, 2+len(response))
					binary.BigEndian.PutUint16(frame[:2], uint16(len(response)))
					copy(frame[2:], response)
					if _, err := conn.Write(frame); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return upstream
}
