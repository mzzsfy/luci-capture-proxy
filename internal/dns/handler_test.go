package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func secondsOf(d time.Duration) uint32 {
	return uint32(d / time.Second)
}

func requireARecord(t *testing.T, msg *dns.Msg) *dns.A {
	t.Helper()
	if len(msg.Answer) != 1 {
		t.Fatalf("answer count = %d, want 1", len(msg.Answer))
	}
	record, ok := msg.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer type = %T, want *dns.A", msg.Answer[0])
	}
	return record
}

func TestHandler_FakeAWithTTL(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 45 * time.Second
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
	})
	upstream := startUDPUpstream(t, nil)
	catalog := newMemoryCatalog(t, clock)
	handler, _ := newTestHandler(t, compiled, catalog, clock, 100*time.Millisecond)

	query := newQuery(t, "example.com", dns.TypeA)
	raw, err := handler.Handle(context.Background(), "udp", query, upstream.addr)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	msg := unpackMsg(t, raw)
	request := unpackMsg(t, query)
	if msg.Id != request.Id || !msg.Response || msg.Rcode != dns.RcodeSuccess {
		t.Fatalf("response header = %+v", msg.MsgHdr)
	}
	if !msg.RecursionAvailable {
		t.Fatal("fake 应答应设置 RA")
	}
	record := requireARecord(t, msg)
	if record.Hdr.Ttl != secondsOf(fakeTTL) {
		t.Fatalf("A 记录 TTL = %d, want %d", record.Hdr.Ttl, secondsOf(fakeTTL))
	}
	if record.Hdr.Name != "example.com." || record.Hdr.Class != dns.ClassINET {
		t.Fatalf("answer header = %+v", record.Hdr)
	}
	prefix := fakePrefixOf(t, compiled)
	ip, ok := netip.AddrFromSlice(record.A)
	if !ok || !prefix.Contains(ip) {
		t.Fatalf("fake IP = %v, 不在 %s 内", record.A, prefix)
	}
	if upstream.queries.Load() != 0 {
		t.Fatal("策略内 A 查询不应转发上游")
	}

	mapping, ok := catalog.Lookup(testMAC, "example.com")
	if !ok {
		t.Fatal("fake 应答后应有映射")
	}
	if mapping.FakeIP != ip {
		t.Fatalf("映射 fake IP = %s, A 记录 = %s", mapping.FakeIP, ip)
	}
	if mapping.DNSServer != upstream.addr {
		t.Fatalf("映射 DNS 服务器 = %q, want %q", mapping.DNSServer, upstream.addr)
	}
	if mapping.Source != SourceAQuery || !mapping.CreatedAt.Equal(clock.Now()) || !mapping.LastAnsweredAt.Equal(clock.Now()) {
		t.Fatalf("mapping = %+v", mapping)
	}
	if mapping.LeaseUntil != nil {
		t.Fatal("策略有效时不应设置租约")
	}

	again, err := handler.Handle(context.Background(), "udp", query, upstream.addr)
	if err != nil {
		t.Fatalf("handle again: %v", err)
	}
	againRecord := requireARecord(t, unpackMsg(t, again))
	if !againRecord.A.Equal(net.IP(mapping.FakeIP.AsSlice())) {
		t.Fatalf("同 host 第二次应答 fake IP 不同: %v != %s", againRecord.A, mapping.FakeIP)
	}
	if len(catalog.Mappings()) != 1 {
		t.Fatalf("同 host 不应创建多个映射: %d", len(catalog.Mappings()))
	}
}

func TestHandler_NegativeResponses(t *testing.T) {
	clock := newTestClock()
	negativeTTL := 2 * time.Minute
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.NegativeTTL = config.Duration(negativeTTL)
	})
	upstream := startUDPUpstream(t, nil)
	catalog := newMemoryCatalog(t, clock)
	handler, _ := newTestHandler(t, compiled, catalog, clock, 100*time.Millisecond)

	for _, qtype := range []uint16{dns.TypeAAAA, dns.TypeSVCB, dns.TypeHTTPS} {
		query := newQuery(t, "example.com", qtype)
		raw, err := handler.Handle(context.Background(), "udp", query, upstream.addr)
		if err != nil {
			t.Fatalf("handle %s: %v", dns.TypeToString[qtype], err)
		}
		msg := unpackMsg(t, raw)
		if msg.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s rcode = %s", dns.TypeToString[qtype], dns.RcodeToString[msg.Rcode])
		}
		if len(msg.Answer) != 0 {
			t.Fatalf("%s 应返回 NODATA, answer=%v", dns.TypeToString[qtype], msg.Answer)
		}
		if len(msg.Ns) != 1 {
			t.Fatalf("%s authority = %v, want 1 SOA", dns.TypeToString[qtype], msg.Ns)
		}
		soa, ok := msg.Ns[0].(*dns.SOA)
		if !ok {
			t.Fatalf("%s authority type = %T", dns.TypeToString[qtype], msg.Ns[0])
		}
		if soa.Hdr.Rrtype != dns.TypeSOA || soa.Hdr.Class != dns.ClassINET {
			t.Fatalf("%s SOA header = %+v", dns.TypeToString[qtype], soa.Hdr)
		}
		if soa.Hdr.Ttl != secondsOf(negativeTTL) {
			t.Fatalf("%s SOA TTL = %d, want %d", dns.TypeToString[qtype], soa.Hdr.Ttl, secondsOf(negativeTTL))
		}
		if soa.Minttl != secondsOf(negativeTTL) {
			t.Fatalf("%s SOA MINIMUM = %d, want %d", dns.TypeToString[qtype], soa.Minttl, secondsOf(negativeTTL))
		}
		if len(msg.Question) != 1 || msg.Question[0].Qtype != qtype {
			t.Fatalf("%s question = %v", dns.TypeToString[qtype], msg.Question)
		}
	}
	if len(catalog.Mappings()) != 0 {
		t.Fatal("NODATA 应答不应创建 fake 映射")
	}
	if upstream.queries.Load() != 0 {
		t.Fatal("策略内 NODATA 查询不应转发上游")
	}
}

func TestHandler_ForwardsOutsidePolicy(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, nil)
	catalog := newMemoryCatalog(t, clock)
	sent := make(chan []byte, 4)
	upstream := startUDPUpstream(t, func(query []byte) []byte {
		response := realAReply(query, net.ParseIP(testRealIPv4), 60)
		sent <- response
		return response
	})
	handler, _ := newTestHandler(t, compiled, catalog, clock, time.Second)

	cases := []struct {
		name  string
		qtype uint16
	}{
		{name: "example.net", qtype: dns.TypeA},
		{name: "example.com", qtype: dns.TypeTXT},
		{name: "sub.example.net", qtype: dns.TypeAAAA},
	}
	for _, tc := range cases {
		query := newQuery(t, tc.name, tc.qtype)
		raw, err := handler.Handle(context.Background(), "udp", query, upstream.addr)
		if err != nil {
			t.Fatalf("handle %s: %v", tc.name, err)
		}
		want := <-sent
		if !bytes.Equal(raw, want) {
			t.Fatalf("转发响应应原样返回\n got=%x\nwant=%x", raw, want)
		}
		select {
		case received := <-upstream.received:
			if !bytes.Equal(received, query) {
				t.Fatalf("转发查询应原样发送\n got=%x\nwant=%x", received, query)
			}
		case <-time.After(time.Second):
			t.Fatalf("上游未收到 %s 查询", tc.name)
		}
		msg := unpackMsg(t, raw)
		record := requireARecord(t, msg)
		if !record.A.Equal(net.ParseIP(testRealIPv4)) {
			t.Fatalf("转发响应 A = %v", record.A)
		}
	}
	if len(catalog.Mappings()) != 0 {
		t.Fatal("策略外查询不应创建 fake 映射")
	}
}

func TestHandler_CaptureInactiveNeverFakes(t *testing.T) {
	clock := newTestClock()
	active := testConfig(t, nil)
	captureOff := testConfig(t, func(c *config.Config) { c.CaptureEnabled = false })
	deviceOff := testConfig(t, func(c *config.Config) { c.Devices[0].Enabled = false })
	noDevice := testConfig(t, func(c *config.Config) { c.Devices = nil })
	upstream := startUDPUpstream(t, func(query []byte) []byte {
		return realAReply(query, net.ParseIP(testRealIPv4), 60)
	})
	catalog := newMemoryCatalog(t, clock)
	handler, box := newTestHandler(t, active, catalog, clock, time.Second)
	query := newQuery(t, "example.com", dns.TypeA)

	for name, cfg := range map[string]*config.Compiled{
		"全局抓包关闭": captureOff,
		"设备关闭":   deviceOff,
		"设备不存在":  noDevice,
	} {
		box.Store(cfg)
		raw, err := handler.Handle(context.Background(), "udp", query, upstream.addr)
		if err != nil {
			t.Fatalf("%s handle: %v", name, err)
		}
		record := requireARecord(t, unpackMsg(t, raw))
		if !record.A.Equal(net.ParseIP(testRealIPv4)) {
			t.Fatalf("%s 应返回上游真实地址, got %v", name, record.A)
		}
	}
	if len(catalog.Mappings()) != 0 {
		t.Fatal("抓包未生效时不应创建映射")
	}

	box.Store(active)
	raw, err := handler.Handle(context.Background(), "udp", query, upstream.addr)
	if err != nil {
		t.Fatalf("active handle: %v", err)
	}
	record := requireARecord(t, unpackMsg(t, raw))
	prefix := fakePrefixOf(t, active)
	ip, _ := netip.AddrFromSlice(record.A)
	if !prefix.Contains(ip) {
		t.Fatalf("抓包生效后应返回 fake, got %v", record.A)
	}
	if upstream.queries.Load() != 3 {
		t.Fatalf("只有抓包未生效的 3 次查询应转发, got %d", upstream.queries.Load())
	}
}

func TestHandler_PolicyRemovedUsesLeaseAndStopsFake(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 30 * time.Second
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
	})
	removed := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	upstream := startUDPUpstream(t, func(query []byte) []byte {
		return realAReply(query, net.ParseIP(testRealIPv4), 60)
	})
	catalog := newMemoryCatalog(t, clock)
	handler, box := newTestHandler(t, compiled, catalog, clock, time.Second)
	query := newQuery(t, "example.com", dns.TypeA)

	raw, err := handler.Handle(context.Background(), "udp", query, upstream.addr)
	if err != nil {
		t.Fatalf("handle active: %v", err)
	}
	fake := requireARecord(t, unpackMsg(t, raw))
	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile removed: %v", err)
	}
	box.Store(removed)

	clock.Advance(time.Second)
	raw, err = handler.Handle(context.Background(), "udp", query, upstream.addr)
	if err != nil {
		t.Fatalf("handle removed: %v", err)
	}
	realRecord := requireARecord(t, unpackMsg(t, raw))
	if !realRecord.A.Equal(net.ParseIP(testRealIPv4)) {
		t.Fatalf("策略删除后应转发上游, got %v", realRecord.A)
	}
	if upstream.queries.Load() != 1 {
		t.Fatalf("策略删除后应转发一次, got %d", upstream.queries.Load())
	}
	leased, ok := catalog.Lookup(testMAC, "example.com")
	if !ok || leased.LeaseUntil == nil {
		t.Fatalf("策略删除后映射应保留租约: %+v, %v", leased, ok)
	}

	if err := catalog.Reconcile(compiled); err != nil {
		t.Fatalf("reconcile restored: %v", err)
	}
	box.Store(compiled)
	raw, err = handler.Handle(context.Background(), "udp", query, upstream.addr)
	if err != nil {
		t.Fatalf("handle restored: %v", err)
	}
	restored := requireARecord(t, unpackMsg(t, raw))
	if !restored.A.Equal(fake.A) {
		t.Fatalf("策略恢复后应复用原 fake IP: %v != %v", restored.A, fake.A)
	}
	if upstream.queries.Load() != 1 {
		t.Fatal("策略恢复后不应转发上游")
	}

	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile removed again: %v", err)
	}
	box.Store(removed)
	clock.Advance(fakeTTL)
	raw, err = handler.Handle(context.Background(), "udp", query, upstream.addr)
	if err != nil {
		t.Fatalf("handle expired: %v", err)
	}
	expiredRecord := requireARecord(t, unpackMsg(t, raw))
	if !expiredRecord.A.Equal(net.ParseIP(testRealIPv4)) {
		t.Fatalf("租约到期后应转发上游, got %v", expiredRecord.A)
	}
	if _, ok := catalog.LookupByFakeIP(testMAC, leased.FakeIP); ok {
		t.Fatal("租约到期后映射应删除")
	}
}

func TestHandler_PoolExhaustedFailsOpen(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakePrefix = "198.18.0.0/30"
		c.Devices[0].Policies = []string{".example.com"}
	})
	upstream := startUDPUpstream(t, func(query []byte) []byte {
		return realAReply(query, net.ParseIP(testRealIPv4), 60)
	})
	catalog := newMemoryCatalog(t, clock)
	handler, _ := newTestHandler(t, compiled, catalog, clock, time.Second)

	for _, host := range []string{"a.example.com", "b.example.com"} {
		raw, err := handler.Handle(context.Background(), "udp", newQuery(t, host, dns.TypeA), upstream.addr)
		if err != nil {
			t.Fatalf("handle %s: %v", host, err)
		}
		requireARecord(t, unpackMsg(t, raw))
	}
	raw, err := handler.Handle(context.Background(), "udp", newQuery(t, "c.example.com", dns.TypeA), upstream.addr)
	if err != nil {
		t.Fatalf("handle exhausted: %v", err)
	}
	record := requireARecord(t, unpackMsg(t, raw))
	if !record.A.Equal(net.ParseIP(testRealIPv4)) {
		t.Fatalf("池耗尽应 fail-open 返回真实 A, got %v", record.A)
	}
	if upstream.queries.Load() != 1 {
		t.Fatalf("池耗尽应转发一次, got %d", upstream.queries.Load())
	}
	if len(catalog.Mappings()) != 2 {
		t.Fatalf("池耗尽不应产生新映射: %d", len(catalog.Mappings()))
	}
}

func TestHandler_PersistFailureFailsOpen(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, nil)
	path := t.TempDir() + "/missing/fake-mappings.json"
	catalog, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	upstream := startUDPUpstream(t, func(query []byte) []byte {
		return realAReply(query, net.ParseIP(testRealIPv4), 60)
	})
	handler, _ := newTestHandler(t, compiled, catalog, clock, time.Second)
	raw, err := handler.Handle(context.Background(), "udp", newQuery(t, "example.com", dns.TypeA), upstream.addr)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	record := requireARecord(t, unpackMsg(t, raw))
	if !record.A.Equal(net.ParseIP(testRealIPv4)) {
		t.Fatalf("持久化失败应 fail-open 返回真实 A, got %v", record.A)
	}
	if upstream.queries.Load() != 1 {
		t.Fatalf("持久化失败应转发一次, got %d", upstream.queries.Load())
	}
	if len(catalog.Mappings()) != 0 {
		t.Fatal("持久化失败不应保留映射")
	}
}

func TestHandler_UpstreamFailureReturnsServfail(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, nil)
	catalog := newMemoryCatalog(t, clock)
	query := newQuery(t, "example.net", dns.TypeA)
	request := unpackMsg(t, query)

	t.Run("udp", func(t *testing.T) {
		upstream := startUDPUpstream(t, nil)
		handler, _ := newTestHandler(t, compiled, catalog, clock, 60*time.Millisecond)
		raw, err := handler.Handle(context.Background(), "udp", query, upstream.addr)
		if err != nil {
			t.Fatalf("handle: %v", err)
		}
		msg := unpackMsg(t, raw)
		if msg.Rcode != dns.RcodeServerFailure || len(msg.Answer) != 0 {
			t.Fatalf("上游超时应返回 SERVFAIL: rcode=%s answers=%v", dns.RcodeToString[msg.Rcode], msg.Answer)
		}
		if msg.Id != request.Id || !msg.Response {
			t.Fatalf("SERVFAIL header = %+v", msg.MsgHdr)
		}
	})

	t.Run("tcp", func(t *testing.T) {
		upstream := startTCPUpstream(t, nil)
		handler, _ := newTestHandler(t, compiled, catalog, clock, 60*time.Millisecond)
		raw, err := handler.Handle(context.Background(), "tcp", query, upstream.addr)
		if err != nil {
			t.Fatalf("handle: %v", err)
		}
		msg := unpackMsg(t, raw)
		if msg.Rcode != dns.RcodeServerFailure || len(msg.Answer) != 0 {
			t.Fatalf("上游失败应返回 SERVFAIL: rcode=%s answers=%v", dns.RcodeToString[msg.Rcode], msg.Answer)
		}
	})
}

func TestHandler_RateLimitPerDevice(t *testing.T) {
	clock := newTestClock()
	const maxQueries = 3
	compiled := testConfig(t, func(c *config.Config) {
		c.Limits.MaxDNSQueriesPerSecond = maxQueries
		c.Devices = []config.Device{
			{Name: "a", MAC: testMAC, Slot: 0, Enabled: true, Policies: []string{".example.com"}},
			{Name: "b", MAC: testMAC2, Slot: 1, Enabled: true, Policies: []string{".example.com"}},
		}
	})
	catalog := newMemoryCatalog(t, clock)
	box := new(atomic.Pointer[config.Compiled])
	box.Store(compiled)
	makeHandler := func(mac string) *Handler {
		return NewHandler(HandlerConfig{
			MAC:       mac,
			Catalog:   catalog,
			Config:    box.Load,
			Forwarder: &Forwarder{Timeout: time.Second},
			Now:       clock.Now,
		})
	}
	handler := makeHandler(testMAC)
	query := newQuery(t, "a.example.com", dns.TypeA)
	for i := 0; i < maxQueries; i++ {
		raw, err := handler.Handle(context.Background(), "udp", query, "192.0.2.1:53")
		if err != nil {
			t.Fatalf("handle %d: %v", i, err)
		}
		if unpackMsg(t, raw).Rcode != dns.RcodeSuccess {
			t.Fatalf("第 %d 次查询应成功", i+1)
		}
	}
	raw, err := handler.Handle(context.Background(), "udp", query, "192.0.2.1:53")
	if err != nil {
		t.Fatalf("handle over limit: %v", err)
	}
	refused := unpackMsg(t, raw)
	if refused.Rcode != dns.RcodeRefused || len(refused.Answer) != 0 {
		t.Fatalf("超限应返回 REFUSED: rcode=%s answers=%v", dns.RcodeToString[refused.Rcode], refused.Answer)
	}

	other := makeHandler(testMAC2)
	raw, err = other.Handle(context.Background(), "udp", query, "192.0.2.1:53")
	if err != nil {
		t.Fatalf("handle other device: %v", err)
	}
	if unpackMsg(t, raw).Rcode != dns.RcodeSuccess {
		t.Fatal("限速应按设备隔离")
	}

	clock.Advance(time.Second)
	raw, err = handler.Handle(context.Background(), "udp", query, "192.0.2.1:53")
	if err != nil {
		t.Fatalf("handle after refill: %v", err)
	}
	if unpackMsg(t, raw).Rcode != dns.RcodeSuccess {
		t.Fatal("令牌补充后应恢复查询")
	}
}

func TestHandler_RateLimitAppliesToMalformed(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, func(c *config.Config) {
		c.Limits.MaxDNSQueriesPerSecond = 1
	})
	handler, _ := newTestHandler(t, compiled, newMemoryCatalog(t, clock), clock, time.Second)
	bad := make([]byte, 14)
	binary.BigEndian.PutUint16(bad[0:2], 0x0102)
	binary.BigEndian.PutUint16(bad[4:6], 1)
	bad[12] = 0x03
	bad[13] = 'a'

	raw, err := handler.Handle(context.Background(), "udp", bad, "192.0.2.53:53")
	if err != nil {
		t.Fatalf("handle first malformed: %v", err)
	}
	if msg := unpackMsg(t, raw); msg.Rcode != dns.RcodeFormatError {
		t.Fatalf("首个畸形报文应返回 FORMERR, rcode=%s", dns.RcodeToString[msg.Rcode])
	}
	raw, err = handler.Handle(context.Background(), "udp", bad, "192.0.2.53:53")
	if err != nil {
		t.Fatalf("handle second malformed: %v", err)
	}
	refused := unpackMsg(t, raw)
	if refused.Id != 0x0102 || refused.Rcode != dns.RcodeRefused {
		t.Fatalf("超限畸形报文应返回 REFUSED: %+v", refused.MsgHdr)
	}
	clock.Advance(time.Second)
	raw, err = handler.Handle(context.Background(), "udp", bad, "192.0.2.53:53")
	if err != nil {
		t.Fatalf("handle after refill: %v", err)
	}
	if msg := unpackMsg(t, raw); msg.Rcode != dns.RcodeFormatError {
		t.Fatalf("令牌恢复后应返回 FORMERR, rcode=%s", dns.RcodeToString[msg.Rcode])
	}
}

func TestHandler_MalformedQueries(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, nil)
	upstream := startUDPUpstream(t, func(query []byte) []byte { return refusedReply(query) })
	catalog := newMemoryCatalog(t, clock)
	handler, _ := newTestHandler(t, compiled, catalog, clock, time.Second)

	if raw, err := handler.Handle(context.Background(), "udp", []byte{0x12}, upstream.addr); err == nil || raw != nil {
		t.Fatalf("过短报文应返回错误: raw=%x err=%v", raw, err)
	}

	bad := make([]byte, 14)
	binary.BigEndian.PutUint16(bad[0:2], 0xBEEF)
	binary.BigEndian.PutUint16(bad[4:6], 1)
	bad[12] = 0x03
	bad[13] = 'a'
	raw, err := handler.Handle(context.Background(), "udp", bad, upstream.addr)
	if err != nil {
		t.Fatalf("畸形报文应返回 FORMERR 而非错误: %v", err)
	}
	msg := unpackMsg(t, raw)
	if msg.Id != 0xBEEF || msg.Rcode != dns.RcodeFormatError || !msg.Response {
		t.Fatalf("FORMERR header = %+v", msg.MsgHdr)
	}
	if upstream.queries.Load() != 0 {
		t.Fatal("畸形报文不应转发上游")
	}
}

func TestHandler_NonStandardQueriesForwarded(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, nil)
	upstream := startUDPUpstream(t, func(query []byte) []byte { return refusedReply(query) })
	catalog := newMemoryCatalog(t, clock)
	handler, _ := newTestHandler(t, compiled, catalog, clock, time.Second)

	multi := new(dns.Msg)
	multi.SetQuestion("example.com.", dns.TypeA)
	multi.Question = append(multi.Question, dns.Question{Name: "example.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	multiRaw := mustPack(t, multi)

	chaos := new(dns.Msg)
	chaos.SetQuestion("example.com.", dns.TypeA)
	chaos.Question[0].Qclass = dns.ClassCHAOS
	chaosRaw := mustPack(t, chaos)

	empty := new(dns.Msg)
	empty.Id = 0x1234
	empty.RecursionDesired = true
	emptyRaw := mustPack(t, empty)

	notify := new(dns.Msg)
	notify.SetQuestion("example.com.", dns.TypeA)
	notify.Opcode = dns.OpcodeNotify
	notifyRaw := mustPack(t, notify)

	cases := []struct {
		name  string
		query []byte
	}{
		{"多问题", multiRaw},
		{"QCLASS 非 IN", chaosRaw},
		{"空问题", emptyRaw},
		{"非 QUERY opcode", notifyRaw},
	}
	for i, tc := range cases {
		raw, err := handler.Handle(context.Background(), "udp", tc.query, upstream.addr)
		if err != nil {
			t.Fatalf("%s handle: %v", tc.name, err)
		}
		msg := unpackMsg(t, raw)
		if msg.Rcode != dns.RcodeRefused {
			t.Fatalf("%s 应转发上游并返回上游响应, rcode=%s", tc.name, dns.RcodeToString[msg.Rcode])
		}
		if got := upstream.queries.Load(); got != int32(i+1) {
			t.Fatalf("%s 未转发上游: queries=%d", tc.name, got)
		}
	}
	if len(catalog.Mappings()) != 0 {
		t.Fatal("非标准查询不应创建映射")
	}
}

func TestHandler_ReuseKeepsOriginalServer(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, nil)
	catalog := newMemoryCatalog(t, clock)
	handler, _ := newTestHandler(t, compiled, catalog, clock, time.Second)
	query := newQuery(t, "example.com", dns.TypeA)

	firstRaw, err := handler.Handle(context.Background(), "udp", query, "192.0.2.1:53")
	if err != nil {
		t.Fatalf("handle first: %v", err)
	}
	first := requireARecord(t, unpackMsg(t, firstRaw))
	clock.Advance(3 * time.Second)
	secondRaw, err := handler.Handle(context.Background(), "udp", query, "192.0.2.2:5353")
	if err != nil {
		t.Fatalf("handle second: %v", err)
	}
	second := requireARecord(t, unpackMsg(t, secondRaw))
	if !second.A.Equal(first.A) {
		t.Fatalf("同 host 应复用 fake IP: %v != %v", second.A, first.A)
	}
	mapping, ok := catalog.Lookup(testMAC, "example.com")
	if !ok {
		t.Fatal("映射丢失")
	}
	if mapping.DNSServer != "192.0.2.1:53" {
		t.Fatalf("复用时应保留首次 DNS 服务器, got %q", mapping.DNSServer)
	}
	if !mapping.LastAnsweredAt.Equal(clock.Now()) {
		t.Fatalf("LastAnsweredAt = %v, want %v", mapping.LastAnsweredAt, clock.Now())
	}
}
