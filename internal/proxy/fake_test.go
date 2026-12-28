package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
)

type lookupCall struct {
	mac string
	ip  netip.Addr
}

type mappingStub struct {
	mu      sync.Mutex
	calls   []lookupCall
	mapping *Mapping
}

func (s *mappingStub) lookup(mac string, ip netip.Addr) (Mapping, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, lookupCall{mac: mac, ip: ip})
	if s.mapping == nil {
		return Mapping{}, false
	}
	return *s.mapping, true
}

func (s *mappingStub) recorded() []lookupCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]lookupCall(nil), s.calls...)
}

func fakeMapping(host string, server netip.AddrPort, lease time.Time) Mapping {
	return Mapping{DeviceMAC: testMAC, Host: host, Server: server, LeaseUntil: &lease}
}

func boolPointer(value bool) *bool {
	return &value
}

func TestFakePath_PolicyActive_TLSMITM_UsesMappingHostAndDNS(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "fake-mitm-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	dnsServer := startFakeDNS(t, map[string]string{testPolicyHost: testFakeDNSAnswer})
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
	upgrader := newTestUpgrader(pki.roots)
	stub := &mappingStub{mapping: func() *Mapping {
		mapping := fakeMapping("Example.COM", dnsServer.Addr(), time.Now().Add(time.Hour))
		return &mapping
	}()}
	sink := newFlowSink()
	authority := newTestCA(t)
	opts := baseTestOptions(compiled, upgrader, sink, nil, authority)
	opts.LookupMapping = stub.lookup
	run := newProxyRun(t, opts)
	fakeDest := netip.AddrPortFrom(testFakeIP(), origin.Port())
	addr := run.Serve(t, testMAC, fakeDest, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName:         testOtherHost,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		t.Fatal("缺少代理叶子证书")
	}
	proxyRoots := testCAPool(t, authority)
	if _, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: proxyRoots, DNSName: testPolicyHost}); err != nil {
		t.Fatalf("证书应匹配映射 host: %v", err)
	}
	if _, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: proxyRoots, DNSName: testOtherHost}); err == nil {
		t.Fatal("证书不应匹配 ClientHello SNI")
	}
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/fake", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "fake-mitm-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost {
		t.Fatalf("源站 Host 异常: %q", observed.host)
	}
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	if records[0].HostSource != flow.HostSourceFake || records[0].Host != testPolicyHost ||
		records[0].Protocol != flow.ProtocolHTTP1 || records[0].Upstream != flow.UpstreamDirect {
		t.Fatalf("fake flow 字段异常: %+v", records[0])
	}
	if dnsServer.Count() == 0 {
		t.Fatal("fake 路径必须使用映射记录的 DNS 服务器解析")
	}
	calls := upgrader.callList()
	if len(calls) != 1 || calls[0].host != testPolicyHost {
		t.Fatalf("上游校验应按映射 host: %+v", calls)
	}
	lookups := stub.recorded()
	if len(lookups) == 0 || lookups[0].mac != testMAC || lookups[0].ip != testFakeIP() {
		t.Fatalf("映射查询参数异常: %+v", lookups)
	}
}

func TestFakePath_PolicyActive_HTTPMITM(t *testing.T) {
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "fake-http-ok")
	})
	origin := startHTTPOrigin(t, handler)
	dnsServer := startFakeDNS(t, map[string]string{testPolicyHost: testFakeDNSAnswer})
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	stub := &mappingStub{mapping: func() *Mapping {
		mapping := fakeMapping(testPolicyHost, dnsServer.Addr(), time.Now().Add(time.Hour))
		return &mapping
	}()}
	sink := newFlowSink()
	opts := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
	opts.LookupMapping = stub.lookup
	run := newProxyRun(t, opts)
	addr := run.Serve(t, testMAC, netip.AddrPortFrom(testFakeIP(), origin.Port()), nil)

	client := newProxiedHTTPClient(t, addr, nil, false)
	response, err := client.Do(newTestRequest(t, http.MethodGet, "http://"+testPolicyHost+"/fake-http", "", nil))
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "fake-http-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost {
		t.Fatalf("源站 Host 异常: %q", observed.host)
	}
	client.CloseIdleConnections()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	if records[0].HostSource != flow.HostSourceFake || records[0].Host != testPolicyHost ||
		records[0].Protocol != flow.ProtocolHTTP1 {
		t.Fatalf("fake HTTP flow 字段异常: %+v", records[0])
	}
	if dnsServer.Count() == 0 {
		t.Fatal("fake HTTP 路径必须使用映射记录的 DNS 服务器解析")
	}
}

func TestFakePath_PolicyRemoved_LeaseValid_RawThroughMappingDNS(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "fake-lease-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	dnsServer := startFakeDNS(t, map[string]string{testPolicyHost: testFakeDNSAnswer})
	compiled := compileTLSProxyConfig(t, origin, nil, nil)
	upgrader := newTestUpgrader(pki.roots)
	stub := &mappingStub{mapping: func() *Mapping {
		mapping := fakeMapping(testPolicyHost, dnsServer.Addr(), time.Now().Add(time.Hour))
		return &mapping
	}()}
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	opts := baseTestOptions(compiled, upgrader, sink, registry, newTestCA(t))
	opts.LookupMapping = stub.lookup
	run := newProxyRun(t, opts)
	addr := run.Serve(t, testMAC, netip.AddrPortFrom(testFakeIP(), origin.Port()), nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    pki.roots,
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/lease", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "fake-lease-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost {
		t.Fatalf("源站 Host 异常: %q", observed.host)
	}
	_ = conn.Close()
	run.waitIdle(t)

	if len(upgrader.callList()) != 0 {
		t.Fatalf("租约原始直通不应终结 TLS: %+v", upgrader.callList())
	}
	if len(sink.snapshot()) != 0 {
		t.Fatalf("租约原始直通不应记录 flow: %d", len(sink.snapshot()))
	}
	if dnsServer.Count() == 0 {
		t.Fatal("租约原始直通必须用映射 DNS 解析")
	}
	if metricCount(registry, metrics.Passthrough) != 1 || metricCount(registry, metrics.Fake) != 1 {
		t.Fatalf("租约直通计数异常: %v", registry.Snapshot())
	}
}

func TestFakePath_MissingMappingAndExpiredLeaseClose(t *testing.T) {
	t.Run("映射缺失", func(t *testing.T) {
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
		})
		stub := &mappingStub{}
		sink := newFlowSink()
		registry := metrics.NewRegistry()
		opts := baseTestOptions(compiled, nil, sink, registry, newTestCA(t))
		opts.LookupMapping = stub.lookup
		run := newProxyRun(t, opts)
		dest := netip.AddrPortFrom(testFakeIP(), 443)
		addr := run.Serve(t, testMAC, dest, nil)

		conn := dialTestProxy(t, addr)
		expectClosed(t, conn)
		run.waitIdle(t)
		if len(sink.snapshot()) != 0 || len(registry.Snapshot()) != 0 {
			t.Fatalf("映射缺失不应产生记录: flows=%d metrics=%v", len(sink.snapshot()), registry.Snapshot())
		}
		if calls := stub.recorded(); len(calls) == 0 || calls[0].mac != testMAC || calls[0].ip != testFakeIP() {
			t.Fatalf("映射查询参数异常: %+v", calls)
		}
	})

	t.Run("租约过期", func(t *testing.T) {
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
		})
		stub := &mappingStub{mapping: func() *Mapping {
			mapping := fakeMapping(testPolicyHost, netip.MustParseAddrPort("127.0.0.1:53"), time.Now().Add(-time.Minute))
			return &mapping
		}()}
		sink := newFlowSink()
		registry := metrics.NewRegistry()
		opts := baseTestOptions(compiled, nil, sink, registry, newTestCA(t))
		opts.LookupMapping = stub.lookup
		run := newProxyRun(t, opts)
		dest := netip.AddrPortFrom(testFakeIP(), 443)
		addr := run.Serve(t, testMAC, dest, nil)

		conn := dialTestProxy(t, addr)
		expectClosed(t, conn)
		run.waitIdle(t)
		if len(sink.snapshot()) != 0 || len(registry.Snapshot()) != 0 {
			t.Fatalf("租约过期不应产生记录: flows=%d metrics=%v", len(sink.snapshot()), registry.Snapshot())
		}
	})
}

func TestFakePath_LeaseValid_RouteUsesMappingHost(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "fake-route-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	dnsServer := startFakeDNS(t, map[string]string{testPolicyHost: testFakeDNSAnswer})
	connect := startConnectProxy(t, func(string) string { return origin.String() })
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
		cfg.Upstreams = []config.Upstream{{ID: "up1", Name: "上游一", Scheme: config.SchemeHTTP, Host: "127.0.0.1", Port: int(connect.Addr().Port())}}
		cfg.Routes = []config.Route{{ID: "route1", Pattern: testPolicyHost, UpstreamID: "up1", Enabled: true, FallbackDirect: boolPointer(false)}}
	})
	upgrader := newTestUpgrader(pki.roots)
	stub := &mappingStub{mapping: func() *Mapping {
		mapping := fakeMapping(testPolicyHost, dnsServer.Addr(), time.Now().Add(time.Hour))
		return &mapping
	}()}
	sink := newFlowSink()
	opts := baseTestOptions(compiled, upgrader, sink, nil, newTestCA(t))
	opts.LookupMapping = stub.lookup
	run := newProxyRun(t, opts)
	addr := run.Serve(t, testMAC, netip.AddrPortFrom(testFakeIP(), origin.Port()), nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    pki.roots,
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/lease-route", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "fake-route-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	_ = nextRequest(t, received)
	_ = conn.Close()
	run.waitIdle(t)

	wantTarget := net.JoinHostPort(testPolicyHost, strconv.Itoa(int(origin.Port())))
	targets := connect.Targets()
	if len(targets) != 1 || targets[0] != wantTarget {
		t.Fatalf("CONNECT 目标应为映射 host: got %v want %q", targets, wantTarget)
	}
	if dnsServer.Count() != 0 {
		t.Fatal("路由命中代理时不应在本地解析映射 host")
	}
	if len(upgrader.callList()) != 0 || len(sink.snapshot()) != 0 {
		t.Fatalf("租约路由原始透传不应终结或记录: calls=%d flows=%d", len(upgrader.callList()), len(sink.snapshot()))
	}
}

func TestFakePath_PolicyActive_ECH_RawThroughMappingDNS(t *testing.T) {
	echo := startTCPEcho(t)
	dnsServer := startFakeDNS(t, map[string]string{testPolicyHost: testFakeDNSAnswer})
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	upgrader := newTestUpgrader(newTestPKI(t).roots)
	stub := &mappingStub{mapping: func() *Mapping {
		mapping := fakeMapping(testPolicyHost, dnsServer.Addr(), time.Now().Add(time.Hour))
		return &mapping
	}()}
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	opts := baseTestOptions(compiled, upgrader, sink, registry, newTestCA(t))
	opts.LookupMapping = stub.lookup
	run := newProxyRun(t, opts)
	addr := run.Serve(t, testMAC, netip.AddrPortFrom(testFakeIP(), echo.Addr().Port()), nil)

	hello := buildClientHello(clientHelloParams{
		serverName: testPolicyHost,
		alpn:       []string{"h2", "http/1.1"},
		ech:        true,
	})
	conn := dialTestProxy(t, addr)
	sendPayloadExpectEcho(t, conn, hello)
	_ = conn.Close()
	run.waitIdle(t)

	if len(upgrader.callList()) != 0 || len(sink.snapshot()) != 0 {
		t.Fatalf("fake ECH 不应终结或记录: calls=%d flows=%d", len(upgrader.callList()), len(sink.snapshot()))
	}
	if dnsServer.Count() == 0 {
		t.Fatal("fake ECH 原始直通必须使用映射 DNS")
	}
	if metricCount(registry, metrics.ECH) != 1 || metricCount(registry, metrics.Passthrough) != 1 ||
		metricCount(registry, metrics.Fake) != 1 {
		t.Fatalf("fake ECH 计数异常: %v", registry.Snapshot())
	}
}

func TestFakePath_FallbackDirect_UsesMappingDNS(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "fake-fallback-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	dnsServer := startFakeDNS(t, map[string]string{testPolicyHost: testFakeDNSAnswer})
	connect := startConnectProxy(t, nil)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Upstreams = []config.Upstream{{ID: "up1", Name: "上游一", Scheme: config.SchemeHTTP, Host: "127.0.0.1", Port: int(connect.Addr().Port())}}
		cfg.Routes = []config.Route{{ID: "route1", Pattern: testPolicyHost, UpstreamID: "up1", Enabled: true, FallbackDirect: boolPointer(true)}}
	})
	upgrader := newTestUpgrader(pki.roots)
	stub := &mappingStub{mapping: func() *Mapping {
		mapping := fakeMapping(testPolicyHost, dnsServer.Addr(), time.Now().Add(time.Hour))
		return &mapping
	}()}
	sink := newFlowSink()
	authority := newTestCA(t)
	opts := baseTestOptions(compiled, upgrader, sink, nil, authority)
	opts.LookupMapping = stub.lookup
	run := newProxyRun(t, opts)
	addr := run.Serve(t, testMAC, netip.AddrPortFrom(testFakeIP(), origin.Port()), nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/fallback", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "fake-fallback-ok" {
		t.Fatalf("fallback 响应异常: status=%d body=%q", response.StatusCode, body)
	}
	_ = nextRequest(t, received)
	_ = conn.Close()
	run.waitIdle(t)

	wantTarget := net.JoinHostPort(testPolicyHost, strconv.Itoa(int(origin.Port())))
	if targets := connect.Targets(); len(targets) != 1 || targets[0] != wantTarget {
		t.Fatalf("CONNECT 目标异常: got %v want %q", targets, wantTarget)
	}
	if dnsServer.Count() == 0 {
		t.Fatal("fallback 直连必须用映射 DNS 解析")
	}
	records := sink.waitFor(t, 1)
	if records[0].Upstream != flow.UpstreamDirect || records[0].RouteID != "route1" || records[0].Status != http.StatusOK {
		t.Fatalf("fallback flow 字段异常: %+v", records[0])
	}
}

func TestFakePath_MappingDNSServerRequired(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "should-not-arrive")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
	upgrader := newTestUpgrader(pki.roots)
	stub := &mappingStub{mapping: func() *Mapping {
		mapping := fakeMapping(testPolicyHost, netip.AddrPort{}, time.Now().Add(time.Hour))
		return &mapping
	}()}
	sink := newFlowSink()
	authority := newTestCA(t)
	opts := baseTestOptions(compiled, upgrader, sink, nil, authority)
	opts.LookupMapping = stub.lookup
	run := newProxyRun(t, opts)
	addr := run.Serve(t, testMAC, netip.AddrPortFrom(testFakeIP(), origin.Port()), nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/no-dns", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("缺少映射 DNS 应返回 502，实际 %d body=%q", response.StatusCode, body)
	}
	select {
	case observed := <-received:
		t.Fatalf("映射 DNS 缺失时不应请求源站: %+v", observed)
	default:
	}
	_ = conn.Close()
	run.waitIdle(t)
	records := sink.waitFor(t, 1)
	if records[0].Status != http.StatusBadGateway || records[0].Error == "" {
		t.Fatalf("失败 flow 字段异常: %+v", records[0])
	}
}
