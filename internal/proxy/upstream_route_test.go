package proxy

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
)

func upstreamConfig(id, name, scheme string, address netip.AddrPort) config.Upstream {
	return config.Upstream{
		ID:     id,
		Name:   name,
		Scheme: scheme,
		Host:   address.Addr().String(),
		Port:   int(address.Port()),
	}
}

func routeConfig(id, pattern, upstreamID string, fallback bool) config.Route {
	return config.Route{
		ID:             id,
		Pattern:        pattern,
		UpstreamID:     upstreamID,
		Enabled:        true,
		FallbackDirect: boolPointer(fallback),
	}
}

func TestUpstreamRoute_HTTPConnect_MITM(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "route-http-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	connect := startConnectProxy(t, func(string) string { return origin.String() })
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Upstreams = []config.Upstream{upstreamConfig("up1", "上游一", config.SchemeHTTP, connect.Addr())}
		cfg.Routes = []config.Route{routeConfig("route1", testPolicyHost, "up1", false)}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/route", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "route-http-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost {
		t.Fatalf("源站 Host 异常: %q", observed.host)
	}
	_ = conn.Close()
	run.waitIdle(t)

	wantTarget := net.JoinHostPort(testPolicyHost, strconv.Itoa(int(origin.Port())))
	if targets := connect.Targets(); len(targets) != 1 || targets[0] != wantTarget {
		t.Fatalf("CONNECT 目标异常: got %v want %q", targets, wantTarget)
	}
	records := sink.waitFor(t, 1)
	if records[0].Upstream != "上游一" || records[0].RouteID != "route1" || records[0].Host != testPolicyHost {
		t.Fatalf("路由 flow 字段异常: %+v", records[0])
	}
}

func TestUpstreamRoute_SOCKS5_MITM(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "route-socks-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	socks := startSOCKS5Proxy(t, func(string, int) string { return origin.String() })
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Upstreams = []config.Upstream{upstreamConfig("up1", "上游一", config.SchemeSOCKS5, socks.Addr())}
		cfg.Routes = []config.Route{routeConfig("route1", testPolicyHost, "up1", false)}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/socks", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "route-socks-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost {
		t.Fatalf("源站 Host 异常: %q", observed.host)
	}
	_ = conn.Close()
	run.waitIdle(t)

	targets := socks.Targets()
	if len(targets) != 1 {
		t.Fatalf("SOCKS5 目标数量异常: %+v", targets)
	}
	target := targets[0]
	if target.atyp != 0x03 || target.host != testPolicyHost || target.port != int(origin.Port()) {
		t.Fatalf("SOCKS5 目标异常: %+v", target)
	}
	records := sink.waitFor(t, 1)
	if records[0].Upstream != "上游一" || records[0].RouteID != "route1" {
		t.Fatalf("路由 flow 字段异常: %+v", records[0])
	}
}

func TestUpstreamRoute_NonCapturedTLS_RawThroughProxy(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "raw-route-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	connect := startConnectProxy(t, func(string) string { return origin.String() })
	compiled := compileTLSProxyConfig(t, origin, nil, func(cfg *config.Config) {
		cfg.Upstreams = []config.Upstream{upstreamConfig("up1", "上游一", config.SchemeHTTP, connect.Addr())}
		cfg.Routes = []config.Route{routeConfig("route1", testNonPolicyHost, "up1", false)}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testNonPolicyHost,
		RootCAs:    pki.roots,
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testNonPolicyHost+"/raw-route", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "raw-route-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testNonPolicyHost {
		t.Fatalf("源站 Host 异常: %q", observed.host)
	}
	_ = conn.Close()
	run.waitIdle(t)

	wantTarget := net.JoinHostPort(testNonPolicyHost, strconv.Itoa(int(origin.Port())))
	if targets := connect.Targets(); len(targets) != 1 || targets[0] != wantTarget {
		t.Fatalf("CONNECT 目标异常: got %v want %q", targets, wantTarget)
	}
	if len(upgrader.callList()) != 0 || len(sink.snapshot()) != 0 {
		t.Fatalf("未捕获路由应原始透传: calls=%d flows=%d", len(upgrader.callList()), len(sink.snapshot()))
	}
}

func TestUpstreamRoute_FallbackDirect_OnTunnelFailure(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "fallback-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	connect := startConnectProxy(t, nil)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Upstreams = []config.Upstream{upstreamConfig("up1", "上游一", config.SchemeHTTP, connect.Addr())}
		cfg.Routes = []config.Route{routeConfig("route1", testPolicyHost, "up1", true)}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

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
	if response.StatusCode != http.StatusOK || body != "fallback-ok" {
		t.Fatalf("fallback 响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost {
		t.Fatalf("源站 Host 异常: %q", observed.host)
	}
	_ = conn.Close()
	run.waitIdle(t)

	wantTarget := net.JoinHostPort(testPolicyHost, strconv.Itoa(int(origin.Port())))
	targets := connect.Targets()
	if len(targets) == 0 || targets[0] != wantTarget {
		t.Fatalf("CONNECT 目标异常: %v", targets)
	}
	records := sink.waitFor(t, 1)
	if records[0].Upstream != flow.UpstreamDirect || records[0].RouteID != "route1" || records[0].Status != http.StatusOK {
		t.Fatalf("fallback flow 字段异常: %+v", records[0])
	}
}

func TestUpstreamRoute_FallbackDisabled_NoDirectLeak(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "should-not-arrive")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	connect := startConnectProxy(t, nil)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Upstreams = []config.Upstream{upstreamConfig("up1", "上游一", config.SchemeHTTP, connect.Addr())}
		cfg.Routes = []config.Route{routeConfig("route1", testPolicyHost, "up1", false)}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, registry, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/no-fallback", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("代理失败且禁止回退应返回 502，实际 %d body=%q", response.StatusCode, body)
	}
	_ = conn.Close()
	run.waitIdle(t)

	select {
	case observed := <-received:
		t.Fatalf("禁止回退时不应直连源站: %+v", observed)
	default:
	}
	if len(connect.Targets()) == 0 {
		t.Fatal("应尝试连接上游代理")
	}
	records := sink.waitFor(t, 1)
	if records[0].Status != http.StatusBadGateway || records[0].Error == "" ||
		records[0].Upstream != "上游一" || records[0].RouteID != "route1" {
		t.Fatalf("失败 flow 字段异常: %+v", records[0])
	}
	if metricCount(registry, metrics.UpstreamFailure) != 1 {
		t.Fatalf("上游失败计数异常: %v", registry.Snapshot())
	}
}

func TestUpstreamRoute_NoFallbackAfterTunnelTLSFailure(t *testing.T) {
	pkiGood := newTestPKI(t)
	pkiBad := newTestPKI(t)
	goodHandler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "good-origin")
	})
	goodOrigin := startTLSOrigin(t, pkiGood.leaf, false, goodHandler)
	badOrigin := startTLSServer(t, pkiBad.leaf, []string{"http/1.1"}, func(conn net.Conn) {
		_, _ = io.Copy(conn, conn)
	})
	connect := startConnectProxy(t, func(string) string { return badOrigin.Addr().String() })
	compiled := compileTLSProxyConfig(t, goodOrigin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Upstreams = []config.Upstream{upstreamConfig("up1", "上游一", config.SchemeHTTP, connect.Addr())}
		cfg.Routes = []config.Route{routeConfig("route1", testPolicyHost, "up1", true)}
	})
	upgrader := newTestUpgrader(pkiGood.roots)
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, registry, authority))
	addr := run.Serve(t, testMAC, goodOrigin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/tunnel-tls", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("隧道建立后 TLS 失败应返回 502，实际 %d body=%q", response.StatusCode, body)
	}
	_ = conn.Close()
	run.waitIdle(t)

	select {
	case observed := <-received:
		t.Fatalf("TLS 校验失败后不应回退直连: %+v", observed)
	default:
	}
	records := sink.waitFor(t, 1)
	if records[0].Status != http.StatusBadGateway || records[0].Error == "" {
		t.Fatalf("失败 flow 字段异常: %+v", records[0])
	}
	calls := upgrader.callList()
	if len(calls) == 0 {
		t.Fatal("应执行上游 TLS 校验")
	}
	for _, call := range calls {
		if call.err == nil {
			t.Fatalf("上游 TLS 校验应失败: %+v", calls)
		}
	}
	if metricCount(registry, metrics.UpstreamFailure) != 1 {
		t.Fatalf("上游失败计数异常: %v", registry.Snapshot())
	}
}

func TestUpstreamRoute_RequestHostSelectsRoute(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "host-route-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	connect := startConnectProxy(t, func(string) string { return origin.String() })
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost, testSubHost}, func(cfg *config.Config) {
		cfg.Upstreams = []config.Upstream{upstreamConfig("up1", "上游一", config.SchemeHTTP, connect.Addr())}
		cfg.Routes = []config.Route{routeConfig("route1", testSubHost, "up1", false)}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"http/1.1"},
	})
	reader := bufio.NewReader(conn)
	requests := []struct {
		host string
		path string
	}{
		{host: testSubHost, path: "/routed"},
		{host: testPolicyHost, path: "/direct"},
	}
	for _, item := range requests {
		request := newTestRequest(t, http.MethodGet, "https://"+item.host+item.path, "", nil)
		if err := request.Write(conn); err != nil {
			t.Fatalf("写入请求失败: %v", err)
		}
		response := readHTTPResponse(t, reader, request)
		if body := readAllString(t, response.Body); body != "host-route-ok" {
			t.Fatalf("响应正文异常: %q", body)
		}
		_ = response.Body.Close()
	}
	for _, wantHost := range []string{testSubHost, testPolicyHost} {
		observed := nextRequest(t, received)
		if observed.host != wantHost {
			t.Fatalf("源站 Host 顺序异常: got %q want %q", observed.host, wantHost)
		}
	}
	_ = conn.Close()
	run.waitIdle(t)

	wantTarget := net.JoinHostPort(testSubHost, strconv.Itoa(int(origin.Port())))
	targets := connect.Targets()
	if len(targets) != 1 || targets[0] != wantTarget {
		t.Fatalf("CONNECT 目标应按请求 Host 选择: got %v want %q", targets, wantTarget)
	}
	records := sink.waitFor(t, 2)
	byPath := make(map[string]flow.Flow, len(records))
	for _, record := range records {
		byPath[record.Path] = record
	}
	routed := byPath["/routed"]
	if routed.Host != testSubHost || routed.Upstream != "上游一" || routed.RouteID != "route1" {
		t.Fatalf("按请求 Host 路由的 flow 异常: %+v", routed)
	}
	direct := byPath["/direct"]
	if direct.Host != testPolicyHost || direct.Upstream != flow.UpstreamDirect || direct.RouteID != "" {
		t.Fatalf("无路由请求 flow 异常: %+v", direct)
	}
}

func TestUpstreamRoute_NonCapturedTLS_Fallback(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "raw-fallback-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	connect := startConnectProxy(t, nil)
	compiled := compileTLSProxyConfig(t, origin, nil, func(cfg *config.Config) {
		cfg.Upstreams = []config.Upstream{upstreamConfig("up1", "上游一", config.SchemeHTTP, connect.Addr())}
		cfg.Routes = []config.Route{routeConfig("route1", testPolicyHost, "up1", true)}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    pki.roots,
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/raw-fallback", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "raw-fallback-ok" {
		t.Fatalf("原始直通 fallback 响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost {
		t.Fatalf("源站 Host 异常: %q", observed.host)
	}
	_ = conn.Close()
	run.waitIdle(t)
	if len(upgrader.callList()) != 0 || len(sink.snapshot()) != 0 {
		t.Fatalf("未捕获 fallback 不应终结或记录: calls=%d flows=%d", len(upgrader.callList()), len(sink.snapshot()))
	}
	if len(connect.Targets()) == 0 {
		t.Fatal("应尝试连接上游代理")
	}
}
