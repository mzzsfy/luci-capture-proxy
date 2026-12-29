package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
)

func compileTLSProxyConfig(
	t *testing.T,
	origin netip.AddrPort,
	policies []string,
	mutate func(*config.Config),
) *config.Compiled {
	t.Helper()
	return compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: policies}}
		if mutate != nil {
			mutate(cfg)
		}
	})
}

func TestTLSMITM_ALPNHTTP11(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "h1-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, true, handler)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	proxyRoots := testCAPool(t, authority)
	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    proxyRoots,
		NextProtos: []string{"http/1.1"},
	})
	if got := conn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("客户端 ALPN 异常: %q", got)
	}
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/alpn", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "h1-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost || observed.path != "/alpn" {
		t.Fatalf("源站请求异常: %+v", observed)
	}
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	if records[0].Protocol != flow.ProtocolHTTP1 || records[0].HostSource != flow.HostSourceSNI ||
		records[0].Host != testPolicyHost || records[0].Status != http.StatusOK {
		t.Fatalf("flow 字段异常: %+v", records[0])
	}
	calls := upgrader.callList()
	if len(calls) != 1 {
		t.Fatalf("上游校验次数异常: %+v", calls)
	}
	if calls[0].host != testPolicyHost {
		t.Fatalf("上游校验主机异常: %q", calls[0].host)
	}
	if !containsString(calls[0].nextProtos, "h2") || !containsString(calls[0].nextProtos, "http/1.1") {
		t.Fatalf("上游 ALPN 异常: %v", calls[0].nextProtos)
	}
}

func TestTLSMITM_ALPNH2(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "h2-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, true, handler)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	proxyRoots := testCAPool(t, authority)
	addr := run.Serve(t, testMAC, origin, nil)

	clientConn, tlsConn := newH2ProxyConn(t, addr, testPolicyHost, proxyRoots)
	if got := tlsConn.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("客户端 ALPN 异常: %q", got)
	}
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/h2flow", "", nil)
	response, err := clientConn.RoundTrip(request)
	if err != nil {
		t.Fatalf("h2 请求失败: %v", err)
	}
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "h2-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost || observed.proto != "HTTP/2.0" {
		t.Fatalf("源站请求异常: %+v", observed)
	}
	_ = tlsConn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	if records[0].Protocol != flow.ProtocolH2 || records[0].HostSource != flow.HostSourceSNI ||
		records[0].Host != testPolicyHost || records[0].Path != "/h2flow" || records[0].UpstreamKind != flow.UpstreamDirect {
		t.Fatalf("h2 flow 字段异常: %+v", records[0])
	}
}

func TestTLSMITM_NoALPN_ProbesHTTP(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "probe-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	proxyRoots := testCAPool(t, authority)
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    proxyRoots,
	})
	if got := conn.ConnectionState().NegotiatedProtocol; got != "" {
		t.Fatalf("客户端未提供 ALPN 时不应协商协议: %q", got)
	}
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/probe", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "probe-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.host != testPolicyHost || observed.path != "/probe" {
		t.Fatalf("源站请求异常: %+v", observed)
	}
	_ = conn.Close()
	run.waitIdle(t)
	records := sink.waitFor(t, 1)
	if records[0].Protocol != flow.ProtocolHTTP1 || records[0].Host != testPolicyHost {
		t.Fatalf("flow 字段异常: %+v", records[0])
	}
}

func TestTLSMITM_IPSAN_NoSNI(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "ip-san-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Devices[0].IPSAN = true
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	proxyRoots := testCAPool(t, authority)
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: "127.0.0.1",
		RootCAs:    proxyRoots,
		NextProtos: []string{"http/1.1"},
	})
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		t.Fatal("缺少代理叶子证书")
	}
	cert := state.PeerCertificates[0]
	if _, err := cert.Verify(x509.VerifyOptions{Roots: proxyRoots, DNSName: "127.0.0.1"}); err != nil {
		t.Fatalf("IP-SAN 证书应匹配目的 IP: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: proxyRoots, DNSName: testPolicyHost}); err == nil {
		t.Fatal("IP-SAN 证书不应匹配域名")
	}

	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/ip", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	reader := bufio.NewReader(conn)
	response := readHTTPResponse(t, reader, request)
	if body := readAllString(t, response.Body); body != "ip-san-ok" {
		t.Fatalf("响应正文异常: %q", body)
	}
	_ = response.Body.Close()

	second := newTestRequest(t, http.MethodGet, "https://"+testNonPolicyHost+"/ip2", "", nil)
	if err := second.Write(conn); err != nil {
		t.Fatalf("写入第二个请求失败: %v", err)
	}
	secondResponse := readHTTPResponse(t, reader, second)
	if body := readAllString(t, secondResponse.Body); body != "ip-san-ok" {
		t.Fatalf("第二个响应正文异常: %q", body)
	}
	_ = secondResponse.Body.Close()

	for _, wantHost := range []string{testPolicyHost, testNonPolicyHost} {
		observed := nextRequest(t, received)
		if observed.host != wantHost {
			t.Fatalf("源站 Host 顺序异常: got %q want %q", observed.host, wantHost)
		}
	}
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.snapshot()
	if len(records) != 1 {
		t.Fatalf("IP-SAN 只应记录策略请求: %d", len(records))
	}
	if records[0].HostSource != flow.HostSourceIPSAN || records[0].Host != testPolicyHost {
		t.Fatalf("flow 字段异常: %+v", records[0])
	}
	calls := upgrader.callList()
	if len(calls) == 0 {
		t.Fatal("缺少上游 TLS 校验")
	}
	for _, call := range calls {
		if call.host != "127.0.0.1" {
			t.Fatalf("IP-SAN 上游应按目的 IP 校验: %+v", calls)
		}
	}
}

func TestTLSMITM_Bridge_VerifiesSNI(t *testing.T) {
	pki := newTestPKI(t)
	dnsOnly := pki.issue(t, []string{testPolicyHost}, nil)
	echo := startTLSServer(t, dnsOnly, nil, func(conn net.Conn) {
		_, _ = io.Copy(conn, conn)
	})
	compiled := compileTLSProxyConfig(t, echo.Addr(), []string{testPolicyHost}, nil)
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	proxyRoots := testCAPool(t, authority)
	addr := run.Serve(t, testMAC, echo.Addr(), nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    proxyRoots,
	})
	if err := conn.SetDeadline(time.Now().Add(testWaitTimeout)); err != nil {
		t.Fatalf("设置超时失败: %v", err)
	}
	if _, err := io.WriteString(conn, "PING\r\n"); err != nil {
		t.Fatalf("写入桥接数据失败: %v", err)
	}
	got := make([]byte, len("PING\r\n"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("读取桥接回显失败: %v", err)
	}
	if string(got) != "PING\r\n" {
		t.Fatalf("桥接回显异常: %q", got)
	}
	_ = conn.Close()
	run.waitIdle(t)

	if len(sink.snapshot()) != 0 {
		t.Fatalf("非 HTTP 桥接不应记录 flow: %d", len(sink.snapshot()))
	}
	calls := upgrader.callList()
	if len(calls) != 1 || calls[0].host != testPolicyHost || len(calls[0].nextProtos) != 0 {
		t.Fatalf("桥接上游校验异常: %+v", calls)
	}
}

func TestTLSMITM_IPSAN_Bridge_VerifiesIP(t *testing.T) {
	pki := newTestPKI(t)
	ipOnly := pki.issue(t, nil, []net.IP{net.ParseIP("127.0.0.1")})
	echo := startTLSServer(t, ipOnly, nil, func(conn net.Conn) {
		_, _ = io.Copy(conn, conn)
	})
	compiled := compileTLSProxyConfig(t, echo.Addr(), []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Devices[0].IPSAN = true
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	proxyRoots := testCAPool(t, authority)
	addr := run.Serve(t, testMAC, echo.Addr(), nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: "127.0.0.1",
		RootCAs:    proxyRoots,
	})
	if err := conn.SetDeadline(time.Now().Add(testWaitTimeout)); err != nil {
		t.Fatalf("设置超时失败: %v", err)
	}
	if _, err := io.WriteString(conn, "PING\r\n"); err != nil {
		t.Fatalf("写入桥接数据失败: %v", err)
	}
	got := make([]byte, len("PING\r\n"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("读取桥接回显失败: %v", err)
	}
	if string(got) != "PING\r\n" {
		t.Fatalf("桥接回显异常: %q", got)
	}
	_ = conn.Close()
	run.waitIdle(t)

	if len(sink.snapshot()) != 0 {
		t.Fatalf("非 HTTP 桥接不应记录 flow: %d", len(sink.snapshot()))
	}
	calls := upgrader.callList()
	if len(calls) != 1 || calls[0].host != "127.0.0.1" {
		t.Fatalf("IP-SAN 桥接上游校验异常: %+v", calls)
	}
}

func TestTLSMITM_UpstreamTLSFailure_BadGateway(t *testing.T) {
	pkiGood := newTestPKI(t)
	pkiBad := newTestPKI(t)
	origin := startTLSServer(t, pkiBad.leaf, []string{"http/1.1"}, func(conn net.Conn) {
		_, _ = io.Copy(conn, conn)
	})
	compiled := compileTLSProxyConfig(t, origin.Addr(), []string{testPolicyHost}, nil)
	upgrader := newTestUpgrader(pkiGood.roots)
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, registry, authority))
	proxyRoots := testCAPool(t, authority)
	addr := run.Serve(t, testMAC, origin.Addr(), nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    proxyRoots,
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/bad", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("上游 TLS 失败应返回 502，实际 %d body=%q", response.StatusCode, body)
	}
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	if records[0].Status != http.StatusBadGateway || records[0].Error == "" {
		t.Fatalf("失败 flow 字段异常: %+v", records[0])
	}
	if metricCount(registry, metrics.UpstreamFailure) != 1 {
		t.Fatalf("上游失败计数异常: %v", registry.Snapshot())
	}
}

func TestTLSMITM_BridgeUpstreamFailure_Closes(t *testing.T) {
	pki := newTestPKI(t)
	origin := startTLSServer(t, pki.leaf, nil, func(conn net.Conn) {
		_, _ = io.Copy(conn, conn)
	})
	compiled := compileTLSProxyConfig(t, origin.Addr(), []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Devices[0].IPSAN = true
	})
	upgrader := newTestUpgrader(pki.roots)
	upgrader.failHost("127.0.0.1", errors.New("注入桥接校验失败"))
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, registry, authority))
	proxyRoots := testCAPool(t, authority)
	addr := run.Serve(t, testMAC, origin.Addr(), nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: "127.0.0.1",
		RootCAs:    proxyRoots,
	})
	if _, err := io.WriteString(conn, "PING\r\n"); err != nil {
		t.Fatalf("写入桥接数据失败: %v", err)
	}
	expectClosed(t, conn)
	run.waitIdle(t)

	if len(sink.snapshot()) != 0 {
		t.Fatalf("桥接失败不应记录 flow: %d", len(sink.snapshot()))
	}
	if metricCount(registry, metrics.UpstreamFailure) != 1 {
		t.Fatalf("上游失败计数异常: %v", registry.Snapshot())
	}
	calls := upgrader.callList()
	if len(calls) != 1 || calls[0].err == nil {
		t.Fatalf("桥接校验失败注入未生效: %+v", calls)
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
