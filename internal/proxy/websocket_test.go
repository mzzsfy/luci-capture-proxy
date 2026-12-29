package proxy

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
)

func websocketUpgrade(t *testing.T, conn io.Writer, reader *bufio.Reader, host, path string) (int, http.Header) {
	t.Helper()
	writeWebSocketRequest(t, conn, host, path)
	return readRawResponseHead(t, reader)
}

func readFixedBody(t *testing.T, reader io.Reader, header http.Header) string {
	t.Helper()
	length, err := strconv.Atoi(header.Get("Content-Length"))
	if err != nil || length < 0 {
		t.Fatalf("响应缺少合法 Content-Length: %q", header.Get("Content-Length"))
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(reader, body); err != nil {
		t.Fatalf("读取响应正文失败: %v", err)
	}
	return string(body)
}

func echoWebSocketBytes(t *testing.T, conn io.Writer, reader io.Reader, payload string) {
	t.Helper()
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("写入 WebSocket 数据失败: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatalf("读取 WebSocket 回显失败: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("WebSocket 回显异常: %q", got)
	}
}

func TestWebSocket_HTTP101_BidirectionalAndFlow(t *testing.T) {
	origin := startWebSocketEchoOrigin(t, nil)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	sink := newFlowSink()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, headers := websocketUpgrade(t, conn, reader, testPolicyHost, "/ws")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("升级状态码异常: %d", status)
	}
	if headers.Get("Upgrade") != "websocket" {
		t.Fatalf("升级响应头异常: %v", headers)
	}
	echoWebSocketBytes(t, conn, reader, "ping")
	echoWebSocketBytes(t, conn, reader, "pong")
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	record := records[0]
	switch {
	case record.Protocol != flow.ProtocolWebSocket:
		t.Fatalf("flow 协议异常: %q", record.Protocol)
	case record.Host != testPolicyHost || record.HostSource != flow.HostSourceHost:
		t.Fatalf("flow host 异常: %+v", record)
	case record.Method != http.MethodGet || record.Path != "/ws":
		t.Fatalf("flow 请求行异常: %+v", record)
	case record.Status != http.StatusSwitchingProtocols:
		t.Fatalf("flow 状态异常: %d", record.Status)
	case record.RequestBytes != int64(len("ping")+len("pong")):
		t.Fatalf("flow 请求字节异常: %d", record.RequestBytes)
	case record.ResponseBytes != int64(len("ping")+len("pong")):
		t.Fatalf("flow 响应字节异常: %d", record.ResponseBytes)
	case record.Upstream != flow.UpstreamDirect || record.UpstreamKind != flow.UpstreamDirect || record.Error != "":
		t.Fatalf("flow 上游/错误异常: %+v", record)
	case len(record.RequestBodySample) != 0 || len(record.ResponseBodySample) != 0:
		t.Fatalf("WebSocket 不应采样消息内容: %+v", record)
	}
	if record.RequestHeaders.Get("Upgrade") != "websocket" {
		t.Fatalf("flow 请求头异常: %v", record.RequestHeaders)
	}
	if record.ResponseHeaders.Get("Upgrade") != "websocket" {
		t.Fatalf("flow 响应头异常: %v", record.ResponseHeaders)
	}
}

func TestWebSocket_HTTP_Non101ResponseCopied(t *testing.T) {
	origin := startWebSocketRejectOrigin(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	sink := newFlowSink()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, headers := websocketUpgrade(t, conn, reader, testPolicyHost, "/rejected")
	if status != http.StatusForbidden {
		t.Fatalf("非 101 状态码未复制: %d", status)
	}
	if headers.Get("X-Reason") != "blocked" {
		t.Fatalf("响应头未复制: %v", headers)
	}
	if body := readFixedBody(t, reader, headers); body != "forbidden" {
		t.Fatalf("响应正文未复制: %q", body)
	}
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	record := records[0]
	if record.Protocol != flow.ProtocolWebSocket || record.Status != http.StatusForbidden {
		t.Fatalf("非 101 flow 字段异常: %+v", record)
	}
	if record.ResponseBytes != int64(len("forbidden")) || string(record.ResponseBodySample) != "forbidden" {
		t.Fatalf("非 101 flow 字节/采样异常: %+v", record)
	}
}

func TestWebSocket_IdleTimeout(t *testing.T) {
	origin := startWebSocketEchoOrigin(t, nil)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Limits.WebSocketIdleTimeout = config.Duration(testShortIdle)
	})
	sink := newFlowSink()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, _ := websocketUpgrade(t, conn, reader, testPolicyHost, "/idle")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("升级状态码异常: %d", status)
	}
	started := time.Now()
	if err := conn.SetReadDeadline(time.Now().Add(testWaitTimeout)); err != nil {
		t.Fatalf("设置读超时失败: %v", err)
	}
	var buf [1]byte
	if _, err := conn.Read(buf[:]); err == nil {
		t.Fatal("空闲超时后连接应关闭")
	}
	elapsed := time.Since(started)
	if elapsed < testShortIdle/2 {
		t.Fatalf("空闲超时过早关闭: %v", elapsed)
	}
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	if records[0].Protocol != flow.ProtocolWebSocket || records[0].Status != http.StatusSwitchingProtocols {
		t.Fatalf("空闲超时 flow 字段异常: %+v", records[0])
	}
	if records[0].DurationMS < testShortIdle.Milliseconds() {
		t.Fatalf("空闲超时未等待到期限: duration=%dms", records[0].DurationMS)
	}
}

func TestWebSocket_UpstreamFailure(t *testing.T) {
	capturePort := unusedTCPPort(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: capturePort, Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, registry, newTestCA(t)))
	addr := run.Serve(t, testMAC, netipAddrPort("127.0.0.1", capturePort), nil)

	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, headers := websocketUpgrade(t, conn, reader, testPolicyHost, "/down")
	if status != http.StatusBadGateway {
		t.Fatalf("上游失败应返回 502，实际 %d", status)
	}
	if body := readFixedBody(t, reader, headers); body != "upstream unavailable\n" {
		t.Fatalf("上游失败正文异常: %q", body)
	}
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	record := records[0]
	if record.Protocol != flow.ProtocolWebSocket || record.Status != http.StatusBadGateway || record.Error == "" {
		t.Fatalf("上游失败 flow 字段异常: %+v", record)
	}
	if metricCount(registry, metrics.UpstreamFailure) != 1 {
		t.Fatalf("上游失败计数异常: %v", registry.Snapshot())
	}
}

func TestWebSocket_NonPolicy_NotRecorded(t *testing.T) {
	origin := startWebSocketEchoOrigin(t, nil)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, registry, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, _ := websocketUpgrade(t, conn, reader, testNonPolicyHost, "/raw-ws")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("非策略 WebSocket 应原始直通，状态码 %d", status)
	}
	echoWebSocketBytes(t, conn, reader, "raw")
	_ = conn.Close()
	run.waitIdle(t)
	if len(sink.snapshot()) != 0 {
		t.Fatalf("非策略 WebSocket 不应记录 flow: %d", len(sink.snapshot()))
	}
	if metricCount(registry, metrics.WebSocket) != 0 {
		t.Fatalf("非策略 WebSocket 不应计入抓包 WebSocket: %v", registry.Snapshot())
	}
}

func TestWebSocket_WSS101_BidirectionalAndFlow(t *testing.T) {
	pki := newTestPKI(t)
	origin := startWebSocketEchoOrigin(t, &pki.leaf)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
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
	status, _ := websocketUpgrade(t, conn, reader, testPolicyHost, "/wss")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("wss 升级状态码异常: %d", status)
	}
	echoWebSocketBytes(t, conn, reader, "wss-ping")
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 1)
	record := records[0]
	if record.Protocol != flow.ProtocolWebSocket || record.Status != http.StatusSwitchingProtocols ||
		record.HostSource != flow.HostSourceSNI || record.Host != testPolicyHost {
		t.Fatalf("wss flow 字段异常: %+v", record)
	}
	if record.RequestBytes != int64(len("wss-ping")) || record.ResponseBytes != int64(len("wss-ping")) {
		t.Fatalf("wss flow 字节异常: %+v", record)
	}
	calls := upgrader.callList()
	if len(calls) != 1 || calls[0].host != testPolicyHost || len(calls[0].nextProtos) != 1 ||
		calls[0].nextProtos[0] != "http/1.1" {
		t.Fatalf("wss 上游握手指令异常: %+v", calls)
	}
}
