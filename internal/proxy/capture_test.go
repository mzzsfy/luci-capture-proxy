package proxy

import (
	"bufio"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugins/protocolsse"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugins/protocolws"
)

const testProtocolCaptureBudget = 64

type captureTestOpen struct {
	meta   plugin.CaptureMeta
	limits plugin.CaptureLimits
}

type captureTestPlugin struct {
	mu     sync.Mutex
	kinds  map[plugin.CaptureStreamKind]bool
	opened []captureTestOpen
}

func newCaptureTestPlugin(kinds ...plugin.CaptureStreamKind) *captureTestPlugin {
	allowed := make(map[plugin.CaptureStreamKind]bool, len(kinds))
	for _, kind := range kinds {
		allowed[kind] = true
	}
	return &captureTestPlugin{kinds: allowed}
}

func (p *captureTestPlugin) OpenStream(meta plugin.CaptureMeta, limits plugin.CaptureLimits) plugin.CaptureStream {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.kinds) > 0 && !p.kinds[meta.Kind] {
		return nil
	}
	if limits.MaxDataBytes <= 0 || limits.MaxRecords <= 0 {
		return nil
	}
	meta.RequestHeaders = cloneHeader(meta.RequestHeaders)
	meta.ResponseHeaders = cloneHeader(meta.ResponseHeaders)
	p.opened = append(p.opened, captureTestOpen{meta: meta, limits: limits})
	return &captureTestStream{meta: meta, limit: limits}
}

func (p *captureTestPlugin) openings() []captureTestOpen {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]captureTestOpen, len(p.opened))
	copy(out, p.opened)
	return out
}

type captureTestStream struct {
	meta  plugin.CaptureMeta
	limit plugin.CaptureLimits
	data  []byte
	total int64
}

func (s *captureTestStream) Write(p []byte) {
	s.total += int64(len(p))
	remaining := s.limit.MaxDataBytes - len(s.data)
	if remaining <= 0 {
		return
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	s.data = append(s.data, p...)
}

func (s *captureTestStream) Finish() []plugin.CaptureRecord {
	if s.limit.MaxRecords <= 0 {
		return nil
	}
	return []plugin.CaptureRecord{{
		Kind:       "observed",
		Text:       true,
		Attributes: map[string]string{"stream_kind": string(s.meta.Kind)},
		Data:       append([]byte(nil), s.data...),
		DataBytes:  s.total,
		Truncated:  s.total > int64(len(s.data)),
	}}
}

func captureTestDefinition(p *captureTestPlugin) plugin.CaptureDefinition {
	return plugin.CaptureDefinition{
		ID:          "capture_test",
		Name:        "采集测试",
		Version:     "1",
		Description: "验证宿主协议内容采集",
		Source:      "测试",
		Plugin:      p,
	}
}

func doCaptureTestRequest(t *testing.T, addr, host, path string) string {
	t.Helper()
	conn := dialTestProxy(t, addr)
	request := newTestRequest(t, http.MethodGet, "http://"+host+path, "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	_ = conn.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("响应状态异常: %d, body=%q", response.StatusCode, body)
	}
	return body
}

func TestProtocolCapture_HTTPResponseContentInFlow(t *testing.T) {
	// Given 一个命中策略的 HTTP 响应与启用的协议内容插件
	const responseBody = "event: message\ndata: hello\n\n"
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, responseBody)
	}))
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Flows.BodySampleMax = testProtocolCaptureBudget
	})
	sink := newFlowSink()
	testPlugin := newCaptureTestPlugin(plugin.CaptureStreamHTTPResponse)
	options := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
	options.ProtocolPlugins = []plugin.CaptureDefinition{captureTestDefinition(testPlugin)}
	run := newProxyRun(t, options)
	addr := run.Serve(t, testMAC, origin, nil)

	// When 客户端完成请求并关闭连接
	body := doCaptureTestRequest(t, addr, testPolicyHost, "/events")
	run.waitIdle(t)

	// Then 转发正文不变，flow 附加协议内容与插件上下文
	if body != responseBody {
		t.Fatalf("响应正文被改变: %q", body)
	}
	records := sink.waitFor(t, 1)
	flowRecord := records[0]
	if len(flowRecord.ProtocolContent) != 1 {
		t.Fatalf("协议内容记录数 = %d, want 1", len(flowRecord.ProtocolContent))
	}
	content := flowRecord.ProtocolContent[0]
	if content.Plugin != "capture_test" || content.Direction != "server_to_client" ||
		content.Kind != "observed" || !content.Text ||
		string(content.Data) != responseBody || content.DataBytes != int64(len(responseBody)) ||
		content.Truncated || flowRecord.ProtocolContentTruncated {
		t.Fatalf("协议内容异常: %+v，flow 截断=%v", content, flowRecord.ProtocolContentTruncated)
	}
	if content.Attributes["stream_kind"] != string(plugin.CaptureStreamHTTPResponse) {
		t.Fatalf("协议内容属性异常: %v", content.Attributes)
	}
	if flowRecord.ResponseBytes != int64(len(responseBody)) ||
		string(flowRecord.ResponseBodySample) != responseBody {
		t.Fatalf("既有响应计数/样本被改变: bytes=%d sample=%q", flowRecord.ResponseBytes, flowRecord.ResponseBodySample)
	}
	openings := testPlugin.openings()
	if len(openings) != 1 {
		t.Fatalf("插件打开流次数 = %d, want 1", len(openings))
	}
	opening := openings[0]
	if opening.meta.Kind != plugin.CaptureStreamHTTPResponse || opening.meta.Protocol != "http1" ||
		opening.meta.DeviceMAC != testMAC || opening.meta.Host != testPolicyHost ||
		opening.meta.Method != http.MethodGet || opening.meta.Path != "/events" ||
		opening.meta.Status != http.StatusOK ||
		opening.meta.ResponseHeaders.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("插件上下文异常: %+v", opening.meta)
	}
	if opening.limits.MaxDataBytes != testProtocolCaptureBudget || opening.limits.MaxRecords != plugin.MaxCaptureRecords {
		t.Fatalf("插件额度异常: %+v", opening.limits)
	}
}

func TestProtocolCapture_WebSocketBothDirections(t *testing.T) {
	// Given 一个命中策略的 WebSocket 隧道与启用的协议内容插件
	origin := startWebSocketEchoOrigin(t, nil)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Flows.BodySampleMax = testProtocolCaptureBudget
	})
	sink := newFlowSink()
	testPlugin := newCaptureTestPlugin(
		plugin.CaptureStreamWebSocketClientToServer,
		plugin.CaptureStreamWebSocketServerToClient,
	)
	options := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
	options.ProtocolPlugins = []plugin.CaptureDefinition{captureTestDefinition(testPlugin)}
	run := newProxyRun(t, options)
	addr := run.Serve(t, testMAC, origin, nil)

	// When 客户端在隧道中发送原始数据并收到回显
	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, _ := websocketUpgrade(t, conn, reader, testPolicyHost, "/ws")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("升级状态码异常: %d", status)
	}
	const payload = "ping"
	echoWebSocketBytes(t, conn, reader, payload)
	_ = conn.Close()
	run.waitIdle(t)

	// Then 两个方向的字节分别写入独立内容记录，既有计数不变
	records := sink.waitFor(t, 1)
	flowRecord := records[0]
	if len(flowRecord.ProtocolContent) != 2 {
		t.Fatalf("协议内容记录数 = %d, want 2: %+v", len(flowRecord.ProtocolContent), flowRecord.ProtocolContent)
	}
	byDirection := make(map[string]plugin.CaptureRecord)
	for _, content := range flowRecord.ProtocolContent {
		if content.Plugin != "capture_test" || content.Kind != "observed" ||
			string(content.Data) != payload || content.DataBytes != int64(len(payload)) {
			t.Fatalf("WebSocket 协议内容异常: %+v", content)
		}
		if _, exists := byDirection[string(content.Direction)]; exists {
			t.Fatalf("方向重复: %s", content.Direction)
		}
		byDirection[string(content.Direction)] = plugin.CaptureRecord{
			Kind: content.Kind, Data: content.Data, DataBytes: content.DataBytes,
		}
	}
	for _, direction := range []string{"client_to_server", "server_to_client"} {
		if _, ok := byDirection[direction]; !ok {
			t.Fatalf("缺少方向 %s: %+v", direction, flowRecord.ProtocolContent)
		}
	}
	if flowRecord.RequestBytes != int64(len(payload)) || flowRecord.ResponseBytes != int64(len(payload)) ||
		len(flowRecord.RequestBodySample) != 0 || len(flowRecord.ResponseBodySample) != 0 {
		t.Fatalf("WebSocket 既有 flow 字段被改变: %+v", flowRecord)
	}
	openings := testPlugin.openings()
	if len(openings) != 2 {
		t.Fatalf("插件打开流次数 = %d, want 2", len(openings))
	}
	for _, opening := range openings {
		if opening.meta.Protocol != "websocket" || opening.meta.Status != http.StatusSwitchingProtocols ||
			opening.meta.Host != testPolicyHost || opening.meta.Path != "/ws" {
			t.Fatalf("WebSocket 插件上下文异常: %+v", opening.meta)
		}
		if opening.limits.MaxDataBytes != testProtocolCaptureBudget/2 ||
			opening.limits.MaxRecords != plugin.MaxCaptureRecords/2 {
			t.Fatalf("WebSocket 方向额度异常: %+v", opening.limits)
		}
	}
}

func TestProtocolCapture_ZeroBudgetDoesNotOpen(t *testing.T) {
	// Given BodySampleMax 为 0 且编入了协议内容插件
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "event-stream")
	}))
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Flows.BodySampleMax = 0
	})
	sink := newFlowSink()
	testPlugin := newCaptureTestPlugin(plugin.CaptureStreamHTTPResponse)
	options := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
	options.ProtocolPlugins = []plugin.CaptureDefinition{captureTestDefinition(testPlugin)}
	run := newProxyRun(t, options)
	addr := run.Serve(t, testMAC, origin, nil)

	// When 完成一次命中策略的请求
	_ = doCaptureTestRequest(t, addr, testPolicyHost, "/events")
	run.waitIdle(t)

	// Then 不打开内容流，flow 无协议内容
	if openings := testPlugin.openings(); len(openings) != 0 {
		t.Fatalf("零预算仍打开了协议内容流: %+v", openings)
	}
	records := sink.waitFor(t, 1)
	if len(records[0].ProtocolContent) != 0 || records[0].ProtocolContentTruncated {
		t.Fatalf("零预算应无协议内容: %+v", records[0])
	}
}

func TestProtocolCapture_NonPolicyDoesNotOpen(t *testing.T) {
	// Given 一个只允许 testPolicyHost 的设备和协议内容插件
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "passthrough")
	}))
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Flows.BodySampleMax = testProtocolCaptureBudget
	})
	sink := newFlowSink()
	testPlugin := newCaptureTestPlugin(plugin.CaptureStreamHTTPResponse)
	options := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
	options.ProtocolPlugins = []plugin.CaptureDefinition{captureTestDefinition(testPlugin)}
	run := newProxyRun(t, options)
	addr := run.Serve(t, testMAC, origin, nil)

	// When 访问非策略域名
	_ = doCaptureTestRequest(t, addr, testNonPolicyHost, "/raw")
	run.waitIdle(t)

	// Then 不记录 flow，也不打开协议内容流
	if records := sink.snapshot(); len(records) != 0 {
		t.Fatalf("非策略流量不应记录: %+v", records)
	}
	if openings := testPlugin.openings(); len(openings) != 0 {
		t.Fatalf("非策略流量不应打开协议内容流: %+v", openings)
	}
}

func TestProtocolCapture_SSEPluginInHTTP1Flow(t *testing.T) {
	// Given 命中策略的分块 SSE 响应与官方 SSE 插件
	const firstEvent = "event: message\nid: 7\ndata: hello\n\n"
	const secondEvent = "data: second\n\n"
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, firstEvent)
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = io.WriteString(w, secondEvent)
		if flusher != nil {
			flusher.Flush()
		}
	}))
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Flows.BodySampleMax = testProtocolCaptureBudget
	})
	sink := newFlowSink()
	options := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
	options.ProtocolPlugins = []plugin.CaptureDefinition{protocolsse.Definition()}
	run := newProxyRun(t, options)
	addr := run.Serve(t, testMAC, origin, nil)

	// When 客户端读取完整响应
	body := doCaptureTestRequest(t, addr, testPolicyHost, "/events")
	run.waitIdle(t)

	// Then flow 以事件为单位记录 SSE 内容
	const wantBody = firstEvent + secondEvent
	if body != wantBody {
		t.Fatalf("SSE 响应正文被改变: %q", body)
	}
	records := sink.waitFor(t, 1)
	flowRecord := records[0]
	if len(flowRecord.ProtocolContent) != 2 {
		t.Fatalf("SSE 协议内容记录数 = %d, want 2: %+v", len(flowRecord.ProtocolContent), flowRecord.ProtocolContent)
	}
	for index, want := range []struct {
		data       string
		attributes map[string]string
	}{
		{data: "hello", attributes: map[string]string{"event": "message", "id": "7"}},
		{data: "second", attributes: map[string]string{"event": "message", "id": "7"}},
	} {
		content := flowRecord.ProtocolContent[index]
		if content.Plugin != "protocol_sse" || content.Direction != "server_to_client" ||
			content.Kind != "event" || !content.Text || content.Truncated ||
			string(content.Data) != want.data || content.DataBytes != int64(len(want.data)) {
			t.Fatalf("SSE 内容 %d 异常: %+v", index, content)
		}
		if len(content.Attributes) != len(want.attributes) {
			t.Fatalf("SSE 属性 %d 异常: %+v", index, content.Attributes)
		}
		for key, value := range want.attributes {
			if content.Attributes[key] != value {
				t.Fatalf("SSE 属性 %d[%s] = %q, want %q", index, key, content.Attributes[key], value)
			}
		}
	}
	if flowRecord.ProtocolContentTruncated {
		t.Fatal("SSE 内容不应标记截断")
	}
	if string(flowRecord.ResponseBodySample) != wantBody {
		t.Fatalf("既有响应样本被改变: %q", flowRecord.ResponseBodySample)
	}
}

func TestProtocolCapture_SSEPluginInHTTP2Flow(t *testing.T) {
	// Given 命中策略的 HTTP/2 SSE 响应与官方 SSE 插件
	const event = "event: update\nid: 9\ndata: h2-stream\n\n"
	pki := newTestPKI(t)
	origin := startTLSOrigin(t, pki.leaf, true, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, event)
		if flusher != nil {
			flusher.Flush()
		}
	}))
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Flows.BodySampleMax = testProtocolCaptureBudget
	})
	authority := newTestCA(t)
	sink := newFlowSink()
	options := baseTestOptions(compiled, newTestUpgrader(pki.roots), sink, nil, authority)
	options.ProtocolPlugins = []plugin.CaptureDefinition{protocolsse.Definition()}
	run := newProxyRun(t, options)
	addr := run.Serve(t, testMAC, origin, nil)
	clientConn, tlsConn := newH2ProxyConn(t, addr, testPolicyHost, testCAPool(t, authority))

	// When 通过 h2 读取完整响应
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/events", "", nil)
	response, err := clientConn.RoundTrip(request)
	if err != nil {
		t.Fatalf("h2 请求失败: %v", err)
	}
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	_ = tlsConn.Close()
	run.waitIdle(t)

	// Then h2 flow 同样记录 SSE 事件
	if response.StatusCode != http.StatusOK || body != event {
		t.Fatalf("h2 SSE 响应异常: status=%d body=%q", response.StatusCode, body)
	}
	records := sink.waitFor(t, 1)
	flowRecord := records[0]
	if flowRecord.Protocol != "h2" || len(flowRecord.ProtocolContent) != 1 {
		t.Fatalf("h2 flow 内容异常: protocol=%s content=%+v", flowRecord.Protocol, flowRecord.ProtocolContent)
	}
	content := flowRecord.ProtocolContent[0]
	if content.Plugin != "protocol_sse" || content.Direction != "server_to_client" ||
		content.Kind != "event" || !content.Text || string(content.Data) != "h2-stream" ||
		content.Attributes["event"] != "update" || content.Attributes["id"] != "9" {
		t.Fatalf("h2 SSE 内容异常: %+v", content)
	}
}

func maskedWebSocketTextFrame(t *testing.T, payload string) []byte {
	t.Helper()
	const (
		maxInlinePayload = 125
		maskKeyLength    = 4
		textFrameHeader  = 0x80 | 0x1
		maskFlag         = 0x80
	)
	if len(payload) > maxInlinePayload {
		t.Fatalf("测试负载超过单字节长度上限: %d", len(payload))
	}
	mask := []byte{0x37, 0xfa, 0x21, 0x3d}
	frame := make([]byte, 2+maskKeyLength+len(payload))
	frame[0] = textFrameHeader
	frame[1] = maskFlag | byte(len(payload))
	copy(frame[2:2+maskKeyLength], mask)
	for index := range len(payload) {
		frame[2+maskKeyLength+index] = payload[index] ^ mask[index%maskKeyLength]
	}
	return frame
}

func TestProtocolCapture_WSPluginInTunnel(t *testing.T) {
	// Given 命中策略的 WebSocket 隧道与官方 WebSocket 插件
	origin := startWebSocketEchoOrigin(t, nil)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Flows.BodySampleMax = testProtocolCaptureBudget
	})
	sink := newFlowSink()
	options := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
	options.ProtocolPlugins = []plugin.CaptureDefinition{protocolws.Definition()}
	run := newProxyRun(t, options)
	addr := run.Serve(t, testMAC, origin, nil)

	// When 客户端发送掩码文本帧并收到原始回显
	const payload = "hello"
	frame := maskedWebSocketTextFrame(t, payload)
	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, _ := websocketUpgrade(t, conn, reader, testPolicyHost, "/ws")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("升级状态码异常: %d", status)
	}
	echoWebSocketBytes(t, conn, reader, string(frame))
	_ = conn.Close()
	run.waitIdle(t)

	// Then 两个方向各解析出一条完整文本消息
	records := sink.waitFor(t, 1)
	flowRecord := records[0]
	if len(flowRecord.ProtocolContent) != 2 {
		t.Fatalf("WebSocket 协议内容记录数 = %d, want 2: %+v", len(flowRecord.ProtocolContent), flowRecord.ProtocolContent)
	}
	directions := make(map[string]bool)
	for _, content := range flowRecord.ProtocolContent {
		if content.Plugin != "protocol_ws" || content.Kind != "text" || !content.Text ||
			content.Truncated || string(content.Data) != payload ||
			content.DataBytes != int64(len(payload)) || len(content.Attributes) != 0 {
			t.Fatalf("WebSocket 协议内容异常: %+v", content)
		}
		directions[string(content.Direction)] = true
	}
	if !directions["client_to_server"] || !directions["server_to_client"] {
		t.Fatalf("WebSocket 内容方向缺失: %+v", flowRecord.ProtocolContent)
	}
	if flowRecord.ProtocolContentTruncated {
		t.Fatal("WebSocket 内容不应标记截断")
	}
	if flowRecord.RequestBytes != int64(len(frame)) || flowRecord.ResponseBytes != int64(len(frame)) ||
		len(flowRecord.RequestBodySample) != 0 || len(flowRecord.ResponseBodySample) != 0 {
		t.Fatalf("WebSocket 既有 flow 字段被改变: %+v", flowRecord)
	}
}

func TestProtocolCapture_WebSocketZeroDirectionBudgetKeepsMetadata(t *testing.T) {
	// Given 正文采样上限为奇数且官方 WebSocket 插件处理双向隧道
	origin := startWebSocketEchoOrigin(t, nil)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Flows.BodySampleMax = 1
	})
	sink := newFlowSink()
	options := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
	options.ProtocolPlugins = []plugin.CaptureDefinition{protocolws.Definition()}
	run := newProxyRun(t, options)
	addr := run.Serve(t, testMAC, origin, nil)

	// When 客户端发送一条掩码文本消息并收回显
	const payload = "hello"
	frame := maskedWebSocketTextFrame(t, payload)
	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, _ := websocketUpgrade(t, conn, reader, testPolicyHost, "/ws")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("升级状态码异常: %d", status)
	}
	echoWebSocketBytes(t, conn, reader, string(frame))
	_ = conn.Close()
	run.waitIdle(t)

	// Then 零数据额度方向仍保留消息元数据并标记 flow 截断
	records := sink.waitFor(t, 1)
	flowRecord := records[0]
	if len(flowRecord.ProtocolContent) != 2 {
		t.Fatalf("WebSocket 协议内容记录数 = %d, want 2: %+v", len(flowRecord.ProtocolContent), flowRecord.ProtocolContent)
	}
	byDirection := make(map[flow.ContentDirection]flow.ProtocolContent, len(flowRecord.ProtocolContent))
	for _, content := range flowRecord.ProtocolContent {
		byDirection[content.Direction] = content
	}
	clientContent, ok := byDirection[flow.ContentClientToServer]
	if !ok || len(clientContent.Data) != 0 || clientContent.DataBytes != int64(len(payload)) || !clientContent.Truncated {
		t.Fatalf("客户端方向零数据额度记录异常: %+v", clientContent)
	}
	serverContent, ok := byDirection[flow.ContentServerToClient]
	if !ok || string(serverContent.Data) != payload[:1] ||
		serverContent.DataBytes != int64(len(payload)) || !serverContent.Truncated {
		t.Fatalf("服务端方向受限记录异常: %+v", serverContent)
	}
	if !flowRecord.ProtocolContentTruncated {
		t.Fatal("方向数据额度耗尽未标记 flow 截断")
	}
}

func TestProtocolCapture_WebSocketRejectedUpgradeUsesResponsePlugins(t *testing.T) {
	// Given WebSocket 升级被源站以 SSE 响应拒绝
	const responseBody = "event: message\ndata: rejected\n\n"
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(responseBody)))
		_, _ = io.WriteString(w, responseBody)
	}))
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Flows.BodySampleMax = testProtocolCaptureBudget
	})
	sink := newFlowSink()
	options := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
	options.ProtocolPlugins = []plugin.CaptureDefinition{protocolsse.Definition()}
	run := newProxyRun(t, options)
	addr := run.Serve(t, testMAC, origin, nil)

	// When 客户端请求升级但收到普通 HTTP 响应
	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, headers := websocketUpgrade(t, conn, reader, testPolicyHost, "/events")
	if status != http.StatusOK {
		t.Fatalf("非升级响应状态 = %d, want %d", status, http.StatusOK)
	}
	body := readFixedBody(t, reader, headers)
	_ = conn.Close()
	run.waitIdle(t)

	// Then 响应正文按 HTTP 响应插件解析并写入 WebSocket flow
	if body != responseBody {
		t.Fatalf("非升级响应正文被改变: %q", body)
	}
	records := sink.waitFor(t, 1)
	flowRecord := records[0]
	if flowRecord.Protocol != flow.ProtocolWebSocket || len(flowRecord.ProtocolContent) != 1 {
		t.Fatalf("非升级 flow 内容异常: protocol=%s content=%+v", flowRecord.Protocol, flowRecord.ProtocolContent)
	}
	content := flowRecord.ProtocolContent[0]
	if content.Plugin != "protocol_sse" || content.Direction != flow.ContentServerToClient ||
		string(content.Data) != "rejected" || content.DataBytes != int64(len("rejected")) {
		t.Fatalf("非升级 SSE 内容异常: %+v", content)
	}
}

type craftedCapturePlugin struct {
	openPanic bool
	stream    func() plugin.CaptureStream
}

func (p craftedCapturePlugin) OpenStream(plugin.CaptureMeta, plugin.CaptureLimits) plugin.CaptureStream {
	if p.openPanic {
		panic("open failed")
	}
	if p.stream == nil {
		return nil
	}
	return p.stream()
}

type recordCaptureStream struct {
	records     []plugin.CaptureRecord
	panicWrite  bool
	panicFinish bool
}

func (s *recordCaptureStream) Write([]byte) {
	if s.panicWrite {
		panic("write failed")
	}
}

func (s *recordCaptureStream) Finish() []plugin.CaptureRecord {
	if s.panicFinish {
		panic("finish failed")
	}
	return s.records
}

type observingCaptureStream struct {
	mutate bool
	seen   []byte
}

func (s *observingCaptureStream) Write(p []byte) {
	s.seen = append([]byte(nil), p...)
	if s.mutate {
		for index := range p {
			p[index] = 'X'
		}
	}
}

func (s *observingCaptureStream) Finish() []plugin.CaptureRecord {
	return nil
}

func craftedCaptureDefinition(id string, capturePlugin plugin.CapturePlugin) plugin.CaptureDefinition {
	return plugin.CaptureDefinition{
		ID: id, Name: "采集测试", Version: "1", Description: "验证宿主协议内容采集",
		Source: "测试", Plugin: capturePlugin,
	}
}

func newTestProtocolCapture(plugins []plugin.CaptureDefinition, maxDataBytes, maxRecords int) *protocolCapture {
	return &protocolCapture{
		plugins:      plugins,
		maxDataBytes: maxDataBytes,
		maxRecords:   maxRecords,
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func TestProtocolCapture_GlobalDataBudgetAndDirection(t *testing.T) {
	// Given 两个忽略额度的插件流，宿主总预算小于记录声明的总数据
	firstStream := &recordCaptureStream{records: []plugin.CaptureRecord{{
		Kind: "event", Text: true, Data: []byte("12345"),
	}}}
	secondStream := &recordCaptureStream{records: []plugin.CaptureRecord{{
		Kind: "event", Text: true, Data: []byte("abcdef"), DataBytes: 9,
	}}}
	streams := []plugin.CaptureStream{firstStream, secondStream}
	streamIndex := 0
	capture := newTestProtocolCapture([]plugin.CaptureDefinition{
		craftedCaptureDefinition("budget", craftedCapturePlugin{stream: func() plugin.CaptureStream {
			stream := streams[streamIndex]
			streamIndex++
			return stream
		}}),
	}, 10, plugin.MaxCaptureRecords)
	meta := plugin.CaptureMeta{Kind: plugin.CaptureStreamHTTPResponse}
	limits := plugin.CaptureLimits{MaxDataBytes: 9, MaxRecords: plugin.MaxCaptureRecords}
	first := capture.open(flow.ContentServerToClient, meta, limits)
	second := capture.open(flow.ContentClientToServer, meta, limits)
	if first == nil || second == nil {
		t.Fatal("两个流都应打开")
	}

	// When 结束采集
	contents, truncated := capture.finish()

	// Then 宿主在多个流间执行全局数据预算并保留方向
	if len(contents) != 2 {
		t.Fatalf("内容记录数 = %d, want 2", len(contents))
	}
	if contents[0].Plugin != "budget" || contents[0].Direction != flow.ContentServerToClient ||
		string(contents[0].Data) != "12345" || contents[0].DataBytes != 5 || contents[0].Truncated {
		t.Fatalf("第一条内容异常: %+v", contents[0])
	}
	if contents[1].Plugin != "budget" || contents[1].Direction != flow.ContentClientToServer ||
		string(contents[1].Data) != "abcde" || contents[1].DataBytes != 9 || !contents[1].Truncated {
		t.Fatalf("第二条内容异常: %+v", contents[1])
	}
	if !truncated {
		t.Fatal("全局数据预算截断未上报")
	}
}

func TestProtocolCapture_RecordLimit(t *testing.T) {
	// Given 单流返回超过宿主记录上限的内容
	stream := &recordCaptureStream{records: []plugin.CaptureRecord{
		{Kind: "event", Data: []byte("a"), DataBytes: 1},
		{Kind: "event", Data: []byte("b"), DataBytes: 1},
		{Kind: "event", Data: []byte("c"), DataBytes: 1},
	}}
	capture := newTestProtocolCapture([]plugin.CaptureDefinition{
		craftedCaptureDefinition("many", craftedCapturePlugin{stream: func() plugin.CaptureStream { return stream }}),
	}, 100, 2)
	capture.open(flow.ContentServerToClient, plugin.CaptureMeta{Kind: plugin.CaptureStreamHTTPResponse}, plugin.CaptureLimits{MaxDataBytes: 100, MaxRecords: 2})

	// When 结束采集
	contents, truncated := capture.finish()

	// Then 只保留上限内记录并标记截断
	if len(contents) != 2 || string(contents[0].Data) != "a" || string(contents[1].Data) != "b" {
		t.Fatalf("记录上限输出异常: %+v", contents)
	}
	if !truncated {
		t.Fatal("记录上限截断未上报")
	}
}

func TestProtocolCapture_DirectionRecordLimitReportsTruncation(t *testing.T) {
	// Given 单个方向刚好用尽分配记录额度，而宿主总记录额度尚未用尽
	records := make([]plugin.CaptureRecord, 0, plugin.MaxCaptureRecords/2)
	for index := 0; index < plugin.MaxCaptureRecords/2; index++ {
		records = append(records, plugin.CaptureRecord{Kind: "event", Data: []byte("x"), DataBytes: 1})
	}
	stream := &recordCaptureStream{records: records}
	capture := newTestProtocolCapture([]plugin.CaptureDefinition{
		craftedCaptureDefinition("direction", craftedCapturePlugin{stream: func() plugin.CaptureStream { return stream }}),
	}, 1<<20, plugin.MaxCaptureRecords)
	feed := capture.open(flow.ContentClientToServer, plugin.CaptureMeta{Kind: plugin.CaptureStreamWebSocketClientToServer},
		plugin.CaptureLimits{MaxDataBytes: 1 << 20, MaxRecords: plugin.MaxCaptureRecords / 2})
	if feed == nil {
		t.Fatal("方向插件未打开流")
	}

	// When 结束采集
	contents, truncated := capture.finish()

	// Then 保留方向额度内记录，并按方向额度标记截断，而不依赖宿主总额度
	if len(contents) != plugin.MaxCaptureRecords/2 {
		t.Fatalf("方向记录数 = %d, want %d", len(contents), plugin.MaxCaptureRecords/2)
	}
	if !truncated {
		t.Fatal("方向记录额度耗尽未标记截断")
	}
}

func TestProtocolCapture_PluginWritesGetIsolatedCopies(t *testing.T) {
	// Given 第一个插件改写收到的字节，第二个插件记录收到的字节
	first := &observingCaptureStream{mutate: true}
	second := &observingCaptureStream{}
	streams := []plugin.CaptureStream{first, second}
	streamIndex := 0
	capture := newTestProtocolCapture([]plugin.CaptureDefinition{
		craftedCaptureDefinition("mutator", craftedCapturePlugin{stream: func() plugin.CaptureStream {
			stream := streams[streamIndex]
			streamIndex++
			return stream
		}}),
		craftedCaptureDefinition("observer", craftedCapturePlugin{stream: func() plugin.CaptureStream {
			stream := streams[streamIndex]
			streamIndex++
			return stream
		}}),
	}, 100, plugin.MaxCaptureRecords)
	feed := capture.open(flow.ContentServerToClient, plugin.CaptureMeta{Kind: plugin.CaptureStreamHTTPResponse},
		plugin.CaptureLimits{MaxDataBytes: 100, MaxRecords: plugin.MaxCaptureRecords})
	input := []byte("payload")

	// When 宿主写入共享输入缓冲
	feed.Write(input)

	// Then 插件不能改写宿主缓冲，也不能影响其他插件看到的输入
	if string(input) != "payload" {
		t.Fatalf("插件改写了宿主输入缓冲: %q", input)
	}
	if string(first.seen) != "payload" || string(second.seen) != "payload" {
		t.Fatalf("插件收到的输入不是独立副本: first=%q second=%q", first.seen, second.seen)
	}
}

func TestProtocolCapture_MetadataIsBoundedAndReported(t *testing.T) {
	// Given 自定义插件返回超长种类与属性，且属性总量超过宿主预算
	oversized := make(map[string]string, plugin.MaxCaptureAttributeCount+1)
	oversized[strings.Repeat("k", plugin.MaxCaptureAttributeKeyBytes+8)] =
		strings.Repeat("v", plugin.MaxCaptureAttributeValueBytes+8)
	for index := 0; index < plugin.MaxCaptureAttributeCount; index++ {
		oversized["x"+strconv.Itoa(index)] = "v"
	}
	records := []plugin.CaptureRecord{{
		Kind: "kind" + strings.Repeat("k", plugin.MaxCaptureKindBytes+8), Attributes: oversized,
		Data: []byte("a"), DataBytes: 1,
	}}
	for recordIndex := 0; recordIndex < 10; recordIndex++ {
		attributes := make(map[string]string, plugin.MaxCaptureAttributeCount)
		for attributeIndex := 0; attributeIndex < plugin.MaxCaptureAttributeCount; attributeIndex++ {
			attributes["k"+strconv.Itoa(recordIndex)+"_"+strconv.Itoa(attributeIndex)] =
				strings.Repeat("v", plugin.MaxCaptureAttributeValueBytes)
		}
		records = append(records, plugin.CaptureRecord{Kind: "event", Attributes: attributes, Data: []byte("b"), DataBytes: 1})
	}
	stream := &recordCaptureStream{records: records}
	capture := newTestProtocolCapture([]plugin.CaptureDefinition{
		craftedCaptureDefinition("metadata", craftedCapturePlugin{stream: func() plugin.CaptureStream { return stream }}),
	}, 1<<20, plugin.MaxCaptureRecords)
	capture.open(flow.ContentServerToClient, plugin.CaptureMeta{Kind: plugin.CaptureStreamHTTPResponse},
		plugin.CaptureLimits{MaxDataBytes: 1 << 20, MaxRecords: plugin.MaxCaptureRecords})

	// When 结束采集
	contents, truncated := capture.finish()

	// Then 种类、单条属性与总属性字节均受限，并标记截断
	if len(contents) != len(records) || !truncated {
		t.Fatalf("元数据受限后内容异常: 条数=%d truncated=%v", len(contents), truncated)
	}
	totalAttributes := 0
	totalAttributeBytes := 0
	for _, content := range contents {
		if len(content.Kind) > plugin.MaxCaptureKindBytes {
			t.Fatalf("内容种类超长: %d", len(content.Kind))
		}
		if len(content.Attributes) > plugin.MaxCaptureAttributeCount {
			t.Fatalf("属性数量超限: %d", len(content.Attributes))
		}
		for key, value := range content.Attributes {
			if len(key) > plugin.MaxCaptureAttributeKeyBytes || len(value) > plugin.MaxCaptureAttributeValueBytes {
				t.Fatalf("属性超长: key=%d value=%d", len(key), len(value))
			}
			totalAttributeBytes += len(key) + len(value)
		}
		totalAttributes += len(content.Attributes)
	}
	if totalAttributeBytes > plugin.MaxCaptureMetadataBytes {
		t.Fatalf("属性总字节 = %d, want <= %d", totalAttributeBytes, plugin.MaxCaptureMetadataBytes)
	}
	if totalAttributes >= len(records)*plugin.MaxCaptureAttributeCount {
		t.Fatalf("属性总预算未生效: 保留 %d 条", totalAttributes)
	}
}

func TestProtocolCapture_PluginPanicsAreContainedAndReported(t *testing.T) {
	// Given 打开、写入、结束阶段分别会 panic 的插件与一个正常插件
	writePanicStream := &recordCaptureStream{panicWrite: true}
	finishPanicStream := &recordCaptureStream{panicFinish: true}
	normalStream := &recordCaptureStream{records: []plugin.CaptureRecord{{
		Kind: "event", Text: true, Data: []byte("ok"), DataBytes: 2,
	}}}
	capture := newTestProtocolCapture([]plugin.CaptureDefinition{
		craftedCaptureDefinition("open-panic", craftedCapturePlugin{openPanic: true}),
		craftedCaptureDefinition("write-panic", craftedCapturePlugin{stream: func() plugin.CaptureStream { return writePanicStream }}),
		craftedCaptureDefinition("finish-panic", craftedCapturePlugin{stream: func() plugin.CaptureStream { return finishPanicStream }}),
		craftedCaptureDefinition("normal", craftedCapturePlugin{stream: func() plugin.CaptureStream { return normalStream }}),
	}, 100, plugin.MaxCaptureRecords)
	feed := capture.open(flow.ContentServerToClient, plugin.CaptureMeta{Kind: plugin.CaptureStreamHTTPResponse}, plugin.CaptureLimits{MaxDataBytes: 100, MaxRecords: plugin.MaxCaptureRecords})
	if feed == nil {
		t.Fatal("正常插件未打开流")
	}

	// When 宿主投喂并结束采集
	feed.Write([]byte("payload"))
	contents, truncated := capture.finish()

	// Then panic 被隔离，正常插件仍产出内容，内容缺失标记截断
	if len(contents) != 1 || contents[0].Plugin != "normal" || string(contents[0].Data) != "ok" {
		t.Fatalf("panic 隔离后内容异常: %+v", contents)
	}
	if !truncated {
		t.Fatal("插件异常导致的内容缺失未标记截断")
	}
}
