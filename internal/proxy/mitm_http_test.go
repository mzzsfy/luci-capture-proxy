package proxy

import (
	"bufio"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

func TestHTTPMITM_HeadersAndFlowStore(t *testing.T) {
	const sampleLimit = 4
	const requestBody = "hello"
	const responseBody = "world"

	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		w.Header().Set("X-Resp-Keep", "yes")
		w.Header().Set("X-Resp-Hop", "secret")
		w.Header().Set("Connection", "X-Resp-Hop")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("Trailer", "X-Trailer")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, responseBody)
		w.Header().Set("X-Trailer", "done")
	})
	origin := startHTTPOrigin(t, handler)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.Flows.BodySampleMax = sampleLimit
	})
	store, err := flow.Open("", time.Hour, 32, nil)
	if err != nil {
		t.Fatalf("打开测试 flow.Store 失败: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sink := &flowSink{store: store}
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestProxy(t, addr)
	rawRequest := "POST /upload?x=1 HTTP/1.1\r\n" +
		"Host: " + testPolicyHost + "\r\n" +
		"Connection: X-Hop, keep-alive\r\n" +
		"X-Hop: secret\r\n" +
		"Proxy-Authorization: Basic c2VjcmV0\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"TE: trailers, gzip\r\n" +
		"X-Keep: yes\r\n" +
		"Content-Length: " + itoaTest(len(requestBody)) + "\r\n" +
		"\r\n" +
		requestBody
	if _, err := io.WriteString(conn, rawRequest); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("读取响应失败: %v", err)
	}
	gotBody := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusCreated || gotBody != responseBody {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, gotBody)
	}
	if response.Header.Get("X-Resp-Keep") != "yes" {
		t.Fatalf("应保留普通响应头: %v", response.Header)
	}
	for _, name := range []string{"X-Resp-Hop", "Connection", "Keep-Alive"} {
		if value := response.Header.Get(name); value != "" {
			t.Fatalf("响应不应透传 %s=%q", name, value)
		}
	}
	if got := response.Trailer.Get("X-Trailer"); got != "done" {
		t.Fatalf("响应 trailer 异常: %v", response.Trailer)
	}

	observed := nextRequest(t, received)
	if observed.method != http.MethodPost || observed.path != "/upload?x=1" || observed.host != testPolicyHost {
		t.Fatalf("源站请求行异常: %+v", observed)
	}
	if string(observed.body) != requestBody {
		t.Fatalf("源站正文异常: %q", observed.body)
	}
	if observed.headers.Get("X-Keep") != "yes" {
		t.Fatalf("应保留普通请求头: %v", observed.headers)
	}
	for _, name := range []string{"X-Hop", "Connection", "Proxy-Authorization", "Proxy-Connection", "User-Agent"} {
		if value := observed.headers.Get(name); value != "" {
			t.Fatalf("源站不应收到 %s=%q", name, value)
		}
	}
	if observed.headers.Get("Te") != "trailers" {
		t.Fatalf("上游 TE 头异常: %q", observed.headers.Get("Te"))
	}

	_ = conn.Close()
	run.waitIdle(t)

	var records []flow.Flow
	var listErr error
	waitFor(t, testWaitTimeout, "flow 写入真实 Store", func() bool {
		records, listErr = store.List(flow.Query{})
		return listErr == nil && len(records) > 0
	})
	if listErr != nil {
		t.Fatalf("读取真实 Store 失败: %v", listErr)
	}
	if len(records) != 1 {
		t.Fatalf("flow 数量异常: %d", len(records))
	}
	record := records[0]
	switch {
	case record.ID == "":
		t.Fatal("flow 缺少 ID")
	case record.DeviceMAC != testMAC:
		t.Fatalf("flow 设备异常: %q", record.DeviceMAC)
	case record.Protocol != flow.ProtocolHTTP1:
		t.Fatalf("flow 协议异常: %q", record.Protocol)
	case record.HostSource != flow.HostSourceHost:
		t.Fatalf("flow host 来源异常: %q", record.HostSource)
	case record.Host != testPolicyHost:
		t.Fatalf("flow host 异常: %q", record.Host)
	case record.Method != http.MethodPost:
		t.Fatalf("flow 方法异常: %q", record.Method)
	case record.Path != "/upload?x=1":
		t.Fatalf("flow 路径异常: %q", record.Path)
	case record.Status != http.StatusCreated:
		t.Fatalf("flow 状态异常: %d", record.Status)
	case record.RequestBytes != int64(len(requestBody)):
		t.Fatalf("flow 请求字节异常: %d", record.RequestBytes)
	case record.ResponseBytes != int64(len(responseBody)):
		t.Fatalf("flow 响应字节异常: %d", record.ResponseBytes)
	case string(record.RequestBodySample) != requestBody[:sampleLimit]:
		t.Fatalf("flow 请求采样异常: %q", record.RequestBodySample)
	case string(record.ResponseBodySample) != responseBody[:sampleLimit]:
		t.Fatalf("flow 响应采样异常: %q", record.ResponseBodySample)
	case record.Upstream != flow.UpstreamDirect || record.UpstreamKind != flow.UpstreamDirect:
		t.Fatalf("flow 上游异常: %q / %q", record.Upstream, record.UpstreamKind)
	case record.RouteID != "":
		t.Fatalf("flow 路由异常: %q", record.RouteID)
	case record.Error != "":
		t.Fatalf("flow 不应有错误: %q", record.Error)
	case record.DurationMS < 0:
		t.Fatalf("flow 耗时为负: %d", record.DurationMS)
	case record.StartedAt.IsZero() || record.CompletedAt.IsZero() || record.CompletedAt.Before(record.StartedAt):
		t.Fatalf("flow 时间异常: started=%v completed=%v", record.StartedAt, record.CompletedAt)
	}
	if record.RequestHeaders.Get("X-Keep") != "yes" {
		t.Fatalf("flow 请求头异常: %v", record.RequestHeaders)
	}
	if record.RequestHeaders.Get("Proxy-Authorization") != "" {
		t.Fatalf("flow 不应记录代理凭据: %v", record.RequestHeaders)
	}
	if record.ResponseHeaders.Get("X-Resp-Keep") != "yes" {
		t.Fatalf("flow 响应头异常: %v", record.ResponseHeaders)
	}
}

func TestHTTPMITM_NonPolicyHostInSameConnection_NoFlow(t *testing.T) {
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "origin-ok")
	})
	origin := startHTTPOrigin(t, handler)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	sink := newFlowSink()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	requests := []struct {
		host string
		path string
	}{
		{host: testPolicyHost, path: "/one"},
		{host: testNonPolicyHost, path: "/two"},
	}
	for _, item := range requests {
		request := newTestRequest(t, http.MethodGet, "http://"+item.host+item.path, "", nil)
		if err := request.Write(conn); err != nil {
			t.Fatalf("写入请求失败: %v", err)
		}
		response := readHTTPResponse(t, reader, request)
		if body := readAllString(t, response.Body); body != "origin-ok" {
			t.Fatalf("响应正文异常: %q", body)
		}
		_ = response.Body.Close()
	}
	for _, want := range []string{testPolicyHost, testNonPolicyHost} {
		observed := nextRequest(t, received)
		if observed.host != want {
			t.Fatalf("源站 Host 顺序异常: got %q want %q", observed.host, want)
		}
	}
	_ = conn.Close()
	run.waitIdle(t)

	records := sink.snapshot()
	if len(records) != 1 {
		t.Fatalf("同一 MITM 连接内只应记录策略请求: %d", len(records))
	}
	if records[0].Host != testPolicyHost || records[0].Path != "/one" {
		t.Fatalf("flow 请求异常: %+v", records[0])
	}
}

func TestHTTPMITM_FlowRecordDoesNotBlockForwarding(t *testing.T) {
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", itoaTest(len("fast")))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "fast")
	}))
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	sink, releaseChannel := newBlockingFlowSink()
	var once sync.Once
	release := func() {
		once.Do(func() { close(releaseChannel) })
	}
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	t.Cleanup(release)
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestProxy(t, addr)
	if err := conn.SetDeadline(time.Now().Add(testRequestTimeout)); err != nil {
		t.Fatalf("设置连接超时失败: %v", err)
	}
	request := newTestRequest(t, http.MethodGet, "http://"+testPolicyHost+"/fast", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		t.Fatalf("记录阻塞时仍应收到响应: %v", err)
	}
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if body != "fast" {
		t.Fatalf("响应正文异常: %q", body)
	}
	select {
	case <-sink.entered:
	case <-time.After(testWaitTimeout):
		t.Fatal("未进入 flow 记录回调")
	}
	release()
	_ = conn.Close()
	run.waitIdle(t)
	if got := len(sink.snapshot()); got != 1 {
		t.Fatalf("flow 数量异常: %d", got)
	}
}
