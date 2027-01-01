package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

func newLifecycleStore(t *testing.T) *flow.Store {
	t.Helper()
	store, err := flow.Open("", time.Hour, 64, nil)
	if err != nil {
		t.Fatalf("打开测试 flow.Store 失败: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("关闭测试 flow.Store 失败: %v", err)
		}
	})
	return store
}

func waitLifecycleFlow(t *testing.T, store *flow.Store, match func(flow.Flow) bool, ready func(*flow.Connection) bool) flow.Flow {
	t.Helper()
	var found flow.Flow
	waitFor(t, testWaitTimeout, "等待连接阶段写入", func() bool {
		flows, err := store.List(flow.Query{})
		if err != nil {
			return false
		}
		for _, candidate := range flows {
			if !match(candidate) {
				continue
			}
			detail, ok, err := store.Get(candidate.ID)
			if err != nil || !ok || detail.Connection == nil {
				continue
			}
			if ready == nil || ready(detail.Connection) {
				found = detail
				return true
			}
		}
		return false
	})
	return found
}

func connectionPhase(connection *flow.Connection, kind flow.PhaseKind, requestID string) *flow.Phase {
	for index := range connection.Phases {
		phase := &connection.Phases[index]
		if phase.Kind == kind && (requestID == "" || phase.RequestID == requestID) {
			return phase
		}
	}
	return nil
}

func connectionPhaseCount(connection *flow.Connection, kind flow.PhaseKind) int {
	count := 0
	for _, phase := range connection.Phases {
		if phase.Kind == kind {
			count++
		}
	}
	return count
}

func hasClosedConnection(connection *flow.Connection) bool {
	return connectionPhase(connection, flow.PhaseClose, "") != nil
}

func lifecycleCaptureConfig(t *testing.T, port int, mutate func(*config.Config)) *config.Compiled {
	t.Helper()
	return compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: port, Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		if mutate != nil {
			mutate(cfg)
		}
	})
}

func TestLifecycle_OneConnectionTwoRequestsKeepsOrderedPhases(t *testing.T) {
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	compiled := lifecycleCaptureConfig(t, int(origin.Port()), nil)
	store := newLifecycleStore(t)
	run := newProxyRun(t, baseTestOptions(compiled, nil, store, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)
	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	for _, path := range []string{"/one", "/two"} {
		request := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, testPolicyHost)
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatalf("写入请求失败: %v", err)
		}
		response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("读取响应失败: %v", err)
		}
		body := readAllString(t, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK || body != "ok" {
			t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
		}
	}
	_ = conn.Close()
	run.waitIdle(t)

	var detail flow.Flow
	waitFor(t, testWaitTimeout, "等待同一连接的两个请求与关闭阶段", func() bool {
		flows, err := store.List(flow.Query{})
		if err != nil {
			return false
		}
		requestFlows := make([]flow.Flow, 0, 2)
		for _, candidate := range flows {
			if candidate.Scope == flow.ScopeRequest {
				requestFlows = append(requestFlows, candidate)
			}
		}
		if len(requestFlows) != 2 || requestFlows[0].ConnectionID == "" || requestFlows[0].ConnectionID != requestFlows[1].ConnectionID {
			return false
		}
		got, ok, err := store.Get(requestFlows[0].ID)
		if err != nil || !ok || got.Connection == nil || len(got.Connection.Requests) != 2 || !hasClosedConnection(got.Connection) {
			return false
		}
		detail = got
		return true
	})
	connection := detail.Connection
	if detail.Scope != flow.ScopeRequest || detail.ConnectionID != connection.ID {
		t.Fatalf("请求记录未关联连接: %+v", detail)
	}
	previous := uint64(0)
	for _, phase := range connection.Phases {
		if phase.Sequence <= previous || phase.Status == "" {
			t.Fatalf("阶段顺序或状态异常: previous=%d phase=%+v", previous, phase)
		}
		previous = phase.Sequence
	}
	if connection.Phases[0].Kind != flow.PhaseAccept || connection.Phases[len(connection.Phases)-1].Kind != flow.PhaseClose {
		t.Fatalf("连接生命周期首尾阶段异常: %+v", connection.Phases)
	}
	if connectionPhaseCount(connection, flow.PhaseRequest) != 2 || connectionPhaseCount(connection, flow.PhaseResponse) != 2 {
		t.Fatalf("两个请求应各记录请求与响应阶段: %+v", connection.Phases)
	}
	if connectionPhase(connection, flow.PhaseConnect, "") == nil {
		t.Fatalf("缺少上游连接阶段: %+v", connection.Phases)
	}
	requestIDs := make(map[string]bool, len(connection.Requests))
	for _, request := range connection.Requests {
		requestIDs[request.ID] = true
	}
	for _, phase := range connection.Phases {
		if phase.Scope == flow.PhaseScopeRequest && phase.Status != flow.PhaseSuccess {
			t.Fatalf("请求阶段应成功: %+v", phase)
		}
		if phase.Scope == flow.PhaseScopeResponse && phase.Kind == flow.PhaseResponse && phase.Status != flow.PhaseSuccess {
			t.Fatalf("响应阶段应成功: %+v", phase)
		}
		if phase.RequestID != "" && !requestIDs[phase.RequestID] {
			t.Fatalf("阶段关联了未知请求: %+v", phase)
		}
	}
	if detail.Connection.Phases[0].Scope != flow.PhaseScopeConnection {
		t.Fatalf("接受阶段范围异常: %+v", detail.Connection.Phases[0])
	}
}

func TestLifecycle_ConnectFailureIsRecordedSeparately(t *testing.T) {
	port := unusedTCPPort(t)
	compiled := lifecycleCaptureConfig(t, port, nil)
	store := newLifecycleStore(t)
	run := newProxyRun(t, baseTestOptions(compiled, nil, store, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, netipAddrPort("127.0.0.1", port), nil)
	conn := dialTestProxy(t, addr)
	if _, err := io.WriteString(conn, "GET /failure HTTP/1.1\r\nHost: "+testPolicyHost+"\r\n\r\n"); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("读取代理错误响应失败: %v", err)
	}
	_ = response.Body.Close()
	_ = conn.Close()
	run.waitIdle(t)

	detail := waitLifecycleFlow(t, store, func(candidate flow.Flow) bool {
		return candidate.Scope == flow.ScopeRequest
	}, hasClosedConnection)
	connection := detail.Connection
	connect := connectionPhase(connection, flow.PhaseConnect, detail.ID)
	if connect == nil || connect.Status != flow.PhaseFailed || connect.Scope != flow.PhaseScopeConnection || connect.Error == "" {
		t.Fatalf("connect 阶段应独立记录失败: %+v", connection.Phases)
	}
	request := connectionPhase(connection, flow.PhaseRequest, detail.ID)
	if request == nil || request.Status != flow.PhaseCancelled || request.Error == "" {
		t.Fatalf("connect 失败不应误判为请求已发送: %+v", connection.Phases)
	}
	if connectionPhaseCount(connection, flow.PhaseResponse) != 0 {
		t.Fatalf("connect 失败不应生成响应阶段: %+v", connection.Phases)
	}
	if detail.Status != http.StatusBadGateway || detail.Error == "" {
		t.Fatalf("请求记录应保留连接失败: %+v", detail)
	}
}

func TestLifecycle_ConnectionFailureWithoutRequestIsVisible(t *testing.T) {
	origin := startTCPEcho(t)
	compiled := lifecycleCaptureConfig(t, int(origin.Addr().Port()), nil)
	store := newLifecycleStore(t)
	run := newProxyRun(t, baseTestOptions(compiled, nil, store, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin.Addr(), nil)
	conn := dialTestProxy(t, addr)
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nBroken Header\r\n\r\n"); err != nil {
		t.Fatalf("写入非法请求失败: %v", err)
	}
	_ = conn.Close()
	run.waitIdle(t)

	detail := waitLifecycleFlow(t, store, func(candidate flow.Flow) bool {
		return candidate.Scope == flow.ScopeConnection
	}, func(connection *flow.Connection) bool {
		phase := connectionPhase(connection, flow.PhaseClassify, "")
		return phase != nil && phase.Status == flow.PhaseFailed && hasClosedConnection(connection)
	})
	if detail.Status != 0 || detail.Method != "" || detail.Path != "" || detail.Error == "" {
		t.Fatalf("无请求连接记录异常: %+v", detail)
	}
	if len(detail.Connection.Requests) != 0 {
		t.Fatalf("连接失败不应伪造请求: %+v", detail.Connection.Requests)
	}
	classify := connectionPhase(detail.Connection, flow.PhaseClassify, "")
	if classify == nil || classify.Error == "" || classify.Scope != flow.PhaseScopeConnection {
		t.Fatalf("分类失败阶段未保留错误: %+v", detail.Connection.Phases)
	}
	flows, err := store.List(flow.Query{})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range flows {
		if candidate.Scope == flow.ScopeRequest {
			t.Fatalf("无请求连接不应生成请求记录: %+v", candidate)
		}
	}
}

func TestLifecycle_RequestInitiationFailureRecordsRequestPhase(t *testing.T) {
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	compiled := lifecycleCaptureConfig(t, int(origin.Port()), func(cfg *config.Config) {
		cfg.RequestModification = requestRewriteConfig()
	})
	store := newLifecycleStore(t)
	run := newProxyRun(t, baseTestOptions(compiled, nil, store, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)
	conn := dialTestProxy(t, addr)
	request := "POST /original HTTP/1.1\r\nHost: " + testPolicyHost + "\r\nX-Old: keep\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"name\":"
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("写入不完整请求失败: %v", err)
	}
	_ = conn.Close()
	run.waitIdle(t)

	detail := waitLifecycleFlow(t, store, func(candidate flow.Flow) bool {
		return candidate.Scope == flow.ScopeRequest
	}, hasClosedConnection)
	if detail.Status != http.StatusBadRequest || detail.Error == "" {
		t.Fatalf("请求发起失败记录异常: status=%d error=%q", detail.Status, detail.Error)
	}
	requestPhase := connectionPhase(detail.Connection, flow.PhaseRequest, detail.ID)
	if requestPhase == nil || requestPhase.Status != flow.PhaseFailed || requestPhase.Error == "" {
		t.Fatalf("请求发起阶段未记录失败: %+v", detail.Connection.Phases)
	}
	if connectionPhaseCount(detail.Connection, flow.PhaseResponse) != 0 {
		t.Fatalf("请求未发出时不应记录响应阶段: %+v", detail.Connection.Phases)
	}
}

func TestLifecycle_ResponseStageFailureKeepsResponseError(t *testing.T) {
	listener, _ := listenTestTCP(t)
	origin := startTCPServer(t, listener, func(conn net.Conn) {
		// 先读到完整请求头再响应，避免响应早于 Transport 登记请求而被视为空闲连接上的意外响应。
		reader := bufio.NewReader(conn)
		for {
			line, err := reader.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
		_ = conn.Close()
	})
	compiled := lifecycleCaptureConfig(t, int(origin.Addr().Port()), nil)
	store := newLifecycleStore(t)
	run := newProxyRun(t, baseTestOptions(compiled, nil, store, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin.Addr(), nil)
	conn := dialTestProxy(t, addr)
	if _, err := io.WriteString(conn, "GET /broken HTTP/1.1\r\nHost: "+testPolicyHost+"\r\n\r\n"); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("读取响应头失败: %v", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	_ = conn.Close()
	run.waitIdle(t)

	detail := waitLifecycleFlow(t, store, func(candidate flow.Flow) bool {
		return candidate.Scope == flow.ScopeRequest
	}, hasClosedConnection)
	if detail.Status != http.StatusOK || detail.Error == "" {
		t.Fatalf("响应阶段失败记录异常: status=%d error=%q", detail.Status, detail.Error)
	}
	responsePhase := connectionPhase(detail.Connection, flow.PhaseResponse, detail.ID)
	if responsePhase == nil || responsePhase.Status != flow.PhaseFailed || responsePhase.Error == "" {
		t.Fatalf("响应阶段未保留错误: %+v", detail.Connection.Phases)
	}
	requestPhase := connectionPhase(detail.Connection, flow.PhaseRequest, detail.ID)
	if requestPhase == nil || requestPhase.Status != flow.PhaseSuccess {
		t.Fatalf("响应失败不应覆盖已成功的请求阶段: %+v", detail.Connection.Phases)
	}
}

func TestLifecycle_RequestCancellationRecordsCancelledResponse(t *testing.T) {
	firstChunk := "chunk"
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, firstChunk)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	compiled := lifecycleCaptureConfig(t, int(origin.Port()), nil)
	store := newLifecycleStore(t)
	run := newProxyRun(t, baseTestOptions(compiled, nil, store, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)
	client := newProxiedHTTPClient(t, addr, nil, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+testPolicyHost+"/slow", nil)
	if err != nil {
		t.Fatal(err)
	}
	responses := make(chan *http.Response, 1)
	failures := make(chan error, 1)
	go func() {
		response, err := client.Do(request)
		if err != nil {
			failures <- err
			return
		}
		responses <- response
	}()
	var response *http.Response
	select {
	case response = <-responses:
	case err := <-failures:
		t.Fatalf("客户端读取响应头失败: %v", err)
	case <-time.After(testWaitTimeout):
		t.Fatal("等待响应头超时")
	}
	chunk := make([]byte, len(firstChunk))
	if _, err := io.ReadFull(response.Body, chunk); err != nil {
		t.Fatalf("等待首段响应超时: %v", err)
	}
	if string(chunk) != firstChunk {
		t.Fatalf("首段响应异常: %q", chunk)
	}
	cancel()
	_ = response.Body.Close()
	client.CloseIdleConnections()
	run.waitIdle(t)

	detail := waitLifecycleFlow(t, store, func(candidate flow.Flow) bool {
		return candidate.Scope == flow.ScopeRequest
	}, hasClosedConnection)
	responsePhase := connectionPhase(detail.Connection, flow.PhaseResponse, detail.ID)
	if responsePhase == nil || responsePhase.Status != flow.PhaseCancelled || responsePhase.Error == "" {
		t.Fatalf("请求取消应记录取消的响应阶段: %+v", detail.Connection.Phases)
	}
	if !strings.Contains(strings.ToLower(responsePhase.Error), "cancel") {
		t.Fatalf("取消原因未保留: %q", responsePhase.Error)
	}
}

func TestLifecycle_H2RequestsShareConnectionAndUpstreamTLSPhases(t *testing.T) {
	pki := newTestPKI(t)
	origin := startTLSOrigin(t, pki.leaf, true, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "h2-ok")
	}))
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
	upgrader := newTestUpgrader(pki.roots)
	authority := newTestCA(t)
	store := newLifecycleStore(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, store, nil, authority))
	proxyRoots := testCAPool(t, authority)
	addr := run.Serve(t, testMAC, origin, nil)
	clientConn, tlsConn := newH2ProxyConn(t, addr, testPolicyHost, proxyRoots)
	for _, path := range []string{"/h2-one", "/h2-two"} {
		request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+path, "", nil)
		response, err := clientConn.RoundTrip(request)
		if err != nil {
			t.Fatalf("h2 请求失败: %v", err)
		}
		body := readAllString(t, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK || body != "h2-ok" {
			t.Fatalf("h2 响应异常: status=%d body=%q", response.StatusCode, body)
		}
	}
	_ = tlsConn.Close()
	run.waitIdle(t)

	var detail flow.Flow
	waitFor(t, testWaitTimeout, "等待 h2 同一连接的请求与阶段", func() bool {
		flows, err := store.List(flow.Query{})
		if err != nil {
			return false
		}
		requests := make([]flow.Flow, 0, 2)
		for _, candidate := range flows {
			if candidate.Scope == flow.ScopeRequest {
				requests = append(requests, candidate)
			}
		}
		if len(requests) != 2 || requests[0].ConnectionID == "" || requests[0].ConnectionID != requests[1].ConnectionID {
			return false
		}
		got, ok, err := store.Get(requests[0].ID)
		if err != nil || !ok || got.Connection == nil || len(got.Connection.Requests) != 2 || !hasClosedConnection(got.Connection) {
			return false
		}
		detail = got
		return true
	})
	connection := detail.Connection
	if connection.Protocol != flow.ProtocolH2 {
		t.Fatalf("h2 连接协议异常: %q", connection.Protocol)
	}
	if phase := connectionPhase(connection, flow.PhaseClientTLS, ""); phase == nil || phase.Status != flow.PhaseSuccess {
		t.Fatalf("缺少客户端 TLS 阶段: %+v", connection.Phases)
	}
	if phase := connectionPhase(connection, flow.PhaseConnect, ""); phase == nil || phase.Status != flow.PhaseSuccess {
		t.Fatalf("缺少上游连接阶段: %+v", connection.Phases)
	}
	if phase := connectionPhase(connection, flow.PhaseUpstreamTLS, ""); phase == nil || phase.Status != flow.PhaseSuccess {
		t.Fatalf("缺少上游 TLS 阶段: %+v", connection.Phases)
	}
	if connectionPhaseCount(connection, flow.PhaseRequest) != 2 || connectionPhaseCount(connection, flow.PhaseResponse) != 2 {
		t.Fatalf("h2 每个请求应保留独立请求与响应阶段: %+v", connection.Phases)
	}
}

func TestLifecycle_NoALPNProbeUsesHTTP1(t *testing.T) {
	pki := newTestPKI(t)
	origin := startTLSOrigin(t, pki.leaf, false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "no-alpn-ok")
	}))
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
	store := newLifecycleStore(t)
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, newTestUpgrader(pki.roots), store, nil, authority))
	proxyRoots := testCAPool(t, authority)
	addr := run.Serve(t, testMAC, origin, nil)
	conn := dialTestTLS(t, addr, &tls.Config{ServerName: testPolicyHost, RootCAs: proxyRoots})
	if got := conn.ConnectionState().NegotiatedProtocol; got != "" {
		t.Fatalf("客户端未提供 ALPN 时不应协商协议: %q", got)
	}
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/no-alpn", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	_ = response.Body.Close()
	_ = conn.Close()
	run.waitIdle(t)

	detail := waitLifecycleFlow(t, store, func(candidate flow.Flow) bool {
		return candidate.Scope == flow.ScopeRequest
	}, hasClosedConnection)
	if detail.Connection.Protocol != flow.ProtocolHTTP1 {
		t.Fatalf("无 ALPN 探测到 HTTP 后连接协议应为 HTTP/1.1: %q", detail.Connection.Protocol)
	}
}

func TestLifecycle_ClassificationErrorDoesNotLeakRequestLine(t *testing.T) {
	origin := startTCPEcho(t)
	compiled := lifecycleCaptureConfig(t, int(origin.Addr().Port()), nil)
	store := newLifecycleStore(t)
	run := newProxyRun(t, baseTestOptions(compiled, nil, store, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin.Addr(), nil)
	conn := dialTestProxy(t, addr)
	const secret = "SECRET-TOKEN"
	if _, err := io.WriteString(conn, "TOKEN="+secret+" / HTTP/1.1\r\nHost: "+testPolicyHost+"\r\n\r\n"); err != nil {
		t.Fatalf("写入非法请求失败: %v", err)
	}
	_ = conn.Close()
	run.waitIdle(t)

	detail := waitLifecycleFlow(t, store, func(candidate flow.Flow) bool {
		return candidate.Scope == flow.ScopeConnection
	}, func(connection *flow.Connection) bool {
		phase := connectionPhase(connection, flow.PhaseClassify, "")
		return phase != nil && phase.Status == flow.PhaseFailed && hasClosedConnection(connection)
	})
	classify := connectionPhase(detail.Connection, flow.PhaseClassify, "")
	if classify == nil || classify.Error != "解析 HTTP 首包失败" {
		t.Fatalf("分类错误应使用固定文本: %+v", classify)
	}
	if detail.Error != classify.Error {
		t.Fatalf("连接级错误应沿用脱敏后的分类错误: %q", detail.Error)
	}
	if strings.Contains(detail.Error, secret) || strings.Contains(classify.Error, secret) {
		t.Fatalf("持久化错误包含原始请求行: %q", detail.Error)
	}
}

func TestLifecycle_InvalidHostErrorDoesNotLeakRawAuthority(t *testing.T) {
	origin := startTCPEcho(t)
	compiled := lifecycleCaptureConfig(t, int(origin.Addr().Port()), nil)
	store := newLifecycleStore(t)
	run := newProxyRun(t, baseTestOptions(compiled, nil, store, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin.Addr(), nil)
	conn := dialTestProxy(t, addr)
	const secret = "SECRET-HOST"
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: leak-"+secret+"-.invalid\r\n\r\n"); err != nil {
		t.Fatalf("写入非法 Host 请求失败: %v", err)
	}
	_ = conn.Close()
	run.waitIdle(t)

	detail := waitLifecycleFlow(t, store, func(candidate flow.Flow) bool {
		return candidate.Scope == flow.ScopeConnection
	}, func(connection *flow.Connection) bool {
		phase := connectionPhase(connection, flow.PhaseClassify, "")
		return phase != nil && phase.Status == flow.PhaseFailed && hasClosedConnection(connection)
	})
	classify := connectionPhase(detail.Connection, flow.PhaseClassify, "")
	if classify == nil || classify.Error != "解析请求 Host 失败" {
		t.Fatalf("非法 Host 错误应使用固定文本: %+v", classify)
	}
	if detail.Error != classify.Error || strings.Contains(detail.Error, secret) {
		t.Fatalf("连接级错误包含原始 authority: %q", detail.Error)
	}
}

type lifecycleTestRecorder struct {
	connections []flow.Connection
	phases      []flow.Phase
}

func (r *lifecycleTestRecorder) Record(flow.Flow) bool {
	return true
}

func (r *lifecycleTestRecorder) RecordConnection(connection flow.Connection) bool {
	r.connections = append(r.connections, connection)
	return true
}

func (r *lifecycleTestRecorder) RecordPhase(phase flow.Phase) bool {
	r.phases = append(r.phases, phase)
	return true
}

func TestLifecycle_EmptyConnectionFlowOnlyForFailedOrCancelled(t *testing.T) {
	// Given 一个成功的空连接
	recorder := &lifecycleTestRecorder{}
	success := newConnectionLifecycle(recorder, "connection-empty-success", testMAC, time.Now(), time.Now)
	success.activate("example.com", flow.HostSourceHost, flow.ProtocolHTTP1)
	success.startPhase(flow.PhaseScopeConnection, flow.PhaseAccept, "", time.Time{}, phaseDetails{}).finishError(nil)

	// When 连接关闭
	record, _ := success.finish(context.Background(), recorder)

	// Then 不生成连接级 Flow，只保留连接元数据与阶段
	if record != nil {
		t.Fatalf("成功空连接不应生成连接级 Flow: %+v", record)
	}
	if len(recorder.connections) == 0 || recorder.connections[len(recorder.connections)-1].Status != flow.PhaseClosed {
		t.Fatalf("成功空连接应记录 closed 状态的元数据: %+v", recorder.connections)
	}

	// Given 一个分类失败且没有请求的连接
	failedRecorder := &lifecycleTestRecorder{}
	failed := newConnectionLifecycle(failedRecorder, "connection-empty-failed", testMAC, time.Now(), time.Now)
	failed.activate("example.com", flow.HostSourceHost, flow.ProtocolHTTP1)
	failed.startPhase(flow.PhaseScopeConnection, flow.PhaseClassify, "", time.Time{}, phaseDetails{}).
		finishError(errors.New("分类失败"))

	// When 连接关闭
	record, _ = failed.finish(context.Background(), failedRecorder)

	// Then 生成连接级 Flow
	if record == nil || record.Scope != flow.ScopeConnection || record.ConnectionID != "connection-empty-failed" {
		t.Fatalf("失败空连接应生成连接级 Flow: %+v", record)
	}
}

func TestRequestTrace_RetryDoesNotFinalizeEarlierWriteFailure(t *testing.T) {
	recorder := &lifecycleTestRecorder{}
	lifecycle := newConnectionLifecycle(recorder, "connection-retry", testMAC, time.Now(), time.Now)
	lifecycle.activate("example.com", flow.HostSourceHost, flow.ProtocolHTTP1)
	span := lifecycle.startPhase(flow.PhaseScopeRequest, flow.PhaseRequest, "request-retry", time.Time{}, phaseDetails{})
	trace := &requestTrace{lifecycle: lifecycle, requestID: "request-retry", request: span}

	// Given 首次尝试建连与写入失败，随后重试取得连接
	trace.markSetupFailed()
	trace.requestWritten(errors.New("临时写入失败"))
	if len(recorder.phases) != 0 {
		t.Fatalf("失败尝试不应立即写入请求阶段: %+v", recorder.phases)
	}
	trace.connectionEstablished()
	if trace.setupDidFail() || trace.requestWriteDidFail() {
		t.Fatal("新连接应清除上一次尝试的失败状态")
	}

	// When 重试写入成功，且之后响应处理失败
	trace.requestWritten(nil)
	span.finishError(errors.New("响应处理失败"))

	// Then 请求阶段保持成功且不会被后续错误覆盖
	if len(recorder.phases) != 1 || recorder.phases[0].Status != flow.PhaseSuccess {
		t.Fatalf("重试成功后的请求阶段异常: %+v", recorder.phases)
	}
}
