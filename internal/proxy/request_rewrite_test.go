package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

func textMatchForTest(mode, value string) *rewrite.TextMatch {
	return &rewrite.TextMatch{Mode: mode, Value: value}
}

func requestRewriteConfig() rewrite.RequestModification {
	return rewrite.RequestModification{
		Enabled: true,
		Rules: []rewrite.RequestRule{{
			ID: "r1", Name: "改写客户端请求", Enabled: true,
			Match: rewrite.RequestRuleMatch{
				Host:    testPolicyHost,
				Methods: []string{http.MethodPost},
				Path:    textMatchForTest(rewrite.MatchExact, "/original"),
				Headers: []rewrite.HeaderMatch{{Name: "X-Old", Mode: rewrite.MatchExact, Value: "keep"}},
				Body:    textMatchForTest(rewrite.MatchContains, `"name":"client"`),
			},
			Action: rewrite.RequestRuleAction{
				Method: http.MethodPut,
				Path:   "/changed",
				Query: []rewrite.QueryAction{
					{Op: "remove", Name: "a"},
					{Op: "set", Name: "q", Value: "中文 x"},
					{Op: "add", Name: "v", Value: "1"},
				},
				Headers: []rewrite.HeaderAction{
					{Op: "set", Name: "X-New", Value: "one"},
					{Op: "add", Name: "X-Old", Value: "second"},
					{Op: "remove", Name: "X-Drop"},
				},
				Cookies: []rewrite.CookieAction{
					{Op: "set", Name: "session", Value: "new"},
					{Op: "add", Name: "extra", Value: "1"},
				},
				Body: &rewrite.BodyAction{
					Mode:  rewrite.BodyJSONMerge,
					Value: `{"name":"modified","add":true,"remove":null}`,
				},
			},
		}},
	}
}

func TestRequestRewrite_HTTP11UpstreamReceivesModifiedRequest(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	origin := startTLSOrigin(t, pki.leaf, true, handler)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.RequestModification = requestRewriteConfig()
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
	request := newTestRequest(t, http.MethodPost,
		"https://"+testPolicyHost+"/original?a=1&a=2&drop=x",
		"", strings.NewReader(`{"name":"client","remove":1}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Old", "keep")
	request.Header.Set("X-Drop", "remove")
	request.Header.Set("Cookie", "session=old; keep=yes")
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != `{"ok":true}` {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	_ = conn.Close()
	run.waitIdle(t)

	observed := nextRequest(t, received)
	if observed.method != http.MethodPut || observed.host != testPolicyHost || observed.path != "/changed?drop=x&q=%E4%B8%AD%E6%96%87+x&v=1" {
		t.Fatalf("上游实际请求行异常: %s %s %s", observed.method, observed.host, observed.path)
	}
	if got := observed.headers.Values("X-Old"); len(got) != 2 || got[0] != "keep" || got[1] != "second" {
		t.Fatalf("上游请求头 X-Old 异常: %v", got)
	}
	if observed.headers.Get("X-New") != "one" || observed.headers.Get("X-Drop") != "" {
		t.Fatalf("上游请求头修改异常: %v", observed.headers)
	}
	if observed.headers.Get("Cookie") != "session=new; keep=yes; extra=1" {
		t.Fatalf("上游 Cookie 异常: %q", observed.headers.Get("Cookie"))
	}
	if observed.headers.Get("Content-Type") != "application/json" {
		t.Fatalf("上游 Content-Type 异常: %q", observed.headers.Get("Content-Type"))
	}
	wantBody := `{"add":true,"name":"modified"}`
	if string(observed.body) != wantBody {
		t.Fatalf("上游正文异常: %q", observed.body)
	}
	if observed.headers.Get("Content-Length") != strconv.Itoa(len(wantBody)) {
		t.Fatalf("Content-Length 应按新正文计算: %v", observed.headers)
	}

	records := sink.waitFor(t, 1)
	record := records[0]
	if !record.Rewritten || record.Method != http.MethodPut || record.Host != testPolicyHost ||
		record.Path != "/changed?drop=x&q=%E4%B8%AD%E6%96%87+x&v=1" {
		t.Fatalf("flow 转发字段异常: %+v", record)
	}
	if record.RequestHeaders.Get("X-New") != "one" || record.RequestHeaders.Get("X-Drop") != "" {
		t.Fatalf("flow 请求头应是实际转发内容: %v", record.RequestHeaders)
	}
	if string(record.RequestBodySample) != `{"add":true,"name":"modified"}` {
		t.Fatalf("flow 正文样本应是实际转发内容: %q", record.RequestBodySample)
	}
	if record.RequestRewrite == nil || len(record.RequestRewrite.Rules) != 1 ||
		record.RequestRewrite.Rules[0].Outcome != rewrite.OutcomeApplied {
		t.Fatalf("flow 规则结果缺失: %+v", record.RequestRewrite)
	}
	original := record.RequestRewrite.Original
	if original == nil || original.Method != http.MethodPost || original.Path != "/original?a=1&a=2&drop=x" ||
		original.RequestHeaders.Get("X-Old") != "keep" || original.RequestHeaders.Get("X-New") != "" ||
		string(original.RequestBodySample) != `{"name":"client","remove":1}` || original.RequestBodyBytes != int64(len(`{"name":"client","remove":1}`)) {
		t.Fatalf("flow 原始请求快照异常: %+v", original)
	}
	if !record.RequestRewrite.BodyModified {
		t.Fatal("flow 应标记正文被修改")
	}
}

func TestRequestRewrite_WorksWithoutFlowRecorder(t *testing.T) {
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "ok")
	})
	origin := startHTTPOrigin(t, handler)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.RequestModification = requestRewriteConfig()
	})
	run := newProxyRun(t, baseTestOptions(compiled, nil, nil, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestProxy(t, addr)
	request := newTestRequest(t, http.MethodPost,
		"http://"+testPolicyHost+"/original?a=1&a=2&drop=x",
		"", strings.NewReader(`{"name":"client","remove":1}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Old", "keep")
	request.Header.Set("X-Drop", "remove")
	request.Header.Set("Cookie", "session=old; keep=yes")
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	_ = conn.Close()
	run.waitIdle(t)

	observed := nextRequest(t, received)
	wantBody := `{"add":true,"name":"modified"}`
	if observed.method != http.MethodPut || observed.path != "/changed?drop=x&q=%E4%B8%AD%E6%96%87+x&v=1" ||
		observed.headers.Get("X-New") != "one" || observed.headers.Get("X-Drop") != "" ||
		observed.headers.Get("Cookie") != "session=new; keep=yes; extra=1" ||
		string(observed.body) != wantBody {
		t.Fatalf("无 Flow 记录器时改写异常: %+v", observed)
	}
}

func TestRequestRewrite_HostChangeRecalculatesRouteAndTarget(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "rerouted-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	// 该目的地址只用于注入原始目的端口，代理不应再连接到它。
	originalDest := mustAddrPort(t, "127.0.0.1:"+strconv.Itoa(int(origin.Port())))
	connect := startConnectProxy(t, func(string) string { return origin.String() })
	compiled := compileTLSProxyConfig(t, originalDest, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Upstreams = []config.Upstream{upstreamConfig("up1", "改写后的上游", config.SchemeHTTP, connect.Addr())}
		cfg.Routes = []config.Route{routeConfig("reroute", testOtherHost, "up1", false)}
		cfg.RequestModification = rewrite.RequestModification{
			Enabled: true,
			Rules: []rewrite.RequestRule{{
				ID: "host", Name: "切换 Host", Enabled: true,
				Match: rewrite.RequestRuleMatch{Host: testPolicyHost, Path: textMatchForTest(rewrite.MatchExact, "/original")},
				Action: rewrite.RequestRuleAction{
					Host:    testOtherHost,
					Path:    "/rerouted",
					Headers: []rewrite.HeaderAction{{Op: "set", Name: "X-Rerouted", Value: "1"}},
				},
			}},
		}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, originalDest, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/original", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "rerouted-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	_ = conn.Close()
	run.waitIdle(t)

	observed := nextRequest(t, received)
	if observed.host != testOtherHost || observed.path != "/rerouted" || observed.headers.Get("X-Rerouted") != "1" {
		t.Fatalf("新目标实际请求异常: host=%q path=%q headers=%v", observed.host, observed.path, observed.headers)
	}
	wantTarget := testOtherHost + ":" + strconv.Itoa(int(origin.Port()))
	targets := connect.Targets()
	if len(targets) != 1 || targets[0] != wantTarget {
		t.Fatalf("应由改写后的路由连接新目标 %q，实际 %v", wantTarget, targets)
	}
	records := sink.waitFor(t, 1)
	record := records[0]
	if !record.Rewritten || record.Host != testOtherHost || record.Upstream != "改写后的上游" ||
		record.UpstreamKind != flow.UpstreamProxy || record.RouteID != "reroute" {
		t.Fatalf("flow 应记录改写后的 Host、路由与上游: %+v", record)
	}
	if record.RequestRewrite == nil || record.RequestRewrite.Original == nil || record.RequestRewrite.Original.Host != testPolicyHost {
		t.Fatalf("flow 应保留原始 Host: %+v", record.RequestRewrite)
	}
}

func TestRequestRewrite_H2UpstreamReceivesModifiedRequest(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "h2-rewritten")
	})
	origin := startTLSOrigin(t, pki.leaf, true, handler)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.RequestModification = rewrite.RequestModification{
			Enabled: true,
			Rules: []rewrite.RequestRule{{
				ID: "h2", Name: "H2 改写", Enabled: true,
				Match: rewrite.RequestRuleMatch{Path: textMatchForTest(rewrite.MatchPrefix, "/h2")},
				Action: rewrite.RequestRuleAction{
					Path:    "/h2/changed",
					Query:   []rewrite.QueryAction{{Op: "set", Name: "x", Value: "1"}},
					Headers: []rewrite.HeaderAction{{Op: "set", Name: "X-H2", Value: "yes"}},
					Body:    &rewrite.BodyAction{Mode: rewrite.BodyReplace, Value: "h2-body", ContentType: "text/plain"},
				},
			}},
		}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)
	clientConn, _ := newH2ProxyConn(t, addr, testPolicyHost, testCAPool(t, authority))

	request, err := http.NewRequest(http.MethodPost, "https://"+testPolicyHost+"/h2/start", strings.NewReader("old"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "text/plain")
	response, err := clientConn.RoundTrip(request)
	if err != nil {
		t.Fatalf("HTTP/2 代理请求失败: %v", err)
	}
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "h2-rewritten" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if observed.proto != "HTTP/2.0" || observed.path != "/h2/changed?x=1" ||
		observed.headers.Get("X-H2") != "yes" || string(observed.body) != "h2-body" {
		t.Fatalf("HTTP/2 上游实际请求异常: proto=%q path=%q headers=%v body=%q",
			observed.proto, observed.path, observed.headers, observed.body)
	}
	records := sink.waitFor(t, 1)
	if !records[0].Rewritten || records[0].Protocol != flow.ProtocolH2 ||
		records[0].RequestRewrite == nil || !records[0].RequestRewrite.BodyModified {
		t.Fatalf("HTTP/2 flow 改写记录异常: %+v", records[0])
	}
	data, err := json.Marshal(records[0].RequestRewrite)
	if err != nil || !strings.Contains(string(data), `"body_modified":true`) {
		t.Fatalf("HTTP/2 flow 改写记录序列化异常: %s err=%v", data, err)
	}
}

func TestRequestRewrite_DisabledOrUnmatchedKeepsOriginalRequest(t *testing.T) {
	cases := []struct {
		name         string
		modification rewrite.RequestModification
	}{
		{
			name: "总开关关闭",
			modification: rewrite.RequestModification{
				Enabled: false,
				Rules: []rewrite.RequestRule{{
					ID: "disabled-global", Name: "总开关关闭", Enabled: true,
					Match:  rewrite.RequestRuleMatch{Path: textMatchForTest(rewrite.MatchPrefix, "/")},
					Action: rewrite.RequestRuleAction{Path: "/changed", Method: http.MethodPost},
				}},
			},
		},
		{
			name: "规则未命中",
			modification: rewrite.RequestModification{
				Enabled: true,
				Rules: []rewrite.RequestRule{{
					ID: "no-match", Name: "路径未命中", Enabled: true,
					Match:  rewrite.RequestRuleMatch{Path: textMatchForTest(rewrite.MatchExact, "/other")},
					Action: rewrite.RequestRuleAction{Path: "/changed", Method: http.MethodPost},
				}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pki := newTestPKI(t)
			handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
				_, _ = io.WriteString(w, "unchanged")
			})
			origin := startTLSOrigin(t, pki.leaf, true, handler)
			compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
				cfg.RequestModification = tc.modification
			})
			sink := newFlowSink()
			authority := newTestCA(t)
			run := newProxyRun(t, baseTestOptions(compiled, newTestUpgrader(pki.roots), sink, nil, authority))
			addr := run.Serve(t, testMAC, origin, nil)
			conn := dialTestTLS(t, addr, &tls.Config{
				ServerName: testPolicyHost,
				RootCAs:    testCAPool(t, authority),
				NextProtos: []string{"http/1.1"},
			})
			request := newTestRequest(t, http.MethodPost, "https://"+testPolicyHost+"/original?x=1", "", strings.NewReader("original-body"))
			request.Header.Set("Content-Type", "text/plain")
			request.Header.Set("X-Old", "keep")
			request.Header.Set("Cookie", "session=old")
			if err := request.Write(conn); err != nil {
				t.Fatalf("写入请求失败: %v", err)
			}
			response := readHTTPResponse(t, bufio.NewReader(conn), request)
			body := readAllString(t, response.Body)
			_ = response.Body.Close()
			if response.StatusCode != http.StatusOK || body != "unchanged" {
				t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
			}
			_ = conn.Close()
			run.waitIdle(t)

			observed := nextRequest(t, received)
			if observed.method != http.MethodPost || observed.path != "/original?x=1" ||
				observed.headers.Get("X-Old") != "keep" || observed.headers.Get("Cookie") != "session=old" ||
				string(observed.body) != "original-body" {
				t.Fatalf("未命中或总开关关闭时上游请求不应改变: %+v", observed)
			}
			records := sink.waitFor(t, 1)
			if records[0].Rewritten || records[0].RequestRewrite != nil {
				t.Fatalf("未命中或总开关关闭时 Flow 不应标记改写: %+v", records[0])
			}
		})
	}
}

func TestRequestRewrite_WebSocketHandshakeBypassed(t *testing.T) {
	origin := startWebSocketEchoOrigin(t, nil)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		cfg.RequestModification = rewrite.RequestModification{
			Enabled: true,
			Rules: []rewrite.RequestRule{{
				ID: "ws", Name: "不应作用于握手", Enabled: true,
				Match: rewrite.RequestRuleMatch{Host: testPolicyHost},
				Action: rewrite.RequestRuleAction{
					Method:  http.MethodPost,
					Path:    "/changed",
					Headers: []rewrite.HeaderAction{{Op: "set", Name: "X-WS", Value: "1"}},
				},
			}},
		}
	})
	sink := newFlowSink()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)
	conn := dialTestProxy(t, addr)
	reader := bufio.NewReader(conn)
	status, _ := websocketUpgrade(t, conn, reader, testPolicyHost, "/ws")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("WebSocket 升级状态异常: %d", status)
	}
	echoWebSocketBytes(t, conn, reader, "ping")
	_ = conn.Close()
	run.waitIdle(t)
	records := sink.waitFor(t, 1)
	record := records[0]
	if record.Rewritten || record.RequestRewrite != nil || record.Method != http.MethodGet || record.Path != "/ws" {
		t.Fatalf("WebSocket 握手不应执行请求修改: %+v", record)
	}
	if record.RequestHeaders.Get("X-WS") != "" {
		t.Fatalf("WebSocket 握手不应带上改写请求头: %v", record.RequestHeaders)
	}
}

func TestRequestRewrite_HostChangeDirectTarget(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "direct-rerouted")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.RequestModification = rewrite.RequestModification{
			Enabled: true,
			Rules: []rewrite.RequestRule{{
				ID: "direct", Name: "直连切换 Host", Enabled: true,
				Match: rewrite.RequestRuleMatch{Host: testPolicyHost},
				Action: rewrite.RequestRuleAction{
					Host: "127.0.0.1",
					Path: "/direct",
				},
			}},
		}
	})
	sink := newFlowSink()
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, newTestUpgrader(pki.roots), sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)
	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/original", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "direct-rerouted" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	_ = conn.Close()
	run.waitIdle(t)
	observed := nextRequest(t, received)
	if observed.host != "127.0.0.1" || observed.path != "/direct" {
		t.Fatalf("直连新目标请求异常: host=%q path=%q", observed.host, observed.path)
	}
	records := sink.waitFor(t, 1)
	record := records[0]
	if !record.Rewritten || record.Host != "127.0.0.1" || record.UpstreamKind != flow.UpstreamDirect ||
		record.RequestRewrite == nil || record.RequestRewrite.Original == nil || record.RequestRewrite.Original.Host != testPolicyHost {
		t.Fatalf("直连重路由 Flow 记录异常: %+v", record)
	}
}
