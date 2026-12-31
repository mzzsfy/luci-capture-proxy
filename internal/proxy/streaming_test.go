package proxy

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugins/protocolsse"
)

func sseStreamHandler(firstEvent, secondEvent string, release <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, firstEvent)
		if flusher != nil {
			flusher.Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, secondEvent)
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func sseBlockingHandler(firstEvent string, canceled chan<- struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, firstEvent)
		if flusher != nil {
			flusher.Flush()
		}
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-time.After(testWaitTimeout):
		}
	}
}

func assertSSEFirstEventBeforeRelease(t *testing.T, body io.Reader, want string, release chan struct{}) {
	t.Helper()
	received := make([]byte, len(want))
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(body, received)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("读取首个 SSE 事件失败: %v", err)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("首个 SSE 事件未在上游完成前到达客户端")
	}
	if string(received) != want {
		t.Fatalf("首个 SSE 事件异常: %q", received)
	}
	release <- struct{}{}
}

func TestSSE_FirstEventArrivesBeforeOriginCompletes(t *testing.T) {
	tests := []struct {
		name string
		h2   bool
	}{
		{name: "HTTP/1.1"},
		{name: "HTTP/2", h2: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			const firstEvent = "data: first\n\n"
			const secondEvent = "data: second\n\n"
			release := make(chan struct{})
			defer close(release)
			handler := sseStreamHandler(firstEvent, secondEvent, release)

			var (
				run      *proxyRun
				sink     *flowSink
				response *http.Response
				cleanup  func()
			)
			if !test.h2 {
				origin := startHTTPOrigin(t, handler)
				compiled := compileTestConfig(t, func(cfg *config.Config) {
					cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
					cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
					cfg.Flows.BodySampleMax = testProtocolCaptureBudget
				})
				sink = newFlowSink()
				options := baseTestOptions(compiled, nil, sink, nil, newTestCA(t))
				options.ProtocolPlugins = []plugin.CaptureDefinition{protocolsse.Definition()}
				run = newProxyRun(t, options)
				addr := run.Serve(t, testMAC, origin, nil)
				conn := dialTestProxy(t, addr)
				if err := conn.SetDeadline(time.Now().Add(testRequestTimeout)); err != nil {
					t.Fatalf("设置连接期限失败: %v", err)
				}
				request := newTestRequest(t, http.MethodGet, "http://"+testPolicyHost+"/events", "", nil)
				if err := request.Write(conn); err != nil {
					t.Fatalf("写入请求失败: %v", err)
				}
				response = readHTTPResponse(t, bufio.NewReader(conn), request)
				var once sync.Once
				cleanup = func() {
					once.Do(func() {
						_ = conn.Close()
						_ = response.Body.Close()
					})
				}
			} else {
				pki := newTestPKI(t)
				origin := startTLSOrigin(t, pki.leaf, true, handler)
				compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
					cfg.Flows.BodySampleMax = testProtocolCaptureBudget
				})
				sink = newFlowSink()
				authority := newTestCA(t)
				options := baseTestOptions(compiled, newTestUpgrader(pki.roots), sink, nil, authority)
				options.ProtocolPlugins = []plugin.CaptureDefinition{protocolsse.Definition()}
				run = newProxyRun(t, options)
				addr := run.Serve(t, testMAC, origin, nil)
				clientConn, tlsConn := newH2ProxyConn(t, addr, testPolicyHost, testCAPool(t, authority))
				ctx, cancel := context.WithTimeout(context.Background(), testRequestTimeout)
				request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/events", "", nil).WithContext(ctx)
				var err error
				response, err = clientConn.RoundTrip(request)
				if err != nil {
					cancel()
					t.Fatalf("h2 请求失败: %v", err)
				}
				var once sync.Once
				cleanup = func() {
					once.Do(func() {
						cancel()
						_ = response.Body.Close()
						_ = clientConn.Close()
						_ = tlsConn.Close()
					})
				}
			}
			defer cleanup()

			assertSSEFirstEventBeforeRelease(t, response.Body, firstEvent, release)
			rest := readAllString(t, response.Body)
			if rest != secondEvent {
				t.Fatalf("第二个 SSE 事件异常: %q", rest)
			}
			cleanup()
			run.waitIdle(t)

			records := sink.waitFor(t, 1)
			record := records[0]
			if record.Error != "" || len(record.ProtocolContent) != 2 {
				t.Fatalf("SSE flow 异常: error=%q content=%+v", record.Error, record.ProtocolContent)
			}
			if string(record.ProtocolContent[0].Data) != "first" || string(record.ProtocolContent[1].Data) != "second" {
				t.Fatalf("SSE 协议内容异常: %+v", record.ProtocolContent)
			}
			if string(record.ResponseBodySample) != firstEvent+secondEvent {
				t.Fatalf("SSE 响应样本异常: %q", record.ResponseBodySample)
			}
		})
	}
}

func TestSSE_ClientDisconnectCancelsOrigin(t *testing.T) {
	tests := []struct {
		name string
		h2   bool
	}{
		{name: "HTTP/1.1"},
		{name: "HTTP/2", h2: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			const firstEvent = "data: first\n\n"
			originCanceled := make(chan struct{})
			handler := sseBlockingHandler(firstEvent, originCanceled)

			var (
				run      *proxyRun
				sink     *flowSink
				response *http.Response
				cleanup  func()
			)
			if !test.h2 {
				origin := startHTTPOrigin(t, handler)
				compiled := compileTestConfig(t, func(cfg *config.Config) {
					cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
					cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
				})
				sink = newFlowSink()
				run = newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
				addr := run.Serve(t, testMAC, origin, nil)
				conn := dialTestProxy(t, addr)
				if err := conn.SetDeadline(time.Now().Add(testRequestTimeout)); err != nil {
					t.Fatalf("设置连接期限失败: %v", err)
				}
				request := newTestRequest(t, http.MethodGet, "http://"+testPolicyHost+"/events", "", nil)
				if err := request.Write(conn); err != nil {
					t.Fatalf("写入请求失败: %v", err)
				}
				response = readHTTPResponse(t, bufio.NewReader(conn), request)
				var once sync.Once
				cleanup = func() {
					once.Do(func() {
						_ = conn.Close()
						_ = response.Body.Close()
					})
				}
			} else {
				pki := newTestPKI(t)
				origin := startTLSOrigin(t, pki.leaf, true, handler)
				compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
				sink = newFlowSink()
				authority := newTestCA(t)
				run = newProxyRun(t, baseTestOptions(compiled, newTestUpgrader(pki.roots), sink, nil, authority))
				addr := run.Serve(t, testMAC, origin, nil)
				clientConn, tlsConn := newH2ProxyConn(t, addr, testPolicyHost, testCAPool(t, authority))
				ctx, cancel := context.WithTimeout(context.Background(), testRequestTimeout)
				request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/events", "", nil).WithContext(ctx)
				var err error
				response, err = clientConn.RoundTrip(request)
				if err != nil {
					cancel()
					t.Fatalf("h2 请求失败: %v", err)
				}
				var once sync.Once
				cleanup = func() {
					once.Do(func() {
						cancel()
						_ = response.Body.Close()
						_ = clientConn.Close()
						_ = tlsConn.Close()
					})
				}
			}
			defer cleanup()

			received := make([]byte, len(firstEvent))
			if _, err := io.ReadFull(response.Body, received); err != nil {
				t.Fatalf("读取首个 SSE 事件失败: %v", err)
			}
			if string(received) != firstEvent {
				t.Fatalf("首个 SSE 事件异常: %q", received)
			}
			cleanup()
			select {
			case <-originCanceled:
			case <-time.After(testWaitTimeout):
				t.Fatal("客户端断开后源站请求上下文未取消")
			}
			run.waitIdle(t)
			sink.waitFor(t, 1)
		})
	}
}
