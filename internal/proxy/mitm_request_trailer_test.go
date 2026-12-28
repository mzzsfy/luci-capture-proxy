package proxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func TestHTTPMITM_RequestTrailers_HTTP1(t *testing.T) {
	const requestBody = "h1-body"
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "trailer-ok")
	})
	origin := startHTTPOrigin(t, handler)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	run := newProxyRun(t, baseTestOptions(compiled, nil, newFlowSink(), nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	client := newProxiedHTTPClient(t, addr, nil, false)
	request := newTestRequest(t, http.MethodPost, "http://"+testPolicyHost+"/trailer-h1", "", strings.NewReader(requestBody))
	request.ContentLength = -1
	request.Trailer = http.Header{"X-Request-Trailer": []string{"h1-done"}}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "trailer-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	observed := nextRequest(t, received)
	if string(observed.body) != requestBody {
		t.Fatalf("源站正文异常: %q", observed.body)
	}
	if got := observed.trailer.Get("X-Request-Trailer"); got != "h1-done" {
		t.Fatalf("HTTP/1.1 请求 trailer 未到达源站: %v", observed.trailer)
	}
	client.CloseIdleConnections()
	run.waitIdle(t)
}

func TestHTTPMITM_RequestTrailers_HTTP2(t *testing.T) {
	cases := []struct {
		name               string
		originH2           bool
		wantOriginProtocol string
	}{
		{name: "h2源站", originH2: true, wantOriginProtocol: "HTTP/2.0"},
		{name: "HTTP1源站", originH2: false, wantOriginProtocol: "HTTP/1.1"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			const requestBody = "h2-body"
			pki := newTestPKI(t)
			handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
				_, _ = io.WriteString(w, "trailer-h2-ok")
			})
			origin := startTLSOrigin(t, pki.leaf, item.originH2, handler)
			compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
			upgrader := newTestUpgrader(pki.roots)
			authority := newTestCA(t)
			run := newProxyRun(t, baseTestOptions(compiled, upgrader, newFlowSink(), nil, authority))
			addr := run.Serve(t, testMAC, origin, nil)

			clientConn, tlsConn := newH2ProxyConn(t, addr, testPolicyHost, testCAPool(t, authority))
			request := newTestRequest(t, http.MethodPost, "https://"+testPolicyHost+"/trailer-h2", "", strings.NewReader(requestBody))
			request.Trailer = http.Header{"X-Request-Trailer": []string{"h2-done"}}
			response, err := clientConn.RoundTrip(request)
			if err != nil {
				t.Fatalf("h2 请求失败: %v", err)
			}
			body := readAllString(t, response.Body)
			_ = response.Body.Close()
			if response.StatusCode != http.StatusOK || body != "trailer-h2-ok" {
				t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
			}
			observed := nextRequest(t, received)
			if observed.proto != item.wantOriginProtocol {
				t.Fatalf("上游协议异常: got %q want %q", observed.proto, item.wantOriginProtocol)
			}
			if string(observed.body) != requestBody {
				t.Fatalf("源站正文异常: %q", observed.body)
			}
			if got := observed.trailer.Get("X-Request-Trailer"); got != "h2-done" {
				t.Fatalf("HTTP/2 请求 trailer 未到达源站: %v", observed.trailer)
			}
			_ = tlsConn.Close()
			run.waitIdle(t)
		})
	}
}

func TestHTTPMITM_RequestTrailers_HTTP1Streaming(t *testing.T) {
	const firstChunkSize = 64 * 1024
	const tail = "tail"
	firstChunk := bytes.Repeat([]byte("a"), firstChunkSize)

	type observation struct {
		bodyLen int
		trailer http.Header
		err     error
	}
	firstSeen := make(chan struct{})
	observed := make(chan observation, 1)
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first := make([]byte, firstChunkSize)
		if _, err := io.ReadFull(r.Body, first); err != nil {
			observed <- observation{err: err}
			return
		}
		if !bytes.Equal(first, firstChunk) {
			observed <- observation{err: fmt.Errorf("首块内容不匹配")}
			return
		}
		close(firstSeen)
		rest, err := io.ReadAll(r.Body)
		if err != nil {
			observed <- observation{err: err}
			return
		}
		_, _ = io.WriteString(w, "stream-ok")
		observed <- observation{bodyLen: len(first) + len(rest), trailer: r.Trailer.Clone()}
	}))
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	run := newProxyRun(t, baseTestOptions(compiled, nil, newFlowSink(), nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestProxy(t, addr)
	head := "POST /stream HTTP/1.1\r\n" +
		"Host: " + testPolicyHost + "\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Trailer: X-Request-Trailer\r\n\r\n"
	if _, err := io.WriteString(conn, head); err != nil {
		t.Fatalf("写入请求头失败: %v", err)
	}
	if _, err := io.WriteString(conn, fmt.Sprintf("%x\r\n", len(firstChunk))); err != nil {
		t.Fatalf("写入首块长度失败: %v", err)
	}
	if _, err := conn.Write(firstChunk); err != nil {
		t.Fatalf("写入首块失败: %v", err)
	}
	if _, err := io.WriteString(conn, "\r\n"); err != nil {
		t.Fatalf("写入首块结束符失败: %v", err)
	}
	select {
	case <-firstSeen:
	case <-time.After(testWaitTimeout):
		t.Fatal("源站在请求结束前未收到首块，请求体被整包缓冲")
	}
	if _, err := fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\nX-Request-Trailer: streamed-done\r\n\r\n", len(tail), tail); err != nil {
		t.Fatalf("写入后续块失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "stream-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	select {
	case got := <-observed:
		if got.err != nil {
			t.Fatalf("源站读取请求失败: %v", got.err)
		}
		if got.bodyLen != len(firstChunk)+len(tail) {
			t.Fatalf("源站请求体长度异常: %d", got.bodyLen)
		}
		if got.trailer.Get("X-Request-Trailer") != "streamed-done" {
			t.Fatalf("流式请求 trailer 异常: %v", got.trailer)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("等待源站读取结果超时")
	}
	_ = conn.Close()
	run.waitIdle(t)
}

func TestHTTPMITM_RequestTrailers_HTTP2Streaming(t *testing.T) {
	const firstChunkSize = 64 * 1024
	const tail = "tail"
	firstChunk := bytes.Repeat([]byte("b"), firstChunkSize)

	type observation struct {
		bodyLen int
		trailer http.Header
		err     error
	}
	type outcome struct {
		status int
		body   string
		err    error
	}
	firstSeen := make(chan struct{})
	observed := make(chan observation, 1)
	pki := newTestPKI(t)
	origin := startTLSOrigin(t, pki.leaf, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first := make([]byte, firstChunkSize)
		if _, err := io.ReadFull(r.Body, first); err != nil {
			observed <- observation{err: err}
			return
		}
		if !bytes.Equal(first, firstChunk) {
			observed <- observation{err: fmt.Errorf("首块内容不匹配")}
			return
		}
		close(firstSeen)
		rest, err := io.ReadAll(r.Body)
		if err != nil {
			observed <- observation{err: err}
			return
		}
		_, _ = io.WriteString(w, "stream-h2-ok")
		observed <- observation{bodyLen: len(first) + len(rest), trailer: r.Trailer.Clone()}
	}))
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
	upgrader := newTestUpgrader(pki.roots)
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, newFlowSink(), nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	clientConn, tlsConn := newH2ProxyConn(t, addr, testPolicyHost, testCAPool(t, authority))
	pipeReader, pipeWriter := io.Pipe()
	request := newTestRequest(t, http.MethodPost, "https://"+testPolicyHost+"/stream-h2", "", pipeReader)
	request.ContentLength = -1
	request.Trailer = http.Header{"X-Request-Trailer": []string{"h2-stream-done"}}
	outcomes := make(chan outcome, 1)
	go func() {
		response, err := clientConn.RoundTrip(request)
		if err != nil {
			outcomes <- outcome{err: err}
			return
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		outcomes <- outcome{status: response.StatusCode, body: string(body), err: readErr}
	}()

	if _, err := pipeWriter.Write(firstChunk); err != nil {
		t.Fatalf("写入首块失败: %v", err)
	}
	select {
	case <-firstSeen:
	case <-time.After(testWaitTimeout):
		t.Fatal("源站在请求结束前未收到首块，请求体被整包缓冲")
	}
	if _, err := io.WriteString(pipeWriter, tail); err != nil {
		t.Fatalf("写入后续块失败: %v", err)
	}
	if err := pipeWriter.Close(); err != nil {
		t.Fatalf("关闭请求体失败: %v", err)
	}
	select {
	case got := <-outcomes:
		if got.err != nil {
			t.Fatalf("h2 流式请求失败: %v", got.err)
		}
		if got.status != http.StatusOK || got.body != "stream-h2-ok" {
			t.Fatalf("h2 响应异常: status=%d body=%q", got.status, got.body)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("等待 h2 流式响应超时")
	}
	select {
	case got := <-observed:
		if got.err != nil {
			t.Fatalf("源站读取请求失败: %v", got.err)
		}
		if got.bodyLen != len(firstChunk)+len(tail) {
			t.Fatalf("源站请求体长度异常: %d", got.bodyLen)
		}
		if got.trailer.Get("X-Request-Trailer") != "h2-stream-done" {
			t.Fatalf("h2 流式请求 trailer 异常: %v", got.trailer)
		}
	case <-time.After(testWaitTimeout):
		t.Fatal("等待源站读取结果超时")
	}
	_ = tlsConn.Close()
	run.waitIdle(t)
}
