package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
)

func sendPayloadExpectEcho(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(testWaitTimeout)); err != nil {
		t.Fatalf("设置连接超时失败: %v", err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("发送测试载荷失败: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("读取回显数据失败: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("回显数据不一致: got %q want %q", got, payload)
	}
}

func TestServer_PassthroughHTTP_NonPolicyHost(t *testing.T) {
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "origin-ok")
	})
	origin := startHTTPOrigin(t, handler)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, registry, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	client := newProxiedHTTPClient(t, addr, nil, false)
	response, err := client.Do(newTestRequest(t, http.MethodGet, "http://"+testNonPolicyHost+"/hello", "", nil))
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "origin-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	request := nextRequest(t, received)
	if request.host != testNonPolicyHost || request.path != "/hello" {
		t.Fatalf("源站请求异常: host=%q path=%q", request.host, request.path)
	}
	client.CloseIdleConnections()
	run.waitIdle(t)

	if got := len(sink.snapshot()); got != 0 {
		t.Fatalf("非策略流量不应记录 flow，实际 %d 条", got)
	}
	if metricCount(registry, metrics.Passthrough) != 1 {
		t.Fatalf("直通计数异常: %v", registry.Snapshot())
	}
	if metricCount(registry, metrics.MITM) != 0 {
		t.Fatalf("不应进入 MITM: %v", registry.Snapshot())
	}
}

func TestServer_PassthroughTLS_NonPolicySNI(t *testing.T) {
	pki := newTestPKI(t)
	handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
		_, _ = io.WriteString(w, "tls-origin-ok")
	})
	origin := startTLSOrigin(t, pki.leaf, false, handler)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, registry, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testNonPolicyHost,
		RootCAs:    pki.roots,
		NextProtos: []string{"http/1.1"},
	})
	request := newTestRequest(t, http.MethodGet, "https://"+testNonPolicyHost+"/tls", "", nil)
	if err := request.Write(conn); err != nil {
		t.Fatalf("写入 TLS 请求失败: %v", err)
	}
	response := readHTTPResponse(t, bufio.NewReader(conn), request)
	body := readAllString(t, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || body != "tls-origin-ok" {
		t.Fatalf("响应异常: status=%d body=%q", response.StatusCode, body)
	}
	got := nextRequest(t, received)
	if got.host != testNonPolicyHost {
		t.Fatalf("源站 Host 异常: %q", got.host)
	}
	_ = conn.Close()
	run.waitIdle(t)

	if len(upgrader.callList()) != 0 {
		t.Fatalf("非策略连接不应终结 TLS: %+v", upgrader.callList())
	}
	if len(sink.snapshot()) != 0 {
		t.Fatalf("非策略连接不应记录 flow: %d", len(sink.snapshot()))
	}
	if metricCount(registry, metrics.Passthrough) != 1 || metricCount(registry, metrics.SNI) != 1 {
		t.Fatalf("直通/SNI 计数异常: %v", registry.Snapshot())
	}
}

func TestServer_PassthroughTLS_ECH(t *testing.T) {
	echo := startTCPEcho(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	upgrader := newTestUpgrader(newTestPKI(t).roots)
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, registry, newTestCA(t)))
	addr := run.Serve(t, testMAC, echo.Addr(), nil)

	hello := buildClientHello(clientHelloParams{
		serverName: testPolicyHost,
		alpn:       []string{"h2", "http/1.1"},
		ech:        true,
	})
	conn := dialTestProxy(t, addr)
	sendPayloadExpectEcho(t, conn, hello)
	_ = conn.Close()
	run.waitIdle(t)

	if len(upgrader.callList()) != 0 {
		t.Fatalf("ECH 连接不应进入 MITM 上游校验: %+v", upgrader.callList())
	}
	if len(sink.snapshot()) != 0 {
		t.Fatalf("ECH 连接不应记录 flow: %d", len(sink.snapshot()))
	}
	if metricCount(registry, metrics.Passthrough) != 1 ||
		metricCount(registry, metrics.ECH) != 1 ||
		metricCount(registry, metrics.MITM) != 0 {
		t.Fatalf("ECH 计数异常: %v", registry.Snapshot())
	}
}

func TestServer_PassthroughTLS_HeaderFailures(t *testing.T) {
	t.Run("非法首部", func(t *testing.T) {
		echo := startTCPEcho(t)
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolTLS}}
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		})
		upgrader := newTestUpgrader(newTestPKI(t).roots)
		sink := newFlowSink()
		registry := metrics.NewRegistry()
		run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, registry, newTestCA(t)))
		addr := run.Serve(t, testMAC, echo.Addr(), nil)

		conn := dialTestProxy(t, addr)
		sendPayloadExpectEcho(t, conn, []byte("this is not a tls client hello"))
		_ = conn.Close()
		run.waitIdle(t)

		if len(upgrader.callList()) != 0 {
			t.Fatalf("非法首部不应进入 MITM: %+v", upgrader.callList())
		}
		if len(sink.snapshot()) != 0 {
			t.Fatalf("非法首部不应记录 flow: %d", len(sink.snapshot()))
		}
		if metricCount(registry, metrics.Passthrough) != 1 {
			t.Fatalf("直通计数异常: %v", registry.Snapshot())
		}
	})

	t.Run("首部超时", func(t *testing.T) {
		echo := startTCPEcho(t)
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolTLS}}
			cfg.Proxy.SNIReadTimeout = config.Duration(testShortIdle)
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		})
		upgrader := newTestUpgrader(newTestPKI(t).roots)
		sink := newFlowSink()
		run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, newTestCA(t)))
		addr := run.Serve(t, testMAC, echo.Addr(), nil)

		hello := buildClientHello(clientHelloParams{serverName: testPolicyHost, alpn: []string{"http/1.1"}})
		head, tail := hello[:10], hello[10:]
		conn := dialTestProxy(t, addr)
		sendPayloadExpectEcho(t, conn, head)
		sendPayloadExpectEcho(t, conn, tail)
		_ = conn.Close()
		run.waitIdle(t)

		if len(upgrader.callList()) != 0 {
			t.Fatalf("首部超时不应进入 MITM: %+v", upgrader.callList())
		}
		if len(sink.snapshot()) != 0 {
			t.Fatalf("首部超时不应记录 flow: %d", len(sink.snapshot()))
		}
	})

	t.Run("首部超限", func(t *testing.T) {
		echo := startTCPEcho(t)
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolTLS}}
			cfg.Proxy.SNIReadLimit = 64
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		})
		upgrader := newTestUpgrader(newTestPKI(t).roots)
		sink := newFlowSink()
		run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, newTestCA(t)))
		addr := run.Serve(t, testMAC, echo.Addr(), nil)

		hello := buildClientHello(clientHelloParams{
			serverName: strings.Repeat("a", 96) + "." + testPolicyHost,
			alpn:       []string{"http/1.1"},
		})
		if len(hello) <= 64 {
			t.Fatalf("测试载荷未超过首部上限: %d", len(hello))
		}
		conn := dialTestProxy(t, addr)
		sendPayloadExpectEcho(t, conn, hello)
		_ = conn.Close()
		run.waitIdle(t)

		if len(upgrader.callList()) != 0 {
			t.Fatalf("首部超限不应进入 MITM: %+v", upgrader.callList())
		}
		if len(sink.snapshot()) != 0 {
			t.Fatalf("首部超限不应记录 flow: %d", len(sink.snapshot()))
		}
	})
}

func TestServer_PassthroughHTTP_HeaderFailures(t *testing.T) {
	t.Run("非法请求", func(t *testing.T) {
		echo := startTCPEcho(t)
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolHTTP}}
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		})
		sink := newFlowSink()
		run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
		addr := run.Serve(t, testMAC, echo.Addr(), nil)

		conn := dialTestProxy(t, addr)
		sendPayloadExpectEcho(t, conn, []byte("not an http request\r\n\r\n"))
		_ = conn.Close()
		run.waitIdle(t)
		if len(sink.snapshot()) != 0 {
			t.Fatalf("非法请求不应记录 flow: %d", len(sink.snapshot()))
		}
	})

	t.Run("首部超时", func(t *testing.T) {
		echo := startTCPEcho(t)
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolHTTP}}
			cfg.Proxy.SNIReadTimeout = config.Duration(testShortIdle)
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		})
		sink := newFlowSink()
		run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
		addr := run.Serve(t, testMAC, echo.Addr(), nil)

		head := []byte("GET / HTTP/1.1\r\nHost: " + testPolicyHost + "\r\n")
		tail := []byte("\r\n")
		conn := dialTestProxy(t, addr)
		sendPayloadExpectEcho(t, conn, head)
		sendPayloadExpectEcho(t, conn, tail)
		_ = conn.Close()
		run.waitIdle(t)
		if len(sink.snapshot()) != 0 {
			t.Fatalf("首部超时不应记录 flow: %d", len(sink.snapshot()))
		}
	})

	t.Run("首部超限", func(t *testing.T) {
		echo := startTCPEcho(t)
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolHTTP}}
			cfg.Proxy.SNIReadLimit = 64
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		})
		sink := newFlowSink()
		run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
		addr := run.Serve(t, testMAC, echo.Addr(), nil)

		payload := []byte("GET / HTTP/1.1\r\nHost: " + testPolicyHost + "\r\nX-Big: " + strings.Repeat("a", 120) + "\r\n\r\n")
		if len(payload) <= 64 {
			t.Fatalf("测试请求未超过首部上限: %d", len(payload))
		}
		conn := dialTestProxy(t, addr)
		sendPayloadExpectEcho(t, conn, payload)
		_ = conn.Close()
		run.waitIdle(t)
		if len(sink.snapshot()) != 0 {
			t.Fatalf("首部超限不应记录 flow: %d", len(sink.snapshot()))
		}
	})
}

func TestServer_ProtocolMismatch_Passthrough(t *testing.T) {
	t.Run("TLS端口收到HTTP", func(t *testing.T) {
		handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
			_, _ = io.WriteString(w, "plain-origin")
		})
		origin := startHTTPOrigin(t, handler)
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolTLS}}
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		})
		sink := newFlowSink()
		run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
		addr := run.Serve(t, testMAC, origin, nil)

		client := newProxiedHTTPClient(t, addr, nil, false)
		response, err := client.Do(newTestRequest(t, http.MethodGet, "http://"+testPolicyHost+"/mismatch", "", nil))
		if err != nil {
			t.Fatalf("请求失败: %v", err)
		}
		body := readAllString(t, response.Body)
		_ = response.Body.Close()
		if body != "plain-origin" {
			t.Fatalf("响应异常: %q", body)
		}
		got := nextRequest(t, received)
		if got.host != testPolicyHost {
			t.Fatalf("源站 Host 异常: %q", got.host)
		}
		client.CloseIdleConnections()
		run.waitIdle(t)
		if len(sink.snapshot()) != 0 {
			t.Fatalf("协议不匹配不应记录 flow: %d", len(sink.snapshot()))
		}
	})

	t.Run("HTTP端口收到TLS", func(t *testing.T) {
		pki := newTestPKI(t)
		handler, received := newRequestRecorder(t, func(w http.ResponseWriter, _ *http.Request, _ receivedRequest) {
			_, _ = io.WriteString(w, "tls-origin")
		})
		origin := startTLSOrigin(t, pki.leaf, false, handler)
		compiled := compileTestConfig(t, func(cfg *config.Config) {
			cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
			cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
		})
		upgrader := newTestUpgrader(pki.roots)
		sink := newFlowSink()
		run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, newTestCA(t)))
		addr := run.Serve(t, testMAC, origin, nil)

		conn := dialTestTLS(t, addr, &tls.Config{
			ServerName: testPolicyHost,
			RootCAs:    pki.roots,
			NextProtos: []string{"http/1.1"},
		})
		request := newTestRequest(t, http.MethodGet, "https://"+testPolicyHost+"/mismatch", "", nil)
		if err := request.Write(conn); err != nil {
			t.Fatalf("写入请求失败: %v", err)
		}
		response := readHTTPResponse(t, bufio.NewReader(conn), request)
		body := readAllString(t, response.Body)
		_ = response.Body.Close()
		if body != "tls-origin" {
			t.Fatalf("响应异常: %q", body)
		}
		got := nextRequest(t, received)
		if got.host != testPolicyHost {
			t.Fatalf("源站 Host 异常: %q", got.host)
		}
		_ = conn.Close()
		run.waitIdle(t)
		if len(upgrader.callList()) != 0 || len(sink.snapshot()) != 0 {
			t.Fatalf("协议不匹配不应进入 MITM: calls=%d flows=%d", len(upgrader.callList()), len(sink.snapshot()))
		}
	})
}

func TestServer_PassthroughHTTP_CONNECT(t *testing.T) {
	echo := startTCPEcho(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	sink := newFlowSink()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, echo.Addr(), nil)

	payload := []byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	conn := dialTestProxy(t, addr)
	sendPayloadExpectEcho(t, conn, payload)
	_ = conn.Close()
	run.waitIdle(t)
	if len(sink.snapshot()) != 0 {
		t.Fatalf("CONNECT 不应记录 flow: %d", len(sink.snapshot()))
	}
}

func TestServer_HandleConn_ResolveFailureCloses(t *testing.T) {
	capturePort := unusedTCPPort(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: capturePort, Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
	})
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	opts := baseTestOptions(compiled, nil, sink, registry, newTestCA(t))
	opts.ResolveDestination = func(net.Conn) (netip.AddrPort, error) {
		return netip.AddrPort{}, errors.New("原始目的地址不可用")
	}
	run := newProxyRun(t, opts)
	addr := run.Serve(t, testMAC, netip.MustParseAddrPort("127.0.0.1:"+strconv.Itoa(capturePort)), nil)

	conn := dialTestProxy(t, addr)
	expectClosed(t, conn)
	run.waitIdle(t)
	if len(sink.snapshot()) != 0 || len(registry.Snapshot()) != 0 {
		t.Fatalf("解析失败不应产生记录: flows=%d metrics=%v", len(sink.snapshot()), registry.Snapshot())
	}
}

func TestServer_HandleConn_IPv6DestinationCloses(t *testing.T) {
	capturePort := unusedTCPPort(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: capturePort, Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
	})
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, registry, newTestCA(t)))
	addr := run.Serve(t, testMAC, netip.MustParseAddrPort("[::1]:443"), nil)

	conn := dialTestProxy(t, addr)
	expectClosed(t, conn)
	run.waitIdle(t)
	if len(sink.snapshot()) != 0 || len(registry.Snapshot()) != 0 {
		t.Fatalf("IPv6 目的地址不应产生记录: flows=%d metrics=%v", len(sink.snapshot()), registry.Snapshot())
	}
}

func TestServer_HandleConn_UndeclaredPortCloses(t *testing.T) {
	declared := unusedTCPPort(t)
	undeclared := unusedTCPPort(t)
	if undeclared == declared {
		undeclared = unusedTCPPort(t)
	}
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: declared, Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
	})
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, registry, newTestCA(t)))
	addr := run.Serve(t, testMAC, netip.MustParseAddrPort("127.0.0.1:"+strconv.Itoa(undeclared)), nil)

	conn := dialTestProxy(t, addr)
	expectClosed(t, conn)
	run.waitIdle(t)
	if len(sink.snapshot()) != 0 || len(registry.Snapshot()) != 0 {
		t.Fatalf("未声明端口不应产生记录: flows=%d metrics=%v", len(sink.snapshot()), registry.Snapshot())
	}
}

func TestServer_HandleConn_AdmissionRefusedCloses(t *testing.T) {
	capturePort := unusedTCPPort(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: capturePort, Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
	})
	sink := newFlowSink()
	registry := metrics.NewRegistry()
	opts := baseTestOptions(compiled, nil, sink, registry, newTestCA(t))
	opts.Admission = func(string) (Admission, bool) { return Admission{}, false }
	run := newProxyRun(t, opts)
	addr := run.Serve(t, testMAC, netip.MustParseAddrPort("127.0.0.1:"+strconv.Itoa(capturePort)), nil)

	conn := dialTestProxy(t, addr)
	expectClosed(t, conn)
	run.waitIdle(t)
	if len(sink.snapshot()) != 0 || len(registry.Snapshot()) != 0 {
		t.Fatalf("准入拒绝不应产生记录: flows=%d metrics=%v", len(sink.snapshot()), registry.Snapshot())
	}
}

func TestServer_Serve_ContextCancelReturns(t *testing.T) {
	capturePort := unusedTCPPort(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: capturePort, Protocol: config.ProtocolTLS}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
	})
	server, err := NewServer(baseTestOptions(compiled, nil, newFlowSink(), nil, newTestCA(t)))
	if err != nil {
		t.Fatalf("创建代理服务失败: %v", err)
	}
	listener, _ := listenTestTCP(t)
	t.Cleanup(func() { _ = listener.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(ctx, testMAC, &destListener{Listener: listener, dest: netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(capturePort))})
	}()
	select {
	case serveErr := <-done:
		if serveErr != nil {
			t.Fatalf("取消后 Serve 应返回 nil，实际: %v", serveErr)
		}
	case <-time.After(testWaitTimeout):
		_ = listener.Close()
		<-done
		t.Fatal("服务上下文已取消但 Serve 未返回")
	}
}

func TestServer_ShutdownClosesActiveConnections(t *testing.T) {
	echo := startTCPEcho(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(echo.Addr().Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
	})
	sink := newFlowSink()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, echo.Addr(), nil)

	conn := dialTestProxy(t, addr)
	sendPayloadExpectEcho(t, conn, []byte("GET / HTTP/1.1\r\nHost: "+testNonPolicyHost+"\r\n\r\n"))
	run.cancel()
	expectClosed(t, conn)
	run.waitIdle(t)
	if len(sink.snapshot()) != 0 {
		t.Fatalf("直通连接不应记录 flow: %d", len(sink.snapshot()))
	}
}
