package proxy

import (
	"crypto/tls"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

func TestServer_ConcurrentConnectionsAndFlows(t *testing.T) {
	const workers = 16
	origin := startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: int(origin.Port()), Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true, Policies: []string{testPolicyHost}}}
	})
	sink := newFlowSink()
	run := newProxyRun(t, baseTestOptions(compiled, nil, sink, nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, origin, nil)

	clients := make([]*http.Client, workers)
	for i := range clients {
		clients[i] = newProxiedHTTPClient(t, addr, nil, false)
	}
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	paths := make([]string, workers)
	for i := 0; i < workers; i++ {
		paths[i] = "/echo/" + itoaTest(i)
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			response, err := clients[index].Get("http://" + testPolicyHost + paths[index])
			if err != nil {
				errs <- err
				return
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil {
				errs <- readErr
				return
			}
			if response.StatusCode != http.StatusOK || string(body) != paths[index] {
				errs <- io.ErrUnexpectedEOF
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("并发请求失败: %v", err)
	}
	for _, client := range clients {
		client.CloseIdleConnections()
	}
	run.waitIdle(t)

	records := sink.waitFor(t, workers)
	if len(records) != workers {
		t.Fatalf("flow 数量异常: %d", len(records))
	}
	seen := make(map[string]struct{}, workers)
	for _, record := range records {
		if record.Host != testPolicyHost || record.Protocol != flow.ProtocolHTTP1 || record.Status != http.StatusOK {
			t.Fatalf("并发 flow 字段异常: %+v", record)
		}
		seen[record.Path] = struct{}{}
	}
	for _, path := range paths {
		if _, ok := seen[path]; !ok {
			t.Fatalf("缺少路径 %q 的 flow", path)
		}
	}
	total, byDevice := run.srv.ActiveConnections()
	if total != 0 || len(byDevice) != 0 {
		t.Fatalf("连接结束后计数未归零: total=%d byDevice=%v", total, byDevice)
	}
}

func TestServer_MaxConnectionsTotal(t *testing.T) {
	capturePort := unusedTCPPort(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: capturePort, Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{{MAC: testMAC, Enabled: true}}
		cfg.Proxy.SNIReadTimeout = config.Duration(time.Minute)
		cfg.Limits.MaxConnectionsTotal = 2
		cfg.Limits.MaxConnectionsPerDevice = 10
	})
	run := newProxyRun(t, baseTestOptions(compiled, nil, newFlowSink(), nil, newTestCA(t)))
	addr := run.Serve(t, testMAC, netipAddrPort("127.0.0.1", capturePort), nil)

	first := dialTestProxy(t, addr)
	second := dialTestProxy(t, addr)
	waitFor(t, testWaitTimeout, "两个活跃连接", func() bool {
		total, byDevice := run.srv.ActiveConnections()
		return total == 2 && byDevice[testMAC] == 2
	})

	third := dialTestProxy(t, addr)
	expectClosed(t, third)
	if total, _ := run.srv.ActiveConnections(); total != 2 {
		t.Fatalf("超限连接不应计入活跃数: %d", total)
	}

	_ = first.Close()
	waitFor(t, testWaitTimeout, "释放一个连接", func() bool {
		total, _ := run.srv.ActiveConnections()
		return total == 1
	})
	fourth := dialTestProxy(t, addr)
	waitFor(t, testWaitTimeout, "新连接占满上限", func() bool {
		total, _ := run.srv.ActiveConnections()
		return total == 2
	})

	_ = second.Close()
	_ = fourth.Close()
	run.waitIdle(t)
}

func TestServer_MaxConnectionsPerDevice(t *testing.T) {
	capturePort := unusedTCPPort(t)
	compiled := compileTestConfig(t, func(cfg *config.Config) {
		cfg.Proxy.CapturePorts = []config.CapturePort{{Port: capturePort, Protocol: config.ProtocolHTTP}}
		cfg.Devices = []config.Device{
			{MAC: testMAC, Slot: 0, Enabled: true},
			{MAC: testOtherMAC, Slot: 1, Enabled: true},
		}
		cfg.Proxy.SNIReadTimeout = config.Duration(time.Minute)
		cfg.Limits.MaxConnectionsTotal = 10
		cfg.Limits.MaxConnectionsPerDevice = 1
	})
	opts := baseTestOptions(compiled, nil, newFlowSink(), nil, newTestCA(t))
	opts.Admission = admissionFor(compiled, nil, testMAC, testOtherMAC)
	run := newProxyRun(t, opts)
	dest := netipAddrPort("127.0.0.1", capturePort)
	addrA := run.Serve(t, testMAC, dest, nil)
	addrB := run.Serve(t, testOtherMAC, dest, nil)

	firstA := dialTestProxy(t, addrA)
	waitFor(t, testWaitTimeout, "设备 A 的连接", func() bool {
		total, byDevice := run.srv.ActiveConnections()
		return total == 1 && byDevice[testMAC] == 1
	})
	secondA := dialTestProxy(t, addrA)
	expectClosed(t, secondA)

	firstB := dialTestProxy(t, addrB)
	waitFor(t, testWaitTimeout, "两个设备各一个连接", func() bool {
		total, byDevice := run.srv.ActiveConnections()
		return total == 2 && byDevice[testMAC] == 1 && byDevice[testOtherMAC] == 1
	})

	_ = firstA.Close()
	_ = firstB.Close()
	run.waitIdle(t)
}

func TestServer_MaxH2StreamsAdvertised(t *testing.T) {
	pki := newTestPKI(t)
	origin := startTLSOrigin(t, pki.leaf, true, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "settings-ok")
	}))
	const streamLimit = 3
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, func(cfg *config.Config) {
		cfg.Limits.MaxH2StreamsPerConn = streamLimit
	})
	authority := newTestCA(t)
	run := newProxyRun(t, baseTestOptions(compiled, newTestUpgrader(pki.roots), newFlowSink(), nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	conn := dialTestTLS(t, addr, &tls.Config{
		ServerName: testPolicyHost,
		RootCAs:    testCAPool(t, authority),
		NextProtos: []string{"h2"},
	})
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatalf("写入 h2 preface 失败: %v", err)
	}
	framer := http2.NewFramer(conn, conn)
	if err := framer.WriteSettings(); err != nil {
		t.Fatalf("写入 h2 SETTINGS 失败: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(testWaitTimeout)); err != nil {
		t.Fatalf("设置 h2 读超时失败: %v", err)
	}
	var maxStreams uint32
	found := false
	for !found {
		frame, err := framer.ReadFrame()
		if err != nil {
			t.Fatalf("读取 h2 帧失败: %v", err)
		}
		settings, ok := frame.(*http2.SettingsFrame)
		if !ok || settings.IsAck() {
			continue
		}
		_ = settings.ForeachSetting(func(setting http2.Setting) error {
			if setting.ID == http2.SettingMaxConcurrentStreams {
				maxStreams = setting.Val
				found = true
			}
			return nil
		})
	}
	if maxStreams != streamLimit {
		t.Fatalf("服务端 MaxConcurrentStreams 异常: got %d want %d", maxStreams, streamLimit)
	}
	_ = conn.Close()
	run.waitIdle(t)
}

func TestH2_MultipleStreams_PerStreamFlows(t *testing.T) {
	pki := newTestPKI(t)
	var mu sync.Mutex
	active := 0
	maxActive := 0
	allArrived := make(chan struct{})
	var arrivedOnce sync.Once
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		active++
		if active > maxActive {
			maxActive = active
		}
		if active == 3 {
			arrivedOnce.Do(func() { close(allArrived) })
		}
		mu.Unlock()
		select {
		case <-allArrived:
		case <-time.After(testWaitTimeout):
		}
		mu.Lock()
		active--
		mu.Unlock()
		_, _ = io.WriteString(w, "reply:"+r.URL.Path)
	})
	origin := startTLSOrigin(t, pki.leaf, true, handler)
	compiled := compileTLSProxyConfig(t, origin, []string{testPolicyHost}, nil)
	authority := newTestCA(t)
	upgrader := newTestUpgrader(pki.roots)
	sink := newFlowSink()
	run := newProxyRun(t, baseTestOptions(compiled, upgrader, sink, nil, authority))
	addr := run.Serve(t, testMAC, origin, nil)

	clientConn, tlsConn := newH2ProxyConn(t, addr, testPolicyHost, testCAPool(t, authority))
	requests := []struct {
		host string
		path string
	}{
		{host: testPolicyHost, path: "/a"},
		{host: testPolicyHost, path: "/b"},
		{host: testNonPolicyHost, path: "/c"},
	}
	type outcome struct {
		path string
		body string
		err  error
	}
	outcomes := make(chan outcome, len(requests))
	for _, item := range requests {
		go func(host, path string) {
			request := newTestRequest(t, http.MethodGet, "https://"+host+path, "", nil)
			response, err := clientConn.RoundTrip(request)
			if err != nil {
				outcomes <- outcome{path: path, err: err}
				return
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			outcomes <- outcome{path: path, body: string(body), err: readErr}
		}(item.host, item.path)
	}
	for range requests {
		got := <-outcomes
		if got.err != nil {
			t.Fatalf("h2 stream %s 失败: %v", got.path, got.err)
		}
		if got.body != "reply:"+got.path {
			t.Fatalf("h2 stream %s 响应异常: %q", got.path, got.body)
		}
	}
	mu.Lock()
	gotMaxActive := maxActive
	mu.Unlock()
	if gotMaxActive < len(requests) {
		t.Fatalf("h2 流未并发处理: maxActive=%d", gotMaxActive)
	}
	_ = clientConn.Close()
	_ = tlsConn.Close()
	run.waitIdle(t)

	records := sink.waitFor(t, 2)
	if len(records) != 2 {
		t.Fatalf("h2 只应记录策略流: %d", len(records))
	}
	byPath := make(map[string]flow.Flow, len(records))
	for _, record := range records {
		if record.Protocol != flow.ProtocolH2 || record.HostSource != flow.HostSourceSNI ||
			record.Host != testPolicyHost || record.Status != http.StatusOK {
			t.Fatalf("h2 flow 字段异常: %+v", record)
		}
		byPath[record.Path] = record
	}
	for _, path := range []string{"/a", "/b"} {
		record, ok := byPath[path]
		if !ok {
			t.Fatalf("缺少 %s 的 h2 flow", path)
		}
		if string(record.ResponseBodySample) != "reply:"+path {
			t.Fatalf("h2 flow 响应采样异常: %+v", record)
		}
	}
	if _, ok := byPath["/c"]; ok {
		t.Fatal("非策略 h2 流不应记录")
	}
}
