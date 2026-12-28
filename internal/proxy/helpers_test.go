package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/http2"

	"github.com/mzzsfy/luci-capture-proxy/internal/ca"
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
)

const (
	testMAC           = "02:11:22:33:44:55"
	testOtherMAC      = "02:11:22:33:44:66"
	testPolicyHost    = "example.com"
	testSubHost       = "api.example.com"
	testOtherHost     = "other.example.com"
	testNonPolicyHost = "not-policy.test"
	testFakeIPText    = "198.18.0.10"
	testFakeDNSAnswer = "127.0.0.1"

	testWaitTimeout    = 5 * time.Second
	testDialTimeout    = 3 * time.Second
	testRequestTimeout = 15 * time.Second
	testPollInterval   = 5 * time.Millisecond
	testShortIdle      = 150 * time.Millisecond
)

var testDefaultDNSNames = []string{
	testPolicyHost,
	testSubHost,
	testOtherHost,
	testNonPolicyHost,
	"aia.test",
	"second.aia.test",
}

func testDefaultIPs() []net.IP {
	return []net.IP{net.ParseIP("127.0.0.1")}
}

func testFakeIP() netip.Addr {
	return netip.MustParseAddr(testFakeIPText)
}

func mustAddrPort(t *testing.T, text string) netip.AddrPort {
	t.Helper()
	addr, err := netip.ParseAddrPort(text)
	if err != nil {
		t.Fatalf("解析地址 %q 失败: %v", text, err)
	}
	return addr
}

func netipAddrPort(host string, port int) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(host), uint16(port))
}

func listenTestTCP(t *testing.T) (net.Listener, int) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听本地端口失败: %v", err)
	}
	return listener, listener.Addr().(*net.TCPAddr).Port
}

// unusedTCPPort 返回一个当前没有监听者的本地端口。
func unusedTCPPort(t *testing.T) int {
	t.Helper()
	listener, port := listenTestTCP(t)
	if err := listener.Close(); err != nil {
		t.Fatalf("关闭临时监听失败: %v", err)
	}
	return port
}

func compileTestConfig(t *testing.T, mutate func(*config.Config)) *config.Compiled {
	t.Helper()
	cfg := config.Default()
	cfg.CaptureEnabled = true
	if mutate != nil {
		mutate(&cfg)
	}
	relocateDevicePortRanges(t, &cfg)
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("规范化测试配置失败: %v", err)
	}
	compiled, err := config.Compile(cfg)
	if err != nil {
		t.Fatalf("编译测试配置失败: %v", err)
	}
	return compiled
}

// relocateDevicePortRanges 避开随机捕获端口落入设备端口范围，避免测试偶发校验失败。
func relocateDevicePortRanges(t *testing.T, cfg *config.Config) {
	t.Helper()
	maxDevices := cfg.Limits.MaxDevices
	if maxDevices <= 0 {
		return
	}
	capturePorts := make(map[int]struct{}, len(cfg.Proxy.CapturePorts))
	for _, capture := range cfg.Proxy.CapturePorts {
		capturePorts[capture.Port] = struct{}{}
	}
	rangeValid := func(base, excludeStart, excludeEnd int) bool {
		end := base + maxDevices - 1
		if base <= 0 || end > 65535 || (base <= 53 && 53 <= end) {
			return false
		}
		if excludeStart > 0 && base <= excludeEnd && excludeStart <= end {
			return false
		}
		for port := base; port <= end; port++ {
			if _, exists := capturePorts[port]; exists {
				return false
			}
		}
		return true
	}
	proxyBase := cfg.Proxy.PortBase
	dnsBase := cfg.DNS.PortBase
	proxyEnd := proxyBase + maxDevices - 1
	dnsEnd := dnsBase + maxDevices - 1
	if rangeValid(proxyBase, 0, 0) && rangeValid(dnsBase, 0, 0) &&
		(proxyEnd < dnsBase || dnsEnd < proxyBase) {
		return
	}
	findBase := func(excludeStart, excludeEnd int) int {
		for base := 12000; base+maxDevices-1 <= 65535; base++ {
			if rangeValid(base, excludeStart, excludeEnd) {
				return base
			}
		}
		for base := 1024; base < 12000; base++ {
			if rangeValid(base, excludeStart, excludeEnd) {
				return base
			}
		}
		return 0
	}
	proxyBase = findBase(0, 0)
	if proxyBase == 0 {
		t.Fatal("找不到可用的代理设备端口范围")
	}
	dnsBase = findBase(proxyBase, proxyBase+maxDevices-1)
	if dnsBase == 0 {
		t.Fatal("找不到可用的 DNS 设备端口范围")
	}
	cfg.Proxy.PortBase = proxyBase
	cfg.DNS.PortBase = dnsBase
}

func newTestCA(t *testing.T) *ca.Authority {
	t.Helper()
	authority, err := ca.LoadOrCreate(t.TempDir(), time.Now)
	if err != nil {
		t.Fatalf("创建测试 CA 失败: %v", err)
	}
	return authority
}

func testCAPool(t *testing.T, authority *ca.Authority) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(authority.CertificatePEM()) {
		t.Fatal("加载测试 CA 失败")
	}
	return pool
}

// testPKI 是源站使用的测试根证书与叶子证书签发器。
type testPKI struct {
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	roots    *x509.CertPool
	leaf     tls.Certificate
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成测试根私钥失败: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("签发测试根证书失败: %v", err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析测试根证书失败: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	pki := &testPKI{rootCert: root, rootKey: key, roots: pool}
	pki.leaf = pki.issue(t, testDefaultDNSNames, testDefaultIPs())
	return pki
}

func (p *testPKI) issue(t *testing.T, dnsNames []string, ips []net.IP) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成测试叶子私钥失败: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("生成测试序列号失败: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "test leaf"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.rootCert, &key.PublicKey, p.rootKey)
	if err != nil {
		t.Fatalf("签发测试叶子证书失败: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type upgradeCall struct {
	host       string
	nextProtos []string
	negotiated string
	err        error
}

// testUpgrader 使用真实 tls.Client 校验上游，并支持按主机注入失败。
type testUpgrader struct {
	roots    *x509.CertPool
	mu       sync.Mutex
	calls    []upgradeCall
	failures map[string]error
}

func newTestUpgrader(roots *x509.CertPool) *testUpgrader {
	return &testUpgrader{roots: roots, failures: make(map[string]error)}
}

func (u *testUpgrader) failHost(host string, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.failures[host] = err
}

func (u *testUpgrader) Handshake(ctx context.Context, raw net.Conn, host string, nextProtos []string, _ AIAFetch) (*tls.Conn, error) {
	u.mu.Lock()
	index := len(u.calls)
	u.calls = append(u.calls, upgradeCall{
		host:       host,
		nextProtos: append([]string(nil), nextProtos...),
	})
	failure := u.failures[host]
	u.mu.Unlock()
	if failure != nil {
		_ = raw.Close()
		u.complete(index, "", failure)
		return nil, failure
	}
	config := &tls.Config{
		ServerName: host,
		RootCAs:    u.roots,
		NextProtos: append([]string(nil), nextProtos...),
	}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		u.complete(index, "", err)
		return nil, err
	}
	u.complete(index, conn.ConnectionState().NegotiatedProtocol, nil)
	return conn, nil
}

func (u *testUpgrader) complete(index int, negotiated string, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls[index].negotiated = negotiated
	u.calls[index].err = err
}

func (u *testUpgrader) callList() []upgradeCall {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]upgradeCall, len(u.calls))
	copy(out, u.calls)
	for i := range out {
		out[i].nextProtos = append([]string(nil), out[i].nextProtos...)
	}
	return out
}

// flowSink 记录 flow 回调；可选的 store 用于验证真实 bbolt 写入路径。
type flowSink struct {
	mu      sync.Mutex
	items   []flow.Flow
	store   *flow.Store
	entered chan struct{}
	block   <-chan struct{}
}

func newFlowSink() *flowSink {
	return &flowSink{}
}

func newBlockingFlowSink() (*flowSink, chan struct{}) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	return &flowSink{entered: entered, block: release}, release
}

func (s *flowSink) Record(record flow.Flow) bool {
	if s.entered != nil {
		select {
		case s.entered <- struct{}{}:
		default:
		}
	}
	if s.block != nil {
		<-s.block
	}
	if s.store != nil && !s.store.Record(record) {
		return false
	}
	s.mu.Lock()
	s.items = append(s.items, record)
	s.mu.Unlock()
	return true
}

func (s *flowSink) snapshot() []flow.Flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]flow.Flow, len(s.items))
	copy(out, s.items)
	return out
}

func (s *flowSink) waitFor(t *testing.T, count int) []flow.Flow {
	t.Helper()
	waitFor(t, testWaitTimeout, fmt.Sprintf("等待 %d 条 flow", count), func() bool {
		return len(s.snapshot()) >= count
	})
	return s.snapshot()
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待超时: %s", what)
		}
		time.Sleep(testPollInterval)
	}
}

func metricCount(registry *metrics.Registry, name string) int64 {
	return registry.Snapshot()[name]
}

// tcpServer 是带连接跟踪与清理的真实 TCP 服务。
type tcpServer struct {
	ln         net.Listener
	acceptDone chan struct{}
	handlers   sync.WaitGroup
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
}

func startTCPServer(t *testing.T, listener net.Listener, handler func(net.Conn)) *tcpServer {
	t.Helper()
	server := &tcpServer{ln: listener, acceptDone: make(chan struct{}), conns: make(map[net.Conn]struct{})}
	go func() {
		defer close(server.acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.mu.Lock()
			server.conns[conn] = struct{}{}
			server.mu.Unlock()
			server.handlers.Add(1)
			go func() {
				defer server.handlers.Done()
				defer func() {
					server.mu.Lock()
					delete(server.conns, conn)
					server.mu.Unlock()
					_ = conn.Close()
				}()
				handler(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-server.acceptDone
		server.mu.Lock()
		for conn := range server.conns {
			_ = conn.Close()
		}
		server.mu.Unlock()
		server.handlers.Wait()
	})
	return server
}

func (s *tcpServer) Addr() netip.AddrPort {
	return netip.MustParseAddrPort(s.ln.Addr().String())
}

func startTCPEcho(t *testing.T) *tcpServer {
	t.Helper()
	listener, _ := listenTestTCP(t)
	return startTCPServer(t, listener, func(conn net.Conn) {
		_, _ = io.Copy(conn, conn)
	})
}

func startTLSServer(t *testing.T, cert tls.Certificate, nextProtos []string, handler func(net.Conn)) *tcpServer {
	t.Helper()
	listener, _ := listenTestTCP(t)
	tlsListener := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   nextProtos,
	})
	return startTCPServer(t, tlsListener, handler)
}

func startHTTPOrigin(t *testing.T, handler http.Handler) netip.AddrPort {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Start()
	t.Cleanup(server.Close)
	return mustAddrPort(t, server.Listener.Addr().String())
}

func startTLSOrigin(t *testing.T, cert tls.Certificate, enableH2 bool, handler http.Handler) netip.AddrPort {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = enableH2
	nextProtos := []string{"http/1.1"}
	if enableH2 {
		nextProtos = []string{"h2", "http/1.1"}
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: nextProtos}
	server.StartTLS()
	t.Cleanup(server.Close)
	return mustAddrPort(t, server.Listener.Addr().String())
}

// destConn 携带测试注入的原始目的地址。
type destConn struct {
	net.Conn
	dest netip.AddrPort
}

type destListener struct {
	net.Listener
	dest netip.AddrPort
}

func (l *destListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &destConn{Conn: conn, dest: l.dest}, nil
}

func testResolveDestination(conn net.Conn) (netip.AddrPort, error) {
	tracked, ok := conn.(*destConn)
	if !ok {
		return netip.AddrPort{}, errors.New("测试连接缺少原始目的地址")
	}
	return tracked.dest, nil
}

// proxyRun 启动被测 Server 并管理监听器与清理。
type proxyRun struct {
	t        *testing.T
	srv      *Server
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	listener []net.Listener
	serveWG  sync.WaitGroup
	errs     []error
}

func newProxyRun(t *testing.T, opts Options) *proxyRun {
	t.Helper()
	server, err := NewServer(opts)
	if err != nil {
		t.Fatalf("创建代理服务失败: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &proxyRun{t: t, srv: server, ctx: ctx, cancel: cancel}
	t.Cleanup(func() {
		run.cancel()
		run.mu.Lock()
		listeners := append([]net.Listener(nil), run.listener...)
		run.mu.Unlock()
		for _, listener := range listeners {
			_ = listener.Close()
		}
		run.serveWG.Wait()
		run.srv.Wait()
		run.mu.Lock()
		errs := append([]error(nil), run.errs...)
		run.mu.Unlock()
		for _, err := range errs {
			t.Errorf("Serve 返回错误: %v", err)
		}
	})
	return run
}

func (r *proxyRun) Serve(t *testing.T, mac string, dest netip.AddrPort, listener net.Listener) string {
	t.Helper()
	if listener == nil {
		var err error
		listener, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("监听代理端口失败: %v", err)
		}
	}
	wrapped := &destListener{Listener: listener, dest: dest}
	r.mu.Lock()
	r.listener = append(r.listener, wrapped)
	r.mu.Unlock()
	r.serveWG.Add(1)
	go func() {
		defer r.serveWG.Done()
		err := r.srv.Serve(r.ctx, mac, wrapped)
		if err != nil && r.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			r.mu.Lock()
			r.errs = append(r.errs, fmt.Errorf("设备 %s: %w", mac, err))
			r.mu.Unlock()
		}
	}()
	return listener.Addr().String()
}

func (r *proxyRun) waitIdle(t *testing.T) {
	t.Helper()
	waitFor(t, testWaitTimeout, "活跃连接归零", func() bool {
		total, _ := r.srv.ActiveConnections()
		return total == 0
	})
}

func dialTestProxy(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, testDialTimeout)
	if err != nil {
		t.Fatalf("连接测试代理失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func dialTestTLS(t *testing.T, addr string, config *tls.Config) *tls.Conn {
	t.Helper()
	conn := dialTestProxy(t, addr)
	tlsConn := tls.Client(conn, config)
	ctx, cancel := context.WithTimeout(context.Background(), testDialTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatalf("与测试代理进行 TLS 握手失败: %v", err)
	}
	t.Cleanup(func() { _ = tlsConn.Close() })
	return tlsConn
}

// newProxiedHTTPClient 创建把所有请求拨向测试代理的 HTTP 客户端。
func newProxiedHTTPClient(t *testing.T, proxyAddr string, tlsConfig *tls.Config, forceH2 bool) *http.Client {
	t.Helper()
	dialer := &net.Dialer{Timeout: testDialTimeout}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", proxyAddr)
		},
		TLSClientConfig:   tlsConfig,
		ForceAttemptHTTP2: forceH2,
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: testRequestTimeout}
}

func newH2ProxyConn(t *testing.T, proxyAddr, serverName string, roots *x509.CertPool) (*http2.ClientConn, *tls.Conn) {
	t.Helper()
	tlsConn := dialTestTLS(t, proxyAddr, &tls.Config{
		ServerName: serverName,
		RootCAs:    roots,
		NextProtos: []string{"h2"},
	})
	transport := &http2.Transport{}
	clientConn, err := transport.NewClientConn(tlsConn)
	if err != nil {
		t.Fatalf("创建 h2 客户端连接失败: %v", err)
	}
	t.Cleanup(func() {
		_ = clientConn.Close()
		transport.CloseIdleConnections()
	})
	return clientConn, tlsConn
}

func expectClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(testWaitTimeout)); err != nil {
		t.Fatalf("设置读超时失败: %v", err)
	}
	var buf [1]byte
	_, err := conn.Read(buf[:])
	if err == nil {
		t.Fatal("连接应当已关闭，但仍读到数据")
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatal("等待连接关闭超时")
	}
}

// admissionFor 只允许指定 MAC 通过准入。
func admissionFor(compiled *config.Compiled, upgrader TLSUpgrader, macs ...string) AdmissionFunc {
	allowed := make(map[string]struct{}, len(macs))
	for _, mac := range macs {
		allowed[mac] = struct{}{}
	}
	return func(mac string) (Admission, bool) {
		if compiled == nil {
			return Admission{}, false
		}
		if len(allowed) > 0 {
			if _, ok := allowed[mac]; !ok {
				return Admission{}, false
			}
		}
		return Admission{Config: compiled, Upgrader: upgrader}, true
	}
}

func baseTestOptions(
	compiled *config.Compiled,
	upgrader TLSUpgrader,
	sink FlowRecorder,
	registry *metrics.Registry,
	authority *ca.Authority,
) Options {
	if registry == nil {
		registry = metrics.NewRegistry()
	}
	return Options{
		Admission:          admissionFor(compiled, upgrader, testMAC),
		ResolveDestination: testResolveDestination,
		Flows:              sink,
		Metrics:            registry,
		CA:                 authority,
	}
}

// testDNSServer 是返回测试 A 记录的本地 UDP DNS 服务器。
type testDNSServer struct {
	pc      net.PacketConn
	queries atomic.Int64
	mu      sync.Mutex
	answers map[string]string
}

func startFakeDNS(t *testing.T, answers map[string]string) *testDNSServer {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听测试 DNS 失败: %v", err)
	}
	server := &testDNSServer{pc: pc, answers: make(map[string]string, len(answers))}
	for host, ip := range answers {
		server.answers[strings.ToLower(host)] = ip
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		server.queries.Add(1)
		message := new(dns.Msg)
		message.SetReply(request)
		message.Authoritative = true
		message.RecursionAvailable = true
		answered := false
		for _, question := range request.Question {
			if question.Qtype != dns.TypeA {
				continue
			}
			host := strings.ToLower(strings.TrimSuffix(question.Name, "."))
			server.mu.Lock()
			ip := server.answers[host]
			server.mu.Unlock()
			parsed := net.ParseIP(ip).To4()
			if parsed == nil {
				continue
			}
			message.Answer = append(message.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   parsed,
			})
			answered = true
		}
		if !answered {
			message.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(message)
	})
	dnsServer := &dns.Server{PacketConn: pc, Handler: handler}
	go func() {
		_ = dnsServer.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = dnsServer.Shutdown()
		_ = pc.Close()
	})
	return server
}

func (s *testDNSServer) Addr() netip.AddrPort {
	return netip.MustParseAddrPort(s.pc.LocalAddr().String())
}

func (s *testDNSServer) Count() int64 {
	return s.queries.Load()
}

func closeWrite(conn net.Conn) {
	if writer, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = writer.CloseWrite()
		return
	}
	_ = conn.Close()
}

func relayTunnel(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientReader)
		closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
	}()
	wg.Wait()
}

// connectProxy 是本地 HTTP CONNECT 模拟上游；targetFor 返回空表示拒绝。
type connectProxy struct {
	server  *tcpServer
	mu      sync.Mutex
	targets []string
}

func startConnectProxy(t *testing.T, targetFor func(authority string) string) *connectProxy {
	t.Helper()
	proxy := &connectProxy{}
	listener, _ := listenTestTCP(t)
	proxy.server = startTCPServer(t, listener, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) < 3 || parts[0] != http.MethodConnect {
			return
		}
		authority := parts[1]
		proxy.mu.Lock()
		proxy.targets = append(proxy.targets, authority)
		proxy.mu.Unlock()
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.TrimSpace(line) == "" {
				break
			}
		}
		target := ""
		if targetFor != nil {
			target = targetFor(authority)
		}
		if target == "" {
			_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		upstream, err := net.DialTimeout("tcp4", target, testDialTimeout)
		if err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstream.Close()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		relayTunnel(conn, reader, upstream)
	})
	return proxy
}

func (p *connectProxy) Addr() netip.AddrPort {
	return p.server.Addr()
}

func (p *connectProxy) Targets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

type socks5Target struct {
	atyp byte
	host string
	port int
}

// socks5Proxy 是本地 SOCKS5 模拟上游；targetFor 返回空表示拒绝。
type socks5Proxy struct {
	server  *tcpServer
	mu      sync.Mutex
	targets []socks5Target
}

func startSOCKS5Proxy(t *testing.T, targetFor func(host string, port int) string) *socks5Proxy {
	t.Helper()
	proxy := &socks5Proxy{}
	listener, _ := listenTestTCP(t)
	proxy.server = startTCPServer(t, listener, func(conn net.Conn) {
		head := make([]byte, 2)
		if _, err := io.ReadFull(conn, head); err != nil || head[0] != 0x05 {
			return
		}
		methods := make([]byte, int(head[1]))
		if _, err := io.ReadFull(conn, methods); err != nil {
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
		request := make([]byte, 4)
		if _, err := io.ReadFull(conn, request); err != nil || request[0] != 0x05 || request[1] != 0x01 {
			return
		}
		var host string
		switch request[3] {
		case 0x01:
			raw := make([]byte, 4)
			if _, err := io.ReadFull(conn, raw); err != nil {
				return
			}
			host = net.IP(raw).String()
		case 0x03:
			length := make([]byte, 1)
			if _, err := io.ReadFull(conn, length); err != nil {
				return
			}
			name := make([]byte, int(length[0]))
			if _, err := io.ReadFull(conn, name); err != nil {
				return
			}
			host = string(name)
		case 0x04:
			raw := make([]byte, 16)
			if _, err := io.ReadFull(conn, raw); err != nil {
				return
			}
			host = net.IP(raw).String()
		default:
			return
		}
		portRaw := make([]byte, 2)
		if _, err := io.ReadFull(conn, portRaw); err != nil {
			return
		}
		port := int(portRaw[0])<<8 | int(portRaw[1])
		proxy.mu.Lock()
		proxy.targets = append(proxy.targets, socks5Target{atyp: request[3], host: host, port: port})
		proxy.mu.Unlock()
		target := ""
		if targetFor != nil {
			target = targetFor(host, port)
		}
		if target == "" {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		upstream, err := net.DialTimeout("tcp4", target, testDialTimeout)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upstream.Close()
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		relayTunnel(conn, conn, upstream)
	})
	return proxy
}

func (p *socks5Proxy) Addr() netip.AddrPort {
	return p.server.Addr()
}

func (p *socks5Proxy) Targets() []socks5Target {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]socks5Target(nil), p.targets...)
}

// clientHelloParams 控制手工构造的 ClientHello。
type clientHelloParams struct {
	serverName string
	alpn       []string
	ech        bool
}

// buildClientHello 构造满足分类器解析规则的最小 TLS 1.2 ClientHello 记录。
func buildClientHello(params clientHelloParams) []byte {
	extensions := make([]byte, 0, 128)
	if params.serverName != "" {
		name := []byte(params.serverName)
		listLen := 3 + len(name)
		data := make([]byte, 0, 2+listLen)
		data = append(data, byte(listLen>>8), byte(listLen))
		data = append(data, 0x00)
		data = append(data, byte(len(name)>>8), byte(len(name)))
		data = append(data, name...)
		extensions = appendExtension(extensions, 0x0000, data)
	}
	if len(params.alpn) > 0 {
		list := make([]byte, 0, 16)
		for _, protocol := range params.alpn {
			list = append(list, byte(len(protocol)))
			list = append(list, protocol...)
		}
		data := make([]byte, 0, 2+len(list))
		data = append(data, byte(len(list)>>8), byte(len(list)))
		data = append(data, list...)
		extensions = appendExtension(extensions, 0x0010, data)
	}
	if params.ech {
		extensions = appendExtension(extensions, 0xfe0d, []byte{0x00, 0x01})
	}

	body := make([]byte, 0, 128+len(extensions))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)

	handshake := make([]byte, 0, 4+len(body))
	handshake = append(handshake, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	handshake = append(handshake, body...)

	record := make([]byte, 0, 5+len(handshake))
	record = append(record, 0x16, 0x03, 0x01, byte(len(handshake)>>8), byte(len(handshake)))
	record = append(record, handshake...)
	return record
}

func appendExtension(target []byte, kind uint16, data []byte) []byte {
	target = append(target, byte(kind>>8), byte(kind), byte(len(data)>>8), byte(len(data)))
	return append(target, data...)
}

func readHTTPResponse(t *testing.T, reader *bufio.Reader, request *http.Request) *http.Response {
	t.Helper()
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		t.Fatalf("读取 HTTP 响应失败: %v", err)
	}
	return response
}

func newTestRequest(t *testing.T, method, rawURL, host string, body io.Reader) *http.Request {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("解析请求地址失败: %v", err)
	}
	request, err := http.NewRequest(method, parsed.String(), body)
	if err != nil {
		t.Fatalf("创建请求失败: %v", err)
	}
	if host != "" {
		request.Host = host
	}
	return request
}

func readRawResponseHead(t *testing.T, reader *bufio.Reader) (int, http.Header) {
	t.Helper()
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("读取响应状态行失败: %v", err)
	}
	parts := strings.SplitN(strings.TrimSpace(line), " ", 3)
	if len(parts) < 2 {
		t.Fatalf("响应状态行非法: %q", line)
	}
	var code int
	if _, err := fmt.Sscanf(parts[1], "%d", &code); err != nil {
		t.Fatalf("解析响应状态码失败: %q", line)
	}
	header := make(http.Header)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("读取响应首部失败: %v", err)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		index := strings.Index(trimmed, ":")
		if index <= 0 {
			continue
		}
		header.Add(strings.TrimSpace(trimmed[:index]), strings.TrimSpace(trimmed[index+1:]))
	}
	return code, header
}

func writeWebSocketRequest(t *testing.T, writer io.Writer, host, path string) {
	t.Helper()
	request := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: path},
		Host:   host,
		Header: http.Header{
			"Connection":            {"Upgrade"},
			"Upgrade":               {"websocket"},
			"Sec-Websocket-Key":     {"dGhlIHNhbXBsZSBub25jZQ=="},
			"Sec-Websocket-Version": {"13"},
		},
	}
	if err := request.Write(writer); err != nil {
		t.Fatalf("写入 WebSocket 升级请求失败: %v", err)
	}
}

func startWebSocketEchoOrigin(t *testing.T, cert *tls.Certificate) netip.AddrPort {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unavailable", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			return
		}
		if err := rw.Flush(); err != nil {
			return
		}
		_, _ = io.Copy(conn, rw.Reader)
	})
	if cert == nil {
		return startHTTPOrigin(t, handler)
	}
	return startTLSOrigin(t, *cert, false, handler)
}

func startWebSocketRejectOrigin(t *testing.T) netip.AddrPort {
	t.Helper()
	return startHTTPOrigin(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Reason", "blocked")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "forbidden")
	}))
}

type receivedRequest struct {
	method  string
	path    string
	host    string
	proto   string
	headers http.Header
	trailer http.Header
	body    []byte
}

func newRequestRecorder(t *testing.T, handler func(http.ResponseWriter, *http.Request, receivedRequest)) (http.HandlerFunc, chan receivedRequest) {
	t.Helper()
	received := make(chan receivedRequest, 16)
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		request := receivedRequest{
			method:  r.Method,
			path:    r.URL.RequestURI(),
			host:    r.Host,
			proto:   r.Proto,
			headers: r.Header.Clone(),
			trailer: r.Trailer.Clone(),
			body:    body,
		}
		received <- request
		if handler != nil {
			handler(w, r, request)
		}
	}, received
}

func nextRequest(t *testing.T, received <-chan receivedRequest) receivedRequest {
	t.Helper()
	select {
	case request := <-received:
		return request
	case <-time.After(testWaitTimeout):
		t.Fatal("等待源站收到请求超时")
		return receivedRequest{}
	}
}

func readAllString(t *testing.T, reader io.Reader) string {
	t.Helper()
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("读取响应正文失败: %v", err)
	}
	return string(data)
}

func bufferString(data []byte) string {
	return bytes.NewBuffer(data).String()
}

func itoaTest(value int) string {
	return strconv.Itoa(value)
}
