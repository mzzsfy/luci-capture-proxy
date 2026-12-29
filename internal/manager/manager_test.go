package manager

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/heartbeat"
	"github.com/mzzsfy/luci-capture-proxy/internal/nft"
	"github.com/mzzsfy/luci-capture-proxy/internal/rpcclient"
	"github.com/mzzsfy/luci-capture-proxy/internal/system"
	"golang.org/x/crypto/bcrypt"
)

const (
	testDeviceMAC       = "02:00:00:00:00:01"
	testProxyReadPrefix = "test-manager"
	testWebPassword     = "test-web-password"
	// 大样本分页与详情在 race 或慢速容器中响应较慢。
	testRPCTimeout = 60 * time.Second
)

type fakeNFT struct {
	mu          sync.Mutex
	applied     []nft.Spec
	clears      []string
	applyErr    error
	clearErr    error
	quic        uint64
	applyCalled int
}

func (f *fakeNFT) Apply(_ context.Context, spec nft.Spec, _ nft.ApplyOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalled++
	if f.applyErr != nil {
		return f.applyErr
	}
	f.applied = append(f.applied, cloneNFTSpec(spec))
	return nil
}

func (f *fakeNFT) Clear(_ context.Context, table string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clears = append(f.clears, table)
	return f.clearErr
}

func (f *fakeNFT) QuicRejected(context.Context, string) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.quic, nil
}

func (f *fakeNFT) setApplyError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyErr = err
}

func (f *fakeNFT) setClearError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clearErr = err
}

func (f *fakeNFT) appliedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.applied)
}

func (f *fakeNFT) lastApplied() (nft.Spec, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.applied) == 0 {
		return nft.Spec{}, false
	}
	return cloneNFTSpec(f.applied[len(f.applied)-1]), true
}

func (f *fakeNFT) clearCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.clears)
}

func cloneNFTSpec(spec nft.Spec) nft.Spec {
	out := spec
	out.ExcludePrefixes = append([]netip.Prefix(nil), spec.ExcludePrefixes...)
	out.CapturePorts = append([]uint16(nil), spec.CapturePorts...)
	out.Devices = append([]nft.Device(nil), spec.Devices...)
	return out
}

type fakeSysctl struct {
	mu      sync.Mutex
	values  map[string]string
	writes  []string
	failFor string
}

type fakeInterfaces struct {
	mu        sync.Mutex
	snapshots []InterfaceSnapshot
	err       error
}

func newFakeInterfaces(snapshots ...InterfaceSnapshot) *fakeInterfaces {
	fake := &fakeInterfaces{}
	fake.set(snapshots...)
	return fake
}

func (f *fakeInterfaces) set(snapshots ...InterfaceSnapshot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := make([]InterfaceSnapshot, len(snapshots))
	for index, snapshot := range snapshots {
		copied[index] = InterfaceSnapshot{
			Name:     snapshot.Name,
			Prefixes: append([]netip.Prefix(nil), snapshot.Prefixes...),
		}
	}
	f.snapshots = copied
}

func (f *fakeInterfaces) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeInterfaces) Interfaces() ([]InterfaceSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	out := make([]InterfaceSnapshot, len(f.snapshots))
	for index, snapshot := range f.snapshots {
		out[index] = InterfaceSnapshot{
			Name:     snapshot.Name,
			Prefixes: append([]netip.Prefix(nil), snapshot.Prefixes...),
		}
	}
	return out, nil
}

func defaultTestInterfaces() *fakeInterfaces {
	return newFakeInterfaces(
		InterfaceSnapshot{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		InterfaceSnapshot{Name: "br-lan", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}},
		InterfaceSnapshot{Name: "br-lan2", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.2.1/24")}},
	)
}

func (f *fakeSysctl) Read(path string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	value, ok := f.values[path]
	if !ok {
		return "", os.ErrNotExist
	}
	return value, nil
}

func (f *fakeSysctl) Write(path, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, path+"="+value)
	if path == f.failFor {
		return errors.New("sysctl 写入失败")
	}
	f.values[path] = value
	return nil
}

func (f *fakeSysctl) value(path string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.values[path]
}

type stubResolver struct {
	dest netip.AddrPort
}

func (s stubResolver) UDPControlMessage([]byte) (netip.AddrPort, error) {
	return s.dest, nil
}

func (s stubResolver) TCPSocket(net.Conn) (netip.AddrPort, error) {
	return s.dest, nil
}

type testEnv struct {
	m          *Manager
	nft        *fakeNFT
	sysctl     *fakeSysctl
	interfaces *fakeInterfaces
	rpc        *rpcclient.Client
	dir        string
}

func newFakeSysctl(lans ...string) *fakeSysctl {
	values := make(map[string]string)
	for _, lan := range lans {
		for _, path := range system.RouteLocalnetPaths(lan) {
			if _, ok := values[path]; !ok {
				values[path] = "0"
			}
		}
	}
	return &fakeSysctl{values: values}
}

func freeBasePort(t *testing.T, maxDevices int) int {
	t.Helper()
	for attempt := 0; attempt < 200; attempt++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := listener.Addr().(*net.TCPAddr).Port
		_ = listener.Close()
		if portBlockAvailable(port, maxDevices) {
			return port
		}
	}
	t.Fatalf("找不到可用端口基址")
	return 0
}

func uniqueBasePorts(t *testing.T, maxDevices int) (int, int) {
	t.Helper()
	for attempt := 0; attempt < 200; attempt++ {
		proxyListener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		proxyBase := proxyListener.Addr().(*net.TCPAddr).Port
		_ = proxyListener.Close()
		dnsBase := proxyBase + maxDevices
		if rangesHitCapturePort(proxyBase, maxDevices) || rangesHitCapturePort(dnsBase, maxDevices) {
			continue
		}
		if !portBlockAvailable(proxyBase, maxDevices) || !portBlockAvailable(dnsBase, maxDevices) {
			continue
		}
		return proxyBase, dnsBase
	}
	t.Fatalf("找不到两段不重叠端口")
	return 0, 0
}

func portBlockAvailable(base, size int) bool {
	if base < 1024 || size <= 0 || base+size > 65536 {
		return false
	}
	for port := base; port < base+size; port++ {
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		listener, err := net.Listen("tcp4", address)
		if err != nil {
			return false
		}
		_ = listener.Close()
		udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			return false
		}
		_ = udpConn.Close()
	}
	return true
}

func rangesHitCapturePort(base, size int) bool {
	for _, port := range []int{80, 443} {
		if port >= base && port < base+size {
			return true
		}
	}
	return base <= 53 && 53 < base+size
}

func testBaseConfig(t *testing.T) config.Config {
	t.Helper()
	const maxDevices = 8
	proxyBase, dnsBase := uniqueBasePorts(t, maxDevices)
	webPort := freeTestPortOutside(t, testPortRange{base: proxyBase, size: maxDevices}, testPortRange{base: dnsBase, size: maxDevices})
	cfg := config.Default()
	cfg.CaptureEnabled = true
	cfg.Plugins.EmudhraGuard.DefaultEnabled = false
	cfg.Limits.MaxDevices = maxDevices
	cfg.Proxy.PortBase = proxyBase
	cfg.DNS.PortBase = dnsBase
	cfg.Web.Listen = net.JoinHostPort("127.0.0.1", strconv.Itoa(webPort))
	cfg.Web.PasswordHash = testWebPasswordHash(t)
	return cfg
}

type testPortRange struct {
	base int
	size int
}

func freeTestPortOutside(t *testing.T, ranges ...testPortRange) int {
	t.Helper()
	for attempt := 0; attempt < 200; attempt++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := listener.Addr().(*net.TCPAddr).Port
		_ = listener.Close()
		excluded := false
		for _, r := range ranges {
			if portInRange(port, r.base, r.size) {
				excluded = true
				break
			}
		}
		if !excluded {
			return port
		}
	}
	t.Fatal("找不到不与设备端口段冲突的测试端口")
	return 0
}

func portInRange(port, base, size int) bool {
	return port >= base && port < base+size
}

func uniqueBasePortsAvoiding(t *testing.T, maxDevices int, avoidPorts ...int) (int, int) {
	t.Helper()
	for attempt := 0; attempt < 200; attempt++ {
		proxyBase, dnsBase := uniqueBasePorts(t, maxDevices)
		conflict := false
		for _, port := range avoidPorts {
			if portInRange(port, proxyBase, maxDevices) || portInRange(port, dnsBase, maxDevices) {
				conflict = true
				break
			}
		}
		if !conflict {
			return proxyBase, dnsBase
		}
	}
	t.Fatal("找不到避开 Web 端口的设备端口段")
	return 0, 0
}

func testListenPort(t *testing.T, address string) int {
	t.Helper()
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatalf("解析监听地址 %q: %v", address, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("解析监听端口 %q: %v", portText, err)
	}
	return port
}

var computeTestWebPasswordHash = sync.OnceValues(func() (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(testWebPassword), bcrypt.MinCost)
	return string(hash), err
})

func testWebPasswordHash(t *testing.T) string {
	t.Helper()
	hash, err := computeTestWebPasswordHash()
	if err != nil {
		t.Fatalf("生成测试 Web 密码哈希: %v", err)
	}
	return hash
}

func testDevice(name string, policies ...string) config.Device {
	return config.Device{
		Name:     name,
		MAC:      testDeviceMAC,
		Slot:     0,
		Enabled:  true,
		Policies: policies,
	}
}

func pluginDataDir(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("..", "..", "root", "usr", "share", "capture-proxy", "plugins"))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func startTestManager(t *testing.T, cfg config.Config) *testEnv {
	t.Helper()
	env, err := startTestManagerErr(t, cfg, newFakeSysctl("br-lan", "br-lan2"))
	if err != nil {
		t.Fatalf("启动 manager: %v", err)
	}
	return env
}

func startTestManagerErr(t *testing.T, cfg config.Config, sysctl *fakeSysctl) (*testEnv, error) {
	t.Helper()
	return startTestManagerErrWithInterfaces(t, cfg, sysctl, defaultTestInterfaces())
}

func startTestManagerWithInterfaces(t *testing.T, cfg config.Config, interfaces *fakeInterfaces) *testEnv {
	t.Helper()
	env, err := startTestManagerErrWithInterfaces(t, cfg, newFakeSysctl("br-lan", "br-lan2"), interfaces)
	if err != nil {
		t.Fatalf("启动 manager: %v", err)
	}
	return env
}

func startTestManagerErrWithInterfaces(t *testing.T, cfg config.Config, sysctl *fakeSysctl, interfaces *fakeInterfaces) (*testEnv, error) {
	t.Helper()
	dir, err := os.MkdirTemp("", "cp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	env := &testEnv{dir: dir, nft: &fakeNFT{quic: 7}, sysctl: sysctl, interfaces: interfaces}
	opts := testOptionsWithInterfaces(t, dir, env.nft, sysctl, interfaces)
	if err := config.SaveFile(opts.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	instance, err := New(opts)
	if err != nil {
		return env, err
	}
	env.m = instance
	if err := instance.Start(); err != nil {
		return env, err
	}
	env.rpc = &rpcclient.Client{SocketPath: opts.SocketPath, Timeout: testRPCTimeout}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = instance.Stop(ctx)
	})
	return env, nil
}

func testOptions(t *testing.T, dir string, nftImpl NFT, sysctl *fakeSysctl) Options {
	t.Helper()
	return testOptionsWithInterfaces(t, dir, nftImpl, sysctl, defaultTestInterfaces())
}

func testOptionsWithInterfaces(t *testing.T, dir string, nftImpl NFT, sysctl *fakeSysctl, interfaces InterfaceProvider) Options {
	t.Helper()
	return Options{
		ConfigPath:     filepath.Join(dir, "config.json"),
		StatePath:      filepath.Join(dir, "fake-mappings.json"),
		CADir:          filepath.Join(dir, "ca"),
		FlowsPath:      filepath.Join(dir, "flows.db"),
		PluginDataDir:  pluginDataDir(t),
		SocketPath:     filepath.Join(dir, "manager.sock"),
		HeartbeatPath:  filepath.Join(dir, "heartbeat.json"),
		GuardStatePath: filepath.Join(dir, "guard-state.json"),
		Version:        "test",
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Nft:            nftImpl,
		Sysctl:         sysctl,
		Interfaces:     interfaces,
		Resolver:       stubResolver{dest: netip.MustParseAddrPort("127.0.0.1:1")},
		HeartbeatEvery: 50 * time.Millisecond,
		ReaperEvery:    20 * time.Millisecond,
	}
}

func callRPC[T any](t *testing.T, client *rpcclient.Client, method string, params any) (T, *rpcErrorBody, int) {
	t.Helper()
	var raw json.RawMessage
	if params != nil {
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatalf("编码 RPC 参数: %v", err)
		}
		raw = encoded
	}
	body, status, err := client.Call(context.Background(), method, raw)
	if err != nil {
		t.Fatalf("调用 RPC %s: %v", method, err)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcErrorBody   `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("解析 RPC %s 响应 %q: %v", method, body, err)
	}
	var zero T
	if envelope.Error != nil {
		return zero, envelope.Error, status
	}
	var result T
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		t.Fatalf("解析 RPC %s result %s: %v", method, envelope.Result, err)
	}
	return result, nil, status
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", message)
}

func TestManager_StartStopAndRPCStatus(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	opts := env.m.opts
	allPaths := system.RouteLocalnetPaths("br-lan")
	for _, path := range allPaths {
		if got := env.sysctl.value(path); got != system.RouteLocalnetEnabled() {
			t.Fatalf("%s 启动值 = %q", path, got)
		}
	}
	beat, err := heartbeat.Read(opts.HeartbeatPath)
	if err != nil || beat.Stopped || beat.PID != os.Getpid() {
		t.Fatalf("启动心跳 = %+v, err=%v", beat, err)
	}
	if _, err := os.Stat(opts.GuardStatePath); err != nil {
		t.Fatalf("guard 状态未写入: %v", err)
	}
	status, rpcErr, code := callRPC[Status](t, env.rpc, "status", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("status 响应 code=%d err=%+v", code, rpcErr)
	}
	if status.Version != "test" || status.Revision != 1 || !status.NFT.Applied {
		t.Fatalf("status = %+v", status)
	}
	if status.CA.FingerprintSHA256 == "" {
		t.Fatal("status 缺少 CA 指纹")
	}
	if status.NFT.QuicRejected != 7 {
		t.Fatalf("quic_rejected = %d", status.NFT.QuicRejected)
	}
	configResult, rpcErr, code := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil || code != 200 || configResult.Revision != 1 || configResult.Config.SchemaVersion != config.DefaultSchemaVersion {
		t.Fatalf("get_config code=%d err=%+v result=%+v", code, rpcErr, configResult)
	}
	caResult, rpcErr, code := callRPC[caCertResult](t, env.rpc, "ca_cert", nil)
	if rpcErr != nil || code != 200 || caResult.FingerprintSHA256 == "" || len(caResult.PEM) == 0 {
		t.Fatalf("ca_cert code=%d err=%+v result=%+v", code, rpcErr, caResult)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := env.m.Stop(ctx); err != nil {
		t.Fatalf("停止 manager: %v", err)
	}
	for _, path := range allPaths {
		if got := env.sysctl.value(path); got != "0" {
			t.Fatalf("%s 停止后值 = %q", path, got)
		}
	}
	if _, err := os.Stat(opts.GuardStatePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("guard 状态未删除: %v", err)
	}
	beat, err = heartbeat.Read(opts.HeartbeatPath)
	if err != nil || !beat.Stopped {
		t.Fatalf("停止心跳 = %+v, err=%v", beat, err)
	}
	if _, err := os.Stat(opts.SocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("套接字未删除: %v", err)
	}
	if env.nft.clearCount() == 0 {
		t.Fatal("停止未清理 nft")
	}
	if env.m.state.Load() != nil {
		t.Fatal("停止后状态未清空")
	}
}
