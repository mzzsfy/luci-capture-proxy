package manager

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/guard"
	"github.com/mzzsfy/luci-capture-proxy/internal/guardstate"
	"github.com/mzzsfy/luci-capture-proxy/internal/heartbeat"
	"github.com/mzzsfy/luci-capture-proxy/internal/nft"
	"github.com/mzzsfy/luci-capture-proxy/internal/system"
)

func TestManager_Stop_NFTClearFailureRetainsGuardForRetry(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	env.nft.setClearError(errors.New("nft clear boom"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := env.m.Stop(ctx)
	if err == nil {
		t.Fatal("nft 清理失败时 Stop 应返回错误")
	}
	if _, statErr := os.Stat(env.m.opts.GuardStatePath); statErr != nil {
		t.Fatalf("nft 清理失败后 guard 状态被删除: %v", statErr)
	}
	for _, path := range system.RouteLocalnetPaths("br-lan") {
		if got := env.sysctl.value(path); got != "0" {
			t.Fatalf("%s 未在 Stop 中恢复: %q", path, got)
		}
	}
	env.nft.setClearError(nil)
	guardCtx, guardCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer guardCancel()
	err = guard.Run(guardCtx, guard.Options{
		HeartbeatPath: env.m.opts.HeartbeatPath,
		StatePath:     env.m.opts.GuardStatePath,
		Table:         nft.TableName,
		Nft:           env.nft,
		Sysctl:        env.sysctl,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		PollInterval:  time.Millisecond,
		StaleAfter:    time.Millisecond,
		StartupGrace:  time.Millisecond,
	})
	if err != nil {
		t.Fatalf("guard 重试清理: %v", err)
	}
	if _, statErr := os.Stat(env.m.opts.GuardStatePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("guard 重试后状态仍存在: %v", statErr)
	}
}

func TestManager_Start_BindFailureRestoresSystemState(t *testing.T) {
	maxDevices := 8
	blocked, proxyBase := occupiedBasePort(t, maxDevices)
	defer blocked.Close()
	dnsBase := distancedFreeBasePort(t, maxDevices, proxyBase)
	cfg := config.Default()
	cfg.CaptureEnabled = true
	cfg.Plugins.EmudhraGuard.DefaultEnabled = false
	cfg.Limits.MaxDevices = maxDevices
	cfg.Proxy.PortBase = proxyBase
	cfg.DNS.PortBase = dnsBase
	cfg.Web.Listen = "127.0.0.1:0"
	cfg.Web.PasswordHash = testWebPasswordHash(t)
	cfg.Devices = []config.Device{testDevice("占用端口设备", "example.com")}
	dir, err := os.MkdirTemp("", "cp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	sysctl := newFakeSysctl("br-lan")
	nftImpl := &fakeNFT{}
	opts := testOptions(t, dir, nftImpl, sysctl)
	if err := config.SaveFile(opts.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	instance, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := instance.Start(); err == nil {
		t.Fatal("端口被占用时 Start 应失败")
	}
	for _, path := range system.RouteLocalnetPaths("br-lan") {
		if got := sysctl.value(path); got != "0" {
			t.Fatalf("%s 未恢复: %q", path, got)
		}
	}
	if _, statErr := os.Stat(opts.GuardStatePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("启动失败后 guard 状态未删除: %v", statErr)
	}
	beat, beatErr := heartbeat.Read(opts.HeartbeatPath)
	if beatErr != nil || !beat.Stopped {
		t.Fatalf("启动失败后心跳 = %+v, err=%v", beat, beatErr)
	}
	if nftImpl.appliedCount() != 0 {
		t.Fatal("启动失败后不应有 nft 应用记录")
	}
	if instance.state.Load() != nil {
		t.Fatal("启动失败后状态未清空")
	}
}

func TestManager_ApplyConfig_LANChangeExtendsSysctlGuard(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	current, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	candidate := current.Config
	candidate.Network.LANInterface = "br-lan2"
	result, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	})
	if rpcErr != nil || code != 200 || result.Revision != 2 {
		t.Fatalf("切换 LAN code=%d err=%+v result=%+v", code, rpcErr, result)
	}
	for _, path := range system.RouteLocalnetPaths("br-lan2") {
		if got := env.sysctl.value(path); got != "1" {
			t.Fatalf("新 LAN %s = %q", path, got)
		}
	}
	state, err := guardstate.Read(env.m.opts.GuardStatePath)
	if err != nil {
		t.Fatalf("读取 guard 状态: %v", err)
	}
	for _, lan := range []string{"br-lan", "br-lan2"} {
		for _, path := range system.RouteLocalnetPaths(lan) {
			if _, ok := state.Sysctls[path]; !ok {
				t.Fatalf("guard 状态缺少 %s", path)
			}
		}
	}
	spec, ok := env.nft.lastApplied()
	if !ok || spec.LANInterface != "br-lan2" {
		t.Fatalf("nft LAN = %+v", spec.LANInterface)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := env.m.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	for _, lan := range []string{"br-lan", "br-lan2"} {
		for _, path := range system.RouteLocalnetPaths(lan) {
			if got := env.sysctl.value(path); got != "0" {
				t.Fatalf("停止后 %s = %q", path, got)
			}
		}
	}
}

func TestManager_Reaper_RemovesExpiredLeaseAndRules(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.DNS.FakeTTL = config.Duration(400 * time.Millisecond)
	cfg.Devices = []config.Device{testDevice("租约设备", "example.com")}
	env := startTestManager(t, cfg)
	compiled := env.m.currentCompiled()
	mapping, err := env.m.catalog.Allocate(compiled, testDeviceMAC, "example.com", "8.8.8.8:53")
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	current, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	candidate := current.Config
	candidate.Devices[0].Enabled = false
	result, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	})
	if rpcErr != nil || code != 200 || result.Revision != 2 {
		t.Fatalf("关闭捕获后 code=%d err=%+v", code, rpcErr)
	}
	withLease, found := env.m.catalog.LookupByFakeIP(testDeviceMAC, mapping.FakeIP)
	if !found || withLease.LeaseUntil == nil {
		t.Fatalf("关闭捕获后映射应进入租约: %+v", withLease)
	}
	spec, ok := env.nft.lastApplied()
	if !ok || len(spec.Devices) != 1 || spec.Devices[0].CaptureActive || !spec.Devices[0].HasLease {
		t.Fatalf("关闭捕获后的 nft = %+v", spec)
	}
	appliedBefore := env.nft.appliedCount()
	waitFor(t, 5*time.Second, func() bool {
		_, leaseExists := env.m.catalog.LookupByFakeIP(testDeviceMAC, mapping.FakeIP)
		return !leaseExists && env.nft.appliedCount() > appliedBefore
	}, "租约过期后回收规则")
	spec, ok = env.nft.lastApplied()
	if !ok || len(spec.Devices) != 1 || spec.Devices[0].HasLease {
		t.Fatalf("租约过期后的 nft = %+v", spec)
	}
	status, _, _ := callRPC[Status](t, env.rpc, "status", nil)
	if status.MappingCount != 0 || status.LeaseCount != 0 || status.NFT.LeaseDevices != 0 {
		t.Fatalf("租约清理后状态 = %+v", status)
	}
}

func TestManager_RPC_FlowsAndUpstream(t *testing.T) {
	port := startConnectProxy(t)
	cfg := testBaseConfig(t)
	cfg.Upstreams = []config.Upstream{{
		ID:     "local-proxy",
		Name:   "本地代理",
		Scheme: config.SchemeHTTP,
		Host:   "127.0.0.1",
		Port:   port,
	}}
	env := startTestManager(t, cfg)
	result, rpcErr, code := callRPC[TestUpstreamResult](t, env.rpc, "test_upstream", TestUpstreamRequest{
		UpstreamID: "local-proxy",
		TargetHost: "example.com",
		TargetPort: 80,
	})
	if rpcErr != nil || code != 200 || result.UpstreamID != "local-proxy" || result.TargetHost != "example.com" {
		t.Fatalf("test_upstream code=%d err=%+v result=%+v", code, rpcErr, result)
	}
	_, rpcErr, code = callRPC[TestUpstreamResult](t, env.rpc, "test_upstream", TestUpstreamRequest{
		UpstreamID: "missing",
		TargetHost: "example.com",
		TargetPort: 80,
	})
	if rpcErr == nil || rpcErr.Code != CodeNotFound || code != 404 {
		t.Fatalf("未知上游 code=%d err=%+v", code, rpcErr)
	}

	const flowMAC = "aa:bb:cc:dd:ee:01"
	if !env.m.flows.Record(flow.Flow{
		DeviceMAC:  flowMAC,
		Protocol:   flow.ProtocolHTTP1,
		HostSource: flow.HostSourceHost,
		Host:       "example.com",
		Method:     http.MethodGet,
		Path:       "/",
		Status:     http.StatusOK,
		Upstream:   flow.UpstreamDirect,
		StartedAt:  time.Now().Add(-time.Second),
	}) {
		t.Fatal("记录 flow 失败")
	}
	waitFor(t, 2*time.Second, func() bool {
		flows, err := env.m.flows.List(flow.Query{})
		return err == nil && len(flows) == 1
	}, "flow 异步入库")
	list, rpcErr, code := callRPC[struct {
		Flows []flow.Flow `json:"flows"`
	}](t, env.rpc, "list_flows", flow.Query{DeviceMAC: "AA:BB:CC:DD:EE:01"})
	if rpcErr != nil || code != 200 || len(list.Flows) != 1 || list.Flows[0].Host != "example.com" {
		t.Fatalf("list_flows code=%d err=%+v list=%+v", code, rpcErr, list)
	}
	list, rpcErr, code = callRPC[struct {
		Flows []flow.Flow `json:"flows"`
	}](t, env.rpc, "list_flows", flow.Query{Host: "nomatch.example"})
	if rpcErr != nil || code != 200 || len(list.Flows) != 0 {
		t.Fatalf("list_flows 条件过滤 code=%d err=%+v list=%+v", code, rpcErr, list)
	}
	_, rpcErr, code = callRPC[struct {
		Flows []flow.Flow `json:"flows"`
	}](t, env.rpc, "list_flows", flow.Query{Limit: maxFlowListLimit + 1})
	if rpcErr == nil || rpcErr.Code != CodeBadRequest || code != 400 {
		t.Fatalf("list_flows 超限 code=%d err=%+v", code, rpcErr)
	}
	cleared, rpcErr, code := callRPC[struct {
		Cleared bool `json:"cleared"`
	}](t, env.rpc, "clear_flows", nil)
	if rpcErr != nil || code != 200 || !cleared.Cleared {
		t.Fatalf("clear_flows code=%d err=%+v", code, rpcErr)
	}
	waitFor(t, 2*time.Second, func() bool {
		flows, err := env.m.flows.List(flow.Query{})
		return err == nil && len(flows) == 0
	}, "flow 清空")

	_, rpcErr, code = callRPC[struct {
		Clients []Client `json:"clients"`
	}](t, env.rpc, "list_clients", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("list_clients code=%d err=%+v", code, rpcErr)
	}
}

func occupiedBasePort(t *testing.T, maxDevices int) (net.Listener, int) {
	t.Helper()
	for attempt := 0; attempt < 100; attempt++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := listener.Addr().(*net.TCPAddr).Port
		if port+maxDevices <= 65536 && !rangesHitCapturePort(port, maxDevices) {
			return listener, port
		}
		_ = listener.Close()
	}
	t.Fatal("找不到可占用端口")
	return nil, 0
}

func distancedFreeBasePort(t *testing.T, maxDevices, other int) int {
	t.Helper()
	for attempt := 0; attempt < 200; attempt++ {
		port := freeBasePort(t, maxDevices)
		difference := port - other
		if difference < 0 {
			difference = -difference
		}
		if difference >= maxDevices && !rangesHitCapturePort(port, maxDevices) {
			return port
		}
	}
	t.Fatal("找不到与占用端口分离的基址")
	return 0
}

func startConnectProxy(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, buffered, err := hijacker.Hijack()
		if err != nil {
			return
		}
		_, _ = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buffered.Flush()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, buffered)
		_ = conn.Close()
	})}
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
	})
	return listener.Addr().(*net.TCPAddr).Port
}
