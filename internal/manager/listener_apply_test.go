package manager

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func listenerTestConfig(t *testing.T) config.Config {
	t.Helper()
	cfg := testBaseConfig(t)
	cfg.Devices = []config.Device{testDevice("设备A", "example.com")}
	return cfg
}

func requireDeviceStatus(t *testing.T, env *testEnv) Status {
	t.Helper()
	status, rpcErr, code := callRPC[Status](t, env.rpc, "status", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("status code=%d err=%+v", code, rpcErr)
	}
	return status
}

func requireTCPPort(t *testing.T, port int, wantOpen bool) {
	t.Helper()
	connection, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if wantOpen {
		if err != nil {
			t.Fatalf("端口 %d 应可连接: %v", port, err)
		}
		_ = connection.Close()
		return
	}
	if err == nil {
		_ = connection.Close()
		t.Fatalf("端口 %d 应已关闭", port)
	}
}

func TestManager_ApplyConfig_RebuildsListenersForPortBaseChange(t *testing.T) {
	env := startTestManager(t, listenerTestConfig(t))
	current, rpcErr, code := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("get_config code=%d err=%+v", code, rpcErr)
	}
	before := requireDeviceStatus(t, env)
	if len(before.Devices) != 1 {
		t.Fatalf("初始设备状态 = %+v", before.Devices)
	}
	oldProxyPort := before.Devices[0].ProxyPort
	oldDNSPort := before.Devices[0].DNSPort
	requireTCPPort(t, oldProxyPort, true)
	requireTCPPort(t, oldDNSPort, true)

	webPort := testListenPort(t, current.Config.Web.Listen)
	proxyBase, dnsBase := uniqueBasePortsAvoiding(t, current.Config.Limits.MaxDevices, webPort)
	if proxyBase == current.Config.Proxy.PortBase || dnsBase == current.Config.DNS.PortBase {
		t.Fatalf("新基址与旧基址相同: proxy=%d dns=%d", proxyBase, dnsBase)
	}
	candidate := current.Config
	candidate.Proxy.PortBase = proxyBase
	candidate.DNS.PortBase = dnsBase
	result, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
		RiskAcknowledged: true,
	})
	if rpcErr != nil || code != 200 {
		t.Fatalf("apply_config code=%d err=%+v", code, rpcErr)
	}
	if result.Revision != current.Revision+1 {
		t.Fatalf("revision = %d", result.Revision)
	}

	after := requireDeviceStatus(t, env)
	if len(after.Devices) != 1 || after.Devices[0].ProxyPort != proxyBase || after.Devices[0].DNSPort != dnsBase {
		t.Fatalf("应用后设备状态 = %+v", after.Devices)
	}
	requireTCPPort(t, oldProxyPort, false)
	requireTCPPort(t, oldDNSPort, false)
	requireTCPPort(t, proxyBase, true)
	requireTCPPort(t, dnsBase, true)
	listener := env.m.listeners[testDeviceMAC]
	if listener == nil || listener.proxyPort != proxyBase || listener.dnsPort != dnsBase {
		t.Fatalf("重建后的监听器 = %+v", listener)
	}
	spec, ok := env.nft.lastApplied()
	if !ok || len(spec.Devices) != 1 || int(spec.Devices[0].ProxyPort) != proxyBase || int(spec.Devices[0].DNSPort) != dnsBase {
		t.Fatalf("nft 未使用新端口: %+v", spec.Devices)
	}
}

func TestManager_ApplyConfig_ReusesCrossTypePortFromExistingListener(t *testing.T) {
	env := startTestManager(t, listenerTestConfig(t))
	current, rpcErr, code := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("get_config code=%d err=%+v", code, rpcErr)
	}
	before := requireDeviceStatus(t, env)
	if len(before.Devices) != 1 {
		t.Fatalf("初始设备状态 = %+v", before.Devices)
	}
	oldProxyPort := current.Config.Proxy.PortBase
	newProxyBase := current.Config.DNS.PortBase
	oldDNSPort := before.Devices[0].DNSPort
	maxDevices := current.Config.Limits.MaxDevices
	webPort := testListenPort(t, current.Config.Web.Listen)

	var newDNSBase int
	for attempt := 0; attempt < 100; attempt++ {
		candidate := freeBasePort(t, maxDevices)
		if candidate < newProxyBase+maxDevices && newProxyBase < candidate+maxDevices {
			continue
		}
		if rangesHitCapturePort(candidate, maxDevices) {
			continue
		}
		if portInRange(webPort, candidate, maxDevices) {
			continue
		}
		newDNSBase = candidate
		break
	}
	if newDNSBase == 0 {
		t.Fatal("找不到与旧 DNS 端口分离的新 DNS 端口段")
	}

	next := current.Config
	next.Proxy.PortBase = newProxyBase
	next.DNS.PortBase = newDNSBase
	result, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           next,
		RiskAcknowledged: true,
	})
	if rpcErr != nil || code != 200 || result.Revision != current.Revision+1 {
		t.Fatalf("跨类型复用端口 code=%d err=%+v result=%+v", code, rpcErr, result)
	}
	after := requireDeviceStatus(t, env)
	if len(after.Devices) != 1 || after.Devices[0].ProxyPort != oldDNSPort || after.Devices[0].DNSPort != newDNSBase {
		t.Fatalf("跨类型复用后设备状态 = %+v", after.Devices)
	}
	requireTCPPort(t, oldProxyPort, false)
	requireTCPPort(t, oldDNSPort, true)
	requireTCPPort(t, after.Devices[0].DNSPort, true)
	spec, ok := env.nft.lastApplied()
	if !ok || len(spec.Devices) != 1 ||
		int(spec.Devices[0].ProxyPort) != oldDNSPort || int(spec.Devices[0].DNSPort) != newDNSBase {
		t.Fatalf("跨类型复用后 nft = %+v", spec.Devices)
	}
}

func TestManager_ApplyConfig_ReusesSlotForReplacementDevice(t *testing.T) {
	env := startTestManager(t, listenerTestConfig(t))
	current, rpcErr, code := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("get_config code=%d err=%+v", code, rpcErr)
	}
	before := requireDeviceStatus(t, env)
	if len(before.Devices) != 1 {
		t.Fatalf("初始设备状态 = %+v", before.Devices)
	}
	oldProxyPort := before.Devices[0].ProxyPort
	oldDNSPort := before.Devices[0].DNSPort
	const replacementMAC = "02:00:00:00:00:02"
	candidate := current.Config
	candidate.Devices = []config.Device{
		{Name: "替换设备", MAC: replacementMAC, Enabled: true, Policies: []string{"example.net"}},
	}
	result, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
		RiskAcknowledged: true,
	})
	if rpcErr != nil || code != 200 {
		t.Fatalf("同事务删除并新增设备 code=%d err=%+v", code, rpcErr)
	}
	if len(result.Config.Devices) != 1 || result.Config.Devices[0].MAC != replacementMAC || result.Config.Devices[0].Slot != 0 {
		t.Fatalf("替换设备配置 = %+v", result.Config.Devices)
	}
	after := requireDeviceStatus(t, env)
	if len(after.Devices) != 1 || after.Devices[0].MAC != replacementMAC ||
		after.Devices[0].ProxyPort != oldProxyPort || after.Devices[0].DNSPort != oldDNSPort {
		t.Fatalf("替换设备状态 = %+v", after.Devices)
	}
	requireTCPPort(t, oldProxyPort, true)
	requireTCPPort(t, oldDNSPort, true)
	if _, oldStillThere := env.m.listeners[testDeviceMAC]; oldStillThere {
		t.Fatal("被替换设备的监听器仍在")
	}
	if env.m.listeners[replacementMAC] == nil {
		t.Fatal("替换设备缺少监听器")
	}
	spec, ok := env.nft.lastApplied()
	if !ok || len(spec.Devices) != 1 || spec.Devices[0].MAC.String() != replacementMAC {
		t.Fatalf("nft 未切换到替换设备: %+v", spec.Devices)
	}
}

func TestManager_ApplyConfig_RestoresClosedListenersWhenRebindFails(t *testing.T) {
	env := startTestManager(t, listenerTestConfig(t))
	current, rpcErr, code := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("get_config code=%d err=%+v", code, rpcErr)
	}
	before := requireDeviceStatus(t, env)
	if len(before.Devices) != 1 {
		t.Fatalf("初始设备状态 = %+v", before.Devices)
	}
	oldProxyPort := before.Devices[0].ProxyPort
	oldDNSPort := before.Devices[0].DNSPort
	occupiedPort := current.Config.Proxy.PortBase + 1
	occupied, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(occupiedPort)))
	if err != nil {
		t.Fatalf("占用候选端口 %d: %v", occupiedPort, err)
	}
	defer func() { _ = occupied.Close() }()

	const firstMAC = "02:00:00:00:00:02"
	const secondMAC = "02:00:00:00:00:03"
	candidate := current.Config
	candidate.Devices = []config.Device{
		{Name: "替换设备一", MAC: firstMAC, Enabled: true, Policies: []string{"example.net"}},
		{Name: "替换设备二", MAC: secondMAC, Enabled: true, Policies: []string{"example.org"}},
	}
	appliedBefore := env.nft.appliedCount()
	_, rpcErr, code = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
		RiskAcknowledged: true,
	})
	if rpcErr == nil || rpcErr.Code != CodeApplyFailed || code != 500 {
		t.Fatalf("端口被占用的应用结果 code=%d err=%+v", code, rpcErr)
	}
	if env.nft.appliedCount() != appliedBefore {
		t.Fatal("监听重建失败后仍应用了 nft")
	}
	after := requireDeviceStatus(t, env)
	if after.Revision != current.Revision || len(after.Devices) != 1 || after.Devices[0].MAC != testDeviceMAC {
		t.Fatalf("失败后仍切换了配置: %+v", after)
	}
	requireTCPPort(t, oldProxyPort, true)
	requireTCPPort(t, oldDNSPort, true)
	if _, ok := env.m.listeners[testDeviceMAC]; !ok {
		t.Fatal("回滚后旧设备监听器未恢复")
	}
	if _, ok := env.m.listeners[firstMAC]; ok {
		t.Fatal("回滚后仍保留候选设备的监听器")
	}
}
