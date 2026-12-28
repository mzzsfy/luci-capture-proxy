package manager

import (
	"errors"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func assertExcludePrefixes(t *testing.T, got []netip.Prefix, want ...string) {
	t.Helper()
	expected := make([]netip.Prefix, 0, len(want))
	for _, raw := range want {
		expected = append(expected, netip.MustParsePrefix(raw))
	}
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("有效排除前缀 = %v, 期望 %v", got, expected)
	}
}

func TestBuildExcludePrefixes_MergesDedupesAndNormalizes(t *testing.T) {
	// Given LAN 接口地址、其他本机接口地址、IPv6 地址、显式排除 CIDR
	cfg := config.Config{Network: config.Network{
		LANInterface: "br-lan",
		ExcludeCIDRs: []string{"10.1.2.3/8", "192.168.1.0/24"},
	}}
	interfaces := []InterfaceSnapshot{
		{Name: "lo", Prefixes: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/8"),
			netip.MustParsePrefix("::1/128"),
		}},
		{Name: "br-lan", Prefixes: []netip.Prefix{
			netip.MustParsePrefix("192.168.1.1/24"),
			netip.MustParsePrefix("fd00::1/64"),
		}},
		{Name: "wan0", Prefixes: []netip.Prefix{
			netip.MustParsePrefix("203.0.113.10/24"),
		}},
	}
	// When 推导有效排除前缀
	// Then LAN 子网覆盖整段、其他本机地址仅 /32、显式 CIDR 规范化并去重、IPv6 被忽略
	got, err := buildExcludePrefixes(cfg, interfaces)
	if err != nil {
		t.Fatalf("buildExcludePrefixes() 错误 = %v", err)
	}
	assertExcludePrefixes(t, got,
		"10.0.0.0/8",
		"127.0.0.1/32",
		"192.168.1.0/24",
		"192.168.1.1/32",
		"203.0.113.10/32",
	)
}

func TestBuildExcludePrefixes_RejectsMissingLANIPv4(t *testing.T) {
	cases := []struct {
		name       string
		interfaces []InterfaceSnapshot
	}{
		{
			name: "LAN 接口不存在",
			interfaces: []InterfaceSnapshot{
				{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
			},
		},
		{
			name: "LAN 接口没有 IPv4",
			interfaces: []InterfaceSnapshot{
				{Name: "br-lan", Prefixes: []netip.Prefix{netip.MustParsePrefix("fd00::1/64")}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Given 无法从 LAN 接口得到 IPv4 子网
			cfg := config.Config{Network: config.Network{LANInterface: "br-lan"}}
			// When 推导有效排除前缀
			// Then 返回错误而不是缺少 LAN 排除继续运行
			if _, err := buildExcludePrefixes(cfg, tc.interfaces); err == nil {
				t.Fatal("buildExcludePrefixes() 期望错误，实际为 nil")
			}
		})
	}
}

func TestManager_Start_EffectiveExclusionsCoverLANLocalAndExplicit(t *testing.T) {
	// Given LAN 接口网段、其他本机地址、显式排除 CIDR 与捕获设备
	cfg := testBaseConfig(t)
	cfg.Devices = []config.Device{testDevice("测试设备", "example.com")}
	cfg.Network.ExcludeCIDRs = []string{"10.1.2.3/8", "192.168.1.0/24"}
	interfaces := newFakeInterfaces(
		InterfaceSnapshot{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		InterfaceSnapshot{Name: "br-lan", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}},
		InterfaceSnapshot{Name: "wan0", Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.10/24")}},
	)
	env := startTestManagerWithInterfaces(t, cfg, interfaces)

	// When 启动完成
	// Then nft 使用推导出的有效排除列表：LAN 子网、本机 /32、显式 CIDR，规范化并去重
	spec, ok := env.nft.lastApplied()
	if !ok {
		t.Fatal("启动后未应用 nft")
	}
	assertExcludePrefixes(t, spec.ExcludePrefixes,
		"10.0.0.0/8",
		"127.0.0.1/32",
		"192.168.1.0/24",
		"192.168.1.1/32",
		"203.0.113.10/32",
	)
	state := env.m.state.Load()
	if state == nil {
		t.Fatal("启动后缺少运行状态")
	}
	if !reflect.DeepEqual(state.excludes, spec.ExcludePrefixes) {
		t.Fatalf("diagnose 与 nft 的有效排除不一致: state=%v spec=%v", state.excludes, spec.ExcludePrefixes)
	}

	// Then 命中排除的目标在捕获端口上不被捕获，未被排除的目标照常进入 MITM
	diagnoseCases := []struct {
		name     string
		dest     string
		wantPath string
	}{
		{name: "LAN 子网目标", dest: "192.168.1.50", wantPath: PathNotCaptured},
		{name: "路由器本机地址", dest: "192.168.1.1", wantPath: PathNotCaptured},
		{name: "显式排除目标", dest: "10.1.2.3", wantPath: PathNotCaptured},
		{name: "其他本机地址", dest: "203.0.113.10", wantPath: PathNotCaptured},
		{name: "同网段非本机地址", dest: "203.0.113.11", wantPath: PathMITMTLS},
		{name: "公网目标", dest: "93.184.216.34", wantPath: PathMITMTLS},
	}
	for _, tc := range diagnoseCases {
		t.Run(tc.name, func(t *testing.T) {
			result, rpcErr, code := callRPC[DiagnoseResult](t, env.rpc, "diagnose", DiagnoseRequest{
				DeviceMAC:     testDeviceMAC,
				DestinationIP: tc.dest,
				Port:          443,
				SNI:           "example.com",
			})
			if rpcErr != nil || code != 200 {
				t.Fatalf("diagnose code=%d err=%+v", code, rpcErr)
			}
			if result.Path != tc.wantPath {
				t.Fatalf("diagnose 路径 = %q, 期望 %q, reason=%q", result.Path, tc.wantPath, result.Reason)
			}
			if tc.wantPath == PathNotCaptured && !strings.Contains(result.Reason, "排除") {
				t.Fatalf("diagnose 排除原因缺失: %q", result.Reason)
			}
		})
	}

	// Then DNS 查询不受排除限制，目标落在任排除前缀内仍进入设备 DNS
	for _, dest := range []string{"192.168.1.50", "192.168.1.1", "10.1.2.3", "127.0.0.1", "203.0.113.10"} {
		t.Run("DNS 目标 "+dest, func(t *testing.T) {
			result, rpcErr, code := callRPC[DiagnoseResult](t, env.rpc, "diagnose", DiagnoseRequest{
				DeviceMAC:     testDeviceMAC,
				DestinationIP: dest,
				Port:          53,
			})
			if rpcErr != nil || code != 200 {
				t.Fatalf("diagnose DNS code=%d err=%+v", code, rpcErr)
			}
			if result.Path != PathDNS {
				t.Fatalf("DNS 目标 %s 路径 = %q, 期望 %q", dest, result.Path, PathDNS)
			}
		})
	}
}

func TestManager_ApplyConfig_LANSwitchReDerivesExclusions(t *testing.T) {
	// Given 初始 LAN 为 br-lan，且本机另有 br-lan2 地址与其他接口
	cfg := testBaseConfig(t)
	cfg.Devices = []config.Device{testDevice("测试设备", "example.com")}
	interfaces := newFakeInterfaces(
		InterfaceSnapshot{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		InterfaceSnapshot{Name: "br-lan", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}},
		InterfaceSnapshot{Name: "br-lan2", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.2.1/24")}},
	)
	env := startTestManagerWithInterfaces(t, cfg, interfaces)
	initial, ok := env.nft.lastApplied()
	if !ok {
		t.Fatal("启动后未应用 nft")
	}
	assertExcludePrefixes(t, initial.ExcludePrefixes,
		"127.0.0.1/32",
		"192.168.1.0/24",
		"192.168.1.1/32",
		"192.168.2.1/32",
	)
	current, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	candidate := current.Config
	candidate.Network.LANInterface = "br-lan2"
	// 接口地址也随时间变化，ApplyConfig 必须重新读取并推导
	interfaces.set(
		InterfaceSnapshot{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		InterfaceSnapshot{Name: "br-lan", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}},
		InterfaceSnapshot{Name: "br-lan2", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.2.20/24")}},
		InterfaceSnapshot{Name: "wan0", Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.10/24")}},
	)

	// When 切换 LAN 接口并应用配置
	result, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	})
	if rpcErr != nil || code != 200 || result.Revision != current.Revision+1 {
		t.Fatalf("切换 LAN code=%d err=%+v result=%+v", code, rpcErr, result)
	}

	// Then 新 LAN 子网成为排除前缀，旧 LAN 只保留本机地址 /32，新接口地址被重新读取
	spec, ok := env.nft.lastApplied()
	if !ok || spec.LANInterface != "br-lan2" {
		t.Fatalf("切换后 nft = %+v", spec)
	}
	assertExcludePrefixes(t, spec.ExcludePrefixes,
		"127.0.0.1/32",
		"192.168.1.1/32",
		"192.168.2.0/24",
		"192.168.2.20/32",
		"203.0.113.10/32",
	)
	state := env.m.state.Load()
	if state == nil {
		t.Fatal("切换后缺少运行状态")
	}
	if !reflect.DeepEqual(state.excludes, spec.ExcludePrefixes) {
		t.Fatalf("切换后 diagnose 与 nft 的有效排除不一致: state=%v spec=%v", state.excludes, spec.ExcludePrefixes)
	}

	// Then 新 LAN 子网目标不被捕获，旧 LAN 非本机地址恢复捕获
	switchCases := []struct {
		dest     string
		wantPath string
	}{
		{dest: "192.168.2.50", wantPath: PathNotCaptured},
		{dest: "192.168.1.1", wantPath: PathNotCaptured},
		{dest: "192.168.1.50", wantPath: PathMITMTLS},
		{dest: "203.0.113.10", wantPath: PathNotCaptured},
	}
	for _, tc := range switchCases {
		diagnosed, rpcErr, code := callRPC[DiagnoseResult](t, env.rpc, "diagnose", DiagnoseRequest{
			DeviceMAC:     testDeviceMAC,
			DestinationIP: tc.dest,
			Port:          443,
			SNI:           "example.com",
		})
		if rpcErr != nil || code != 200 {
			t.Fatalf("diagnose %s code=%d err=%+v", tc.dest, code, rpcErr)
		}
		if diagnosed.Path != tc.wantPath {
			t.Fatalf("diagnose %s 路径 = %q, 期望 %q, reason=%q", tc.dest, diagnosed.Path, tc.wantPath, diagnosed.Reason)
		}
	}
}

func TestManager_InterfaceReadFailure_FailsClosed(t *testing.T) {
	t.Run("Start", func(t *testing.T) {
		// Given 读取本机接口信息失败
		cfg := testBaseConfig(t)
		interfaces := defaultTestInterfaces()
		interfaces.setErr(errors.New("接口读取失败"))
		// When 启动 manager
		env, err := startTestManagerErrWithInterfaces(t, cfg, newFakeSysctl("br-lan", "br-lan2"), interfaces)
		// Then 启动失败并报告错误，不应用 nft，不留下运行状态或 guard 状态
		if err == nil || !strings.Contains(err.Error(), "接口读取失败") {
			t.Fatalf("Start() 错误 = %v, 期望包含接口读取失败", err)
		}
		if env.nft.appliedCount() != 0 {
			t.Fatal("接口读取失败后仍应用了 nft")
		}
		if env.m.state.Load() != nil {
			t.Fatal("接口读取失败后仍留下运行状态")
		}
		if _, statErr := os.Stat(env.m.opts.GuardStatePath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("接口读取失败后 guard 状态仍存在: %v", statErr)
		}
	})

	t.Run("ApplyConfig", func(t *testing.T) {
		// Given 运行中的 manager 与读取本机接口信息失败
		cfg := testBaseConfig(t)
		cfg.Devices = []config.Device{testDevice("测试设备", "example.com")}
		env := startTestManager(t, cfg)
		current, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
		if rpcErr != nil {
			t.Fatalf("get_config: %+v", rpcErr)
		}
		appliedBefore := env.nft.appliedCount()
		env.interfaces.setErr(errors.New("接口读取失败"))
		candidate := current.Config
		candidate.Network.LANInterface = "br-lan2"
		// When 应用候选配置
		_, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
			ExpectedRevision: current.Revision,
			Config:           candidate,
		})
		// Then 返回应用失败并报告错误，旧配置、旧排除与 nft 保持不变
		if rpcErr == nil || rpcErr.Code != CodeApplyFailed || code != 500 {
			t.Fatalf("接口读取失败 code=%d err=%+v", code, rpcErr)
		}
		if !strings.Contains(rpcErr.Message, "接口读取失败") {
			t.Fatalf("错误信息缺少接口读取失败: %+v", rpcErr)
		}
		if env.nft.appliedCount() != appliedBefore {
			t.Fatal("接口读取失败后仍应用了 nft")
		}
		status, _, _ := callRPC[Status](t, env.rpc, "status", nil)
		if status.Revision != current.Revision || status.LastApply.RolledBack {
			t.Fatalf("接口读取失败后状态 = revision:%d lastApply:%+v", status.Revision, status.LastApply)
		}
		fileConfig, err := config.LoadFile(env.m.opts.ConfigPath)
		if err != nil {
			t.Fatalf("读取配置: %v", err)
		}
		if fileConfig.Revision != current.Revision || fileConfig.Network.LANInterface != "br-lan" {
			t.Fatalf("接口读取失败后配置文件被修改: %+v", fileConfig.Network)
		}
		diagnosed, diagnoseErr, diagnoseCode := callRPC[DiagnoseResult](t, env.rpc, "diagnose", DiagnoseRequest{
			DeviceMAC:     testDeviceMAC,
			DestinationIP: "192.168.1.50",
			Port:          443,
			SNI:           "example.com",
		})
		if diagnoseErr != nil || diagnoseCode != 200 || diagnosed.Path != PathNotCaptured {
			t.Fatalf("接口读取失败后诊断 = %+v code=%d err=%+v", diagnosed, diagnoseCode, diagnoseErr)
		}
		state := env.m.state.Load()
		if state == nil {
			t.Fatal("接口读取失败后运行状态丢失")
		}
		spec, ok := env.nft.lastApplied()
		if !ok || !reflect.DeepEqual(state.excludes, spec.ExcludePrefixes) {
			t.Fatalf("接口读取失败后有效排除不一致: state=%v spec=%v", state.excludes, spec)
		}

		// When 接口信息恢复后重试
		// Then 候选配置成功应用并更新排除
		env.interfaces.setErr(nil)
		retry, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
			ExpectedRevision: current.Revision,
			Config:           candidate,
		})
		if rpcErr != nil || code != 200 || retry.Revision != current.Revision+1 {
			t.Fatalf("恢复后应用 code=%d err=%+v", code, rpcErr)
		}
		updated, ok := env.nft.lastApplied()
		if !ok {
			t.Fatal("恢复后未应用 nft")
		}
		assertExcludePrefixes(t, updated.ExcludePrefixes,
			"127.0.0.1/32",
			"192.168.1.1/32",
			"192.168.2.0/24",
			"192.168.2.1/32",
		)
	})
}

func TestManager_Reaper_RefreshesExclusionsWhenInterfacesChange(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Devices = []config.Device{testDevice("测试设备", "example.com")}
	interfaces := newFakeInterfaces(
		InterfaceSnapshot{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		InterfaceSnapshot{Name: "br-lan", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}},
		InterfaceSnapshot{Name: "wan0", Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.10/24")}},
	)
	env := startTestManagerWithInterfaces(t, cfg, interfaces)
	initial, ok := env.nft.lastApplied()
	if !ok {
		t.Fatal("启动后未应用 nft")
	}
	assertExcludePrefixes(t, initial.ExcludePrefixes,
		"127.0.0.1/32",
		"192.168.1.0/24",
		"192.168.1.1/32",
		"203.0.113.10/32",
	)

	interfaces.set(
		InterfaceSnapshot{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		InterfaceSnapshot{Name: "br-lan", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.2.1/24")}},
		InterfaceSnapshot{Name: "wan0", Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.20/24")}},
	)
	want := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("192.168.2.0/24"),
		netip.MustParsePrefix("192.168.2.1/32"),
		netip.MustParsePrefix("203.0.113.20/32"),
	}
	waitFor(t, 5*time.Second, func() bool {
		state := env.m.state.Load()
		return state != nil && reflect.DeepEqual(state.excludes, want)
	}, "运行期接口地址变化后重算排除前缀")
	updated, ok := env.nft.lastApplied()
	if !ok || !reflect.DeepEqual(updated.ExcludePrefixes, want) {
		t.Fatalf("运行期变化后的 nft 排除 = %v", updated.ExcludePrefixes)
	}

	for _, tc := range []struct {
		dest     string
		wantPath string
	}{
		{dest: "192.168.2.50", wantPath: PathNotCaptured},
		{dest: "203.0.113.20", wantPath: PathNotCaptured},
		{dest: "192.168.1.50", wantPath: PathMITMTLS},
		{dest: "203.0.113.10", wantPath: PathMITMTLS},
	} {
		diagnosed, rpcErr, code := callRPC[DiagnoseResult](t, env.rpc, "diagnose", DiagnoseRequest{
			DeviceMAC:     testDeviceMAC,
			DestinationIP: tc.dest,
			Port:          443,
			SNI:           "example.com",
		})
		if rpcErr != nil || code != 200 || diagnosed.Path != tc.wantPath {
			t.Fatalf("运行期变化后诊断 %s = path %q code=%d err=%+v, want %q", tc.dest, diagnosed.Path, code, rpcErr, tc.wantPath)
		}
	}
}

func TestManager_Reaper_KeepsExclusionsWhenInterfaceReadFails(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Devices = []config.Device{testDevice("测试设备", "example.com")}
	interfaces := newFakeInterfaces(
		InterfaceSnapshot{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		InterfaceSnapshot{Name: "br-lan", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}},
	)
	env := startTestManagerWithInterfaces(t, cfg, interfaces)
	initial, ok := env.nft.lastApplied()
	if !ok {
		t.Fatal("启动后未应用 nft")
	}
	oldExcludes := append([]netip.Prefix(nil), initial.ExcludePrefixes...)
	appliedBefore := env.nft.appliedCount()
	interfaces.set(
		InterfaceSnapshot{Name: "lo", Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		InterfaceSnapshot{Name: "br-lan", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.3.1/24")}},
	)
	interfaces.setErr(errors.New("接口读取失败"))
	time.Sleep(5 * env.m.opts.ReaperEvery)

	state := env.m.state.Load()
	if state == nil || !reflect.DeepEqual(state.excludes, oldExcludes) {
		t.Fatalf("接口读取失败后排除前缀被改动: %v", state)
	}
	spec, _ := env.nft.lastApplied()
	if env.nft.appliedCount() != appliedBefore || !reflect.DeepEqual(spec.ExcludePrefixes, oldExcludes) {
		t.Fatalf("接口读取失败后 nft 被改动: count=%d spec=%v", env.nft.appliedCount(), spec.ExcludePrefixes)
	}
	env.m.mu.Lock()
	refreshError := env.m.excludeRefreshError
	env.m.mu.Unlock()
	if refreshError == "" {
		t.Fatal("接口读取失败后未记录错误")
	}

	interfaces.setErr(nil)
	want := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("192.168.3.0/24"),
		netip.MustParsePrefix("192.168.3.1/32"),
	}
	waitFor(t, 5*time.Second, func() bool {
		current := env.m.state.Load()
		return current != nil && reflect.DeepEqual(current.excludes, want)
	}, "接口读取恢复后重算排除前缀")
	env.m.mu.Lock()
	refreshError = env.m.excludeRefreshError
	env.m.mu.Unlock()
	if refreshError != "" {
		t.Fatalf("接口读取恢复后仍保留错误: %q", refreshError)
	}
}
