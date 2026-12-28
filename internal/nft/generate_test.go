package nft

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

func mustMAC(t *testing.T, text string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(text)
	if err != nil {
		t.Fatalf("解析 MAC %q 失败: %v", text, err)
	}
	return mac
}

func mustPrefix(t *testing.T, text string) netip.Prefix {
	t.Helper()
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		t.Fatalf("解析前缀 %q 失败: %v", text, err)
	}
	return prefix
}

func TestGenerate_NoDevices_ScriptContainsEmptyChains(t *testing.T) {
	// Given 没有任何设备规则的表规格
	// When 生成规则
	// Then 只生成自有空表与空链，没有设备规则，也没有 QUIC 拒绝规则
	spec := Spec{
		Table:           "capture_proxy",
		LANInterface:    "br-lan",
		ExcludePrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		CapturePorts:    []uint16{80, 443},
		FakePrefix:      mustPrefix(t, "198.18.0.0/16"),
	}
	want := `# 自有表，由 luci-capture-proxy 管理，不修改其他表
destroy table inet capture_proxy
table inet capture_proxy {
  counter quic_rejected {}
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
  }
}
`
	got, err := Generate(spec)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	if got != want {
		t.Errorf("Generate() 脚本 =\n%s\n期望 =\n%s", got, want)
	}
}

func TestGenerate_CaptureDevice_EmitsDNSStrictCaptureAndQuicReject(t *testing.T) {
	// Given 一台捕获开启的设备与排除前缀
	// When 生成规则
	// Then DNS 规则不受排除限制，捕获规则排除目标前缀，QUIC 在过滤链拒绝并计数
	spec := Spec{
		Table:           "capture_proxy",
		LANInterface:    "br-lan",
		ExcludePrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24"), mustPrefix(t, "10.0.0.0/8")},
		CapturePorts:    []uint16{80, 443},
		FakePrefix:      mustPrefix(t, "198.18.0.0/16"),
		Devices: []Device{{
			MAC:           mustMAC(t, "02:00:00:00:00:01"),
			ProxyPort:     15001,
			DNSPort:       25001,
			CaptureActive: true,
		}},
	}
	want := `# 自有表，由 luci-capture-proxy 管理，不修改其他表
destroy table inet capture_proxy
table inet capture_proxy {
  counter quic_rejected {}
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "br-lan" ether saddr 02:00:00:00:00:01 meta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.1:25001
    iifname "br-lan" ether saddr 02:00:00:00:00:01 meta nfproto ipv4 tcp dport 53 dnat ip to 127.0.0.1:25001
    iifname "br-lan" ether saddr 02:00:00:00:00:01 meta nfproto ipv4 ip daddr != { 192.168.1.0/24, 10.0.0.0/8 } tcp dport { 80, 443 } dnat ip to 127.0.0.1:15001
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "br-lan" ether saddr 02:00:00:00:00:01 meta nfproto ipv4 ip daddr != { 192.168.1.0/24, 10.0.0.0/8 } udp dport 443 counter name "quic_rejected" reject with icmp type port-unreachable
  }
}
`
	got, err := Generate(spec)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	if got != want {
		t.Errorf("Generate() 脚本 =\n%s\n期望 =\n%s", got, want)
	}
}

func TestGenerate_NoExcludePrefixes_OmitsExclusionMatch(t *testing.T) {
	// Given 没有排除前缀
	// When 生成规则
	// Then 捕获与 QUIC 规则不包含排除匹配
	spec := Spec{
		Table:        "capture_proxy",
		LANInterface: "br-lan",
		CapturePorts: []uint16{80, 443},
		FakePrefix:   mustPrefix(t, "198.18.0.0/16"),
		Devices: []Device{{
			MAC:           mustMAC(t, "02:00:00:00:00:01"),
			ProxyPort:     15001,
			DNSPort:       25001,
			CaptureActive: true,
		}},
	}
	got, err := Generate(spec)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	if strings.Contains(got, "ip daddr !=") {
		t.Errorf("无排除前缀时脚本仍包含排除匹配:\n%s", got)
	}
	wantCapture := `    iifname "br-lan" ether saddr 02:00:00:00:00:01 meta nfproto ipv4 tcp dport { 80, 443 } dnat ip to 127.0.0.1:15001`
	wantQuic := `    iifname "br-lan" ether saddr 02:00:00:00:00:01 meta nfproto ipv4 udp dport 443 counter name "quic_rejected" reject with icmp type port-unreachable`
	for _, line := range []string{wantCapture, wantQuic} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("脚本缺少预期规则行 %q:\n%s", line, got)
		}
	}
}

func TestGenerate_CaptureDevice_DNSIgnoresExclusions(t *testing.T) {
	// Given 排除前缀覆盖了所有目标
	// When 生成规则
	// Then DNS 规则不携带排除条件，目标无论落在何处都重定向
	spec := Spec{
		Table:           "capture_proxy",
		LANInterface:    "br-lan",
		ExcludePrefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		CapturePorts:    []uint16{80},
		FakePrefix:      mustPrefix(t, "198.18.0.0/16"),
		Devices: []Device{{
			MAC:           mustMAC(t, "02:00:00:00:00:01"),
			ProxyPort:     15001,
			DNSPort:       25001,
			CaptureActive: true,
		}},
	}
	got, err := Generate(spec)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	prefix := `    iifname "br-lan" ether saddr 02:00:00:00:00:01 meta nfproto ipv4 `
	for _, want := range []string{
		prefix + "udp dport 53 dnat ip to 127.0.0.1:25001\n",
		prefix + "tcp dport 53 dnat ip to 127.0.0.1:25001\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("DNS 规则缺少预期行 %q:\n%s", strings.TrimSpace(want), got)
		}
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(line, "dport 53") && strings.Contains(line, "ip daddr") {
			t.Errorf("DNS 规则不应受排除前缀限制: %s", line)
		}
	}
}

func TestGenerate_LeaseDevice_OnlyFakePrefixCapture(t *testing.T) {
	// Given 捕获关闭但有租约的设备
	// When 生成规则
	// Then 只有 fake 前缀内捕获端口直通到设备代理端口，没有 DNS 与 QUIC 规则
	spec := Spec{
		Table:           "capture_proxy",
		LANInterface:    "br-lan",
		ExcludePrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		CapturePorts:    []uint16{80, 443},
		FakePrefix:      mustPrefix(t, "198.18.0.0/16"),
		Devices: []Device{{
			MAC:       mustMAC(t, "02:00:00:00:00:02"),
			ProxyPort: 15002,
			HasLease:  true,
		}},
	}
	want := `# 自有表，由 luci-capture-proxy 管理，不修改其他表
destroy table inet capture_proxy
table inet capture_proxy {
  counter quic_rejected {}
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "br-lan" ether saddr 02:00:00:00:00:02 meta nfproto ipv4 ip daddr 198.18.0.0/16 ip daddr != { 192.168.1.0/24 } tcp dport { 80, 443 } dnat ip to 127.0.0.1:15002
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
  }
}
`
	got, err := Generate(spec)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	if got != want {
		t.Errorf("Generate() 脚本 =\n%s\n期望 =\n%s", got, want)
	}
}

func TestGenerate_DisabledDevice_ProducesNoRules(t *testing.T) {
	// Given 一个既未捕获也没有租约的设备
	// When 生成规则
	// Then 结果与没有设备完全相同
	spec := Spec{
		Table:        "capture_proxy",
		LANInterface: "br-lan",
		CapturePorts: []uint16{80, 443},
		FakePrefix:   mustPrefix(t, "198.18.0.0/16"),
		Devices: []Device{{
			MAC:           mustMAC(t, "02:00:00:00:00:03"),
			ProxyPort:     15003,
			DNSPort:       25003,
			CaptureActive: false,
			HasLease:      false,
		}},
	}
	got, err := Generate(spec)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	want, err := Generate(Spec{
		Table:        "capture_proxy",
		LANInterface: "br-lan",
		CapturePorts: []uint16{80, 443},
		FakePrefix:   mustPrefix(t, "198.18.0.0/16"),
	})
	if err != nil {
		t.Fatalf("Generate() 空设备错误 = %v", err)
	}
	if got != want {
		t.Errorf("关闭设备产生了规则:\n%s", got)
	}
	if strings.Contains(got, "02:00:00:00:00:03") {
		t.Errorf("关闭设备 MAC 不应出现在脚本中:\n%s", got)
	}
}

func TestGenerate_ActiveAndLease_OnlyCaptureRules(t *testing.T) {
	// Given 设备同时捕获开启且持有租约
	// When 生成规则
	// Then 只按捕获设备生成，不重复生成 fake 前缀租约规则
	withLease := Spec{
		Table:        "capture_proxy",
		LANInterface: "br-lan",
		CapturePorts: []uint16{80, 443},
		FakePrefix:   mustPrefix(t, "198.18.0.0/16"),
		Devices: []Device{{
			MAC:           mustMAC(t, "02:00:00:00:00:01"),
			ProxyPort:     15001,
			DNSPort:       25001,
			CaptureActive: true,
			HasLease:      true,
		}},
	}
	withoutLease := withLease
	withoutLease.Devices = []Device{withLease.Devices[0]}
	withoutLease.Devices[0].HasLease = false
	got, err := Generate(withLease)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	want, err := Generate(withoutLease)
	if err != nil {
		t.Fatalf("Generate() 无租约错误 = %v", err)
	}
	if got != want {
		t.Errorf("捕获设备同时持有租约时脚本不同:\n%s", got)
	}
	if strings.Contains(got, "ip daddr 198.18.0.0/16") {
		t.Errorf("捕获设备不应生成 fake 前缀直通规则:\n%s", got)
	}
}

func TestGenerate_QuicReject_LivesInForwardFilterChain(t *testing.T) {
	// Given 一台捕获设备
	// When 生成规则
	// Then 只有 forward 过滤链包含 UDP 443 拒绝与计数，NAT 链不包含 reject
	spec := Spec{
		Table:           "capture_proxy",
		LANInterface:    "br-lan",
		ExcludePrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
		CapturePorts:    []uint16{80, 443},
		FakePrefix:      mustPrefix(t, "198.18.0.0/16"),
		Devices: []Device{{
			MAC:           mustMAC(t, "02:00:00:00:00:01"),
			ProxyPort:     15001,
			DNSPort:       25001,
			CaptureActive: true,
		}},
	}
	got, err := Generate(spec)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	prerouting := chainBody(t, got, "prerouting")
	forward := chainBody(t, got, "forward")
	if strings.Contains(prerouting, "reject") {
		t.Errorf("NAT prerouting 链不应包含 reject:\n%s", prerouting)
	}
	wantRule := `    iifname "br-lan" ether saddr 02:00:00:00:00:01 meta nfproto ipv4 ip daddr != { 192.168.1.0/24 } udp dport 443 counter name "quic_rejected" reject with icmp type port-unreachable`
	if !strings.Contains(forward+"\n", wantRule+"\n") {
		t.Errorf("forward 链缺少 QUIC 拒绝规则:\n%s", forward)
	}
	if strings.Count(got, "counter name \"quic_rejected\"") != 1 {
		t.Errorf("QUIC 计数器引用次数 = %d, 期望 1", strings.Count(got, "counter name \"quic_rejected\""))
	}
	if !strings.Contains(got, "  counter quic_rejected {}\n") {
		t.Errorf("脚本缺少命名计数器声明:\n%s", got)
	}
}

func TestGenerate_CustomTableName_UsedInScript(t *testing.T) {
	// Given 调用方传入自定义表名
	// When 生成规则
	// Then destroy 与 table 声明都使用该表名
	spec := Spec{
		Table:        "capture_proxy_alt",
		LANInterface: "br-lan",
		CapturePorts: []uint16{80},
		FakePrefix:   mustPrefix(t, "198.18.0.0/16"),
	}
	got, err := Generate(spec)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	if !strings.Contains(got, "destroy table inet capture_proxy_alt\n") {
		t.Errorf("destroy 语句未使用传入表名:\n%s", got)
	}
	if !strings.Contains(got, "table inet capture_proxy_alt {\n") {
		t.Errorf("table 声明未使用传入表名:\n%s", got)
	}
	if strings.Contains(got, "table inet capture_proxy ") || strings.Contains(got, "table inet capture_proxy\n") {
		t.Errorf("脚本包含默认表名而非传入表名:\n%s", got)
	}
}

func TestGenerate_Validation_RejectsInvalidInput(t *testing.T) {
	valid := func(t *testing.T) Spec {
		t.Helper()
		return Spec{
			Table:           "capture_proxy",
			LANInterface:    "br-lan",
			ExcludePrefixes: []netip.Prefix{mustPrefix(t, "192.168.1.0/24")},
			CapturePorts:    []uint16{80, 443},
			FakePrefix:      mustPrefix(t, "198.18.0.0/16"),
			Devices: []Device{{
				MAC:           mustMAC(t, "02:00:00:00:00:01"),
				ProxyPort:     15001,
				DNSPort:       25001,
				CaptureActive: true,
			}},
		}
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T, spec *Spec)
	}{
		{"空表名", func(_ *testing.T, spec *Spec) { spec.Table = "" }},
		{"表名以数字开头", func(_ *testing.T, spec *Spec) { spec.Table = "1capture" }},
		{"表名包含连字符", func(_ *testing.T, spec *Spec) { spec.Table = "capture-proxy" }},
		{"表名包含空白", func(_ *testing.T, spec *Spec) { spec.Table = "capture proxy" }},
		{"表名注入换行", func(_ *testing.T, spec *Spec) { spec.Table = "capture\nflush ruleset" }},
		{"空接口名", func(_ *testing.T, spec *Spec) { spec.LANInterface = "" }},
		{"接口名包含空白", func(_ *testing.T, spec *Spec) { spec.LANInterface = "br lan" }},
		{"接口名包含引号", func(_ *testing.T, spec *Spec) { spec.LANInterface = `br"lan` }},
		{"捕获端口为 0", func(_ *testing.T, spec *Spec) { spec.CapturePorts = []uint16{0} }},
		{"排除前缀为空值", func(_ *testing.T, spec *Spec) {
			spec.ExcludePrefixes = []netip.Prefix{{}}
		}},
		{"排除前缀为 IPv6", func(t *testing.T, spec *Spec) {
			spec.ExcludePrefixes = []netip.Prefix{mustPrefix(t, "fd00::/8")}
		}},
		{"fake 前缀为空值", func(_ *testing.T, spec *Spec) { spec.FakePrefix = netip.Prefix{} }},
		{"fake 前缀为 IPv6", func(t *testing.T, spec *Spec) {
			spec.FakePrefix = mustPrefix(t, "fd00::/8")
		}},
		{"设备 MAC 缺失", func(_ *testing.T, spec *Spec) { spec.Devices[0].MAC = nil }},
		{"设备 MAC 过短", func(_ *testing.T, spec *Spec) { spec.Devices[0].MAC = net.HardwareAddr{1, 2, 3} }},
		{"设备 MAC 非以太网", func(_ *testing.T, spec *Spec) {
			spec.Devices[0].MAC = net.HardwareAddr{1, 2, 3, 4, 5, 6, 7, 8}
		}},
		{"捕获设备代理端口为 0", func(_ *testing.T, spec *Spec) { spec.Devices[0].ProxyPort = 0 }},
		{"捕获设备 DNS 端口为 0", func(_ *testing.T, spec *Spec) { spec.Devices[0].DNSPort = 0 }},
		{"租约设备代理端口为 0", func(_ *testing.T, spec *Spec) {
			spec.Devices[0].CaptureActive = false
			spec.Devices[0].DNSPort = 0
			spec.Devices[0].HasLease = true
			spec.Devices[0].ProxyPort = 0
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := valid(t)
			tc.mutate(t, &spec)
			if _, err := Generate(spec); err == nil {
				t.Fatal("Generate() 期望错误，实际为 nil")
			}
		})
	}
}

func TestGenerate_LeaseDevice_AllowsZeroDNSPort(t *testing.T) {
	// Given 仅有租约的设备未分配 DNS 端口
	// When 生成规则
	// Then 允许生成且不包含 DNS 规则
	spec := Spec{
		Table:        "capture_proxy",
		LANInterface: "br-lan",
		CapturePorts: []uint16{80},
		FakePrefix:   mustPrefix(t, "198.18.0.0/16"),
		Devices: []Device{{
			MAC:       mustMAC(t, "02:00:00:00:00:02"),
			ProxyPort: 15002,
			HasLease:  true,
		}},
	}
	got, err := Generate(spec)
	if err != nil {
		t.Fatalf("Generate() 错误 = %v", err)
	}
	if strings.Contains(got, "dport 53") {
		t.Errorf("仅租约设备不应生成 DNS 规则:\n%s", got)
	}
}

func chainBody(t *testing.T, script, chain string) string {
	t.Helper()
	start := strings.Index(script, "  chain "+chain+" {\n")
	if start < 0 {
		t.Fatalf("脚本缺少链 %s:\n%s", chain, script)
	}
	rest := script[start:]
	end := strings.Index(rest, "\n  }\n")
	if end < 0 {
		t.Fatalf("链 %s 未闭合:\n%s", chain, script)
	}
	return rest[:end]
}
