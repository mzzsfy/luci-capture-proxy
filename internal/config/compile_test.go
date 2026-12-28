package config

import (
	"testing"
)

const (
	macA = "aa:bb:cc:dd:ee:01"
	macB = "aa:bb:cc:dd:ee:02"
)

func routeFixture() (Config, error) {
	cfg := Default()
	cfg.CaptureEnabled = true
	cfg.Devices = []Device{
		{MAC: macA, Slot: 0, Enabled: true, Policies: []string{"example.com"}},
		{MAC: macB, Slot: 1, Enabled: true, Policies: []string{"example.com"}},
	}
	cfg.Upstreams = []Upstream{
		{ID: "p1", Name: "p1", Scheme: "http", Host: "p1.example.net", Port: 8080},
		{ID: "p2", Name: "p2", Scheme: "http", Host: "p2.example.net", Port: 8080},
		{ID: "p3", Name: "p3", Scheme: "http", Host: "p3.example.net", Port: 8080},
	}
	cfg.Routes = []Route{
		{ID: "global-suffix", Pattern: ".example.com", UpstreamID: "p1", Enabled: true},
		{ID: "global-wildcard", Pattern: "*.example.com", UpstreamID: "p2", Enabled: true},
		{ID: "global-exact", Pattern: "api.example.com", UpstreamID: "p3", Enabled: true},
	}
	if err := cfg.Normalize(); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func TestCompile_MatchPolicyAndCaptureActive(t *testing.T) {
	// Given 全局开启、设备 B 关闭
	cfg, err := routeFixture()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Devices[1].Enabled = false
	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// When / Then 策略与抓包开关共同决定
	if !compiled.MatchPolicy(macA, "EXAMPLE.COM.") {
		t.Error("设备 A 应命中策略")
	}
	if compiled.MatchPolicy(macA, "not-example.com") {
		t.Error("相似域不应命中")
	}
	if !compiled.CaptureActive(macA) {
		t.Error("设备 A 应处于捕获")
	}
	if compiled.MatchPolicy(macB, "example.com") {
		t.Error("设备 B 关闭后不应算命中策略")
	}
	if compiled.CaptureActive(macB) {
		t.Error("设备 B 不应处于捕获")
	}
}

func TestCompiled_SelectRoute_ScopeAndSpecificity(t *testing.T) {
	cfg, err := routeFixture()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Routes = append(cfg.Routes, Route{ID: "device-suffix", Pattern: ".example.com", UpstreamID: "p1", DeviceMAC: macA, Enabled: true})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		mac      string
		host     string
		upstream string
		matched  bool
	}{
		{name: "设备作用域覆盖更具体的全局精确规则", mac: macA, host: "api.example.com", upstream: "p1", matched: true},
		{name: "全局精确优先于通配和后缀", mac: macB, host: "api.example.com", upstream: "p3", matched: true},
		{name: "同标签通配优先于后缀", mac: macB, host: "www.example.com", upstream: "p2", matched: true},
		{name: "后缀匹配 apex", mac: macB, host: "example.com", upstream: "p1", matched: true},
		{name: "无匹配直连", mac: macB, host: "example.net", upstream: "", matched: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision := compiled.SelectRoute(tt.mac, tt.host)
			if decision.Matched != tt.matched || decision.UpstreamID != tt.upstream {
				t.Errorf("SelectRoute(%s,%s) = %+v, want matched=%v upstream=%q", tt.mac, tt.host, decision, tt.matched, tt.upstream)
			}
		})
	}
}

func TestCompiled_SelectRoute_DefaultsAndDisabled(t *testing.T) {
	cfg, err := routeFixture()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Routes[0].FallbackDirect = boolPtr(true)
	cfg.RouteDefaults.FallbackDirect = true
	cfg.RouteDefaults.Priority = 5
	cfg.Routes[1].FallbackDirect = boolPtr(false)
	cfg.Routes[2].Enabled = false
	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// When 路由省略 fallback 使用默认值
	got := compiled.SelectRoute(macA, "example.com")
	if !got.FallbackDirect {
		t.Error("应继承 routes fallback 默认值")
	}
	// When 路由显式覆盖 fallback
	got = compiled.SelectRoute(macA, "www.example.com")
	if got.UpstreamID != "p2" || got.FallbackDirect {
		t.Errorf("显式 fallback 未生效: %+v", got)
	}
	// When 精确规则被禁用
	got = compiled.SelectRoute(macA, "api.example.com")
	if got.UpstreamID != "p2" {
		t.Errorf("禁用精确规则后应落到通配规则, got %+v", got)
	}
}

func TestCompile_RejectsInvalidRouteReference(t *testing.T) {
	cfg := Default()
	cfg.Routes = []Route{{ID: "r1", Pattern: "example.com", UpstreamID: "missing", Enabled: true}}
	if _, err := Compile(cfg); err == nil {
		t.Fatal("Compile 应拒绝无效引用")
	}
}

func TestCompile_DevicePortsAndSlots(t *testing.T) {
	cfg, err := routeFixture()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Devices[0].Slot = 0
	cfg.Devices[1].Slot = 1
	compiled, err := Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := compiled.ProxyPort(0); got != cfg.Proxy.PortBase {
		t.Errorf("proxy port = %d", got)
	}
	if got := compiled.DNSPort(1); got != cfg.DNS.PortBase+1 {
		t.Errorf("dns port = %d", got)
	}
}

func boolPtr(v bool) *bool { return &v }
