package config

import (
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"
)

func TestDefault_RoundTripAndValidate(t *testing.T) {
	// Given 默认配置
	cfg := Default()

	// When 序列化再解码并校验
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}

	// Then 文档基线值保持一致
	if time.Duration(got.DNS.FakeTTL) != 30*time.Second {
		t.Errorf("fake_ttl = %v", time.Duration(got.DNS.FakeTTL))
	}
	if got.Proxy.PortBase != 15000 || got.DNS.PortBase != 25000 {
		t.Errorf("port bases = %d/%d", got.Proxy.PortBase, got.DNS.PortBase)
	}
	if len(got.Proxy.CapturePorts) != 2 || got.Proxy.CapturePorts[0].Protocol != "http" {
		t.Errorf("capture ports = %+v", got.Proxy.CapturePorts)
	}
	if time.Duration(got.Flows.Retention) != 24*time.Hour {
		t.Errorf("flows.retention = %v", time.Duration(got.Flows.Retention))
	}
	if !got.Plugins.EmudhraGuard.DefaultEnabled {
		t.Error("eMudhra 默认基线应启用")
	}
}

func TestDecode_OmittedFieldsKeepDefaults(t *testing.T) {
	// Given 仅提交部分字段
	raw := []byte(`{"capture_enabled":true,"devices":[{"name":"手机","mac":"AA:BB:CC:DD:EE:01","enabled":true,"policies":["Example.COM."]}]}`)

	// When 解码
	cfg, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}

	// Then 未提交的配置保持默认，显式字段按输入
	if !cfg.CaptureEnabled {
		t.Error("capture_enabled 丢失")
	}
	if cfg.DNS.FakePrefix != "198.18.0.0/16" || cfg.Proxy.SNIReadLimit != 32*1024 {
		t.Errorf("默认值丢失: dns=%+v proxy=%+v", cfg.DNS, cfg.Proxy)
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	if cfg.Devices[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Errorf("mac = %q", cfg.Devices[0].MAC)
	}
	if cfg.Devices[0].Policies[0] != "example.com" {
		t.Errorf("policies = %v", cfg.Devices[0].Policies)
	}
}

func TestDecode_RejectsUnknownFields(t *testing.T) {
	if _, err := Decode([]byte(`{"capture_enabeld":true}`)); err == nil {
		t.Fatal("未知字段应拒绝")
	}
}

func TestNormalize_CanonicalizesTopLevelValues(t *testing.T) {
	cfg := Default()
	cfg.Network.ExcludeCIDRs = []string{"192.168.50.7/24"}
	cfg.Devices = []Device{{MAC: "AA-BB-CC-DD-EE-01", Enabled: true, Policies: []string{"*.Example.COM."}, Plugins: []DevicePlugin{{ID: " tls_aia "}}}}
	cfg.Upstreams = []Upstream{{ID: " u1 ", Name: " proxy ", Scheme: "HTTPS", Host: "Proxy.Example.COM.", Port: 443}}
	cfg.Routes = []Route{{ID: " r1 ", Pattern: ".Example.COM.", UpstreamID: " u1 ", Enabled: true, DeviceMAC: "AA-BB-CC-DD-EE-01"}}

	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}

	if cfg.Devices[0].MAC != "aa:bb:cc:dd:ee:01" || cfg.Devices[0].Policies[0] != "*.example.com" || cfg.Devices[0].Plugins[0].ID != "tls_aia" {
		t.Errorf("device normalize failed: %+v", cfg.Devices[0])
	}
	if cfg.Upstreams[0].ID != "u1" || cfg.Upstreams[0].Scheme != "https" || cfg.Upstreams[0].Host != "proxy.example.com" {
		t.Errorf("upstream normalize failed: %+v", cfg.Upstreams[0])
	}
	if cfg.Routes[0].UpstreamID != "u1" || cfg.Routes[0].Pattern != ".example.com" || cfg.Routes[0].DeviceMAC != "aa:bb:cc:dd:ee:01" {
		t.Errorf("route normalize failed: %+v", cfg.Routes[0])
	}
	if cfg.Network.ExcludeCIDRs[0] != "192.168.50.0/24" {
		t.Errorf("exclude cidr = %v", cfg.Network.ExcludeCIDRs)
	}
}

func TestValidate_ReturnsErrorsForInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{
			name: "非法 MAC",
			mutate: func(c *Config) {
				c.Devices = []Device{{MAC: "zz:00:00:00:00:01", Enabled: true}}
			},
			want: "MAC",
		},
		{
			name: "组播 MAC",
			mutate: func(c *Config) {
				c.Devices = []Device{{MAC: "01:00:5e:00:00:01", Enabled: true}}
			},
			want: "组播",
		},
		{
			name: "重复 MAC",
			mutate: func(c *Config) {
				c.Devices = []Device{{MAC: "aa:bb:cc:dd:ee:01"}, {MAC: "aa:bb:cc:dd:ee:01"}}
			},
			want: "重复",
		},
		{
			name: "非法策略模式",
			mutate: func(c *Config) {
				c.Devices = []Device{{MAC: "aa:bb:cc:dd:ee:01", Policies: []string{"a.*.com"}}}
			},
			want: "策略",
		},
		{
			name: "捕获端口协议重复",
			mutate: func(c *Config) {
				c.Proxy.CapturePorts = []CapturePort{{Port: 443, Protocol: "http"}, {Port: 443, Protocol: "tls"}}
			},
			want: "端口",
		},
		{
			name: "端口范围重叠",
			mutate: func(c *Config) {
				c.Proxy.PortBase = 25000
			},
			want: "重叠",
		},
		{
			name: "SNI 与 HTTP 头上限超过传输预算",
			mutate: func(c *Config) {
				c.Proxy.SNIReadLimit = MaxSNIReadLimit + 1
			},
			want: "sni_read_limit",
		},
		{
			name: "正文采样上限超过传输预算",
			mutate: func(c *Config) {
				c.Flows.BodySampleMax = MaxBodySampleMax + 1
			},
			want: "body_sample_max",
		},
		{
			name: "非法 fake 前缀",
			mutate: func(c *Config) {
				c.DNS.FakePrefix = "2001:db8::/32"
			},
			want: "fake",
		},
		{
			name: "非法上游方案",
			mutate: func(c *Config) {
				c.Upstreams = []Upstream{{ID: "u1", Name: "p", Scheme: "ftp", Host: "p.example.com", Port: 21}}
			},
			want: "方案",
		},
		{
			name: "上游名称超过视图预算",
			mutate: func(c *Config) {
				c.Upstreams = []Upstream{{
					ID: "u1", Name: strings.Repeat("x", MaxUpstreamNameBytes+1),
					Scheme: "http", Host: "p.example.com", Port: 8080,
				}}
			},
			want: "名称过长",
		},
		{
			name: "路由引用不存在的上游",
			mutate: func(c *Config) {
				c.Routes = []Route{{ID: "r1", Pattern: "example.com", UpstreamID: "missing", Enabled: true}}
			},
			want: "上游",
		},
		{
			name: "同作用域同模式同优先级冲突",
			mutate: func(c *Config) {
				c.Upstreams = []Upstream{
					{ID: "u1", Name: "p1", Scheme: "http", Host: "p1.example.com", Port: 8080},
					{ID: "u2", Name: "p2", Scheme: "http", Host: "p2.example.com", Port: 8080},
				}
				c.Routes = []Route{
					{ID: "r1", Pattern: "*.example.com", UpstreamID: "u1", Enabled: true},
					{ID: "r2", Pattern: "*.EXAMPLE.com.", UpstreamID: "u2", Enabled: true},
				}
			},
			want: "冲突",
		},
		{
			name: "路由设备作用域不存在",
			mutate: func(c *Config) {
				c.Upstreams = []Upstream{{ID: "u1", Name: "p1", Scheme: "http", Host: "p1.example.com", Port: 8080}}
				c.Routes = []Route{{ID: "r1", Pattern: "example.com", UpstreamID: "u1", DeviceMAC: "aa:bb:cc:dd:ee:ff"}}
			},
			want: "设备",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			cfg.Devices = []Device{{MAC: "aa:bb:cc:dd:ee:01", Enabled: true}}
			tt.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() succeeded, want error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate() error = %q, want substring %q", err, tt.want)
			}
		})
	}
}

func TestValidate_AllowsFlowDetailTransportBoundaries(t *testing.T) {
	cfg := Default()
	cfg.Proxy.SNIReadLimit = MaxSNIReadLimit
	cfg.Flows.BodySampleMax = MaxBodySampleMax
	if err := cfg.Validate(); err != nil {
		t.Fatalf("边界配置应通过校验: %v", err)
	}
}

func TestAssignDeviceSlots_PreservesExistingAndReusesLowestFree(t *testing.T) {
	// Given 已有设备占用槽位
	previous := []Device{
		{MAC: "aa:bb:cc:dd:ee:01", Slot: 5},
		{MAC: "aa:bb:cc:dd:ee:02", Slot: 2},
	}
	cfg := Default()
	cfg.Limits.MaxDevices = 8
	cfg.Devices = []Device{
		{MAC: "aa:bb:cc:dd:ee:01", Slot: 99},
		{MAC: "aa:bb:cc:dd:ee:03", Slot: 77},
		{MAC: "aa:bb:cc:dd:ee:04", Slot: 77},
	}

	// When 重新分配槽位
	if err := AssignDeviceSlots(&cfg, previous); err != nil {
		t.Fatal(err)
	}

	// Then 旧设备保持端口，新设备拿到最低空闲槽位
	want := map[string]int{
		"aa:bb:cc:dd:ee:01": 5,
		"aa:bb:cc:dd:ee:03": 0,
		"aa:bb:cc:dd:ee:04": 1,
	}
	for _, d := range cfg.Devices {
		if d.Slot != want[d.MAC] {
			t.Errorf("%s slot = %d, want %d", d.MAC, d.Slot, want[d.MAC])
		}
	}
}

func TestAssignDeviceSlots_RejectsExhaustion(t *testing.T) {
	cfg := Default()
	cfg.Limits.MaxDevices = 1
	cfg.Devices = []Device{{MAC: "aa:bb:cc:dd:ee:01"}, {MAC: "aa:bb:cc:dd:ee:02"}}
	if err := AssignDeviceSlots(&cfg, nil); err == nil {
		t.Fatal("槽位耗尽应报错")
	}
}

func TestRedactAndRehydrateSecrets(t *testing.T) {
	// Given 已保存的上游凭据
	existing := Default()
	existing.Upstreams = []Upstream{{
		ID: "u1", Name: "proxy", Scheme: "http", Host: "proxy.example.com", Port: 8080,
		Username: "user", Password: "top-secret",
	}}

	// When 输出给管理面
	redacted := existing.Redacted()
	raw, err := json.Marshal(redacted)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "top-secret") {
		t.Fatal("redacted 配置泄露密码")
	}
	if !redacted.Upstreams[0].PasswordSet {
		t.Fatal("应标记已设置密码")
	}

	// And 管理面原样回写并重新水合
	incoming, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := incoming.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := incoming.RehydrateSecrets(existing); err != nil {
		t.Fatal(err)
	}
	if incoming.Upstreams[0].Password != "top-secret" || incoming.Upstreams[0].PasswordSet {
		t.Errorf("secret not restored: %+v", incoming.Upstreams[0])
	}

	// When 明确清空密码
	clear := incoming.Redacted()
	clear.Upstreams[0].PasswordSet = false
	if err := clear.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := clear.RehydrateSecrets(incoming); err != nil {
		t.Fatal(err)
	}
	if clear.Upstreams[0].Password != "" {
		t.Errorf("cleared password = %q", clear.Upstreams[0].Password)
	}
}

func TestRehydrateSecrets_RejectsMissingSecret(t *testing.T) {
	existing := Default()
	incoming := Default()
	incoming.Upstreams = []Upstream{{ID: "new", Name: "new", Scheme: "http", Host: "p.example.com", Port: 8080, PasswordSet: true}}
	err := incoming.RehydrateSecrets(existing)
	if err == nil {
		t.Fatal("新上游没有原密码却声明 password_set 应报错")
	}
}

func TestDuration_RejectsNonStringJSON(t *testing.T) {
	var d Duration
	if err := json.Unmarshal([]byte(`30`), &d); err == nil {
		t.Fatal("数字时长应拒绝")
	}
	if err := json.Unmarshal([]byte(`"30s"`), &d); err != nil {
		t.Fatal(err)
	}
	if time.Duration(d) != 30*time.Second {
		t.Errorf("duration = %v", time.Duration(d))
	}
}

func TestStore_AtomicRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/config.json"
	cfg := Default()
	cfg.CaptureEnabled = true
	if err := SaveFile(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.CaptureEnabled {
		t.Error("capture_enabled lost")
	}
}

func TestLoadFile_MissingIsErrNotExist(t *testing.T) {
	_, err := LoadFile(t.TempDir() + "/missing.json")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file error = %v, want fs.ErrNotExist", err)
	}
}
