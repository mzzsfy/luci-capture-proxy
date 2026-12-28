package dns

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

const testDNSServer = "192.0.2.53:53"

func twoDeviceConfig(t *testing.T, mutate func(*config.Config)) *config.Compiled {
	t.Helper()
	return testConfig(t, func(c *config.Config) {
		c.Devices = []config.Device{
			{Name: "a", MAC: testMAC, Slot: 0, Enabled: true, Policies: []string{".example.com"}},
			{Name: "b", MAC: testMAC2, Slot: 1, Enabled: true, Policies: []string{"b.com"}},
		}
		if mutate != nil {
			mutate(c)
		}
	})
}

func TestCatalog_AllocateReuseAndLookup(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 45 * time.Second
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = []string{".example.com"}
	})
	catalog := newMemoryCatalog(t, clock)

	created, err := catalog.Allocate(compiled, testMAC, "Example.COM.", testDNSServer)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	if created.DeviceMAC != testMAC || created.Host != "example.com" {
		t.Fatalf("mapping identity = %+v", created)
	}
	prefix := fakePrefixOf(t, compiled)
	if !prefix.Contains(created.FakeIP) {
		t.Fatalf("fake IP %s 不在 fake 前缀 %s 内", created.FakeIP, prefix)
	}
	if created.DNSServer != testDNSServer {
		t.Fatalf("dns server = %q", created.DNSServer)
	}
	if created.Source != SourceAQuery {
		t.Fatalf("source = %q", created.Source)
	}
	if !created.CreatedAt.Equal(clock.Now()) || !created.LastAnsweredAt.Equal(clock.Now()) {
		t.Fatalf("timestamps = %v / %v", created.CreatedAt, created.LastAnsweredAt)
	}
	if created.LeaseUntil != nil {
		t.Fatalf("策略有效时不应有租约: %v", *created.LeaseUntil)
	}

	byHost, ok := catalog.Lookup(testMAC, "example.com")
	if !ok || byHost != created {
		t.Fatalf("Lookup = %+v, %v", byHost, ok)
	}
	byFake, ok := catalog.LookupByFakeIP(testMAC, created.FakeIP)
	if !ok || byFake != created {
		t.Fatalf("LookupByFakeIP = %+v, %v", byFake, ok)
	}
	if _, ok := catalog.LookupByFakeIP(testMAC2, created.FakeIP); ok {
		t.Fatal("不同设备不应命中同一映射")
	}
	if _, ok := catalog.Lookup(testMAC, "other.com"); ok {
		t.Fatal("未知 host 不应命中")
	}

	clock.Advance(5 * time.Second)
	reused, err := catalog.Allocate(compiled, testMAC, "example.com", "192.0.2.54:5353")
	if err != nil {
		t.Fatalf("reuse allocate: %v", err)
	}
	if reused.FakeIP != created.FakeIP {
		t.Fatalf("同设备同 host 应复用 fake IP: %s != %s", reused.FakeIP, created.FakeIP)
	}
	if reused.DNSServer != testDNSServer {
		t.Fatalf("复用时应保留原 DNS 服务器: %q", reused.DNSServer)
	}
	if !reused.CreatedAt.Equal(created.CreatedAt) {
		t.Fatalf("创建时间不应变化: %v != %v", reused.CreatedAt, created.CreatedAt)
	}
	if !reused.LastAnsweredAt.Equal(clock.Now()) {
		t.Fatalf("最后应答时间 = %v, want %v", reused.LastAnsweredAt, clock.Now())
	}

	second, err := catalog.Allocate(compiled, testMAC, "www.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate second host: %v", err)
	}
	if second.FakeIP == created.FakeIP {
		t.Fatal("同设备不同 host 应使用不同 fake IP")
	}
	if _, err := catalog.Allocate(compiled, testMAC, "example.net", testDNSServer); !errors.Is(err, ErrNoPolicy) {
		t.Fatalf("策略外 host 应拒绝分配: %v", err)
	}
	if _, err := catalog.Allocate(nil, testMAC, "example.com", testDNSServer); !errors.Is(err, ErrNoConfig) {
		t.Fatalf("nil 配置应拒绝分配: %v", err)
	}
	if _, err := catalog.Allocate(compiled, testMAC, "example.com", "not-a-server"); err == nil {
		t.Fatal("非法 DNS 服务器应拒绝")
	}
	if _, err := catalog.Allocate(compiled, testMAC, "bad host", testDNSServer); err == nil {
		t.Fatal("非法 host 应拒绝")
	}
}

func TestCatalog_DisabledDeviceNeverAllocates(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, func(c *config.Config) {
		c.Devices[0].Enabled = false
	})
	catalog := newMemoryCatalog(t, clock)
	if _, err := catalog.Allocate(compiled, testMAC, "example.com", testDNSServer); !errors.Is(err, ErrNoPolicy) {
		t.Fatalf("设备关闭时不应分配: %v", err)
	}
	if len(catalog.Mappings()) != 0 {
		t.Fatal("设备关闭时不应产生映射")
	}
}

func TestCatalog_DeviceIsolation(t *testing.T) {
	clock := newTestClock()
	compiled := twoDeviceConfig(t, nil)
	catalog := newMemoryCatalog(t, clock)

	first, err := catalog.Allocate(compiled, testMAC, "a.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate device a: %v", err)
	}
	second, err := catalog.Allocate(compiled, testMAC2, "b.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate device b: %v", err)
	}
	third, err := catalog.Allocate(compiled, testMAC, "b.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate device a second host: %v", err)
	}

	gotA, ok := catalog.LookupByFakeIP(testMAC, first.FakeIP)
	if !ok || gotA.Host != "a.example.com" {
		t.Fatalf("设备 a 查找失败: %+v, %v", gotA, ok)
	}
	gotB, ok := catalog.LookupByFakeIP(testMAC2, second.FakeIP)
	if !ok || gotB.Host != "b.com" {
		t.Fatalf("设备 b 查找失败: %+v, %v", gotB, ok)
	}
	if _, ok := catalog.LookupByFakeIP(testMAC2, third.FakeIP); ok {
		t.Fatal("设备 b 不应看到设备 a 的映射")
	}
	gotThird, ok := catalog.LookupByFakeIP(testMAC, third.FakeIP)
	if !ok || gotThird.Host != "b.example.com" {
		t.Fatalf("设备 a 第三个映射查找失败: %+v, %v", gotThird, ok)
	}

	removedB := testConfig(t, func(c *config.Config) {
		c.Devices = []config.Device{
			{Name: "a", MAC: testMAC, Slot: 0, Enabled: true, Policies: []string{".example.com"}},
		}
	})
	if err := catalog.Reconcile(removedB); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, ok := catalog.LookupByFakeIP(testMAC2, second.FakeIP); ok {
		t.Fatal("设备删除后映射应被清理")
	}
	if _, ok := catalog.LookupByFakeIP(testMAC, first.FakeIP); !ok {
		t.Fatal("其他设备映射不应被清理")
	}
}

func TestCatalog_ReconcileLeaseAndExpiry(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 40 * time.Second
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = []string{".example.com"}
	})
	removed := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	catalog := newMemoryCatalog(t, clock)

	mapping, err := catalog.Allocate(compiled, testMAC, "a.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	if err := catalog.Reconcile(compiled); err != nil {
		t.Fatalf("reconcile active: %v", err)
	}
	if got, ok := catalog.LookupByFakeIP(testMAC, mapping.FakeIP); !ok || got.LeaseUntil != nil {
		t.Fatalf("策略有效时租约应为空: %+v, %v", got, ok)
	}

	removedAt := clock.Now()
	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile removed: %v", err)
	}
	leased, ok := catalog.LookupByFakeIP(testMAC, mapping.FakeIP)
	if !ok || leased.LeaseUntil == nil {
		t.Fatalf("策略失效后应保留租约: %+v, %v", leased, ok)
	}
	if !leased.LeaseUntil.Equal(removedAt.Add(fakeTTL)) {
		t.Fatalf("租约截止 = %v, want %v", leased.LeaseUntil, removedAt.Add(fakeTTL))
	}
	if !leased.LastAnsweredAt.Equal(mapping.LastAnsweredAt) {
		t.Fatal("租约生成不应改变最后应答时间")
	}

	clock.Advance(fakeTTL - time.Second)
	if got, ok := catalog.LookupByFakeIP(testMAC, mapping.FakeIP); !ok || got.LeaseUntil == nil {
		t.Fatalf("租约到期前应仍存在: %+v, %v", got, ok)
	}
	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile before expiry: %v", err)
	}
	if got, ok := catalog.LookupByFakeIP(testMAC, mapping.FakeIP); !ok || !got.LeaseUntil.Equal(removedAt.Add(fakeTTL)) {
		t.Fatalf("租约不应被延长: %+v, %v", got, ok)
	}

	if err := catalog.Reconcile(compiled); err != nil {
		t.Fatalf("reconcile restored: %v", err)
	}
	restored, ok := catalog.LookupByFakeIP(testMAC, mapping.FakeIP)
	if !ok || restored.LeaseUntil != nil {
		t.Fatalf("策略恢复后应清除租约: %+v, %v", restored, ok)
	}

	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile removed again: %v", err)
	}
	clock.Advance(fakeTTL)
	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile expired: %v", err)
	}
	if _, ok := catalog.LookupByFakeIP(testMAC, mapping.FakeIP); ok {
		t.Fatal("租约到期后映射应删除")
	}
	if len(catalog.Mappings()) != 0 {
		t.Fatalf("到期后不应残留映射: %+v", catalog.Mappings())
	}
}

func TestCatalog_LookupPrunesExpiredLease(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 20 * time.Second
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
	})
	removed := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	catalog := newMemoryCatalog(t, clock)
	mapping, err := catalog.Allocate(compiled, testMAC, "example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile removed: %v", err)
	}
	clock.Advance(fakeTTL)
	if _, ok := catalog.Lookup(testMAC, "example.com"); ok {
		t.Fatal("到期映射不应再被按 host 查到")
	}
	if _, ok := catalog.LookupByFakeIP(testMAC, mapping.FakeIP); ok {
		t.Fatal("到期映射不应再被按 fake IP 查到")
	}
}

func TestCatalog_ReconcileRemovesPrefixChangedAndUnknownDevice(t *testing.T) {
	clock := newTestClock()
	compiled := twoDeviceConfig(t, nil)
	catalog := newMemoryCatalog(t, clock)

	mA, err := catalog.Allocate(compiled, testMAC, "a.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate a: %v", err)
	}
	mB, err := catalog.Allocate(compiled, testMAC2, "b.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate b: %v", err)
	}

	prefixChanged := twoDeviceConfig(t, func(c *config.Config) {
		c.DNS.FakePrefix = "198.19.0.0/16"
	})
	if err := catalog.Reconcile(prefixChanged); err != nil {
		t.Fatalf("reconcile prefix changed: %v", err)
	}
	if _, ok := catalog.LookupByFakeIP(testMAC, mA.FakeIP); ok {
		t.Fatal("fake 前缀变更后旧映射应清理")
	}
	if _, ok := catalog.LookupByFakeIP(testMAC2, mB.FakeIP); ok {
		t.Fatal("fake 前缀变更后旧映射应清理")
	}
}

func TestCatalog_PoolExhaustion(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakePrefix = "198.18.0.0/30"
		c.Devices[0].Policies = []string{".example.com"}
	})
	catalog := newMemoryCatalog(t, clock)

	first, err := catalog.Allocate(compiled, testMAC, "a.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate first: %v", err)
	}
	second, err := catalog.Allocate(compiled, testMAC, "b.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate second: %v", err)
	}
	if first.FakeIP.String() != "198.18.0.1" || second.FakeIP.String() != "198.18.0.2" {
		t.Fatalf("可用地址应跳过网络地址与广播地址: %s, %s", first.FakeIP, second.FakeIP)
	}
	if _, err := catalog.Allocate(compiled, testMAC, "c.example.com", testDNSServer); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("池耗尽应返回可识别错误: %v", err)
	}
	if len(catalog.Mappings()) != 2 {
		t.Fatalf("池耗尽不应产生新映射: %d", len(catalog.Mappings()))
	}

	withSecondDevice := twoDeviceConfig(t, func(c *config.Config) {
		c.DNS.FakePrefix = "198.18.0.0/30"
		c.Devices[0].Policies = []string{".example.com"}
	})
	otherDevice, err := catalog.Allocate(withSecondDevice, testMAC2, "b.com", testDNSServer)
	if err != nil {
		t.Fatalf("其他设备应使用独立地址池: %v", err)
	}
	if _, ok := catalog.LookupByFakeIP(testMAC2, otherDevice.FakeIP); !ok {
		t.Fatal("其他设备分配结果不可查")
	}
}

func TestCatalog_PoolSlotReusedAfterLeaseExpiry(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 15 * time.Second
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakePrefix = "198.18.0.0/30"
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = []string{".example.com"}
	})
	removed := testConfig(t, func(c *config.Config) {
		c.DNS.FakePrefix = "198.18.0.0/30"
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	catalog := newMemoryCatalog(t, clock)
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if _, err := catalog.Allocate(compiled, testMAC, host, testDNSServer); err != nil {
			t.Fatalf("allocate %s: %v", host, err)
		}
	}
	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile removed: %v", err)
	}
	clock.Advance(fakeTTL)
	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile expired: %v", err)
	}
	if _, err := catalog.Allocate(compiled, testMAC, "c.example.com", testDNSServer); err != nil {
		t.Fatalf("到期释放后应可重新分配: %v", err)
	}
}

func TestCatalog_PersistAndReload(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 25 * time.Second
	compiled := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = []string{".example.com"}
	})
	removed := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "fake-mappings.json")
	catalog, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	first, err := catalog.Allocate(compiled, testMAC, "a.example.com", "192.0.2.53:53")
	if err != nil {
		t.Fatalf("allocate first: %v", err)
	}
	second, err := catalog.Allocate(compiled, testMAC, "b.example.com", "192.0.2.54:53")
	if err != nil {
		t.Fatalf("allocate second: %v", err)
	}
	clock.Advance(time.Second)
	touched, err := catalog.Allocate(compiled, testMAC, "a.example.com", "192.0.2.99:53")
	if err != nil {
		t.Fatalf("touch first: %v", err)
	}
	if touched.DNSServer != first.DNSServer {
		t.Fatal("复用应保留第一个 DNS 服务器")
	}
	if err := catalog.Reconcile(removed); err != nil {
		t.Fatalf("reconcile removed: %v", err)
	}
	expected, ok := catalog.Lookup(testMAC, "a.example.com")
	if !ok || expected.LeaseUntil == nil {
		t.Fatalf("expected mapping with lease: %+v, %v", expected, ok)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "fake-mappings.json" {
		t.Fatalf("原子保存后目录应只有目标文件: %v", entries)
	}

	reloaded, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("reload catalog: %v", err)
	}
	if len(reloaded.Mappings()) != 2 {
		t.Fatalf("reload count = %d", len(reloaded.Mappings()))
	}
	got, ok := reloaded.Lookup(testMAC, "a.example.com")
	if !ok {
		t.Fatal("reload 后按 host 查找失败")
	}
	if got.FakeIP != expected.FakeIP || got.DNSServer != expected.DNSServer || got.Source != expected.Source {
		t.Fatalf("reload 字段不一致: %+v != %+v", got, expected)
	}
	if !got.CreatedAt.Equal(expected.CreatedAt) || !got.LastAnsweredAt.Equal(expected.LastAnsweredAt) {
		t.Fatalf("reload 时间不一致: %+v != %+v", got, expected)
	}
	if got.LeaseUntil == nil || !got.LeaseUntil.Equal(*expected.LeaseUntil) {
		t.Fatalf("reload 租约不一致: %+v != %+v", got.LeaseUntil, expected.LeaseUntil)
	}
	byFake, ok := reloaded.LookupByFakeIP(testMAC, second.FakeIP)
	if !ok || byFake.Host != "b.example.com" {
		t.Fatalf("reload 后按 fake IP 查找失败: %+v, %v", byFake, ok)
	}

	if _, err := NewCatalog(filepath.Join(dir, "missing.json"), clock.Now); err != nil {
		t.Fatalf("不存在的持久文件应视为空: %v", err)
	}
	clock.Advance(fakeTTL)
	if _, ok := reloaded.LookupByFakeIP(testMAC, first.FakeIP); ok {
		t.Fatal("reload 后到期映射仍可见")
	}
}

func TestCatalog_PersistFailureRollsBack(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, nil)
	path := filepath.Join(t.TempDir(), "not-created", "fake-mappings.json")
	catalog, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	if _, err := catalog.Allocate(compiled, testMAC, "example.com", testDNSServer); !errors.Is(err, ErrPersist) {
		t.Fatalf("持久化失败应返回 ErrPersist: %v", err)
	}
	if _, ok := catalog.Lookup(testMAC, "example.com"); ok {
		t.Fatal("持久化失败后不应保留新映射")
	}
	if len(catalog.Mappings()) != 0 {
		t.Fatal("持久化失败后 catalog 应为空")
	}
}

func TestCatalog_DevicesWithLeases(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 30 * time.Second
	compiled := twoDeviceConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
	})
	onlyBLeased := twoDeviceConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	catalog := newMemoryCatalog(t, clock)
	if _, err := catalog.Allocate(compiled, testMAC, "a.example.com", testDNSServer); err != nil {
		t.Fatalf("allocate a: %v", err)
	}
	if _, err := catalog.Allocate(compiled, testMAC2, "b.com", testDNSServer); err != nil {
		t.Fatalf("allocate b: %v", err)
	}
	if got := catalog.DevicesWithLeases(); len(got) != 0 {
		t.Fatalf("策略有效时不应有租约设备: %v", got)
	}
	if err := catalog.Reconcile(onlyBLeased); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := catalog.DevicesWithLeases()
	if len(got) != 1 || got[0] != testMAC {
		t.Fatalf("租约设备 = %v", got)
	}
	if err := catalog.Reconcile(compiled); err != nil {
		t.Fatalf("reconcile restore: %v", err)
	}
	if got := catalog.DevicesWithLeases(); len(got) != 0 {
		t.Fatalf("策略恢复后不应有租约设备: %v", got)
	}
	if err := catalog.Reconcile(onlyBLeased); err != nil {
		t.Fatalf("reconcile lease again: %v", err)
	}
	clock.Advance(fakeTTL)
	if got := catalog.DevicesWithLeases(); len(got) != 0 {
		t.Fatalf("租约到期后不应有租约设备: %v", got)
	}
}

func TestCatalog_LoadedCorruptFileFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fake-mappings.json")
	if err := os.WriteFile(path, []byte("not-json"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := NewCatalog(path, nil); err == nil {
		t.Fatal("损坏的持久文件应返回错误")
	}
}

func TestCatalog_HostNormalizationOnAllocate(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, nil)
	catalog := newMemoryCatalog(t, clock)
	if _, err := catalog.Allocate(compiled, testMAC, "EXAMPLE.com.", testDNSServer); err != nil {
		t.Fatalf("allocate: %v", err)
	}
	if _, ok := catalog.Lookup(testMAC, "Example.Com."); !ok {
		t.Fatal("Lookup 应规范化 host")
	}
	names := catalog.Mappings()
	if len(names) != 1 || names[0].Host != "example.com" || strings.ToLower(names[0].Host) != names[0].Host {
		t.Fatalf("存储的 host 应规范化: %+v", names)
	}
}
