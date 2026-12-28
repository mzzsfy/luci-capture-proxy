package dns

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func sameMappings(a, b []Mapping) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].DeviceMAC != b[i].DeviceMAC || a[i].FakeIP != b[i].FakeIP || a[i].Host != b[i].Host {
			return false
		}
		if a[i].DNSServer != b[i].DNSServer || a[i].Source != b[i].Source {
			return false
		}
		if !a[i].CreatedAt.Equal(b[i].CreatedAt) || !a[i].LastAnsweredAt.Equal(b[i].LastAnsweredAt) {
			return false
		}
		if (a[i].LeaseUntil == nil) != (b[i].LeaseUntil == nil) {
			return false
		}
		if a[i].LeaseUntil != nil && !a[i].LeaseUntil.Equal(*b[i].LeaseUntil) {
			return false
		}
	}
	return true
}

func TestCatalog_TxCommitPersistsReconcile(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 30 * time.Second
	active := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
	})
	removed := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	path := filepath.Join(t.TempDir(), "fake-mappings.json")
	catalog, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	mapping, err := catalog.Allocate(active, testMAC, "example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	beforeCursor := catalog.cursors[testMAC]

	tx := catalog.Begin()
	if err := tx.Reconcile(removed); err != nil {
		_ = tx.Rollback()
		t.Fatalf("tx reconcile: %v", err)
	}
	candidate, err := NewCatalog(path, clock.Now)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("reload candidate: %v", err)
	}
	if got, ok := candidate.Lookup(testMAC, "example.com"); !ok || got.LeaseUntil == nil {
		_ = tx.Rollback()
		t.Fatalf("事务中的 Reconcile 应已持久化候选状态: %+v, %v", got, ok)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if !catalog.mu.TryLock() {
		t.Fatal("Commit 应释放 Catalog 锁")
	}
	catalog.mu.Unlock()
	got, ok := catalog.Lookup(testMAC, "example.com")
	if !ok {
		t.Fatal("Commit 后映射丢失")
	}
	if got.FakeIP != mapping.FakeIP || got.DNSServer != mapping.DNSServer {
		t.Fatalf("Commit 后映射字段变化: %+v != %+v", got, mapping)
	}
	if got.LeaseUntil == nil || !got.LeaseUntil.Equal(clock.Now().Add(fakeTTL)) {
		t.Fatalf("Commit 后租约 = %v, want %v", got.LeaseUntil, clock.Now().Add(fakeTTL))
	}
	if catalog.cursors[testMAC] != beforeCursor {
		t.Fatalf("Commit 不应改变游标: %s != %s", catalog.cursors[testMAC], beforeCursor)
	}
	reloaded, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("reload after commit: %v", err)
	}
	if got, ok := reloaded.Lookup(testMAC, "example.com"); !ok || got.LeaseUntil == nil {
		t.Fatalf("Commit 后持久文件应保留租约: %+v, %v", got, ok)
	}
}

func TestCatalog_TxRollbackRestoresMappingsCursorAndDisk(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 30 * time.Second
	prefix := "198.18.0.0/29"
	active := testConfig(t, func(c *config.Config) {
		c.DNS.FakePrefix = prefix
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = []string{".example.com"}
	})
	removed := testConfig(t, func(c *config.Config) {
		c.DNS.FakePrefix = prefix
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	path := filepath.Join(t.TempDir(), "fake-mappings.json")
	catalog, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	if _, err := catalog.Allocate(active, testMAC, "a.example.com", "192.0.2.53:53"); err != nil {
		t.Fatalf("allocate first: %v", err)
	}
	second, err := catalog.Allocate(active, testMAC, "b.example.com", "192.0.2.54:53")
	if err != nil {
		t.Fatalf("allocate second: %v", err)
	}
	beforeMappings := catalog.Mappings()
	beforeCursor := catalog.cursors[testMAC]
	if beforeCursor != second.FakeIP.Next() {
		t.Fatalf("初始游标 = %s, want %s", beforeCursor, second.FakeIP.Next())
	}

	tx := catalog.Begin()
	if err := tx.Reconcile(removed); err != nil {
		_ = tx.Rollback()
		t.Fatalf("tx reconcile: %v", err)
	}
	if got := catalog.byHost[hostKey{mac: testMAC, host: "a.example.com"}]; got == nil || got.LeaseUntil == nil {
		_ = tx.Rollback()
		t.Fatalf("事务中 Reconcile 应设置租约: %+v", got)
	}
	candidate, err := NewCatalog(path, clock.Now)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("reload candidate: %v", err)
	}
	if got, ok := candidate.Lookup(testMAC, "a.example.com"); !ok || got.LeaseUntil == nil {
		_ = tx.Rollback()
		t.Fatalf("候选状态应已持久化: %+v, %v", got, ok)
	}
	// 模拟事务内地址分配推进游标
	catalog.cursors[testMAC] = netip.MustParseAddr("198.18.0.6")

	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if !catalog.mu.TryLock() {
		t.Fatal("Rollback 应释放 Catalog 锁")
	}
	catalog.mu.Unlock()
	afterMappings := catalog.Mappings()
	if !sameMappings(afterMappings, beforeMappings) {
		t.Fatalf("Rollback 后映射未恢复:\n got=%+v\nwant=%+v", afterMappings, beforeMappings)
	}
	if catalog.cursors[testMAC] != beforeCursor {
		t.Fatalf("Rollback 后游标未恢复: %s != %s", catalog.cursors[testMAC], beforeCursor)
	}
	reloaded, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("reload after rollback: %v", err)
	}
	if gotMappings := reloaded.Mappings(); !sameMappings(gotMappings, beforeMappings) {
		t.Fatalf("Rollback 后持久文件未恢复:\n got=%+v\nwant=%+v", gotMappings, beforeMappings)
	}
}

func TestCatalog_TxDevicesWithLeases_OnlyLiveLeasesWithinTransaction(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 10 * time.Second
	active := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
	})
	removed := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	path := filepath.Join(t.TempDir(), "fake-mappings.json")
	catalog, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	if _, err := catalog.Allocate(active, testMAC, "example.com", testDNSServer); err != nil {
		t.Fatalf("allocate: %v", err)
	}

	tx := catalog.Begin()
	if err := tx.Reconcile(removed); err != nil {
		_ = tx.Rollback()
		t.Fatalf("tx reconcile: %v", err)
	}
	devices, err := tx.DevicesWithLeases()
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("tx devices: %v", err)
	}
	if len(devices) != 1 || devices[0] != testMAC {
		_ = tx.Rollback()
		t.Fatalf("事务内有效租约设备 = %v", devices)
	}
	clock.Advance(fakeTTL + time.Second)
	devices, err = tx.DevicesWithLeases()
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("tx devices after expiry: %v", err)
	}
	if len(devices) != 0 {
		_ = tx.Rollback()
		t.Fatalf("过期租约仍返回设备 = %v", devices)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if _, err := tx.DevicesWithLeases(); !errors.Is(err, ErrTxDone) {
		t.Fatalf("事务结束后应返回 ErrTxDone: %v", err)
	}
}

func TestCatalog_TxReconcileFailureCanRollback(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 30 * time.Second
	active := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
	})
	removed := testConfig(t, func(c *config.Config) {
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	path := filepath.Join(t.TempDir(), "fake-mappings.json")
	catalog, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("new catalog: %v", err)
	}
	mapping, err := catalog.Allocate(active, testMAC, "example.com", testDNSServer)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	tx := catalog.Begin()
	if err := tx.Reconcile(removed); err != nil {
		_ = tx.Rollback()
		t.Fatalf("tx reconcile candidate: %v", err)
	}
	if err := tx.Reconcile(nil); !errors.Is(err, ErrNoConfig) {
		_ = tx.Rollback()
		t.Fatalf("非法候选配置应返回 ErrNoConfig: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if !catalog.mu.TryLock() {
		t.Fatal("Rollback 应释放 Catalog 锁")
	}
	catalog.mu.Unlock()
	got, ok := catalog.Lookup(testMAC, "example.com")
	if !ok {
		t.Fatal("Rollback 后映射丢失")
	}
	if got.LeaseUntil != nil {
		t.Fatalf("Rollback 应恢复到事务前无租约状态: %+v", got)
	}
	if got.FakeIP != mapping.FakeIP {
		t.Fatalf("Rollback 后 fake IP 变化: %s != %s", got.FakeIP, mapping.FakeIP)
	}
	reloaded, err := NewCatalog(path, clock.Now)
	if err != nil {
		t.Fatalf("reload after rollback: %v", err)
	}
	if reloadedGot, ok := reloaded.Lookup(testMAC, "example.com"); !ok || reloadedGot.LeaseUntil != nil {
		t.Fatalf("Rollback 后持久文件应恢复原状态: %+v, %v", reloadedGot, ok)
	}
}

func TestCatalog_TxBlocksLookupAndAllocate(t *testing.T) {
	clock := newTestClock()
	compiled := testConfig(t, func(c *config.Config) {
		c.Devices[0].Policies = []string{".example.com"}
	})
	catalog := newMemoryCatalog(t, clock)
	if _, err := catalog.Allocate(compiled, testMAC, "a.example.com", testDNSServer); err != nil {
		t.Fatalf("allocate: %v", err)
	}
	tx := catalog.Begin()
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if catalog.mu.TryLock() {
		catalog.mu.Unlock()
		t.Fatal("Begin 应持有 Catalog 锁")
	}

	lookupStarted := make(chan struct{})
	lookupDone := make(chan bool, 1)
	go func() {
		close(lookupStarted)
		_, ok := catalog.Lookup(testMAC, "a.example.com")
		lookupDone <- ok
	}()
	allocateStarted := make(chan struct{})
	allocateDone := make(chan error, 1)
	go func() {
		close(allocateStarted)
		_, err := catalog.Allocate(compiled, testMAC, "b.example.com", testDNSServer)
		allocateDone <- err
	}()
	<-lookupStarted
	<-allocateStarted
	select {
	case <-lookupDone:
		t.Fatal("事务期间 Lookup 不应完成")
	case <-allocateDone:
		t.Fatal("事务期间 Allocate 不应完成")
	case <-time.After(100 * time.Millisecond):
	}

	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	committed = true
	select {
	case ok := <-lookupDone:
		if !ok {
			t.Fatal("Commit 后 Lookup 应能找到映射")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Commit 后 Lookup 未恢复")
	}
	select {
	case err := <-allocateDone:
		if err != nil {
			t.Fatalf("Commit 后 Allocate: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Commit 后 Allocate 未恢复")
	}
	if _, ok := catalog.Lookup(testMAC, "b.example.com"); !ok {
		t.Fatal("Commit 后 Allocate 结果应生效")
	}
}

func TestCatalog_TxFinishedGuards(t *testing.T) {
	compiled := testConfig(t, nil)
	catalog := newMemoryCatalog(t, newTestClock())

	tx := catalog.Begin()
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("重复 Rollback 应幂等: %v", err)
	}
	if err := tx.Commit(); !errors.Is(err, ErrTxDone) {
		t.Fatalf("Rollback 后 Commit 应返回 ErrTxDone: %v", err)
	}
	if err := tx.Reconcile(compiled); !errors.Is(err, ErrTxDone) {
		t.Fatalf("Rollback 后 Reconcile 应返回 ErrTxDone: %v", err)
	}

	tx = catalog.Begin()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("重复 Commit 应幂等: %v", err)
	}
	if err := tx.Rollback(); !errors.Is(err, ErrTxDone) {
		t.Fatalf("Commit 后 Rollback 应返回 ErrTxDone: %v", err)
	}
	if err := tx.Reconcile(compiled); !errors.Is(err, ErrTxDone) {
		t.Fatalf("Commit 后 Reconcile 应返回 ErrTxDone: %v", err)
	}
	if !catalog.mu.TryLock() {
		t.Fatal("事务结束后 Catalog 锁应已释放")
	}
	catalog.mu.Unlock()
	if err := catalog.Reconcile(compiled); err != nil {
		t.Fatalf("事务结束后原有 Reconcile API 应可用: %v", err)
	}
}
