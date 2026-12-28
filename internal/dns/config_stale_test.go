package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func TestCatalog_StaleSnapshotAfterPolicyRemoval(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 30 * time.Second
	oldCompiled := testConfig(t, func(c *config.Config) {
		c.Revision = 1
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = []string{".example.com"}
	})
	newCompiled := testConfig(t, func(c *config.Config) {
		c.Revision = 2
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = nil
	})
	catalog := newMemoryCatalog(t, clock)
	if err := catalog.Reconcile(oldCompiled); err != nil {
		t.Fatalf("初始 reconcile: %v", err)
	}
	mapping, err := catalog.Allocate(oldCompiled, testMAC, "a.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("初始 allocate: %v", err)
	}
	clock.Advance(time.Minute)

	tx := catalog.Begin()
	if err := tx.Reconcile(newCompiled); err != nil {
		_ = tx.Rollback()
		t.Fatalf("事务 reconcile: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("提交事务: %v", err)
	}
	expectedLease := clock.Now().Add(fakeTTL)
	leased, ok := catalog.Lookup(testMAC, "a.example.com")
	if !ok || leased.LeaseUntil == nil || !leased.LeaseUntil.Equal(expectedLease) {
		t.Fatalf("新配置应使映射进入租约: %+v, %v", leased, ok)
	}

	if _, err := catalog.Allocate(oldCompiled, testMAC, "a.example.com", "192.0.2.99:53"); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("旧快照不得清除租约: %v", err)
	}
	if _, err := catalog.Allocate(oldCompiled, testMAC, "b.example.com", testDNSServer); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("旧快照不得新建映射: %v", err)
	}
	if err := catalog.Reconcile(oldCompiled); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("旧快照 Reconcile 应被拒绝: %v", err)
	}
	tx = catalog.Begin()
	if err := tx.Reconcile(oldCompiled); !errors.Is(err, ErrStaleConfig) {
		_ = tx.Rollback()
		t.Fatalf("事务内旧快照 Reconcile 应被拒绝: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("回滚失败: %v", err)
	}

	after, ok := catalog.Lookup(testMAC, "a.example.com")
	if !ok {
		t.Fatal("租约映射丢失")
	}
	if after.FakeIP != mapping.FakeIP || after.DNSServer != mapping.DNSServer {
		t.Fatalf("旧快照改动了映射: %+v, want %+v", after, mapping)
	}
	if after.LeaseUntil == nil || !after.LeaseUntil.Equal(expectedLease) {
		t.Fatalf("租约被旧快照清除: %v, want %v", after.LeaseUntil, expectedLease)
	}
	if !after.LastAnsweredAt.Equal(mapping.LastAnsweredAt) {
		t.Fatalf("旧快照刷新了最后应答时间: %v, want %v", after.LastAnsweredAt, mapping.LastAnsweredAt)
	}
	if got := catalog.Mappings(); len(got) != 1 {
		t.Fatalf("旧快照新建了映射: %+v", got)
	}
	if _, err := catalog.Allocate(newCompiled, testMAC, "a.example.com", testDNSServer); !errors.Is(err, ErrNoPolicy) {
		t.Fatalf("新策略应拒绝分配: %v", err)
	}
}

func TestCatalog_StaleSnapshotAfterPrefixChange(t *testing.T) {
	clock := newTestClock()
	fakeTTL := 30 * time.Second
	oldPrefix := "198.18.0.0/16"
	newPrefix := "198.19.0.0/24"
	oldCompiled := testConfig(t, func(c *config.Config) {
		c.Revision = 1
		c.DNS.FakePrefix = oldPrefix
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = []string{".example.com"}
	})
	newCompiled := testConfig(t, func(c *config.Config) {
		c.Revision = 2
		c.DNS.FakePrefix = newPrefix
		c.DNS.FakeTTL = config.Duration(fakeTTL)
		c.Devices[0].Policies = []string{".example.com"}
	})
	catalog := newMemoryCatalog(t, clock)
	if err := catalog.Reconcile(oldCompiled); err != nil {
		t.Fatalf("初始 reconcile: %v", err)
	}
	oldMapping, err := catalog.Allocate(oldCompiled, testMAC, "a.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("初始 allocate: %v", err)
	}

	tx := catalog.Begin()
	if err := tx.Reconcile(newCompiled); err != nil {
		_ = tx.Rollback()
		t.Fatalf("事务 reconcile: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("提交事务: %v", err)
	}
	if got := catalog.Mappings(); len(got) != 0 {
		t.Fatalf("前缀变更后旧映射应被清理: %+v", got)
	}

	if _, err := catalog.Allocate(oldCompiled, testMAC, "a.example.com", testDNSServer); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("旧快照不得使用旧前缀新建映射: %v", err)
	}
	if got := catalog.Mappings(); len(got) != 0 {
		t.Fatalf("旧快照重建了映射: %+v", got)
	}
	newMapping, err := catalog.Allocate(newCompiled, testMAC, "a.example.com", testDNSServer)
	if err != nil {
		t.Fatalf("新快照 allocate: %v", err)
	}
	prefix := netip.MustParsePrefix(newPrefix)
	if !prefix.Contains(newMapping.FakeIP) {
		t.Fatalf("新映射未使用新前缀: %s", newMapping.FakeIP)
	}
	if netip.MustParsePrefix(oldPrefix).Contains(newMapping.FakeIP) {
		t.Fatalf("新映射仍使用旧前缀: %s", newMapping.FakeIP)
	}
	if oldMapping.FakeIP == newMapping.FakeIP {
		t.Fatalf("前缀变更后复用了旧地址: %s", newMapping.FakeIP)
	}
}

func TestCatalog_TxRollbackRestoresRevision(t *testing.T) {
	clock := newTestClock()
	oldCompiled := testConfig(t, func(c *config.Config) {
		c.Revision = 1
	})
	newCompiled := testConfig(t, func(c *config.Config) {
		c.Revision = 2
	})
	catalog := newMemoryCatalog(t, clock)
	if err := catalog.Reconcile(oldCompiled); err != nil {
		t.Fatalf("初始 reconcile: %v", err)
	}
	tx := catalog.Begin()
	if err := tx.Reconcile(newCompiled); err != nil {
		_ = tx.Rollback()
		t.Fatalf("事务 reconcile: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("回滚失败: %v", err)
	}

	if _, err := catalog.Allocate(oldCompiled, testMAC, "example.com", testDNSServer); err != nil {
		t.Fatalf("回滚后旧版本快照应重新有效: %v", err)
	}
	if err := catalog.CheckRevision(newCompiled.Config().Revision); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("回滚后新版本快照应过期: %v", err)
	}
	if _, err := catalog.Allocate(newCompiled, testMAC, "example.com", testDNSServer); !errors.Is(err, ErrStaleConfig) {
		t.Fatalf("回滚后新版本快照不得分配: %v", err)
	}
}

type staleHandlerResult struct {
	response []byte
	err      error
}

func TestHandler_StaleSnapshotAfterConfigCommit(t *testing.T) {
	const (
		oldPrefix = "198.18.0.0/16"
		newPrefix = "198.19.0.0/24"
	)
	fakeTTL := 30 * time.Second
	tests := []struct {
		name       string
		mutate     func(*config.Config)
		wantFake   bool
		wantPrefix string
	}{
		{
			name:   "策略移除",
			mutate: func(c *config.Config) { c.Devices[0].Policies = nil },
		},
		{
			name:   "关闭抓包",
			mutate: func(c *config.Config) { c.CaptureEnabled = false },
		},
		{
			name:       "fake前缀变更",
			mutate:     func(c *config.Config) { c.DNS.FakePrefix = newPrefix },
			wantFake:   true,
			wantPrefix: newPrefix,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := newTestClock()
			oldCompiled := testConfig(t, func(c *config.Config) {
				c.Revision = 1
				c.DNS.FakePrefix = oldPrefix
				c.DNS.FakeTTL = config.Duration(fakeTTL)
			})
			newCompiled := testConfig(t, func(c *config.Config) {
				c.Revision = 2
				c.DNS.FakePrefix = oldPrefix
				c.DNS.FakeTTL = config.Duration(fakeTTL)
				tt.mutate(c)
			})
			catalog := newMemoryCatalog(t, clock)
			if err := catalog.Reconcile(oldCompiled); err != nil {
				t.Fatalf("初始 reconcile: %v", err)
			}
			initial, err := catalog.Allocate(oldCompiled, testMAC, "example.com", testDNSServer)
			if err != nil {
				t.Fatalf("初始 allocate: %v", err)
			}
			if initial.LeaseUntil != nil {
				t.Fatalf("初始映射不应有租约: %+v", initial)
			}
			clock.Advance(time.Minute)

			upstream := startUDPUpstream(t, func(query []byte) []byte {
				return realAReply(query, net.ParseIP(testRealIPv4), 60)
			})
			var calls atomic.Int32
			oldSnapshotTaken := make(chan struct{})
			handler := NewHandler(HandlerConfig{
				MAC:     testMAC,
				Catalog: catalog,
				Config: func() *config.Compiled {
					if calls.Add(1) == 1 {
						close(oldSnapshotTaken)
						return oldCompiled
					}
					return newCompiled
				},
				Forwarder: &Forwarder{Timeout: time.Second},
				Now:       clock.Now,
			})
			query := newQuery(t, "example.com", dns.TypeA)

			tx := catalog.Begin()
			committed := false
			defer func() {
				if !committed {
					_ = tx.Rollback()
				}
			}()
			resultCh := make(chan staleHandlerResult, 1)
			go func() {
				response, err := handler.Handle(context.Background(), networkUDP, query, upstream.addr)
				resultCh <- staleHandlerResult{response: response, err: err}
			}()
			select {
			case <-oldSnapshotTaken:
			case <-time.After(2 * time.Second):
				t.Fatal("Handler 未取得旧快照")
			}
			if err := tx.Reconcile(newCompiled); err != nil {
				t.Fatalf("事务 reconcile: %v", err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatalf("提交事务: %v", err)
			}
			committed = true

			var result staleHandlerResult
			select {
			case result = <-resultCh:
			case <-time.After(3 * time.Second):
				t.Fatal("Handler 旧快照查询未在期限内完成")
			}
			if result.err != nil {
				t.Fatalf("处理查询: %v", result.err)
			}
			response := unpackMsg(t, result.response)
			record := requireARecord(t, response)
			mapping, ok := catalog.Lookup(testMAC, "example.com")
			if !ok {
				t.Fatal("查询后映射丢失")
			}
			if tt.wantFake {
				prefix := netip.MustParsePrefix(tt.wantPrefix)
				ip, _ := netip.AddrFromSlice(record.A)
				if !prefix.Contains(ip) {
					t.Fatalf("并发查询应使用新前缀 fake A: %v", record.A)
				}
				if upstream.queries.Load() != 0 {
					t.Fatalf("新策略仍匹配，不应转发上游: %d", upstream.queries.Load())
				}
				if !prefix.Contains(mapping.FakeIP) || mapping.LeaseUntil != nil {
					t.Fatalf("新映射异常: %+v", mapping)
				}
				if !mapping.LastAnsweredAt.Equal(clock.Now()) {
					t.Fatalf("新映射应答时间 = %v, want %v", mapping.LastAnsweredAt, clock.Now())
				}
				if got := catalog.Mappings(); len(got) != 1 {
					t.Fatalf("映射数量 = %d, want 1", len(got))
				}
				return
			}

			if !record.A.Equal(net.ParseIP(testRealIPv4)) {
				t.Fatalf("旧策略不得复活，应转发真实 A: %v", record.A)
			}
			if upstream.queries.Load() != 1 {
				t.Fatalf("应转发一次上游: %d", upstream.queries.Load())
			}
			expectedLease := clock.Now().Add(fakeTTL)
			if mapping.FakeIP != initial.FakeIP || mapping.DNSServer != initial.DNSServer {
				t.Fatalf("旧快照改动了映射: %+v, want %+v", mapping, initial)
			}
			if mapping.LeaseUntil == nil || !mapping.LeaseUntil.Equal(expectedLease) {
				t.Fatalf("旧快照清除了租约: %v, want %v", mapping.LeaseUntil, expectedLease)
			}
			if !mapping.LastAnsweredAt.Equal(initial.LastAnsweredAt) {
				t.Fatalf("旧快照刷新了最后应答时间: %v, want %v", mapping.LastAnsweredAt, initial.LastAnsweredAt)
			}
			if got := catalog.Mappings(); len(got) != 1 {
				t.Fatalf("旧快照新建了映射: %+v", got)
			}
		})
	}
}

func TestHandler_StaleSnapshotDoesNotAnswerNODATAFromOldPolicy(t *testing.T) {
	clock := newTestClock()
	oldCompiled := testConfig(t, func(c *config.Config) {
		c.Revision = 1
		c.DNS.NegativeTTL = config.Duration(15 * time.Second)
	})
	newCompiled := testConfig(t, func(c *config.Config) {
		c.Revision = 2
		c.DNS.NegativeTTL = config.Duration(15 * time.Second)
		c.Devices[0].Policies = nil
	})
	catalog := newMemoryCatalog(t, clock)
	if err := catalog.Reconcile(oldCompiled); err != nil {
		t.Fatalf("初始 reconcile: %v", err)
	}
	upstream := startUDPUpstream(t, func(query []byte) []byte {
		return refusedReply(query)
	})
	var calls atomic.Int32
	oldSnapshotTaken := make(chan struct{})
	handler := NewHandler(HandlerConfig{
		MAC:     testMAC,
		Catalog: catalog,
		Config: func() *config.Compiled {
			if calls.Add(1) == 1 {
				close(oldSnapshotTaken)
				return oldCompiled
			}
			return newCompiled
		},
		Forwarder: &Forwarder{Timeout: time.Second},
		Now:       clock.Now,
	})
	query := newQuery(t, "example.com", dns.TypeAAAA)

	tx := catalog.Begin()
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	resultCh := make(chan staleHandlerResult, 1)
	go func() {
		response, err := handler.Handle(context.Background(), networkUDP, query, upstream.addr)
		resultCh <- staleHandlerResult{response: response, err: err}
	}()
	select {
	case <-oldSnapshotTaken:
	case <-time.After(2 * time.Second):
		t.Fatal("Handler 未取得旧快照")
	}
	if err := tx.Reconcile(newCompiled); err != nil {
		t.Fatalf("事务 reconcile: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("提交事务: %v", err)
	}
	committed = true

	var result staleHandlerResult
	select {
	case result = <-resultCh:
	case <-time.After(3 * time.Second):
		t.Fatal("Handler 旧快照查询未在期限内完成")
	}
	if result.err != nil {
		t.Fatalf("处理查询: %v", result.err)
	}
	response := unpackMsg(t, result.response)
	if response.Rcode != dns.RcodeRefused {
		t.Fatalf("应转发上游拒绝应答，而不是旧策略 NODATA: %+v", response)
	}
	if upstream.queries.Load() != 1 {
		t.Fatalf("应转发一次上游: %d", upstream.queries.Load())
	}
}
