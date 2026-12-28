package dns

import (
	"net/netip"
	"sync"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

// effectiveDNS 是某个配置快照中与 DNS 数据面相关的参数。
type effectiveDNS struct {
	prefix              netip.Prefix
	fakeTTL             time.Duration
	negativeTTL         time.Duration
	maxQueriesPerSecond int
	revision            uint64
	valid               bool
}

func readEffectiveDNS(compiled *config.Compiled) effectiveDNS {
	if compiled == nil {
		return effectiveDNS{}
	}
	cfg := compiled.Config()
	effective := effectiveDNS{
		fakeTTL:             time.Duration(cfg.DNS.FakeTTL),
		negativeTTL:         time.Duration(cfg.DNS.NegativeTTL),
		maxQueriesPerSecond: cfg.Limits.MaxDNSQueriesPerSecond,
		revision:            cfg.Revision,
	}
	prefix, err := netip.ParsePrefix(cfg.DNS.FakePrefix)
	if err == nil && prefix.Addr().Is4() && prefix.Bits() > 0 {
		effective.prefix = prefix.Masked()
		effective.valid = true
	}
	return effective
}

// settingsCache 以配置快照指针为键缓存解析结果，避免每次查询克隆配置。
type settingsCache struct {
	mu       sync.Mutex
	compiled *config.Compiled
	value    effectiveDNS
}

func (c *settingsCache) get(compiled *config.Compiled) effectiveDNS {
	if compiled == nil {
		return effectiveDNS{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.compiled == compiled {
		return c.value
	}
	c.value = readEffectiveDNS(compiled)
	c.compiled = compiled
	return c.value
}
