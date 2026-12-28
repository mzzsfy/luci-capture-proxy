package dns

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
)

const (
	fakeMappingVersion = 1
	// SourceAQuery 表示映射由策略域名的 A 查询创建。
	SourceAQuery = "a-query"
)

var (
	// ErrPoolExhausted 表示当前设备的 fake 地址池已耗尽。
	ErrPoolExhausted = errors.New("fake IP 池耗尽")
	// ErrPersist 表示 fake 映射持久化失败。
	ErrPersist = errors.New("fake 映射持久化失败")
	// ErrNoPolicy 表示域名不在设备的生效策略内。
	ErrNoPolicy = errors.New("域名不在设备策略内")
	// ErrNoConfig 表示缺少配置快照。
	ErrNoConfig = errors.New("缺少配置快照")
	// ErrInvalidConfig 表示配置中的 fake 前缀不可用。
	ErrInvalidConfig = errors.New("fake 前缀配置非法")
	// ErrStaleConfig 表示传入的配置快照不是 Catalog 当前版本。
	ErrStaleConfig = errors.New("配置快照已过期")
)

// Mapping 是设备、fake IP 与 host 的绑定。
type Mapping struct {
	DeviceMAC      string     `json:"device_mac"`
	FakeIP         netip.Addr `json:"fake_ip"`
	Host           string     `json:"host"`
	DNSServer      string     `json:"dns_server"`
	Source         string     `json:"source"`
	CreatedAt      time.Time  `json:"created_at"`
	LastAnsweredAt time.Time  `json:"last_answered_at"`
	LeaseUntil     *time.Time `json:"lease_until,omitempty"`
}

type hostKey struct {
	mac  string
	host string
}

type fakeKey struct {
	mac string
	ip  netip.Addr
}

type persistedCatalog struct {
	Version  int       `json:"version"`
	Mappings []Mapping `json:"mappings"`
}

// Catalog 保存 fake 映射，支持内存模式与 JSON 原子持久化。
type Catalog struct {
	mu          sync.Mutex
	path        string
	now         func() time.Time
	byHost      map[hostKey]*Mapping
	byFake      map[fakeKey]*Mapping
	cursors     map[string]netip.Addr
	settings    settingsCache
	revision    uint64
	revisionSet bool
}

// NewCatalog 加载持久文件；路径为空时仅使用内存。
func NewCatalog(path string, now func() time.Time) (*Catalog, error) {
	if now == nil {
		now = time.Now
	}
	catalog := &Catalog{
		path:    path,
		now:     now,
		byHost:  make(map[hostKey]*Mapping),
		byFake:  make(map[fakeKey]*Mapping),
		cursors: make(map[string]netip.Addr),
	}
	if path == "" {
		return catalog, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return catalog, nil
		}
		return nil, fmt.Errorf("读取 fake 映射: %w", err)
	}
	var file persistedCatalog
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("解析 fake 映射: %w", err)
	}
	if file.Version != fakeMappingVersion {
		return nil, fmt.Errorf("不支持的 fake 映射版本: %d", file.Version)
	}
	for i := range file.Mappings {
		mapping := file.Mappings[i]
		mac, err := config.NormalizeMAC(mapping.DeviceMAC)
		if err != nil {
			return nil, fmt.Errorf("fake 映射 %d: %w", i, err)
		}
		mapping.DeviceMAC = mac
		host, err := domain.NormalizeHost(mapping.Host)
		if err != nil {
			return nil, fmt.Errorf("fake 映射 %d: %w", i, err)
		}
		mapping.Host = host
		if !mapping.FakeIP.Is4() {
			return nil, fmt.Errorf("fake 映射 %d: fake IP 非法: %s", i, mapping.FakeIP)
		}
		if _, err := netip.ParseAddrPort(mapping.DNSServer); err != nil {
			return nil, fmt.Errorf("fake 映射 %d: DNS 服务器非法: %w", i, err)
		}
		if mapping.Source == "" {
			mapping.Source = SourceAQuery
		}
		key := hostKey{mac: mapping.DeviceMAC, host: mapping.Host}
		if _, exists := catalog.byHost[key]; exists {
			return nil, fmt.Errorf("fake 映射 %d: host 重复", i)
		}
		fkey := fakeKey{mac: mapping.DeviceMAC, ip: mapping.FakeIP}
		if _, exists := catalog.byFake[fkey]; exists {
			return nil, fmt.Errorf("fake 映射 %d: fake IP 重复", i)
		}
		stored := mapping
		catalog.byHost[key] = &stored
		catalog.byFake[fkey] = &stored
	}
	return catalog, nil
}

// Lookup 按设备与 host 查找映射。
func (c *Catalog) Lookup(mac, host string) (Mapping, bool) {
	normalized, err := domain.NormalizeHost(host)
	if err != nil {
		return Mapping{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(c.now())
	mapping, ok := c.byHost[hostKey{mac: mac, host: normalized}]
	if !ok {
		return Mapping{}, false
	}
	return cloneMapping(*mapping), true
}

// LookupByFakeIP 按设备与 fake IP 查找映射。
func (c *Catalog) LookupByFakeIP(mac string, ip netip.Addr) (Mapping, bool) {
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if !ip.Is4() {
		return Mapping{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(c.now())
	mapping, ok := c.byFake[fakeKey{mac: mac, ip: ip}]
	if !ok {
		return Mapping{}, false
	}
	return cloneMapping(*mapping), true
}

// Allocate 为策略内的设备与 host 分配或复用映射。
func (c *Catalog) Allocate(compiled *config.Compiled, mac, host, dnsServer string) (Mapping, error) {
	normalized, err := domain.NormalizeHost(host)
	if err != nil {
		return Mapping{}, err
	}
	if compiled == nil {
		return Mapping{}, ErrNoConfig
	}
	if _, err := netip.ParseAddrPort(dnsServer); err != nil {
		return Mapping{}, fmt.Errorf("原始 DNS 服务器 %q: %w", dnsServer, err)
	}
	effective := c.settings.get(compiled)
	if !effective.valid {
		return Mapping{}, ErrInvalidConfig
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkRevisionLocked(effective.revision); err != nil {
		return Mapping{}, err
	}
	if !compiled.MatchPolicy(mac, normalized) {
		return Mapping{}, ErrNoPolicy
	}
	now := c.now()

	var rollback []func()
	for _, mapping := range c.byHost {
		if !leaseExpired(mapping, now) {
			continue
		}
		expired := mapping
		c.removeLocked(expired)
		rollback = append(rollback, func() { c.addLocked(expired) })
	}
	undo := func() {
		for i := len(rollback) - 1; i >= 0; i-- {
			rollback[i]()
		}
	}

	key := hostKey{mac: mac, host: normalized}
	existing := c.byHost[key]
	if existing != nil && !effective.prefix.Contains(existing.FakeIP) {
		removed := existing
		c.removeLocked(removed)
		rollback = append(rollback, func() { c.addLocked(removed) })
		existing = nil
	}
	if existing != nil {
		previous := cloneMapping(*existing)
		existing.LeaseUntil = nil
		existing.LastAnsweredAt = now
		if err := c.persistLocked(); err != nil {
			*existing = previous
			undo()
			return Mapping{}, err
		}
		return cloneMapping(*existing), nil
	}

	ip, ok := c.allocateIPLocked(mac, effective.prefix)
	if !ok {
		undo()
		return Mapping{}, ErrPoolExhausted
	}
	mapping := &Mapping{
		DeviceMAC:      mac,
		FakeIP:         ip,
		Host:           normalized,
		DNSServer:      dnsServer,
		Source:         SourceAQuery,
		CreatedAt:      now,
		LastAnsweredAt: now,
	}
	c.addLocked(mapping)
	if err := c.persistLocked(); err != nil {
		c.removeLocked(mapping)
		undo()
		return Mapping{}, err
	}
	return cloneMapping(*mapping), nil
}

// Reconcile 按当前配置清理映射并维护策略失效后的租约。
func (c *Catalog) Reconcile(compiled *config.Compiled) error {
	if compiled == nil {
		return ErrNoConfig
	}
	effective := c.settings.get(compiled)
	if !effective.valid {
		return ErrInvalidConfig
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reconcileLocked(compiled, effective)
}

func (c *Catalog) reconcileLocked(compiled *config.Compiled, effective effectiveDNS) error {
	if c.revisionSet && effective.revision < c.revision {
		return ErrStaleConfig
	}
	now := c.now()
	next := make(map[hostKey]*Mapping, len(c.byHost))
	changed := false
	for key, mapping := range c.byHost {
		if leaseExpired(mapping, now) {
			changed = true
			continue
		}
		if _, ok := compiled.DeviceByMAC(mapping.DeviceMAC); !ok {
			changed = true
			continue
		}
		if !effective.prefix.Contains(mapping.FakeIP) {
			changed = true
			continue
		}
		copied := cloneMapping(*mapping)
		if compiled.MatchPolicy(copied.DeviceMAC, copied.Host) {
			if copied.LeaseUntil != nil {
				copied.LeaseUntil = nil
				changed = true
			}
		} else if copied.LeaseUntil == nil {
			until := now.Add(effective.fakeTTL)
			copied.LeaseUntil = &until
			changed = true
		}
		next[key] = &copied
	}
	if changed {
		if err := c.persistMappingsLocked(next); err != nil {
			return err
		}
		c.replaceLocked(next)
	}
	c.revision = effective.revision
	c.revisionSet = true
	return nil
}

// CheckRevision 校验配置快照版本是否与 Catalog 当前版本一致。
func (c *Catalog) CheckRevision(revision uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.checkRevisionLocked(revision)
}

func (c *Catalog) checkRevisionLocked(revision uint64) error {
	if c.revisionSet && revision != c.revision {
		return ErrStaleConfig
	}
	return nil
}

// DevicesWithLeases 返回仍有有效租约的设备 MAC。
func (c *Catalog) DevicesWithLeases() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(c.now())
	devices := make(map[string]struct{})
	for _, mapping := range c.byHost {
		if mapping.LeaseUntil != nil {
			devices[mapping.DeviceMAC] = struct{}{}
		}
	}
	out := make([]string, 0, len(devices))
	for mac := range devices {
		out = append(out, mac)
	}
	sort.Strings(out)
	return out
}

// Mappings 返回当前全部映射的快照。
func (c *Catalog) Mappings() []Mapping {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneExpiredLocked(c.now())
	out := make([]Mapping, 0, len(c.byHost))
	for _, mapping := range c.byHost {
		out = append(out, cloneMapping(*mapping))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeviceMAC != out[j].DeviceMAC {
			return out[i].DeviceMAC < out[j].DeviceMAC
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func (c *Catalog) allocateIPLocked(mac string, prefix netip.Prefix) (netip.Addr, bool) {
	first, last, ok := usableRange(prefix)
	if !ok {
		return netip.Addr{}, false
	}
	start := first
	if cursor, ok := c.cursors[mac]; ok && prefix.Contains(cursor) && !cursor.Less(first) && !last.Less(cursor) {
		start = cursor
	}
	candidate := start
	for {
		if _, used := c.byFake[fakeKey{mac: mac, ip: candidate}]; !used {
			c.cursors[mac] = nextInRange(candidate, first, last)
			return candidate, true
		}
		candidate = nextInRange(candidate, first, last)
		if candidate == start {
			return netip.Addr{}, false
		}
	}
}

func nextInRange(current, first, last netip.Addr) netip.Addr {
	if current == last {
		return first
	}
	return current.Next()
}

func usableRange(prefix netip.Prefix) (netip.Addr, netip.Addr, bool) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return netip.Addr{}, netip.Addr{}, false
	}
	prefix = prefix.Masked()
	bits := prefix.Bits()
	if bits <= 0 || bits > 32 {
		return netip.Addr{}, netip.Addr{}, false
	}
	base := uint64(binary.BigEndian.Uint32(prefix.Addr().AsSlice()))
	size := uint64(1) << uint(32-bits)
	first := base
	last := base + size - 1
	if bits < 31 {
		first++
		last--
	}
	if first > last {
		return netip.Addr{}, netip.Addr{}, false
	}
	return addrFromUint32(uint32(first)), addrFromUint32(uint32(last)), true
}

func addrFromUint32(value uint32) netip.Addr {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], value)
	return netip.AddrFrom4(raw)
}

func leaseExpired(mapping *Mapping, now time.Time) bool {
	return mapping.LeaseUntil != nil && !now.Before(*mapping.LeaseUntil)
}

func (c *Catalog) pruneExpiredLocked(now time.Time) {
	changed := false
	for _, mapping := range c.byHost {
		if leaseExpired(mapping, now) {
			c.removeLocked(mapping)
			changed = true
		}
	}
	if changed {
		_ = c.persistLocked()
	}
}

func (c *Catalog) addLocked(mapping *Mapping) {
	c.byHost[hostKey{mac: mapping.DeviceMAC, host: mapping.Host}] = mapping
	c.byFake[fakeKey{mac: mapping.DeviceMAC, ip: mapping.FakeIP}] = mapping
}

func (c *Catalog) removeLocked(mapping *Mapping) {
	delete(c.byHost, hostKey{mac: mapping.DeviceMAC, host: mapping.Host})
	key := fakeKey{mac: mapping.DeviceMAC, ip: mapping.FakeIP}
	if current, ok := c.byFake[key]; ok && current == mapping {
		delete(c.byFake, key)
	}
}

func (c *Catalog) replaceLocked(next map[hostKey]*Mapping) {
	c.byHost = next
	c.byFake = make(map[fakeKey]*Mapping, len(next))
	for _, mapping := range next {
		c.byFake[fakeKey{mac: mapping.DeviceMAC, ip: mapping.FakeIP}] = mapping
	}
}

func (c *Catalog) persistLocked() error {
	return c.persistMappingsLocked(c.byHost)
}

func (c *Catalog) persistMappingsLocked(mappings map[hostKey]*Mapping) error {
	if c.path == "" {
		return nil
	}
	list := make([]Mapping, 0, len(mappings))
	for _, mapping := range mappings {
		list = append(list, cloneMapping(*mapping))
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].DeviceMAC != list[j].DeviceMAC {
			return list[i].DeviceMAC < list[j].DeviceMAC
		}
		return list[i].Host < list[j].Host
	})
	raw, err := json.Marshal(persistedCatalog{Version: fakeMappingVersion, Mappings: list})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	dir := filepath.Dir(c.path)
	temp, err := os.CreateTemp(dir, ".fake-mappings-*")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	tempName := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}
	if _, err := temp.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	if err := os.Rename(tempName, c.path); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("%w: %v", ErrPersist, err)
	}
	return nil
}

func cloneMapping(mapping Mapping) Mapping {
	out := mapping
	if mapping.LeaseUntil != nil {
		lease := *mapping.LeaseUntil
		out.LeaseUntil = &lease
	}
	return out
}
