package dns

import (
	"errors"
	"net/netip"
	"sort"
	"sync"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

var (
	// ErrTxDone 表示事务已经 Commit 或 Rollback。
	ErrTxDone = errors.New("Catalog 事务已结束")
)

type txState uint8

const (
	txActive txState = iota
	txCommitted
	txRolledBack
)

// Tx 是 Catalog 的配置事务；开始后持有 Catalog 锁，直到 Commit 或 Rollback。
type Tx struct {
	mu          sync.Mutex
	catalog     *Catalog
	state       txState
	mappings    map[hostKey]*Mapping
	cursors     map[string]netip.Addr
	revision    uint64
	revisionSet bool
}

// Begin 锁定 Catalog 并保存事务开始前的映射与游标；期间其他 Catalog 操作会阻塞。
// 事务内只能使用 Tx 方法，未结束前不可再次调用 Catalog 的阻塞方法。
func (c *Catalog) Begin() *Tx {
	c.mu.Lock()
	mappings := make(map[hostKey]*Mapping, len(c.byHost))
	for key, mapping := range c.byHost {
		copied := cloneMapping(*mapping)
		mappings[key] = &copied
	}
	cursors := make(map[string]netip.Addr, len(c.cursors))
	for mac, cursor := range c.cursors {
		cursors[mac] = cursor
	}
	return &Tx{
		catalog:     c,
		state:       txActive,
		mappings:    mappings,
		cursors:     cursors,
		revision:    c.revision,
		revisionSet: c.revisionSet,
	}
}

// Reconcile 在事务内按候选配置更新映射。
func (tx *Tx) Reconcile(compiled *config.Compiled) error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.state != txActive {
		return ErrTxDone
	}
	if compiled == nil {
		return ErrNoConfig
	}
	effective := tx.catalog.settings.get(compiled)
	if !effective.valid {
		return ErrInvalidConfig
	}
	return tx.catalog.reconcileLocked(compiled, effective)
}

// DevicesWithLeases 返回事务内仍持有有效租约的设备；不会再次加锁。
func (tx *Tx) DevicesWithLeases() ([]string, error) {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.state != txActive {
		return nil, ErrTxDone
	}
	now := tx.catalog.now()
	devices := make(map[string]struct{})
	for _, mapping := range tx.catalog.byHost {
		if mapping.LeaseUntil != nil && now.Before(*mapping.LeaseUntil) {
			devices[mapping.DeviceMAC] = struct{}{}
		}
	}
	out := make([]string, 0, len(devices))
	for mac := range devices {
		out = append(out, mac)
	}
	sort.Strings(out)
	return out, nil
}

// Rollback 恢复事务开始前的映射与游标并持久化，随后释放 Catalog 锁。
// 持久化失败时返回错误，但内存状态与锁释放仍然生效。
func (tx *Tx) Rollback() error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	switch tx.state {
	case txActive:
	case txRolledBack:
		return nil
	default:
		return ErrTxDone
	}
	catalog := tx.catalog
	catalog.byHost = tx.mappings
	catalog.byFake = make(map[fakeKey]*Mapping, len(tx.mappings))
	for _, mapping := range tx.mappings {
		catalog.byFake[fakeKey{mac: mapping.DeviceMAC, ip: mapping.FakeIP}] = mapping
	}
	catalog.cursors = tx.cursors
	catalog.revision = tx.revision
	catalog.revisionSet = tx.revisionSet
	tx.mappings = nil
	tx.cursors = nil
	tx.state = txRolledBack
	err := catalog.persistLocked()
	catalog.mu.Unlock()
	return err
}

// Commit 保留事务内的修改并释放 Catalog 锁。
func (tx *Tx) Commit() error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	switch tx.state {
	case txActive:
	case txCommitted:
		return nil
	default:
		return ErrTxDone
	}
	tx.mappings = nil
	tx.cursors = nil
	tx.revision = 0
	tx.revisionSet = false
	tx.state = txCommitted
	tx.catalog.mu.Unlock()
	return nil
}
