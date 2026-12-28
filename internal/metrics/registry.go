// Package metrics 提供线程安全的命名计数器。
package metrics

import (
	"sync"
	"sync/atomic"
)

// 概览与运行状态使用的计数名。
const (
	MITM            = "mitm"
	Passthrough     = "passthrough"
	H2              = "h2"
	IPSAN           = "ip_san"
	Fake            = "fake"
	SNI             = "sni"
	Host            = "host"
	ECH             = "ech"
	WebSocket       = "websocket"
	QUICRejected    = "quic_rejected"
	UpstreamFailure = "upstream_failure"
	ConfigFailure   = "config_failure"
	NftFailure      = "nft_failure"
)

// 按插件 ID 形成计数名时使用的片段。
const (
	PluginCounterPrefix = "tls_plugin"
	pluginHitSuffix     = "hit"
	pluginFailureSuffix = "failure"
	pluginSeparator     = "."
)

// PluginHitName 返回插件命中计数名。
func PluginHitName(pluginID string) string {
	return pluginCounterName(pluginID, pluginHitSuffix)
}

// PluginFailureName 返回插件失败计数名。
func PluginFailureName(pluginID string) string {
	return pluginCounterName(pluginID, pluginFailureSuffix)
}

func pluginCounterName(pluginID, outcome string) string {
	return PluginCounterPrefix + pluginSeparator + pluginID + pluginSeparator + outcome
}

// Registry 是并发安全的命名计数器集合；零值可用。
type Registry struct {
	counters sync.Map
}

// NewRegistry 创建空计数器集合。
func NewRegistry() *Registry {
	return &Registry{}
}

// Inc 对命名计数器加一。
func (r *Registry) Inc(name string) {
	r.counter(name).Add(1)
}

// Add 对命名计数器增加 delta。
func (r *Registry) Add(name string, delta int64) {
	r.counter(name).Add(delta)
}

// Snapshot 返回计数器当前值的独立副本。
func (r *Registry) Snapshot() map[string]int64 {
	snapshot := make(map[string]int64)
	r.counters.Range(func(key, value any) bool {
		snapshot[key.(string)] = value.(*atomic.Int64).Load()
		return true
	})
	return snapshot
}

func (r *Registry) counter(name string) *atomic.Int64 {
	if value, ok := r.counters.Load(name); ok {
		return value.(*atomic.Int64)
	}
	created := &atomic.Int64{}
	actual, _ := r.counters.LoadOrStore(name, created)
	return actual.(*atomic.Int64)
}
