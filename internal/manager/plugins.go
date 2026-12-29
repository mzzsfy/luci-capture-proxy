package manager

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
	"github.com/mzzsfy/luci-capture-proxy/internal/pluginregistry"
	"github.com/mzzsfy/luci-capture-proxy/internal/proxy"
	"github.com/mzzsfy/luci-capture-proxy/internal/tlsverify"
)

const pluginInitializationFailedReason = "插件初始化失败"

type pluginDataMeta struct {
	Version string `json:"version"`
	Source  string `json:"source"`
}

type pluginEntry struct {
	info       pluginregistry.PluginInfo
	definition plugin.Definition
	hasDef     bool
	reason     string
	data       pluginDataMeta
}

type pluginCatalog struct {
	entries map[string]*pluginEntry
	ids     []string
	dataDir string
}

type runtimeState struct {
	compiled *config.Compiled
	revision uint64
	excludes []netip.Prefix
	devices  map[string]*deviceRuntime
}

type deviceRuntime struct {
	device          config.Device
	upgrader        *verifierUpgrader
	active          []plugin.Active
	enabledPluginID []string
}

type verifierUpgrader struct {
	verifier *tlsverify.Verifier
}

type pluginHostAdapter struct {
	fetch proxy.AIAFetch
}

func (h pluginHostAdapter) FetchAIA(ctx context.Context, rawURL string) ([]byte, error) {
	return h.fetch(ctx, rawURL)
}

func (u *verifierUpgrader) Handshake(ctx context.Context, raw net.Conn, host string, nextProtos []string, fetch proxy.AIAFetch) (*tls.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	base := &tls.Config{NextProtos: append([]string(nil), nextProtos...)}
	cfg := u.verifier.TLSConfig(base, host, pluginHostAdapter{fetch: fetch})
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return conn, nil
}

func loadPluginCatalog(dataDir string, logger *slog.Logger) (*pluginCatalog, error) {
	definitions := make(map[string]plugin.Definition)
	for _, definition := range pluginregistry.Definitions() {
		if err := definition.Validate(); err != nil {
			return nil, err
		}
		definitions[definition.ID] = definition
	}
	catalog := &pluginCatalog{
		entries: make(map[string]*pluginEntry),
		dataDir: dataDir,
	}
	for _, info := range pluginregistry.Catalog() {
		entry := &pluginEntry{info: info}
		if definition, ok := definitions[info.ID]; ok {
			entry.definition = definition
			entry.hasDef = true
		}
		if dataDir != "" && info.DataFile != "" {
			meta, err := readPluginDataMeta(filepath.Join(dataDir, filepath.FromSlash(info.DataFile)))
			if err == nil {
				entry.data = meta
			}
		}
		switch {
		case !info.Available:
			entry.reason = pluginUnavailableReason(info.BuildTag)
		case !entry.hasDef:
			entry.info.Available = false
			entry.reason = "缺少插件定义"
		default:
			if _, err := entry.definition.Build(nil, dataDir); err != nil {
				entry.info.Available = false
				entry.reason = pluginInitializationFailureReason(info.ID, err, logger)
			}
		}
		catalog.entries[info.ID] = entry
		catalog.ids = append(catalog.ids, info.ID)
	}
	sort.Strings(catalog.ids)
	return catalog, nil
}

func pluginUnavailableReason(buildTag string) string {
	if buildTag == "" {
		return "当前二进制未编译该插件"
	}
	return fmt.Sprintf("当前二进制未编译该插件（需要 build tag %s）", buildTag)
}

func pluginInitializationFailureReason(pluginID string, err error, logger *slog.Logger) string {
	if logger != nil {
		logger.Warn("插件初始化失败", "plugin", pluginID, "error", err)
	}
	return pluginInitializationFailedReason
}

func readPluginDataMeta(path string) (pluginDataMeta, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return pluginDataMeta{}, fmt.Errorf("读取插件数据: %w", err)
	}
	var meta pluginDataMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return pluginDataMeta{}, fmt.Errorf("解析插件数据: %w", err)
	}
	if meta.Version == "" {
		return pluginDataMeta{}, errors.New("插件数据缺少版本")
	}
	if meta.Source == "" {
		return pluginDataMeta{}, errors.New("插件数据缺少来源")
	}
	return meta, nil
}

func (c *pluginCatalog) sorted() []*pluginEntry {
	out := make([]*pluginEntry, 0, len(c.ids))
	for _, id := range c.ids {
		out = append(out, c.entries[id])
	}
	return out
}

func defaultPluginEnabled(cfg config.Config, id string) bool {
	if id == pluginregistry.OfficialEmudhra {
		return cfg.Plugins.EmudhraGuard.DefaultEnabled
	}
	return cfg.Plugins.DefaultEnabled
}

func effectivePluginEnabled(cfg config.Config, device config.Device, id string) (bool, *config.DevicePlugin) {
	for index := range device.Plugins {
		override := &device.Plugins[index]
		if override.ID != id {
			continue
		}
		if override.Enabled != nil {
			return *override.Enabled, override
		}
		return defaultPluginEnabled(cfg, id), override
	}
	return defaultPluginEnabled(cfg, id), nil
}

func (m *Manager) buildRuntimeState(compiled *config.Compiled) (*runtimeState, error) {
	if compiled == nil {
		return nil, errors.New("缺少编译配置")
	}
	cfg := compiled.Config()
	state := &runtimeState{
		compiled: compiled,
		revision: cfg.Revision,
		devices:  make(map[string]*deviceRuntime, len(cfg.Devices)),
	}
	for _, device := range cfg.Devices {
		runtime, err := m.buildDeviceRuntime(cfg, device)
		if err != nil {
			return nil, err
		}
		state.devices[device.MAC] = runtime
	}
	return state, nil
}

func (m *Manager) buildDeviceRuntime(cfg config.Config, device config.Device) (*deviceRuntime, error) {
	for _, override := range device.Plugins {
		if _, ok := m.plugins.entries[override.ID]; !ok {
			return nil, fmt.Errorf("设备 %s 使用未知插件 %q", device.MAC, override.ID)
		}
	}
	activePlugins := make([]plugin.Active, 0)
	enabledIDs := make([]string, 0)
	for _, entry := range m.plugins.sorted() {
		enabled, override := effectivePluginEnabled(cfg, device, entry.info.ID)
		if !enabled {
			continue
		}
		if !entry.info.Available {
			return nil, fmt.Errorf("设备 %s 启用插件 %s 失败: %s", device.MAC, entry.info.ID, entry.reason)
		}
		var params json.RawMessage
		if override != nil {
			params = override.Params
		}
		active, err := entry.definition.Build(params, m.plugins.dataDir)
		if err != nil {
			return nil, fmt.Errorf("设备 %s 构造插件 %s: %w", device.MAC, entry.info.ID, err)
		}
		activePlugins = append(activePlugins, active)
		enabledIDs = append(enabledIDs, entry.info.ID)
	}
	constraintIDs := make([]string, 0, len(activePlugins))
	for _, active := range activePlugins {
		if _, ok := active.Instance.(plugin.Constraint); ok {
			constraintIDs = append(constraintIDs, active.Definition.ID)
		}
	}
	observer := plugin.ObserverFunc(func(event plugin.Event) {
		switch event.Kind {
		case plugin.EventChainSupplied:
			if event.PluginID != "" {
				m.metrics.Inc(metrics.PluginHitName(event.PluginID))
			}
		case plugin.EventChainFailed, plugin.EventConstraintRejected:
			if event.PluginID != "" {
				m.metrics.Inc(metrics.PluginFailureName(event.PluginID))
			}
		case plugin.EventVerifySucceeded:
			for _, id := range constraintIDs {
				m.metrics.Inc(metrics.PluginHitName(id))
			}
		}
	})
	verifier, err := tlsverify.New(tlsverify.Config{
		Roots:    m.systemRoots,
		Now:      m.now,
		Plugins:  activePlugins,
		Observer: observer,
	})
	if err != nil {
		return nil, fmt.Errorf("设备 %s 初始化 TLS 校验器: %w", device.MAC, err)
	}
	return &deviceRuntime{
		device:          device,
		upgrader:        &verifierUpgrader{verifier: verifier},
		active:          activePlugins,
		enabledPluginID: enabledIDs,
	}, nil
}

// currentCompiled 返回当前数据面使用的配置快照。
func (m *Manager) currentCompiled() *config.Compiled {
	state := m.state.Load()
	if state == nil {
		return nil
	}
	return state.compiled
}

func (m *Manager) admit(mac string) (proxy.Admission, bool) {
	state := m.state.Load()
	if state == nil {
		return proxy.Admission{}, false
	}
	runtime, ok := state.devices[mac]
	if !ok || runtime.upgrader == nil {
		return proxy.Admission{}, false
	}
	return proxy.Admission{Config: state.compiled, Upgrader: runtime.upgrader}, true
}
