package manager

import (
	"context"
	"encoding/json"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
	"github.com/mzzsfy/luci-capture-proxy/internal/nft"
	"github.com/mzzsfy/luci-capture-proxy/internal/pluginregistry"
)

const statusNftTimeout = 2 * time.Second

type caStatus struct {
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	Subject           string `json:"subject"`
	NotBefore         string `json:"not_before"`
	NotAfter          string `json:"not_after"`
}

type nftStatus struct {
	Table             string    `json:"table"`
	Applied           bool      `json:"applied"`
	Rules             int       `json:"rules"`
	ActiveDevices     int       `json:"active_devices"`
	LeaseDevices      int       `json:"lease_devices"`
	CapturePorts      int       `json:"capture_port_count"`
	LastError         string    `json:"last_error,omitempty"`
	LastAttemptAt     time.Time `json:"last_attempt_at"`
	LastSuccessAt     time.Time `json:"last_success_at"`
	QuicRejected      uint64    `json:"quic_rejected"`
	QuicRejectedError string    `json:"quic_rejected_error,omitempty"`
}

type deviceStatus struct {
	Name          string   `json:"name"`
	MAC           string   `json:"mac"`
	Slot          int      `json:"slot"`
	Enabled       bool     `json:"enabled"`
	IPSAN         bool     `json:"ip_san"`
	Policies      []string `json:"policies"`
	ProxyPort     int      `json:"proxy_port"`
	DNSPort       int      `json:"dns_port"`
	CaptureActive bool     `json:"capture_active"`
	HasLease      bool     `json:"has_lease"`
	LeaseCount    int      `json:"lease_count"`
	Plugins       []string `json:"plugins"`
}

type pluginStatus struct {
	pluginregistry.PluginInfo
	Reason         string `json:"reason,omitempty"`
	DataVersion    string `json:"data_version,omitempty"`
	DataSource     string `json:"data_source,omitempty"`
	DefaultEnabled bool   `json:"default_enabled"`
	Hits           int64  `json:"hits"`
	Failures       int64  `json:"failures"`
}

type protocolPluginStatus struct {
	pluginregistry.CaptureInfo
	Reason string `json:"reason,omitempty"`
}

type riskStatus struct {
	Level     string `json:"level"`
	Code      string `json:"code"`
	Message   string `json:"message"`
	DeviceMAC string `json:"device_mac,omitempty"`
	Pattern   string `json:"pattern,omitempty"`
}

type connectionStatus struct {
	Total     int            `json:"total"`
	PerDevice map[string]int `json:"per_device"`
}

// Status 返回概览页与诊断使用的只读快照。
func (m *Manager) Status(ctx context.Context) (*Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.state.Load()
	if state == nil || m.catalog == nil || m.ca == nil {
		return nil, newApplyError(CodeNotReady, "manager 未在运行", nil)
	}
	cfg := state.compiled.Config()
	metricsSnapshot := m.metrics.Snapshot()
	status := &Status{
		Version:        m.opts.Version,
		Revision:       state.revision,
		CaptureEnabled: state.compiled.CaptureEnabled(),
		BuildTags:      pluginregistry.BuildTags(),
		ListenAddress:  m.opts.ListenAddress,
		LANInterface:   cfg.Network.LANInterface,
		Metrics:        metricsSnapshot,
	}
	status.MCP = m.mcpRuntimeStatus(cfg)
	status.Web = m.webRuntimeStatusLocked(cfg)
	root := m.ca.RootCertificate()
	if root != nil {
		status.CA = caStatus{
			FingerprintSHA256: m.ca.FingerprintSHA256(),
			Subject:           root.Subject.String(),
			NotBefore:         root.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:          root.NotAfter.UTC().Format(time.RFC3339),
		}
	}
	status.NFT = nftStatus{
		Table:         nft.TableName,
		Applied:       m.appliedScript != "",
		Rules:         m.nftSummary.Rules,
		ActiveDevices: m.nftSummary.ActiveDevices,
		LeaseDevices:  m.nftSummary.LeaseDevices,
		CapturePorts:  m.nftSummary.CapturePorts,
		LastError:     m.lastNftError,
		LastAttemptAt: m.lastNftAttempt,
		LastSuccessAt: m.lastNftSuccess,
	}
	queryCtx, cancel := context.WithTimeout(ctx, statusNftTimeout)
	quic, err := m.opts.Nft.QuicRejected(queryCtx, nft.TableName)
	cancel()
	if err != nil {
		status.NFT.QuicRejectedError = err.Error()
	} else {
		status.NFT.QuicRejected = quic
	}
	mappings := m.catalog.Mappings()
	leasesByMAC := make(map[string]int)
	leaseSet := make(map[string]bool)
	for _, mapping := range mappings {
		if mapping.LeaseUntil == nil || !m.now().Before(*mapping.LeaseUntil) {
			continue
		}
		leaseSet[mapping.DeviceMAC] = true
		leasesByMAC[mapping.DeviceMAC]++
	}
	status.MappingCount = len(mappings)
	status.LeaseCount = len(leaseSet)
	status.Listeners = len(m.listeners)
	for _, device := range cfg.Devices {
		enabledIDs := make([]string, 0)
		if runtime, ok := state.devices[device.MAC]; ok {
			enabledIDs = append(enabledIDs, runtime.enabledPluginID...)
		}
		policies := append([]string(nil), device.Policies...)
		status.Devices = append(status.Devices, deviceStatus{
			Name:          device.Name,
			MAC:           device.MAC,
			Slot:          device.Slot,
			Enabled:       device.Enabled,
			IPSAN:         device.IPSAN,
			Policies:      policies,
			ProxyPort:     state.compiled.ProxyPort(device.Slot),
			DNSPort:       state.compiled.DNSPort(device.Slot),
			CaptureActive: state.compiled.CaptureActive(device.MAC),
			HasLease:      leaseSet[device.MAC],
			LeaseCount:    leasesByMAC[device.MAC],
			Plugins:       enabledIDs,
		})
	}
	for _, entry := range m.plugins.sorted() {
		hits := metricsSnapshot[metrics.PluginHitName(entry.info.ID)]
		failures := metricsSnapshot[metrics.PluginFailureName(entry.info.ID)]
		status.Plugins = append(status.Plugins, pluginStatus{
			PluginInfo:     entry.info,
			Reason:         entry.reason,
			DataVersion:    entry.data.Version,
			DataSource:     entry.data.Source,
			DefaultEnabled: defaultPluginEnabled(cfg, entry.info.ID),
			Hits:           hits,
			Failures:       failures,
		})
	}
	protocolCatalog := pluginregistry.CaptureCatalog()
	status.ProtocolPlugins = make([]protocolPluginStatus, 0, len(protocolCatalog))
	for _, info := range protocolCatalog {
		item := protocolPluginStatus{CaptureInfo: info}
		if !info.Available {
			item.Reason = pluginUnavailableReason(info.BuildTag)
		}
		status.ProtocolPlugins = append(status.ProtocolPlugins, item)
	}
	for _, risk := range m.configurationRisks(cfg) {
		status.Risks = append(status.Risks, risk.riskStatus)
	}
	if m.proxy != nil {
		total, perDevice := m.proxy.ActiveConnections()
		status.Connections = connectionStatus{Total: total, PerDevice: perDevice}
	}
	status.LastApply = m.lastApply
	return status, nil
}

type configurationRisk struct {
	riskStatus
	DeviceName string
}

func (m *Manager) configurationRisks(cfg config.Config) []configurationRisk {
	var emudhra *pluginEntry
	if m.plugins != nil {
		emudhra = m.plugins.entries[pluginregistry.OfficialEmudhra]
	}
	risks := make([]configurationRisk, 0)
	for _, device := range cfg.Devices {
		enabled, override := effectivePluginEnabled(cfg, device, pluginregistry.OfficialEmudhra)
		if !enabled {
			message := "eMudhra 安全基线已关闭"
			if emudhra != nil && !emudhra.info.Available {
				message = "eMudhra 安全基线不可用：" + emudhra.reason
			}
			risks = append(risks, configurationRisk{
				riskStatus: riskStatus{
					Level:     "warning",
					Code:      "emudhra_disabled",
					Message:   message,
					DeviceMAC: device.MAC,
				},
				DeviceName: device.Name,
			})
			continue
		}
		if override == nil || len(override.Params) == 0 {
			continue
		}
		var params struct {
			Compat []struct {
				Pattern string `json:"pattern"`
				Unsafe  bool   `json:"unsafe"`
			} `json:"compat"`
		}
		if json.Unmarshal(override.Params, &params) != nil {
			continue
		}
		for _, compat := range params.Compat {
			if !compat.Unsafe {
				continue
			}
			risks = append(risks, configurationRisk{
				riskStatus: riskStatus{
					Level:     "warning",
					Code:      "unsafe_compat",
					Message:   "允许无 pin 的 unsafe 兼容，命中封禁证书时将放行",
					DeviceMAC: device.MAC,
					Pattern:   compat.Pattern,
				},
				DeviceName: device.Name,
			})
		}
	}
	return risks
}

func (m *Manager) logConfigurationRisks(cfg config.Config, trigger string) {
	for _, risk := range m.configurationRisks(cfg) {
		m.logger.Warn("配置存在安全基线风险",
			"trigger", trigger,
			"revision", cfg.Revision,
			"level", risk.Level,
			"code", risk.Code,
			"device_mac", risk.DeviceMAC,
			"device_name", risk.DeviceName,
			"pattern", risk.Pattern,
			"message", risk.Message,
		)
	}
}

// Status 是 /status 的响应模型。
type Status struct {
	Version         string                 `json:"version"`
	Revision        uint64                 `json:"revision"`
	CaptureEnabled  bool                   `json:"capture_enabled"`
	BuildTags       []string               `json:"build_tags"`
	ListenAddress   string                 `json:"listen_address"`
	LANInterface    string                 `json:"lan_interface"`
	CA              caStatus               `json:"ca"`
	NFT             nftStatus              `json:"nft"`
	Listeners       int                    `json:"listeners"`
	MappingCount    int                    `json:"mapping_count"`
	LeaseCount      int                    `json:"lease_count"`
	Devices         []deviceStatus         `json:"devices"`
	Plugins         []pluginStatus         `json:"plugins"`
	ProtocolPlugins []protocolPluginStatus `json:"protocol_plugins"`
	Risks           []riskStatus           `json:"risks"`
	Metrics         map[string]int64       `json:"metrics"`
	Connections     connectionStatus       `json:"connections"`
	MCP             mcpStatus              `json:"mcp"`
	Web             webStatus              `json:"web"`
	LastApply       lastApplyInfo          `json:"last_apply"`
}

type mcpStatus struct {
	Running         bool   `json:"running"`
	Listen          string `json:"listen,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	RestartRequired bool   `json:"restart_required"`
}

type webStatus struct {
	Running         bool   `json:"running"`
	Listen          string `json:"listen,omitempty"`
	BoundListen     string `json:"bound_listen,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	RestartRequired bool   `json:"restart_required"`
}

// Config 返回当前配置的脱敏副本。
func (m *Manager) Config() (config.Config, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.state.Load()
	if state == nil {
		return config.Config{}, 0, newApplyError(CodeNotReady, "manager 未在运行", nil)
	}
	cfg := state.compiled.Config()
	return cfg.Redacted(), state.revision, nil
}
