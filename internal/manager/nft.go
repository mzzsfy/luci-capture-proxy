package manager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
	"github.com/mzzsfy/luci-capture-proxy/internal/nft"
)

const (
	nftOperationTimeout = 15 * time.Second
	defaultReaperPeriod = time.Second
)

// NFT 是 manager 需要的 nft 执行能力。
type NFT interface {
	Apply(ctx context.Context, spec nft.Spec, opts nft.ApplyOptions) error
	Clear(ctx context.Context, table string) error
	QuicRejected(ctx context.Context, table string) (uint64, error)
}

type nftSummary struct {
	Table         string `json:"table"`
	Rules         int    `json:"rules"`
	ActiveDevices int    `json:"active_devices"`
	LeaseDevices  int    `json:"lease_devices"`
	CapturePorts  int    `json:"capture_port_count"`
}

func (m *Manager) nftSpec(compiled *config.Compiled, leaseMACs []string, excludes []netip.Prefix) (nft.Spec, nftSummary, error) {
	if compiled == nil {
		return nft.Spec{}, nftSummary{}, errors.New("缺少配置")
	}
	cfg := compiled.Config()
	fakePrefix := compiled.FakePrefix()
	for _, prefix := range excludes {
		if !prefix.IsValid() || !prefix.Addr().Is4() {
			return nft.Spec{}, nftSummary{}, fmt.Errorf("排除前缀非法: %s", prefix)
		}
		if prefix.Overlaps(fakePrefix) {
			return nft.Spec{}, nftSummary{}, fmt.Errorf("排除网段 %s 与 fake 前缀 %s 重叠", prefix, fakePrefix)
		}
	}
	leaseSet := make(map[string]struct{}, len(leaseMACs))
	for _, mac := range leaseMACs {
		leaseSet[mac] = struct{}{}
	}
	devices := compiled.Devices()
	ports := make([]uint16, 0, len(cfg.Proxy.CapturePorts))
	for _, capture := range cfg.Proxy.CapturePorts {
		if capture.Port <= 0 || capture.Port > 65535 {
			return nft.Spec{}, nftSummary{}, fmt.Errorf("捕获端口非法: %d", capture.Port)
		}
		ports = append(ports, uint16(capture.Port))
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	spec := nft.Spec{
		Table:           nft.TableName,
		LANInterface:    cfg.Network.LANInterface,
		ExcludePrefixes: append([]netip.Prefix(nil), excludes...),
		CapturePorts:    ports,
		FakePrefix:      fakePrefix,
		Devices:         make([]nft.Device, 0, len(devices)),
	}
	for _, device := range devices {
		hardware, err := net.ParseMAC(device.MAC)
		if err != nil || len(hardware) != 6 {
			return nft.Spec{}, nftSummary{}, fmt.Errorf("设备 MAC 非法: %q", device.MAC)
		}
		proxyPort := compiled.ProxyPort(device.Slot)
		dnsPort := compiled.DNSPort(device.Slot)
		if proxyPort <= 0 || proxyPort > 65535 || dnsPort <= 0 || dnsPort > 65535 {
			return nft.Spec{}, nftSummary{}, fmt.Errorf("设备 %s 端口非法", device.MAC)
		}
		_, hasLease := leaseSet[device.MAC]
		spec.Devices = append(spec.Devices, nft.Device{
			MAC:           hardware,
			ProxyPort:     uint16(proxyPort),
			DNSPort:       uint16(dnsPort),
			CaptureActive: compiled.CaptureActive(device.MAC),
			HasLease:      hasLease,
		})
	}
	return spec, summarizeNFT(spec), nil
}

func summarizeNFT(spec nft.Spec) nftSummary {
	summary := nftSummary{Table: spec.Table, CapturePorts: len(spec.CapturePorts)}
	hasPorts := len(spec.CapturePorts) > 0
	for _, device := range spec.Devices {
		switch {
		case device.CaptureActive:
			summary.ActiveDevices++
			summary.Rules += 2
			if hasPorts {
				summary.Rules++
			}
			summary.Rules++
		case device.HasLease:
			summary.LeaseDevices++
			if hasPorts {
				summary.Rules++
			}
		}
	}
	return summary
}

func (m *Manager) applyNFTLocked(ctx context.Context, spec nft.Spec) error {
	m.lastNftAttempt = m.now()
	script, err := nft.Generate(spec)
	if err != nil {
		m.lastNftError = err.Error()
		m.metrics.Inc(metrics.NftFailure)
		return err
	}
	if err := m.opts.Nft.Apply(ctx, spec, nft.ApplyOptions{CheckSyntax: true}); err != nil {
		m.lastNftError = err.Error()
		m.metrics.Inc(metrics.NftFailure)
		return err
	}
	m.appliedScript = script
	m.nftSummary = summarizeNFT(spec)
	m.lastNftError = ""
	m.lastNftSuccess = m.now()
	return nil
}

func (m *Manager) startReaper() {
	interval := m.opts.ReaperEvery
	if interval <= 0 {
		interval = defaultReaperPeriod
	}
	m.bgWG.Add(1)
	go func() {
		defer m.bgWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-m.serviceCtx.Done():
				return
			case <-ticker.C:
				m.refreshNFT()
			}
		}
	}()
}

func (m *Manager) refreshNFT() {
	if m.serviceCtx == nil || m.serviceCtx.Err() != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping.Load() {
		return
	}
	state := m.state.Load()
	if state == nil || m.catalog == nil {
		return
	}
	leaseMACs := m.catalog.DevicesWithLeases()
	excludes := state.excludes
	excludesChanged := false
	refreshed, err := m.resolveExcludePrefixes(state.compiled)
	if err != nil {
		if m.excludeRefreshError != err.Error() {
			m.logger.Warn("刷新捕获排除网段失败，保留当前排除项", "error", err)
			m.excludeRefreshError = err.Error()
		}
	} else {
		if m.excludeRefreshError != "" {
			m.excludeRefreshError = ""
			m.logger.Info("刷新捕获排除网段已恢复")
		}
		if !slices.Equal(refreshed, state.excludes) {
			excludes = refreshed
			excludesChanged = true
		}
	}
	spec, _, err := m.nftSpec(state.compiled, leaseMACs, excludes)
	if err != nil {
		m.lastNftError = err.Error()
		return
	}
	script, err := nft.Generate(spec)
	if err != nil {
		m.lastNftError = err.Error()
		return
	}
	if script != m.appliedScript {
		ctx, cancel := context.WithTimeout(m.serviceCtx, nftOperationTimeout)
		defer cancel()
		if err := m.applyNFTLocked(ctx, spec); err != nil {
			m.logger.Error("刷新 nft 规则失败", "error", err)
			return
		}
	}
	if excludesChanged {
		updated := *state
		updated.excludes = excludes
		m.state.Store(&updated)
	}
}
