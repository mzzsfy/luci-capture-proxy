package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
	"github.com/mzzsfy/luci-capture-proxy/internal/pluginregistry"
	"github.com/mzzsfy/luci-capture-proxy/internal/system"
)

const (
	CodeNotReady            = "not_ready"
	CodeInvalidConfig       = "invalid_config"
	CodeRevisionConflict    = "revision_conflict"
	CodeRiskAcknowledgement = "risk_acknowledgement_required"
	CodeApplyFailed         = "apply_failed"
	CodeBadRequest          = "bad_request"
	CodeNotFound            = "not_found"
	CodeUpstreamTestFailed  = "upstream_test_failed"
)

// ApplyError 携带可供管理界面识别的应用失败原因。
type ApplyError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

func (e *ApplyError) Error() string {
	return e.Message
}

func newApplyError(code, message string, details any) error {
	return &ApplyError{Code: code, Message: message, Details: details}
}

// ApplyResult 是配置应用成功后的新版本与脱敏配置。
type ApplyResult struct {
	Revision uint64        `json:"revision"`
	Config   config.Config `json:"config"`
}

type lastApplyInfo struct {
	AttemptedAt time.Time `json:"attempted_at"`
	SucceededAt time.Time `json:"succeeded_at"`
	Revision    uint64    `json:"revision"`
	Error       string    `json:"error,omitempty"`
	RolledBack  bool      `json:"rolled_back"`
}

type riskyDevice struct {
	MAC  string `json:"mac"`
	Name string `json:"name"`
}

// ApplyConfig 以事务方式替换配置；失败时保留旧版本运行。
func (m *Manager) ApplyConfig(expectedRevision uint64, candidate config.Config, riskAcknowledged bool) (ApplyResult, error) {
	return m.applyConfig(expectedRevision, candidate, riskAcknowledged, "")
}

func (m *Manager) applyConfig(expectedRevision uint64, candidate config.Config, riskAcknowledged bool, webPasswordHash string) (ApplyResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	attempted := m.now()
	if m.stopping.Load() || !m.started {
		return ApplyResult{}, newApplyError(CodeNotReady, "manager 未在运行", nil)
	}
	state := m.state.Load()
	if state == nil {
		return ApplyResult{}, newApplyError(CodeNotReady, "配置快照尚未就绪", nil)
	}
	current := state.compiled.Config()
	if expectedRevision != current.Revision {
		return m.failApply(attempted, newApplyError(
			CodeRevisionConflict,
			"配置版本已变化，请重新加载后提交",
			map[string]any{"current_revision": current.Revision},
		), false)
	}
	if err := candidate.Normalize(); err != nil {
		return m.failApply(attempted, newApplyError(CodeInvalidConfig, err.Error(), nil), false)
	}
	if err := candidate.RehydrateSecrets(current); err != nil {
		return m.failApply(attempted, newApplyError(CodeInvalidConfig, err.Error(), nil), false)
	}
	if webPasswordHash != "" {
		candidate.Web.PasswordHash = webPasswordHash
		candidate.Web.PasswordSet = false
	}
	candidate.Revision = expectedRevision + 1
	if err := config.AssignDeviceSlots(&candidate, current.Devices); err != nil {
		return m.failApply(attempted, newApplyError(CodeInvalidConfig, err.Error(), nil), false)
	}
	compiled, err := config.Compile(candidate)
	if err != nil {
		return m.failApply(attempted, newApplyError(CodeInvalidConfig, err.Error(), nil), false)
	}
	newConfig := compiled.Config()
	risky := newlyRiskyDevices(current, newConfig)
	if len(risky) > 0 && !riskAcknowledged {
		return m.failApply(attempted, newApplyError(
			CodeRiskAcknowledgement,
			"关闭 eMudhra 安全基线需要显式确认风险",
			map[string]any{"devices": risky},
		), false)
	}
	newState, err := m.buildRuntimeState(compiled)
	if err != nil {
		return m.failApply(attempted, newApplyError(CodeInvalidConfig, err.Error(), nil), false)
	}
	excludes, err := m.resolveExcludePrefixes(compiled)
	if err != nil {
		return m.failApply(attempted, newApplyError(CodeApplyFailed, "推导排除网段: "+err.Error(), nil), false)
	}
	newState.excludes = excludes
	reusedListeners, toBind := m.planListeners(compiled, m.listeners)
	conflicts := conflictingListeners(compiled, m.listeners, reusedListeners, toBind)
	for _, old := range conflicts {
		old.close()
	}
	createdListeners, err := m.bindDevices(compiled, toBind)
	if err != nil {
		if restoreErr := m.restoreClosedListeners(state.compiled, conflicts); restoreErr != nil {
			err = errors.Join(err, restoreErr)
		}
		return m.failApply(attempted, newApplyError(CodeApplyFailed, err.Error(), nil), false)
	}
	newListeners := reusedListeners
	for mac, listener := range createdListeners {
		newListeners[mac] = listener
	}
	rollbackListeners := func() error {
		closeNewListeners(newListeners, m.listeners)
		return m.restoreClosedListeners(state.compiled, conflicts)
	}
	rollbackLAN, lanErr := m.prepareLAN(newConfig.Network.LANInterface)
	if lanErr != nil {
		if rbErr := rollbackListeners(); rbErr != nil {
			lanErr = errors.Join(lanErr, rbErr)
		}
		return m.failApply(attempted, newApplyError(CodeApplyFailed, lanErr.Error(), nil), false)
	}
	if err := config.SaveFile(m.opts.ConfigPath, newConfig); err != nil {
		if rbErr := rollbackListeners(); rbErr != nil {
			err = errors.Join(err, rbErr)
		}
		if rbErr := rollbackLAN(); rbErr != nil {
			err = errors.Join(err, rbErr)
		}
		return m.failApply(attempted, newApplyError(CodeApplyFailed, err.Error(), nil), false)
	}
	tx := m.catalog.Begin()
	txOpen := true
	rollback := func(cause error) error {
		var rollbackErrs []error
		if txOpen {
			if err := tx.Rollback(); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("回滚 fake 映射: %w", err))
			}
			txOpen = false
		}
		if err := config.SaveFile(m.opts.ConfigPath, current); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("回滚配置文件: %w", err))
		}
		if err := rollbackLAN(); err != nil {
			rollbackErrs = append(rollbackErrs, err)
		}
		if err := rollbackListeners(); err != nil {
			rollbackErrs = append(rollbackErrs, err)
		}
		return errors.Join(append([]error{cause}, rollbackErrs...)...)
	}
	if err := tx.Reconcile(compiled); err != nil {
		return m.failApply(attempted, newApplyError(CodeApplyFailed, rollback(fmt.Errorf("校准 fake 映射: %w", err)).Error(), nil), true)
	}
	leases, err := tx.DevicesWithLeases()
	if err != nil {
		return m.failApply(attempted, newApplyError(CodeApplyFailed, rollback(err).Error(), nil), true)
	}
	spec, _, err := m.nftSpec(compiled, leases, newState.excludes)
	if err != nil {
		return m.failApply(attempted, newApplyError(CodeApplyFailed, rollback(err).Error(), nil), true)
	}
	applyCtx, cancelApply := context.WithTimeout(context.Background(), nftOperationTimeout)
	nftErr := m.applyNFTLocked(applyCtx, spec)
	cancelApply()
	if nftErr != nil {
		return m.failApply(attempted, newApplyError(CodeApplyFailed, rollback(fmt.Errorf("应用 nft 规则: %w", nftErr)).Error(), nil), true)
	}
	// 先发布新状态再释放 Catalog 锁，避免 DNS 读到“新 revision、旧快照”而走真实上游。
	m.state.Store(newState)
	m.revision.Store(newConfig.Revision)
	m.updateMCPAccessLocked(newConfig.MCP)
	m.updateWebCredentialsLocked(newConfig.Web)
	if err := tx.Commit(); err != nil {
		m.logger.Error("提交 fake 映射事务失败", "error", err)
		m.metrics.Inc(metrics.ConfigFailure)
	}
	txOpen = false
	oldListeners := m.listeners
	m.listeners = newListeners
	m.startListeners(newListeners)
	for mac, old := range oldListeners {
		if currentListener := newListeners[mac]; currentListener != old {
			old.close()
		}
	}
	if err := m.flows.SetRetention(time.Duration(newConfig.Flows.Retention)); err != nil {
		m.logger.Warn("更新 flow 保留期失败", "error", err)
	}
	m.lastApply = lastApplyInfo{
		AttemptedAt: attempted,
		SucceededAt: m.now(),
		Revision:    newConfig.Revision,
	}
	m.logger.Info("配置已应用", "revision", newConfig.Revision)
	m.logConfigurationRisks(newConfig, "配置应用")
	return ApplyResult{Revision: newConfig.Revision, Config: newConfig.Redacted()}, nil
}

func (m *Manager) failApply(attempted time.Time, err error, rolledBack bool) (ApplyResult, error) {
	previous := m.lastApply
	m.lastApply = lastApplyInfo{
		AttemptedAt: attempted,
		SucceededAt: previous.SucceededAt,
		Revision:    previous.Revision,
		Error:       err.Error(),
		RolledBack:  rolledBack,
	}
	m.metrics.Inc(metrics.ConfigFailure)
	m.logger.Warn("应用配置失败", "error", err)
	return ApplyResult{}, err
}

func newlyRiskyDevices(current, candidate config.Config) []riskyDevice {
	oldByMAC := make(map[string]config.Device, len(current.Devices))
	for _, device := range current.Devices {
		oldByMAC[device.MAC] = device
	}
	var risky []riskyDevice
	for _, device := range candidate.Devices {
		enabled, _ := effectivePluginEnabled(candidate, device, pluginregistry.OfficialEmudhra)
		if enabled {
			continue
		}
		if previous, ok := oldByMAC[device.MAC]; ok {
			oldEnabled, _ := effectivePluginEnabled(current, previous, pluginregistry.OfficialEmudhra)
			if !oldEnabled {
				continue
			}
		}
		risky = append(risky, riskyDevice{MAC: device.MAC, Name: device.Name})
	}
	return risky
}

func closeNewListeners(newListeners, existing map[string]*deviceListeners) {
	for mac, listener := range newListeners {
		if current, ok := existing[mac]; ok && current == listener {
			continue
		}
		listener.close()
	}
}

func (m *Manager) prepareLAN(lan string) (func() error, error) {
	oldValues := cloneStringMap(m.guardSysctls)
	newValues := cloneStringMap(oldValues)
	added := make([]string, 0)
	for _, path := range system.RouteLocalnetPaths(lan) {
		if _, ok := newValues[path]; ok {
			continue
		}
		value, err := m.opts.Sysctl.Read(path)
		if err != nil {
			return nil, fmt.Errorf("读取 sysctl %s: %w", path, err)
		}
		newValues[path] = value
		added = append(added, path)
	}
	if len(added) == 0 {
		return func() error { return nil }, nil
	}
	if err := m.writeGuardState(newValues); err != nil {
		return nil, fmt.Errorf("写入 guard 状态: %w", err)
	}
	restoreAdded := func() error {
		var failures []error
		for _, path := range added {
			if err := m.opts.Sysctl.Write(path, newValues[path]); err != nil && !errors.Is(err, os.ErrNotExist) {
				failures = append(failures, fmt.Errorf("恢复 sysctl %s: %w", path, err))
			}
		}
		return errors.Join(failures...)
	}
	for _, path := range added {
		if err := m.opts.Sysctl.Write(path, system.RouteLocalnetEnabled()); err != nil {
			restoreErr := restoreAdded()
			if restoreErr != nil {
				m.guardSysctls = newValues
				return nil, errors.Join(fmt.Errorf("设置 sysctl %s: %w", path, err), restoreErr)
			}
			if stateErr := m.writeGuardState(oldValues); stateErr != nil {
				m.guardSysctls = newValues
				return nil, errors.Join(fmt.Errorf("设置 sysctl %s: %w", path, err), stateErr)
			}
			return nil, fmt.Errorf("设置 sysctl %s: %w", path, err)
		}
	}
	m.guardSysctls = newValues
	rollback := func() error {
		if err := restoreAdded(); err != nil {
			m.guardSysctls = newValues
			return err
		}
		if err := m.writeGuardState(oldValues); err != nil {
			m.guardSysctls = newValues
			return err
		}
		m.guardSysctls = oldValues
		return nil
	}
	return rollback, nil
}

func cloneStringMap(source map[string]string) map[string]string {
	out := make(map[string]string, len(source))
	for key, value := range source {
		out[key] = value
	}
	return out
}
