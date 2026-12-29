package manager

import (
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

type basicWebSettings struct {
	Listen      string `json:"listen"`
	Username    string `json:"username"`
	PasswordSet bool   `json:"password_set"`
}

type basicResult struct {
	Revision       uint64           `json:"revision"`
	CaptureEnabled bool             `json:"capture_enabled"`
	Web            basicWebSettings `json:"web"`
	WebStatus      webStatus        `json:"web_status"`
}

type applyBasicWebParams struct {
	Listen   string `json:"listen"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
}

type applyBasicParams struct {
	ExpectedRevision uint64              `json:"expected_revision"`
	CaptureEnabled   bool                `json:"capture_enabled"`
	Web              applyBasicWebParams `json:"web"`
}

func (m *Manager) BasicConfig() (basicResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state := m.state.Load()
	if state == nil {
		return basicResult{}, newApplyError(CodeNotReady, "manager 未在运行", nil)
	}
	cfg := state.compiled.Config()
	return basicResult{
		Revision:       state.revision,
		CaptureEnabled: cfg.CaptureEnabled,
		Web: basicWebSettings{
			Listen:      cfg.Web.Listen,
			Username:    cfg.Web.Username,
			PasswordSet: cfg.Web.PasswordHash != "",
		},
		WebStatus: m.webRuntimeStatusLocked(cfg),
	}, nil
}

func (m *Manager) ApplyBasic(params applyBasicParams) (basicResult, error) {
	current, _, err := m.Config()
	if err != nil {
		return basicResult{}, err
	}
	var webPasswordHash string
	if params.Web.Password != "" {
		webPasswordHash, err = config.HashWebPassword(params.Web.Password)
		if err != nil {
			return basicResult{}, newApplyError(CodeInvalidConfig, err.Error(), nil)
		}
	}
	candidate := current.Clone()
	candidate.CaptureEnabled = params.CaptureEnabled
	candidate.Web.Listen = params.Web.Listen
	candidate.Web.Username = params.Web.Username
	if _, err := m.applyConfig(params.ExpectedRevision, candidate, false, webPasswordHash); err != nil {
		return basicResult{}, err
	}
	return m.BasicConfig()
}
