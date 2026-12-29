package manager

import (
	"fmt"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func (m *Manager) ensureWebPassword(cfg *config.Config) error {
	if cfg.Web.PasswordHash != "" {
		return nil
	}
	password, err := config.GenerateWebPassword()
	if err != nil {
		return err
	}
	hash, err := config.HashWebPassword(password)
	if err != nil {
		return err
	}
	cfg.Web.PasswordHash = hash
	cfg.Web.PasswordSet = false
	if err := config.SaveFile(m.opts.ConfigPath, *cfg); err != nil {
		return fmt.Errorf("保存 Web 初始密码: %w", err)
	}
	m.logger.Warn("Web 管理密码未设置，已生成随机密码，仅本次启动日志显示；可在 LuCI 基础设置中修改",
		"username", cfg.Web.Username, "password", password, "listen", cfg.Web.Listen)
	return nil
}
