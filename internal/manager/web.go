package manager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	webconsole "github.com/mzzsfy/luci-capture-proxy/internal/web"
)

type webRuntime struct {
	server      *http.Server
	listen      string
	boundListen string
	console     *webconsole.Server
}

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

func (m *Manager) startWebLocked(cfg config.Config) {
	m.webLastError = ""
	console, err := webconsole.New(webconsole.Options{
		Username:     cfg.Web.Username,
		PasswordHash: cfg.Web.PasswordHash,
		RPC:          http.HandlerFunc(m.serveRPC),
		Certificate: func() ([]byte, error) {
			pem, _, err := m.CACertificate()
			return pem, err
		},
	})
	if err != nil {
		m.webLastError = err.Error()
		m.logger.Error("启动 Web 控制台失败，抓包核心继续运行", "listen", cfg.Web.Listen, "error", err)
		return
	}
	listener, err := net.Listen("tcp", cfg.Web.Listen)
	if err != nil {
		m.webLastError = err.Error()
		m.logger.Error("启动 Web 控制台失败，抓包核心继续运行", "listen", cfg.Web.Listen, "error", err)
		return
	}
	server := &http.Server{
		Handler:           console,
		ReadHeaderTimeout: rpcReadHeader,
		ReadTimeout:       rpcReadTimeout,
		WriteTimeout:      rpcWriteTimeout,
		IdleTimeout:       rpcIdleTimeout,
	}
	runtime := &webRuntime{
		server:      server,
		listen:      cfg.Web.Listen,
		boundListen: listener.Addr().String(),
		console:     console,
	}
	m.web = runtime
	m.webWG.Add(1)
	go func() {
		defer m.webWG.Done()
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			m.mu.Lock()
			if m.web == runtime {
				m.webLastError = err.Error()
			}
			m.mu.Unlock()
			m.logger.Error("Web 控制台监听结束", "error", err)
		}
	}()
	m.logger.Info("Web 控制台已监听", "listen", runtime.boundListen)
}

func (m *Manager) shutdownWeb(ctx context.Context) error {
	m.mu.Lock()
	runtime := m.web
	m.web = nil
	m.webLastError = ""
	m.mu.Unlock()
	if runtime == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, rpcShutdownTimeout)
	defer cancel()
	err := runtime.server.Shutdown(shutdownCtx)
	if err != nil {
		err = errors.Join(err, runtime.server.Close())
	}
	m.webWG.Wait()
	if err != nil {
		return fmt.Errorf("关闭 Web 控制台: %w", err)
	}
	return nil
}

func (m *Manager) updateWebCredentialsLocked(cfg config.Web) {
	if m.web != nil {
		m.web.console.UpdateCredentials(cfg.Username, cfg.PasswordHash)
	}
}

func (m *Manager) webRuntimeStatusLocked(cfg config.Config) webStatus {
	status := webStatus{LastError: m.webLastError}
	if m.web != nil {
		status.Listen = m.web.listen
		status.BoundListen = m.web.boundListen
	}
	status.Running = m.web != nil && status.LastError == ""
	status.RestartRequired = m.web != nil && cfg.Web.Listen != m.web.listen
	return status
}
