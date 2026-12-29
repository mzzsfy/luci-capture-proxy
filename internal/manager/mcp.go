package manager

import (
	"context"
	"fmt"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	mcpserver "github.com/mzzsfy/luci-capture-proxy/internal/mcp"
)

func mcpAccess(cfg config.MCP) mcpserver.Access {
	return mcpserver.Access{Enabled: cfg.Enabled, Listen: cfg.Listen, Token: cfg.Token}
}

func (m *Manager) startMCPLocked(cfg config.Config) {
	m.mcpLastError = ""
	m.mcpStale = false
	if !cfg.MCP.Enabled {
		return
	}
	server, err := mcpserver.Start(mcpserver.Options{
		Listen:   cfg.MCP.Listen,
		Token:    cfg.MCP.Token,
		Version:  m.opts.Version,
		Flows:    m,
		Analysis: mcpAnalysis{manager: m},
		Logger:   m.logger,
	})
	if err != nil {
		m.mcpLastError = err.Error()
		m.logger.Error("启动 MCP 只读端点失败，抓包核心继续运行", "listen", cfg.MCP.Listen, "error", err)
		return
	}
	m.mcpServer = server
	m.mcpListen = cfg.MCP.Listen
	m.logger.Info("MCP 只读端点已监听", "listen", server.Addr())
}

func (m *Manager) updateMCPAccessLocked(cfg config.MCP) {
	if m.mcpServer == nil {
		m.mcpStale = false
		return
	}
	if !cfg.Enabled || cfg.Listen != m.mcpListen {
		m.mcpStale = true
	}
	if m.mcpStale {
		m.mcpServer.UpdateAccess(mcpserver.Access{Enabled: false})
		return
	}
	m.mcpServer.UpdateAccess(mcpAccess(cfg))
}

func (m *Manager) detachMCPLocked() *mcpserver.Server {
	server := m.mcpServer
	m.mcpServer = nil
	m.mcpListen = ""
	m.mcpLastError = ""
	m.mcpStale = false
	if server != nil {
		server.UpdateAccess(mcpserver.Access{Enabled: false})
	}
	return server
}

func closeMCP(ctx context.Context, server *mcpserver.Server) error {
	if server == nil {
		return nil
	}
	if err := server.Close(ctx); err != nil {
		return fmt.Errorf("关闭 MCP 端点: %w", err)
	}
	return nil
}

func (m *Manager) mcpRuntimeStatus(cfg config.Config) mcpStatus {
	status := mcpStatus{}
	server := m.mcpServer
	if server != nil {
		status.Listen = server.Addr()
		if err := server.Err(); err != nil {
			status.LastError = err.Error()
		}
	}
	status.Running = server != nil && status.LastError == ""
	if m.mcpLastError != "" && status.LastError == "" && (cfg.MCP.Enabled || status.Running) {
		status.LastError = m.mcpLastError
	}
	status.RestartRequired = m.mcpStale ||
		cfg.MCP.Enabled != status.Running ||
		(cfg.MCP.Enabled && status.Running && cfg.MCP.Listen != m.mcpListen)
	return status
}
