package manager

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

type testMCPStatus struct {
	Running         bool   `json:"running"`
	Listen          string `json:"listen"`
	LastError       string `json:"last_error"`
	RestartRequired bool   `json:"restart_required"`
}

type testStatusWithMCP struct {
	MCP testMCPStatus `json:"mcp"`
}

func freeMCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

func mcpListenForPort(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func mcpInitialize(t *testing.T, listen, token string) (int, string) {
	t.Helper()
	const body = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"manager-test","version":"1"}}}`
	request, err := http.NewRequest(http.MethodPost, "http://"+listen+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("请求 MCP 初始化: %v", err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 512))
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(responseBody)
}

func TestManager_StartMCP_StatusAndAuth(t *testing.T) {
	// Given 启用 MCP 的配置
	cfg := testBaseConfig(t)
	port := freeMCPPort(t)
	cfg.MCP.Enabled = true
	cfg.MCP.Listen = mcpListenForPort(port)
	cfg.MCP.Token = "mcp-token-0123456789"
	env := startTestManager(t, cfg)

	// Then 状态显示端点正在监听且无需重启
	status, rpcErr, _ := callRPC[testStatusWithMCP](t, env.rpc, "status", nil)
	if rpcErr != nil {
		t.Fatalf("status: %+v", rpcErr)
	}
	if !status.MCP.Running || status.MCP.RestartRequired || status.MCP.LastError != "" {
		t.Fatalf("MCP 状态 = %+v", status.MCP)
	}
	if status.MCP.Listen != cfg.MCP.Listen {
		t.Fatalf("MCP 监听 = %q", status.MCP.Listen)
	}

	// And 正确令牌能初始化，错误令牌被拒绝
	if code, body := mcpInitialize(t, cfg.MCP.Listen, cfg.MCP.Token); code != http.StatusOK {
		t.Fatalf("正确令牌初始化 code=%d body=%q", code, body)
	}
	if code, _ := mcpInitialize(t, cfg.MCP.Listen, "wrong-token-0123456789"); code != http.StatusUnauthorized {
		t.Fatalf("错误令牌初始化 code=%d", code)
	}

	// And 管理面配置不回显任务令牌
	current, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	if current.Config.MCP.Token != "" || !current.Config.MCP.TokenSet {
		t.Fatalf("脱敏后的 MCP 配置 = %+v", current.Config.MCP)
	}
}

func TestManager_StartMCP_DisabledByDefault(t *testing.T) {
	// Given 配置保持 MCP 关闭，但给出一个保留的监听地址
	cfg := testBaseConfig(t)
	cfg.MCP.Enabled = false
	cfg.MCP.Listen = mcpListenForPort(freeMCPPort(t))
	env := startTestManager(t, cfg)

	// Then 状态显示未监听，也不需要重启
	status, rpcErr, _ := callRPC[testStatusWithMCP](t, env.rpc, "status", nil)
	if rpcErr != nil {
		t.Fatalf("status: %+v", rpcErr)
	}
	if status.MCP.Running || status.MCP.RestartRequired || status.MCP.LastError != "" || status.MCP.Listen != "" {
		t.Fatalf("关闭时的 MCP 状态 = %+v", status.MCP)
	}
}

func TestManager_StartMCP_BindFailureIsNonFatal(t *testing.T) {
	// Given MCP 端口已被占用
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg := testBaseConfig(t)
	cfg.MCP.Enabled = true
	cfg.MCP.Listen = occupied.Addr().String()
	cfg.MCP.Token = "mcp-token-0123456789"

	// When 启动 manager
	env := startTestManager(t, cfg)

	// Then 抓包管理面仍可用，MCP 状态报告失败并要求重启
	status, rpcErr, _ := callRPC[testStatusWithMCP](t, env.rpc, "status", nil)
	if rpcErr != nil {
		t.Fatalf("status: %+v", rpcErr)
	}
	if status.MCP.Running || !status.MCP.RestartRequired || status.MCP.LastError == "" {
		t.Fatalf("绑定失败后的 MCP 状态 = %+v", status.MCP)
	}
}

func TestManager_ApplyMCP_TokenRotationAndDisableImmediate(t *testing.T) {
	// Given 运行中端点使用令牌 A
	cfg := testBaseConfig(t)
	port := freeMCPPort(t)
	cfg.MCP.Enabled = true
	cfg.MCP.Listen = mcpListenForPort(port)
	cfg.MCP.Token = "mcp-token-0123456789"
	env := startTestManager(t, cfg)
	if code, body := mcpInitialize(t, cfg.MCP.Listen, cfg.MCP.Token); code != http.StatusOK {
		t.Fatalf("初始令牌 code=%d body=%q", code, body)
	}

	// When 应用新令牌 B
	current, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	candidate := current.Config
	candidate.MCP.Token = "mcp-token-rotated-0123456789"
	candidate.MCP.TokenSet = false
	if _, rpcErr, _ = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	}); rpcErr != nil {
		t.Fatalf("轮换令牌: %+v", rpcErr)
	}

	// Then 旧令牌立即失效、新令牌可用，且无需重启监听
	if code, _ := mcpInitialize(t, cfg.MCP.Listen, cfg.MCP.Token); code != http.StatusUnauthorized {
		t.Fatalf("旧令牌 code=%d", code)
	}
	if code, body := mcpInitialize(t, cfg.MCP.Listen, candidate.MCP.Token); code != http.StatusOK {
		t.Fatalf("新令牌 code=%d body=%q", code, body)
	}
	status, rpcErr, _ := callRPC[testStatusWithMCP](t, env.rpc, "status", nil)
	if rpcErr != nil {
		t.Fatalf("status: %+v", rpcErr)
	}
	if !status.MCP.Running || status.MCP.RestartRequired {
		t.Fatalf("轮换后的 MCP 状态 = %+v", status.MCP)
	}

	// When 关闭 MCP
	current, rpcErr, _ = callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	candidate = current.Config
	candidate.MCP.Enabled = false
	candidate.MCP.Token = ""
	candidate.MCP.TokenSet = false
	if _, rpcErr, _ = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	}); rpcErr != nil {
		t.Fatalf("关闭 MCP: %+v", rpcErr)
	}

	// Then 新令牌立即失效，旧监听仍存在但状态提示重启
	if code, _ := mcpInitialize(t, cfg.MCP.Listen, "mcp-token-rotated-0123456789"); code != http.StatusUnauthorized {
		t.Fatalf("关闭后令牌 code=%d", code)
	}
	status, rpcErr, _ = callRPC[testStatusWithMCP](t, env.rpc, "status", nil)
	if rpcErr != nil {
		t.Fatalf("status: %+v", rpcErr)
	}
	if !status.MCP.Running || !status.MCP.RestartRequired {
		t.Fatalf("关闭后的 MCP 状态 = %+v", status.MCP)
	}

	// When 清除令牌后尝试不填令牌重新启用，Then 配置被拒绝
	current, rpcErr, _ = callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	if current.Config.MCP.Token != "" || current.Config.MCP.TokenSet {
		t.Fatalf("关闭并清除后的 MCP 配置 = %+v", current.Config.MCP)
	}
	candidate = current.Config
	candidate.MCP.Enabled = true
	candidate.MCP.Token = ""
	candidate.MCP.TokenSet = false
	if _, rpcErr, _ = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	}); rpcErr == nil || rpcErr.Code != CodeInvalidConfig {
		t.Fatalf("无令牌重新启用 MCP 错误 = %+v", rpcErr)
	}

	// When 在重启前重新启用并换成新令牌
	current, rpcErr, _ = callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	candidate = current.Config
	candidate.MCP.Enabled = true
	candidate.MCP.Token = "mcp-token-reenabled-0123456789"
	candidate.MCP.TokenSet = false
	if _, rpcErr, _ = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	}); rpcErr != nil {
		t.Fatalf("先关闭再启用 MCP: %+v", rpcErr)
	}

	// Then 旧监听仍被拒绝，必须重启后才能恢复
	if code, _ := mcpInitialize(t, cfg.MCP.Listen, candidate.MCP.Token); code != http.StatusUnauthorized {
		t.Fatalf("重启前重新启用 code=%d", code)
	}
	status, rpcErr, _ = callRPC[testStatusWithMCP](t, env.rpc, "status", nil)
	if rpcErr != nil {
		t.Fatalf("status: %+v", rpcErr)
	}
	if !status.MCP.Running || !status.MCP.RestartRequired {
		t.Fatalf("重新启用后的 MCP 状态 = %+v", status.MCP)
	}
}

func TestManager_ApplyMCP_ListenChangeRequiresRestart(t *testing.T) {
	// Given 运行中的端点监听地址 A
	cfg := testBaseConfig(t)
	firstPort := freeMCPPort(t)
	secondPort := freeMCPPort(t)
	for firstPort == secondPort {
		secondPort = freeMCPPort(t)
	}
	cfg.MCP.Enabled = true
	cfg.MCP.Listen = mcpListenForPort(firstPort)
	cfg.MCP.Token = "mcp-token-0123456789"
	env := startTestManager(t, cfg)
	if code, body := mcpInitialize(t, cfg.MCP.Listen, cfg.MCP.Token); code != http.StatusOK {
		t.Fatalf("地址 A code=%d body=%q", code, body)
	}

	// When 将监听地址改为 B
	current, rpcErr, _ := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil {
		t.Fatalf("get_config: %+v", rpcErr)
	}
	candidate := current.Config
	candidate.MCP.Listen = mcpListenForPort(secondPort)
	if _, rpcErr, _ = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	}); rpcErr != nil {
		t.Fatalf("修改监听地址: %+v", rpcErr)
	}

	// Then 旧监听拒绝访问，状态报告仍需重启
	if code, _ := mcpInitialize(t, cfg.MCP.Listen, cfg.MCP.Token); code != http.StatusUnauthorized {
		t.Fatalf("地址变更后旧监听 code=%d", code)
	}
	status, rpcErr, _ := callRPC[testStatusWithMCP](t, env.rpc, "status", nil)
	if rpcErr != nil {
		t.Fatalf("status: %+v", rpcErr)
	}
	if !status.MCP.Running || !status.MCP.RestartRequired || status.MCP.Listen != cfg.MCP.Listen {
		t.Fatalf("地址变更后的 MCP 状态 = %+v", status.MCP)
	}

	// When 重启 manager
	stopCtx, cancelStop := context.WithTimeout(context.Background(), 5*time.Second)
	if err := env.m.Stop(stopCtx); err != nil {
		cancelStop()
		t.Fatalf("停止 manager: %v", err)
	}
	cancelStop()
	if err := env.m.Start(); err != nil {
		t.Fatalf("重启 manager: %v", err)
	}

	// Then 新地址可用且状态恢复一致
	if code, body := mcpInitialize(t, candidate.MCP.Listen, cfg.MCP.Token); code != http.StatusOK {
		t.Fatalf("重启后地址 B code=%d body=%q", code, body)
	}
	status, rpcErr, _ = callRPC[testStatusWithMCP](t, env.rpc, "status", nil)
	if rpcErr != nil {
		t.Fatalf("status: %+v", rpcErr)
	}
	if !status.MCP.Running || status.MCP.RestartRequired || status.MCP.Listen != candidate.MCP.Listen {
		t.Fatalf("重启后的 MCP 状态 = %+v", status.MCP)
	}
}
