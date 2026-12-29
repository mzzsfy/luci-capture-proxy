package manager

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/rpcclient"
)

type testBasicWeb struct {
	Listen      string `json:"listen"`
	Username    string `json:"username"`
	PasswordSet bool   `json:"password_set"`
}

type testBasicResult struct {
	Revision       uint64       `json:"revision"`
	CaptureEnabled bool         `json:"capture_enabled"`
	Web            testBasicWeb `json:"web"`
	WebStatus      webStatus    `json:"web_status"`
}

type testApplyBasicWeb struct {
	Listen   string `json:"listen"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
}

type testApplyBasicParams struct {
	ExpectedRevision uint64            `json:"expected_revision"`
	CaptureEnabled   bool              `json:"capture_enabled"`
	Web              testApplyBasicWeb `json:"web"`
}

func callRawRPC(t *testing.T, client *rpcclient.Client, method string, params any) (json.RawMessage, *rpcErrorBody, int) {
	t.Helper()
	var raw json.RawMessage
	if params != nil {
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatalf("编码 RPC 参数: %v", err)
		}
		raw = encoded
	}
	body, status, err := client.Call(context.Background(), method, raw)
	if err != nil {
		t.Fatalf("调用 RPC %s: %v", method, err)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcErrorBody   `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("解析 RPC %s 响应 %q: %v", method, body, err)
	}
	if envelope.Error != nil {
		return nil, envelope.Error, status
	}
	return envelope.Result, nil, status
}

func decodeBasicResult(t *testing.T, raw json.RawMessage) testBasicResult {
	t.Helper()
	var result testBasicResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析基础设置响应 %s: %v", raw, err)
	}
	return result
}

func fetchBasicResult(t *testing.T, client *rpcclient.Client) testBasicResult {
	t.Helper()
	raw, rpcErr, code := callRawRPC(t, client, "get_basic", nil)
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("get_basic code=%d err=%+v", code, rpcErr)
	}
	return decodeBasicResult(t, raw)
}

func assertJSONKeys(t *testing.T, raw json.RawMessage, want ...string) {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("解析对象 %s: %v", raw, err)
	}
	if len(fields) != len(want) {
		t.Fatalf("JSON 字段 = %v, want %v", fields, want)
	}
	for _, key := range want {
		if _, ok := fields[key]; !ok {
			t.Fatalf("JSON 缺少字段 %q: %s", key, raw)
		}
	}
}

func TestManager_BasicConfigGetAndApply(t *testing.T) {
	// Given manager 具有设备、上游密钥、MCP 令牌与 Web 密码
	cfg := testBaseConfig(t)
	cfg.Devices = []config.Device{testDevice("测试设备", "example.com")}
	cfg.Upstreams = []config.Upstream{{
		ID:       "local-upstream",
		Name:     "本地上游",
		Scheme:   config.SchemeHTTP,
		Host:     "127.0.0.1",
		Port:     3128,
		Username: "user",
		Password: "upstream-secret",
	}}
	cfg.MCP.Token = "mcp-secret-token"
	env := startTestManager(t, cfg)

	// When 读取基础设置
	rawBasic, rpcErr, code := callRawRPC(t, env.rpc, "get_basic", nil)
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("get_basic code=%d err=%+v", code, rpcErr)
	}
	basic := decodeBasicResult(t, rawBasic)
	assertJSONKeys(t, rawBasic, "revision", "capture_enabled", "web", "web_status")
	var basicFields map[string]json.RawMessage
	if err := json.Unmarshal(rawBasic, &basicFields); err != nil {
		t.Fatalf("解析基础设置字段: %v", err)
	}
	assertJSONKeys(t, basicFields["web"], "listen", "username", "password_set")

	// Then 仅返回基础字段，不含密码哈希或明文，并反映运行状态
	initialConfig, _, err := env.m.Config()
	if err != nil {
		t.Fatalf("读取当前配置: %v", err)
	}
	if basic.Revision != initialConfig.Revision || !basic.CaptureEnabled {
		t.Fatalf("基础设置状态 = %+v", basic)
	}
	if basic.Web.Listen != cfg.Web.Listen || basic.Web.Username != "admin" || !basic.Web.PasswordSet {
		t.Fatalf("基础设置 Web = %+v", basic.Web)
	}
	if strings.Contains(string(rawBasic), cfg.Web.PasswordHash) || strings.Contains(string(rawBasic), testWebPassword) || strings.Contains(string(rawBasic), "password_hash") {
		t.Fatalf("基础设置响应泄露密码: %s", rawBasic)
	}
	if !basic.WebStatus.Running || basic.WebStatus.Listen != cfg.Web.Listen || basic.WebStatus.BoundListen == "" || basic.WebStatus.RestartRequired {
		t.Fatalf("基础设置 Web 运行状态 = %+v", basic.WebStatus)
	}

	web := managerWebStatus(t, env.m)
	client := newManagerWebTestClient(t, web.BoundListen)
	adminCookie, adminCSRF := client.login("admin", testWebPassword)

	// When 仅修改捕获开关、Web 用户名并保持密码为空
	rawApplied, rpcErr, code := callRawRPC(t, env.rpc, "apply_basic", testApplyBasicParams{
		ExpectedRevision: basic.Revision,
		CaptureEnabled:   false,
		Web: testApplyBasicWeb{
			Listen:   cfg.Web.Listen,
			Username: "operator",
		},
	})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("apply_basic code=%d err=%+v", code, rpcErr)
	}
	applied := decodeBasicResult(t, rawApplied)
	if applied.Revision != basic.Revision+1 || applied.CaptureEnabled || applied.Web.Username != "operator" || applied.Web.Listen != cfg.Web.Listen || !applied.Web.PasswordSet || !applied.WebStatus.Running || applied.WebStatus.RestartRequired {
		t.Fatalf("apply_basic 结果 = %+v", applied)
	}

	// Then 旧 Web 会话失效，但其它配置和原密码哈希保持不变
	if status, _ := client.rpc("status", map[string]any{}, adminCookie, adminCSRF); status != http.StatusUnauthorized {
		t.Fatalf("apply_basic 修改用户名后旧会话状态 = %d", status)
	}
	saved, err := config.LoadFile(env.m.opts.ConfigPath)
	if err != nil {
		t.Fatalf("读取已保存配置: %v", err)
	}
	if saved.CaptureEnabled || saved.Web.Username != "operator" || saved.Web.PasswordHash != cfg.Web.PasswordHash {
		t.Fatalf("apply_basic 保存配置 = capture=%v web=%+v", saved.CaptureEnabled, saved.Web)
	}
	if len(saved.Devices) != 1 || saved.Devices[0].MAC != testDeviceMAC {
		t.Fatalf("apply_basic 丢失设备配置: %+v", saved.Devices)
	}
	if len(saved.Upstreams) != 1 || saved.Upstreams[0].Password != "upstream-secret" {
		t.Fatalf("apply_basic 丢失上游密钥: %+v", saved.Upstreams)
	}
	if saved.MCP.Token != cfg.MCP.Token {
		t.Fatalf("apply_basic 丢失 MCP 令牌: %q", saved.MCP.Token)
	}
	operatorCookie, operatorCSRF := client.login("operator", testWebPassword)

	// When 使用过期版本提交基础设置
	rawStale, rpcErr, code := callRawRPC(t, env.rpc, "apply_basic", testApplyBasicParams{
		ExpectedRevision: basic.Revision,
		CaptureEnabled:   true,
		Web: testApplyBasicWeb{
			Listen:   cfg.Web.Listen,
			Username: "should-not-apply",
			Password: "another long password",
		},
	})
	if rawStale != nil || rpcErr == nil || rpcErr.Code != CodeRevisionConflict || code != http.StatusConflict {
		t.Fatalf("过期版本 apply_basic code=%d err=%+v", code, rpcErr)
	}

	// When 提交不满足策略的新密码
	current := fetchBasicResult(t, env.rpc)
	rawWeak, rpcErr, code := callRawRPC(t, env.rpc, "apply_basic", testApplyBasicParams{
		ExpectedRevision: current.Revision,
		CaptureEnabled:   false,
		Web: testApplyBasicWeb{
			Listen:   cfg.Web.Listen,
			Username: "operator",
			Password: "short",
		},
	})
	if rawWeak != nil || rpcErr == nil || rpcErr.Code != CodeInvalidConfig || code != http.StatusBadRequest {
		t.Fatalf("弱密码 apply_basic code=%d err=%+v", code, rpcErr)
	}
	if afterWeak := fetchBasicResult(t, env.rpc); afterWeak.Revision != current.Revision {
		t.Fatalf("弱密码提交改变了 revision: %d -> %d", current.Revision, afterWeak.Revision)
	}

	// When 设置新密码
	const newPassword = "new web password for test"
	rawChanged, rpcErr, code := callRawRPC(t, env.rpc, "apply_basic", testApplyBasicParams{
		ExpectedRevision: current.Revision,
		CaptureEnabled:   true,
		Web: testApplyBasicWeb{
			Listen:   cfg.Web.Listen,
			Username: "operator",
			Password: newPassword,
		},
	})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("新密码 apply_basic code=%d err=%+v", code, rpcErr)
	}
	changed := decodeBasicResult(t, rawChanged)
	if changed.Revision != current.Revision+1 || !changed.CaptureEnabled || changed.Web.Username != "operator" || !changed.Web.PasswordSet || changed.WebStatus.RestartRequired {
		t.Fatalf("新密码 apply_basic 结果 = %+v", changed)
	}

	// Then 只保存新哈希、旧会话失效，新密码可登录
	changedSaved, err := config.LoadFile(env.m.opts.ConfigPath)
	if err != nil {
		t.Fatalf("读取改密后配置: %v", err)
	}
	if changedSaved.Web.PasswordHash == cfg.Web.PasswordHash || !config.VerifyWebPassword(changedSaved.Web.PasswordHash, newPassword) {
		t.Fatalf("Web 密码哈希未更新: %+v", changedSaved.Web)
	}
	rawConfig, err := os.ReadFile(env.m.opts.ConfigPath)
	if err != nil {
		t.Fatalf("读取原始配置文件: %v", err)
	}
	if strings.Contains(string(rawConfig), newPassword) {
		t.Fatal("配置文件包含新 Web 密码明文")
	}
	if status, _ := client.rpc("status", map[string]any{}, operatorCookie, operatorCSRF); status != http.StatusUnauthorized {
		t.Fatalf("改密后旧会话状态 = %d", status)
	}
	if loginAttempt := client.loginExpectFailure("operator", testWebPassword); loginAttempt != http.StatusUnauthorized {
		t.Fatalf("改密后旧密码状态 = %d", loginAttempt)
	}
	_, _ = client.login("operator", newPassword)

	// When 通过通用 apply_config 试图改写密码哈希
	configRaw, configErr, configCode := callRawRPC(t, env.rpc, "get_config", nil)
	if configErr != nil || configCode != http.StatusOK {
		t.Fatalf("get_config code=%d err=%+v", configCode, configErr)
	}
	var currentConfig getConfigResult
	if err := json.Unmarshal(configRaw, &currentConfig); err != nil {
		t.Fatalf("解析 get_config: %v", err)
	}
	candidate := currentConfig.Config
	candidate.Web.PasswordHash = cfg.Web.PasswordHash
	_, rpcErr, code = callRawRPC(t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: currentConfig.Revision,
		Config:           candidate,
	})
	if rpcErr == nil || rpcErr.Code != CodeInvalidConfig || code != http.StatusBadRequest {
		t.Fatalf("通用配置改写 Web 哈希 code=%d err=%+v", code, rpcErr)
	}
}

func (c *managerWebTestClient) loginExpectFailure(username, password string) int {
	c.t.Helper()
	raw, err := json.Marshal(map[string]string{"username": username, "password": password})
	if err != nil {
		c.t.Fatalf("编码登录请求: %v", err)
	}
	status, _, _ := c.do(http.MethodPost, "/api/login", raw, nil, "")
	return status
}
