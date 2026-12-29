package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

type managerWebTestClient struct {
	t       *testing.T
	baseURL string
	client  *http.Client
}

func newManagerWebTestClient(t *testing.T, address string) *managerWebTestClient {
	t.Helper()
	return &managerWebTestClient{
		t:       t,
		baseURL: "http://" + address,
		client:  &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *managerWebTestClient) do(method, path string, body []byte, cookie *http.Cookie, csrf string) (int, []byte, []*http.Cookie) {
	c.t.Helper()
	request, err := http.NewRequest(method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		c.t.Fatalf("创建请求 %s %s: %v", method, path, err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	response, err := c.client.Do(request)
	if err != nil {
		c.t.Fatalf("请求 %s %s: %v", method, path, err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		c.t.Fatalf("读取 %s %s 响应: %v", method, path, err)
	}
	return response.StatusCode, raw, response.Cookies()
}

func (c *managerWebTestClient) login(username, password string) (*http.Cookie, string) {
	c.t.Helper()
	raw, err := json.Marshal(map[string]string{"username": username, "password": password})
	if err != nil {
		c.t.Fatalf("编码登录请求: %v", err)
	}
	status, body, cookies := c.do(http.MethodPost, "/api/login", raw, nil, "")
	if status != http.StatusOK {
		c.t.Fatalf("登录 %s 状态 = %d, body=%s", username, status, body)
	}
	var payload struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		c.t.Fatalf("解析登录响应: %v", err)
	}
	if len(cookies) != 1 || payload.CSRF == "" {
		c.t.Fatalf("登录响应缺少 Cookie 或 CSRF: cookies=%+v, body=%s", cookies, body)
	}
	return cookies[0], payload.CSRF
}

func (c *managerWebTestClient) rpc(method string, params any, cookie *http.Cookie, csrf string) (int, []byte) {
	c.t.Helper()
	request := map[string]any{"method": method}
	if params != nil {
		request["params"] = params
	}
	raw, err := json.Marshal(request)
	if err != nil {
		c.t.Fatalf("编码 RPC 请求: %v", err)
	}
	status, body, _ := c.do(http.MethodPost, "/api/rpc", raw, cookie, csrf)
	return status, body
}

type testWebRPCStatus struct {
	Result struct {
		Web webStatus `json:"web"`
	} `json:"result"`
}

func managerWebStatus(t *testing.T, m *Manager) webStatus {
	t.Helper()
	status, err := m.Status(context.Background())
	if err != nil {
		t.Fatalf("读取 manager 状态: %v", err)
	}
	return status.Web
}

func freeWebPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("分配空闲端口: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

func webListenForPort(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func TestManager_WebRuntimeServesAndRestartsOnNewListen(t *testing.T) {
	// Given manager 配置了 Web 会话与默认监听
	cfg := testBaseConfig(t)
	cfg.Web.Listen = "127.0.0.1:0"
	env := startTestManager(t, cfg)
	web := managerWebStatus(t, env.m)
	if !web.Running || web.RestartRequired || web.LastError != "" {
		t.Fatalf("Web 初始状态 = %+v", web)
	}
	if web.Listen != cfg.Web.Listen || web.BoundListen == "" || web.BoundListen == web.Listen {
		t.Fatalf("Web 监听状态 = %+v", web)
	}
	client := newManagerWebTestClient(t, web.BoundListen)

	// When 通过 Web 登录并调用管理 RPC
	cookie, csrf := client.login("admin", testWebPassword)
	statusCode, body := client.rpc("status", map[string]any{}, cookie, csrf)
	if statusCode != http.StatusOK {
		t.Fatalf("经 Web 调用 status 状态 = %d, body=%s", statusCode, body)
	}
	var statusResponse testWebRPCStatus
	if err := json.Unmarshal(body, &statusResponse); err != nil {
		t.Fatalf("解析 Web status 响应: %v", err)
	}
	if !statusResponse.Result.Web.Running {
		t.Fatalf("Web RPC status 未显示 Web 运行: %+v", statusResponse.Result.Web)
	}

	// When 改变 Web 用户名
	current, revision, err := env.m.Config()
	if err != nil {
		t.Fatalf("读取配置: %v", err)
	}
	candidate := current.Clone()
	candidate.Web.Username = "operator"
	if _, err := env.m.ApplyConfig(revision, candidate, false); err != nil {
		t.Fatalf("应用用户名配置: %v", err)
	}

	// Then 旧会话失效，新用户名可登录
	if statusCode, _ := client.rpc("status", map[string]any{}, cookie, csrf); statusCode != http.StatusUnauthorized {
		t.Fatalf("用户名变更后旧会话状态 = %d", statusCode)
	}
	operatorCookie, operatorCSRF := client.login("operator", testWebPassword)
	if statusCode, body := client.rpc("status", map[string]any{}, operatorCookie, operatorCSRF); statusCode != http.StatusOK {
		t.Fatalf("新用户名 RPC 状态 = %d, body=%s", statusCode, body)
	}

	// When 修改 Web 监听地址
	port := freeWebPort(t)
	newListen := webListenForPort(port)
	current, revision, err = env.m.Config()
	if err != nil {
		t.Fatalf("读取配置: %v", err)
	}
	candidate = current.Clone()
	candidate.Web.Listen = newListen
	if _, err := env.m.ApplyConfig(revision, candidate, false); err != nil {
		t.Fatalf("应用监听配置: %v", err)
	}

	// Then 现有监听继续服务，并标记需要重启
	web = managerWebStatus(t, env.m)
	if !web.Running || !web.RestartRequired || web.Listen != cfg.Web.Listen || web.BoundListen == "" {
		t.Fatalf("修改监听后的 Web 状态 = %+v", web)
	}
	if statusCode, body := client.rpc("status", map[string]any{}, operatorCookie, operatorCSRF); statusCode != http.StatusOK {
		t.Fatalf("修改监听后旧端口 RPC 状态 = %d, body=%s", statusCode, body)
	}

	// When 停止并重启 manager
	oldAddress := web.BoundListen
	stopManager(t, env.m)
	if conn, err := net.DialTimeout("tcp", oldAddress, 500*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("停止后旧 Web 地址仍可连接: %s", oldAddress)
	}
	second := startPreparedManager(t, env.m.opts)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = second.Stop(ctx)
	})

	// Then 重启后在新地址监听且无需再次重启
	web = managerWebStatus(t, second)
	if !web.Running || web.RestartRequired || web.Listen != newListen || web.BoundListen != newListen {
		t.Fatalf("重启后的 Web 状态 = %+v", web)
	}
	client = newManagerWebTestClient(t, newListen)
	newCookie, newCSRF := client.login("operator", testWebPassword)
	if statusCode, body := client.rpc("status", map[string]any{}, newCookie, newCSRF); statusCode != http.StatusOK {
		t.Fatalf("新地址 RPC 状态 = %d, body=%s", statusCode, body)
	}
}

func TestManager_WebBindFailureKeepsManagementAvailable(t *testing.T) {
	// Given Web 端口被占用
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("占用端口: %v", err)
	}
	t.Cleanup(func() { _ = occupied.Close() })
	cfg := testBaseConfig(t)
	cfg.Web.Listen = occupied.Addr().String()

	// When 启动 manager
	env := startTestManager(t, cfg)

	// Then Web 未运行且记录错误，但管理 RPC 仍可用
	web := managerWebStatus(t, env.m)
	if web.Running || web.LastError == "" {
		t.Fatalf("绑定失败后的 Web 状态 = %+v", web)
	}
	got, rpcErr, _ := callRPC[struct {
		Web webStatus `json:"web"`
	}](t, env.rpc, "status", nil)
	if rpcErr != nil {
		t.Fatalf("绑定失败后 status RPC: %+v", rpcErr)
	}
	if got.Web.Running || got.Web.LastError == "" {
		t.Fatalf("绑定失败后 RPC status = %+v", got.Web)
	}
}
