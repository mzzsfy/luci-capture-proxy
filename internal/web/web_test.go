package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	testWebUsername = "admin"
	testWebPassword = "correct horse battery staple"
	testWebRemote   = "192.0.2.10:40000"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type rpcCall struct {
	method      string
	path        string
	contentType string
	body        string
}

type rpcRecorder struct {
	mu    sync.Mutex
	calls []rpcCall
}

func (r *rpcRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.calls = append(r.calls, rpcCall{
		method:      req.Method,
		path:        req.URL.Path,
		contentType: req.Header.Get("Content-Type"),
		body:        string(body),
	})
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"result":{"ok":true}}`))
}

func (r *rpcRecorder) snapshot() []rpcCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]rpcCall(nil), r.calls...)
}

func testPasswordHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("生成测试密码哈希: %v", err)
	}
	return string(hash)
}

func newTestWeb(t *testing.T) (*Server, *rpcRecorder, *testClock, string) {
	t.Helper()
	clock := newTestClock()
	rpc := &rpcRecorder{}
	hash := testPasswordHash(t, testWebPassword)
	server, err := New(Options{
		Username:     testWebUsername,
		PasswordHash: hash,
		RPC:          rpc,
		Certificate:  func() ([]byte, error) { return []byte(testCertificatePEM), nil },
		Now:          clock.Now,
	})
	if err != nil {
		t.Fatalf("创建 Web 服务: %v", err)
	}
	return server, rpc, clock, hash
}

func perform(handler http.Handler, method, target, body, remote string, cookie *http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	if remote != "" {
		req.RemoteAddr = remote
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func jsonBody(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("编码 JSON: %v", err)
	}
	return string(raw)
}

func loginBody(t *testing.T, username, password string) string {
	t.Helper()
	return jsonBody(t, map[string]string{"username": username, "password": password})
}

func postLogin(handler http.Handler, remote, contentType, body string) *httptest.ResponseRecorder {
	headers := map[string]string{}
	if contentType != "" {
		headers["Content-Type"] = contentType
	}
	return perform(handler, http.MethodPost, "/api/login", body, remote, nil, headers)
}

func loginSession(t *testing.T, handler http.Handler, remote, username, password string) (*http.Cookie, string) {
	t.Helper()
	rec := postLogin(handler, remote, "application/json", loginBody(t, username, password))
	if rec.Code != http.StatusOK {
		t.Fatalf("登录失败，状态 %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Username string `json:"username"`
		CSRF     string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("解析登录响应: %v", err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("登录响应 Cookie 数量 = %d", len(cookies))
	}
	return cookies[0], payload.CSRF
}

func decodeErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var payload struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("解析错误响应 %q: %v", rec.Body.String(), err)
	}
	if payload.Error.Message == "" {
		t.Fatalf("错误响应缺少 message: %s", rec.Body.String())
	}
	return payload.Error.Code
}

func assertSecurityHeaders(t *testing.T, header http.Header) {
	t.Helper()
	if header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", header.Get("X-Content-Type-Options"))
	}
	if header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("X-Frame-Options = %q", header.Get("X-Frame-Options"))
	}
	if header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q", header.Get("Referrer-Policy"))
	}
	if !strings.Contains(header.Get("Cache-Control"), "no-store") {
		t.Fatalf("Cache-Control = %q", header.Get("Cache-Control"))
	}
	csp := header.Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("缺少 Content-Security-Policy")
	}
	for _, directive := range strings.Split(csp, ";") {
		directive = strings.TrimSpace(directive)
		if strings.HasPrefix(directive, "script-src") {
			if strings.Contains(directive, "unsafe-inline") || strings.Contains(directive, "unsafe-eval") || !strings.Contains(directive, "'self'") {
				t.Fatalf("script-src 过于宽松: %q", directive)
			}
		}
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP 缺少 frame-ancestors 'none': %q", csp)
	}
}

func TestNew_RejectsIncompleteOptions(t *testing.T) {
	hash := testPasswordHash(t, testWebPassword)
	rpc := &rpcRecorder{}
	if _, err := New(Options{Username: testWebUsername, PasswordHash: hash}); err == nil {
		t.Fatal("缺少 RPC 处理器时应拒绝")
	}
	if _, err := New(Options{Username: testWebUsername, RPC: rpc}); err == nil {
		t.Fatal("缺少密码哈希时应拒绝")
	}
	if _, err := New(Options{PasswordHash: hash, RPC: rpc}); err == nil {
		t.Fatal("缺少用户名时应拒绝")
	}
	if _, err := New(Options{Username: testWebUsername, PasswordHash: hash, RPC: rpc}); err == nil {
		t.Fatal("缺少 CA 根证书读取器时应拒绝")
	}
}

func TestServer_StaticResourcesAndSecurityHeaders(t *testing.T) {
	server, _, _, _ := newTestWeb(t)

	// Given 静态资源无需认证
	for _, tc := range []struct {
		path        string
		contentType string
		marker      string
	}{
		{path: "/", contentType: "text/html; charset=utf-8", marker: "<!doctype html>"},
		{path: "/assets/app.js", contentType: "text/javascript; charset=utf-8", marker: "'use strict'"},
		{path: "/assets/app.css", contentType: "text/css; charset=utf-8", marker: ""},
	} {
		rec := perform(server, http.MethodGet, tc.path, "", testWebRemote, nil, nil)
		// Then 返回指定资源类型、内容与安全响应头
		if rec.Code != http.StatusOK {
			t.Fatalf("%s 状态 = %d, body=%s", tc.path, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Type"); got != tc.contentType {
			t.Fatalf("%s Content-Type = %q", tc.path, got)
		}
		if !strings.Contains(strings.ToLower(rec.Body.String()), tc.marker) {
			t.Fatalf("%s 缺少内容 %q", tc.path, tc.marker)
		}
		assertSecurityHeaders(t, rec.Header())
	}

	// When HEAD 请求首页
	rec := perform(server, http.MethodHead, "/", "", testWebRemote, nil, nil)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD / 状态 = %d, body len=%d", rec.Code, rec.Body.Len())
	}

	// When 请求目录、缺失文件或路径穿越
	for _, path := range []string{"/assets/", "/assets/missing.js"} {
		rec := perform(server, http.MethodGet, path, "", testWebRemote, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s 状态 = %d", path, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.Path = "/assets/../index.html"
	rec = httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("路径穿越状态 = %d", rec.Code)
	}

	// When 使用不支持的方法访问静态资源
	rec = perform(server, http.MethodPost, "/", "", testWebRemote, nil, nil)
	if rec.Code != http.StatusMethodNotAllowed || !strings.Contains(rec.Header().Get("Allow"), http.MethodGet) {
		t.Fatalf("POST / 状态 = %d, Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestServer_UnknownRoutesAndMethods(t *testing.T) {
	server, rpc, _, _ := newTestWeb(t)

	// When 请求未知 API
	rec := perform(server, http.MethodGet, "/api/missing", "", testWebRemote, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知 API 状态 = %d", rec.Code)
	}
	if code := decodeErrorCode(t, rec); code != "not_found" {
		t.Fatalf("未知 API code = %q", code)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("未知 API Content-Type = %q", rec.Header().Get("Content-Type"))
	}
	assertSecurityHeaders(t, rec.Header())

	// When 请求未知页面
	rec = perform(server, http.MethodGet, "/missing-page", "", testWebRemote, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知页面状态 = %d", rec.Code)
	}

	// When 使用错误方法访问已知接口
	for _, tc := range []struct {
		method string
		path   string
		allow  string
	}{
		{method: http.MethodGet, path: "/api/login", allow: http.MethodPost},
		{method: http.MethodPost, path: "/api/session", allow: http.MethodGet},
		{method: http.MethodGet, path: "/api/logout", allow: http.MethodPost},
		{method: http.MethodGet, path: "/api/rpc", allow: http.MethodPost},
		{method: http.MethodOptions, path: "/api/rpc", allow: http.MethodPost},
	} {
		rec := perform(server, tc.method, tc.path, "", testWebRemote, nil, nil)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s 状态 = %d", tc.method, tc.path, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Allow"), tc.allow) {
			t.Fatalf("%s %s Allow = %q", tc.method, tc.path, rec.Header().Get("Allow"))
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("%s %s 不应输出 CORS 头", tc.method, tc.path)
		}
	}
	if calls := rpc.snapshot(); len(calls) != 0 {
		t.Fatalf("未认证 RPC 不应被转发: %+v", calls)
	}
}

func TestServer_LoginSessionAndLogout(t *testing.T) {
	server, _, _, _ := newTestWeb(t)

	// Given 未登录
	rec := perform(server, http.MethodGet, "/api/session", "", testWebRemote, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("未登录 session 状态 = %d", rec.Code)
	}
	var unauth struct {
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
		CSRF          string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &unauth); err != nil {
		t.Fatalf("解析未登录 session: %v", err)
	}
	if unauth.Authenticated || unauth.Username != "" || unauth.CSRF != "" {
		t.Fatalf("未登录响应 = %+v", unauth)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("未登录 session 不应签发 Cookie")
	}

	// When 提交错误密码
	rec = postLogin(server, testWebRemote, "application/json", loginBody(t, testWebUsername, "wrong password"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("错误密码状态 = %d", rec.Code)
	}
	if code := decodeErrorCode(t, rec); code != "invalid_credentials" {
		t.Fatalf("错误密码 code = %q", code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("错误密码不应签发 Cookie")
	}

	// When 提交正确凭据
	cookie, csrf := loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)

	// Then Cookie 具备 HttpOnly、SameSite=Strict 与有效期
	if cookie.Name == "" || cookie.Path != "/" || !cookie.HttpOnly || cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge <= 0 {
		t.Fatalf("会话 Cookie 属性异常: %+v", cookie)
	}
	if csrf == "" {
		t.Fatal("登录响应缺少 CSRF 令牌")
	}

	// And 会话接口可读取当前用户与 CSRF
	rec = perform(server, http.MethodGet, "/api/session", "", testWebRemote, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("已登录 session 状态 = %d", rec.Code)
	}
	var auth struct {
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
		CSRF          string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &auth); err != nil {
		t.Fatalf("解析已登录 session: %v", err)
	}
	if !auth.Authenticated || auth.Username != testWebUsername || auth.CSRF != csrf {
		t.Fatalf("已登录响应 = %+v", auth)
	}

	// When 退出缺少 CSRF，会话保持有效
	rec = perform(server, http.MethodPost, "/api/logout", "", testWebRemote, cookie, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("缺少 CSRF 退出状态 = %d", rec.Code)
	}
	if code := decodeErrorCode(t, rec); code != "csrf_failed" {
		t.Fatalf("缺少 CSRF 退出 code = %q", code)
	}
	rec = perform(server, http.MethodGet, "/api/session", "", testWebRemote, cookie, nil)
	if !strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Fatalf("CSRF 失败后会话失效: %s", rec.Body.String())
	}

	// When 带 CSRF 退出
	rec = perform(server, http.MethodPost, "/api/logout", "", testWebRemote, cookie, map[string]string{"X-CSRF-Token": csrf})
	if rec.Code != http.StatusOK {
		t.Fatalf("退出状态 = %d, body=%s", rec.Code, rec.Body.String())
	}
	var loggedOut struct {
		LoggedOut bool `json:"logged_out"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &loggedOut); err != nil || !loggedOut.LoggedOut {
		t.Fatalf("退出响应 = %s, err=%v", rec.Body.String(), err)
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookie.Name && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("退出响应未清除会话 Cookie: %+v", rec.Result().Cookies())
	}

	// Then 旧会话不能再读取会话或调用 RPC
	rec = perform(server, http.MethodGet, "/api/session", "", testWebRemote, cookie, nil)
	unauth = struct {
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
		CSRF          string `json:"csrf_token"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &unauth); err != nil || unauth.Authenticated {
		t.Fatalf("退出后会话仍有效: %s, err=%v", rec.Body.String(), err)
	}
	rec = perform(server, http.MethodPost, "/api/rpc", `{"method":"status"}`, testWebRemote, cookie, map[string]string{
		"Content-Type": "application/json",
		"X-CSRF-Token": csrf,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("退出后 RPC 状态 = %d", rec.Code)
	}
}

func TestServer_RPCRequiresSessionAndCSRF(t *testing.T) {
	server, rpc, _, _ := newTestWeb(t)
	cookie, csrf := loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)
	const rpcBody = `{"method":"status","params":{}}`

	// Given 未登录
	rec := perform(server, http.MethodPost, "/api/rpc", rpcBody, testWebRemote, nil, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录 RPC 状态 = %d", rec.Code)
	}
	if code := decodeErrorCode(t, rec); code != "unauthorized" {
		t.Fatalf("未登录 RPC code = %q", code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("RPC 响应不应输出 CORS 头")
	}

	// Given 已登录但 CSRF 缺失或错误
	for _, token := range []string{"", "wrong-token"} {
		headers := map[string]string{"Content-Type": "application/json"}
		if token != "" {
			headers["X-CSRF-Token"] = token
		}
		rec := perform(server, http.MethodPost, "/api/rpc", rpcBody, testWebRemote, cookie, headers)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("CSRF=%q RPC 状态 = %d", token, rec.Code)
		}
		if code := decodeErrorCode(t, rec); code != "csrf_failed" {
			t.Fatalf("CSRF=%q RPC code = %q", token, code)
		}
	}
	if calls := rpc.snapshot(); len(calls) != 0 {
		t.Fatalf("CSRF 失败时不应转发 RPC: %+v", calls)
	}

	// Given CSRF 正确但请求不是 JSON
	for _, contentType := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
		headers := map[string]string{"X-CSRF-Token": csrf}
		if contentType != "" {
			headers["Content-Type"] = contentType
		}
		rec := perform(server, http.MethodPost, "/api/rpc", rpcBody, testWebRemote, cookie, headers)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("Content-Type=%q RPC 状态 = %d", contentType, rec.Code)
		}
		if code := decodeErrorCode(t, rec); code != "unsupported_media_type" {
			t.Fatalf("Content-Type=%q RPC code = %q", contentType, code)
		}
	}
	if calls := rpc.snapshot(); len(calls) != 0 {
		t.Fatalf("错误 Content-Type 不应转发 RPC: %+v", calls)
	}

	// When 会话、CSRF 与 JSON 均合法
	rec = perform(server, http.MethodPost, "/api/rpc", rpcBody, testWebRemote, cookie, map[string]string{
		"Content-Type": "application/json; charset=utf-8",
		"X-CSRF-Token": csrf,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"result"`) {
		t.Fatalf("合法 RPC 响应 = %d, %s", rec.Code, rec.Body.String())
	}
	calls := rpc.snapshot()
	if len(calls) != 1 || calls[0].method != http.MethodPost || calls[0].path != "/api/rpc" || calls[0].body != rpcBody {
		t.Fatalf("RPC 转发记录 = %+v", calls)
	}
	assertSecurityHeaders(t, rec.Header())
}

func TestServer_SessionExpires(t *testing.T) {
	server, rpc, clock, _ := newTestWeb(t)
	cookie, csrf := loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)
	headers := map[string]string{"Content-Type": "application/json", "X-CSRF-Token": csrf}

	// When 会话尚未过期
	clock.Advance(time.Hour)
	rec := perform(server, http.MethodPost, "/api/rpc", `{"method":"status"}`, testWebRemote, cookie, headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("未过期会话 RPC 状态 = %d", rec.Code)
	}
	if calls := rpc.snapshot(); len(calls) != 1 {
		t.Fatalf("未过期会话应转发 RPC: %+v", calls)
	}

	// When 超过会话有效期
	clock.Advance(48 * time.Hour)
	rec = perform(server, http.MethodPost, "/api/rpc", `{"method":"status"}`, testWebRemote, cookie, headers)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("过期会话 RPC 状态 = %d", rec.Code)
	}
	rec = perform(server, http.MethodGet, "/api/session", "", testWebRemote, cookie, nil)
	if strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Fatalf("过期会话仍被识别: %s", rec.Body.String())
	}
	if calls := rpc.snapshot(); len(calls) != 1 {
		t.Fatalf("过期会话不应转发 RPC: %+v", calls)
	}
}

func TestServer_UpdateCredentialsInvalidatesSessions(t *testing.T) {
	server, rpc, _, currentHash := newTestWeb(t)
	cookie, csrf := loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)

	// Given 凭据未变化
	if server.UpdateCredentials(testWebUsername, currentHash) {
		t.Fatal("相同凭据不应报告变更")
	}
	rec := perform(server, http.MethodPost, "/api/rpc", `{"method":"status"}`, testWebRemote, cookie, map[string]string{
		"Content-Type": "application/json", "X-CSRF-Token": csrf,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("未变更凭据的会话失效: %d", rec.Code)
	}

	// When 修改密码哈希
	const newPassword = "new password of the web admin"
	newHash := testPasswordHash(t, newPassword)
	if !server.UpdateCredentials(testWebUsername, newHash) {
		t.Fatal("修改密码哈希后应报告变更")
	}

	// Then 旧会话失效、旧密码不能登录、新密码可以登录
	rec = perform(server, http.MethodPost, "/api/rpc", `{"method":"status"}`, testWebRemote, cookie, map[string]string{
		"Content-Type": "application/json", "X-CSRF-Token": csrf,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("凭据变更后旧会话 RPC 状态 = %d", rec.Code)
	}
	rec = postLogin(server, testWebRemote, "application/json", loginBody(t, testWebUsername, testWebPassword))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("旧密码状态 = %d", rec.Code)
	}
	_, _ = loginSession(t, server, testWebRemote, testWebUsername, newPassword)
	if calls := rpc.snapshot(); len(calls) != 1 {
		t.Fatalf("凭据变更后 RPC 调用次数 = %d", len(calls))
	}

	// When 只修改用户名
	server2, _, _, hash2 := newTestWeb(t)
	cookie2, _ := loginSession(t, server2, testWebRemote, testWebUsername, testWebPassword)
	if !server2.UpdateCredentials("operator", hash2) {
		t.Fatal("修改用户名后应报告变更")
	}
	rec = perform(server2, http.MethodGet, "/api/session", "", testWebRemote, cookie2, nil)
	if strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Fatalf("用户名变更后旧会话仍有效: %s", rec.Body.String())
	}
	rec = postLogin(server2, testWebRemote, "application/json", loginBody(t, testWebUsername, testWebPassword))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("旧用户名状态 = %d", rec.Code)
	}
	_, _ = loginSession(t, server2, testWebRemote, "operator", testWebPassword)
}

func TestServer_LoginRequestValidation(t *testing.T) {
	server, _, _, _ := newTestWeb(t)

	// Given 非 JSON 请求
	for _, contentType := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
		rec := postLogin(server, testWebRemote, contentType, loginBody(t, testWebUsername, testWebPassword))
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("登录 Content-Type=%q 状态 = %d", contentType, rec.Code)
		}
		if code := decodeErrorCode(t, rec); code != "unsupported_media_type" {
			t.Fatalf("登录 Content-Type=%q code = %q", contentType, code)
		}
	}

	// When 提交非法 JSON
	for _, body := range []string{
		`{`,
		`{"username":"admin","password":"x","extra":1}`,
		`{"username":"admin","password":"x"}{"username":"admin","password":"x"}`,
		`{"username":1,"password":"x"}`,
	} {
		rec := postLogin(server, testWebRemote, "application/json", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("非法 JSON %q 状态 = %d", body, rec.Code)
		}
		if code := decodeErrorCode(t, rec); code != "bad_request" {
			t.Fatalf("非法 JSON %q code = %q", body, code)
		}
	}

	// When 请求体超过上限
	oversized := `{"username":"admin","password":"` + strings.Repeat("a", 64<<10) + `"}`
	rec := postLogin(server, testWebRemote, "application/json", oversized)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("超大登录请求状态 = %d", rec.Code)
	}
	if code := decodeErrorCode(t, rec); code != "payload_too_large" {
		t.Fatalf("超大登录请求 code = %q", code)
	}

	// And 非法请求均未签发 Cookie
	rec = postLogin(server, testWebRemote, "application/json", loginBody(t, testWebUsername, testWebPassword))
	if rec.Code != http.StatusOK {
		t.Fatalf("合法登录状态 = %d", rec.Code)
	}
	if len(rec.Result().Cookies()) != 1 {
		t.Fatalf("合法登录 Cookie 数量 = %d", len(rec.Result().Cookies()))
	}
}
