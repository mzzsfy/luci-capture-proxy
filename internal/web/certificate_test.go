package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	testCertificatePEM  = "-----BEGIN CERTIFICATE-----\nVkVTVENFUlQ=\n-----END CERTIFICATE-----\n"
	testCertificateHost = "192.0.2.10:9876"
)

type certificateLinkPayload struct {
	URL       string `json:"url"`
	QRPNG     string `json:"qr_png"`
	ExpiresAt string `json:"expires_at"`
}

func requestCertificateLink(t *testing.T, server http.Handler, cookie *http.Cookie, csrf string) certificateLinkPayload {
	t.Helper()
	rec := perform(server, http.MethodPost, "http://"+testCertificateHost+"/api/certificate/qr", "{}", testWebRemote, cookie, map[string]string{
		"Content-Type": "application/json",
		"X-CSRF-Token": csrf,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("签发证书二维码状态 = %d, body=%s", rec.Code, rec.Body.String())
	}
	assertSecurityHeaders(t, rec.Header())
	if strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatal("签发二维码响应不应返回证书正文")
	}
	var payload certificateLinkPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("解析证书二维码响应: %v, body=%s", err, rec.Body.String())
	}
	return payload
}

func certificateLinkPath(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("解析证书链接 %q: %v", raw, err)
	}
	if parsed.Scheme != "http" || parsed.Host != testCertificateHost {
		t.Fatalf("证书链接来源异常: %q", raw)
	}
	if !strings.HasPrefix(parsed.Path, "/api/certificate/") {
		t.Fatalf("证书链接路径异常: %q", raw)
	}
	return parsed.RequestURI()
}

func TestServer_CertificateLink_DownloadsPEMWithinTTLAndExpires(t *testing.T) {
	// Given 已登录的 Web 会话和可读取的 CA 根证书
	server, _, clock, _ := newTestWeb(t)
	cookie, csrf := loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)

	// When 签发二维码链接并在有效期内扫码下载两次
	payload := requestCertificateLink(t, server, cookie, csrf)
	linkPath := certificateLinkPath(t, payload.URL)
	for range 2 {
		rec := perform(server, http.MethodGet, linkPath, "", testWebRemote, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("下载证书状态 = %d, body=%s", rec.Code, rec.Body.String())
		}
		if rec.Body.String() != testCertificatePEM {
			t.Fatalf("下载证书内容 = %q", rec.Body.String())
		}
		if got := rec.Header().Get("Content-Type"); got != "application/x-x509-ca-cert" {
			t.Fatalf("证书 Content-Type = %q", got)
		}
		if got := rec.Header().Get("Content-Disposition"); !strings.Contains(got, "attachment") || !strings.Contains(got, "capture-proxy-ca.crt") {
			t.Fatalf("证书 Content-Disposition = %q", got)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Fatalf("证书下载不应签发 Cookie: %+v", rec.Result().Cookies())
		}
		assertSecurityHeaders(t, rec.Header())
	}

	// Then 二维码为可解码 PNG，链接到期时间与有效期一致
	if !strings.HasPrefix(payload.QRPNG, "data:image/png;base64,") {
		t.Fatalf("二维码数据 URI 前缀异常: %q", payload.QRPNG)
	}
	rawQR, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(payload.QRPNG, "data:image/png;base64,"))
	if err != nil {
		t.Fatalf("解码二维码 PNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(rawQR))
	if err != nil {
		t.Fatalf("解析二维码 PNG: %v", err)
	}
	if img.Bounds().Dx() < 100 || img.Bounds().Dy() != img.Bounds().Dx() {
		t.Fatalf("二维码尺寸异常: %v", img.Bounds())
	}
	if got := color.RGBAModel.Convert(img.At(0, 0)).(color.RGBA); got != (color.RGBA{R: 255, G: 255, B: 255, A: 255}) {
		t.Fatalf("二维码左上角不是白色静区: %+v", got)
	}
	dark := 0
	for y := 0; y < img.Bounds().Dy(); y++ {
		for x := 0; x < img.Bounds().Dx(); x++ {
			if color.RGBAModel.Convert(img.At(x, y)).(color.RGBA).R < 128 {
				dark++
			}
		}
	}
	if dark == 0 {
		t.Fatal("二维码图像不含深色模块")
	}
	expires, err := time.Parse(time.RFC3339, payload.ExpiresAt)
	if err != nil {
		t.Fatalf("解析证书链接到期时间: %v", err)
	}
	if want := clock.Now().Add(certificateLinkTTL); !expires.Equal(want) {
		t.Fatalf("证书链接到期时间 = %s, want %s", expires, want)
	}

	// When 到达有效期
	clock.Advance(certificateLinkTTL)
	rec := perform(server, http.MethodGet, linkPath, "", testWebRemote, nil, nil)
	// Then 链接失效
	if rec.Code != http.StatusNotFound {
		t.Fatalf("过期证书链接状态 = %d, body=%s", rec.Code, rec.Body.String())
	}
}

func TestServer_CertificateLink_RequiresSessionAndCSRF(t *testing.T) {
	server, _, _, _ := newTestWeb(t)
	cookie, csrf := loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)
	validHeaders := func() map[string]string {
		return map[string]string{"Content-Type": "application/json", "X-CSRF-Token": csrf}
	}

	// Given 未登录会话 When 申请二维码 Then 401
	rec := perform(server, http.MethodPost, "http://"+testCertificateHost+"/api/certificate/qr", "{}", testWebRemote, nil, validHeaders())
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录申请二维码状态 = %d", rec.Code)
	}
	// Given 已登录但 CSRF 错误 Then 403
	badCSRF := validHeaders()
	badCSRF["X-CSRF-Token"] = "wrong"
	rec = perform(server, http.MethodPost, "http://"+testCertificateHost+"/api/certificate/qr", "{}", testWebRemote, cookie, badCSRF)
	if code := decodeErrorCode(t, rec); rec.Code != http.StatusForbidden || code != "csrf_failed" {
		t.Fatalf("错误 CSRF = %d %s", rec.Code, code)
	}
	// Given 非 POST Then 405 且声明 Allow
	rec = perform(server, http.MethodGet, "/api/certificate/qr", "", testWebRemote, cookie, nil)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET 二维码状态 = %d, Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	// Given 非 JSON Then 415
	badContentType := validHeaders()
	badContentType["Content-Type"] = "text/plain"
	rec = perform(server, http.MethodPost, "http://"+testCertificateHost+"/api/certificate/qr", "{}", testWebRemote, cookie, badContentType)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("非 JSON 申请二维码状态 = %d", rec.Code)
	}
	// Given 请求含未知字段 Then 400
	rec = perform(server, http.MethodPost, "http://"+testCertificateHost+"/api/certificate/qr", `{"unexpected":true}`, testWebRemote, cookie, validHeaders())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("未知字段申请二维码状态 = %d", rec.Code)
	}
	// Given 请求体为 null Then 400
	rec = perform(server, http.MethodPost, "http://"+testCertificateHost+"/api/certificate/qr", "null", testWebRemote, cookie, validHeaders())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("null 申请二维码状态 = %d", rec.Code)
	}
	// Given 未知或格式错误的 token Then 404
	for _, linkPath := range []string{"/api/certificate/", "/api/certificate/not-a-token", "/api/certificate/a/b"} {
		rec = perform(server, http.MethodGet, linkPath, "", testWebRemote, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("未知证书链接 %s 状态 = %d", linkPath, rec.Code)
		}
	}
}

func TestServer_CertificateLink_LoginReplacingSessionInvalidatesOldLink(t *testing.T) {
	server, _, _, _ := newTestWeb(t)
	oldCookie, oldCSRF := loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)
	payload := requestCertificateLink(t, server, oldCookie, oldCSRF)
	linkPath := certificateLinkPath(t, payload.URL)

	// When 携带旧会话 Cookie 再次登录，旧会话被替换
	rec := perform(server, http.MethodPost, "/api/login", loginBody(t, testWebUsername, testWebPassword),
		testWebRemote, oldCookie, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("替换会话登录状态 = %d, body=%s", rec.Code, rec.Body.String())
	}
	// Then 旧会话的证书链接失效
	if rec := perform(server, http.MethodGet, linkPath, "", testWebRemote, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("旧会话被替换后的证书链接状态 = %d", rec.Code)
	}
}

func TestServer_CertificateLink_ReissueLogoutAndCredentialsInvalidate(t *testing.T) {
	server, _, _, _ := newTestWeb(t)
	cookie, csrf := loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)

	// Given 同一会话先签发一个链接
	first := requestCertificateLink(t, server, cookie, csrf)
	firstPath := certificateLinkPath(t, first.URL)
	// When 重新签发 Then 旧链接失效、新链接可下载
	second := requestCertificateLink(t, server, cookie, csrf)
	secondPath := certificateLinkPath(t, second.URL)
	if first.URL == second.URL {
		t.Fatal("重新签发应产生新链接")
	}
	if rec := perform(server, http.MethodGet, firstPath, "", testWebRemote, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("重签后的旧证书链接状态 = %d", rec.Code)
	}
	if rec := perform(server, http.MethodGet, secondPath, "", testWebRemote, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("重新签发的新证书链接状态 = %d", rec.Code)
	}

	// When 退出登录 Then 该会话签发的链接失效
	rec := perform(server, http.MethodPost, "/api/logout", "", testWebRemote, cookie, map[string]string{"X-CSRF-Token": csrf})
	if rec.Code != http.StatusOK {
		t.Fatalf("退出状态 = %d", rec.Code)
	}
	if rec := perform(server, http.MethodGet, secondPath, "", testWebRemote, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("退出后的证书链接状态 = %d", rec.Code)
	}

	// Given 新会话签发链接
	cookie, csrf = loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)
	third := requestCertificateLink(t, server, cookie, csrf)
	thirdPath := certificateLinkPath(t, third.URL)
	// When 修改 Web 凭据 Then 链接失效
	newHash := testPasswordHash(t, "new password for certificate link test")
	if !server.UpdateCredentials(testWebUsername, newHash) {
		t.Fatal("更新 Web 凭据应改变凭据")
	}
	if rec := perform(server, http.MethodGet, thirdPath, "", testWebRemote, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("凭据变更后的证书链接状态 = %d", rec.Code)
	}
}

func TestServer_CertificateLink_RejectsInvalidHostAndMissingCertificate(t *testing.T) {
	server, _, _, _ := newTestWeb(t)
	cookie, csrf := loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)

	// Given 已登录但访问 Host 含非法字符 When 申请二维码 Then 拒绝
	request := httptest.NewRequest(http.MethodPost, "/api/certificate/qr", strings.NewReader("{}"))
	request.RemoteAddr = testWebRemote
	request.Host = "bad host"
	request.AddCookie(cookie)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, request)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 Host 申请二维码状态 = %d, body=%s", rec.Code, rec.Body.String())
	}

	// Given 二维码已签发但证书读取失败 When 扫码下载 Then 不返回空证书
	payload := requestCertificateLink(t, server, cookie, csrf)
	linkPath := certificateLinkPath(t, payload.URL)
	server.certificate = func() ([]byte, error) { return nil, errors.New("证书读取失败") }
	rec = perform(server, http.MethodGet, linkPath, "", testWebRemote, nil, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("证书读取失败时下载状态 = %d, body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() == 0 || strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("证书读取失败响应异常: %q", rec.Body.String())
	}
}
