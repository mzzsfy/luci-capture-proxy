package web

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestServer_LoginRateLimitPerIP(t *testing.T) {
	server, _, clock, _ := newTestWeb(t)
	const lockedIP = "198.51.100.7:40000"

	// Given 同一远端地址连续提交错误密码
	for i := 0; i < 5; i++ {
		rec := postLogin(server, lockedIP, "application/json", loginBody(t, testWebUsername, "wrong-password"))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误登录状态 = %d", i+1, rec.Code)
		}
	}

	// When 达到失败上限后即使密码正确也受限
	rec := postLogin(server, lockedIP, "application/json", loginBody(t, testWebUsername, testWebPassword))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("达到上限后的登录状态 = %d", rec.Code)
	}
	if code := decodeErrorCode(t, rec); code != "login_rate_limited" {
		t.Fatalf("限流响应 code = %q", code)
	}
	retryAfter := rec.Header().Get("Retry-After")
	retrySeconds, err := strconv.Atoi(retryAfter)
	if err != nil || retrySeconds <= 0 {
		t.Fatalf("Retry-After = %q, err=%v", retryAfter, err)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("限流响应不应签发 Cookie")
	}

	// And 限流期间继续拒绝
	clock.Advance(time.Minute)
	rec = postLogin(server, lockedIP, "application/json", loginBody(t, testWebUsername, testWebPassword))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("限流期内登录状态 = %d", rec.Code)
	}

	// And 其他远端地址不受影响
	_, _ = loginSession(t, server, "198.51.100.8:40000", testWebUsername, testWebPassword)

	// When 锁定过期
	clock.Advance(6 * time.Minute)
	_, _ = loginSession(t, server, lockedIP, testWebUsername, testWebPassword)
}

func TestServer_LoginSuccessClearsFailures(t *testing.T) {
	server, _, _, _ := newTestWeb(t)

	// Given 连续 4 次错误后成功登录
	for i := 0; i < 4; i++ {
		rec := postLogin(server, testWebRemote, "application/json", loginBody(t, testWebUsername, "wrong-password"))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误登录状态 = %d", i+1, rec.Code)
		}
	}
	_, _ = loginSession(t, server, testWebRemote, testWebUsername, testWebPassword)

	// When 再次连续 4 次错误后提交正确密码
	for i := 0; i < 4; i++ {
		rec := postLogin(server, testWebRemote, "application/json", loginBody(t, testWebUsername, "wrong-password"))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("成功登录后第 %d 次错误登录状态 = %d", i+1, rec.Code)
		}
	}
	rec := postLogin(server, testWebRemote, "application/json", loginBody(t, testWebUsername, testWebPassword))

	// Then 成功登录清零失败计数，不会因累计失败触发限流
	if rec.Code != http.StatusOK {
		t.Fatalf("成功登录清除计数后状态 = %d, body=%s", rec.Code, rec.Body.String())
	}
}

func TestServer_LoginRateLimitCanonicalizesRemoteIP(t *testing.T) {
	server, _, _, _ := newTestWeb(t)
	for i := 0; i < 5; i++ {
		rec := postLogin(server, "127.0.0.1:1111", "application/json", loginBody(t, testWebUsername, "wrong-password"))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误登录状态 = %d", i+1, rec.Code)
		}
	}

	// When 同一 IPv4 以 IPv4 映射 IPv6 形式出现
	rec := postLogin(server, "[::ffff:127.0.0.1]:2222", "application/json", loginBody(t, testWebUsername, testWebPassword))

	// Then 仍识别为同一远端地址并限流
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("IPv4 映射 IPv6 登录状态 = %d", rec.Code)
	}
}
