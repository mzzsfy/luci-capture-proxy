package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

const (
	loginFailureLimit  = 5
	loginFailureWindow = 5 * time.Minute
	loginLockout       = 5 * time.Minute
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginResponse struct {
	Username string `json:"username"`
	CSRF     string `json:"csrf_token"`
}

type sessionResponse struct {
	Authenticated bool   `json:"authenticated"`
	Username      string `json:"username,omitempty"`
	CSRF          string `json:"csrf_token,omitempty"`
}

type logoutResponse struct {
	LoggedOut bool `json:"logged_out"`
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	_, sess, ok := s.sessionFromRequest(r)
	if !ok {
		writeJSON(w, http.StatusOK, sessionResponse{})
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{
		Authenticated: true,
		Username:      sess.username,
		CSRF:          sess.csrf,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) || !requireJSONContentType(w, r) {
		return
	}
	var request loginRequest
	if !decodeJSONBody(w, r, maxLoginBody, &request) {
		return
	}

	ip := remoteIP(r)
	now := s.now()
	s.mu.Lock()
	retryAfter := s.loginRetryAfterLocked(ip, now)
	username := s.username
	hash := s.passwordHash
	s.mu.Unlock()
	if retryAfter > 0 {
		writeLoginRateLimited(w, retryAfter)
		return
	}

	usernameOK := subtle.ConstantTimeCompare([]byte(username), []byte(request.Username)) == 1
	passwordOK := config.VerifyWebPassword(hash, request.Password)
	if !usernameOK || !passwordOK {
		s.mu.Lock()
		s.recordLoginFailureLocked(ip, s.now())
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, codeInvalidCredentials, "用户名或密码错误")
		return
	}

	sessionID, err := newToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternalError, "生成会话失败")
		return
	}
	csrf, err := newToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternalError, "生成会话失败")
		return
	}

	s.mu.Lock()
	now = s.now()
	if retryAfter := s.loginRetryAfterLocked(ip, now); retryAfter > 0 {
		s.mu.Unlock()
		writeLoginRateLimited(w, retryAfter)
		return
	}
	if s.username != username || s.passwordHash != hash {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, codeInvalidCredentials, "用户名或密码错误")
		return
	}
	delete(s.failures, ip)
	s.purgeExpiredSessionsLocked(now)
	if oldCookie, err := r.Cookie(sessionCookieName); err == nil && oldCookie.Value != "" {
		delete(s.sessions, oldCookie.Value)
		s.deleteCertificateLinksForSessionLocked(oldCookie.Value)
	}
	expires := now.Add(sessionTTL)
	s.sessions[sessionID] = sessionState{
		username: username,
		csrf:     csrf,
		expires:  expires,
	}
	s.mu.Unlock()

	setSessionCookie(w, sessionID, expires)
	writeJSON(w, http.StatusOK, loginResponse{Username: username, CSRF: csrf})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	sessionID, sess, ok := s.sessionFromRequest(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, codeUnauthorized, "未登录或会话已过期")
		return
	}
	if !validCSRF(r, sess) {
		writeError(w, http.StatusForbidden, codeCSRFFailed, "CSRF 校验失败")
		return
	}
	s.mu.Lock()
	delete(s.sessions, sessionID)
	s.deleteCertificateLinksForSessionLocked(sessionID)
	s.mu.Unlock()
	clearSessionCookie(w)
	writeJSON(w, http.StatusOK, logoutResponse{LoggedOut: true})
}

func (s *Server) sessionFromRequest(r *http.Request) (string, sessionState, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", sessionState{}, false
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[cookie.Value]
	if !ok {
		return "", sessionState{}, false
	}
	if !now.Before(sess.expires) {
		delete(s.sessions, cookie.Value)
		return "", sessionState{}, false
	}
	return cookie.Value, sess, true
}

func (s *Server) purgeExpiredSessionsLocked(now time.Time) {
	for id, sess := range s.sessions {
		if !now.Before(sess.expires) {
			delete(s.sessions, id)
		}
	}
}

func (s *Server) loginRetryAfterLocked(ip string, now time.Time) time.Duration {
	failures, ok := s.failures[ip]
	if !ok {
		return 0
	}
	if now.Before(failures.lockedUntil) {
		return failures.lockedUntil.Sub(now)
	}
	if !failures.lockedUntil.IsZero() {
		delete(s.failures, ip)
		return 0
	}
	if !failures.windowStart.IsZero() && now.Sub(failures.windowStart) >= loginFailureWindow {
		delete(s.failures, ip)
		return 0
	}
	return 0
}

func (s *Server) recordLoginFailureLocked(ip string, now time.Time) {
	failures, ok := s.failures[ip]
	if !ok || (!failures.windowStart.IsZero() && now.Sub(failures.windowStart) >= loginFailureWindow) {
		failures = loginFailures{windowStart: now}
	}
	failures.count++
	if failures.count >= loginFailureLimit {
		failures.lockedUntil = now.Add(loginLockout)
	}
	s.failures[ip] = failures
}

func writeLoginRateLimited(w http.ResponseWriter, retryAfter time.Duration) {
	seconds := int(retryAfter / time.Second)
	if retryAfter%time.Second != 0 {
		seconds++
	}
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeError(w, http.StatusTooManyRequests, codeLoginRateLimited, "登录失败次数过多，请稍后再试")
}

func validCSRF(r *http.Request, sess sessionState) bool {
	token := r.Header.Get(csrfHeaderName)
	if token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(sess.csrf)) == 1
}

func setSessionCookie(w http.ResponseWriter, sessionID string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionID,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(sessionTTL / time.Second),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func newToken() (string, error) {
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	if host == "" {
		return "unknown"
	}
	return host
}
