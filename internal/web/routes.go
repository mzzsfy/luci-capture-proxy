package web

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
)

const (
	contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
	indexAssetName        = "index.html"
	maxLoginBody          = 4 << 10

	codeUnauthorized         = "unauthorized"
	codeCSRFFailed           = "csrf_failed"
	codeInvalidCredentials   = "invalid_credentials"
	codeLoginRateLimited     = "login_rate_limited"
	codeBadRequest           = "bad_request"
	codeUnsupportedMediaType = "unsupported_media_type"
	codePayloadTooLarge      = "payload_too_large"
	codeMethodNotAllowed     = "method_not_allowed"
	codeNotFound             = "not_found"
	codeInternalError        = "internal_error"
)

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")

	switch {
	case r.URL.Path == "/":
		serveEmbeddedAsset(w, r, indexAssetName)
	case strings.HasPrefix(r.URL.Path, "/assets/"):
		serveEmbeddedAsset(w, r, strings.TrimPrefix(r.URL.Path, "/assets/"))
	case r.URL.Path == "/api/session":
		s.handleSession(w, r)
	case r.URL.Path == "/api/login":
		s.handleLogin(w, r)
	case r.URL.Path == "/api/logout":
		s.handleLogout(w, r)
	case r.URL.Path == certificateQRPath:
		s.handleCertificateQR(w, r)
	case strings.HasPrefix(r.URL.Path, certificateDownloadPrefix):
		s.handleCertificateDownload(w, r)
	case r.URL.Path == "/api/rpc":
		s.handleRPC(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/"):
		writeError(w, http.StatusNotFound, codeNotFound, "未知 API")
	default:
		writeError(w, http.StatusNotFound, codeNotFound, "未知资源")
	}
}

func (s *Server) handleRPC(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	_, sess, ok := s.sessionFromRequest(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, codeUnauthorized, "未登录或会话已过期")
		return
	}
	if !validCSRF(r, sess) {
		writeError(w, http.StatusForbidden, codeCSRFFailed, "CSRF 校验失败")
		return
	}
	if !requireJSONContentType(w, r) {
		return
	}
	s.rpc.ServeHTTP(w, r)
}

func requireMethod(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	for _, method := range allowed {
		if r.Method == method {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	writeError(w, http.StatusMethodNotAllowed, codeMethodNotAllowed, "不支持的请求方法")
	return false
}

func requireJSONContentType(w http.ResponseWriter, r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, codeUnsupportedMediaType, "请求必须为 application/json")
		return false
	}
	return true
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, limit int64, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, codePayloadTooLarge, "请求体过大")
			return false
		}
		writeError(w, http.StatusBadRequest, codeBadRequest, "解析请求失败")
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, codeBadRequest, "请求包含多余 JSON 内容")
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	raw, _ := json.Marshal(errorEnvelope{Error: errorBody{Code: code, Message: message}})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternalError, "编码响应失败")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

var assetContentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".html":  "text/html; charset=utf-8",
	".ico":   "image/x-icon",
	".js":    "text/javascript; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".png":   "image/png",
	".svg":   "image/svg+xml",
	".woff2": "font/woff2",
}

func assetContentType(name string) string {
	if contentType, ok := assetContentTypes[path.Ext(name)]; ok {
		return contentType
	}
	return "application/octet-stream"
}

func assetLength(data []byte) string {
	return strconv.Itoa(len(data))
}
