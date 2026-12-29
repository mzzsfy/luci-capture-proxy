package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/boombuler/barcode/qr"
)

const (
	certificateQRPath         = "/api/certificate/qr"
	certificateDownloadPrefix = "/api/certificate/"
	certificateFilename       = "capture-proxy-ca.crt"
	certificateMIMEType       = "application/x-x509-ca-cert"
	certificateLinkTTL        = 10 * time.Minute
	certificateBodyLimit      = 1 << 10
	qrQuietZoneModules        = 4
	qrModulePixels            = 6
	qrDarkThreshold           = 0x80
	maxCertificateHostBytes   = 255
	httpScheme                = "http"
)

var errMissingCertificate = errors.New("CA 根证书不可用")

type certificateLink struct {
	sessionID string
	expires   time.Time
}

type certificateLinkResponse struct {
	URL       string `json:"url"`
	QRPNG     string `json:"qr_png"`
	ExpiresAt string `json:"expires_at"`
}

func (s *Server) handleCertificateQR(w http.ResponseWriter, r *http.Request) {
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
	if !requireJSONContentType(w, r) {
		return
	}
	var body map[string]json.RawMessage
	if !decodeJSONBody(w, r, certificateBodyLimit, &body) {
		return
	}
	if body == nil || len(body) != 0 {
		writeError(w, http.StatusBadRequest, codeBadRequest, "请求体必须为空 JSON 对象")
		return
	}
	origin, ok := certificateOrigin(r)
	if !ok {
		writeError(w, http.StatusBadRequest, codeBadRequest, "当前访问地址无法生成证书链接")
		return
	}
	token, err := newToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternalError, "生成证书链接失败")
		return
	}
	link := origin + certificateDownloadPrefix + token
	qrPNG, err := certificateQRPNG(link)
	if err != nil {
		writeError(w, http.StatusInternalServerError, codeInternalError, "生成证书二维码失败")
		return
	}
	now := s.now()
	expires := now.Add(certificateLinkTTL)
	s.mu.Lock()
	current, active := s.sessions[sessionID]
	if !active || !now.Before(current.expires) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, codeUnauthorized, "未登录或会话已过期")
		return
	}
	s.purgeExpiredCertificateLinksLocked(now)
	s.deleteCertificateLinksForSessionLocked(sessionID)
	s.certificateLinks[token] = certificateLink{sessionID: sessionID, expires: expires}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, certificateLinkResponse{
		URL:       link,
		QRPNG:     qrPNG,
		ExpiresAt: expires.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleCertificateDownload(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	token := strings.TrimPrefix(r.URL.Path, certificateDownloadPrefix)
	if token == "" || strings.Contains(token, "/") {
		writeError(w, http.StatusNotFound, codeNotFound, "证书链接无效或已过期")
		return
	}
	now := s.now()
	s.mu.Lock()
	s.purgeExpiredCertificateLinksLocked(now)
	_, exists := s.certificateLinks[token]
	s.mu.Unlock()
	if !exists {
		writeError(w, http.StatusNotFound, codeNotFound, "证书链接无效或已过期")
		return
	}
	cert, err := s.certificate()
	if err != nil || len(cert) == 0 {
		writeError(w, http.StatusInternalServerError, codeInternalError, errMissingCertificate.Error())
		return
	}
	w.Header().Set("Content-Type", certificateMIMEType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+certificateFilename+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(cert)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(cert)
}

func (s *Server) purgeExpiredCertificateLinksLocked(now time.Time) {
	for token, link := range s.certificateLinks {
		if !now.Before(link.expires) {
			delete(s.certificateLinks, token)
		}
	}
}

func (s *Server) deleteCertificateLinksForSessionLocked(sessionID string) {
	for token, link := range s.certificateLinks {
		if link.sessionID == sessionID {
			delete(s.certificateLinks, token)
		}
	}
}

func certificateOrigin(r *http.Request) (string, bool) {
	host := r.Host
	if host == "" || len(host) > maxCertificateHostBytes || strings.ContainsAny(host, "/\\?#@ \t\r\n") {
		return "", false
	}
	parsed, err := url.Parse(httpScheme + "://" + host)
	if err != nil || parsed.User != nil || parsed.Host != host || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	return httpScheme + "://" + host, true
}

func certificateQRPNG(link string) (string, error) {
	code, err := qr.Encode(link, qr.M, qr.Auto)
	if err != nil {
		return "", err
	}
	bounds := code.Bounds()
	side := (bounds.Dx() + 2*qrQuietZoneModules) * qrModulePixels
	img := image.NewRGBA(image.Rect(0, 0, side, side))
	draw.Draw(img, img.Bounds(), image.White, image.Point{}, draw.Src)
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			if color.GrayModel.Convert(code.At(x, y)).(color.Gray).Y >= qrDarkThreshold {
				continue
			}
			left := (x - bounds.Min.X + qrQuietZoneModules) * qrModulePixels
			top := (y - bounds.Min.Y + qrQuietZoneModules) * qrModulePixels
			draw.Draw(img, image.Rect(left, top, left+qrModulePixels, top+qrModulePixels), image.Black, image.Point{}, draw.Src)
		}
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, img); err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(encoded.Bytes()), nil
}
