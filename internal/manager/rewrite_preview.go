package manager

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

const previewBodyLimit = 128 << 10

// PreviewRequestRulesParams 是只读预览的输入；不会访问网络或修改配置。
type PreviewRequestRulesParams struct {
	RequestModification rewrite.RequestModification `json:"request_modification"`
	Method              string                      `json:"method"`
	URL                 string                      `json:"url"`
	Headers             http.Header                 `json:"headers,omitempty"`
	Body                string                      `json:"body,omitempty"`
	DeviceMAC           string                      `json:"device_mac,omitempty"`
}

// PreviewRequestSnapshot 是预览中原始或实际转发请求的展示数据。
type PreviewRequestSnapshot struct {
	Method        string      `json:"method"`
	URL           string      `json:"url"`
	Host          string      `json:"host"`
	Headers       http.Header `json:"headers"`
	Body          string      `json:"body"`
	BodyBytes     int         `json:"body_bytes"`
	BodyTruncated bool        `json:"body_truncated,omitempty"`
}

// PreviewRequestRulesResult 展示规则结果和修改前后内容。
type PreviewRequestRulesResult struct {
	Modified      bool                   `json:"modified"`
	BodyModified  bool                   `json:"body_modified"`
	EffectiveHost string                 `json:"effective_host"`
	Rules         []rewrite.RuleResult   `json:"rules"`
	Original      PreviewRequestSnapshot `json:"original"`
	Forwarded     PreviewRequestSnapshot `json:"forwarded"`
}

// PreviewRequestRules 在内存中执行候选规则，用于管理端测试与预览。
func (m *Manager) PreviewRequestRules(params PreviewRequestRulesParams) (PreviewRequestRulesResult, error) {
	method := strings.TrimSpace(params.Method)
	if method == "" {
		method = http.MethodGet
	}
	parsedURL, err := url.Parse(strings.TrimSpace(params.URL))
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return PreviewRequestRulesResult{}, newApplyError(CodeBadRequest, "预览请求 URL 必须是带主机的 http 或 https 地址", nil)
	}
	var bodyReader io.Reader
	if params.Body != "" {
		bodyReader = strings.NewReader(params.Body)
	}
	request, err := http.NewRequest(method, parsedURL.String(), bodyReader)
	if err != nil {
		return PreviewRequestRulesResult{}, newApplyError(CodeBadRequest, "预览请求方法或 URL 非法", nil)
	}
	if params.Headers != nil {
		request.Header, err = normalizePreviewHeaders(params.Headers)
		if err != nil {
			return PreviewRequestRulesResult{}, newApplyError(CodeBadRequest, err.Error(), nil)
		}
		request.Header.Del("Host")
		request.Header.Del("Content-Length")
		request.Header.Del("Transfer-Encoding")
	}
	request.Host = request.URL.Host
	deviceMAC := ""
	if strings.TrimSpace(params.DeviceMAC) != "" {
		deviceMAC, err = config.NormalizeMAC(params.DeviceMAC)
		if err != nil {
			return PreviewRequestRulesResult{}, newApplyError(CodeBadRequest, "预览请求的设备 MAC 非法", nil)
		}
	}
	settings := params.RequestModification.Clone()
	if err := rewrite.Normalize(&settings); err != nil {
		return PreviewRequestRulesResult{}, newApplyError(CodeInvalidConfig, "规则校验失败: "+err.Error(), nil)
	}
	program, err := rewrite.Compile(settings)
	if err != nil {
		return PreviewRequestRulesResult{}, newApplyError(CodeInvalidConfig, "规则校验失败: "+err.Error(), nil)
	}
	out, result, err := program.Preview(request, deviceMAC)
	if err != nil {
		return PreviewRequestRulesResult{}, newApplyError(CodeBadRequest, "预览执行失败", nil)
	}
	originalURL := snapshotURL(parsedURL, request.URL.Host)
	forwardedURL := snapshotURL(out.URL, forwardedAuthority(parsedURL, result.EffectiveHost))
	originalHeaders := request.Header.Clone()
	if originalHeaders == nil {
		originalHeaders = make(http.Header)
	}
	forwardedHeaders := out.Header.Clone()
	if forwardedHeaders == nil {
		forwardedHeaders = make(http.Header)
	}
	forwardedBody, truncated, err := readPreviewBody(out.Body, previewBodyLimit)
	if err != nil {
		return PreviewRequestRulesResult{}, newApplyError(CodeInternal, "读取预览正文失败", nil)
	}
	forwardedBodyBytes := len(forwardedBody)
	if out.ContentLength >= 0 {
		forwardedBodyBytes = int(out.ContentLength)
	}
	result.Rules = append([]rewrite.RuleResult(nil), result.Rules...)
	if result.Rules == nil {
		result.Rules = []rewrite.RuleResult{}
	}
	return PreviewRequestRulesResult{
		Modified:      result.Modified,
		BodyModified:  result.BodyModified,
		EffectiveHost: result.EffectiveHost,
		Rules:         result.Rules,
		Original: PreviewRequestSnapshot{
			Method:        request.Method,
			URL:           originalURL,
			Host:          request.Host,
			Headers:       originalHeaders,
			Body:          previewText(params.Body, previewBodyLimit),
			BodyBytes:     len(params.Body),
			BodyTruncated: len(params.Body) > previewBodyLimit,
		},
		Forwarded: PreviewRequestSnapshot{
			Method:        out.Method,
			URL:           forwardedURL,
			Host:          out.Host,
			Headers:       forwardedHeaders,
			Body:          previewText(string(forwardedBody), previewBodyLimit),
			BodyBytes:     forwardedBodyBytes,
			BodyTruncated: truncated,
		},
	}, nil
}

func normalizePreviewHeaders(source http.Header) (http.Header, error) {
	out := make(http.Header, len(source))
	for name, values := range source {
		trimmed := strings.TrimSpace(name)
		if !httpguts.ValidHeaderFieldName(trimmed) {
			return nil, fmt.Errorf("预览请求头名称非法")
		}
		key := http.CanonicalHeaderKey(trimmed)
		for _, value := range values {
			if !httpguts.ValidHeaderFieldValue(value) {
				return nil, fmt.Errorf("预览请求头值非法")
			}
			out[key] = append(out[key], value)
		}
	}
	return out, nil
}

func snapshotURL(parsed *url.URL, host string) string {
	copyURL := *parsed
	copyURL.Host = host
	copyURL.User = nil
	return copyURL.String()
}

func forwardedAuthority(parsed *url.URL, effectiveHost string) string {
	if parsed == nil || effectiveHost == "" {
		return ""
	}
	if port := parsed.Port(); port != "" {
		return net.JoinHostPort(effectiveHost, port)
	}
	if strings.Contains(effectiveHost, ":") {
		return "[" + effectiveHost + "]"
	}
	return effectiveHost
}

func readPreviewBody(body io.ReadCloser, limit int) ([]byte, bool, error) {
	if body == nil || body == http.NoBody {
		return nil, false, nil
	}
	defer func() {
		_ = body.Close()
	}()
	data, err := io.ReadAll(io.LimitReader(body, int64(limit)+1))
	if err != nil {
		return nil, false, err
	}
	truncated := len(data) > limit
	if truncated {
		data = data[:limit]
	}
	return data, truncated, nil
}

func previewText(data string, limit int) string {
	if len(data) <= limit {
		return data
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(data[cut]) {
		cut--
	}
	return data[:cut]
}
