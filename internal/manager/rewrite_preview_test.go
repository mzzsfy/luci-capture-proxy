package manager

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

func TestPreviewRequestRules_ReturnsOriginalAndForwardedDiff(t *testing.T) {
	params := PreviewRequestRulesParams{
		RequestModification: rewrite.RequestModification{
			Enabled: false,
			Rules: []rewrite.RequestRule{{
				ID: "preview", Name: "预览规则", Enabled: true,
				Match: rewrite.RequestRuleMatch{
					Host:    "example.com",
					Methods: []string{http.MethodPost},
					Path:    &rewrite.TextMatch{Mode: rewrite.MatchPrefix, Value: "/api/"},
					Headers: []rewrite.HeaderMatch{{Name: "X-Test", Mode: rewrite.MatchContains, Value: "old"}},
					Body:    &rewrite.TextMatch{Mode: rewrite.MatchContains, Value: "alice"},
				},
				Action: rewrite.RequestRuleAction{
					Method: http.MethodPut,
					Host:   "other.example.com",
					Path:   "/api/changed",
					Query: []rewrite.QueryAction{
						{Op: "set", Name: "q", Value: "中文 x"},
						{Op: "remove", Name: "drop"},
					},
					Headers: []rewrite.HeaderAction{
						{Op: "set", Name: "X-New", Value: "1"},
						{Op: "add", Name: "X-Test", Value: "second"},
						{Op: "remove", Name: "X-Drop"},
					},
					Cookies: []rewrite.CookieAction{{Op: "set", Name: "session", Value: "new"}},
					Body:    &rewrite.BodyAction{Mode: rewrite.BodyJSONMerge, Value: `{"name":"bob","add":true}`},
				},
			}},
		},
		Method:    http.MethodPost,
		URL:       "https://example.com:8443/api/items?drop=x",
		Headers:   http.Header{"X-Test": {"old"}, "X-Drop": {"x"}, "Content-Type": {"application/json"}, "Cookie": {"session=old; keep=yes"}},
		Body:      `{"name":"alice"}`,
		DeviceMAC: "aa-bb-cc-dd-ee-01",
	}
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	result, err := (&Manager{}).dispatchRPC(context.Background(), rpcRequest{Method: "preview_request_rules", Params: raw})
	if err != nil {
		t.Fatalf("预览 RPC 失败: %v", err)
	}
	preview, ok := result.(PreviewRequestRulesResult)
	if !ok {
		t.Fatalf("响应类型异常: %T", result)
	}
	if !preview.Modified || !preview.BodyModified || preview.EffectiveHost != "other.example.com" {
		t.Fatalf("预览状态异常: %+v", preview)
	}
	if preview.Original.Method != http.MethodPost || preview.Original.URL != "https://example.com:8443/api/items?drop=x" ||
		preview.Original.Body != `{"name":"alice"}` || preview.Original.Headers.Get("X-New") != "" {
		t.Fatalf("预览原始请求异常: %+v", preview.Original)
	}
	if preview.Forwarded.Method != http.MethodPut || preview.Forwarded.URL != "https://other.example.com:8443/api/changed?q=%E4%B8%AD%E6%96%87+x" ||
		preview.Forwarded.Host != "other.example.com:8443" {
		t.Fatalf("预览转发请求异常: %+v", preview.Forwarded)
	}
	if preview.Forwarded.Headers.Get("X-New") != "1" || preview.Forwarded.Headers.Get("X-Drop") != "" ||
		preview.Forwarded.Headers.Get("Cookie") != "session=new; keep=yes" {
		t.Fatalf("预览请求头异常: %v", preview.Forwarded.Headers)
	}
	if preview.Forwarded.Body != `{"add":true,"name":"bob"}` || preview.Forwarded.BodyBytes != len(`{"add":true,"name":"bob"}`) {
		t.Fatalf("预览转发正文异常: %q bytes=%d", preview.Forwarded.Body, preview.Forwarded.BodyBytes)
	}
	if len(preview.Rules) != 1 || preview.Rules[0].Outcome != rewrite.OutcomeApplied {
		t.Fatalf("预览规则结果异常: %+v", preview.Rules)
	}
}

func TestPreviewRequestRules_DisabledGlobalStillPreviewsEnabledRulesOnly(t *testing.T) {
	params := PreviewRequestRulesParams{
		RequestModification: rewrite.RequestModification{
			Enabled: false,
			Rules: []rewrite.RequestRule{
				{ID: "disabled", Name: "停用", Enabled: false, Action: rewrite.RequestRuleAction{Path: "/disabled"}},
				{ID: "enabled", Name: "启用", Enabled: true, Action: rewrite.RequestRuleAction{Path: "/enabled"}},
			},
		},
		Method: http.MethodGet,
		URL:    "https://example.com/original",
	}
	preview, err := (&Manager{}).PreviewRequestRules(params)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Forwarded.URL != "https://example.com/enabled" || len(preview.Rules) != 1 || preview.Rules[0].ID != "enabled" {
		t.Fatalf("预览应忽略总开关且遵循单条启用状态: %+v", preview)
	}
}

func TestPreviewRequestRules_RejectsInvalidInput(t *testing.T) {
	validRule := rewrite.RequestRule{
		ID: "r1", Name: "规则", Enabled: true, Action: rewrite.RequestRuleAction{Path: "/x"},
	}
	cases := []struct {
		name   string
		params PreviewRequestRulesParams
		code   string
	}{
		{
			name:   "URL 缺少主机",
			params: PreviewRequestRulesParams{Method: "GET", URL: "https:///path"},
			code:   CodeBadRequest,
		},
		{
			name:   "URL 方案不支持",
			params: PreviewRequestRulesParams{Method: "GET", URL: "ftp://example.com/a"},
			code:   CodeBadRequest,
		},
		{
			name:   "方法非法",
			params: PreviewRequestRulesParams{Method: "G T", URL: "https://example.com/"},
			code:   CodeBadRequest,
		},
		{
			name:   "MAC 非法",
			params: PreviewRequestRulesParams{Method: "GET", URL: "https://example.com/", DeviceMAC: "bad"},
			code:   CodeBadRequest,
		},
		{
			name: "非法正则",
			params: PreviewRequestRulesParams{
				Method: "GET", URL: "https://example.com/",
				RequestModification: rewrite.RequestModification{Rules: []rewrite.RequestRule{{
					ID: "r1", Name: "规则", Enabled: true,
					Match:  rewrite.RequestRuleMatch{Path: &rewrite.TextMatch{Mode: rewrite.MatchRegex, Value: "["}},
					Action: validRule.Action,
				}}},
			},
			code: CodeInvalidConfig,
		},
		{
			name: "请求头动作注入换行",
			params: PreviewRequestRulesParams{
				Method: "GET", URL: "https://example.com/",
				RequestModification: rewrite.RequestModification{Rules: []rewrite.RequestRule{{
					ID: "r1", Name: "规则", Enabled: true,
					Action: rewrite.RequestRuleAction{Headers: []rewrite.HeaderAction{{Op: "set", Name: "X-A", Value: "a\r\nB: c"}}},
				}}},
			},
			code: CodeInvalidConfig,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (&Manager{}).PreviewRequestRules(tc.params)
			var applyErr *ApplyError
			if !errors.As(err, &applyErr) || applyErr.Code != tc.code {
				t.Fatalf("错误码异常: err=%v want=%s", err, tc.code)
			}
		})
	}
}
