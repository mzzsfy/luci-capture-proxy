package config

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

func TestRequestModification_DefaultAndLegacyDecode(t *testing.T) {
	cfg := Default()
	if cfg.RequestModification.Enabled {
		t.Fatal("请求修改默认应关闭")
	}
	if cfg.RequestModification.Rules == nil || len(cfg.RequestModification.Rules) != 0 {
		t.Fatalf("请求修改默认规则异常: %+v", cfg.RequestModification.Rules)
	}
	legacy, err := Decode([]byte(`{"capture_enabled":true}`))
	if err != nil {
		t.Fatalf("解码不含请求修改字段的旧配置失败: %v", err)
	}
	if legacy.RequestModification.Enabled || len(legacy.RequestModification.Rules) != 0 {
		t.Fatalf("旧配置应保留空请求修改默认值: %+v", legacy.RequestModification)
	}
	if err := legacy.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRequestModification_NormalizeCloneAndPersistence(t *testing.T) {
	cfg := Default()
	cfg.RequestModification = rewrite.RequestModification{
		Enabled: true,
		Rules: []rewrite.RequestRule{{
			ID:      " r1 ",
			Name:    " 改写请求 ",
			Enabled: true,
			Match: rewrite.RequestRuleMatch{
				DeviceMAC: "AA-BB-CC-DD-EE-01",
				Host:      "*.Example.COM.",
				Methods:   []string{" post ", "POST"},
				Path:      &rewrite.TextMatch{Mode: " PREFIX ", Value: "/api/"},
				Query:     []rewrite.QueryMatch{{Name: " debug ", Mode: " EXISTS ", Value: "ignored"}},
				Headers:   []rewrite.HeaderMatch{{Name: " x-trace ", Mode: "contains", Value: "abc"}},
			},
			Action: rewrite.RequestRuleAction{
				Method: " put ",
				Host:   "Other.Example.COM.",
				Path:   "/v2/items",
				Query:  []rewrite.QueryAction{{Op: " REMOVE ", Name: "drop", Value: "stale"}},
				Headers: []rewrite.HeaderAction{
					{Op: " SET ", Name: " x-new ", Value: " 1 "},
					{Op: " remove ", Name: "x-old", Value: "stale"},
				},
				Cookies: []rewrite.CookieAction{{Op: "add", Name: "extra", Value: "1"}},
				Body:    &rewrite.BodyAction{Mode: " form ", Form: []rewrite.FormAction{{Op: "remove", Name: "old"}}},
			},
		}},
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("归一化请求修改失败: %v", err)
	}
	rule := cfg.RequestModification.Rules[0]
	if rule.ID != "r1" || rule.Name != "改写请求" || rule.Match.DeviceMAC != "aa:bb:cc:dd:ee:01" ||
		rule.Match.Host != "*.example.com" || len(rule.Match.Methods) != 1 || rule.Match.Path.Mode != "prefix" ||
		rule.Match.Query[0].Value != "" || rule.Match.Headers[0].Name != "X-Trace" ||
		rule.Action.Method != "PUT" || rule.Action.Host != "other.example.com" || rule.Action.Path != "/v2/items" ||
		rule.Action.Query[0].Value != "" || rule.Action.Headers[0].Name != "X-New" || rule.Action.Headers[0].Value != "1" ||
		rule.Action.Headers[1].Value != "" || rule.Action.Body.Mode != "form" || rule.Action.Body.Form[0].Value != "" {
		t.Fatalf("请求修改归一化结果异常: %+v", rule)
	}
	cloned := cfg.Clone()
	cloned.RequestModification.Rules[0].Match.Methods[0] = "GET"
	cloned.RequestModification.Rules[0].Action.Query[0].Name = "changed"
	cloned.RequestModification.Rules[0].Match.Path.Value = "/other"
	if cfg.RequestModification.Rules[0].Match.Methods[0] != "POST" ||
		cfg.RequestModification.Rules[0].Action.Query[0].Name != "drop" ||
		cfg.RequestModification.Rules[0].Match.Path.Value != "/api/" {
		t.Fatal("Clone 未深拷贝请求修改规则")
	}
	cfg.RequestModification.Enabled = false
	path := filepath.Join(t.TempDir(), "config.json")
	if err := SaveFile(path, cfg); err != nil {
		t.Fatalf("保存请求修改配置失败: %v", err)
	}
	loaded, err := LoadFile(path)
	if err != nil {
		t.Fatalf("重新加载请求修改配置失败: %v", err)
	}
	if err := loaded.Validate(); err != nil {
		t.Fatal(err)
	}
	if loaded.RequestModification.Enabled || len(loaded.RequestModification.Rules) != 1 ||
		loaded.RequestModification.Rules[0].Action.Body.Mode != "form" {
		t.Fatalf("请求修改配置持久化后不一致: %+v", loaded.RequestModification)
	}
	raw, err := json.Marshal(loaded)
	if err != nil || !strings.Contains(string(raw), `"request_modification"`) {
		t.Fatalf("请求修改规则序列化异常: %s err=%v", raw, err)
	}
}

func TestRequestModification_ValidateRejectsUnsafeValuesWithoutLeakingThem(t *testing.T) {
	validAction := rewrite.RequestRuleAction{Headers: []rewrite.HeaderAction{{Op: "set", Name: "X-Test", Value: "ok"}}}
	validBody := &rewrite.BodyAction{Mode: rewrite.BodyReplace, Value: "text/plain", ContentType: "text/plain"}
	tests := []struct {
		name   string
		rule   rewrite.RequestRule
		secret string
	}{
		{
			name: "请求头注入",
			rule: rewrite.RequestRule{ID: "r1", Name: "规则", Enabled: true,
				Action: rewrite.RequestRuleAction{Headers: []rewrite.HeaderAction{{Op: "set", Name: "X-Test", Value: "ok\r\nTOPSECRET"}}}},
			secret: "TOPSECRET",
		},
		{
			name: "二进制正文替换",
			rule: rewrite.RequestRule{ID: "r1", Name: "规则", Enabled: true,
				Action: rewrite.RequestRuleAction{Body: &rewrite.BodyAction{Mode: rewrite.BodyReplace, Value: "TOPSECRET", ContentType: "application/octet-stream"}}},
			secret: "TOPSECRET",
		},
		{
			name: "非法正则",
			rule: rewrite.RequestRule{ID: "r1", Name: "规则", Enabled: true,
				Match:  rewrite.RequestRuleMatch{Path: &rewrite.TextMatch{Mode: rewrite.MatchRegex, Value: "(TOPSECRET"}},
				Action: validAction},
			secret: "TOPSECRET",
		},
		{
			name: "危险受保护头",
			rule: rewrite.RequestRule{ID: "r1", Name: "规则", Enabled: true,
				Action: rewrite.RequestRuleAction{Headers: []rewrite.HeaderAction{{Op: "set", Name: "Host", Value: "TOPSECRET"}}}},
			secret: "TOPSECRET",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.RequestModification = rewrite.RequestModification{Enabled: true, Rules: []rewrite.RequestRule{tc.rule}}
			err := cfg.Validate()
			if err == nil {
				t.Fatal("非法请求修改规则应校验失败")
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("校验错误泄露了规则值: %v", err)
			}
		})
	}
	cfg := Default()
	cfg.RequestModification = rewrite.RequestModification{Enabled: true, Rules: []rewrite.RequestRule{{
		ID: "r1", Name: "规则", Enabled: true, Match: rewrite.RequestRuleMatch{Host: "example.com"}, Action: validAction,
	}, {
		ID: "r2", Name: "规则", Enabled: true, Match: rewrite.RequestRuleMatch{Host: "example.com"}, Action: rewrite.RequestRuleAction{Body: validBody},
	}}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("合法请求修改规则被拒绝: %v", err)
	}
}
