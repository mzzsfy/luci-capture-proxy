package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func validMCPToken() string {
	return strings.Repeat("a", MinMCPTokenBytes)
}

func TestMCP_DefaultDisabledOnLoopback(t *testing.T) {
	// Given 默认配置
	cfg := Default()

	// Then MCP 默认关闭，仅监听回环地址且未设置令牌
	if cfg.MCP.Enabled {
		t.Fatal("MCP 默认应关闭")
	}
	if cfg.MCP.Listen != "127.0.0.1:8787" {
		t.Fatalf("默认 MCP 监听地址 = %q", cfg.MCP.Listen)
	}
	if cfg.MCP.Token != "" {
		t.Fatal("默认不应设置 MCP 令牌")
	}
}

func TestDecode_OmittedMCPFieldsKeepDefaults(t *testing.T) {
	// Given 旧配置未包含 mcp 字段
	raw := []byte(`{"capture_enabled":true}`)

	// When 解码
	cfg, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}

	// Then MCP 保持关闭、回环监听与空令牌
	if cfg.MCP.Enabled || cfg.MCP.Listen != "127.0.0.1:8787" || cfg.MCP.Token != "" {
		t.Fatalf("mcp 默认值丢失: %+v", cfg.MCP)
	}
}

func TestMCP_Validate(t *testing.T) {
	validToken := validMCPToken()
	tests := []struct {
		name    string
		enabled bool
		listen  string
		token   string
		wantErr bool
	}{
		{name: "关闭且无令牌", listen: "127.0.0.1:8787"},
		{name: "启用在回环且令牌合法", enabled: true, listen: "127.0.0.1:8787", token: validToken},
		{name: "启用在全部 IPv4 地址", enabled: true, listen: "0.0.0.0:8787", token: validToken},
		{name: "启用在 LAN 地址", enabled: true, listen: "192.168.1.1:8787", token: validToken},
		{name: "启用但无令牌", enabled: true, listen: "127.0.0.1:8787", wantErr: true},
		{name: "令牌短于下限", listen: "127.0.0.1:8787", token: strings.Repeat("a", MinMCPTokenBytes-1), wantErr: true},
		{name: "关闭时令牌过短也拒绝", listen: "127.0.0.1:8787", token: "short", wantErr: true},
		{name: "令牌包含空格", token: strings.Repeat("a", MinMCPTokenBytes-1) + " ", wantErr: true},
		{name: "令牌包含冒号", token: strings.Repeat("a", MinMCPTokenBytes-1) + ":", wantErr: true},
		{name: "监听缺少端口", listen: "127.0.0.1", wantErr: true},
		{name: "监听端口为零", listen: "127.0.0.1:0", wantErr: true},
		{name: "监听端口越界", listen: "127.0.0.1:65536", wantErr: true},
		{name: "监听主机名", listen: "localhost:8787", wantErr: true},
		{name: "监听 IPv6", listen: "[::1]:8787", wantErr: true},
		{name: "监听为空", listen: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			cfg.MCP.Enabled = tt.enabled
			cfg.MCP.Listen = tt.listen
			cfg.MCP.Token = tt.token
			err := cfg.Validate()
			if tt.wantErr && err == nil {
				t.Fatal("期望校验失败，但通过了")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("期望校验通过，但失败: %v", err)
			}
		})
	}
}

func TestMCP_NormalizeCanonicalListen(t *testing.T) {
	// Given 带空白和非规范端口的监听地址
	cfg := Default()
	cfg.MCP.Listen = " 127.0.0.1:08787 "

	// When 归一化
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}

	// Then 监听地址以标准 IPv4 host:port 保存
	if cfg.MCP.Listen != "127.0.0.1:8787" {
		t.Fatalf("归一化后的监听地址 = %q", cfg.MCP.Listen)
	}
}

func TestMCP_RedactedAndRehydrate(t *testing.T) {
	// Given 已保存的 MCP 令牌
	existing := Default()
	existing.MCP.Enabled = true
	existing.MCP.Token = strings.Repeat("s", MinMCPTokenBytes+8)

	// When 输出给管理面
	redacted := existing.Redacted()
	raw, err := json.Marshal(redacted)
	if err != nil {
		t.Fatal(err)
	}

	// Then 令牌不回显，只标记已设置
	if redacted.MCP.Token != "" || !redacted.MCP.TokenSet {
		t.Fatalf("脱敏后的 MCP = %+v", redacted.MCP)
	}
	if strings.Contains(string(raw), existing.MCP.Token) {
		t.Fatal("脱敏配置泄露 MCP 令牌")
	}

	// When 管理面原样回写并重新水合
	incoming, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := incoming.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := incoming.RehydrateSecrets(existing); err != nil {
		t.Fatal(err)
	}

	// Then 旧令牌被沿用且不再标记
	if incoming.MCP.Token != existing.MCP.Token || incoming.MCP.TokenSet {
		t.Fatalf("回写的 MCP 令牌 = %+v", incoming.MCP)
	}

	// When 显式替换为新令牌
	replacement := existing.Redacted()
	replacement.MCP.Token = strings.Repeat("n", MinMCPTokenBytes+8)
	if err := replacement.RehydrateSecrets(existing); err != nil {
		t.Fatal(err)
	}
	// Then 新令牌覆盖旧令牌
	if replacement.MCP.Token != strings.Repeat("n", MinMCPTokenBytes+8) || replacement.MCP.TokenSet {
		t.Fatalf("替换后的 MCP 令牌 = %+v", replacement.MCP)
	}

	// When 关闭 MCP 并显式清除已保存令牌
	cleared := existing.Redacted()
	cleared.MCP.Enabled = false
	cleared.MCP.TokenSet = false
	if err := cleared.RehydrateSecrets(existing); err != nil {
		t.Fatal(err)
	}

	// Then 旧令牌不再保留，关闭状态下校验通过；重新启用时因无令牌被拒绝
	if cleared.MCP.Token != "" || cleared.MCP.TokenSet {
		t.Fatalf("清除后的 MCP = %+v", cleared.MCP)
	}
	if err := cleared.Validate(); err != nil {
		t.Fatalf("关闭 MCP 后清除令牌校验失败: %v", err)
	}
	cleared.MCP.Enabled = true
	if err := cleared.Validate(); err == nil {
		t.Fatal("清除令牌后启用 MCP 应校验失败")
	}
}

func TestMCP_RehydrateRejectsMissingToken(t *testing.T) {
	// Given 原配置没有 MCP 令牌
	existing := Default()
	incoming := Default()
	incoming.MCP.TokenSet = true

	// When 声明沿用不存在的令牌
	err := incoming.RehydrateSecrets(existing)

	// Then 返回错误
	if err == nil {
		t.Fatal("原配置没有令牌却声明 token_set 应报错")
	}
}
