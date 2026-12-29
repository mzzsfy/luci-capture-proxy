package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func webTestHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("生成测试哈希: %v", err)
	}
	return string(hash)
}

func TestDefault_WebSettings(t *testing.T) {
	// Given 默认配置
	cfg := Default()

	// Then Web 监听与管理员用户名使用默认值，密码为空且未标记已设置
	if cfg.Web.Listen != ":9876" || cfg.Web.Username != "admin" {
		t.Fatalf("默认 Web 配置 = %+v", cfg.Web)
	}
	if cfg.Web.PasswordHash != "" || cfg.Web.PasswordSet {
		t.Fatalf("默认 Web 密码不应存在: %+v", cfg.Web)
	}
}

func TestDecode_OmittedWebFieldsUseDefaults(t *testing.T) {
	// Given 旧配置没有 web 字段
	raw := []byte(`{"capture_enabled":true}`)

	// When 解码
	cfg, err := Decode(raw)
	if err != nil {
		t.Fatalf("解码旧配置: %v", err)
	}

	// Then Web 配置使用默认监听与用户名，密码留待启动生成
	if cfg.Web.Listen != ":9876" || cfg.Web.Username != "admin" {
		t.Fatalf("未填充 Web 默认值: %+v", cfg.Web)
	}
	if cfg.Web.PasswordHash != "" || cfg.Web.PasswordSet {
		t.Fatalf("旧配置不应带 Web 密码: %+v", cfg.Web)
	}
}

func TestConfig_ValidateWebSettings(t *testing.T) {
	validHash := webTestHash(t, "valid-password")
	validListen := []string{":9876", ":0", "0.0.0.0:9000", "127.0.0.1:0", "localhost:9876", "[::1]:0"}
	invalidListen := []string{"", "9876", ":65536", ":-1", "example.com:9876", "127.0.0.1:9876:1", "[::1:9876"}

	// Given 默认配置与合法 Web 配置
	for _, listen := range validListen {
		t.Run("合法监听_"+listen, func(t *testing.T) {
			cfg := Default()
			cfg.Web.Listen = listen
			cfg.Web.Username = "管理员"
			cfg.Web.PasswordHash = validHash
			if err := cfg.Validate(); err != nil {
				t.Fatalf("合法 Web 配置被拒绝: %v", err)
			}
		})
	}

	// When Web 监听非法
	for _, listen := range invalidListen {
		t.Run("非法监听_"+listen, func(t *testing.T) {
			cfg := Default()
			cfg.Web.Listen = listen
			if err := cfg.Validate(); err == nil {
				t.Fatalf("非法 Web 监听 %q 未被拒绝", listen)
			}
		})
	}

	// When 用户名非法
	for _, username := range []string{"", "   ", strings.Repeat("a", 65), "ad\nmin", string([]byte{0xff})} {
		t.Run("非法用户名", func(t *testing.T) {
			cfg := Default()
			cfg.Web.Username = username
			if err := cfg.Validate(); err == nil {
				t.Fatalf("非法 Web 用户名 %q 未被拒绝", username)
			}
		})
	}

	// When 密码哈希非法
	t.Run("非法哈希", func(t *testing.T) {
		cfg := Default()
		cfg.Web.PasswordHash = "plaintext-password"
		if err := cfg.Validate(); err == nil {
			t.Fatal("明文 Web 密码哈希未被拒绝")
		}
	})
}

func TestConfig_NormalizeWebSettings(t *testing.T) {
	// Given Web 监听与用户名包含空白和可规范化端口
	cfg := Default()
	cfg.Web.Listen = " 127.0.0.1:09876 "
	cfg.Web.Username = "  admin  "

	// When 归一化配置
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("归一化配置: %v", err)
	}

	// Then 监听地址和用户名被规范化
	if cfg.Web.Listen != "127.0.0.1:9876" || cfg.Web.Username != "admin" {
		t.Fatalf("归一化 Web 配置 = %+v", cfg.Web)
	}
}

func TestValidateWebPassword_Table(t *testing.T) {
	cases := []struct {
		name     string
		password string
		wantErr  bool
	}{
		{name: "八字符", password: "12345678"},
		{name: "英文短语含空格", password: "correct horse"},
		{name: "八个中文字符", password: "密码密码密码密码"},
		{name: "恰好最大字节数", password: strings.Repeat("a", 72)},
		{name: "七字符", password: "1234567", wantErr: true},
		{name: "七个中文字符", password: "密码密码密码密", wantErr: true},
		{name: "超过哈希字节上限", password: strings.Repeat("a", 73), wantErr: true},
		{name: "全空白", password: strings.Repeat(" ", 8), wantErr: true},
		{name: "含控制字符", password: "valid-pass\nword", wantErr: true},
		{name: "非法 UTF-8", password: string([]byte{0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8}), wantErr: true},
		{name: "空密码", password: "", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateWebPassword(tc.password)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateWebPassword() 错误 = %v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestHashWebPassword_RoundTrip(t *testing.T) {
	// Given 符合策略的明文密码
	const password = "correct horse"

	// When 生成哈希并验证
	hash, err := HashWebPassword(password)
	if err != nil {
		t.Fatalf("HashWebPassword() 错误 = %v", err)
	}

	// Then 只保存有效 bcrypt 哈希，正确密码通过、错误密码失败
	if hash == password || strings.Contains(hash, password) {
		t.Fatalf("哈希包含明文: %q", hash)
	}
	if _, err := bcrypt.Cost([]byte(hash)); err != nil {
		t.Fatalf("哈希不是有效 bcrypt: %v", err)
	}
	if !VerifyWebPassword(hash, password) {
		t.Fatal("正确密码验证失败")
	}
	if VerifyWebPassword(hash, "wrong password") {
		t.Fatal("错误密码验证通过")
	}
	for _, invalidHash := range []string{"", "not-a-hash", hash[:len(hash)-1]} {
		if VerifyWebPassword(invalidHash, password) {
			t.Fatalf("非法哈希 %q 验证通过", invalidHash)
		}
	}
}

func TestHashWebPassword_RejectsWeakPassword(t *testing.T) {
	// Given 不满足策略的密码
	// When 生成哈希
	hash, err := HashWebPassword("short")

	// Then 返回错误且不生成哈希
	if err == nil || hash != "" {
		t.Fatalf("弱密码生成哈希结果 = %q, %v", hash, err)
	}
}

func TestGenerateWebPassword_ValidAndRandom(t *testing.T) {
	// Given 需要生成随机密码
	// When 连续生成两次
	first, err := GenerateWebPassword()
	if err != nil {
		t.Fatalf("第一次生成随机密码: %v", err)
	}
	second, err := GenerateWebPassword()
	if err != nil {
		t.Fatalf("第二次生成随机密码: %v", err)
	}

	// Then 两者符合策略且不相等
	if err := ValidateWebPassword(first); err != nil {
		t.Fatalf("生成密码不符合策略: %v", err)
	}
	if first == second {
		t.Fatal("两次随机密码相同")
	}
}

func TestConfig_RedactedWebPassword(t *testing.T) {
	// Given 配置保存了 Web 密码哈希
	hash := webTestHash(t, "existing-password")
	existing := Default()
	existing.Web.Listen = "0.0.0.0:9000"
	existing.Web.PasswordHash = hash
	existing.Web.PasswordSet = false

	// When 生成脱敏配置
	redacted := existing.Redacted()

	// Then API 配置不包含哈希或明文，只标记已设置
	if redacted.Web.PasswordHash != "" || !redacted.Web.PasswordSet {
		t.Fatalf("脱敏 Web 配置 = %+v", redacted.Web)
	}
	if redacted.Web.Listen != existing.Web.Listen || redacted.Web.Username != existing.Web.Username {
		t.Fatalf("脱敏改变 Web 非敏感字段: %+v", redacted.Web)
	}
	raw, err := json.Marshal(redacted)
	if err != nil {
		t.Fatalf("编码脱敏配置: %v", err)
	}
	if bytes.Contains(raw, []byte(hash)) || bytes.Contains(raw, []byte(`"password_hash"`)) {
		t.Fatalf("脱敏配置泄露密码哈希: %s", raw)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("解析脱敏配置: %v", err)
	}
	var web map[string]json.RawMessage
	if err := json.Unmarshal(fields["web"], &web); err != nil {
		t.Fatalf("解析脱敏 Web 配置: %v", err)
	}
	if string(web["password_set"]) != "true" {
		t.Fatalf("脱敏 password_set = %s", web["password_set"])
	}
}

func TestConfig_RehydrateWebPassword(t *testing.T) {
	hash := webTestHash(t, "existing-password")
	otherHash := webTestHash(t, "other-password")
	existing := Default()
	existing.Web.PasswordHash = hash

	t.Run("脱敏提交保留原哈希", func(t *testing.T) {
		// Given 提交含 password_set 的脱敏配置
		incoming := existing.Redacted()

		// When 回填秘密
		if err := incoming.RehydrateSecrets(existing); err != nil {
			t.Fatalf("回填脱敏配置: %v", err)
		}

		// Then 原哈希被保留且标记被清除
		if incoming.Web.PasswordHash != hash || incoming.Web.PasswordSet {
			t.Fatalf("回填 Web 配置 = %+v", incoming.Web)
		}
	})

	t.Run("未提交密码字段保留原哈希", func(t *testing.T) {
		incoming := Default()
		incoming.Web.Listen = ":9000"
		if err := incoming.RehydrateSecrets(existing); err != nil {
			t.Fatalf("回填未提交密码: %v", err)
		}
		if incoming.Web.PasswordHash != hash || incoming.Web.PasswordSet {
			t.Fatalf("回填 Web 配置 = %+v", incoming.Web)
		}
	})

	t.Run("拒绝提交不同哈希", func(t *testing.T) {
		incoming := existing.Redacted()
		incoming.Web.PasswordHash = otherHash
		if err := incoming.RehydrateSecrets(existing); err == nil {
			t.Fatal("提交不同 Web 哈希未被拒绝")
		}
	})

	t.Run("拒绝无原哈希的已设置标记", func(t *testing.T) {
		empty := Default()
		incoming := Default()
		incoming.Web.PasswordSet = true
		if err := incoming.RehydrateSecrets(empty); err == nil {
			t.Fatal("无原密码时声明 password_set 未被拒绝")
		}
	})
}

func TestConfig_SaveWebPasswordOnlyHash(t *testing.T) {
	// Given 已设置 Web 哈希的配置
	hash := webTestHash(t, "existing-password")
	cfg := Default()
	cfg.Web.PasswordHash = hash
	path := filepath.Join(t.TempDir(), "config.json")

	// When 保存并重新加载
	if err := SaveFile(path, cfg); err != nil {
		t.Fatalf("保存配置: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取配置: %v", err)
	}
	loaded, err := LoadFile(path)
	if err != nil {
		t.Fatalf("加载配置: %v", err)
	}

	// Then 文件只含哈希且不持久化 password_set
	if !bytes.Contains(raw, []byte(hash)) || bytes.Contains(raw, []byte(`"password_set"`)) {
		t.Fatalf("配置文件 Web 字段异常: %s", raw)
	}
	if loaded.Web.PasswordHash != hash || loaded.Web.PasswordSet {
		t.Fatalf("加载 Web 配置 = %+v", loaded.Web)
	}
}
