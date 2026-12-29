package manager

import (
	"context"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

const generatedWebPasswordLog = "生成随机密码"

func startPreparedManager(t *testing.T, opts Options) *Manager {
	t.Helper()
	instance, err := New(opts)
	if err != nil {
		t.Fatalf("创建 manager: %v", err)
	}
	if err := instance.Start(); err != nil {
		t.Fatalf("启动 manager: %v", err)
	}
	return instance
}

func stopManager(t *testing.T, instance *Manager) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := instance.Stop(ctx); err != nil {
		t.Fatalf("停止 manager: %v", err)
	}
}

func TestManager_Start_GeneratesWebPasswordOnlyOnce(t *testing.T) {
	// Given 配置文件没有 Web 密码哈希
	cfg := testBaseConfig(t)
	cfg.Web.PasswordHash = ""
	dir, err := os.MkdirTemp("", "cp")
	if err != nil {
		t.Fatalf("创建测试目录: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	opts := testOptionsWithInterfaces(t, dir, &fakeNFT{quic: 7}, newFakeSysctl("br-lan", "br-lan2"), defaultTestInterfaces())
	var firstLogs synchronizedLogBuffer
	opts.Logger = slog.New(slog.NewTextHandler(&firstLogs, nil))
	if err := config.SaveFile(opts.ConfigPath, cfg); err != nil {
		t.Fatalf("保存测试配置: %v", err)
	}

	// When 第一次启动
	first := startPreparedManager(t, opts)
	firstStopped := false
	defer func() {
		if !firstStopped {
			_ = first.Stop(context.Background())
		}
	}()

	// Then 配置只保存 bcrypt 哈希，随机明文只在本次启动日志出现一次
	saved, err := config.LoadFile(opts.ConfigPath)
	if err != nil {
		t.Fatalf("读取已保存配置: %v", err)
	}
	if saved.Web.PasswordHash == "" {
		t.Fatal("首次启动后 Web 密码哈希未写入配置")
	}
	matches := regexp.MustCompile(`password=([A-Za-z0-9_-]+)`).FindAllStringSubmatch(firstLogs.String(), -1)
	if len(matches) != 1 || strings.Count(firstLogs.String(), generatedWebPasswordLog) != 1 {
		t.Fatalf("首次启动日志应只打印一次随机密码:\n%s", firstLogs.String())
	}
	password := matches[0][1]
	if !config.VerifyWebPassword(saved.Web.PasswordHash, password) {
		t.Fatal("启动日志中的随机密码不能验证保存的哈希")
	}
	rawConfig, err := os.ReadFile(opts.ConfigPath)
	if err != nil {
		t.Fatalf("读取配置文件: %v", err)
	}
	if strings.Contains(string(rawConfig), password) {
		t.Fatal("配置文件包含 Web 密码明文")
	}
	if !strings.Contains(firstLogs.String(), "username=admin") {
		t.Fatalf("首次启动日志未包含管理员用户名:\n%s", firstLogs.String())
	}
	redacted, _, err := first.Config()
	if err != nil {
		t.Fatalf("读取运行配置: %v", err)
	}
	if redacted.Web.PasswordHash != "" || !redacted.Web.PasswordSet {
		t.Fatalf("运行配置未正确脱敏: %+v", redacted.Web)
	}

	// Given 第一次已保存哈希
	stopManager(t, first)
	firstStopped = true

	// When 再次启动
	secondOpts := opts
	secondOpts.Nft = &fakeNFT{quic: 7}
	secondOpts.Sysctl = newFakeSysctl("br-lan", "br-lan2")
	secondOpts.Interfaces = defaultTestInterfaces()
	var secondLogs synchronizedLogBuffer
	secondOpts.Logger = slog.New(slog.NewTextHandler(&secondLogs, nil))
	second := startPreparedManager(t, secondOpts)
	defer stopManager(t, second)

	// Then 不再生成或打印新密码，原密码仍然有效
	if strings.Contains(secondLogs.String(), generatedWebPasswordLog) {
		t.Fatalf("再次启动不应打印随机密码:\n%s", secondLogs.String())
	}
	again, err := config.LoadFile(opts.ConfigPath)
	if err != nil {
		t.Fatalf("再次读取配置: %v", err)
	}
	if again.Web.PasswordHash != saved.Web.PasswordHash {
		t.Fatal("再次启动改变了已有 Web 密码哈希")
	}
	if !config.VerifyWebPassword(again.Web.PasswordHash, password) {
		t.Fatal("再次启动后原随机密码失效")
	}
}
