package manager

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

type synchronizedLogBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *synchronizedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *synchronizedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

func startManagerWithLogger(t *testing.T, cfg config.Config, logger *slog.Logger) *Manager {
	t.Helper()
	dir, err := os.MkdirTemp("", "cp")
	if err != nil {
		t.Fatalf("创建测试目录: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	opts := testOptionsWithInterfaces(t, dir, &fakeNFT{quic: 7}, newFakeSysctl("br-lan", "br-lan2"), defaultTestInterfaces())
	opts.Logger = logger
	if err := config.SaveFile(opts.ConfigPath, cfg); err != nil {
		t.Fatalf("保存测试配置: %v", err)
	}
	instance, err := New(opts)
	if err != nil {
		t.Fatalf("创建 manager: %v", err)
	}
	if err := instance.Start(); err != nil {
		t.Fatalf("启动 manager: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = instance.Stop(ctx)
	})
	return instance
}

func requireLogFields(t *testing.T, logs string, fields ...string) {
	t.Helper()
	for _, field := range fields {
		if !strings.Contains(logs, field) {
			t.Fatalf("日志缺少 %q:\n%s", field, logs)
		}
	}
}

func TestManager_Start_LogsSecurityBaselineRisks(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Devices = []config.Device{testDevice("启动风险设备", "example.com")}
	buffer := &synchronizedLogBuffer{}
	startManagerWithLogger(t, cfg, slog.New(slog.NewTextHandler(buffer, nil)))

	logs := buffer.String()
	requireLogFields(t, logs, "配置存在安全基线风险", "trigger=启动", "revision=1", "code=emudhra_disabled", "device_mac="+testDeviceMAC, "device_name=启动风险设备", "eMudhra 安全基线")
}

func TestManager_ApplyConfig_LogsSecurityBaselineRisks(t *testing.T) {
	cfg := testBaseConfig(t)
	buffer := &synchronizedLogBuffer{}
	instance := startManagerWithLogger(t, cfg, slog.New(slog.NewTextHandler(buffer, nil)))
	current := instance.currentCompiled().Config()
	candidate := current
	candidate.Devices = []config.Device{testDevice("配置风险设备", "example.com")}
	result, err := instance.ApplyConfig(current.Revision, candidate, true)
	if err != nil {
		t.Fatalf("应用配置: %v", err)
	}
	if result.Revision != current.Revision+1 {
		t.Fatalf("revision = %d", result.Revision)
	}

	logs := buffer.String()
	requireLogFields(t, logs, "配置存在安全基线风险", "trigger=配置应用", "revision=2", "code=emudhra_disabled", "device_mac="+testDeviceMAC, "device_name=配置风险设备", "eMudhra 安全基线")
}
