package manager

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"
)

func TestManager_HeartbeatFailureReportsFatal(t *testing.T) {
	instance := startManagerWithLogger(t, testBaseConfig(t), slog.New(slog.NewTextHandler(io.Discard, nil)))
	path := instance.opts.HeartbeatPath
	if err := os.Remove(path); err != nil {
		t.Fatalf("移除心跳文件: %v", err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("占用心跳路径: %v", err)
	}

	select {
	case err := <-instance.Fatal():
		if err == nil {
			t.Fatal("心跳故障通道返回了空错误")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("心跳写入失败后未上报致命故障")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := instance.Stop(ctx); err != nil {
		t.Fatalf("故障后停止 manager: %v", err)
	}
}
