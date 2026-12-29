//go:build plugin_tls_aia || plugin_tls_emudhra

package manager

import (
	"log/slog"
	"strings"
	"testing"
)

func TestLoadPluginCatalog_HidesBuildFailureDetails(t *testing.T) {
	dataDir := t.TempDir()
	var logs strings.Builder

	catalog, err := loadPluginCatalog(dataDir, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}

	found := false
	for _, entry := range catalog.entries {
		if strings.Contains(entry.reason, dataDir) {
			t.Fatalf("插件 %s 原因泄露数据目录: %q", entry.info.ID, entry.reason)
		}
		if entry.reason == pluginInitializationFailedReason {
			found = true
		}
	}
	if !found {
		t.Fatalf("未观察到插件初始化失败原因")
	}
	if !strings.Contains(logs.String(), dataDir) {
		t.Fatalf("插件初始化日志缺少原始错误路径")
	}
}
