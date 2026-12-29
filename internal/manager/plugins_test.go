package manager

import (
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
)

func TestPluginInitializationFailureHidesPath(t *testing.T) {
	var logs strings.Builder
	raw := &os.PathError{Op: "open", Path: "/usr/share/capture-proxy/plugins/tls_emudhra/data.json", Err: errors.New("permission denied")}

	reason := pluginInitializationFailureReason("tls_emudhra", raw, slog.New(slog.NewTextHandler(&logs, nil)))

	if reason != pluginInitializationFailedReason || strings.Contains(reason, raw.Path) {
		t.Fatalf("插件失败原因 = %q", reason)
	}
	if !strings.Contains(logs.String(), raw.Path) {
		t.Fatalf("插件初始化日志缺少原始错误: %s", logs.String())
	}
}
