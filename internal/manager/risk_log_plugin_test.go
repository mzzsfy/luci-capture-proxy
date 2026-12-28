//go:build plugin_tls_emudhra

package manager

import (
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

func TestManager_Start_LogsUnsafeCompatRisk(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Plugins.EmudhraGuard.DefaultEnabled = true
	device := testDevice("兼容风险设备", "example.com")
	enabled := true
	device.Plugins = []config.DevicePlugin{{
		ID:      "tls_emudhra",
		Enabled: &enabled,
		Params:  json.RawMessage(`{"compat":[{"pattern":"example.com","unsafe":true}]}`),
	}}
	cfg.Devices = []config.Device{device}
	buffer := &synchronizedLogBuffer{}
	startManagerWithLogger(t, cfg, slog.New(slog.NewTextHandler(buffer, nil)))

	requireLogFields(t, buffer.String(), "配置存在安全基线风险", "trigger=启动", "code=unsafe_compat", "device_mac="+testDeviceMAC, "device_name=兼容风险设备", "pattern=example.com")
}
