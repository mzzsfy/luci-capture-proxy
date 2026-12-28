package manager

import (
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

func TestManager_Diagnose_NormalizesDeviceMAC(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Devices = []config.Device{{
		Name:     "测试设备",
		MAC:      "aa:bb:cc:dd:ee:ff",
		Slot:     0,
		Enabled:  true,
		Policies: []string{"example.com"},
	}}
	env := startTestManager(t, cfg)

	for _, mac := range []string{
		"aa:bb:cc:dd:ee:ff",
		"AA:BB:CC:DD:EE:FF",
		"AA-BB-CC-DD-EE-FF",
		"aabb.ccdd.eeff",
	} {
		result, rpcErr, code := callRPC[DiagnoseResult](t, env.rpc, "diagnose", DiagnoseRequest{
			DeviceMAC:     mac,
			DestinationIP: "93.184.216.34",
			Port:          443,
			SNI:           "example.com",
		})
		if rpcErr != nil || code != 200 {
			t.Fatalf("MAC %q 诊断 code=%d err=%+v", mac, code, rpcErr)
		}
		if result.Path != PathMITMTLS || !result.PolicyHit || result.HostSource != string(flow.HostSourceSNI) {
			t.Fatalf("MAC %q 诊断结果 = %+v", mac, result)
		}
	}

	for _, mac := range []string{"", "not-a-mac", "00:00:00:00:00:00", "01:00:00:00:00:01"} {
		result, rpcErr, code := callRPC[DiagnoseResult](t, env.rpc, "diagnose", DiagnoseRequest{
			DeviceMAC:     mac,
			DestinationIP: "93.184.216.34",
			Port:          443,
			SNI:           "example.com",
		})
		if rpcErr != nil || code != 200 {
			t.Fatalf("MAC %q 诊断 code=%d err=%+v", mac, code, rpcErr)
		}
		if result.Path != PathNotCaptured || result.Reason != "设备未配置" {
			t.Fatalf("MAC %q 诊断结果 = %+v", mac, result)
		}
	}
}
