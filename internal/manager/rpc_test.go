package manager

import (
	"os"
	"strings"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/system"
)

func TestManager_RPC_RejectsUnknownMethodAndInvalidParams(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	_, rpcErr, code := callRPC[struct{}](t, env.rpc, "not_a_method", nil)
	if rpcErr == nil || rpcErr.Code != CodeMethodNotFound || code != 400 {
		t.Fatalf("未知方法 code=%d err=%+v", code, rpcErr)
	}
	_, rpcErr, code = callRPC[struct{}](t, env.rpc, "status", map[string]int{"unexpected": 1})
	if rpcErr == nil || rpcErr.Code != CodeBadRequest || code != 400 {
		t.Fatalf("未知参数 code=%d err=%+v", code, rpcErr)
	}
	_, rpcErr, code = callRPC[struct {
		Flows any `json:"flows"`
	}](t, env.rpc, "list_flows", flow.Query{DeviceMAC: "not-a-mac"})
	if rpcErr == nil || rpcErr.Code != CodeBadRequest || code != 400 {
		t.Fatalf("非法 flow 过滤 code=%d err=%+v", code, rpcErr)
	}
}

func TestManager_Start_RejectsSecondManagerOnSameSocket(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	dir, err := os.MkdirTemp("", "cp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	sysctl := newFakeSysctl("br-lan")
	opts := testOptions(t, dir, &fakeNFT{}, sysctl)
	opts.SocketPath = env.m.opts.SocketPath
	second, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	err = second.Start()
	if err == nil || !strings.Contains(err.Error(), "已有 manager") {
		t.Fatalf("重复 manager 启动错误 = %v", err)
	}
	for _, path := range system.RouteLocalnetPaths("br-lan") {
		if got := env.sysctl.value(path); got != "1" {
			t.Fatalf("重复启动影响了原 manager 的 %s = %q", path, got)
		}
	}
}
