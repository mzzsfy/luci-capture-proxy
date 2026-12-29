package manager

import (
	"net/http"
	"strings"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/pluginregistry"
)

func TestManager_StatusListsProtocolContentPlugins(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	status, rpcErr, code := callRPC[Status](t, env.rpc, "status", nil)
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("status code=%d err=%+v", code, rpcErr)
	}
	catalog := pluginregistry.CaptureCatalog()
	if len(status.ProtocolPlugins) != len(catalog) {
		t.Fatalf("协议内容插件数量 = %d, want %d", len(status.ProtocolPlugins), len(catalog))
	}
	for index, want := range catalog {
		got := status.ProtocolPlugins[index]
		if got.CaptureInfo != want {
			t.Fatalf("协议内容插件不一致:\n got = %+v\nwant = %+v", got.CaptureInfo, want)
		}
		if want.Available && got.Reason != "" {
			t.Fatalf("可用协议内容插件不应有原因: %+v", got)
		}
		if !want.Available && got.Reason == "" {
			t.Fatalf("不可用协议内容插件缺少原因: %+v", got)
		}
	}
	for _, info := range catalog {
		if !info.Available || info.BuildTag == "" {
			continue
		}
		found := false
		for _, tag := range status.BuildTags {
			if tag == info.BuildTag {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("status.build_tags 缺少 %s: %v", info.BuildTag, status.BuildTags)
		}
	}
	for _, info := range catalog {
		if info.Available {
			continue
		}
		if info.BuildTag != "" && !strings.Contains(status.ProtocolPlugins[indexOfCatalog(catalog, info.ID)].Reason, info.BuildTag) {
			t.Fatalf("不可用原因未说明 build tag: %+v", status.ProtocolPlugins[indexOfCatalog(catalog, info.ID)])
		}
	}
}

func indexOfCatalog(catalog []pluginregistry.CaptureInfo, id string) int {
	for index, info := range catalog {
		if info.ID == id {
			return index
		}
	}
	return -1
}
