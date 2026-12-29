//go:build !plugin_tls_aia && !plugin_tls_emudhra && !plugin_protocol_ws && !plugin_protocol_sse

package pluginregistry

import (
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

func TestNoTagsNoPlugins(t *testing.T) {
	if defs := Definitions(); len(defs) != 0 {
		t.Fatalf("无 tag 时不应有插件: %+v", defs)
	}
	if builtins := plugin.Builtins(); len(builtins) != 0 {
		t.Fatalf("无 tag 时 Builtins 应为空: %+v", builtins)
	}
	if builtins := plugin.CaptureBuiltins(); len(builtins) != 0 {
		t.Fatalf("无 tag 时 CaptureBuiltins 应为空: %+v", builtins)
	}
	for _, info := range Catalog() {
		if info.Available {
			t.Fatalf("无 tag 时目录项不应可用: %+v", info)
		}
	}
	for _, info := range CaptureCatalog() {
		if info.Available {
			t.Fatalf("无 tag 时协议内容目录项不应可用: %+v", info)
		}
	}
	for _, tag := range BuildTags() {
		if tag == BuildTagAIA || tag == BuildTagEmudhra ||
			tag == BuildTagProtocolWS || tag == BuildTagProtocolSSE {
			t.Fatalf("无 tag 时构建信息包含 %s", tag)
		}
	}
}
