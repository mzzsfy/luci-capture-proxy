//go:build plugin_protocol_sse

package pluginregistry

import "testing"

func TestProtocolSSETagRegistration(t *testing.T) {
	info, found := captureInfoByID(CaptureCatalog(), OfficialProtocolSSE)
	if !found {
		t.Fatal("协议内容目录缺少 protocol_sse")
	}
	if !info.Available || info.BuildTag != BuildTagProtocolSSE {
		t.Fatalf("protocol_sse 可用性/标签异常: %+v", info)
	}
	if !contains(BuildTags(), BuildTagProtocolSSE) {
		t.Fatalf("BuildTags 缺少 %s: %v", BuildTagProtocolSSE, BuildTags())
	}
	if !captureDefinitionExists(CaptureDefinitions(), OfficialProtocolSSE) {
		t.Fatal("CaptureDefinitions 缺少 protocol_sse")
	}
}
