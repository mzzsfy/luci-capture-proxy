//go:build plugin_protocol_ws

package pluginregistry

import (
	"testing"
)

func TestProtocolWSTagRegistration(t *testing.T) {
	info, found := captureInfoByID(CaptureCatalog(), OfficialProtocolWS)
	if !found {
		t.Fatal("协议内容目录缺少 protocol_ws")
	}
	if !info.Available || info.BuildTag != BuildTagProtocolWS {
		t.Fatalf("protocol_ws 可用性/标签异常: %+v", info)
	}
	if !contains(BuildTags(), BuildTagProtocolWS) {
		t.Fatalf("BuildTags 缺少 %s: %v", BuildTagProtocolWS, BuildTags())
	}
	if !captureDefinitionExists(CaptureDefinitions(), OfficialProtocolWS) {
		t.Fatal("CaptureDefinitions 缺少 protocol_ws")
	}
}
