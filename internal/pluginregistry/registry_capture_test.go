package pluginregistry

import (
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

func TestCaptureCatalogContainsOfficialEntriesSorted(t *testing.T) {
	catalog := CaptureCatalog()
	if len(catalog) < len(officialCaptureCatalog) {
		t.Fatalf("协议内容插件目录缺少官方条目: %+v", catalog)
	}
	compiled := make(map[string]bool)
	for _, def := range plugin.CaptureBuiltins() {
		compiled[def.ID] = true
	}
	seen := make(map[string]bool)
	for i, info := range catalog {
		if i > 0 && catalog[i-1].ID >= info.ID {
			t.Fatalf("协议内容插件目录未按 ID 排序: %s >= %s", catalog[i-1].ID, info.ID)
		}
		if info.ID == "" || info.Name == "" || info.Version == "" || info.Description == "" || info.Source == "" {
			t.Fatalf("协议内容插件目录元数据不完整: %+v", info)
		}
		if info.Available != compiled[info.ID] {
			t.Fatalf("协议内容插件 %s available=%v，编译状态=%v", info.ID, info.Available, compiled[info.ID])
		}
		seen[info.ID] = true
	}
	for _, id := range []string{OfficialProtocolWS, OfficialProtocolSSE} {
		if !seen[id] {
			t.Fatalf("协议内容插件目录缺少 %s", id)
		}
	}
}

func TestMergeCaptureCatalogUsesBuiltinMetadata(t *testing.T) {
	builtins := []plugin.CaptureDefinition{{
		ID:          OfficialProtocolWS,
		Name:        "运行时名称",
		Version:     "9.9.9",
		Description: "运行时描述",
		Source:      "运行时来源",
	}}
	merged := mergeCaptureCatalog(builtins, officialCaptureCatalog)
	byID := make(map[string]CaptureInfo, len(merged))
	for _, info := range merged {
		byID[info.ID] = info
	}
	ws := byID[OfficialProtocolWS]
	if !ws.Available || ws.Name != "运行时名称" || ws.Version != "9.9.9" || ws.Description != "运行时描述" || ws.Source != "运行时来源" {
		t.Fatalf("已编译协议内容元数据未覆盖: %+v", ws)
	}
	if ws.BuildTag != BuildTagProtocolWS {
		t.Fatalf("协议内容 BuildTag = %q", ws.BuildTag)
	}
	sse := byID[OfficialProtocolSSE]
	if sse.Available || sse.Name == "" {
		t.Fatalf("未编译协议内容元数据错误: %+v", sse)
	}
}

func TestMergeCaptureCatalogAddsCompiledCustomPlugin(t *testing.T) {
	merged := mergeCaptureCatalog([]plugin.CaptureDefinition{{
		ID:          "custom_protocol",
		Name:        "自定义协议",
		Version:     "1",
		Description: "第三方",
		Source:      "本地",
	}}, officialCaptureCatalog)
	found := false
	previous := ""
	for _, info := range merged {
		if previous != "" && previous >= info.ID {
			t.Fatalf("协议内容插件目录未排序: %s >= %s", previous, info.ID)
		}
		previous = info.ID
		if info.ID == "custom_protocol" {
			found = true
			if !info.Available || info.Name != "自定义协议" {
				t.Fatalf("第三方协议内容插件合并错误: %+v", info)
			}
		}
	}
	if !found {
		t.Fatal("第三方协议内容插件未合并")
	}
}

func captureInfoByID(catalog []CaptureInfo, id string) (CaptureInfo, bool) {
	for _, info := range catalog {
		if info.ID == id {
			return info, true
		}
	}
	return CaptureInfo{}, false
}

func captureDefinitionExists(definitions []plugin.CaptureDefinition, id string) bool {
	for _, definition := range definitions {
		if definition.ID == id {
			return true
		}
	}
	return false
}
