package pluginregistry

import (
	"reflect"
	"sort"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

func TestParseBuildTags(t *testing.T) {
	cases := map[string][]string{
		"":        {},
		"a":       {"a"},
		"a,b":     {"a", "b"},
		"a b":     {"a", "b"},
		"a,b a":   {"a", "b"},
		" b , a ": {"a", "b"},
		"plugin_tls_aia,plugin_tls_emudhra,plugin_tls_aia": {"plugin_tls_aia", "plugin_tls_emudhra"},
	}
	for input, want := range cases {
		got := parseBuildTags(input)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("parseBuildTags(%q) = %v, 期望 %v", input, got, want)
		}
	}
}

func TestCatalogContainsOfficialEntriesSorted(t *testing.T) {
	catalog := Catalog()
	if len(catalog) < 2 {
		t.Fatalf("目录缺少官方插件: %+v", catalog)
	}
	compiled := make(map[string]bool)
	for _, def := range plugin.Builtins() {
		compiled[def.ID] = true
	}
	seen := make(map[string]bool)
	for i, info := range catalog {
		if i > 0 && catalog[i-1].ID >= info.ID {
			t.Fatalf("目录未按 ID 排序: %s >= %s", catalog[i-1].ID, info.ID)
		}
		if info.ID == "" || info.Name == "" || info.Version == "" || info.Description == "" || info.Source == "" {
			t.Fatalf("目录元数据不完整: %+v", info)
		}
		if info.Available != compiled[info.ID] {
			t.Fatalf("插件 %s available=%v，编译状态=%v", info.ID, info.Available, compiled[info.ID])
		}
		seen[info.ID] = true
	}
	for _, id := range []string{OfficialAIA, OfficialEmudhra} {
		if !seen[id] {
			t.Fatalf("目录缺少 %s", id)
		}
	}
}

func TestMergeCatalogUsesBuiltinMetadata(t *testing.T) {
	builtins := []plugin.Definition{{
		ID:          OfficialAIA,
		Name:        "运行时名称",
		Version:     "9.9.9",
		Description: "运行时描述",
		Source:      "运行时来源",
		DataFile:    "tls_aia/data.json",
	}}
	merged := mergeCatalog(builtins, officialCatalog)
	byID := make(map[string]PluginInfo, len(merged))
	for _, info := range merged {
		byID[info.ID] = info
	}
	aia := byID[OfficialAIA]
	if !aia.Available || aia.Name != "运行时名称" || aia.Version != "9.9.9" || aia.Description != "运行时描述" || aia.Source != "运行时来源" {
		t.Fatalf("已编译元数据未覆盖: %+v", aia)
	}
	if aia.BuildTag != BuildTagAIA {
		t.Fatalf("BuildTag = %q", aia.BuildTag)
	}
	emudhra := byID[OfficialEmudhra]
	if emudhra.Available || emudhra.Name == "" {
		t.Fatalf("未编译元数据错误: %+v", emudhra)
	}
}

func TestMergeCatalogAddsCompiledCustomPlugin(t *testing.T) {
	merged := mergeCatalog([]plugin.Definition{{
		ID:          "custom_plugin",
		Name:        "自定义",
		Version:     "1",
		Description: "第三方",
		Source:      "本地",
	}}, officialCatalog)
	ids := make([]string, 0, len(merged))
	for _, info := range merged {
		ids = append(ids, info.ID)
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("目录未排序: %v", ids)
	}
	found := false
	for _, info := range merged {
		if info.ID == "custom_plugin" {
			found = true
			if !info.Available || info.Name != "自定义" {
				t.Fatalf("第三方插件合并错误: %+v", info)
			}
		}
	}
	if !found {
		t.Fatal("第三方插件未合并")
	}
}

func TestBuildTagsRuntimeIsStable(t *testing.T) {
	tags := BuildTags()
	if tags == nil {
		t.Fatal("BuildTags 不应返回 nil")
	}
	for i := 1; i < len(tags); i++ {
		if tags[i-1] >= tags[i] {
			t.Fatalf("BuildTags 未排序去重: %v", tags)
		}
	}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func hasID(defs []plugin.Definition, id string) bool {
	for _, def := range defs {
		if def.ID == id {
			return true
		}
	}
	return false
}
