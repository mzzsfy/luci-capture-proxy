//go:build plugin_tls_aia

package pluginregistry

import (
	"path/filepath"
	"testing"
)

func TestAIATagRegistration(t *testing.T) {
	catalog := Catalog()
	found := false
	for _, info := range catalog {
		if info.ID == OfficialAIA {
			found = true
			if !info.Available {
				t.Fatal("tls_aia 应可用")
			}
			if info.BuildTag != BuildTagAIA {
				t.Fatalf("BuildTag = %q", info.BuildTag)
			}
		}
	}
	if !found {
		t.Fatal("目录缺少 tls_aia")
	}
	if !contains(BuildTags(), BuildTagAIA) {
		t.Fatalf("BuildTags 缺少 %s: %v", BuildTagAIA, BuildTags())
	}
	defs := Definitions()
	if !hasID(defs, OfficialAIA) {
		t.Fatal("Definitions 缺少 tls_aia")
	}
	dataDir := filepath.Join("..", "..", "root", "usr", "share", "capture-proxy", "plugins")
	for _, def := range defs {
		if def.ID != OfficialAIA {
			continue
		}
		active, err := def.Build([]byte(`{}`), dataDir)
		if err != nil {
			t.Fatalf("使用官方数据构建 tls_aia: %v", err)
		}
		if active.Instance == nil {
			t.Fatal("tls_aia 实例为空")
		}
	}
}
