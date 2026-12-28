//go:build plugin_tls_emudhra

package pluginregistry

import (
	"path/filepath"
	"testing"
)

func TestEmudhraTagRegistration(t *testing.T) {
	catalog := Catalog()
	found := false
	for _, info := range catalog {
		if info.ID == OfficialEmudhra {
			found = true
			if !info.Available {
				t.Fatal("tls_emudhra 应可用")
			}
			if info.BuildTag != BuildTagEmudhra {
				t.Fatalf("BuildTag = %q", info.BuildTag)
			}
		}
	}
	if !found {
		t.Fatal("目录缺少 tls_emudhra")
	}
	if !contains(BuildTags(), BuildTagEmudhra) {
		t.Fatalf("BuildTags 缺少 %s: %v", BuildTagEmudhra, BuildTags())
	}
	defs := Definitions()
	if !hasID(defs, OfficialEmudhra) {
		t.Fatal("Definitions 缺少 tls_emudhra")
	}
	dataDir := filepath.Join("..", "..", "root", "usr", "share", "capture-proxy", "plugins")
	for _, def := range defs {
		if def.ID != OfficialEmudhra {
			continue
		}
		active, err := def.Build([]byte(`{}`), dataDir)
		if err != nil {
			t.Fatalf("使用官方数据构建 tls_emudhra: %v", err)
		}
		if active.Instance == nil {
			t.Fatal("tls_emudhra 实例为空")
		}
	}
}
