package web

import (
	"bytes"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestEmbeddedAssetsMatchDisk(t *testing.T) {
	disk := make(map[string][]byte)
	err := filepath.WalkDir("assets", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("资源不是普通文件: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel("assets", path)
		if err != nil {
			return err
		}
		disk[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatalf("读取磁盘资源失败: %v", err)
	}

	embedded := make(map[string][]byte)
	err = fs.WalkDir(embeddedAssets, "assets", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := embeddedAssets.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel("assets", filepath.FromSlash(path))
		if err != nil {
			return err
		}
		embedded[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatalf("读取嵌入资源失败: %v", err)
	}

	diskNames := slices.Sorted(maps.Keys(disk))
	embeddedNames := slices.Sorted(maps.Keys(embedded))
	if !slices.Equal(diskNames, embeddedNames) {
		t.Fatalf("嵌入资源列表与源码不一致:\n磁盘: %s\n嵌入: %s",
			strings.Join(diskNames, ", "), strings.Join(embeddedNames, ", "))
	}
	for _, name := range diskNames {
		if !bytes.Equal(disk[name], embedded[name]) {
			t.Errorf("嵌入资源内容与源码不一致: %s", name)
		}
	}
}
