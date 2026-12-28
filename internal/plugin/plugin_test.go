package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type samplePlugin struct{}

func (*samplePlugin) FetchAIA(context.Context, string) ([]byte, error) { return nil, nil }

func sampleDefinition(id string) Definition {
	return Definition{
		ID:          id,
		Name:        "样例",
		Version:     "1",
		Description: "测试插件",
		Source:      "测试",
		New: func(cfg Config) (any, error) {
			return &samplePlugin{}, nil
		},
	}
}

func resetRegistry(t *testing.T) {
	t.Helper()
	registryMu.Lock()
	registry = make(map[string]Definition)
	registryMu.Unlock()
}

func TestBuiltinsSortedSnapshot(t *testing.T) {
	resetRegistry(t)
	Register(sampleDefinition("z_plugin"))
	Register(sampleDefinition("a_plugin"))
	Register(sampleDefinition("m_plugin"))

	got := Builtins()
	var ids []string
	for _, def := range got {
		ids = append(ids, def.ID)
	}
	want := []string{"a_plugin", "m_plugin", "z_plugin"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("插件顺序 = %v, 期望 %v", ids, want)
	}
	got[0] = Definition{}
	if again := Builtins(); again[0].ID != "a_plugin" {
		t.Fatalf("修改快照影响了注册表: %v", again[0])
	}
}

func TestRegisterRejectsDuplicateAndInvalid(t *testing.T) {
	resetRegistry(t)
	Register(sampleDefinition("dup"))
	assertPanics(t, "重复注册", func() { Register(sampleDefinition("dup")) })

	cases := map[string]func(*Definition){
		"空 ID":      func(d *Definition) { d.ID = "" },
		"非法 ID":     func(d *Definition) { d.ID = "TLS AIA" },
		"空 Name":    func(d *Definition) { d.Name = "" },
		"空 Version": func(d *Definition) { d.Version = "" },
		"空描述":       func(d *Definition) { d.Description = "" },
		"空来源":       func(d *Definition) { d.Source = "" },
		"绝对数据路径":    func(d *Definition) { d.DataFile = "/etc/passwd" },
		"越界数据路径":    func(d *Definition) { d.DataFile = "../data.json" },
		"空工厂":       func(d *Definition) { d.New = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			def := sampleDefinition("valid")
			mutate(&def)
			assertPanics(t, name, func() { Register(def) })
		})
	}
}

func assertPanics(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s 未触发 panic", name)
		}
	}()
	fn()
}

func TestDefinitionBuildResolvesDataAndParams(t *testing.T) {
	dir := t.TempDir()
	var got Config
	def := sampleDefinition("build")
	def.DataFile = "tls_aia/data.json"
	def.New = func(cfg Config) (any, error) {
		got = cfg
		return &samplePlugin{}, nil
	}
	active, err := def.Build(json.RawMessage(`{"x":1}`), dir)
	if err != nil {
		t.Fatal(err)
	}
	if active.Definition.ID != def.ID || active.Instance == nil {
		t.Fatalf("构建结果不完整: %+v", active)
	}
	wantPath := filepath.Join(dir, "tls_aia", "data.json")
	if got.DataPath != wantPath {
		t.Fatalf("DataPath = %q, 期望 %q", got.DataPath, wantPath)
	}
	if string(got.Params) != `{"x":1}` {
		t.Fatalf("Params = %s", got.Params)
	}
}

func TestDefinitionBuildRejectsBadInputs(t *testing.T) {
	def := sampleDefinition("build")
	def.DataFile = "plugins/data.json"
	if _, err := def.Build(nil, ""); err == nil {
		t.Fatal("带数据文件但数据目录为空应失败")
	}
	if _, err := def.Build(json.RawMessage(`{bad`), t.TempDir()); err == nil {
		t.Fatal("非法参数 JSON 应失败")
	}
	def.DataFile = ""
	def.New = func(Config) (any, error) { return nil, errors.New("构造失败") }
	if _, err := def.Build(nil, ""); err == nil || !strings.Contains(err.Error(), "构造失败") {
		t.Fatalf("工厂错误未传播: %v", err)
	}
	def.New = func(Config) (any, error) { return nil, nil }
	if _, err := def.Build(nil, ""); err == nil {
		t.Fatal("工厂返回空实例应失败")
	}
}

func TestLoadDataEnvelope(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.json")
	writeFile(t, path, `{"version":"2026.1","source":"测试来源","data":{"name":"值"}}`)
	data, err := LoadData[struct {
		Name string `json:"name"`
	}](path)
	if err != nil {
		t.Fatal(err)
	}
	if data.Version != "2026.1" || data.Source != "测试来源" || data.Value.Name != "值" {
		t.Fatalf("解析结果错误: %+v", data)
	}
}

func TestLoadDataRejectsInvalidEnvelope(t *testing.T) {
	cases := map[string]string{
		"缺版本":          `{"source":"x","data":{}}`,
		"缺来源":          `{"version":"1","data":{}}`,
		"缺数据":          `{"version":"1","source":"x"}`,
		"数据为 null":     `{"version":"1","source":"x","data":null}`,
		"未知顶层字段":       `{"version":"1","source":"x","data":{},"extra":1}`,
		"尾随内容":         `{"version":"1","source":"x","data":{}} {}`,
		"非法 JSON":      `not-json`,
		"数据内未知字段":      `{"version":"1","source":"x","data":{"unknown":1}}`,
		"版本非字符串":       `{"version":1,"source":"x","data":{}}`,
		"空版本（空白）":      `{"version":"  ","source":"x","data":{}}`,
		"数据不是对象":       `{"version":"1","source":"x","data":[]}`,
		"未知嵌套对象字段":     `{"version":"1","source":"x","data":{"nested":{"x":1}}}`,
		"非法 JSON 数据内容": `{"version":"1","source":"x","data":`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "data.json")
			writeFile(t, path, content)
			if _, err := LoadData[struct {
				Name string `json:"name"`
			}](path); err == nil {
				t.Fatalf("应拒绝: %s", content)
			}
		})
	}
	if _, err := LoadData[struct{}](filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("缺失文件应失败")
	}
}

func TestLoadDataOwnsValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")
	writeFile(t, path, `{"version":"1","source":"x","data":{"name":"a"}}`)
	data, err := LoadData[struct {
		Name string `json:"name"`
	}](path)
	if err != nil {
		t.Fatal(err)
	}
	data.Value.Name = "changed"
	data2, err := LoadData[struct {
		Name string `json:"name"`
	}](path)
	if err != nil {
		t.Fatal(err)
	}
	if data2.Value.Name != "a" {
		t.Fatalf("加载结果被共享: %+v", data2)
	}
}

func TestObserverFunc(t *testing.T) {
	var events []EventKind
	var observer Observer = ObserverFunc(func(e Event) { events = append(events, e.Kind) })
	observer.Observe(Event{Kind: EventUnsafeCompatAllowed})
	if !reflect.DeepEqual(events, []EventKind{EventUnsafeCompatAllowed}) {
		t.Fatalf("观测事件 = %v", events)
	}
	observer.Observe(Event{Kind: EventVerifySucceeded})
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
