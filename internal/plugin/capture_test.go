package plugin

import (
	"reflect"
	"testing"
)

type sampleCapturePlugin struct{}

func (sampleCapturePlugin) OpenStream(CaptureMeta, CaptureLimits) CaptureStream {
	return nil
}

func sampleCaptureDefinition(id string) CaptureDefinition {
	return CaptureDefinition{
		ID:          id,
		Name:        "协议样例",
		Version:     "1",
		Description: "测试协议内容插件",
		Source:      "测试",
		Plugin:      sampleCapturePlugin{},
	}
}

func resetCaptureRegistry(t *testing.T) {
	t.Helper()
	captureRegistryMu.Lock()
	captureRegistry = make(map[string]CaptureDefinition)
	captureRegistryMu.Unlock()
}

func TestCaptureBuiltinsSortedSnapshot(t *testing.T) {
	resetCaptureRegistry(t)
	if got := CaptureBuiltins(); got == nil || len(got) != 0 {
		t.Fatalf("空注册表应返回非 nil 空快照: %#v", got)
	}
	RegisterCapture(sampleCaptureDefinition("z_protocol"))
	RegisterCapture(sampleCaptureDefinition("a_protocol"))
	RegisterCapture(sampleCaptureDefinition("m_protocol"))

	got := CaptureBuiltins()
	var ids []string
	for _, def := range got {
		ids = append(ids, def.ID)
	}
	want := []string{"a_protocol", "m_protocol", "z_protocol"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("协议内容插件顺序 = %v, 期望 %v", ids, want)
	}
	got[0] = CaptureDefinition{}
	if again := CaptureBuiltins(); again[0].ID != "a_protocol" {
		t.Fatalf("修改快照影响了注册表: %v", again[0])
	}
}

func TestRegisterCaptureRejectsDuplicateAndInvalid(t *testing.T) {
	resetCaptureRegistry(t)
	RegisterCapture(sampleCaptureDefinition("dup_protocol"))
	assertPanics(t, "重复注册", func() {
		RegisterCapture(sampleCaptureDefinition("dup_protocol"))
	})

	cases := map[string]func(*CaptureDefinition){
		"空 ID":  func(d *CaptureDefinition) { d.ID = "" },
		"非法 ID": func(d *CaptureDefinition) { d.ID = "Protocol WS" },
		"空名称":   func(d *CaptureDefinition) { d.Name = "" },
		"空版本":   func(d *CaptureDefinition) { d.Version = "" },
		"空描述":   func(d *CaptureDefinition) { d.Description = "" },
		"空来源":   func(d *CaptureDefinition) { d.Source = "" },
		"空实现":   func(d *CaptureDefinition) { d.Plugin = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			def := sampleCaptureDefinition("valid_protocol")
			mutate(&def)
			assertPanics(t, name, func() { RegisterCapture(def) })
		})
	}
}
