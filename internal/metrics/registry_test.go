package metrics

import (
	"reflect"
	"sync"
	"testing"
)

func TestRegistry_IncAndAdd_AccumulateByConstructor(t *testing.T) {
	// Given 一个新建的注册表
	registry := NewRegistry()

	// When 对同名与不同名计数器自增
	registry.Inc(MITM)
	registry.Inc(MITM)
	registry.Add(Passthrough, 3)
	registry.Add(H2, 0)

	// Then 快照返回累计值
	want := map[string]int64{
		MITM:        2,
		Passthrough: 3,
		H2:          0,
	}
	if got := registry.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Errorf("Snapshot() = %v, want %v", got, want)
	}
}

func TestRegistry_ZeroValue_IsUsable(t *testing.T) {
	// Given 未调用构造函数的零值注册表
	var registry Registry

	// When 自增计数器
	registry.Inc(IPSAN)

	// Then 快照可见
	if got := registry.Snapshot()[IPSAN]; got != 1 {
		t.Errorf("零值 Registry 计数 = %d, want 1", got)
	}
}

func TestRegistry_Snapshot_ReturnsIndependentCopy(t *testing.T) {
	// Given 已有计数的注册表
	registry := NewRegistry()
	registry.Add(ECH, 2)

	// When 获取快照并修改快照
	snapshot := registry.Snapshot()
	snapshot[ECH] = 99
	snapshot["other"] = 1
	registry.Inc(ECH)

	// Then 快照修改不影响注册表，后续变化不影响旧快照
	if got := registry.Snapshot()[ECH]; got != 3 {
		t.Errorf("注册表计数 = %d, want 3", got)
	}
	fresh := NewRegistry()
	if len(fresh.Snapshot()) != 0 {
		t.Errorf("空注册表快照长度 = %d, want 0", len(fresh.Snapshot()))
	}
}

func TestRegistry_ConcurrentUpdates_AllVisibleInSnapshot(t *testing.T) {
	// Given 高并发写入与读取
	const (
		writers       = 8
		increments    = 500
		name          = WebSocket
		pluginName    = "aia"
		expectedTotal = writers * increments
	)
	registry := NewRegistry()
	var wg sync.WaitGroup
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range increments {
				registry.Inc(name)
				registry.Inc(PluginHitName(pluginName))
				_ = registry.Snapshot()
			}
		}()
	}

	// When 并发写入结束
	wg.Wait()

	// Then 计数无丢失
	snapshot := registry.Snapshot()
	if got := snapshot[name]; got != expectedTotal {
		t.Errorf("%s 计数 = %d, want %d", name, got, expectedTotal)
	}
	if got := snapshot[PluginHitName(pluginName)]; got != expectedTotal {
		t.Errorf("插件命中计数 = %d, want %d", got, expectedTotal)
	}
}

func TestPluginCounterNames_StablePerPluginID(t *testing.T) {
	// Given 插件 ID
	const pluginID = "aia"

	// When 生成命中与失败计数名
	hit := PluginHitName(pluginID)
	failure := PluginFailureName(pluginID)

	// Then 计数名稳定且互不冲突
	if hit != "tls_plugin.aia.hit" {
		t.Errorf("PluginHitName = %q", hit)
	}
	if failure != "tls_plugin.aia.failure" {
		t.Errorf("PluginFailureName = %q", failure)
	}
	if hit == failure {
		t.Error("命中与失败计数名相同")
	}
	if PluginHitName("emudhra") == hit {
		t.Error("不同插件 ID 得到相同计数名")
	}
}

func TestStatusCounters_AreDistinctNames(t *testing.T) {
	// Given 概览需要的状态计数常量集合
	names := []string{
		MITM, Passthrough, H2, IPSAN, Fake, SNI, Host, ECH, WebSocket,
		QUICRejected, UpstreamFailure, ConfigFailure, NftFailure,
	}

	// Then 每个计数名非空且唯一
	seen := make(map[string]string, len(names))
	for _, name := range names {
		if name == "" {
			t.Error("存在空计数名")
			continue
		}
		if _, ok := seen[name]; ok {
			t.Errorf("计数名 %q 重复使用", name)
			continue
		}
		seen[name] = name
	}
}
