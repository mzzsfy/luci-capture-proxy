package flow

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.etcd.io/bbolt"
)

func TestStore_ConnectionPhasesAppendInOrderWithoutOverwrite(t *testing.T) {
	// Given 一个连接和按顺序完成的三个独立阶段
	clock := newFixedClock(testBaseTime)
	store := newTestStore(t, "", clock)
	connection := Connection{
		ID:         "connection-1",
		DeviceMAC:  "AA:BB:CC:DD:EE:FF",
		Protocol:   ProtocolHTTP1,
		HostSource: HostSourceHost,
		Host:       "example.com",
		StartedAt:  testBaseTime,
	}
	if !store.RecordConnection(connection) {
		t.Fatal("RecordConnection 返回 false")
	}
	for index, kind := range []PhaseKind{PhaseAccept, PhaseClassify, PhaseRequest} {
		phase := Phase{
			ID:           "phase-" + string(rune('a'+index)),
			ConnectionID: connection.ID,
			Scope:        PhaseScopeConnection,
			Kind:         kind,
			Status:       PhaseSuccess,
			Sequence:     uint64(index + 1),
			StartedAt:    testBaseTime.Add(time.Duration(index) * time.Millisecond),
			CompletedAt:  testBaseTime.Add(time.Duration(index+1) * time.Millisecond),
		}
		if !store.RecordPhase(phase) {
			t.Fatalf("RecordPhase(%s) 返回 false", kind)
		}
	}

	// When 更新连接元数据并关联一条请求记录
	connection.Status = PhaseClosed
	connection.CompletedAt = testBaseTime.Add(time.Second)
	if !store.RecordConnection(connection) {
		t.Fatal("更新 connection 返回 false")
	}
	recordFlows(t, store, Flow{
		ID:           "request-1",
		DeviceMAC:    connection.DeviceMAC,
		Host:         connection.Host,
		Method:       "GET",
		Path:         "/catalog",
		Status:       200,
		StartedAt:    testBaseTime,
		CompletedAt:  testBaseTime.Add(time.Second),
		ConnectionID: connection.ID,
		Scope:        ScopeRequest,
	})

	// Then 查询能保留全部阶段、顺序与更新后的连接元数据
	var got Connection
	waitFor(t, "等待连接、阶段与请求写入", func() bool {
		detail, ok, _ := store.Get("request-1")
		if ok && detail.Connection != nil && len(detail.Connection.Phases) == 3 &&
			detail.Connection.Status == PhaseClosed && len(detail.Connection.Requests) == 1 {
			got = *detail.Connection
			return true
		}
		return false
	})
	if got.CompletedAt.IsZero() {
		t.Fatal("连接完成时间未更新")
	}
	for index, phase := range got.Phases {
		if phase.Sequence != uint64(index+1) || phase.Kind != []PhaseKind{PhaseAccept, PhaseClassify, PhaseRequest}[index] {
			t.Fatalf("阶段顺序或内容被覆盖: %+v", got.Phases)
		}
	}
	if got.Requests[0].ID != "request-1" || got.Requests[0].ConnectionID != connection.ID {
		t.Fatalf("连接请求摘要异常: %+v", got.Requests)
	}

	detail, ok, err := store.Get("request-1")
	if err != nil || !ok {
		t.Fatalf("Get(request-1) ok=%v err=%v", ok, err)
	}
	if detail.Connection == nil || len(detail.Connection.Phases) != 3 || len(detail.Connection.Requests) != 1 {
		t.Fatalf("Flow 详情未关联完整连接: %+v", detail.Connection)
	}
}

func TestStore_GetConnectionFallbackKeepsRequests(t *testing.T) {
	// Given 连接元数据缺失，但请求 Flow 与阶段仍存在
	store := newTestStore(t, "", newFixedClock(testBaseTime))
	connectionID := "connection-without-metadata"
	recordFlows(t, store,
		Flow{
			ID: "request-a", DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: "fallback.example",
			Method: "GET", Path: "/a", Status: 200, StartedAt: testBaseTime,
			ConnectionID: connectionID, Scope: ScopeRequest,
		},
		Flow{
			ID: "request-b", DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: "fallback.example",
			Method: "GET", Path: "/b", Status: 200, StartedAt: testBaseTime.Add(time.Millisecond),
			ConnectionID: connectionID, Scope: ScopeRequest,
		},
	)
	if !store.RecordPhase(Phase{
		ID: "phase-fallback", ConnectionID: connectionID, Scope: PhaseScopeConnection,
		Kind: PhaseAccept, Status: PhaseSuccess, Sequence: 1,
		StartedAt: testBaseTime, CompletedAt: testBaseTime.Add(time.Millisecond),
	}) {
		t.Fatal("RecordPhase 返回 false")
	}

	// When 读取其中一条请求的详情
	var got Flow
	waitFor(t, "等待连接缺失时的详情回退", func() bool {
		detail, ok, _ := store.Get("request-a")
		if ok && detail.Connection != nil && len(detail.Connection.Phases) == 1 &&
			len(detail.Connection.Requests) == 2 {
			got = detail
			return true
		}
		return false
	})

	// Then 回退连接保留请求摘要、计数与连接信息
	connection := got.Connection
	if connection.ID != connectionID || connection.Host != "fallback.example" ||
		connection.PhaseCount != 1 || connection.RequestCount != 2 {
		t.Fatalf("回退连接信息不完整: %+v", connection)
	}
	if connection.Requests[0].ID != "request-a" || connection.Requests[1].ID != "request-b" {
		t.Fatalf("回退请求摘要顺序异常: %+v", connection.Requests)
	}
}

func TestStore_PruneConnectionsUsesIndependentStageStartTimes(t *testing.T) {
	// Given 一个长连接的旧阶段、新阶段和仍然保留的请求
	clock := newFixedClock(testBaseTime)
	store := newTestStore(t, "", clock)
	connectionID := "connection-prune"
	if !store.RecordConnection(Connection{
		ID: connectionID, DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: "example.com",
		StartedAt: testBaseTime, Status: PhaseClosed,
	}) {
		t.Fatal("RecordConnection 返回 false")
	}
	oldPhase := Phase{
		ID: "phase-old", ConnectionID: connectionID, Scope: PhaseScopeConnection,
		Kind: PhaseAccept, Status: PhaseSuccess, Sequence: 1,
		StartedAt: testBaseTime, CompletedAt: testBaseTime,
	}
	newPhase := Phase{
		ID: "phase-new", ConnectionID: connectionID, Scope: PhaseScopeRequest,
		Kind: PhaseRequest, Status: PhaseSuccess, Sequence: 2,
		StartedAt: testBaseTime.Add(20 * time.Hour), CompletedAt: testBaseTime.Add(20 * time.Hour),
	}
	if !store.RecordPhase(oldPhase) || !store.RecordPhase(newPhase) {
		t.Fatal("RecordPhase 返回 false")
	}
	recordFlows(t, store, Flow{
		ID: "request-prune", DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: "example.com",
		Method: "GET", Path: "/keep", Status: 200, StartedAt: testBaseTime.Add(20 * time.Hour),
		ConnectionID: connectionID, Scope: ScopeRequest,
	})
	waitFor(t, "等待清理测试数据写入", func() bool {
		detail, ok, _ := store.Get("request-prune")
		return ok && detail.Connection != nil && len(detail.Connection.Phases) == 2
	})

	// When 旧阶段与连接元数据超出保留期，但新阶段与请求仍在期内
	clock.Advance(25 * time.Hour)
	if err := store.Prune(); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	// Then 只删除过期阶段，保留连接元数据与仍有效的阶段、请求
	detail, ok, err := store.Get("request-prune")
	if err != nil || !ok || detail.Connection == nil {
		t.Fatalf("保留请求详情失败: ok=%v err=%v", ok, err)
	}
	if detail.Connection.Status != PhaseClosed || len(detail.Connection.Phases) != 1 ||
		detail.Connection.Phases[0].ID != newPhase.ID {
		t.Fatalf("连接元数据或未过期阶段被误删: %+v", detail.Connection)
	}

	// When 后续请求与阶段也全部过期
	clock.Advance(30 * time.Hour)
	if err := store.Prune(); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	// Then 无引用的连接元数据与阶段一并清除
	if _, ok, err := store.Get("request-prune"); err != nil || ok {
		t.Fatalf("过期请求仍可读取: ok=%v err=%v", ok, err)
	}
	if got := storeBucketKeys(t, store, connectionsBucket); len(got) != 0 {
		t.Fatalf("过期连接元数据未清除: %v", got)
	}
	if got := storeBucketKeys(t, store, phasesBucket); len(got) != 0 {
		t.Fatalf("过期阶段未清除: %v", got)
	}
}

func TestStore_ClearRemovesConnectionsAndPhases(t *testing.T) {
	store := newTestStore(t, "", newFixedClock(testBaseTime))
	connectionID := "connection-clear"
	if !store.RecordConnection(Connection{
		ID: connectionID, DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: "example.com",
		StartedAt: testBaseTime,
	}) {
		t.Fatal("RecordConnection 返回 false")
	}
	if !store.RecordPhase(Phase{
		ID: "phase-clear", ConnectionID: connectionID, Scope: PhaseScopeConnection,
		Kind: PhaseAccept, Status: PhaseSuccess, Sequence: 1,
		StartedAt: testBaseTime, CompletedAt: testBaseTime,
	}) {
		t.Fatal("RecordPhase 返回 false")
	}
	recordFlows(t, store, Flow{
		ID: "request-clear", DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: "example.com",
		Method: "GET", Path: "/", Status: 200, StartedAt: testBaseTime,
		ConnectionID: connectionID, Scope: ScopeRequest,
	})
	waitFor(t, "等待清空测试数据写入", func() bool {
		detail, ok, _ := store.Get("request-clear")
		return ok && detail.Connection != nil && len(detail.Connection.Phases) == 1
	})

	if err := store.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, ok, err := store.Get("request-clear"); err != nil || ok {
		t.Fatalf("清空后仍能读取请求: ok=%v err=%v", ok, err)
	}
	for _, bucket := range []string{flowsBucket, connectionsBucket, phasesBucket} {
		if keys := storeBucketKeys(t, store, bucket); len(keys) != 0 {
			t.Fatalf("清空后 %s 桶仍有 %d 条记录", bucket, len(keys))
		}
	}
}

func TestStore_ConnectionDetailLimitsPhasesAndRequests(t *testing.T) {
	// Given 超过详情上限的阶段与同连接请求
	store := newTestStore(t, "", newFixedClock(testBaseTime))
	connectionID := "connection-bounds"
	if !store.RecordConnection(Connection{
		ID: connectionID, DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: "example.com",
		StartedAt: testBaseTime,
	}) {
		t.Fatal("RecordConnection 返回 false")
	}
	totalPhases := connectionDetailPhaseLimit + 2
	for index := 0; index < totalPhases; index++ {
		startedAt := testBaseTime.Add(time.Duration(index) * time.Millisecond)
		if !store.RecordPhase(Phase{
			ID: fmt.Sprintf("phase-%03d", index), ConnectionID: connectionID,
			Scope: PhaseScopeRequest, Kind: PhaseRequest, Status: PhaseSuccess,
			Sequence: uint64(index + 1), StartedAt: startedAt, CompletedAt: startedAt,
		}) {
			t.Fatalf("RecordPhase(%d) 返回 false", index)
		}
	}
	totalRequests := connectionDetailRequestLimit + 2
	for index := 0; index < totalRequests; index++ {
		startedAt := testBaseTime.Add(time.Duration(index) * time.Millisecond)
		recordFlows(t, store, Flow{
			ID: fmt.Sprintf("request-%03d", index), DeviceMAC: "AA:BB:CC:DD:EE:FF",
			Host: "example.com", Method: "GET", Path: fmt.Sprintf("/%d", index),
			Status: 200, StartedAt: startedAt, CompletedAt: startedAt,
			ConnectionID: connectionID, Scope: ScopeRequest,
		})
	}

	// When 读取连接详情
	var got Connection
	waitFor(t, "等待连接详情达到上限", func() bool {
		detail, ok, _ := store.Get("request-000")
		if !ok || detail.Connection == nil {
			return false
		}
		got = *detail.Connection
		return got.PhaseCount == totalPhases && got.RequestCount == totalRequests
	})

	// Then 仅保留最近的阶段与请求并标记截断
	if len(got.Phases) != connectionDetailPhaseLimit || got.Phases[0].Sequence != 3 ||
		got.Phases[len(got.Phases)-1].Sequence != uint64(totalPhases) {
		t.Fatalf("阶段保留范围异常: len=%d first=%d last=%d",
			len(got.Phases), got.Phases[0].Sequence, got.Phases[len(got.Phases)-1].Sequence)
	}
	if !got.PhasesTruncated || len(got.Requests) != connectionDetailRequestLimit ||
		got.Requests[0].ID != "request-002" ||
		got.Requests[len(got.Requests)-1].ID != fmt.Sprintf("request-%03d", totalRequests-1) {
		t.Fatalf("请求摘要保留范围异常: truncated=%v len=%d", got.RequestsTruncated, len(got.Requests))
	}
	if !got.RequestsTruncated {
		t.Fatal("请求摘要截断标记未设置")
	}
}

func TestStore_ConnectionDetailTruncatesSummaryText(t *testing.T) {
	// Given 元数据、阶段与请求摘要中的长文本
	store := newTestStore(t, "", newFixedClock(testBaseTime))
	connectionID := "connection-summary"
	longHost := strings.Repeat("h", summaryMaxHostBytes+32)
	longMethod := strings.Repeat("M", summaryMaxMethodBytes+16)
	longPath := strings.Repeat("p", summaryMaxPathBytes+32)
	longUpstream := strings.Repeat("u", summaryMaxUpstreamBytes+16)
	longFlowError := strings.Repeat("e", summaryMaxErrorBytes+32)
	longPhaseError := strings.Repeat("x", MaxErrorBytes+128)
	if !store.RecordConnection(Connection{
		ID: connectionID, DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: longHost,
		Error: longPhaseError, StartedAt: testBaseTime,
	}) {
		t.Fatal("RecordConnection 返回 false")
	}
	if !store.RecordPhase(Phase{
		ID: "phase-summary", ConnectionID: connectionID, Scope: PhaseScopeRequest,
		Kind: PhaseRequest, Status: PhaseSuccess, Sequence: 1,
		StartedAt: testBaseTime, CompletedAt: testBaseTime, Host: longHost,
		Method: longMethod, Path: longPath, Upstream: longUpstream, Error: longPhaseError,
	}) {
		t.Fatal("RecordPhase 返回 false")
	}
	recordFlows(t, store, Flow{
		ID: "request-summary", DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: longHost,
		Method: longMethod, Path: longPath, Upstream: longUpstream, Error: longFlowError,
		Status: 200, StartedAt: testBaseTime, CompletedAt: testBaseTime,
		ConnectionID: connectionID, Scope: ScopeRequest,
	})

	// When 读取详情
	var got Flow
	waitFor(t, "等待摘要截断测试数据", func() bool {
		detail, ok, _ := store.Get("request-summary")
		if ok && detail.Connection != nil && len(detail.Connection.Phases) == 1 &&
			len(detail.Connection.Requests) == 1 {
			got = detail
			return true
		}
		return false
	})
	connection := got.Connection
	if len(connection.Host) > summaryMaxHostBytes || len(connection.Error) > MaxErrorBytes {
		t.Fatalf("连接元数据未截断: host=%d error=%d", len(connection.Host), len(connection.Error))
	}
	phase := connection.Phases[0]
	if len(phase.Host) != summaryMaxHostBytes || len(phase.Method) != summaryMaxMethodBytes ||
		len(phase.Path) != summaryMaxPathBytes || len(phase.Upstream) != summaryMaxUpstreamBytes ||
		len(phase.Error) != MaxErrorBytes {
		t.Fatalf("阶段文本未按上限截断: %+v", phase)
	}
	request := connection.Requests[0]
	if len(request.Host) != summaryMaxHostBytes || len(request.Method) != summaryMaxMethodBytes ||
		len(request.Path) != summaryMaxPathBytes || len(request.Upstream) != summaryMaxUpstreamBytes ||
		len(request.Error) != summaryMaxErrorBytes {
		t.Fatalf("请求摘要文本未按上限截断: %+v", request)
	}
}

func TestStore_ConnectionDetailSerializedSizeKeepsRecentItems(t *testing.T) {
	// Given 未超过条数上限但序列化后超过详情预算的阶段与请求
	store := newTestStore(t, "", newFixedClock(testBaseTime))
	connectionID := "connection-byte-budget"
	hugeError := strings.Repeat("<", MaxErrorBytes)
	if !store.RecordConnection(Connection{
		ID: connectionID, DeviceMAC: "AA:BB:CC:DD:EE:FF", Host: "example.com",
		Error: hugeError, StartedAt: testBaseTime,
	}) {
		t.Fatal("RecordConnection 返回 false")
	}
	const total = 10
	for index := 0; index < total; index++ {
		startedAt := testBaseTime.Add(time.Duration(index) * time.Millisecond)
		if !store.RecordPhase(Phase{
			ID: fmt.Sprintf("phase-budget-%02d", index), ConnectionID: connectionID,
			Scope: PhaseScopeRequest, Kind: PhaseRequest, Status: PhaseSuccess,
			Sequence: uint64(index + 1), StartedAt: startedAt, CompletedAt: startedAt,
			Path: strings.Repeat("<", summaryMaxPathBytes), Error: hugeError,
		}) {
			t.Fatalf("RecordPhase(%d) 返回 false", index)
		}
	}
	for index := 0; index < total; index++ {
		startedAt := testBaseTime.Add(time.Duration(index) * time.Millisecond)
		recordFlows(t, store, Flow{
			ID: fmt.Sprintf("request-budget-%02d", index), DeviceMAC: "AA:BB:CC:DD:EE:FF",
			Host: strings.Repeat("<", summaryMaxHostBytes),
			Path: strings.Repeat("<", summaryMaxPathBytes), Error: hugeError,
			Status: 200, StartedAt: startedAt, CompletedAt: startedAt,
			ConnectionID: connectionID, Scope: ScopeRequest,
		})
	}

	// When 读取详情
	var got Flow
	waitFor(t, "等待连接详情序列化预算测试数据", func() bool {
		detail, ok, _ := store.Get("request-budget-00")
		if ok && detail.Connection != nil && detail.Connection.PhaseCount == total &&
			detail.Connection.RequestCount == total {
			got = detail
			return true
		}
		return false
	})

	// Then 连接上下文不超过序列化预算，计数保留总数并标记截断，保留最新阶段
	raw, err := json.Marshal(got.Connection)
	if err != nil {
		t.Fatalf("序列化连接详情: %v", err)
	}
	if len(raw) > connectionDetailMaxBytes {
		t.Fatalf("连接详情序列化大小 = %d, want <= %d", len(raw), connectionDetailMaxBytes)
	}
	connection := got.Connection
	if connection.PhaseCount != total || connection.RequestCount != total ||
		!connection.PhasesTruncated || !connection.RequestsTruncated {
		t.Fatalf("连接详情计数或截断标记异常: %+v", connection)
	}
	if len(connection.Phases) == 0 || connection.Phases[len(connection.Phases)-1].Sequence != total {
		t.Fatalf("连接详情应保留最新阶段: %+v", connection.Phases)
	}
}

func storeBucketKeys(t *testing.T, store *Store, bucketName string) [][]byte {
	t.Helper()
	var keys [][]byte
	err := store.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(bucketName))
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(key, _ []byte) error {
			keys = append(keys, append([]byte(nil), key...))
			return nil
		})
	})
	if err != nil {
		t.Fatalf("读取 %s 桶失败: %v", bucketName, err)
	}
	return keys
}
