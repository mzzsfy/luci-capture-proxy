package flow

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	testRetention    = 24 * time.Hour
	testQueueSize    = 128
	testWaitTimeout  = 3 * time.Second
	testWaitInterval = time.Millisecond
)

var testBaseTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type fixedClock struct {
	mu      sync.Mutex
	current time.Time
}

func newFixedClock(start time.Time) *fixedClock {
	return &fixedClock{current: start}
}

func (c *fixedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

func (c *fixedClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.current = c.current.Add(d)
}

func testFlow(id string, startedAt time.Time) Flow {
	return Flow{
		ID:            id,
		DeviceMAC:     "AA:BB:CC:DD:EE:FF",
		Protocol:      ProtocolHTTP1,
		HostSource:    HostSourceSNI,
		Host:          "example.com",
		Method:        "GET",
		Path:          "/",
		Status:        200,
		DurationMS:    5,
		RequestBytes:  10,
		ResponseBytes: 20,
		Upstream:      UpstreamDirect,
		RouteID:       "route-default",
		StartedAt:     startedAt,
		CompletedAt:   startedAt.Add(time.Second),
	}
}

func newTestStore(t *testing.T, path string, clock *fixedClock) *Store {
	t.Helper()
	store, err := Open(path, testRetention, testQueueSize, clock.Now)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return store
}

func recordFlows(t *testing.T, store *Store, flows ...Flow) {
	t.Helper()
	for _, f := range flows {
		if !store.Record(f) {
			t.Fatalf("Record(%q) 返回 false", f.ID)
		}
	}
}

func waitFor(t *testing.T, description string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(testWaitTimeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(testWaitInterval)
	}
	t.Fatalf("等待超时: %s", description)
}

func waitForCount(t *testing.T, store *Store, expected int) {
	t.Helper()
	waitFor(t, fmt.Sprintf("flows 数量达到 %d", expected), func() bool {
		got, err := store.List(Query{})
		return err == nil && len(got) == expected
	})
}

func TestStore_Record_PersistsAcrossReopen(t *testing.T) {
	// Given 一个文件持久化的 store 与一条完整 flow
	path := filepath.Join(t.TempDir(), "flows.db")
	clock := newFixedClock(sampleFlow().StartedAt)
	store, err := Open(path, testRetention, testQueueSize, clock.Now)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	want := sampleFlow()

	// When 记录后关闭并重新打开
	if !store.Record(want) {
		t.Fatal("Record 返回 false")
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if store.Record(want) {
		t.Error("Close 后 Record 应返回 false")
	}
	if _, err := store.List(Query{}); !errors.Is(err, ErrClosed) {
		t.Errorf("Close 后 List 错误 = %v, want ErrClosed", err)
	}

	reopened := newTestStore(t, path, clock)

	// Then 记录完整恢复且顺序正确
	got, err := reopened.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("List 数量 = %d, want 1", len(got))
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("恢复的 flow 不一致:\n got = %+v\nwant = %+v", got[0], want)
	}
}

func TestStore_Record_TruncatesLongErrorAtUTF8Boundary(t *testing.T) {
	store := newTestStore(t, filepath.Join(t.TempDir(), "flows.db"), newFixedClock(testBaseTime))
	input := testFlow("flow-error", testBaseTime)
	input.Error = strings.Repeat("错", MaxErrorBytes)

	if !store.Record(input) {
		t.Fatal("Record 返回 false")
	}
	waitForCount(t, store, 1)
	got, err := store.List(Query{})
	if err != nil || len(got) != 1 {
		t.Fatalf("List: len=%d err=%v", len(got), err)
	}
	if len(got[0].Error) > MaxErrorBytes || !utf8.ValidString(got[0].Error) {
		t.Fatalf("错误摘要长度=%d valid=%v，上限=%d", len(got[0].Error), utf8.ValidString(got[0].Error), MaxErrorBytes)
	}
	if !strings.HasPrefix(input.Error, got[0].Error) {
		t.Fatal("错误摘要不是原文本的前缀")
	}
}

func TestStore_ListSummaries_TruncatesLongDisplayText(t *testing.T) {
	store := newTestStore(t, filepath.Join(t.TempDir(), "flows.db"), newFixedClock(testBaseTime))
	input := testFlow("flow-summary-long", testBaseTime)
	input.Host = strings.Repeat("h", summaryMaxHostBytes+16)
	input.Method = strings.Repeat("M", summaryMaxMethodBytes+16)
	input.Path = strings.Repeat("错", summaryMaxPathBytes)
	input.Upstream = strings.Repeat("u", summaryMaxUpstreamBytes+16)
	input.Error = strings.Repeat("错", summaryMaxErrorBytes)

	if !store.Record(input) {
		t.Fatal("Record 返回 false")
	}
	waitForCount(t, store, 1)
	summaries, err := store.ListSummaries(Query{})
	if err != nil || len(summaries) != 1 {
		t.Fatalf("ListSummaries: len=%d err=%v", len(summaries), err)
	}
	summary := summaries[0]
	for name, value := range map[string]string{
		"host":     summary.Host,
		"method":   summary.Method,
		"path":     summary.Path,
		"upstream": summary.Upstream,
		"error":    summary.Error,
	} {
		if !utf8.ValidString(value) {
			t.Fatalf("%s 截断后不是合法 UTF-8", name)
		}
	}
	if len(summary.Host) > summaryMaxHostBytes ||
		len(summary.Method) > summaryMaxMethodBytes ||
		len(summary.Path) > summaryMaxPathBytes ||
		len(summary.Upstream) > summaryMaxUpstreamBytes ||
		len(summary.Error) > summaryMaxErrorBytes {
		t.Fatalf("摘要文本未按上限截断: host=%d method=%d path=%d upstream=%d error=%d",
			len(summary.Host), len(summary.Method), len(summary.Path),
			len(summary.Upstream), len(summary.Error))
	}
	detail, found, err := store.Get(input.ID)
	if err != nil || !found || detail.Path != input.Path || detail.Method != input.Method ||
		detail.Host != input.Host || detail.Upstream != input.Upstream {
		t.Fatalf("完整 flow 文本不应随摘要截断: found=%v err=%v path=%d method=%d", found, err, len(detail.Path), len(detail.Method))
	}
}

func TestStore_ListSummaries_MatchesBeforeTruncation(t *testing.T) {
	store := newTestStore(t, "", newFixedClock(testBaseTime))
	input := testFlow("long", testBaseTime)
	input.Host = strings.Repeat("h", summaryMaxHostBytes) + ".test"
	input.Upstream = strings.Repeat("u", summaryMaxUpstreamBytes) + "-a"
	input.Method = strings.Repeat("M", summaryMaxMethodBytes) + "X"
	input.Path = strings.Repeat("路", summaryMaxPathBytes) + "/Tail"
	recordFlows(t, store, input)
	waitForCount(t, store, 1)

	query := Query{Host: input.Host, Upstream: input.Upstream, Method: input.Method, Keyword: "tail"}
	got, err := store.ListSummaries(query)
	if err != nil || len(got) != 1 || got[0].ID != input.ID {
		t.Fatalf("完整字段匹配: got=%v err=%v", got, err)
	}
	if strings.Contains(got[0].Path, "Tail") || got[0].Method == input.Method {
		t.Fatal("命中完整字段后仍须截断摘要")
	}
	query.Host = got[0].Host
	if prefix, err := store.ListSummaries(query); err != nil || len(prefix) != 0 {
		t.Fatalf("不能按截断后的主机名匹配: got=%v err=%v", prefix, err)
	}
}

func TestStore_Record_AssignsMissingIdentityAndCopiesInput(t *testing.T) {
	// Given 一条待补全 ID 与时间、含可变切片和头部的 flow
	path := filepath.Join(t.TempDir(), "flows.db")
	clock := newFixedClock(testBaseTime)
	store := newTestStore(t, path, clock)
	body := []byte("request-body")
	headers := http.Header{"X-Test": {"original"}}
	input := testFlow("", time.Time{})
	input.CompletedAt = time.Time{}
	input.DeviceMAC = "AA:BB:CC:DD:EE:01"
	input.RequestHeaders = headers
	input.RequestBodySample = body
	expectedStarted := testBaseTime
	expectedCompleted := testBaseTime

	// When 记录后立即修改调用方持有的数据
	if !store.Record(input) {
		t.Fatal("Record 返回 false")
	}
	body[0] = 'X'
	headers["X-Test"][0] = "mutated"
	input.RequestBodySample = nil
	waitForCount(t, store, 1)
	got, err := store.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	// Then ID 自动生成，时间补全，采样与头部不受调用方修改影响
	first := got[0]
	if first.ID == "" {
		t.Error("ID 为空")
	}
	if !first.StartedAt.Equal(expectedStarted) {
		t.Errorf("StartedAt = %v, want %v", first.StartedAt, expectedStarted)
	}
	if !first.CompletedAt.Equal(expectedCompleted) {
		t.Errorf("CompletedAt = %v, want %v", first.CompletedAt, expectedCompleted)
	}
	if string(first.RequestBodySample) != "request-body" {
		t.Errorf("请求采样 = %q", first.RequestBodySample)
	}
	if value := first.RequestHeaders.Get("X-Test"); value != "original" {
		t.Errorf("请求头 X-Test = %q", value)
	}

	// Given 第二条显式 StartedAt、缺失 CompletedAt 的 flow
	explicit := testFlow("", testBaseTime.Add(-time.Minute))
	explicit.CompletedAt = time.Time{}
	explicit.DeviceMAC = "AA:BB:CC:DD:EE:02"

	// When 记录
	recordFlows(t, store, explicit)
	waitForCount(t, store, 2)
	got, err = store.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	// Then 保留 StartedAt、补全 CompletedAt 且 ID 不重复
	ids := make(map[string]struct{}, len(got))
	for _, f := range got {
		if f.ID == "" {
			t.Error("存在空 ID")
		}
		ids[f.ID] = struct{}{}
	}
	if len(ids) != 2 {
		t.Errorf("ID 数量 = %d, want 2", len(ids))
	}
	var second Flow
	for _, f := range got {
		if f.DeviceMAC == "AA:BB:CC:DD:EE:02" {
			second = f
		}
	}
	if second.ID == "" {
		t.Fatal("未找到第二条记录")
	}
	if !second.StartedAt.Equal(explicit.StartedAt) {
		t.Errorf("StartedAt = %v, want %v", second.StartedAt, explicit.StartedAt)
	}
	if !second.CompletedAt.Equal(testBaseTime) {
		t.Errorf("CompletedAt = %v, want %v", second.CompletedAt, testBaseTime)
	}
}

func TestStore_PrepareCopiesProtocolContent(t *testing.T) {
	// Given 一条带可变协议内容切片、属性与数据的 flow
	clock := newFixedClock(testBaseTime)
	store := &Store{now: clock.Now}
	input := testFlow("", testBaseTime)
	input.ProtocolContent = []ProtocolContent{{
		Plugin:     "protocol_sse",
		Direction:  ContentServerToClient,
		Kind:       "event",
		Text:       true,
		Attributes: map[string]string{"event": "message"},
		Data:       []byte("event-data"),
		DataBytes:  10,
	}}
	input.ProtocolContentTruncated = true

	// When 准备写入后修改调用方持有序内容
	prepared := store.prepare(input)
	data := input.ProtocolContent[0].Data
	data[0] = 'X'
	input.ProtocolContent[0].DataBytes = 1
	input.ProtocolContent[0].Attributes["event"] = "mutated"

	// Then 已准备写入的内容保持原值
	got := prepared.ProtocolContent[0]
	if !reflect.DeepEqual(got.Data, []byte("event-data")) {
		t.Errorf("协议内容数据被共享: %q", got.Data)
	}
	if got.Attributes["event"] != "message" {
		t.Errorf("协议内容属性被共享: %v", got.Attributes)
	}
	if got.DataBytes != 10 {
		t.Errorf("协议内容 DataBytes = %d, want 10", got.DataBytes)
	}
	if !prepared.ProtocolContentTruncated {
		t.Error("ProtocolContentTruncated 未保留")
	}
}

func TestStore_List_FiltersAndPaginatesNewestFirst(t *testing.T) {
	// Given 多设备、多域名、多上游、不同时间的记录
	path := filepath.Join(t.TempDir(), "flows.db")
	clock := newFixedClock(testBaseTime)
	store := newTestStore(t, path, clock)
	flows := []Flow{
		filterFlow("f1", 0, "AA:BB:CC:DD:EE:01", "example.com", UpstreamDirect),
		filterFlow("f2", 1, "aa:bb:cc:dd:ee:01", "api.example.com", "proxy-a"),
		filterFlow("f3", 2, "AA:BB:CC:DD:EE:02", "Example.com", "proxy-a"),
		filterFlow("f4", 3, "AA:BB:CC:DD:EE:01", "example.com", "proxy-a"),
		filterFlow("f5", 4, "AA:BB:CC:DD:EE:02", "other.net", UpstreamDirect),
		filterFlow("f6", 5, "AA:BB:CC:DD:EE:01", "example.com", UpstreamDirect),
	}
	recordFlows(t, store, flows...)
	waitForCount(t, store, len(flows))

	macOne := "AA:BB:CC:DD:EE:01"
	cases := []struct {
		name  string
		query Query
		want  []string
	}{
		{"全部最新优先", Query{}, []string{"f6", "f5", "f4", "f3", "f2", "f1"}},
		{"设备大小写不敏感", Query{DeviceMAC: "aa:bb:cc:dd:ee:01"}, []string{"f6", "f4", "f2", "f1"}},
		{"域名大小写不敏感且精确匹配", Query{Host: "EXAMPLE.COM"}, []string{"f6", "f4", "f3", "f1"}},
		{"子域名只在精确匹配时命中", Query{Host: "api.example.com"}, []string{"f2"}},
		{"上游代理过滤", Query{Upstream: "proxy-a"}, []string{"f4", "f3", "f2"}},
		{"直连上游过滤", Query{Upstream: UpstreamDirect}, []string{"f6", "f5", "f1"}},
		{"起始时间包含边界", Query{Since: testBaseTime.Add(2 * time.Minute)}, []string{"f6", "f5", "f4", "f3"}},
		{"结束时间不包含边界", Query{Until: testBaseTime.Add(4 * time.Minute)}, []string{"f4", "f3", "f2", "f1"}},
		{"时间区间", Query{Since: testBaseTime.Add(time.Minute), Until: testBaseTime.Add(4 * time.Minute)}, []string{"f4", "f3", "f2"}},
		{"限长", Query{Limit: 2}, []string{"f6", "f5"}},
		{"分页偏移", Query{Limit: 2, Offset: 1}, []string{"f5", "f4"}},
		{"零限长返回全部", Query{Limit: 0}, []string{"f6", "f5", "f4", "f3", "f2", "f1"}},
		{"偏移超过总数", Query{Offset: 10}, []string{}},
		{"组合过滤", Query{DeviceMAC: macOne, Host: "example.com", Upstream: UpstreamDirect}, []string{"f6", "f1"}},
		{"无匹配", Query{Host: "missing.example"}, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.List(tc.query)
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			ids := make([]string, 0, len(got))
			for _, f := range got {
				ids = append(ids, f.ID)
			}
			if !reflect.DeepEqual(ids, tc.want) {
				t.Errorf("IDs = %v, want %v", ids, tc.want)
			}
		})
	}
}

func filterFlow(id string, minuteOffset int, mac, host, upstream string) Flow {
	f := testFlow(id, testBaseTime.Add(time.Duration(minuteOffset)*time.Minute))
	f.DeviceMAC = mac
	f.Host = host
	f.Upstream = upstream
	return f
}

func TestStore_List_FiltersBothViewsBeforePaging(t *testing.T) {
	// Given 同一页混有正常、无响应、响应后出错和非标准状态码的记录。
	store := newTestStore(t, "", newFixedClock(testBaseTime))
	flows := []Flow{
		{ID: "other", Method: "GETTING", Protocol: ProtocolH2, Status: 600, Path: "/orders"},
		{ID: "client", Method: "get", Protocol: ProtocolH2, Status: 400, Host: "Orders.example.com"},
		{ID: "redirect", Method: "POST", Protocol: ProtocolHTTP1, Status: 399, Path: "/orders"},
		{ID: "server", Method: "GET", Protocol: ProtocolH2, Status: 599, Path: "/api/OrDers?x=[v]"},
		{ID: "partial", Method: "GET", Protocol: ProtocolH2, Status: 206, Path: "/orders", Error: "reset"},
		{ID: "transport", Method: "POST", Protocol: ProtocolHTTP1, Error: "timeout"},
		{ID: "info", Method: "GET", Protocol: ProtocolWebSocket, Status: 100,
			RequestHeaders: http.Header{"X-Test": {"orders"}}, ResponseBodySample: []byte("orders")},
	}
	for i := range flows {
		flows[i].StartedAt = testBaseTime.Add(-time.Duration(i) * time.Minute)
	}
	recordFlows(t, store, flows...)
	waitForCount(t, store, len(flows))

	cases := []struct {
		name  string
		query Query
		want  []string
	}{
		{"方法精确匹配", Query{Method: " GeT "}, []string{"client", "server", "partial", "info"}},
		{"协议", Query{Protocol: " WeBsOcKeT "}, []string{"info"}},
		{"状态码下界", Query{Status: "100"}, []string{"info"}},
		{"状态码上界", Query{Status: " 599 "}, []string{"server"}},
		{"同类不同状态码不命中", Query{Status: "200"}, []string{}},
		{"状态类别", Query{Status: " 2xX "}, []string{"partial"}},
		{"仅记录错误", Query{Status: " ERROR "}, []string{"partial", "transport"}},
		{"错误或失败状态", Query{Status: "Failed"}, []string{"client", "server", "partial", "transport"}},
		{"仅主机与路径", Query{Keyword: " ORDerS "}, []string{"other", "client", "redirect", "server", "partial"}},
		{"字面子串", Query{Keyword: "?x=[V]"}, []string{"server"}},
		{"不搜索错误文本", Query{Keyword: "timeout"}, []string{}},
		{"组合后分页", Query{Method: "get", Protocol: " H2 ", Status: "failed", Keyword: "orders", Offset: 1, Limit: 1}, []string{"server"}},
		{"空白不限制", Query{Method: " ", Protocol: " ", Status: " ", Keyword: " ", Limit: 1}, []string{"other"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// When 两种视图使用相同查询。
			full, err := store.List(tc.query)
			if err != nil {
				t.Fatal(err)
			}
			summaries, err := store.ListSummaries(tc.query)
			if err != nil {
				t.Fatal(err)
			}
			// Then 都只返回符合条件的同一页，且保持时间倒序。
			ids := make([]string, len(summaries))
			for i, summary := range summaries {
				ids[i] = summary.ID
			}
			if got := flowIDs(full); !reflect.DeepEqual(got, tc.want) || !reflect.DeepEqual(ids, tc.want) {
				t.Errorf("List=%v ListSummaries=%v want=%v", got, ids, tc.want)
			}
		})
	}
}

func TestStore_Prune_RemovesOnlyOutsideRetention(t *testing.T) {
	// Given 保留期边界内外的记录
	const retention = time.Hour
	path := filepath.Join(t.TempDir(), "flows.db")
	clock := newFixedClock(testBaseTime)
	store, err := Open(path, retention, testQueueSize, clock.Now)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	old := testFlow("old", testBaseTime.Add(-retention-time.Second))
	edge := testFlow("edge", testBaseTime.Add(-retention))
	fresh := testFlow("fresh", testBaseTime.Add(-retention/2))
	recordFlows(t, store, old, edge, fresh)
	waitForCount(t, store, 3)

	// When 首次清理
	if err := store.Prune(); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	// Then 仅边界外记录被删除
	got, err := store.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if ids := flowIDs(got); !reflect.DeepEqual(ids, []string{"fresh", "edge"}) {
		t.Errorf("清理后 IDs = %v, want [fresh edge]", ids)
	}

	// When 时钟推进到 edge 过期、fresh 恰在边界
	clock.Advance(retention / 2)
	if err := store.Prune(); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	got, err = store.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if ids := flowIDs(got); !reflect.DeepEqual(ids, []string{"fresh"}) {
		t.Errorf("推进时钟后 IDs = %v, want [fresh]", ids)
	}

	// When 再推进后重启
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	clock.Advance(time.Second)
	reopened, err := Open(path, retention, testQueueSize, clock.Now)
	if err != nil {
		t.Fatalf("重新 Open: %v", err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	// Then 启动清理移除全部过期记录
	got, err = reopened.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("重启后仍有 %d 条过期记录", len(got))
	}
}

func flowIDs(flows []Flow) []string {
	ids := make([]string, 0, len(flows))
	for _, f := range flows {
		ids = append(ids, f.ID)
	}
	return ids
}

func TestStore_Clear_RemovesPersistedFlowsAndIsRepeatable(t *testing.T) {
	// Given 已持久化的多条记录
	path := filepath.Join(t.TempDir(), "flows.db")
	clock := newFixedClock(testBaseTime)
	store := newTestStore(t, path, clock)
	for i := range 3 {
		recordFlows(t, store, testFlow(fmt.Sprintf("f%d", i), testBaseTime.Add(time.Duration(i)*time.Second)))
	}
	waitForCount(t, store, 3)

	// When 清空两次
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("重复 Clear: %v", err)
	}

	// Then 查询为空且重启后仍为空
	got, err := store.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("Clear 后仍有 %d 条记录", len(got))
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened := newTestStore(t, path, clock)
	got, err = reopened.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("重启后仍有 %d 条记录", len(got))
	}
}

func TestStore_ConcurrentRecordAndList_AllAcceptedPersisted(t *testing.T) {
	// Given 并发写入与查询
	const (
		recorders      = 4
		perRecorder    = 50
		listers        = 3
		total          = recorders * perRecorder
		queueCapacity  = total * 2
		listLimit      = 10
		recorderIDPart = "flow"
	)
	path := filepath.Join(t.TempDir(), "flows.db")
	clock := newFixedClock(testBaseTime)
	store, err := Open(path, testRetention, queueCapacity, clock.Now)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	var recordWG sync.WaitGroup
	for recorder := range recorders {
		recordWG.Add(1)
		go func() {
			defer recordWG.Done()
			for i := range perRecorder {
				id := fmt.Sprintf("%s-%d-%d", recorderIDPart, recorder, i)
				startedAt := testBaseTime.Add(time.Duration(recorder*perRecorder+i) * time.Millisecond)
				if !store.Record(testFlow(id, startedAt)) {
					t.Errorf("Record(%s) 返回 false", id)
				}
			}
		}()
	}

	stopListers := make(chan struct{})
	var listWG sync.WaitGroup
	for range listers {
		listWG.Add(1)
		go func() {
			defer listWG.Done()
			for {
				select {
				case <-stopListers:
					return
				default:
				}
				if _, err := store.List(Query{Limit: listLimit}); err != nil {
					t.Errorf("并发 List: %v", err)
					return
				}
			}
		}()
	}

	// When 写入完成并停止查询后关闭
	recordWG.Wait()
	close(stopListers)
	listWG.Wait()
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Then 重启后所有已接受记录均存在且 ID 唯一
	reopened := newTestStore(t, path, clock)
	got, err := reopened.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != total {
		t.Fatalf("记录数量 = %d, want %d", len(got), total)
	}
	unique := make(map[string]struct{}, total)
	for _, f := range got {
		unique[f.ID] = struct{}{}
	}
	if len(unique) != total {
		t.Errorf("唯一 ID 数量 = %d, want %d", len(unique), total)
	}
}

func TestStore_Close_DrainsQueueIsIdempotentAndRejectsAfterClose(t *testing.T) {
	// Given 多条刚入队、尚未落盘的记录
	const closeCallers = 3
	path := filepath.Join(t.TempDir(), "flows.db")
	clock := newFixedClock(testBaseTime)
	store, err := Open(path, testRetention, testQueueSize, clock.Now)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	const total = 100
	for i := range total {
		recordFlows(t, store, testFlow(fmt.Sprintf("f%d", i), testBaseTime.Add(time.Duration(i)*time.Millisecond)))
	}

	// When 并发 Close
	errs := make([]error, closeCallers)
	var wg sync.WaitGroup
	for i := range closeCallers {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			errs[index] = store.Close()
		}(i)
	}
	wg.Wait()

	// Then 所有调用成功、队列排空、后续操作被拒绝
	for i, err := range errs {
		if err != nil {
			t.Errorf("Close 调用 %d 返回 %v", i, err)
		}
	}
	if store.Record(testFlow("after-close", testBaseTime)) {
		t.Error("Close 后 Record 应返回 false")
	}
	if _, err := store.List(Query{}); !errors.Is(err, ErrClosed) {
		t.Errorf("Close 后 List 错误 = %v, want ErrClosed", err)
	}
	if err := store.Close(); err != nil {
		t.Errorf("重复 Close: %v", err)
	}
	reopened := newTestStore(t, path, clock)
	got, err := reopened.List(Query{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != total {
		t.Errorf("排空后记录数量 = %d, want %d", len(got), total)
	}
}

func TestOpen_RejectsInvalidOptionsAndCreatesParentDirectory(t *testing.T) {
	cases := []struct {
		name      string
		retention time.Duration
		queueSize int
		want      error
	}{
		{"零保留期", 0, testQueueSize, ErrInvalidRetention},
		{"负保留期", -time.Hour, testQueueSize, ErrInvalidRetention},
		{"零队列", testRetention, 0, ErrInvalidQueueSize},
		{"负队列", testRetention, -1, ErrInvalidQueueSize},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, err := Open(filepath.Join(t.TempDir(), "flows.db"), tc.retention, tc.queueSize, time.Now)
			if !errors.Is(err, tc.want) {
				t.Errorf("Open 错误 = %v, want %v", err, tc.want)
			}
			if store != nil {
				t.Errorf("Open 返回非 nil store")
			}
		})
	}

	t.Run("创建父目录且允许 nil 时钟", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "nested", "dir", "flows.db")
		store, err := Open(path, testRetention, 1, nil)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !store.Record(testFlow("f", time.Time{})) {
			t.Fatal("Record 返回 false")
		}
		if err := store.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Errorf("数据库文件不存在: %v", err)
		}
	})
}
