package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

const (
	flowAPISampleBytes      = 64 << 10
	flowAPIHeaderValueBytes = 1 << 10
	// 大样本 flow 在 race 或慢速容器中入库需要更长的等待窗口。
	flowAPIWaitTimeout  = 30 * time.Second
	flowAPIWaitInterval = 10 * time.Millisecond
	ubusMessageLimit    = 1 << 20
)

var flowAPISummaryKeys = []string{
	"id", "device_mac", "protocol", "host_source", "host", "method", "path",
	"status", "duration_ms", "request_bytes", "response_bytes", "upstream",
	"started_at", "completed_at", "error",
}

type flowAPIListResult struct {
	Flows []json.RawMessage `json:"flows"`
}

type flowAPIGetResult struct {
	Flow flow.Flow `json:"flow"`
}

type flowAPIContentResult struct {
	ProtocolContent          []flow.ProtocolContent `json:"protocol_content"`
	ProtocolContentTruncated bool                   `json:"protocol_content_truncated"`
}

func flowAPITestFlow(id string, startedAt time.Time) flow.Flow {
	return flow.Flow{
		ID:            id,
		DeviceMAC:     "AA:BB:CC:DD:EE:01",
		Protocol:      flow.ProtocolHTTP1,
		HostSource:    flow.HostSourceHost,
		Host:          "example.com",
		Method:        http.MethodGet,
		Path:          "/",
		Status:        http.StatusOK,
		DurationMS:    5,
		RequestBytes:  10,
		ResponseBytes: 20,
		Upstream:      flow.UpstreamDirect,
		StartedAt:     startedAt,
		CompletedAt:   startedAt.Add(time.Second),
	}
}

func flowAPIRecord(t *testing.T, store *flow.Store, f flow.Flow) {
	t.Helper()
	if !store.Record(f) {
		t.Fatalf("记录 flow %q 失败", f.ID)
	}
}

func flowAPIWaitCount(t *testing.T, env *testEnv, want int) *flow.Store {
	t.Helper()
	store := env.m.flowStore()
	if store == nil {
		t.Fatal("flow 存储未就绪")
	}
	deadline := time.Now().Add(flowAPIWaitTimeout)
	for time.Now().Before(deadline) {
		summaries, err := store.ListSummaries(flow.Query{})
		if err == nil && len(summaries) >= want {
			return store
		}
		time.Sleep(flowAPIWaitInterval)
	}
	t.Fatalf("等待 %d 条 flow 入库超时", want)
	return nil
}

func flowAPIAssertSummaryFields(t *testing.T, raw json.RawMessage) map[string]json.RawMessage {
	t.Helper()
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("解析列表元素失败: %v", err)
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	want := append([]string(nil), flowAPISummaryKeys...)
	sort.Strings(want)
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("列表元素字段 = %v, want %v", keys, want)
	}
	return fields
}

func flowAPIFlowIDs(t *testing.T, rawItems []json.RawMessage) []string {
	t.Helper()
	ids := make([]string, 0, len(rawItems))
	for _, raw := range rawItems {
		var item flow.Summary
		if err := json.Unmarshal(raw, &item); err != nil {
			t.Fatalf("解析列表元素失败: %v", err)
		}
		ids = append(ids, item.ID)
	}
	return ids
}

func TestManager_ListFlows_ReturnsSummaryAndKeepsFilterPaging(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	store := env.m.flowStore()
	if store == nil {
		t.Fatal("flow 存储未就绪")
	}
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	specs := []struct {
		mac, host, upstream string
	}{
		{"AA:BB:CC:DD:EE:01", "example.com", flow.UpstreamDirect},
		{"AA:BB:CC:DD:EE:01", "example.com", "proxy-a"},
		{"AA:BB:CC:DD:EE:02", "example.com", flow.UpstreamDirect},
		{"AA:BB:CC:DD:EE:01", "api.example.com", flow.UpstreamDirect},
		{"AA:BB:CC:DD:EE:02", "other.net", "proxy-a"},
		{"AA:BB:CC:DD:EE:01", "example.com", flow.UpstreamDirect},
	}
	for i, spec := range specs {
		f := flowAPITestFlow(fmt.Sprintf("flow-%d", i), base.Add(-time.Duration(i)*time.Minute))
		f.DeviceMAC = spec.mac
		f.Host = spec.host
		f.Upstream = spec.upstream
		if i == 0 {
			f.Status = http.StatusCreated
			f.Error = "upstream reset"
			f.RequestHeaders = http.Header{"X-Request": {strings.Repeat("h", flowAPIHeaderValueBytes)}}
			f.ResponseHeaders = http.Header{"X-Response": {strings.Repeat("h", flowAPIHeaderValueBytes)}}
			f.RequestBodySample = bytes.Repeat([]byte("r"), flowAPISampleBytes)
			f.ResponseBodySample = bytes.Repeat([]byte("s"), flowAPISampleBytes)
		}
		flowAPIRecord(t, store, f)
	}
	flowAPIWaitCount(t, env, len(specs))

	raw, rpcErr, code := callRPC[json.RawMessage](t, env.rpc, "list_flows", flow.Query{Limit: 3})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("list_flows code=%d err=%+v", code, rpcErr)
	}
	if len(raw) >= ubusMessageLimit {
		t.Fatalf("列表响应大小 = %d, want < %d", len(raw), ubusMessageLimit)
	}
	var page flowAPIListResult
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("解析列表响应: %v", err)
	}
	if ids := flowAPIFlowIDs(t, page.Flows); !reflect.DeepEqual(ids, []string{"flow-0", "flow-1", "flow-2"}) {
		t.Fatalf("最新优先分页 IDs = %v", ids)
	}
	firstFields := flowAPIAssertSummaryFields(t, page.Flows[0])

	raw, rpcErr, code = callRPC[json.RawMessage](t, env.rpc, "list_flows", flow.Query{Limit: 2, Offset: 2})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("list_flows 分页 code=%d err=%+v", code, rpcErr)
	}
	page = flowAPIListResult{}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("解析列表响应: %v", err)
	}
	if ids := flowAPIFlowIDs(t, page.Flows); !reflect.DeepEqual(ids, []string{"flow-2", "flow-3"}) {
		t.Fatalf("偏移分页 IDs = %v", ids)
	}

	raw, rpcErr, code = callRPC[json.RawMessage](t, env.rpc, "list_flows", flow.Query{
		DeviceMAC: "aa:bb:cc:dd:ee:01",
		Host:      "EXAMPLE.COM",
		Upstream:  flow.UpstreamDirect,
	})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("list_flows 过滤 code=%d err=%+v", code, rpcErr)
	}
	page = flowAPIListResult{}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("解析列表响应: %v", err)
	}
	if ids := flowAPIFlowIDs(t, page.Flows); !reflect.DeepEqual(ids, []string{"flow-0", "flow-5"}) {
		t.Fatalf("过滤 IDs = %v", ids)
	}

	var first flow.Summary
	if err := json.Unmarshal(page.Flows[0], &first); err != nil {
		t.Fatalf("解析列表元素: %v", err)
	}
	if first.ID != "flow-0" || first.Status != http.StatusCreated || first.Error != "upstream reset" ||
		first.StartedAt.IsZero() || first.CompletedAt.IsZero() {
		t.Fatalf("列表轻量字段不完整: %+v", first)
	}
	for _, key := range []string{"request_headers", "response_headers", "request_body_sample", "response_body_sample", "route_id"} {
		if _, ok := firstFields[key]; ok {
			t.Fatalf("列表元素不应包含字段 %q", key)
		}
	}

	_, rpcErr, code = callRPC[flowAPIListResult](t, env.rpc, "list_flows", flow.Query{Limit: maxFlowListLimit + 1})
	if rpcErr == nil || rpcErr.Code != CodeBadRequest || code != http.StatusBadRequest {
		t.Fatalf("list_flows 超限 code=%d err=%+v", code, rpcErr)
	}
}

func TestManager_ListFlows_QueryFilters(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	store := env.m.flowStore()
	base := time.Now().Add(-time.Minute).UTC()
	specs := []struct {
		id, host, method, path string
		protocol               flow.Protocol
		status                 int
	}{
		{"other-host", "api.example.com", "GET", "/Orders?id=1", flow.ProtocolH2, 404},
		{"first", "example.com", "GET", "/Orders?id=1", flow.ProtocolH2, 401},
		{"other-method", "example.com", "POST", "/Orders?id=1", flow.ProtocolH2, 404},
		{"other-path", "example.com", "GET", "/", flow.ProtocolH2, 404},
		{"other-protocol", "example.com", "GET", "/Orders?id=1", flow.ProtocolHTTP1, 404},
		{"other-status", "example.com", "GET", "/Orders?id=1", flow.ProtocolH2, 200},
		{"second", "example.com", "GET", "/Orders?id=1", flow.ProtocolH2, 403},
		{"third", "example.com", "GET", "/Orders?id=1", flow.ProtocolH2, 404},
	}
	for i, spec := range specs {
		f := flowAPITestFlow(spec.id, base.Add(-time.Duration(i)*time.Second))
		f.Host, f.Method, f.Path = spec.host, spec.method, spec.path
		f.Protocol, f.Status = spec.protocol, spec.status
		flowAPIRecord(t, store, f)
	}
	flowAPIWaitCount(t, env, len(specs))

	// 组合过滤必须先于偏移和限长，且响应仍只包含摘要。
	page, rpcErr, code := callRPC[flowAPIListResult](t, env.rpc, "list_flows", map[string]any{
		"host": "EXAMPLE.COM", "method": " gEt ", "protocol": " H2 ", "status": " 4XX ",
		"keyword": " orders? ", "offset": 1, "limit": 1,
	})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("list_flows code=%d err=%+v", code, rpcErr)
	}
	if ids := flowAPIFlowIDs(t, page.Flows); !reflect.DeepEqual(ids, []string{"second"}) {
		t.Fatalf("组合过滤分页 IDs = %v", ids)
	}
	flowAPIAssertSummaryFields(t, page.Flows[0])
}

func TestManager_ListFlows_RejectsInvalidFilters(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	for key, values := range map[string][]string{
		"protocol": {" h3 ", "http/1.1", "ws"},
		"status":   {"099", "600", "0xx", "6xx", "20x", "2x", "2xx0", "0200", "+200", "failure"},
	} {
		for _, value := range values {
			t.Run(key+"="+value, func(t *testing.T) {
				_, rpcErr, code := callRPC[flowAPIListResult](t, env.rpc, "list_flows", map[string]string{key: value})
				if rpcErr == nil || rpcErr.Code != CodeBadRequest || code != http.StatusBadRequest {
					t.Fatalf("list_flows code=%d err=%+v", code, rpcErr)
				}
			})
		}
	}
}

// FLOW-08：比较整个结果对象，避免统计响应意外携带会话明细。
func assertFlowStats(t *testing.T, env *testEnv, params any, wantJSON string) {
	t.Helper()
	var want map[string]any
	if err := json.Unmarshal([]byte(wantJSON), &want); err != nil {
		t.Fatal(err)
	}
	got, rpcErr, code := callRPC[map[string]any](t, env.rpc, "flow_stats", params)
	if rpcErr != nil || code != http.StatusOK || !reflect.DeepEqual(got, want) {
		t.Fatalf("flow_stats code=%d err=%+v got=%v want=%v", code, rpcErr, got, want)
	}
}

func TestManager_FlowStats_FiltersBeforeTruncationAcrossPages(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	store := env.m.flowStore()
	since := time.Now().UTC().Add(-time.Hour)
	until := since.Add(time.Duration(maxFlowListLimit+1) * time.Second)
	base := flowAPITestFlow("oldest", since)
	base.Path = "/" + strings.Repeat("x", 1024) + "/Orders"
	for i := 1; i <= maxFlowListLimit; i++ {
		f := base
		f.ID = fmt.Sprintf("newer-%d", i)
		f.StartedAt = since.Add(time.Duration(i) * time.Second)
		flowAPIRecord(t, store, f)
	}
	oldest := base
	oldest.Status, oldest.Error, oldest.DurationMS = 599, "reset", 100
	flowAPIRecord(t, store, oldest)

	// 每条干扰记录只违反一项条件。
	excluded := []func(*flow.Flow){
		func(f *flow.Flow) { f.StartedAt = since.Add(-time.Nanosecond) },
		func(f *flow.Flow) { f.StartedAt = until },
		func(f *flow.Flow) { f.DeviceMAC = "AA:BB:CC:DD:EE:02" },
		func(f *flow.Flow) { f.Host = "other.example" },
		func(f *flow.Flow) { f.Upstream = "proxy" },
		func(f *flow.Flow) { f.Method = "POST" },
		func(f *flow.Flow) { f.Protocol = flow.ProtocolH2 },
		func(f *flow.Flow) { f.Path = "/" },
	}
	for i, change := range excluded {
		f := base
		f.ID = fmt.Sprintf("excluded-%d", i)
		change(&f)
		flowAPIRecord(t, store, f)
	}
	flowAPIWaitCount(t, env, maxFlowListLimit+1+len(excluded))

	assertFlowStats(t, env, map[string]any{
		"device_mac": "aa-bb-cc-dd-ee-01", "host": " EXAMPLE.COM. ", "upstream": "direct",
		"method": " get ", "protocol": " HTTP1 ", "keyword": " orders ", "since": since, "until": until,
		"offset": 0, "limit": 0,
	}, `{"count":101,"failed":1,"request_bytes":1010,"response_bytes":2020,
		"mean_ms":5.9,"max_ms":100,"statuses":{"2xx":100,"5xx":1}}`)
}

func TestManager_FlowStats_StatusAndDuration(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	store := env.m.flowStore()
	flows := []flow.Flow{
		{Status: 0, DurationMS: -1, Error: "timeout"}, {Status: 0, DurationMS: -1},
		{Status: 99, DurationMS: -1}, {Status: 100, DurationMS: -1},
		{Status: 200, DurationMS: 0, Error: "reset"}, {Status: 399, DurationMS: 1},
		{Status: 400, DurationMS: 2}, {Status: 599, DurationMS: 2, Error: "reset"},
		{Status: 600, DurationMS: -1},
	}
	for _, f := range flows {
		flowAPIRecord(t, store, f)
	}
	flowAPIWaitCount(t, env, len(flows))
	for _, tc := range []struct{ name, status, want string }{
		{"全量分类与四舍五入", "", `{"count":9,"failed":4,"request_bytes":0,"response_bytes":0,"mean_ms":1.3,"max_ms":2,
			"statuses":{"none":2,"other":2,"1xx":1,"2xx":1,"3xx":1,"4xx":1,"5xx":1}}`},
		{"失败不重复", " Failed ", `{"count":4,"failed":4,"request_bytes":0,"response_bytes":0,"mean_ms":1.3,"max_ms":2,
			"statuses":{"none":1,"2xx":1,"4xx":1,"5xx":1}}`},
		{"零耗时有效", "200", `{"count":1,"failed":1,"request_bytes":0,"response_bytes":0,"mean_ms":0,"max_ms":0,"statuses":{"2xx":1}}`},
		{"无有效耗时", "1xx", `{"count":1,"failed":0,"request_bytes":0,"response_bytes":0,"mean_ms":null,"max_ms":null,"statuses":{"1xx":1}}`},
		{"无匹配", "404", `{"count":0,"failed":0,"request_bytes":0,"response_bytes":0,"mean_ms":null,"max_ms":null,"statuses":{}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertFlowStats(t, env, flow.Query{Status: tc.status}, tc.want)
		})
	}
}

func TestManager_FlowStats_RejectsInvalidQuery(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	for _, params := range []string{
		`{"offset":1}`, `{"offset":-1}`, `{"limit":1}`, `{"limit":-1}`,
		`{"device_mac":"invalid"}`, `{"host":"*.example"}`, `{"protocol":"h3"}`, `{"status":"6xx"}`,
		`{"since":"invalid"}`, `{"since":"2026-01-02T00:00:00Z","until":"2026-01-01T00:00:00Z"}`,
		`{"unexpected":true}`,
	} {
		t.Run(params, func(t *testing.T) {
			_, rpcErr, code := callRPC[struct{}](t, env.rpc, "flow_stats", json.RawMessage(params))
			if rpcErr == nil || rpcErr.Code != CodeBadRequest || code != http.StatusBadRequest {
				t.Fatalf("flow_stats code=%d err=%+v", code, rpcErr)
			}
		})
	}
}

func TestManager_FlowStats_Canceled(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := env.m.dispatchRPC(ctx, rpcRequest{Method: "flow_stats"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("flow_stats err=%v, want context.Canceled", err)
	}
}

func TestManager_UpstreamKind_PreservesNamesAndLegacyRecords(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	store := env.m.flowStore()
	for i, kind := range []string{"proxy", "direct", ""} {
		f := flowAPITestFlow(fmt.Sprint(i), time.Now().UTC().Add(time.Duration(i)*time.Second))
		if kind != "" {
			if err := json.Unmarshal([]byte(`{"upstream_kind":"`+kind+`"}`), &f); err != nil {
				t.Fatal(err)
			}
		}
		flowAPIRecord(t, store, f)
	}
	flowAPIWaitCount(t, env, 3)
	list, rpcErr, _ := callRPC[flowAPIListResult](t, env.rpc, "list_flows", flow.Query{Upstream: "direct"})
	if rpcErr != nil || len(list.Flows) != 3 {
		t.Fatalf("按原始上游名查询: %v, err=%v", list, rpcErr)
	}
	for i, want := range []string{"", "direct", "proxy"} {
		var row struct {
			ID, Upstream string
			Kind         string `json:"upstream_kind"`
		}
		if err := json.Unmarshal(list.Flows[i], &row); err != nil || row.Kind != want || row.Upstream != "direct" {
			t.Fatalf("摘要=%s, want kind=%q, err=%v", list.Flows[i], want, err)
		}
		get, rpcErr, _ := callRPC[struct{ Flow map[string]any }](t, env.rpc, "get_flow", map[string]string{"id": row.ID})
		kind, _ := get.Flow["upstream_kind"].(string)
		if rpcErr != nil || kind != want || get.Flow["upstream"] != row.Upstream {
			t.Fatalf("详情上游不一致: %v, err=%v", get.Flow, rpcErr)
		}
		for _, key := range []string{"request_headers", "response_headers", "request_body_sample", "response_body_sample"} {
			if value, exists := get.Flow[key]; !exists || value != nil {
				t.Fatalf("%s 应显式为 null，实际为 %v", key, value)
			}
		}
	}
}

func TestManager_GetFlow_ReturnsFullFlowAndErrors(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	store := env.m.flowStore()
	if store == nil {
		t.Fatal("flow 存储未就绪")
	}
	started := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	want := flowAPITestFlow("flow-full-1", started)
	want.Status = http.StatusCreated
	want.Error = "upstream reset"
	want.RouteID = "route-1"
	want.RequestHeaders = http.Header{"X-Request": {"one", "two"}}
	want.ResponseHeaders = http.Header{"Content-Type": {"application/json"}}
	want.RequestBodySample = bytes.Repeat([]byte("r"), flowAPISampleBytes)
	want.ResponseBodySample = bytes.Repeat([]byte("s"), flowAPISampleBytes)
	want.ProtocolContent = []flow.ProtocolContent{{
		Plugin:     "protocol_sse",
		Direction:  flow.ContentServerToClient,
		Kind:       "event",
		Text:       true,
		Attributes: map[string]string{"event": "message", "id": "7"},
		Data:       []byte("hello"),
		DataBytes:  5,
	}}
	want.ProtocolContentTruncated = true
	flowAPIRecord(t, store, want)
	flowAPIWaitCount(t, env, 1)

	result, rpcErr, code := callRPC[flowAPIGetResult](t, env.rpc, "get_flow", map[string]string{"id": want.ID})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("get_flow code=%d err=%+v", code, rpcErr)
	}
	got := result.Flow
	if !got.StartedAt.Equal(want.StartedAt) || !got.CompletedAt.Equal(want.CompletedAt) {
		t.Fatalf("时间不一致: got=%v/%v want=%v/%v", got.StartedAt, got.CompletedAt, want.StartedAt, want.CompletedAt)
	}
	got.StartedAt, want.StartedAt = time.Time{}, time.Time{}
	got.CompletedAt, want.CompletedAt = time.Time{}, time.Time{}
	contentWant := want
	if len(got.ProtocolContent) != 0 {
		t.Fatalf("get_flow 不应携带协议内容: %+v", got.ProtocolContent)
	}
	want.ProtocolContent = nil
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("完整 flow 不一致:\n got = %+v\nwant = %+v", got, want)
	}

	content, rpcErr, code := callRPC[flowAPIContentResult](t, env.rpc, "get_flow_content", map[string]string{"id": want.ID})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("get_flow_content code=%d err=%+v", code, rpcErr)
	}
	if !reflect.DeepEqual(content.ProtocolContent, contentWant.ProtocolContent) ||
		content.ProtocolContentTruncated != contentWant.ProtocolContentTruncated {
		t.Fatalf("协议内容不一致:\n got = %+v\ntruncated = %v\nwant = %+v\ntruncated = %v",
			content.ProtocolContent, content.ProtocolContentTruncated,
			contentWant.ProtocolContent, contentWant.ProtocolContentTruncated)
	}

	_, rpcErr, code = callRPC[flowAPIGetResult](t, env.rpc, "get_flow", map[string]string{"id": "missing-id"})
	if rpcErr == nil || rpcErr.Code != CodeNotFound || code != http.StatusNotFound {
		t.Fatalf("不存在的 flow code=%d err=%+v", code, rpcErr)
	}
	_, rpcErr, code = callRPC[flowAPIGetResult](t, env.rpc, "get_flow", map[string]string{"id": "not a generated id"})
	if rpcErr == nil || rpcErr.Code != CodeNotFound || code != http.StatusNotFound {
		t.Fatalf("未匹配的 ID code=%d err=%+v", code, rpcErr)
	}
	for _, id := range []string{"", "   "} {
		_, rpcErr, code = callRPC[flowAPIGetResult](t, env.rpc, "get_flow", map[string]string{"id": id})
		if rpcErr == nil || rpcErr.Code != CodeBadRequest || code != http.StatusBadRequest {
			t.Fatalf("空 ID %q code=%d err=%+v", id, code, rpcErr)
		}
	}
	_, rpcErr, code = callRPC[flowAPIGetResult](t, env.rpc, "get_flow", map[string]any{})
	if rpcErr == nil || rpcErr.Code != CodeBadRequest || code != http.StatusBadRequest {
		t.Fatalf("缺少 ID code=%d err=%+v", code, rpcErr)
	}
}

func TestManager_GetFlow_MaximumDetailStaysWithinUbusMessageLimit(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Proxy.SNIReadLimit = config.MaxSNIReadLimit
	cfg.Flows.BodySampleMax = config.MaxBodySampleMax
	env := startTestManager(t, cfg)
	store := env.m.flowStore()
	if store == nil {
		t.Fatal("flow 存储未就绪")
	}
	headerValue := strings.Repeat("<", config.MaxSNIReadLimit)
	f := flowAPITestFlow("flow-max-detail", time.Now().Add(-time.Minute).UTC())
	f.RequestHeaders = http.Header{"X-Large": {headerValue}}
	f.ResponseHeaders = http.Header{"X-Large": {headerValue}}
	f.RequestBodySample = bytes.Repeat([]byte{0xab}, config.MaxBodySampleMax)
	f.ResponseBodySample = bytes.Repeat([]byte{0xcd}, config.MaxBodySampleMax)
	f.Path = strings.Repeat("<", config.MaxSNIReadLimit)
	f.Upstream = strings.Repeat("<", config.MaxUpstreamNameBytes)
	f.Error = strings.Repeat("<", flow.MaxErrorBytes)
	f.ProtocolContent = []flow.ProtocolContent{{
		Plugin:    "protocol_sse",
		Direction: flow.ContentServerToClient,
		Kind:      "event",
		Text:      true,
		Data:      bytes.Repeat([]byte("c"), config.MaxBodySampleMax),
		DataBytes: int64(config.MaxBodySampleMax),
	}}
	f.ProtocolContentTruncated = true
	flowAPIRecord(t, store, f)
	flowAPIWaitCount(t, env, 1)

	raw, rpcErr, code := callRPC[json.RawMessage](t, env.rpc, "get_flow", map[string]string{"id": f.ID})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("get_flow code=%d err=%+v", code, rpcErr)
	}
	if len(raw) >= ubusMessageLimit {
		t.Fatalf("最大详情响应大小 = %d, want < %d", len(raw), ubusMessageLimit)
	}
	t.Logf("最大详情响应 %d 字节", len(raw))

	var got flowAPIGetResult
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("解析 get_flow 响应: %v", err)
	}
	if len(got.Flow.RequestBodySample) != config.MaxBodySampleMax ||
		len(got.Flow.ResponseBodySample) != config.MaxBodySampleMax ||
		got.Flow.RequestHeaders.Get("X-Large") != headerValue ||
		got.Flow.ResponseHeaders.Get("X-Large") != headerValue ||
		len(got.Flow.Error) != flow.MaxErrorBytes {
		t.Fatalf("详情未完整返回: 样本=%d/%d 头部=%d/%d 错误=%d",
			len(got.Flow.RequestBodySample), len(got.Flow.ResponseBodySample),
			len(got.Flow.RequestHeaders.Get("X-Large")), len(got.Flow.ResponseHeaders.Get("X-Large")),
			len(got.Flow.Error))
	}
	if len(got.Flow.ProtocolContent) != 0 {
		t.Fatalf("get_flow 最大详情不应携带协议内容: %d 条", len(got.Flow.ProtocolContent))
	}
	contentRaw, rpcErr, code := callRPC[json.RawMessage](t, env.rpc, "get_flow_content", map[string]string{"id": f.ID})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("get_flow_content code=%d err=%+v", code, rpcErr)
	}
	if len(contentRaw) >= ubusMessageLimit {
		t.Fatalf("最大协议内容响应大小 = %d, want < %d", len(contentRaw), ubusMessageLimit)
	}
	var content flowAPIContentResult
	if err := json.Unmarshal(contentRaw, &content); err != nil {
		t.Fatalf("解析 get_flow_content 响应: %v", err)
	}
	if len(content.ProtocolContent) != 1 ||
		len(content.ProtocolContent[0].Data) != config.MaxBodySampleMax ||
		!content.ProtocolContentTruncated {
		t.Fatalf("最大协议内容不完整: 条数=%d 数据=%d 截断=%v",
			len(content.ProtocolContent), len(content.ProtocolContent[0].Data), content.ProtocolContentTruncated)
	}
}

func TestManager_GetFlow_ConnectionDetailStaysWithinUbusMessageLimit(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Proxy.SNIReadLimit = config.MaxSNIReadLimit
	cfg.Flows.BodySampleMax = config.MaxBodySampleMax
	env := startTestManager(t, cfg)
	store := env.m.flowStore()
	if store == nil {
		t.Fatal("flow 存储未就绪")
	}
	connectionID := "connection-max-detail"
	longText := strings.Repeat("<", config.MaxSNIReadLimit)
	startedAt := time.Now().Add(-time.Minute).UTC()
	if !store.RecordConnection(flow.Connection{
		ID: connectionID, DeviceMAC: "AA:BB:CC:DD:EE:01", Protocol: flow.ProtocolHTTP1,
		HostSource: flow.HostSourceHost, Host: longText, StartedAt: startedAt,
		CompletedAt: startedAt.Add(time.Second), Status: flow.PhaseFailed,
		Error: strings.Repeat("<", flow.MaxErrorBytes),
	}) {
		t.Fatal("RecordConnection 返回 false")
	}
	const count = 200
	for index := 0; index < count; index++ {
		phaseStarted := startedAt.Add(time.Duration(index) * time.Millisecond)
		if !store.RecordPhase(flow.Phase{
			ID: fmt.Sprintf("phase-max-%03d", index), ConnectionID: connectionID,
			Scope: flow.PhaseScopeRequest, Kind: flow.PhaseRequest, Status: flow.PhaseSuccess,
			Sequence: uint64(index + 1), StartedAt: phaseStarted, CompletedAt: phaseStarted,
			Host: longText, Method: longText, Path: longText, Upstream: longText,
			Error: strings.Repeat("<", flow.MaxErrorBytes),
		}) {
			t.Fatalf("RecordPhase(%d) 返回 false", index)
		}
	}
	for index := 0; index < count; index++ {
		f := flowAPITestFlow(fmt.Sprintf("request-max-%03d", index), startedAt)
		f.ConnectionID = connectionID
		f.Scope = flow.ScopeRequest
		f.Path = longText
		f.Upstream = strings.Repeat("<", config.MaxUpstreamNameBytes)
		f.Error = strings.Repeat("<", flow.MaxErrorBytes)
		f.RequestHeaders = http.Header{"X-Large": {longText}}
		f.ResponseHeaders = http.Header{"X-Large": {longText}}
		f.RequestBodySample = bytes.Repeat([]byte{0xab}, config.MaxBodySampleMax)
		f.ResponseBodySample = bytes.Repeat([]byte{0xcd}, config.MaxBodySampleMax)
		flowAPIRecord(t, store, f)
	}
	flowAPIWaitCount(t, env, count)

	raw, rpcErr, code := callRPC[json.RawMessage](t, env.rpc, "get_flow", map[string]string{"id": "request-max-000"})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("get_flow code=%d err=%+v", code, rpcErr)
	}
	if len(raw) >= ubusMessageLimit {
		t.Fatalf("含连接上下文的最大详情响应大小 = %d, want < %d", len(raw), ubusMessageLimit)
	}
	t.Logf("含连接上下文的最大详情响应 %d 字节", len(raw))
	var got flowAPIGetResult
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("解析 get_flow 响应: %v", err)
	}
	connection := got.Flow.Connection
	if connection == nil {
		t.Fatal("get_flow 响应缺少连接上下文")
	}
	if connection.PhaseCount != count || len(connection.Phases) >= connection.PhaseCount || !connection.PhasesTruncated {
		t.Fatalf("阶段未按连接详情上限截断: total=%d shown=%d truncated=%v",
			connection.PhaseCount, len(connection.Phases), connection.PhasesTruncated)
	}
	if connection.RequestCount != count || len(connection.Requests) >= connection.RequestCount || !connection.RequestsTruncated {
		t.Fatalf("请求摘要未按连接详情上限截断: total=%d shown=%d truncated=%v",
			connection.RequestCount, len(connection.Requests), connection.RequestsTruncated)
	}
}

func TestManager_GetFlowContent_WorstCaseMetadataStaysWithinUbusMessageLimit(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Flows.BodySampleMax = config.MaxBodySampleMax
	env := startTestManager(t, cfg)
	store := env.m.flowStore()
	if store == nil {
		t.Fatal("flow 存储未就绪")
	}
	f := flowAPITestFlow("flow-max-content-metadata", time.Now().Add(-time.Minute).UTC())
	records := make([]flow.ProtocolContent, 0, plugin.MaxCaptureRecords)
	dataPerRecord := config.MaxBodySampleMax / plugin.MaxCaptureRecords
	attributeValue := strings.Repeat("\u0001", plugin.MaxCaptureAttributeValueBytes-1)
	for index := 0; index < plugin.MaxCaptureRecords; index++ {
		content := flow.ProtocolContent{
			Plugin:    "protocol_sse",
			Direction: flow.ContentServerToClient,
			Kind:      strings.Repeat("\u0001", plugin.MaxCaptureKindBytes),
			Text:      true,
			Data:      bytes.Repeat([]byte{'a'}, dataPerRecord),
			DataBytes: int64(dataPerRecord),
		}
		if index < plugin.MaxCaptureMetadataBytes/(plugin.MaxCaptureAttributeValueBytes+1) {
			content.Attributes = map[string]string{"a": attributeValue}
		}
		records = append(records, content)
	}
	f.ProtocolContent = records
	f.ProtocolContentTruncated = true
	flowAPIRecord(t, store, f)
	flowAPIWaitCount(t, env, 1)

	// When 读取达到宿主数据、记录与属性上限的协议内容
	raw, rpcErr, code := callRPC[json.RawMessage](t, env.rpc, "get_flow_content", map[string]string{"id": f.ID})

	// Then 响应仍低于 ubus 单条消息上限
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("get_flow_content code=%d err=%+v", code, rpcErr)
	}
	if len(raw) >= ubusMessageLimit {
		t.Fatalf("最坏协议内容响应大小 = %d, want < %d", len(raw), ubusMessageLimit)
	}
	t.Logf("最坏协议内容响应 %d 字节", len(raw))
	var content flowAPIContentResult
	if err := json.Unmarshal(raw, &content); err != nil {
		t.Fatalf("解析 get_flow_content 响应: %v", err)
	}
	if len(content.ProtocolContent) != plugin.MaxCaptureRecords || len(content.ProtocolContent[0].Data) != dataPerRecord {
		t.Fatalf("协议内容条数或数据长度异常: 条数=%d 数据=%d",
			len(content.ProtocolContent), len(content.ProtocolContent[0].Data))
	}
}

func TestManager_ListFlows_FullPageStaysWithinUbusMessageLimit(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	store := env.m.flowStore()
	if store == nil {
		t.Fatal("flow 存储未就绪")
	}
	started := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	for i := 0; i < defaultFlowListLimit; i++ {
		f := flowAPITestFlow(fmt.Sprintf("flow-page-%03d", i), started.Add(-time.Duration(i)*time.Second))
		f.Host = strings.Repeat("<", config.MaxSNIReadLimit)
		f.Method = strings.Repeat("&", config.MaxSNIReadLimit)
		f.Path = strings.Repeat("<", config.MaxSNIReadLimit)
		f.Upstream = strings.Repeat("<", config.MaxUpstreamNameBytes)
		f.Error = strings.Repeat("<", flow.MaxErrorBytes)
		f.RequestHeaders = http.Header{"X-Large": {strings.Repeat("h", flowAPIHeaderValueBytes)}}
		f.ResponseHeaders = http.Header{"X-Large": {strings.Repeat("h", flowAPIHeaderValueBytes)}}
		f.RequestBodySample = bytes.Repeat([]byte("r"), flowAPISampleBytes)
		f.ResponseBodySample = bytes.Repeat([]byte("s"), flowAPISampleBytes)
		flowAPIRecord(t, store, f)
	}
	flowAPIWaitCount(t, env, defaultFlowListLimit)

	raw, rpcErr, code := callRPC[json.RawMessage](t, env.rpc, "list_flows", flow.Query{Limit: defaultFlowListLimit})
	if rpcErr != nil || code != http.StatusOK {
		t.Fatalf("list_flows code=%d err=%+v", code, rpcErr)
	}
	if len(raw) >= ubusMessageLimit {
		t.Fatalf("整页列表响应大小 = %d, want < %d", len(raw), ubusMessageLimit)
	}
	t.Logf("%d 条轻量列表响应 %d 字节", defaultFlowListLimit, len(raw))
	var page flowAPIListResult
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("解析列表响应: %v", err)
	}
	if len(page.Flows) != defaultFlowListLimit {
		t.Fatalf("列表条数 = %d, want %d", len(page.Flows), defaultFlowListLimit)
	}
	for _, item := range page.Flows {
		flowAPIAssertSummaryFields(t, item)
	}
}
