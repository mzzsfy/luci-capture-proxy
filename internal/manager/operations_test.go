package manager

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

const (
	flowAPISampleBytes      = 64 << 10
	flowAPIHeaderValueBytes = 1 << 10
	flowAPIWaitTimeout      = 10 * time.Second
	flowAPIWaitInterval     = 10 * time.Millisecond
	ubusMessageLimit        = 1 << 20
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
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("完整 flow 不一致:\n got = %+v\nwant = %+v", got, want)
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
