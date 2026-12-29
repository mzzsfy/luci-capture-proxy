package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

func float64Pointer(value float64) *float64 {
	return &value
}

func int64Pointer(value int64) *int64 {
	return &value
}

func TestServer_FlowsStatsForwardsFiltersAndReturnsSummary(t *testing.T) {
	// Given 可返回汇总的 flow 服务
	wantStats := flow.Stats{
		Count:         3,
		Failed:        1,
		RequestBytes:  30,
		ResponseBytes: 40,
		MeanMS:        float64Pointer(12.5),
		MaxMS:         int64Pointer(30),
		Statuses:      map[string]int64{"2xx": 2, "5xx": 1},
	}
	fake := &fakeFlows{stats: wantStats}
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)

	// When 携带全部过滤条件调用 stats
	result := callTool(t, session, map[string]any{
		"action":     flowActionStats,
		"device_mac": "AA:BB:CC:DD:EE:01",
		"host":       "Example.COM",
		"upstream":   "proxy",
		"method":     "POST",
		"protocol":   "h2",
		"status":     "failed",
		"keyword":    "api",
		"since":      "2026-01-02T03:04:05Z",
		"until":      "2026-01-02T04:00:00Z",
	})
	if result.IsError {
		t.Fatalf("stats 返回错误: %s", toolText(t, result))
	}

	// Then 返回 stats 包裹的完整汇总
	var got struct {
		Stats flow.Stats `json:"stats"`
	}
	if err := json.Unmarshal([]byte(toolText(t, result)), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Stats, wantStats) {
		t.Fatalf("stats = %+v，期望 %+v", got.Stats, wantStats)
	}

	// And 过滤字段透传且不带分页
	if len(fake.statsQueries) != 1 {
		t.Fatalf("stats 查询次数 = %d", len(fake.statsQueries))
	}
	query := fake.statsQueries[0]
	if query.DeviceMAC != "AA:BB:CC:DD:EE:01" || query.Host != "Example.COM" ||
		query.Upstream != "proxy" || query.Method != "POST" ||
		query.Protocol != flow.ProtocolH2 || query.Status != "failed" || query.Keyword != "api" {
		t.Fatalf("过滤条件 = %+v", query)
	}
	if !query.Since.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) ||
		!query.Until.Equal(time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("时间条件 = %+v", query)
	}
	if query.Offset != 0 || query.Limit != 0 {
		t.Fatalf("stats 不应分页: %+v", query)
	}
	if len(fake.queries) != 0 {
		t.Fatalf("stats 不应调用列表查询: %+v", fake.queries)
	}
}

func TestServer_FlowsStatsRejectsPagination(t *testing.T) {
	// Given 一个没有统计调用的会话
	fake := &fakeFlows{}
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)
	tests := []struct {
		name      string
		arguments map[string]any
	}{
		{name: "offset 为正数", arguments: map[string]any{"action": flowActionStats, "offset": 1}},
		{name: "offset 为负数", arguments: map[string]any{"action": flowActionStats, "offset": -1}},
		{name: "limit 为零", arguments: map[string]any{"action": flowActionStats, "limit": 0}},
		{name: "limit 为正数", arguments: map[string]any{"action": flowActionStats, "limit": 5}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// When 携带分页参数调用 stats
			result := callTool(t, session, tt.arguments)

			// Then 返回工具错误且不查询统计
			if !result.IsError {
				t.Fatalf("期望工具错误，得到内容: %s", toolText(t, result))
			}
			if text := toolText(t, result); !strings.Contains(text, "stats 不支持 offset 或 limit") {
				t.Fatalf("错误文本 = %q", text)
			}
		})
	}
	if len(fake.statsQueries) != 0 || len(fake.queries) != 0 {
		t.Fatalf("分页错误仍触发查询: stats=%+v list=%+v", fake.statsQueries, fake.queries)
	}
}

func TestServer_FlowsStatsPropagatesErrorsAndValidatesTime(t *testing.T) {
	// Given 服务可返回统计错误
	fake := &fakeFlows{}
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)

	// When 起始时间非法
	result := callTool(t, session, map[string]any{"action": flowActionStats, "since": "yesterday"})
	if !result.IsError || !strings.Contains(toolText(t, result), "since") {
		t.Fatalf("非法时间结果错误: isError=%v text=%s", result.IsError, toolText(t, result))
	}
	if len(fake.statsQueries) != 0 {
		t.Fatalf("非法时间仍触发统计查询")
	}

	// When 统计查询失败
	fake.statsErr = errors.New("统计存储失败")
	result = callTool(t, session, map[string]any{"action": flowActionStats})
	if !result.IsError || !strings.Contains(toolText(t, result), "统计存储失败") {
		t.Fatalf("统计错误结果: isError=%v text=%s", result.IsError, toolText(t, result))
	}
}

func TestServer_FlowsStatsNormalizesEmptyStatuses(t *testing.T) {
	// Given 统计依赖返回空状态分组
	fake := &fakeFlows{}
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)

	// When 调用 stats
	result := callTool(t, session, map[string]any{"action": flowActionStats})
	if result.IsError {
		t.Fatalf("stats 返回错误: %s", toolText(t, result))
	}

	// Then statuses 为对象而不是 null
	var got struct {
		Stats flow.Stats `json:"stats"`
	}
	if err := json.Unmarshal([]byte(toolText(t, result)), &got); err != nil {
		t.Fatal(err)
	}
	if got.Stats.Statuses == nil {
		t.Fatalf("stats.statuses = null: %s", toolText(t, result))
	}
}

func TestServer_FlowsStatsPropagatesContext(t *testing.T) {
	// Given 带上下文值的请求与统计依赖
	type contextKey struct{}
	fake := &fakeFlows{}
	server := &Server{flows: fake}
	ctx := context.WithValue(context.Background(), contextKey{}, "stats-trace")

	// When 直接调用工具处理器
	if _, _, err := server.handleFlows(ctx, nil, flowToolInput{Action: flowActionStats}); err != nil {
		t.Fatalf("调用 stats 处理器: %v", err)
	}

	// Then 统计查询收到同一上下文
	if len(fake.statsCtxs) != 1 {
		t.Fatalf("统计查询次数 = %d", len(fake.statsCtxs))
	}
	if fake.statsCtxs[0].Value(contextKey{}) != "stats-trace" {
		t.Fatal("统计查询上下文未透传")
	}
}
