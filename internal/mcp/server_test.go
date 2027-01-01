package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

const testToken = "test-token-0123456789abcdef"

type fakeFlows struct {
	mu           sync.Mutex
	summaries    []flow.Summary
	detail       flow.Flow
	stats        flow.Stats
	listErr      error
	getErr       error
	statsErr     error
	queries      []flow.Query
	getIDs       []string
	statsQueries []flow.Query
	statsCtxs    []context.Context
}

func (f *fakeFlows) ListFlows(query flow.Query) ([]flow.Summary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, query)
	if f.listErr != nil {
		return nil, f.listErr
	}
	return append([]flow.Summary(nil), f.summaries...), nil
}

func (f *fakeFlows) GetFlow(id string) (flow.Flow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getIDs = append(f.getIDs, id)
	if f.getErr != nil {
		return flow.Flow{}, f.getErr
	}
	return f.detail, nil
}

func (f *fakeFlows) FlowStats(ctx context.Context, query flow.Query) (flow.Stats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statsQueries = append(f.statsQueries, query)
	f.statsCtxs = append(f.statsCtxs, ctx)
	if f.statsErr != nil {
		return flow.Stats{}, f.statsErr
	}
	return f.stats, nil
}

type fakeAnalysis struct {
	mu               sync.Mutex
	overview         Overview
	clients          []Client
	diagnose         DiagnoseResult
	overviewErr      error
	clientsErr       error
	diagnoseErr      error
	overviewCalls    int
	clientsCalls     int
	diagnoseRequests []DiagnoseRequest
}

func (f *fakeAnalysis) Overview(ctx context.Context) (Overview, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.overviewCalls++
	if f.overviewErr != nil {
		return Overview{}, f.overviewErr
	}
	return f.overview, nil
}

func (f *fakeAnalysis) Clients(ctx context.Context) ([]Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clientsCalls++
	if f.clientsErr != nil {
		return nil, f.clientsErr
	}
	return f.clients, nil
}

func (f *fakeAnalysis) Diagnose(ctx context.Context, request DiagnoseRequest) (DiagnoseResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.diagnoseRequests = append(f.diagnoseRequests, request)
	if f.diagnoseErr != nil {
		return DiagnoseResult{}, f.diagnoseErr
	}
	return f.diagnose, nil
}

func (f *fakeFlows) setDetail(detail flow.Flow) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.detail = detail
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func startTestServer(t *testing.T, flows Flows) *Server {
	t.Helper()
	return startTestServerWithAnalysis(t, flows, &fakeAnalysis{})
}

func startTestServerWithAnalysis(t *testing.T, flows Flows, analysis Analysis) *Server {
	t.Helper()
	server, err := Start(Options{
		Listen:   "127.0.0.1:0",
		Token:    testToken,
		Version:  "test",
		Flows:    flows,
		Analysis: analysis,
		Logger:   testLogger(),
	})
	if err != nil {
		t.Fatalf("启动 MCP server: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("关闭 MCP server: %v", err)
		}
	})
	return server
}

func endpointOf(server *Server) string {
	return "http://" + server.Addr() + "/mcp"
}

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (t bearerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(clone)
}

func testHTTPClient(token string) *http.Client {
	return &http.Client{
		Transport: bearerTransport{token: token, base: http.DefaultTransport},
		Timeout:   5 * time.Second,
	}
}

func connectTestClient(t *testing.T, server *Server, token string) *sdk.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	client := sdk.NewClient(&sdk.Implementation{Name: "test-client", Version: "test"}, nil)
	session, err := client.Connect(ctx, &sdk.StreamableClientTransport{
		Endpoint:             endpointOf(server),
		HTTPClient:           testHTTPClient(token),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("连接 MCP server: %v", err)
	}
	t.Cleanup(func() {
		if err := session.Close(); err != nil {
			t.Errorf("关闭 MCP 会话: %v", err)
		}
	})
	return session
}

func newRawRequest(t *testing.T, method, url, token, contentType, body string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Close = true
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	return request
}

func toolText(t *testing.T, result *sdk.CallToolResult) string {
	t.Helper()
	if len(result.Content) != 1 {
		t.Fatalf("工具内容块数 = %d", len(result.Content))
	}
	text, ok := result.Content[0].(*sdk.TextContent)
	if !ok {
		t.Fatalf("工具内容类型 = %T", result.Content[0])
	}
	return text.Text
}

func callTool(t *testing.T, session *sdk.ClientSession, arguments map[string]any) *sdk.CallToolResult {
	t.Helper()
	return callNamedTool(t, session, flowToolName, arguments)
}

func callNamedTool(t *testing.T, session *sdk.ClientSession, name string, arguments map[string]any) *sdk.CallToolResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := session.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		t.Fatalf("调用工具 %s: %v", name, err)
	}
	return result
}

func TestServer_HTTPBoundaries(t *testing.T) {
	// Given 已启动的 MCP 端点
	server := startTestServer(t, &fakeFlows{})
	client := &http.Client{Timeout: 5 * time.Second}

	// When/Then 非 POST 方法返回 405 并声明 Allow
	getRequest := newRawRequest(t, http.MethodGet, endpointOf(server), testToken, "", "")
	getResponse, err := client.Do(getRequest)
	if err != nil {
		t.Fatal(err)
	}
	getResponse.Body.Close()
	if getResponse.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET 状态码 = %d", getResponse.StatusCode)
	}
	if getResponse.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("Allow = %q", getResponse.Header.Get("Allow"))
	}

	// And 未带令牌返回 401 与 Bearer 挑战
	unauthorized := newRawRequest(t, http.MethodPost, endpointOf(server), "", "application/json", "{}")
	unauthorizedResponse, err := client.Do(unauthorized)
	if err != nil {
		t.Fatal(err)
	}
	unauthorizedResponse.Body.Close()
	if unauthorizedResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无令牌状态码 = %d", unauthorizedResponse.StatusCode)
	}
	if !strings.Contains(unauthorizedResponse.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("WWW-Authenticate = %q", unauthorizedResponse.Header.Get("WWW-Authenticate"))
	}

	// And 错误令牌返回 401
	wrong := newRawRequest(t, http.MethodPost, endpointOf(server), "wrong-token-0123456789", "application/json", "{}")
	wrongResponse, err := client.Do(wrong)
	if err != nil {
		t.Fatal(err)
	}
	wrongResponse.Body.Close()
	if wrongResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("错误令牌状态码 = %d", wrongResponse.StatusCode)
	}

	// And 非 JSON 媒体类型返回 415
	mediaType := newRawRequest(t, http.MethodPost, endpointOf(server), testToken, "text/plain", "{}")
	mediaTypeResponse, err := client.Do(mediaType)
	if err != nil {
		t.Fatal(err)
	}
	mediaTypeResponse.Body.Close()
	if mediaTypeResponse.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("错误媒体类型状态码 = %d", mediaTypeResponse.StatusCode)
	}

	// And 其他路径返回 404
	notFound := newRawRequest(t, http.MethodPost, "http://"+server.Addr()+"/other", testToken, "application/json", "{}")
	notFoundResponse, err := client.Do(notFound)
	if err != nil {
		t.Fatal(err)
	}
	notFoundResponse.Body.Close()
	if notFoundResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("未知路径状态码 = %d", notFoundResponse.StatusCode)
	}

	// And 已鉴权且 Content-Type 正确但缺少 Accept 时由 Streamable HTTP 返回 400
	noAccept := newRawRequest(t, http.MethodPost, endpointOf(server), testToken, "application/json",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`)
	noAcceptResponse, err := client.Do(noAccept)
	if err != nil {
		t.Fatal(err)
	}
	noAcceptResponse.Body.Close()
	if noAcceptResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("缺少 Accept 状态码 = %d", noAcceptResponse.StatusCode)
	}
}

func TestServer_ExposesSixReadOnlyTools(t *testing.T) {
	// Given 一个 MCP 会话
	server := startTestServer(t, &fakeFlows{})
	session := connectTestClient(t, server, testToken)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// When 列出工具
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Then 只暴露六个只读且幂等的分析工具
	wantNames := []string{flowToolName, statusToolName, devicesToolName, clientsToolName, pluginsToolName, diagnoseToolName}
	if len(list.Tools) != len(wantNames) {
		t.Fatalf("工具数量 = %d", len(list.Tools))
	}
	tools := make(map[string]*sdk.Tool, len(list.Tools))
	for _, tool := range list.Tools {
		tools[tool.Name] = tool
	}
	for _, name := range wantNames {
		tool, ok := tools[name]
		if !ok {
			t.Fatalf("缺少工具 %q", name)
		}
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || !tool.Annotations.IdempotentHint {
			t.Fatalf("工具 %s 注解 = %+v", name, tool.Annotations)
		}
		if !strings.Contains(tool.Description, "只读") {
			t.Fatalf("工具 %s 描述未声明只读: %q", name, tool.Description)
		}
	}

	// And Instructions 覆盖工具用途与只读边界
	initializeResult := session.InitializeResult()
	if initializeResult == nil ||
		!strings.Contains(initializeResult.Instructions, "只读") ||
		!strings.Contains(initializeResult.Instructions, "diagnose") {
		t.Fatalf("服务 Instructions = %+v", initializeResult)
	}

	// And flows 工具声明三种动作、完整过滤字段与协议枚举
	tool := tools[flowToolName]
	if !strings.Contains(tool.Description, "只读") || !strings.Contains(tool.Description, "list") || !strings.Contains(tool.Description, "get") {
		t.Fatalf("工具描述 = %q", tool.Description)
	}
	schema, err := json.Marshal(tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	var schemaBody struct {
		Properties map[string]struct {
			Enum []string `json:"enum"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(schema, &schemaBody); err != nil {
		t.Fatalf("解析工具 schema: %v", err)
	}
	action := schemaBody.Properties["action"]
	if len(action.Enum) != 3 || action.Enum[0] != flowActionList || action.Enum[1] != flowActionGet || action.Enum[2] != flowActionStats {
		t.Fatalf("action 枚举 = %v", action.Enum)
	}
	protocol := schemaBody.Properties["protocol"]
	if len(protocol.Enum) != 3 ||
		protocol.Enum[0] != string(flow.ProtocolHTTP1) ||
		protocol.Enum[1] != string(flow.ProtocolH2) ||
		protocol.Enum[2] != string(flow.ProtocolWebSocket) {
		t.Fatalf("protocol 枚举 = %v", protocol.Enum)
	}
	for _, field := range []string{
		"action", "id", "device_mac", "host", "upstream", "method", "protocol",
		"status", "keyword", "since", "until", "offset", "limit", "body_bytes",
	} {
		if _, ok := schemaBody.Properties[field]; !ok {
			t.Fatalf("flows schema 缺少字段 %q: %s", field, schema)
		}
	}

	// And diagnose 必填输入与可选输入可从 schema 发现
	diagnoseSchema, err := json.Marshal(tools[diagnoseToolName].InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	var diagnoseBody struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(diagnoseSchema, &diagnoseBody); err != nil {
		t.Fatal(err)
	}
	required := make(map[string]bool, len(diagnoseBody.Required))
	for _, field := range diagnoseBody.Required {
		required[field] = true
	}
	for _, field := range []string{"device_mac", "destination_ip", "port"} {
		if !required[field] {
			t.Fatalf("diagnose schema 缺少必填字段 %q: %s", field, diagnoseSchema)
		}
	}
	for _, field := range []string{"sni", "host", "method", "alpn", "ech"} {
		if _, ok := diagnoseBody.Properties[field]; !ok {
			t.Fatalf("diagnose schema 缺少字段 %q: %s", field, diagnoseSchema)
		}
		if required[field] {
			t.Fatalf("diagnose 字段 %q 不应为必填: %s", field, diagnoseSchema)
		}
	}
}

func TestServer_FlowsListForwardsQueryAndDefaultLimit(t *testing.T) {
	// Given 一条 flow 摘要
	fake := &fakeFlows{summaries: []flow.Summary{{ID: "flow-1", Host: "example.com", Upstream: "direct", UpstreamKind: flow.UpstreamProxy}}}
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)

	// When 省略过滤和分页参数调用 list
	result := callTool(t, session, map[string]any{"action": flowActionList})
	if result.IsError {
		t.Fatalf("list 返回错误: %s", toolText(t, result))
	}
	var listResult struct {
		Flows []flow.Summary `json:"flows"`
	}
	if err := json.Unmarshal([]byte(toolText(t, result)), &listResult); err != nil {
		t.Fatal(err)
	}
	if len(listResult.Flows) != 1 || listResult.Flows[0].ID != "flow-1" ||
		listResult.Flows[0].Upstream != "direct" || listResult.Flows[0].UpstreamKind != flow.UpstreamProxy {
		t.Fatalf("清单 = %+v", listResult.Flows)
	}
	if len(fake.queries) != 1 || fake.queries[0].Limit != defaultFlowListLimit {
		t.Fatalf("默认查询 = %+v", fake.queries)
	}

	// When 携带全部过滤与分页参数调用 list
	result = callTool(t, session, map[string]any{
		"action":     flowActionList,
		"device_mac": "AA:BB:CC:DD:EE:01",
		"host":       "Example.COM",
		"upstream":   "proxy",
		"method":     "POST",
		"protocol":   "h2",
		"status":     "2xx",
		"keyword":    "api",
		"since":      "2026-01-02T03:04:05Z",
		"until":      "2026-01-02T04:00:00Z",
		"offset":     2,
		"limit":      5,
	})
	if result.IsError {
		t.Fatalf("带过滤 list 返回错误: %s", toolText(t, result))
	}
	query := fake.queries[len(fake.queries)-1]
	if query.DeviceMAC != "AA:BB:CC:DD:EE:01" || query.Host != "Example.COM" || query.Upstream != "proxy" ||
		query.Method != "POST" || query.Protocol != flow.ProtocolH2 || query.Status != "2xx" || query.Keyword != "api" {
		t.Fatalf("过滤条件 = %+v", query)
	}
	if query.Offset != 2 || query.Limit != 5 {
		t.Fatalf("分页条件 = %+v", query)
	}
	if !query.Since.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) ||
		!query.Until.Equal(time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("时间条件 = %+v", query)
	}
}

type expectedBodySample struct {
	Encoding        string `json:"encoding"`
	Text            string `json:"text"`
	SampleBytes     int    `json:"sample_bytes"`
	SampleTruncated bool   `json:"sample_truncated"`
	TextTruncated   bool   `json:"text_truncated"`
}

type expectedProtocolContentView struct {
	Plugin     string                `json:"plugin"`
	Direction  flow.ContentDirection `json:"direction"`
	Kind       string                `json:"kind"`
	Attributes map[string]string     `json:"attributes,omitempty"`
	DataBytes  int64                 `json:"data_bytes"`
	Truncated  bool                  `json:"truncated,omitempty"`
	Data       expectedBodySample    `json:"data"`
}

type expectedFlowView struct {
	ID                       string                        `json:"id"`
	RequestHeaders           map[string][]string           `json:"request_headers"`
	ResponseHeaders          map[string][]string           `json:"response_headers"`
	RequestBodySample        expectedBodySample            `json:"request_body_sample"`
	ResponseBodySample       expectedBodySample            `json:"response_body_sample"`
	ProtocolContent          []expectedProtocolContentView `json:"protocol_content"`
	ProtocolContentTruncated bool                          `json:"protocol_content_truncated"`
}

func parseFlowView(t *testing.T, result *sdk.CallToolResult) expectedFlowView {
	t.Helper()
	if result.IsError {
		t.Fatalf("get 返回错误: %s", toolText(t, result))
	}
	var got struct {
		Flow expectedFlowView `json:"flow"`
	}
	if err := json.Unmarshal([]byte(toolText(t, result)), &got); err != nil {
		t.Fatal(err)
	}
	return got.Flow
}

func TestServer_FlowsGetClassifiesAndTruncatesBodySamples(t *testing.T) {
	// Given 一套可切换正文样本的 flow
	fake := &fakeFlows{}
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)
	tests := []struct {
		name             string
		requestSample    []byte
		requestBytes     int64
		responseSample   []byte
		responseBytes    int64
		responseEncoding string
		bodyBytes        int
		requestWant      expectedBodySample
		responseWant     expectedBodySample
	}{
		{
			name:           "文本按预算截断",
			requestSample:  []byte("GET"),
			requestBytes:   3,
			responseSample: []byte("hello world"),
			responseBytes:  11,
			bodyBytes:      4,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "GET", SampleBytes: 3},
			responseWant:   expectedBodySample{Encoding: bodyEncodingText, Text: "hell", SampleBytes: 11, TextTruncated: true},
		},
		{
			name:           "预算切在多字节字符中间不返回损坏文本",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte("a中"),
			responseBytes:  4,
			bodyBytes:      2,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingText, Text: "a", SampleBytes: 4, TextTruncated: true},
		},
		{
			name:           "预算截断 E0 限制首字节不返回损坏文本",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte("a\u0800"),
			responseBytes:  4,
			bodyBytes:      2,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingText, Text: "a", SampleBytes: 4, TextTruncated: true},
		},
		{
			name:           "预算截断 F0 首字节不返回损坏文本",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte("a😀"),
			responseBytes:  5,
			bodyBytes:      2,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingText, Text: "a", SampleBytes: 5, TextTruncated: true},
		},
		{
			name:           "存储样本尾部截断多字节字符仍按文本处理",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte("a中")[:3],
			responseBytes:  100,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingText, Text: "a", SampleBytes: 3, SampleTruncated: true, TextTruncated: true},
		},
		{
			name:           "预算未覆盖的非法 UTF-8 仍按二进制处理",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte{'a', 'b', 'c', 'd', 'e', 0xff, 'f'},
			responseBytes:  7,
			bodyBytes:      5,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingBinary, SampleBytes: 7},
		},
		{
			name:           "预算未覆盖的控制字符仍按二进制处理",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte("hello\x00world"),
			responseBytes:  11,
			bodyBytes:      5,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingBinary, SampleBytes: 11},
		},
		{
			name:             "压缩正文仅报告二进制",
			requestSample:    []byte("q"),
			requestBytes:     1,
			responseSample:   []byte("fake-gzip-bytes"),
			responseBytes:    15,
			responseEncoding: "gzip",
			requestWant:      expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:     expectedBodySample{Encoding: bodyEncodingBinary, SampleBytes: 15},
		},
		{
			name:           "非法 UTF-8 仅报告二进制",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte{'a', 0xff, 'b'},
			responseBytes:  3,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingBinary, SampleBytes: 3},
		},
		{
			name:           "未截断样本尾部不完整 UTF-8 视为二进制",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte{'a', 0xe4, 0xb8},
			responseBytes:  3,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingBinary, SampleBytes: 3},
		},
		{
			name:           "控制字符视为二进制",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte("a\x00b"),
			responseBytes:  3,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingBinary, SampleBytes: 3},
		},
		{
			name:           "空正文",
			requestSample:  []byte{},
			requestBytes:   0,
			responseSample: []byte{},
			responseBytes:  0,
			requestWant:    expectedBodySample{Encoding: bodyEncodingEmpty},
			responseWant:   expectedBodySample{Encoding: bodyEncodingEmpty},
		},
		{
			name:           "存储样本不完整",
			requestSample:  []byte("q"),
			requestBytes:   1,
			responseSample: []byte("hi"),
			responseBytes:  100,
			requestWant:    expectedBodySample{Encoding: bodyEncodingText, Text: "q", SampleBytes: 1},
			responseWant:   expectedBodySample{Encoding: bodyEncodingText, Text: "hi", SampleBytes: 2, SampleTruncated: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := http.Header{}
			if tt.responseEncoding != "" {
				headers.Set("Content-Encoding", tt.responseEncoding)
			}
			fake.setDetail(flow.Flow{
				ID:                 "flow-1",
				RequestBytes:       tt.requestBytes,
				ResponseBytes:      tt.responseBytes,
				RequestHeaders:     http.Header{"X-Request": []string{"yes"}},
				ResponseHeaders:    headers,
				RequestBodySample:  tt.requestSample,
				ResponseBodySample: tt.responseSample,
			})
			arguments := map[string]any{"action": flowActionGet, "id": "flow-1"}
			if tt.bodyBytes > 0 {
				arguments["body_bytes"] = tt.bodyBytes
			}
			got := parseFlowView(t, callTool(t, session, arguments))
			if got.ID != "flow-1" {
				t.Fatalf("flow id = %q", got.ID)
			}
			if got.RequestHeaders["X-Request"] == nil || got.ResponseHeaders == nil {
				t.Fatalf("头部丢失: request=%v response=%v", got.RequestHeaders, got.ResponseHeaders)
			}
			if got.RequestBodySample != tt.requestWant {
				t.Errorf("请求正文 = %+v，期望 %+v", got.RequestBodySample, tt.requestWant)
			}
			if got.ResponseBodySample != tt.responseWant {
				t.Errorf("响应正文 = %+v，期望 %+v", got.ResponseBodySample, tt.responseWant)
			}
		})
	}
}

func TestClassifyBodySampleAcrossUTF8Boundaries(t *testing.T) {
	sampleText := "a\u00a1\u07ff\u0800\u4e2d\ud7ff\ue000\U00010000\U00040000\U0010ffff"
	full := []byte(sampleText)

	// When 预算在每一个字节边界截断，Then 只返回完整的 UTF-8 前缀
	for budget := 1; budget < len(full); budget++ {
		view := classifyBodySample(full, nil, int64(len(full)), budget)
		want := string(validUTF8Prefix(full[:budget]))
		if view.Encoding != bodyEncodingText {
			t.Fatalf("预算 %d 分类 = %s", budget, view.Encoding)
		}
		if view.Text != want {
			t.Fatalf("预算 %d 文本 = %q，期望 %q", budget, view.Text, want)
		}
		if strings.ContainsRune(view.Text, utf8.RuneError) {
			t.Fatalf("预算 %d 文本包含替换字符: %q", budget, view.Text)
		}
		if !view.TextTruncated || view.SampleTruncated {
			t.Fatalf("预算 %d 截断标记 = %+v", budget, view)
		}
	}

	// When 存储样本在每一个字节边界截断，Then 裁掉不完整尾部后仍为文本
	for cut := 1; cut <= len(full); cut++ {
		sample := full[:cut]
		view := classifyBodySample(sample, nil, int64(len(full)+1), len(full))
		want := string(validUTF8Prefix(sample))
		if view.Encoding != bodyEncodingText {
			t.Fatalf("存储截断 %d 分类 = %s", cut, view.Encoding)
		}
		if view.Text != want {
			t.Fatalf("存储截断 %d 文本 = %q，期望 %q", cut, view.Text, want)
		}
		if strings.ContainsRune(view.Text, utf8.RuneError) {
			t.Fatalf("存储截断 %d 文本包含替换字符: %q", cut, view.Text)
		}
		if !view.SampleTruncated || view.TextTruncated != (len(view.Text) < len(sample)) {
			t.Fatalf("存储截断 %d 标记 = %+v", cut, view)
		}
	}

	// When 截断前缀本身不可能补齐为合法 UTF-8，Then 仍为二进制
	invalidPrefixes := [][]byte{
		{'a', 0xE0, 0x80},
		{'a', 0xED, 0xA0},
		{'a', 0xF0, 0x80},
		{'a', 0xF4, 0x90},
	}
	for _, sample := range invalidPrefixes {
		for _, truncated := range []bool{false, true} {
			totalBytes := int64(len(sample))
			if truncated {
				totalBytes = int64(len(full) + 1)
			}
			view := classifyBodySample(sample, nil, totalBytes, len(full))
			if view.Encoding != bodyEncodingBinary {
				t.Fatalf("非法前缀 % X（截断=%t）分类 = %s", sample, truncated, view.Encoding)
			}
		}
	}
}

func validUTF8Prefix(data []byte) []byte {
	for len(data) > 0 && !utf8.Valid(data) {
		data = data[:len(data)-1]
	}
	return data
}

func TestServer_FlowsGetRendersProtocolContentViews(t *testing.T) {
	// Given 一条包含文本、二进制、空数据与截断标记的协议内容 flow
	fake := &fakeFlows{}
	fake.setDetail(flow.Flow{
		ID: "flow-protocol",
		ProtocolContent: []flow.ProtocolContent{
			{
				Plugin:     "protocol_sse",
				Direction:  flow.ContentServerToClient,
				Kind:       "event",
				Text:       true,
				Attributes: map[string]string{"event": "message", "id": "7"},
				Data:       []byte("你好"),
				DataBytes:  6,
			},
			{
				Plugin:    "protocol_ws",
				Direction: flow.ContentClientToServer,
				Kind:      "text",
				Text:      true,
				Data:      []byte("abc"),
				DataBytes: 3,
			},
			{
				Plugin:    "protocol_ws",
				Direction: flow.ContentServerToClient,
				Kind:      "binary",
				Text:      false,
				Data:      []byte("xyz"),
				DataBytes: 3,
			},
			{
				Plugin:    "protocol_ws",
				Direction: flow.ContentClientToServer,
				Kind:      "text",
				Text:      true,
				DataBytes: 10,
				Truncated: true,
			},
		},
		ProtocolContentTruncated: true,
	})
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)

	// When 以较小的文本预算读取 flow
	result := callTool(t, session, map[string]any{
		"action":     flowActionGet,
		"id":         "flow-protocol",
		"body_bytes": 5,
	})
	if result.IsError {
		t.Fatalf("get 返回错误: %s", toolText(t, result))
	}
	var got struct {
		Flow expectedFlowView `json:"flow"`
	}
	if err := json.Unmarshal([]byte(toolText(t, result)), &got); err != nil {
		t.Fatalf("解析 get 结果: %v", err)
	}

	// Then 每条记录返回元数据与数据视图，文本总预算在记录间共享
	want := []expectedProtocolContentView{
		{
			Plugin:     "protocol_sse",
			Direction:  flow.ContentServerToClient,
			Kind:       "event",
			Attributes: map[string]string{"event": "message", "id": "7"},
			DataBytes:  6,
			Data: expectedBodySample{
				Encoding: bodyEncodingText, Text: "你", SampleBytes: 6, TextTruncated: true,
			},
		},
		{
			Plugin:    "protocol_ws",
			Direction: flow.ContentClientToServer,
			Kind:      "text",
			DataBytes: 3,
			Data: expectedBodySample{
				Encoding: bodyEncodingText, Text: "ab", SampleBytes: 3, TextTruncated: true,
			},
		},
		{
			Plugin:    "protocol_ws",
			Direction: flow.ContentServerToClient,
			Kind:      "binary",
			DataBytes: 3,
			Data: expectedBodySample{
				Encoding: bodyEncodingBinary, SampleBytes: 3,
			},
		},
		{
			Plugin:    "protocol_ws",
			Direction: flow.ContentClientToServer,
			Kind:      "text",
			DataBytes: 10,
			Truncated: true,
			Data: expectedBodySample{
				Encoding: bodyEncodingEmpty, SampleTruncated: true,
			},
		},
	}
	if !reflect.DeepEqual(got.Flow.ProtocolContent, want) {
		t.Fatalf("协议内容视图不一致:\n got = %+v\nwant = %+v", got.Flow.ProtocolContent, want)
	}
	if !got.Flow.ProtocolContentTruncated {
		t.Fatal("flow 协议内容截断标记丢失")
	}
}

func TestServer_FlowsGetAlwaysIncludesProtocolContentArray(t *testing.T) {
	fake := &fakeFlows{}
	fake.setDetail(flow.Flow{ID: "flow-empty"})
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)
	result := callTool(t, session, map[string]any{"action": flowActionGet, "id": "flow-empty"})
	if result.IsError {
		t.Fatalf("get 返回错误: %s", toolText(t, result))
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(toolText(t, result)), &top); err != nil {
		t.Fatalf("解析工具结果: %v", err)
	}
	var flowFields map[string]json.RawMessage
	if err := json.Unmarshal(top["flow"], &flowFields); err != nil {
		t.Fatalf("解析 flow 字段: %v", err)
	}
	raw, ok := flowFields["protocol_content"]
	if !ok {
		t.Fatal("flow 缺少 protocol_content 字段")
	}
	if string(raw) != "[]" {
		t.Fatalf("无协议内容时 protocol_content = %s, want []", raw)
	}
}

func TestServer_FlowsGetReturnsConnectionContext(t *testing.T) {
	fake := &fakeFlows{}
	connection := flow.Connection{
		ID:                "connection-mcp",
		DeviceMAC:         "AA:BB:CC:DD:EE:01",
		Host:              "example.com",
		Status:            flow.PhaseFailed,
		Error:             "上游连接失败",
		PhaseCount:        66,
		RequestCount:      51,
		PhasesTruncated:   true,
		RequestsTruncated: true,
		Phases: []flow.Phase{{
			ID: "phase-mcp", ConnectionID: "connection-mcp", Scope: flow.PhaseScopeConnection,
			Kind: flow.PhaseConnect, Status: flow.PhaseFailed, Sequence: 66,
			Error: "connection refused",
		}},
		Requests: []flow.Summary{{
			ID: "flow-mcp", ConnectionID: "connection-mcp", Scope: flow.ScopeRequest,
		}},
	}
	fake.setDetail(flow.Flow{
		ID: "flow-mcp", ConnectionID: "connection-mcp", Scope: flow.ScopeRequest,
		Connection: &connection,
	})
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)
	result := callTool(t, session, map[string]any{"action": flowActionGet, "id": "flow-mcp"})
	if result.IsError {
		t.Fatalf("get 返回错误: %s", toolText(t, result))
	}
	var got struct {
		Flow struct {
			ID           string           `json:"id"`
			ConnectionID string           `json:"connection_id"`
			Scope        flow.Scope       `json:"scope"`
			Connection   *flow.Connection `json:"connection"`
		} `json:"flow"`
	}
	if err := json.Unmarshal([]byte(toolText(t, result)), &got); err != nil {
		t.Fatalf("解析 get 结果: %v", err)
	}
	if got.Flow.ID != "flow-mcp" || got.Flow.ConnectionID != "connection-mcp" ||
		got.Flow.Scope != flow.ScopeRequest || got.Flow.Connection == nil {
		t.Fatalf("get 结果缺少连接上下文: %+v", got.Flow)
	}
	if got.Flow.Connection.PhaseCount != 66 || got.Flow.Connection.RequestCount != 51 ||
		!got.Flow.Connection.PhasesTruncated || !got.Flow.Connection.RequestsTruncated ||
		len(got.Flow.Connection.Phases) != 1 || got.Flow.Connection.Phases[0].Error != "connection refused" {
		t.Fatalf("连接上下文未完整透传: %+v", got.Flow.Connection)
	}
	if len(got.Flow.Connection.Requests) != 1 || got.Flow.Connection.Requests[0].ID != "flow-mcp" {
		t.Fatalf("同连接请求摘要未透传: %+v", got.Flow.Connection.Requests)
	}
}

func TestServer_FlowsToolErrors(t *testing.T) {
	// Given 一个可返回错误的 flow 服务和会话
	fake := &fakeFlows{getErr: errors.New("flow 不存在: missing")}
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)
	tests := []struct {
		name      string
		arguments map[string]any
		contains  string
		protocol  bool
	}{
		{name: "缺少 action", arguments: map[string]any{}, contains: "action", protocol: true},
		{name: "未知 action", arguments: map[string]any{"action": "delete"}, contains: "action", protocol: true},
		{name: "get 缺少 id", arguments: map[string]any{"action": flowActionGet}, contains: "id"},
		{name: "get body_bytes 非正数", arguments: map[string]any{"action": flowActionGet, "id": "x", "body_bytes": 0}, contains: "body_bytes"},
		{name: "list limit 非正数", arguments: map[string]any{"action": flowActionList, "limit": 0}, contains: "limit"},
		{name: "list since 非 RFC3339", arguments: map[string]any{"action": flowActionList, "since": "yesterday"}, contains: "since"},
		{name: "list until 非 RFC3339", arguments: map[string]any{"action": flowActionList, "until": "tomorrow"}, contains: "until"},
		{name: "get 携带 offset", arguments: map[string]any{"action": flowActionGet, "id": "x", "offset": 1}, contains: "offset"},
		{name: "get 携带 limit", arguments: map[string]any{"action": flowActionGet, "id": "x", "limit": 0}, contains: "limit"},
		{name: "get 透传不存在错误", arguments: map[string]any{"action": flowActionGet, "id": "missing"}, contains: "不存在"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			result, err := session.CallTool(ctx, &sdk.CallToolParams{Name: flowToolName, Arguments: tt.arguments})
			if tt.protocol {
				if err == nil {
					t.Fatalf("期望协议错误，得到工具结果: %+v", result)
				}
				if !strings.Contains(err.Error(), tt.contains) {
					t.Fatalf("协议错误 = %q，期望包含 %q", err.Error(), tt.contains)
				}
				return
			}
			if err != nil {
				t.Fatalf("期望工具错误，得到协议错误: %v", err)
			}
			if !result.IsError {
				t.Fatalf("期望错误，得到内容: %s", toolText(t, result))
			}
			if text := toolText(t, result); !strings.Contains(text, tt.contains) {
				t.Fatalf("错误文本 = %q，期望包含 %q", text, tt.contains)
			}
		})
	}
}

func TestServer_FlowsGetDoesNotLeakRawBodySamples(t *testing.T) {
	// Given 请求与响应分别带唯一原始样本的 flow
	requestSample := []byte("MCP-RAW-REQUEST-0123456789")
	responseSample := []byte("MCP-RAW-RESPONSE-9876543210")
	fake := &fakeFlows{}
	fake.setDetail(flow.Flow{
		ID:                 "flow-raw",
		Upstream:           "direct",
		UpstreamKind:       flow.UpstreamProxy,
		RequestBytes:       int64(len(requestSample)),
		RequestBodySample:  requestSample,
		ResponseBytes:      int64(len(responseSample)),
		ResponseBodySample: responseSample,
	})
	server := startTestServer(t, fake)
	session := connectTestClient(t, server, testToken)

	// When 读取 flow
	result := callTool(t, session, map[string]any{"action": flowActionGet, "id": "flow-raw"})
	if result.IsError {
		t.Fatalf("get 返回错误: %s", toolText(t, result))
	}

	// Then 输出只有正文对象，不夹带原始样本的 base64 字段
	text := toolText(t, result)
	if !strings.Contains(text, `"upstream_kind":"proxy"`) || !strings.Contains(text, `"upstream":"direct"`) {
		t.Fatal("详情缺少原始名称或出站类型")
	}
	for _, raw := range []string{
		base64.StdEncoding.EncodeToString(requestSample),
		base64.StdEncoding.EncodeToString(responseSample),
	} {
		if strings.Contains(text, raw) {
			t.Fatalf("工具结果包含原始正文 base64 %q: %s", raw, text)
		}
	}
	if !strings.Contains(text, `"request_body_sample":{"encoding":"text"`) {
		t.Fatalf("工具结果缺少请求正文对象: %s", text)
	}
	if !strings.Contains(text, `"response_body_sample":{"encoding":"text"`) {
		t.Fatalf("工具结果缺少响应正文对象: %s", text)
	}
}

func TestServer_UpdateAccessRevokesImmediately(t *testing.T) {
	// Given 以令牌 A 启动的端点
	server := startTestServer(t, &fakeFlows{})
	client := &http.Client{Timeout: 5 * time.Second}
	initializeBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`

	// When 将访问令牌替换为 B
	server.UpdateAccess(Access{Enabled: true, Listen: "127.0.0.1:0", Token: "replacement-token-0123456789"})

	// Then 旧令牌立即被拒绝
	oldRequest := newRawRequest(t, http.MethodPost, endpointOf(server), testToken, "application/json", initializeBody)
	oldResponse, err := client.Do(oldRequest)
	if err != nil {
		t.Fatal(err)
	}
	oldResponse.Body.Close()
	if oldResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("旧令牌状态码 = %d", oldResponse.StatusCode)
	}

	// And 新令牌可建立会话
	newSession := connectTestClient(t, server, "replacement-token-0123456789")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := newSession.ListTools(ctx, nil); err != nil {
		t.Fatalf("新令牌无法列出工具: %v", err)
	}

	// When 关闭访问
	server.UpdateAccess(Access{Enabled: false, Listen: "127.0.0.1:0", Token: "replacement-token-0123456789"})

	// Then 新令牌也被拒绝
	disabledRequest := newRawRequest(t, http.MethodPost, endpointOf(server), "replacement-token-0123456789", "application/json", initializeBody)
	disabledResponse, err := client.Do(disabledRequest)
	if err != nil {
		t.Fatal(err)
	}
	disabledResponse.Body.Close()
	if disabledResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("关闭后状态码 = %d", disabledResponse.StatusCode)
	}

	// When 访问快照要求不同的监听地址
	server.UpdateAccess(Access{Enabled: true, Listen: "127.0.0.2:8787", Token: "replacement-token-0123456789"})

	// Then 当前监听也拒绝请求，等待重启
	mismatchRequest := newRawRequest(t, http.MethodPost, endpointOf(server), "replacement-token-0123456789", "application/json", initializeBody)
	mismatchResponse, err := client.Do(mismatchRequest)
	if err != nil {
		t.Fatal(err)
	}
	mismatchResponse.Body.Close()
	if mismatchResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("监听不匹配状态码 = %d", mismatchResponse.StatusCode)
	}
}

func TestServer_CloseReleasesListener(t *testing.T) {
	// Given 一个监听随机端口的服务
	first, err := Start(Options{
		Listen:   "127.0.0.1:0",
		Token:    testToken,
		Version:  "test",
		Flows:    &fakeFlows{},
		Analysis: &fakeAnalysis{},
		Logger:   testLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	address := first.Addr()

	// When 关闭
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := first.Close(ctx); err != nil {
		t.Fatal(err)
	}

	// Then 相同地址可再次绑定
	second, err := Start(Options{
		Listen:   address,
		Token:    testToken,
		Version:  "test",
		Flows:    &fakeFlows{},
		Analysis: &fakeAnalysis{},
		Logger:   testLogger(),
	})
	if err != nil {
		t.Fatalf("重新绑定已释放地址: %v", err)
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer closeCancel()
		_ = second.Close(closeCtx)
	}()
}

func TestStart_RequiresFlowAndAnalysisDependencies(t *testing.T) {
	tests := []struct {
		name     string
		options  Options
		contains string
	}{
		{
			name:     "缺少 flow 查询依赖",
			options:  Options{Listen: "127.0.0.1:0", Token: testToken, Analysis: &fakeAnalysis{}},
			contains: "flow",
		},
		{
			name:     "缺少分析查询依赖",
			options:  Options{Listen: "127.0.0.1:0", Token: testToken, Flows: &fakeFlows{}},
			contains: "分析",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, err := Start(tt.options)
			if err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = server.Close(ctx)
				t.Fatal("期望启动失败")
			}
			if !strings.Contains(err.Error(), tt.contains) {
				t.Fatalf("错误 = %q，期望包含 %q", err.Error(), tt.contains)
			}
		})
	}
}
