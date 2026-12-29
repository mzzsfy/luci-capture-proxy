package manager

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

type managerMCPAuthTransport struct {
	token string
	base  http.RoundTripper
}

func (t managerMCPAuthTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(clone)
}

func connectManagerMCP(t *testing.T, listen, token string) *sdk.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	client := sdk.NewClient(&sdk.Implementation{Name: "manager-test-client", Version: "test"}, nil)
	session, err := client.Connect(ctx, &sdk.StreamableClientTransport{
		Endpoint: "http://" + listen + "/mcp",
		HTTPClient: &http.Client{
			Transport: managerMCPAuthTransport{token: token, base: http.DefaultTransport},
			Timeout:   5 * time.Second,
		},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("连接 manager MCP: %v", err)
	}
	t.Cleanup(func() {
		if err := session.Close(); err != nil {
			t.Errorf("关闭 manager MCP 会话: %v", err)
		}
	})
	return session
}

func managerMCPText(t *testing.T, session *sdk.ClientSession, arguments map[string]any) string {
	t.Helper()
	return managerMCPTool(t, session, "flows", arguments)
}

func managerMCPTool(t *testing.T, session *sdk.ClientSession, name string, arguments map[string]any) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := session.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		t.Fatalf("调用 manager MCP %s: %v", name, err)
	}
	if result.IsError {
		t.Fatalf("manager MCP %s 返回工具错误: %+v", name, result.Content)
	}
	if len(result.Content) != 1 {
		t.Fatalf("manager MCP 内容块数 = %d", len(result.Content))
	}
	text, ok := result.Content[0].(*sdk.TextContent)
	if !ok {
		t.Fatalf("manager MCP 内容类型 = %T", result.Content[0])
	}
	return text.Text
}

func TestManager_MCP_ListAndGetUseManagerFlowAbstraction(t *testing.T) {
	// Given 运行中的 manager 与一条带正文样本的 flow
	cfg := testBaseConfig(t)
	port := freeMCPPort(t)
	cfg.MCP.Enabled = true
	cfg.MCP.Listen = mcpListenForPort(port)
	cfg.MCP.Token = "mcp-token-0123456789"
	env := startTestManager(t, cfg)
	if !env.m.flows.Record(flow.Flow{
		DeviceMAC:          "aa:bb:cc:dd:ee:01",
		Protocol:           flow.ProtocolHTTP1,
		HostSource:         flow.HostSourceHost,
		Host:               "example.com",
		Method:             http.MethodGet,
		Path:               "/api/items",
		Status:             http.StatusOK,
		RequestBytes:       11,
		ResponseBytes:      8,
		RequestBodySample:  []byte("hello world"),
		ResponseBodySample: []byte("response"),
		Upstream:           flow.UpstreamDirect,
		StartedAt:          time.Now().Add(-time.Second),
	}) {
		t.Fatal("记录 flow 失败")
	}
	waitFor(t, 2*time.Second, func() bool {
		flows, err := env.m.flows.List(flow.Query{})
		return err == nil && len(flows) == 1
	}, "flow 异步入库")

	session := connectManagerMCP(t, cfg.MCP.Listen, cfg.MCP.Token)

	// When AI 先按非规范 MAC/Host 查询摘要
	rawList := managerMCPText(t, session, map[string]any{
		"action":     "list",
		"device_mac": "AA:BB:CC:DD:EE:01",
		"host":       "Example.COM",
		"limit":      5,
	})
	var list struct {
		Flows []struct {
			ID string `json:"id"`
		} `json:"flows"`
	}
	if err := json.Unmarshal([]byte(rawList), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Flows) != 1 || list.Flows[0].ID == "" {
		t.Fatalf("MCP list 结果 = %s", rawList)
	}

	// And 再取详情
	rawGet := managerMCPText(t, session, map[string]any{
		"action":     "get",
		"id":         list.Flows[0].ID,
		"body_bytes": 4,
	})
	var got struct {
		Flow struct {
			RequestHeaders    map[string][]string `json:"request_headers"`
			RequestBodySample struct {
				Encoding      string `json:"encoding"`
				Text          string `json:"text"`
				TextTruncated bool   `json:"text_truncated"`
			} `json:"request_body_sample"`
			ResponseBodySample struct {
				Encoding      string `json:"encoding"`
				Text          string `json:"text"`
				TextTruncated bool   `json:"text_truncated"`
			} `json:"response_body_sample"`
		} `json:"flow"`
	}
	if err := json.Unmarshal([]byte(rawGet), &got); err != nil {
		t.Fatal(err)
	}

	// Then 摘要经 manager 归一化匹配，详情按正文预算返回文本
	if got.Flow.RequestBodySample.Encoding != "text" ||
		got.Flow.RequestBodySample.Text != "hell" ||
		!got.Flow.RequestBodySample.TextTruncated {
		t.Fatalf("MCP get 请求正文 = %s", rawGet)
	}
	if got.Flow.ResponseBodySample.Encoding != "text" ||
		got.Flow.ResponseBodySample.Text != "resp" ||
		!got.Flow.ResponseBodySample.TextTruncated {
		t.Fatalf("MCP get 响应正文 = %s", rawGet)
	}
	if !strings.Contains(rawGet, `"request_headers"`) || !strings.Contains(rawGet, `"response_headers"`) {
		t.Fatalf("MCP get 缺少头部: %s", rawGet)
	}
}
