package flow

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"
)

func sampleFlow() Flow {
	started := time.Date(2026, 1, 2, 3, 4, 5, 600_000_000, time.UTC)
	return Flow{
		ID:                 "flow-1",
		DeviceMAC:          "AA:BB:CC:DD:EE:FF",
		Protocol:           ProtocolH2,
		HostSource:         HostSourceFake,
		Host:               "example.com",
		Method:             "POST",
		Path:               "/v1/items?q=1",
		Status:             201,
		DurationMS:         1234,
		RequestBytes:       512,
		ResponseBytes:      4096,
		RequestHeaders:     http.Header{"Content-Type": {"application/json"}, "X-Multi": {"a", "b"}},
		ResponseHeaders:    http.Header{"Content-Type": {"text/plain"}},
		RequestBodySample:  []byte("request-body"),
		ResponseBodySample: []byte{0x00, 0x01, 0xff},
		Upstream:           "proxy-a",
		RouteID:            "route-1",
		StartedAt:          started,
		CompletedAt:        started.Add(1500 * time.Millisecond),
		Error:              "upstream reset",
		ProtocolContent: []ProtocolContent{{
			Plugin:     "protocol_sse",
			Direction:  ContentServerToClient,
			Kind:       "event",
			Text:       true,
			Attributes: map[string]string{"event": "message", "id": "7"},
			Data:       []byte("hello"),
			DataBytes:  7,
			Truncated:  true,
		}},
		ProtocolContentTruncated: true,
	}
}

func TestFlowJSON_UsesStableFieldNamesAndBase64Samples(t *testing.T) {
	// Given 一条包含全部语义字段的 flow
	original := sampleFlow()

	// When 序列化为 JSON
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("序列化 flow: %v", err)
	}

	// Then 字段名稳定且采样正文以 base64 表达
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("解析 JSON 字段: %v", err)
	}
	wantKeys := []string{
		"id", "device_mac", "protocol", "host_source", "host", "method", "path",
		"status", "duration_ms", "request_bytes", "response_bytes",
		"request_headers", "response_headers", "request_body_sample", "response_body_sample",
		"upstream", "route_id", "started_at", "completed_at", "error",
		"protocol_content", "protocol_content_truncated",
	}
	for _, key := range wantKeys {
		if _, ok := fields[key]; !ok {
			t.Errorf("JSON 缺少字段 %q", key)
		}
	}
	if len(fields) != len(wantKeys) {
		t.Errorf("JSON 字段数量 = %d, want %d", len(fields), len(wantKeys))
	}

	var requestBody string
	if err := json.Unmarshal(fields["request_body_sample"], &requestBody); err != nil {
		t.Fatalf("解析请求采样正文: %v", err)
	}
	if want := base64.StdEncoding.EncodeToString(original.RequestBodySample); requestBody != want {
		t.Errorf("请求采样正文 = %q, want %q", requestBody, want)
	}
	var responseBody string
	if err := json.Unmarshal(fields["response_body_sample"], &responseBody); err != nil {
		t.Fatalf("解析响应采样正文: %v", err)
	}
	if want := base64.StdEncoding.EncodeToString(original.ResponseBodySample); responseBody != want {
		t.Errorf("响应采样正文 = %q, want %q", responseBody, want)
	}

	var decoded Flow
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("反序列化 flow: %v", err)
	}
	if !reflect.DeepEqual(decoded, original) {
		t.Errorf("JSON 往返后 flow 不一致:\n got = %+v\nwant = %+v", decoded, original)
	}
}

func TestFlowEnums_JSONValues(t *testing.T) {
	cases := []struct {
		name  string
		value any
		want  string
	}{
		{"http1", ProtocolHTTP1, "http1"},
		{"h2", ProtocolH2, "h2"},
		{"websocket", ProtocolWebSocket, "websocket"},
		{"fake", HostSourceFake, "fake"},
		{"sni", HostSourceSNI, "sni"},
		{"host", HostSourceHost, "host"},
		{"ip_san", HostSourceIPSAN, "ip_san"},
		{"direct", UpstreamDirect, "direct"},
		{"client_to_server", ContentClientToServer, "client_to_server"},
		{"server_to_client", ContentServerToClient, "server_to_client"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatalf("序列化枚举: %v", err)
			}
			if got := string(raw); got != `"`+tc.want+`"` {
				t.Errorf("枚举 JSON = %s, want %q", got, tc.want)
			}
		})
	}
}
