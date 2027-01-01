package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

const (
	flowToolName = "flows"

	flowActionList  = "list"
	flowActionGet   = "get"
	flowActionStats = "stats"

	defaultFlowListLimit = 20
	defaultBodyBytes     = 16 << 10

	bodyEncodingText   = "text"
	bodyEncodingBinary = "binary"
	bodyEncodingEmpty  = "empty"
)

// UTF-8 首字节、续字节及受限第二字节的合法边界，用于判断截断尾部是否仍可补齐。
const (
	utf8ContinuationMin  = 0x80
	utf8ContinuationMax  = 0xBF
	utf8TwoByteLeadMin   = 0xC2
	utf8ThreeByteLeadMin = 0xE0
	utf8ThreeByteLeadMax = 0xEF
	utf8FourByteLeadMin  = 0xF0
	utf8FourByteLeadMax  = 0xF4
	utf8E0Lead           = utf8ThreeByteLeadMin
	utf8EDLead           = 0xED
	utf8F0Lead           = utf8FourByteLeadMin
	utf8F4Lead           = utf8FourByteLeadMax
	utf8E0SecondMin      = 0xA0
	utf8EDSecondMax      = 0x9F
	utf8F0SecondMin      = 0x90
	utf8F4SecondMax      = 0x8F
)

const serverInstructions = "只读抓包分析。flows 用于检索、查看与汇总已捕获请求；status、devices、clients、plugins 提供服务、设备、客户端与插件概览；diagnose 仅按当前配置本地模拟连接路径。所有工具只读，不提供抓包、配置、证书或脚本写操作；diagnose 不访问网络、不做 DNS 查询或连接测试。不要请求不需要的正文。"

type flowToolInput struct {
	Action    string `json:"action" jsonschema:"动作：list 查看最近 flow 摘要；get 按 id 查看单条 flow 的头、正文样本与协议内容；stats 汇总匹配 flow"`
	ID        string `json:"id,omitempty" jsonschema:"get 必填：flow id"`
	DeviceMAC string `json:"device_mac,omitempty" jsonschema:"list/stats 可选：设备 MAC，忽略大小写并精确匹配"`
	Host      string `json:"host,omitempty" jsonschema:"list/stats 可选：Host，忽略大小写并精确匹配"`
	Upstream  string `json:"upstream,omitempty" jsonschema:"list/stats 可选：上游名称，精确匹配"`
	Method    string `json:"method,omitempty" jsonschema:"list/stats 可选：HTTP 方法，忽略大小写并精确匹配"`
	Protocol  string `json:"protocol,omitempty" jsonschema:"list/stats 可选：协议，http1、h2 或 websocket"`
	Status    string `json:"status,omitempty" jsonschema:"list/stats 可选：状态码、状态类别（如 2xx）、error 或 failed"`
	Keyword   string `json:"keyword,omitempty" jsonschema:"list/stats 可选：搜索 Host 与 Path 的关键字"`
	Since     string `json:"since,omitempty" jsonschema:"list/stats 可选：RFC3339 起始时间，包含边界"`
	Until     string `json:"until,omitempty" jsonschema:"list/stats 可选：RFC3339 结束时间，不包含边界"`
	Offset    int    `json:"offset,omitempty" jsonschema:"list 可选：跳过条数，默认 0"`
	Limit     *int   `json:"limit,omitempty" jsonschema:"list 可选：返回条数；未提供时使用较小的默认值，最大值沿用管理面限制"`
	BodyBytes *int   `json:"body_bytes,omitempty" jsonschema:"get 可选：请求与响应各自返回的正文文本字节上限，协议内容合计共用同一预算；仅返回可读文本，压缩或二进制正文不返回内容"`
}

type flowListResult struct {
	Flows []flow.Summary `json:"flows"`
}

type flowGetResult struct {
	Flow flowDetail `json:"flow"`
}

type flowStatsResult struct {
	Stats flow.Stats `json:"stats"`
}

type flowDetail struct {
	flow.Flow
	RequestBodySample  bodySampleView        `json:"request_body_sample"`
	ResponseBodySample bodySampleView        `json:"response_body_sample"`
	ProtocolContent    []protocolContentView `json:"protocol_content"`
}

type bodySampleView struct {
	Encoding        string `json:"encoding"`
	Text            string `json:"text,omitempty"`
	SampleBytes     int    `json:"sample_bytes"`
	SampleTruncated bool   `json:"sample_truncated"`
	TextTruncated   bool   `json:"text_truncated"`
}

type protocolContentView struct {
	Plugin     string                `json:"plugin"`
	Direction  flow.ContentDirection `json:"direction"`
	Kind       string                `json:"kind"`
	Attributes map[string]string     `json:"attributes,omitempty"`
	DataBytes  int64                 `json:"data_bytes"`
	Truncated  bool                  `json:"truncated,omitempty"`
	Data       bodySampleView        `json:"data"`
}

func flowToolDescription() string {
	return fmt.Sprintf(
		"只读分析已捕获的连接与请求。action=list 返回最近 flow 摘要（含连接 ID 与记录范围），默认 %d 条，可按设备 MAC、Host、上游、方法、协议、状态、关键字与时间过滤，并用 offset/limit 翻页；action=get 按 id 返回单条 flow 的头、路由、正文样本、连接阶段与协议内容（如 WebSocket/SSE），默认请求与响应各自、协议内容合计最多 %d 字节可读文本，可用 body_bytes 调整；action=stats 按相同过滤条件汇总全部匹配 flow，不分页且不接受 offset/limit。压缩或二进制正文只报告样本长度，不返回内容。该工具不会修改配置、flow 或捕获状态。",
		defaultFlowListLimit,
		defaultBodyBytes,
	)
}

func flowToolInputSchema() (*jsonschema.Schema, error) {
	schema, err := jsonschema.For[flowToolInput](nil)
	if err != nil {
		return nil, fmt.Errorf("生成 flows 工具 schema: %w", err)
	}
	action, ok := schema.Properties["action"]
	if !ok {
		return nil, fmt.Errorf("flows 工具 schema 缺少 action")
	}
	action.Enum = []any{flowActionList, flowActionGet, flowActionStats}
	protocol, ok := schema.Properties["protocol"]
	if !ok {
		return nil, fmt.Errorf("flows 工具 schema 缺少 protocol")
	}
	protocol.Enum = []any{
		string(flow.ProtocolHTTP1),
		string(flow.ProtocolH2),
		string(flow.ProtocolWebSocket),
	}
	return schema, nil
}

func (s *Server) handleFlows(ctx context.Context, _ *sdk.CallToolRequest, input flowToolInput) (*sdk.CallToolResult, any, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	switch input.Action {
	case flowActionList:
		result, err := s.listFlows(input)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(result)
	case flowActionGet:
		result, err := s.getFlow(input)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(result)
	case flowActionStats:
		result, err := s.statsFlows(ctx, input)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(result)
	default:
		return nil, nil, fmt.Errorf("action 必须为 %q、%q 或 %q", flowActionList, flowActionGet, flowActionStats)
	}
}

func (s *Server) listFlows(input flowToolInput) (flowListResult, error) {
	if input.Limit != nil && *input.Limit <= 0 {
		return flowListResult{}, fmt.Errorf("limit 必须为正整数")
	}
	query, err := flowQuery(input)
	if err != nil {
		return flowListResult{}, err
	}
	query.Offset = input.Offset
	query.Limit = defaultFlowListLimit
	if input.Limit != nil {
		query.Limit = *input.Limit
	}
	flows, err := s.flows.ListFlows(query)
	if err != nil {
		return flowListResult{}, err
	}
	if flows == nil {
		flows = []flow.Summary{}
	}
	return flowListResult{Flows: flows}, nil
}

func (s *Server) statsFlows(ctx context.Context, input flowToolInput) (flowStatsResult, error) {
	if input.Offset != 0 || input.Limit != nil {
		return flowStatsResult{}, errors.New("stats 不支持 offset 或 limit 分页")
	}
	query, err := flowQuery(input)
	if err != nil {
		return flowStatsResult{}, err
	}
	stats, err := s.flows.FlowStats(ctx, query)
	if err != nil {
		return flowStatsResult{}, err
	}
	if stats.Statuses == nil {
		stats.Statuses = map[string]int64{}
	}
	return flowStatsResult{Stats: stats}, nil
}

func flowQuery(input flowToolInput) (flow.Query, error) {
	since, err := parseFlowTime("since", input.Since)
	if err != nil {
		return flow.Query{}, err
	}
	until, err := parseFlowTime("until", input.Until)
	if err != nil {
		return flow.Query{}, err
	}
	return flow.Query{
		DeviceMAC: input.DeviceMAC,
		Host:      input.Host,
		Upstream:  input.Upstream,
		Method:    input.Method,
		Protocol:  flow.Protocol(input.Protocol),
		Status:    input.Status,
		Keyword:   input.Keyword,
		Since:     since,
		Until:     until,
	}, nil
}

func (s *Server) getFlow(input flowToolInput) (flowGetResult, error) {
	if input.Offset != 0 || input.Limit != nil {
		return flowGetResult{}, errors.New("get 不支持 offset 或 limit 分页")
	}
	id := strings.TrimSpace(input.ID)
	if id == "" {
		return flowGetResult{}, fmt.Errorf("id 必填")
	}
	if input.BodyBytes != nil && *input.BodyBytes <= 0 {
		return flowGetResult{}, fmt.Errorf("body_bytes 必须为正整数")
	}
	bodyBytes := defaultBodyBytes
	if input.BodyBytes != nil {
		bodyBytes = *input.BodyBytes
	}
	found, err := s.flows.GetFlow(id)
	if err != nil {
		return flowGetResult{}, err
	}
	protocolContent := buildProtocolContentViews(found.ProtocolContent, bodyBytes)
	found.ProtocolContent = nil
	return flowGetResult{Flow: flowDetail{
		Flow:               found,
		RequestBodySample:  classifyBodySample(found.RequestBodySample, found.RequestHeaders, found.RequestBytes, bodyBytes),
		ResponseBodySample: classifyBodySample(found.ResponseBodySample, found.ResponseHeaders, found.ResponseBytes, bodyBytes),
		ProtocolContent:    protocolContent,
	}}, nil
}

func parseFlowTime(field, raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s 必须为 RFC3339 时间", field)
	}
	return parsed, nil
}

func classifyBodySample(sample []byte, headers http.Header, totalBytes int64, budget int) bodySampleView {
	view := bodySampleView{
		SampleBytes:     len(sample),
		SampleTruncated: totalBytes > int64(len(sample)),
	}
	if len(sample) == 0 {
		view.Encoding = bodyEncodingEmpty
		return view
	}
	if contentEncoding(headers) {
		view.Encoding = bodyEncodingBinary
		return view
	}
	// 正文性质按完整存储样本判定，避免预算只截到二进制前缀时误报为 text。
	if !isTextSample(sample, view.SampleTruncated) {
		view.Encoding = bodyEncodingBinary
		return view
	}
	limit := budget
	if limit > len(sample) {
		limit = len(sample)
	}
	data := trimIncompleteUTF8(sample[:limit])
	if !utf8.Valid(data) {
		view.Encoding = bodyEncodingBinary
		return view
	}
	view.Encoding = bodyEncodingText
	view.Text = string(data)
	view.TextTruncated = len(data) < len(sample)
	return view
}

func buildProtocolContentViews(records []flow.ProtocolContent, budget int) []protocolContentView {
	views := make([]protocolContentView, 0, len(records))
	remaining := budget
	for _, record := range records {
		data := classifyProtocolContentData(record.Data, record.DataBytes, record.Text, remaining)
		remaining -= len(data.Text)
		if remaining < 0 {
			remaining = 0
		}
		views = append(views, protocolContentView{
			Plugin:     record.Plugin,
			Direction:  record.Direction,
			Kind:       record.Kind,
			Attributes: record.Attributes,
			DataBytes:  record.DataBytes,
			Truncated:  record.Truncated,
			Data:       data,
		})
	}
	return views
}

func classifyProtocolContentData(sample []byte, dataBytes int64, textAllowed bool, budget int) bodySampleView {
	if dataBytes < int64(len(sample)) {
		dataBytes = int64(len(sample))
	}
	view := bodySampleView{
		SampleBytes:     len(sample),
		SampleTruncated: dataBytes > int64(len(sample)),
	}
	if len(sample) == 0 {
		view.Encoding = bodyEncodingEmpty
		return view
	}
	if !textAllowed || !isTextSample(sample, view.SampleTruncated) {
		view.Encoding = bodyEncodingBinary
		return view
	}
	if budget < 0 {
		budget = 0
	}
	limit := budget
	if limit > len(sample) {
		limit = len(sample)
	}
	data := trimIncompleteUTF8(sample[:limit])
	if !utf8.Valid(data) {
		view.Encoding = bodyEncodingBinary
		return view
	}
	view.Encoding = bodyEncodingText
	view.Text = string(data)
	view.TextTruncated = len(data) < len(sample)
	return view
}

func isTextSample(sample []byte, sampleTruncated bool) bool {
	if !sampleTruncated {
		return utf8.Valid(sample) && validText(sample)
	}
	data := trimIncompleteUTF8(sample)
	return utf8.Valid(data) && validText(data)
}

func contentEncoding(headers http.Header) bool {
	encoding := strings.TrimSpace(headers.Get("Content-Encoding"))
	return encoding != "" && !strings.EqualFold(encoding, "identity")
}

func trimIncompleteUTF8(data []byte) []byte {
	if utf8.Valid(data) {
		return data
	}
	for index := 0; index < len(data); {
		r, size := utf8.DecodeRune(data[index:])
		if r == utf8.RuneError && size == 1 {
			if isIncompleteUTF8Suffix(data[index:]) {
				return data[:index]
			}
			return data
		}
		index += size
	}
	return data
}

func isIncompleteUTF8Suffix(suffix []byte) bool {
	if len(suffix) == 0 || len(suffix) >= utf8.UTFMax || utf8.FullRune(suffix) {
		return false
	}
	lead := suffix[0]
	switch {
	case lead >= utf8TwoByteLeadMin && lead < utf8ThreeByteLeadMin:
		return len(suffix) == 1
	case lead >= utf8ThreeByteLeadMin && lead <= utf8ThreeByteLeadMax:
		switch len(suffix) {
		case 1:
			return true
		case 2:
			return validUTF8SecondByte(lead, suffix[1])
		default:
			return false
		}
	case lead >= utf8FourByteLeadMin && lead <= utf8FourByteLeadMax:
		switch len(suffix) {
		case 1:
			return true
		case 2:
			return validUTF8SecondByte(lead, suffix[1])
		case 3:
			return validUTF8SecondByte(lead, suffix[1]) && isUTF8Continuation(suffix[2])
		default:
			return false
		}
	default:
		return false
	}
}

func validUTF8SecondByte(lead, second byte) bool {
	if !isUTF8Continuation(second) {
		return false
	}
	switch lead {
	case utf8E0Lead:
		return second >= utf8E0SecondMin
	case utf8EDLead:
		return second <= utf8EDSecondMax
	case utf8F0Lead:
		return second >= utf8F0SecondMin
	case utf8F4Lead:
		return second <= utf8F4SecondMax
	default:
		return true
	}
}

func isUTF8Continuation(b byte) bool {
	return b >= utf8ContinuationMin && b <= utf8ContinuationMax
}

func validText(data []byte) bool {
	for _, r := range string(data) {
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}

func jsonToolResult(value any) (*sdk.CallToolResult, any, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, nil, fmt.Errorf("编码工具结果: %w", err)
	}
	text := strings.TrimSuffix(buffer.String(), "\n")
	return &sdk.CallToolResult{
		Content: []sdk.Content{&sdk.TextContent{Text: text}},
	}, nil, nil
}
