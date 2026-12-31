package protocolsse

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

const (
	testDataBudget   = 1024
	testRecordBudget = 16
)

func testMeta() plugin.CaptureMeta {
	headers := make(http.Header)
	headers.Set("Content-Type", "text/event-stream")
	return plugin.CaptureMeta{
		Kind:            plugin.CaptureStreamHTTPResponse,
		ResponseHeaders: headers,
	}
}

func testLimits() plugin.CaptureLimits {
	return plugin.CaptureLimits{
		MaxDataBytes: testDataBudget,
		MaxRecords:   testRecordBudget,
	}
}

func collect(t *testing.T, limits plugin.CaptureLimits, chunks ...string) []plugin.CaptureRecord {
	t.Helper()
	stream := Definition().Plugin.OpenStream(testMeta(), limits)
	if stream == nil {
		t.Fatal("匹配的响应应返回解析流")
	}
	for _, chunk := range chunks {
		stream.Write([]byte(chunk))
	}
	return stream.Finish()
}

func requireRecord(t *testing.T, record plugin.CaptureRecord, wantData string, wantDataBytes int64, wantTruncated bool, wantAttributes map[string]string) {
	t.Helper()
	if record.Kind != "event" || !record.Text {
		t.Fatalf("记录类型错误: %+v", record)
	}
	if got := string(record.Data); got != wantData {
		t.Fatalf("Data = %q, 期望 %q", got, wantData)
	}
	if record.DataBytes != wantDataBytes {
		t.Fatalf("DataBytes = %d, 期望 %d", record.DataBytes, wantDataBytes)
	}
	if record.Truncated != wantTruncated {
		t.Fatalf("Truncated = %v, 期望 %v", record.Truncated, wantTruncated)
	}
	if !reflect.DeepEqual(record.Attributes, wantAttributes) {
		t.Fatalf("Attributes = %#v, 期望 %#v", record.Attributes, wantAttributes)
	}
}

func TestDefinition(t *testing.T) {
	// Given 内置插件定义
	def := Definition()
	// Then 元数据固定且实现已注册
	if def.ID != "protocol_sse" ||
		def.Name != "SSE 事件解析" ||
		def.Version != "1.0.0" ||
		def.Description != "解析 text/event-stream 的 data、event 与 id 字段；不解析压缩响应" ||
		def.Source != "luci-capture-proxy 内置" {
		t.Fatalf("插件元数据不符: %+v", def)
	}
	if def.Plugin == nil {
		t.Fatal("插件缺少实现")
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("插件定义非法: %v", err)
	}
	registered := false
	for _, builtin := range plugin.CaptureBuiltins() {
		if builtin.ID == def.ID {
			registered = true
			break
		}
	}
	if !registered {
		t.Fatal("protocol_sse 未注册为内置插件")
	}
}

func TestStream_EventWithFields_EmitsRecord(t *testing.T) {
	// Given 带 event、id、data 的完整事件
	// When 解析并结束流
	records := collect(t, testLimits(), "event: greeting\nid: 7\ndata: hello\n\n")
	// Then 返回一条完整记录
	if len(records) != 1 {
		t.Fatalf("记录数 = %d, 期望 1", len(records))
	}
	requireRecord(t, records[0], "hello", 5, false, map[string]string{
		"event": "greeting",
		"id":    "7",
	})
}

func TestStream_CommentsAndUnknownFields_AreIgnored(t *testing.T) {
	// Given 只有注释与未知字段的事件块，以及随后带 data 的事件
	input := ": keep-alive\n" +
		": data: hidden\n" +
		"unknown: value\n" +
		"retry: 1000\n" +
		"no-colon-unknown\n" +
		"\n" +
		"data: visible\n" +
		"\n"
	// When 解析
	records := collect(t, testLimits(), input)
	// Then 无 data 的事件块不派发，未知字段不影响事件内容
	if len(records) != 1 {
		t.Fatalf("记录数 = %d, 期望 1", len(records))
	}
	requireRecord(t, records[0], "visible", 7, false, map[string]string{"event": "message"})
}

func TestStream_MultilineData_JoinedWithNewline(t *testing.T) {
	// Given 多行 data，包含无冒号行与仅去掉一个前导空格的值
	input := "data: line1\n" +
		"data:line2\n" +
		"data:  line3\n" +
		"\n"
	// When 解析
	records := collect(t, testLimits(), input)
	// Then data 用换行连接，第二个前导空格保留
	if len(records) != 1 {
		t.Fatalf("记录数 = %d, 期望 1", len(records))
	}
	requireRecord(t, records[0], "line1\nline2\n line3", 18, false, map[string]string{"event": "message"})
}

func TestStream_EmptyDataField_DispatchesEvent(t *testing.T) {
	// Given 不同写法的空 data 字段
	cases := []struct {
		name       string
		input      string
		wantRecord bool
	}{
		{name: "带冒号", input: "data:\n\n", wantRecord: true},
		{name: "无冒号", input: "data\n\n", wantRecord: true},
		{name: "冒号后一个空格", input: "data: \n\n", wantRecord: true},
		{name: "仅 event 无 data", input: "event: only\n\n", wantRecord: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// When 解析
			records := collect(t, testLimits(), tc.input)
			// Then 仅出现 data 字段的事件才派发，空 data 也派发
			if !tc.wantRecord {
				if len(records) != 0 {
					t.Fatalf("记录数 = %d, 期望 0", len(records))
				}
				return
			}
			if len(records) != 1 {
				t.Fatalf("记录数 = %d, 期望 1", len(records))
			}
			requireRecord(t, records[0], "", 0, false, map[string]string{"event": "message"})
		})
	}
}

func TestStream_EventType_ResetsAfterDispatch(t *testing.T) {
	// Given 显式事件、空 event、缺省 event、仅 event 的事件块、后置 event 和无冒号 event
	input := "event: first\ndata: a\n\n" +
		"event: \ndata: b\n\n" +
		"data: c\n\n" +
		"event: stale\n\n" +
		"data: d\n\n" +
		"data: e\nevent: late\n\n" +
		"event\n" +
		"data: f\n\n"
	// When 解析
	records := collect(t, testLimits(), input)
	// Then 每块使用自己的 event，缺省或空值回退为 message
	if len(records) != 6 {
		t.Fatalf("记录数 = %d, 期望 6", len(records))
	}
	wantEvents := []string{"first", "message", "message", "message", "late", "message"}
	wantData := []string{"a", "b", "c", "d", "e", "f"}
	for index, record := range records {
		requireRecord(t, record, wantData[index], int64(len(wantData[index])), false, map[string]string{"event": wantEvents[index]})
	}
}

func TestStream_ID_PersistsResetsAndIgnoresInvalidValues(t *testing.T) {
	// Given 多个事件块，包含继承、空 id、含 NUL 的 id、后置 id 与仅 id 的事件块
	input := "id: 1\n" +
		"data: first\n\n" +
		"data: second\n\n" +
		"id:\n" +
		"data: third\n\n" +
		"id: bad\x00id\n" +
		"data: fourth\n\n" +
		"data: fifth\n" +
		"id: final\n\n" +
		"data: sixth\n\n" +
		"id: only\n\n" +
		"data: seventh\n\n"
	// When 解析
	records := collect(t, testLimits(), input)
	// Then id 持久，空值重置 id，含 NUL 的值不覆盖当前 id
	if len(records) != 7 {
		t.Fatalf("记录数 = %d, 期望 7", len(records))
	}
	wantIDs := []string{"1", "1", "", "", "final", "final", "only"}
	wantData := []string{"first", "second", "third", "fourth", "fifth", "sixth", "seventh"}
	for index, record := range records {
		attributes := map[string]string{"event": "message"}
		if wantIDs[index] != "" {
			attributes["id"] = wantIDs[index]
		}
		requireRecord(t, record, wantData[index], int64(len(wantData[index])), false, attributes)
	}
}

func TestStream_ByteChunks_CRLFAndUTF8Boundaries(t *testing.T) {
	// Given 含多字节 UTF-8 与 CRLF 的事件，按单字节分块写入
	stream := Definition().Plugin.OpenStream(testMeta(), testLimits())
	if stream == nil {
		t.Fatal("匹配的响应应返回解析流")
	}
	payload := []byte("data: 你好\r\nevent: 消息\r\ndata: 世界\r\n\r\n")
	// When 逐字节写入
	stream.Write(nil)
	stream.Write([]byte{})
	for _, b := range payload {
		stream.Write([]byte{b})
	}
	records := stream.Finish()
	// Then CRLF 与 UTF-8 字符都能跨块正确解析
	if len(records) != 1 {
		t.Fatalf("记录数 = %d, 期望 1", len(records))
	}
	requireRecord(t, records[0], "你好\n世界", 13, false, map[string]string{"event": "消息"})
}

func TestStream_LeadingBOM_IsIgnored(t *testing.T) {
	// Given 流首的 UTF-8 BOM 被拆到多个块
	// When 解析
	records := collect(t, testLimits(), "\xEF", "\xBB", "\xBFdata: bom\n\n")
	// Then BOM 不进入字段名或数据
	if len(records) != 1 {
		t.Fatalf("记录数 = %d, 期望 1", len(records))
	}
	requireRecord(t, records[0], "bom", 3, false, map[string]string{"event": "message"})
}

func TestStream_CarriageReturnLineEndings(t *testing.T) {
	// Given 只用 CR 作为行结束符的事件
	// When 解析
	records := collect(t, testLimits(), "data: a\rdata: b\r\r")
	// Then CR 也按行结束符处理
	if len(records) != 1 {
		t.Fatalf("记录数 = %d, 期望 1", len(records))
	}
	requireRecord(t, records[0], "a\nb", 3, false, map[string]string{"event": "message"})
}

func TestStream_UnfinishedEvent_IsDiscardedAtEOF(t *testing.T) {
	// Given 流结束时尚未以空行结束的事件
	cases := []struct {
		name       string
		input      string
		wantRecord int
	}{
		{name: "有行结束符", input: "data: unfinished\n", wantRecord: 0},
		{name: "无行结束符", input: "data: unfinished", wantRecord: 0},
		{name: "仅事件字段", input: "event: pending\n", wantRecord: 0},
		{name: "完整事件后的未完成事件", input: "data: done\n\ndata: unfinished", wantRecord: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// When 解析并结束流
			records := collect(t, testLimits(), tc.input)
			// Then 只返回已由空行派发的事件
			if len(records) != tc.wantRecord {
				t.Fatalf("记录数 = %d, 期望 %d", len(records), tc.wantRecord)
			}
			if tc.wantRecord == 1 {
				requireRecord(t, records[0], "done", 4, false, map[string]string{"event": "message"})
			}
		})
	}
}

func TestStream_DataBudget_TruncatesRecordData(t *testing.T) {
	// Given 数据预算小于事件数据，以及按 UTF-8 字符边界截断的情况
	cases := []struct {
		name          string
		budget        int
		input         string
		wantData      string
		wantDataBytes int64
	}{
		{name: "ASCII 截断", budget: 4, input: "data: abcdef\n\n", wantData: "abcd", wantDataBytes: 6},
		{name: "UTF-8 不返回半个字符", budget: 3, input: "data: a你b\n\n", wantData: "a", wantDataBytes: 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// When 解析
			records := collect(t, plugin.CaptureLimits{MaxDataBytes: tc.budget, MaxRecords: testRecordBudget}, tc.input)
			// Then Data 是预算内前缀，DataBytes 记录完整值，Truncated 标记截断
			if len(records) != 1 {
				t.Fatalf("记录数 = %d, 期望 1", len(records))
			}
			requireRecord(t, records[0], tc.wantData, tc.wantDataBytes, true, map[string]string{"event": "message"})
		})
	}
}

func TestStream_LongDataLine_IsTruncatedNotDropped(t *testing.T) {
	// Given 超过预算很长的单行 data
	const longLineBytes = 1 << 20
	longData := strings.Repeat("x", longLineBytes)
	// When 解析
	records := collect(t, plugin.CaptureLimits{MaxDataBytes: 8, MaxRecords: testRecordBudget}, "data: "+longData+"\n\n")
	// Then 仍派发事件，Data 为预算前缀，DataBytes 为完整长度
	if len(records) != 1 {
		t.Fatalf("记录数 = %d, 期望 1", len(records))
	}
	requireRecord(t, records[0], strings.Repeat("x", 8), longLineBytes, true, map[string]string{"event": "message"})
}

func TestStream_RecordLimit_DropsAdditionalEvents(t *testing.T) {
	// Given 记录上限为 2，且前置多个无 data 的事件块
	input := "event: ignored\n\n" +
		"event: also-ignored\n\n" +
		"data: one\n\n" +
		"data: two\n\n" +
		"data: three\n\n"
	// When 解析
	records := collect(t, plugin.CaptureLimits{MaxDataBytes: testDataBudget, MaxRecords: 2}, input)
	// Then 只返回前两条事件记录
	if len(records) != 2 {
		t.Fatalf("记录数 = %d, 期望 2", len(records))
	}
	requireRecord(t, records[0], "one", 3, false, map[string]string{"event": "message"})
	requireRecord(t, records[1], "two", 3, false, map[string]string{"event": "message"})
}

func TestStream_ExhaustedDataBudget_KeepsMetadataRecords(t *testing.T) {
	// Given 数据预算只够第一条事件
	input := "event: a\nid: x\ndata: abc\n\n" +
		"event: b\ndata: def\n\n" +
		"event: c\ndata: ghi\n\n"
	// When 解析
	records := collect(t, plugin.CaptureLimits{MaxDataBytes: 3, MaxRecords: 3}, input)
	// Then 预算耗尽后仍派发元数据记录，Data 为空且 DataBytes 保留完整值
	if len(records) != 3 {
		t.Fatalf("记录数 = %d, 期望 3", len(records))
	}
	requireRecord(t, records[0], "abc", 3, false, map[string]string{"event": "a", "id": "x"})
	requireRecord(t, records[1], "", 3, true, map[string]string{"event": "b", "id": "x"})
	requireRecord(t, records[2], "", 3, true, map[string]string{"event": "c", "id": "x"})
}

func TestStream_LongAttribute_TruncatedToValidUTF8Prefix(t *testing.T) {
	// Given 超过属性上限且末尾为多字节字符的 event 与 id
	longValue := strings.Repeat("a", 255) + "你"
	input := "event: " + longValue + "\n" +
		"id: " + longValue + "\n" +
		"data: x\n\n"
	// When 解析
	records := collect(t, testLimits(), input)
	// Then 属性值有上限，截断后仍是合法 UTF-8 前缀
	if len(records) != 1 {
		t.Fatalf("记录数 = %d, 期望 1", len(records))
	}
	wantAttributes := map[string]string{
		"event": strings.Repeat("a", 255),
		"id":    strings.Repeat("a", 255),
	}
	requireRecord(t, records[0], "x", 1, false, wantAttributes)
	if !utf8.ValidString(records[0].Attributes["event"]) || !utf8.ValidString(records[0].Attributes["id"]) {
		t.Fatal("截断后的属性值必须是合法 UTF-8")
	}
}

func TestOpenStream_Matching(t *testing.T) {
	// Given 不同的响应头、流类型与额度
	cases := []struct {
		name   string
		mutate func(*plugin.CaptureMeta)
		limits plugin.CaptureLimits
		want   bool
	}{
		{name: "标准事件流", mutate: func(*plugin.CaptureMeta) {}, limits: testLimits(), want: true},
		{
			name: "带字符集且大小写不敏感",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Set("Content-Type", "TEXT/EVENT-STREAM; charset=UTF-8")
			},
			limits: testLimits(),
			want:   true,
		},
		{
			name: "其他媒体类型",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Set("Content-Type", "application/json")
			},
			limits: testLimits(),
			want:   false,
		},
		{
			name: "缺少媒体类型",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Del("Content-Type")
			},
			limits: testLimits(),
			want:   false,
		},
		{
			name: "媒体类型参数无法解析",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Set("Content-Type", "text/event-stream; charset")
			},
			limits: testLimits(),
			want:   false,
		},
		{
			name: "重复媒体类型头",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Add("Content-Type", "text/event-stream")
			},
			limits: testLimits(),
			want:   false,
		},
		{
			name: "非 HTTP 响应流",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.Kind = plugin.CaptureStreamWebSocketServerToClient
			},
			limits: testLimits(),
			want:   false,
		},
		{
			name: "identity 编码",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Set("Content-Encoding", "identity")
			},
			limits: testLimits(),
			want:   true,
		},
		{
			name: "空编码头",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Set("Content-Encoding", "")
			},
			limits: testLimits(),
			want:   true,
		},
		{
			name: "逗号分隔的身份编码与空白",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Set("Content-Encoding", " Identity , identity ")
			},
			limits: testLimits(),
			want:   true,
		},
		{
			name: "多个身份编码头",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Add("Content-Encoding", "identity")
				meta.ResponseHeaders.Add("Content-Encoding", "IDENTITY")
			},
			limits: testLimits(),
			want:   true,
		},
		{
			name: "单个压缩编码",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Set("Content-Encoding", "gzip")
			},
			limits: testLimits(),
			want:   false,
		},
		{
			name: "逗号列表含压缩编码",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Set("Content-Encoding", "identity, br")
			},
			limits: testLimits(),
			want:   false,
		},
		{
			name: "多个编码头含压缩编码",
			mutate: func(meta *plugin.CaptureMeta) {
				meta.ResponseHeaders.Add("Content-Encoding", "identity")
				meta.ResponseHeaders.Add("Content-Encoding", "gzip")
			},
			limits: testLimits(),
			want:   false,
		},
		{
			name:   "数据额度为零",
			mutate: func(*plugin.CaptureMeta) {},
			limits: plugin.CaptureLimits{MaxDataBytes: 0, MaxRecords: testRecordBudget},
			want:   true,
		},
		{
			name:   "数据额度为负",
			mutate: func(*plugin.CaptureMeta) {},
			limits: plugin.CaptureLimits{MaxDataBytes: -1, MaxRecords: testRecordBudget},
			want:   false,
		},
		{
			name:   "记录额度为零",
			mutate: func(*plugin.CaptureMeta) {},
			limits: plugin.CaptureLimits{MaxDataBytes: testDataBudget, MaxRecords: 0},
			want:   false,
		},
		{
			name:   "记录额度为负",
			mutate: func(*plugin.CaptureMeta) {},
			limits: plugin.CaptureLimits{MaxDataBytes: testDataBudget, MaxRecords: -1},
			want:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meta := testMeta()
			tc.mutate(&meta)
			// When 尝试开流
			stream := Definition().Plugin.OpenStream(meta, tc.limits)
			// Then 只有匹配时才返回解析流
			if tc.want && stream == nil {
				t.Fatal("匹配时不应返回 nil")
			}
			if !tc.want && stream != nil {
				t.Fatal("不匹配时应返回 nil")
			}
		})
	}
}

func TestStream_ZeroDataBudgetKeepsMetadata(t *testing.T) {
	// Given 数据额度为零但记录额度为正
	records := collect(t, plugin.CaptureLimits{MaxDataBytes: 0, MaxRecords: testRecordBudget},
		"event: update\ndata: hello\n\n")

	// Then 仍派发事件记录，数据为空并标记截断
	if len(records) != 1 {
		t.Fatalf("零数据额度记录数 = %d, want 1", len(records))
	}
	requireRecord(t, records[0], "", 5, true, map[string]string{"event": "update"})
}
