package protocolws_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugins/protocolws"
)

const (
	testFinBit  = 1 << 7
	testRsv1Bit = 1 << 6
	testRsv2Bit = 1 << 5
	testRsv3Bit = 1 << 4
	testMaskBit = 1 << 7

	testOpcodeMask = (1 << 4) - 1

	testOpcodeContinuation = 0x0
	testOpcodeText         = 0x1
	testOpcodeBinary       = 0x2
	testOpcodeClose        = 0x8
	testOpcodePing         = 0x9
	testOpcodePong         = 0xa

	testLength16Code    = (1 << 7) - 2
	testLength64Code    = (1 << 7) - 1
	testMaxInlineLength = testLength16Code - 1
	testMax16BitLength  = (1 << 16) - 1

	testMaskKeyLength = 4
)

var testMaskKey = [testMaskKeyLength]byte{0x37, 0xfa, 0x21, 0x3d}

type testFrameSpec struct {
	fin      bool
	rsv1     bool
	rsv2     bool
	rsv3     bool
	opcode   byte
	masked   bool
	declared *uint64
}

type testFrameChunk struct {
	spec    testFrameSpec
	payload []byte
}

func testFrame(spec testFrameSpec, payload []byte) []byte {
	length := uint64(len(payload))
	if spec.declared != nil {
		length = *spec.declared
	}

	first := spec.opcode & testOpcodeMask
	if spec.fin {
		first |= testFinBit
	}
	if spec.rsv1 {
		first |= testRsv1Bit
	}
	if spec.rsv2 {
		first |= testRsv2Bit
	}
	if spec.rsv3 {
		first |= testRsv3Bit
	}

	var second byte
	var extended []byte
	switch {
	case length <= testMaxInlineLength:
		second = byte(length)
	case length <= testMax16BitLength:
		second = testLength16Code
		extended = []byte{byte(length >> 8), byte(length)}
	default:
		second = testLength64Code
		extended = make([]byte, 8)
		binary.BigEndian.PutUint64(extended, length)
	}
	if spec.masked {
		second |= testMaskBit
	}

	frame := make([]byte, 0, 2+len(extended)+len(payload)+testMaskKeyLength)
	frame = append(frame, first, second)
	frame = append(frame, extended...)
	if spec.masked {
		frame = append(frame, testMaskKey[:]...)
		for i, b := range payload {
			frame = append(frame, b^testMaskKey[i%len(testMaskKey)])
		}
	} else {
		frame = append(frame, payload...)
	}
	return frame
}

func concatFrames(parts ...[]byte) []byte {
	var merged []byte
	for _, part := range parts {
		merged = append(merged, part...)
	}
	return merged
}

func uint64Pointer(value uint64) *uint64 {
	return &value
}

func testPlugin(t *testing.T) plugin.CapturePlugin {
	t.Helper()
	definition := protocolws.Definition()
	if definition.Plugin == nil {
		t.Fatal("Definition().Plugin 为空")
	}
	return definition.Plugin
}

func generousTestLimits() plugin.CaptureLimits {
	return plugin.CaptureLimits{MaxDataBytes: 1 << 20, MaxRecords: 64}
}

func openTestStream(t *testing.T, kind plugin.CaptureStreamKind, limits plugin.CaptureLimits) plugin.CaptureStream {
	t.Helper()
	stream := testPlugin(t).OpenStream(plugin.CaptureMeta{Kind: kind}, limits)
	if stream == nil {
		t.Fatalf("OpenStream(kind=%q, limits=%+v) 返回 nil", kind, limits)
	}
	return stream
}

func wantText(data string, dataBytes int64, truncated bool) plugin.CaptureRecord {
	return plugin.CaptureRecord{
		Kind:      "text",
		Text:      true,
		Data:      []byte(data),
		DataBytes: dataBytes,
		Truncated: truncated,
	}
}

func wantBinary(data []byte, dataBytes int64, truncated bool) plugin.CaptureRecord {
	return plugin.CaptureRecord{
		Kind:      "binary",
		Text:      false,
		Data:      data,
		DataBytes: dataBytes,
		Truncated: truncated,
	}
}

func wantClose(code string, reason string, reasonBytes int64, truncated bool) plugin.CaptureRecord {
	record := plugin.CaptureRecord{
		Kind:      "close",
		Text:      true,
		Data:      []byte(reason),
		DataBytes: reasonBytes,
		Truncated: truncated,
	}
	if code != "" {
		record.Attributes = map[string]string{"code": code}
	}
	return record
}

func wantCompressed(kind string, data []byte, dataBytes int64) plugin.CaptureRecord {
	return plugin.CaptureRecord{
		Kind:       kind,
		Text:       false,
		Attributes: map[string]string{"compressed": "true"},
		Data:       data,
		DataBytes:  dataBytes,
	}
}

func sameAttributes(got map[string]string, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for key, wantValue := range want {
		gotValue, ok := got[key]
		if !ok || gotValue != wantValue {
			return false
		}
	}
	return true
}

func describeRecords(records []plugin.CaptureRecord) string {
	var b strings.Builder
	for i, record := range records {
		fmt.Fprintf(&b, "\n[%d] kind=%q text=%t data=%s dataBytes=%d truncated=%t attributes=%v",
			i, record.Kind, record.Text, previewData(record.Data), record.DataBytes, record.Truncated, record.Attributes)
	}
	if b.Len() == 0 {
		return "（无记录）"
	}
	return b.String()
}

func previewData(data []byte) string {
	const previewLimit = 64
	if len(data) <= previewLimit {
		return fmt.Sprintf("%q", data)
	}
	return fmt.Sprintf("%q...(共 %d 字节)", data[:previewLimit], len(data))
}

func assertRecords(t *testing.T, got []plugin.CaptureRecord, want []plugin.CaptureRecord) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("记录数 = %d, 期望 %d\n实际:%s", len(got), len(want), describeRecords(got))
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Kind != w.Kind {
			t.Errorf("记录[%d].Kind = %q, 期望 %q", i, g.Kind, w.Kind)
		}
		if g.Text != w.Text {
			t.Errorf("记录[%d].Text = %t, 期望 %t", i, g.Text, w.Text)
		}
		if !bytes.Equal(g.Data, w.Data) {
			t.Errorf("记录[%d].Data = %s, 期望 %s", i, previewData(g.Data), previewData(w.Data))
		}
		if g.DataBytes != w.DataBytes {
			t.Errorf("记录[%d].DataBytes = %d, 期望 %d", i, g.DataBytes, w.DataBytes)
		}
		if g.Truncated != w.Truncated {
			t.Errorf("记录[%d].Truncated = %t, 期望 %t", i, g.Truncated, w.Truncated)
		}
		if !sameAttributes(g.Attributes, w.Attributes) {
			t.Errorf("记录[%d].Attributes = %v, 期望 %v", i, g.Attributes, w.Attributes)
		}
	}
}

func TestDefinition_MetadataAndRegistration(t *testing.T) {
	definition := protocolws.Definition()

	const wantID = "protocol_ws"
	const wantName = "WebSocket 内容解析"
	const wantVersion = "1.0.0"
	const wantDescription = "解析 WebSocket 双向文本、二进制与关闭消息；不自动解压扩展负载"
	const wantSource = "luci-capture-proxy 内置"

	if definition.ID != wantID {
		t.Errorf("ID = %q, 期望 %q", definition.ID, wantID)
	}
	if definition.Name != wantName {
		t.Errorf("Name = %q, 期望 %q", definition.Name, wantName)
	}
	if definition.Version != wantVersion {
		t.Errorf("Version = %q, 期望 %q", definition.Version, wantVersion)
	}
	if definition.Description != wantDescription {
		t.Errorf("Description = %q, 期望 %q", definition.Description, wantDescription)
	}
	if definition.Source != wantSource {
		t.Errorf("Source = %q, 期望 %q", definition.Source, wantSource)
	}
	if definition.Plugin == nil {
		t.Fatal("Definition().Plugin 为空")
	}
	if err := definition.Validate(); err != nil {
		t.Fatalf("Definition().Validate() = %v", err)
	}

	registered := false
	for _, builtin := range plugin.CaptureBuiltins() {
		if builtin.ID != wantID {
			continue
		}
		registered = true
		if builtin.Name != wantName || builtin.Version != wantVersion ||
			builtin.Description != wantDescription || builtin.Source != wantSource {
			t.Fatalf("注册的元数据 = %+v, 期望与 Definition() 一致", builtin)
		}
		if builtin.Plugin == nil {
			t.Fatal("注册实例缺少 Plugin")
		}
	}
	if !registered {
		t.Fatalf("init 未注册 %q", wantID)
	}
}

func TestOpenStream_MatchingAndLimits(t *testing.T) {
	validLimits := plugin.CaptureLimits{MaxDataBytes: 1 << 10, MaxRecords: 4}
	cases := []struct {
		name   string
		kind   plugin.CaptureStreamKind
		limits plugin.CaptureLimits
		want   bool
	}{
		{"客户端到服务端", plugin.CaptureStreamWebSocketClientToServer, validLimits, true},
		{"服务端到客户端", plugin.CaptureStreamWebSocketServerToClient, validLimits, true},
		{"HTTP 响应", plugin.CaptureStreamHTTPResponse, validLimits, false},
		{"空 Kind", "", validLimits, false},
		{"数据额度为零", plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: 0, MaxRecords: 4}, true},
		{"数据额度为负", plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: -1, MaxRecords: 4}, false},
		{"记录额度为零", plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: 1 << 10, MaxRecords: 0}, false},
		{"记录额度为负", plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: 1 << 10, MaxRecords: -1}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream := testPlugin(t).OpenStream(plugin.CaptureMeta{Kind: tc.kind}, tc.limits)
			if tc.want && stream == nil {
				t.Fatalf("OpenStream(kind=%q, limits=%+v) = nil, 期望非 nil", tc.kind, tc.limits)
			}
			if !tc.want && stream != nil {
				t.Fatalf("OpenStream(kind=%q, limits=%+v) 非 nil, 期望 nil", tc.kind, tc.limits)
			}
		})
	}
}

func TestStream_ZeroDataBudgetKeepsMetadata(t *testing.T) {
	// Given 数据额度为零但记录额度为正
	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: 0, MaxRecords: 2})

	// When 写入一条完整文本消息
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText}, []byte("hello")))

	// Then 保留消息记录，数据为空并标记截断
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{wantText("", 5, true)})
}

func TestStream_ActualMaskBitPerDirection(t *testing.T) {
	payload := []byte("direction-and-mask")
	cases := []struct {
		name   string
		kind   plugin.CaptureStreamKind
		masked bool
	}{
		{"客户端到服务端未掩码", plugin.CaptureStreamWebSocketClientToServer, false},
		{"客户端到服务端掩码", plugin.CaptureStreamWebSocketClientToServer, true},
		{"服务端到客户端未掩码", plugin.CaptureStreamWebSocketServerToClient, false},
		{"服务端到客户端掩码", plugin.CaptureStreamWebSocketServerToClient, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream := openTestStream(t, tc.kind, generousTestLimits())
			stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: tc.masked}, payload))
			assertRecords(t, stream.Finish(), []plugin.CaptureRecord{
				wantText(string(payload), int64(len(payload)), false),
			})
		})
	}
}

func TestStream_SingleMessages(t *testing.T) {
	cases := []struct {
		name    string
		spec    testFrameSpec
		payload []byte
		want    plugin.CaptureRecord
	}{
		{
			name:    "文本",
			spec:    testFrameSpec{fin: true, opcode: testOpcodeText, masked: true},
			payload: []byte("hello"),
			want:    wantText("hello", 5, false),
		},
		{
			name:    "二进制",
			spec:    testFrameSpec{fin: true, opcode: testOpcodeBinary, masked: true},
			payload: []byte{0x00, 0x01, 0xff},
			want:    wantBinary([]byte{0x00, 0x01, 0xff}, 3, false),
		},
		{
			name:    "空文本",
			spec:    testFrameSpec{fin: true, opcode: testOpcodeText, masked: true},
			payload: nil,
			want:    wantText("", 0, false),
		},
		{
			name:    "空二进制",
			spec:    testFrameSpec{fin: true, opcode: testOpcodeBinary, masked: false},
			payload: []byte{},
			want:    wantBinary(nil, 0, false),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
			stream.Write(testFrame(tc.spec, tc.payload))
			assertRecords(t, stream.Finish(), []plugin.CaptureRecord{tc.want})
		})
	}
}

func TestStream_UnmasksRFC6455KnownVector(t *testing.T) {
	// RFC 6455 5.7 中掩码文本 "Hello" 的完整帧。
	frame := []byte{0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58}
	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
	stream.Write(frame)
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{wantText("Hello", 5, false)})
}

func TestStream_CloseRecords(t *testing.T) {
	code1000Reason := append([]byte{0x03, 0xe8}, []byte("bye")...)
	reasonText := "原因"
	code4321Reason := append([]byte{0x10, 0xe1}, []byte(reasonText)...)

	cases := []struct {
		name    string
		spec    testFrameSpec
		payload []byte
		want    plugin.CaptureRecord
	}{
		{
			name:    "掩码关闭码与原因",
			spec:    testFrameSpec{fin: true, opcode: testOpcodeClose, masked: true},
			payload: code1000Reason,
			want:    wantClose("1000", "bye", 3, false),
		},
		{
			name:    "未掩码关闭码与原因",
			spec:    testFrameSpec{fin: true, opcode: testOpcodeClose, masked: false},
			payload: code4321Reason,
			want:    wantClose("4321", reasonText, int64(len(reasonText)), false),
		},
		{
			name:    "仅关闭码",
			spec:    testFrameSpec{fin: true, opcode: testOpcodeClose, masked: true},
			payload: []byte{0x03, 0xe8},
			want:    wantClose("1000", "", 0, false),
		},
		{
			name:    "空关闭负载",
			spec:    testFrameSpec{fin: true, opcode: testOpcodeClose, masked: false},
			payload: nil,
			want:    wantClose("", "", 0, false),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream := openTestStream(t, plugin.CaptureStreamWebSocketServerToClient, generousTestLimits())
			stream.Write(testFrame(tc.spec, tc.payload))
			assertRecords(t, stream.Finish(), []plugin.CaptureRecord{tc.want})
		})
	}
}

func TestStream_PingPongIgnored(t *testing.T) {
	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: 3, MaxRecords: 1})
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodePing, masked: true}, bytes.Repeat([]byte("p"), 125)))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("hey")))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodePong, masked: false}, []byte("pong-payload")))
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{wantText("hey", 3, false)})
}

func TestStream_LengthEncodings(t *testing.T) {
	cases := []struct {
		name string
		size int
	}{
		{"7位长度上限", testMaxInlineLength},
		{"16位长度下界", testMaxInlineLength + 1},
		{"64位长度下界", testMax16BitLength + 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := bytes.Repeat([]byte("a"), tc.size)
			stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{
				MaxDataBytes: tc.size,
				MaxRecords:   2,
			})
			stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: false}, payload))
			assertRecords(t, stream.Finish(), []plugin.CaptureRecord{
				wantText(string(payload), int64(tc.size), false),
			})
		})
	}
}

func TestStream_FragmentedMessagesWithInterleavedControl(t *testing.T) {
	cases := []struct {
		name   string
		frames []testFrameChunk
		want   plugin.CaptureRecord
	}{
		{
			name: "文本分片穿插 ping 与 pong",
			frames: []testFrameChunk{
				{testFrameSpec{fin: false, opcode: testOpcodeText, masked: true}, []byte("Hel")},
				{testFrameSpec{fin: true, opcode: testOpcodePing, masked: true}, []byte("ping")},
				{testFrameSpec{fin: false, opcode: testOpcodeContinuation, masked: false}, []byte("lo ")},
				{testFrameSpec{fin: true, opcode: testOpcodePong, masked: false}, []byte("pong")},
				{testFrameSpec{fin: true, opcode: testOpcodeContinuation, masked: true}, []byte("world")},
			},
			want: wantText("Hello world", int64(len("Hello world")), false),
		},
		{
			name: "二进制分片穿插 ping",
			frames: []testFrameChunk{
				{testFrameSpec{fin: false, opcode: testOpcodeBinary, masked: true}, []byte{0x00, 0x01}},
				{testFrameSpec{fin: true, opcode: testOpcodePing, masked: true}, []byte("ping")},
				{testFrameSpec{fin: true, opcode: testOpcodeContinuation, masked: true}, []byte{0x02, 0x03}},
			},
			want: wantBinary([]byte{0x00, 0x01, 0x02, 0x03}, 4, false),
		},
		{
			name: "压缩文本分片",
			frames: []testFrameChunk{
				{testFrameSpec{fin: false, rsv1: true, opcode: testOpcodeText, masked: true}, []byte{0x01, 0x02}},
				{testFrameSpec{fin: true, opcode: testOpcodePing, masked: true}, []byte("ping")},
				{testFrameSpec{fin: true, opcode: testOpcodeContinuation, masked: true}, []byte{0x03}},
			},
			want: wantCompressed("text", []byte{0x01, 0x02, 0x03}, 3),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
			for _, chunk := range tc.frames {
				stream.Write(testFrame(chunk.spec, chunk.payload))
			}
			assertRecords(t, stream.Finish(), []plugin.CaptureRecord{tc.want})
		})
	}
}

func TestStream_SplitWritesAtEveryByteBoundary(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789"), 13) // 130 字节，使用 16 位长度
	closePayload := append([]byte{0x03, 0xe8}, []byte("bye")...)
	data := concatFrames(
		testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, payload),
		testFrame(testFrameSpec{fin: true, opcode: testOpcodeClose, masked: true}, closePayload),
	)
	want := []plugin.CaptureRecord{
		wantText(string(payload), int64(len(payload)), false),
		wantClose("1000", "bye", 3, false),
	}

	for split := 0; split <= len(data); split++ {
		t.Run(fmt.Sprintf("split-%d", split), func(t *testing.T) {
			stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
			stream.Write(data[:split])
			stream.Write(nil)
			stream.Write(data[split:])
			assertRecords(t, stream.Finish(), want)
		})
	}
}

func TestStream_SplitWritesFor64BitHeader(t *testing.T) {
	payload := bytes.Repeat([]byte("b"), testMax16BitLength+1)
	want := []plugin.CaptureRecord{wantBinary(payload, int64(len(payload)), false)}

	cases := []struct {
		name   string
		masked bool
	}{
		{"未掩码", false},
		{"掩码", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frame := testFrame(testFrameSpec{fin: true, opcode: testOpcodeBinary, masked: tc.masked}, payload)
			headerLength := 2 + 8
			if tc.masked {
				headerLength += testMaskKeyLength
			}
			var splits []int
			for split := 1; split <= headerLength; split++ {
				splits = append(splits, split)
			}
			splits = append(splits, headerLength+1, headerLength+len(payload)/2, len(frame)-1)

			for _, split := range splits {
				stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
				stream.Write(frame[:split])
				stream.Write(frame[split:])
				assertRecords(t, stream.Finish(), want)
			}
		})
	}
}

func TestStream_ByteByByteWrites(t *testing.T) {
	textPayload := []byte("hello")
	binaryPayload := bytes.Repeat([]byte("x"), testMaxInlineLength+5)
	closePayload := append([]byte{0x03, 0xe8}, []byte("bye")...)
	data := concatFrames(
		testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, textPayload),
		testFrame(testFrameSpec{fin: true, opcode: testOpcodeBinary, masked: false}, binaryPayload),
		testFrame(testFrameSpec{fin: true, opcode: testOpcodeClose, masked: true}, closePayload),
	)

	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
	for i := range data {
		stream.Write(data[i : i+1])
	}
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{
		wantText("hello", 5, false),
		wantBinary(binaryPayload, int64(len(binaryPayload)), false),
		wantClose("1000", "bye", 3, false),
	})
}

func TestStream_CompressedMessagesKeepRawPayload(t *testing.T) {
	raw := []byte{0xff, 0x00, 0x13, 0x37}
	cases := []struct {
		name   string
		opcode byte
		want   plugin.CaptureRecord
	}{
		{"文本不清空压缩位", testOpcodeText, wantCompressed("text", raw, int64(len(raw)))},
		{"二进制保留二进制类型", testOpcodeBinary, wantCompressed("binary", raw, int64(len(raw)))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream := openTestStream(t, plugin.CaptureStreamWebSocketServerToClient, generousTestLimits())
			stream.Write(testFrame(testFrameSpec{fin: true, rsv1: true, opcode: tc.opcode, masked: true}, raw))
			assertRecords(t, stream.Finish(), []plugin.CaptureRecord{tc.want})
		})
	}
}

func TestStream_HugeDeclaredLengthStreamsPrefixWithoutRecord(t *testing.T) {
	declared := uint64(1) << 40
	frame := testFrame(testFrameSpec{
		fin:      true,
		opcode:   testOpcodeText,
		masked:   true,
		declared: &declared,
	}, []byte("hello"))
	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
	stream.Write(frame)
	assertRecords(t, stream.Finish(), nil)
}

func TestStream_LargePayloadWithSmallBudget(t *testing.T) {
	payload := bytes.Repeat([]byte("z"), 1<<20)
	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: 4, MaxRecords: 2})
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeBinary, masked: true}, payload))
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{
		wantBinary([]byte("zzzz"), int64(len(payload)), true),
	})
}

func TestStream_DataBudgetTruncatesAndKeepsMetadata(t *testing.T) {
	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: 5, MaxRecords: 10})
	closePayload := append([]byte{0x03, 0xe8}, []byte("bye")...)
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("abc")))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeBinary, masked: true}, []byte{0x01, 0x02, 0x03, 0x04}))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("hello")))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, nil))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeClose, masked: true}, closePayload))

	got := stream.Finish()
	assertRecords(t, got, []plugin.CaptureRecord{
		wantText("abc", 3, false),
		wantBinary([]byte{0x01, 0x02}, 4, true),
		wantText("", 5, true),
		wantText("", 0, false),
		wantClose("1000", "", 3, true),
	})
	totalData := 0
	for _, record := range got {
		totalData += len(record.Data)
	}
	if totalData != 5 {
		t.Fatalf("记录 Data 总字节数 = %d, 期望 5", totalData)
	}
}

func TestStream_DataBudgetAcrossFragments(t *testing.T) {
	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: 4, MaxRecords: 2})
	stream.Write(testFrame(testFrameSpec{fin: false, opcode: testOpcodeText, masked: true}, []byte("ab")))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeContinuation, masked: true}, []byte("cdef")))
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{wantText("abcd", 6, true)})
}

func TestStream_RecordLimit(t *testing.T) {
	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureLimits{MaxDataBytes: 100, MaxRecords: 2})
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodePing, masked: true}, []byte("ping")))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("one")))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodePing, masked: true}, []byte("ping")))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeBinary, masked: true}, []byte{0x02}))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodePong, masked: true}, []byte("pong")))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("three")))
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeClose, masked: true}, []byte{0x03, 0xe8}))
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{
		wantText("one", 3, false),
		wantBinary([]byte{0x02}, 1, false),
	})
}

func TestStream_IncompleteFrameNeverReturned(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), testMaxInlineLength+5)
	frame := testFrame(testFrameSpec{fin: true, opcode: testOpcodeBinary, masked: true}, payload)

	for cut := 0; cut < len(frame); cut++ {
		stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
		stream.Write(frame[:cut])
		if got := stream.Finish(); len(got) != 0 {
			t.Fatalf("cut=%d 返回了未完成帧的记录:%s", cut, describeRecords(got))
		}
	}

	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
	stream.Write(frame)
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{
		wantBinary(payload, int64(len(payload)), false),
	})
}

func TestStream_FinishReturnsCompletedRecordsOnce(t *testing.T) {
	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
	stream.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("done")))
	stream.Write(testFrame(testFrameSpec{fin: false, opcode: testOpcodeText, masked: true}, []byte("part")))
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{wantText("done", 4, false)})
	if second := stream.Finish(); len(second) != 0 {
		t.Fatalf("第二次 Finish 返回了记录:%s", describeRecords(second))
	}
}

func TestStream_InvalidFramesStopDirection(t *testing.T) {
	before := testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("before"))
	after := testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("after"))

	cases := []struct {
		name    string
		invalid []byte
	}{
		{"RSV2 置位", testFrame(testFrameSpec{fin: true, rsv2: true, opcode: testOpcodeText, masked: true}, []byte("x"))},
		{"RSV3 置位", testFrame(testFrameSpec{fin: true, rsv3: true, opcode: testOpcodeText, masked: true}, []byte("x"))},
		{"保留数据 opcode", testFrame(testFrameSpec{fin: true, opcode: 3, masked: false}, []byte("x"))},
		{"保留控制 opcode", testFrame(testFrameSpec{fin: true, opcode: 0xb, masked: false}, []byte("x"))},
		{"控制帧未 FIN", testFrame(testFrameSpec{fin: false, opcode: testOpcodePing, masked: false}, []byte("x"))},
		{"控制帧负载超限", testFrame(testFrameSpec{fin: true, opcode: testOpcodePing, masked: false}, bytes.Repeat([]byte("x"), testMaxInlineLength+1))},
		{"控制帧 RSV1", testFrame(testFrameSpec{fin: true, rsv1: true, opcode: testOpcodePing, masked: false}, []byte("x"))},
		{"64 位长度最高位置位", testFrame(testFrameSpec{
			fin:      true,
			opcode:   testOpcodeText,
			masked:   true,
			declared: uint64Pointer(uint64(1) << 63),
		}, []byte("x"))},
		{"无起始分片的续帧", testFrame(testFrameSpec{fin: true, opcode: testOpcodeContinuation, masked: false}, []byte("x"))},
		{"分片未完成又开始数据帧", concatFrames(
			testFrame(testFrameSpec{fin: false, opcode: testOpcodeText, masked: true}, []byte("a")),
			testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("b")),
		)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
			stream.Write(before)
			stream.Write(tc.invalid)
			stream.Write(after)
			assertRecords(t, stream.Finish(), []plugin.CaptureRecord{wantText("before", 6, false)})
		})
	}
}

func TestStream_WriteDoesNotMutateInput(t *testing.T) {
	closePayload := append([]byte{0x03, 0xe8}, []byte("bye")...)
	data := concatFrames(
		testFrame(testFrameSpec{fin: true, opcode: testOpcodePing, masked: true}, []byte("ping")),
		testFrame(testFrameSpec{fin: false, opcode: testOpcodeText, masked: true}, []byte("Hello")),
		testFrame(testFrameSpec{fin: true, opcode: testOpcodeContinuation, masked: true}, []byte("World")),
		testFrame(testFrameSpec{fin: true, opcode: testOpcodeClose, masked: true}, closePayload),
	)
	original := append([]byte(nil), data...)

	stream := openTestStream(t, plugin.CaptureStreamWebSocketClientToServer, generousTestLimits())
	const chunkSize = 3
	for offset := 0; offset < len(data); {
		size := chunkSize
		if offset+size > len(data) {
			size = len(data) - offset
		}
		stream.Write(data[offset : offset+size])
		offset += size
	}

	if !bytes.Equal(data, original) {
		t.Fatalf("Write 修改了调用方输入字节\n实际: %x\n期望: %x", data, original)
	}
	assertRecords(t, stream.Finish(), []plugin.CaptureRecord{
		wantText("HelloWorld", 10, false),
		wantClose("1000", "bye", 3, false),
	})
}

func TestStream_DirectionsAndStreamsAreIndependent(t *testing.T) {
	pluginInstance := testPlugin(t)
	clientToServer := pluginInstance.OpenStream(
		plugin.CaptureMeta{Kind: plugin.CaptureStreamWebSocketClientToServer},
		plugin.CaptureLimits{MaxDataBytes: 2, MaxRecords: 5},
	)
	if clientToServer == nil {
		t.Fatal("客户端到服务端 OpenStream 返回 nil")
	}
	serverToClient := pluginInstance.OpenStream(
		plugin.CaptureMeta{Kind: plugin.CaptureStreamWebSocketServerToClient},
		plugin.CaptureLimits{MaxDataBytes: 64, MaxRecords: 5},
	)
	if serverToClient == nil {
		t.Fatal("服务端到客户端 OpenStream 返回 nil")
	}

	clientToServer.Write(testFrame(testFrameSpec{fin: false, opcode: testOpcodeText, masked: true}, []byte("abc")))
	serverToClient.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeText, masked: true}, []byte("server")))
	serverToClient.Write(testFrame(testFrameSpec{fin: false, opcode: testOpcodeBinary, masked: true}, []byte{0x01}))

	clientToServer.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeContinuation, masked: true}, []byte("def")))
	serverToClient.Write(testFrame(testFrameSpec{fin: true, opcode: testOpcodeContinuation, masked: true}, []byte{0x02}))

	assertRecords(t, clientToServer.Finish(), []plugin.CaptureRecord{
		wantText("ab", 6, true),
	})
	assertRecords(t, serverToClient.Finish(), []plugin.CaptureRecord{
		wantText("server", 6, false),
		wantBinary([]byte{0x01, 0x02}, 2, false),
	})
}
