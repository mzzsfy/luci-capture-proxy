// Package protocolsse 提供 text/event-stream 响应体的增量解析插件。
package protocolsse

import (
	"mime"
	"strings"
	"unicode/utf8"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

const (
	pluginID      = "protocol_sse"
	pluginVersion = "1.0.0"

	sseMediaType      = "text/event-stream"
	encodingIdentity  = "identity"
	utf8BOM           = "\xEF\xBB\xBF"
	recordKindEvent   = "event"
	attributeEvent    = "event"
	attributeID       = "id"
	defaultEventType  = "message"
	maxAttributeBytes = 256

	fieldNameData     = "data"
	fieldNameEvent    = "event"
	fieldNameID       = "id"
	maxFieldNameBytes = len(fieldNameEvent)
)

type fieldKind uint8

const (
	fieldNone fieldKind = iota
	fieldUnknown
	fieldData
	fieldEvent
	fieldID
)

// Plugin 解析 text/event-stream 响应体。
type Plugin struct{}

var _ plugin.CapturePlugin = Plugin{}

// Definition 返回插件元数据与实现实例。
func Definition() plugin.CaptureDefinition {
	return plugin.CaptureDefinition{
		ID:          pluginID,
		Name:        "SSE 事件解析",
		Version:     pluginVersion,
		Description: "解析 text/event-stream 的 data、event 与 id 字段；不解析压缩响应",
		Source:      "luci-capture-proxy 内置",
		Plugin:      Plugin{},
	}
}

func init() {
	plugin.RegisterCapture(Definition())
}

// OpenStream 判断响应是否属于本插件并按限额创建解析流；零数据额度仍保留事件元数据。
func (Plugin) OpenStream(meta plugin.CaptureMeta, limits plugin.CaptureLimits) plugin.CaptureStream {
	if meta.Kind != plugin.CaptureStreamHTTPResponse {
		return nil
	}
	if limits.MaxDataBytes < 0 || limits.MaxRecords <= 0 {
		return nil
	}
	contentTypes := meta.ResponseHeaders.Values("Content-Type")
	if len(contentTypes) != 1 {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || !strings.EqualFold(mediaType, sseMediaType) {
		return nil
	}
	if !identityEncodingsOnly(meta.ResponseHeaders.Values("Content-Encoding")) {
		return nil
	}
	return newStream(limits)
}

func identityEncodingsOnly(values []string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			token := strings.TrimSpace(part)
			if token == "" || strings.EqualFold(token, encodingIdentity) {
				continue
			}
			return false
		}
	}
	return true
}

type limitedBuffer struct {
	buf    []byte
	limit  int
	total  int64
	sawNUL bool
}

func (b *limitedBuffer) reset(limit int) {
	b.buf = b.buf[:0]
	b.limit = limit
	b.total = 0
	b.sawNUL = false
}

func (b *limitedBuffer) addByte(value byte) {
	b.total++
	if value == 0 {
		b.sawNUL = true
	}
	if len(b.buf) < b.limit {
		b.buf = append(b.buf, value)
	}
}

type stream struct {
	limits   plugin.CaptureLimits
	records  []plugin.CaptureRecord
	dataUsed int
	lastID   string

	startPrefix       [len(utf8BOM)]byte
	startLen          int
	prefixResolved    bool
	pendingCR         bool
	lineStarted       bool
	lineComment       bool
	lineColon         bool
	fieldName         [maxFieldNameBytes]byte
	fieldNameLen      int
	fieldNameOverflow bool
	currentField      fieldKind
	skipLeadingSpace  bool

	lineValue limitedBuffer
	data      limitedBuffer
	hasData   bool
	eventType string
}

func newStream(limits plugin.CaptureLimits) *stream {
	s := &stream{limits: limits}
	s.resetEvent()
	return s
}

// Write 仅增量解析字节，不返回错误，也不影响宿主转发。
func (s *stream) Write(p []byte) {
	for len(p) > 0 {
		if !s.prefixResolved {
			n := copy(s.startPrefix[s.startLen:], p)
			s.startLen += n
			p = p[n:]
			if s.startLen < len(s.startPrefix) {
				continue
			}
			s.prefixResolved = true
			if string(s.startPrefix[:]) == utf8BOM {
				continue
			}
			for _, b := range s.startPrefix {
				s.consume(b)
			}
			continue
		}
		for _, b := range p {
			s.consume(b)
		}
		return
	}
}

// Finish 返回已派发记录，未完成事件保留在解析状态中而不输出。
func (s *stream) Finish() []plugin.CaptureRecord {
	out := make([]plugin.CaptureRecord, len(s.records))
	copy(out, s.records)
	return out
}

func (s *stream) consume(value byte) {
	if s.pendingCR {
		s.pendingCR = false
		if value == '\n' {
			return
		}
	}
	switch value {
	case '\r':
		s.finishLine()
		s.pendingCR = true
	case '\n':
		s.finishLine()
	default:
		s.consumeLineByte(value)
	}
}

func (s *stream) consumeLineByte(value byte) {
	if !s.lineStarted {
		s.lineStarted = true
		if value == ':' {
			s.lineComment = true
			return
		}
	}
	if s.lineComment {
		return
	}
	if !s.lineColon {
		if value == ':' {
			s.lineColon = true
			s.beginField()
			s.skipLeadingSpace = true
			return
		}
		s.appendFieldName(value)
		return
	}
	if s.skipLeadingSpace {
		s.skipLeadingSpace = false
		if value == ' ' {
			return
		}
	}
	s.consumeFieldByte(value)
}

func (s *stream) appendFieldName(value byte) {
	if s.fieldNameLen < len(s.fieldName) {
		s.fieldName[s.fieldNameLen] = value
		s.fieldNameLen++
		return
	}
	s.fieldNameOverflow = true
}

func (s *stream) finishLine() {
	switch {
	case !s.lineStarted:
		s.dispatch()
	case !s.lineComment:
		if !s.lineColon {
			s.beginField()
		}
		s.endField()
	}
	s.resetLine()
}

func (s *stream) resetLine() {
	s.lineStarted = false
	s.lineComment = false
	s.lineColon = false
	s.fieldNameLen = 0
	s.fieldNameOverflow = false
	s.currentField = fieldNone
	s.skipLeadingSpace = false
}

func (s *stream) beginField() {
	s.currentField = s.classifyField()
	switch s.currentField {
	case fieldData:
		if s.hasData {
			s.data.addByte('\n')
		}
		s.hasData = true
	case fieldEvent, fieldID:
		s.lineValue.reset(maxAttributeBytes)
	}
}

func (s *stream) classifyField() fieldKind {
	if s.fieldNameOverflow {
		return fieldUnknown
	}
	switch string(s.fieldName[:s.fieldNameLen]) {
	case fieldNameData:
		return fieldData
	case fieldNameEvent:
		return fieldEvent
	case fieldNameID:
		return fieldID
	default:
		return fieldUnknown
	}
}

func (s *stream) consumeFieldByte(value byte) {
	switch s.currentField {
	case fieldData:
		s.data.addByte(value)
	case fieldEvent, fieldID:
		s.lineValue.addByte(value)
	}
}

func (s *stream) endField() {
	switch s.currentField {
	case fieldEvent:
		s.eventType = validUTF8Prefix(s.lineValue.buf)
	case fieldID:
		s.commitID()
	}
	s.currentField = fieldNone
}

func (s *stream) commitID() {
	if s.lineValue.sawNUL {
		return
	}
	s.lastID = validUTF8Prefix(s.lineValue.buf)
}

func (s *stream) dispatch() {
	if s.hasData && len(s.records) < s.limits.MaxRecords {
		data := validUTF8Prefix(s.data.buf)
		eventType := s.eventType
		if eventType == "" {
			eventType = defaultEventType
		}
		attributes := map[string]string{attributeEvent: eventType}
		if s.lastID != "" {
			attributes[attributeID] = s.lastID
		}
		s.records = append(s.records, plugin.CaptureRecord{
			Kind:       recordKindEvent,
			Text:       true,
			Attributes: attributes,
			Data:       []byte(data),
			DataBytes:  s.data.total,
			Truncated:  int64(len(data)) < s.data.total,
		})
		s.dataUsed += len(data)
	}
	s.resetEvent()
}

func (s *stream) resetEvent() {
	s.hasData = false
	s.eventType = ""
	remaining := s.limits.MaxDataBytes - s.dataUsed
	if remaining < 0 {
		remaining = 0
	}
	s.data.reset(remaining)
}

func validUTF8Prefix(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	end := 0
	for end < len(raw) {
		r, size := utf8.DecodeRune(raw[end:])
		if r == utf8.RuneError && size == 1 {
			break
		}
		end += size
	}
	return string(raw[:end])
}
