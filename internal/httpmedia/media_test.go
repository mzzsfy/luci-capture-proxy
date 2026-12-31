package httpmedia

import (
	"net/http"
	"testing"
)

func TestParse_ClassifiesMediaTypeWithParameters(t *testing.T) {
	tests := []struct {
		name        string
		value       string
		state       State
		kind        Kind
		mediaType   string
		charset     string
		boundary    string
		textual     bool
		streaming   bool
		charsetOkay bool
	}{
		{name: "JSON", value: "application/json", state: StateValid, kind: KindJSON, mediaType: "application/json", textual: true, charsetOkay: true},
		{name: "JSON 大写与字符集", value: "Application/JSON; Charset=\"UTF-8\"", state: StateValid, kind: KindJSON, mediaType: "application/json", charset: "UTF-8", textual: true, charsetOkay: true},
		{name: "问题详情 JSON", value: "application/problem+json; charset=utf-8", state: StateValid, kind: KindJSON, mediaType: "application/problem+json", charset: "utf-8", textual: true, charsetOkay: true},
		{name: "非 UTF-8 JSON 仍可识别", value: "application/json; charset=iso-8859-1", state: StateValid, kind: KindJSON, mediaType: "application/json", charset: "iso-8859-1", textual: true},
		{name: "text/json", value: "text/json", state: StateValid, kind: KindJSON, mediaType: "text/json", textual: true, charsetOkay: true},
		{name: "XML", value: "application/xml", state: StateValid, kind: KindXML, mediaType: "application/xml", textual: true, charsetOkay: true},
		{name: "text XML 字符集", value: "text/xml; charset=us-ascii", state: StateValid, kind: KindXML, mediaType: "text/xml", charset: "us-ascii", textual: true, charsetOkay: true},
		{name: "扩展 XML", value: "application/atom+xml", state: StateValid, kind: KindXML, mediaType: "application/atom+xml", textual: true, charsetOkay: true},
		{name: "urlencoded 表单", value: "application/x-www-form-urlencoded; charset=UTF-8", state: StateValid, kind: KindForm, mediaType: "application/x-www-form-urlencoded", charset: "UTF-8", textual: true, charsetOkay: true},
		{name: "multipart 边界", value: "multipart/form-data; boundary=\"----abc\"", state: StateValid, kind: KindMultipart, mediaType: "multipart/form-data", boundary: "----abc"},
		{name: "multipart 缺少边界", value: "multipart/form-data", state: StateMalformed},
		{name: "multipart 空边界", value: "multipart/form-data; boundary=\"\"", state: StateMalformed},
		{name: "SSE 字符集", value: "TEXT/EVENT-STREAM; charset=utf-8", state: StateValid, kind: KindEventStream, mediaType: "text/event-stream", charset: "utf-8", textual: true, streaming: true, charsetOkay: true},
		{name: "普通文本", value: "text/plain; charset=utf-8", state: StateValid, kind: KindText, mediaType: "text/plain", charset: "utf-8", textual: true, charsetOkay: true},
		{name: "二进制", value: "application/octet-stream", state: StateValid, kind: KindBinary, mediaType: "application/octet-stream"},
		{name: "图片", value: "image/png", state: StateValid, kind: KindBinary, mediaType: "image/png"},
		{name: "NDJSON 流", value: "application/x-ndjson", state: StateValid, kind: KindUnknown, mediaType: "application/x-ndjson", streaming: true},
		{name: "gRPC JSON 流", value: "application/grpc+json", state: StateValid, kind: KindJSON, mediaType: "application/grpc+json", textual: true, streaming: true, charsetOkay: true},
		{name: "未知类型", value: "application/x-vendor-format", state: StateValid, kind: KindUnknown, mediaType: "application/x-vendor-format"},
		{name: "缺失", value: "   ", state: StateMissing},
		{name: "空参数", value: "application/json; charset", state: StateMalformed},
		{name: "重复字符集", value: "application/json; charset=utf-8; charset=us-ascii", state: StateMalformed},
		{name: "逗号拼接", value: "text/plain, application/json", state: StateMalformed},
		{name: "无斜线", value: "application", state: StateMalformed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			media := Parse(test.value)
			if media.State != test.state || media.Kind != test.kind || media.Type != test.mediaType ||
				media.Charset != test.charset || media.Boundary != test.boundary {
				t.Fatalf("Parse(%q) = %+v", test.value, media)
			}
			if media.Textual() != test.textual || media.Streaming() != test.streaming {
				t.Fatalf("Parse(%q) textual=%v streaming=%v", test.value, media.Textual(), media.Streaming())
			}
			if test.state == StateValid && media.CharsetSupported() != test.charsetOkay {
				t.Fatalf("Parse(%q) CharsetSupported() = %v", test.value, media.CharsetSupported())
			}
			if media.Valid() != (test.state == StateValid) {
				t.Fatalf("Parse(%q) Valid() = %v", test.value, media.Valid())
			}
		})
	}
}

func TestFromHeader_DistinguishesMissingSingleAndDuplicate(t *testing.T) {
	tests := []struct {
		name  string
		build func() http.Header
		state State
		kind  Kind
	}{
		{name: "nil 头", build: func() http.Header { return nil }, state: StateMissing},
		{name: "无 Content-Type", build: func() http.Header { return http.Header{"X-Test": {"1"}} }, state: StateMissing},
		{name: "单个", build: func() http.Header {
			header := make(http.Header)
			header.Set("Content-Type", "application/json; charset=utf-8")
			return header
		}, state: StateValid, kind: KindJSON},
		{name: "重复单个", build: func() http.Header {
			header := make(http.Header)
			header.Add("Content-Type", "text/event-stream")
			header.Add("Content-Type", "text/event-stream")
			return header
		}, state: StateMalformed},
		{name: "不同值", build: func() http.Header {
			header := make(http.Header)
			header.Add("Content-Type", "application/json")
			header.Add("Content-Type", "text/plain")
			return header
		}, state: StateMalformed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			media := FromHeader(test.build())
			if media.State != test.state || media.Kind != test.kind {
				t.Fatalf("FromHeader() = %+v", media)
			}
		})
	}
}
