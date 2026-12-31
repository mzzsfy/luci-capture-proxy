// Package httpmedia 统一识别 HTTP 媒体类型并按请求体消费者需求选择读取与解析策略。
package httpmedia

import (
	"mime"
	"net/http"
	"strings"
)

// Kind 是归一化后的媒体类型用途分类。
type Kind uint8

const (
	KindUnknown Kind = iota
	KindText
	KindJSON
	KindXML
	KindForm
	KindMultipart
	KindBinary
	KindEventStream
)

// State 描述 Content-Type 是否缺失、合法或格式异常。
type State uint8

const (
	StateMissing State = iota
	StateValid
	StateMalformed
)

// Media 是单个 Content-Type 的归一化结果。
type Media struct {
	State    State
	Type     string
	Kind     Kind
	Charset  string
	Boundary string
}

// Valid 表示 Content-Type 格式合法。
func (m Media) Valid() bool {
	return m.State == StateValid
}

// Textual 表示媒体类型可作为文本原样处理。
func (m Media) Textual() bool {
	switch m.Kind {
	case KindText, KindJSON, KindXML, KindForm, KindEventStream:
		return true
	default:
		return false
	}
}

// Streaming 表示媒体类型通常承载持续流，不能按有限请求正文完整读取。
func (m Media) Streaming() bool {
	if m.Kind == KindEventStream {
		return true
	}
	switch m.Type {
	case "application/grpc", "application/grpc+proto", "application/grpc+json",
		"application/x-ndjson", "application/json-seq", "application/stream+json":
		return true
	default:
		return false
	}
}

// CharsetSupported 表示字符集可按 UTF-8 兼容文本解析。
func (m Media) CharsetSupported() bool {
	if !m.Textual() {
		return false
	}
	charset := strings.ToLower(strings.TrimSpace(m.Charset))
	return charset == "" || charset == "utf-8" || charset == "utf8" || charset == "us-ascii"
}

// FromHeader 从请求或响应头读取 Content-Type；缺失和重复被视为不同状态。
func FromHeader(header http.Header) Media {
	values := header.Values("Content-Type")
	switch len(values) {
	case 0:
		return Media{State: StateMissing}
	case 1:
		return Parse(values[0])
	default:
		return Media{State: StateMalformed}
	}
}

// Parse 解析单个 Content-Type；格式异常时不猜测类型。
func Parse(value string) Media {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return Media{State: StateMissing}
	}
	mediaType, params, err := mime.ParseMediaType(raw)
	if err != nil || !hasSubtype(mediaType) {
		return Media{State: StateMalformed}
	}
	media := Media{
		State:    StateValid,
		Type:     strings.ToLower(mediaType),
		Charset:  params["charset"],
		Boundary: params["boundary"],
	}
	media.Kind = classify(media.Type)
	if media.Kind == KindMultipart && strings.TrimSpace(media.Boundary) == "" {
		return Media{State: StateMalformed}
	}
	return media
}

func hasSubtype(mediaType string) bool {
	kind, subtype, ok := strings.Cut(mediaType, "/")
	return ok && kind != "" && subtype != ""
}

func classify(mediaType string) Kind {
	switch {
	case mediaType == "text/event-stream":
		return KindEventStream
	case mediaType == "application/json", mediaType == "text/json", strings.HasSuffix(mediaType, "+json"):
		return KindJSON
	case mediaType == "application/x-www-form-urlencoded":
		return KindForm
	case strings.HasPrefix(mediaType, "multipart/"):
		return KindMultipart
	case mediaType == "application/xml", mediaType == "text/xml", strings.HasSuffix(mediaType, "+xml"):
		return KindXML
	case strings.HasPrefix(mediaType, "text/"):
		return KindText
	case isBinary(mediaType):
		return KindBinary
	default:
		return KindUnknown
	}
}

func isBinary(mediaType string) bool {
	switch {
	case mediaType == "application/octet-stream", mediaType == "application/pdf",
		mediaType == "application/zip", mediaType == "application/gzip",
		mediaType == "application/wasm", mediaType == "application/protobuf",
		mediaType == "application/x-protobuf":
		return true
	case strings.HasPrefix(mediaType, "image/"), strings.HasPrefix(mediaType, "audio/"),
		strings.HasPrefix(mediaType, "video/"), strings.HasPrefix(mediaType, "font/"):
		return true
	default:
		return false
	}
}
