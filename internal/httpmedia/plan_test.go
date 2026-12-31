package httpmedia

import (
	"strings"
	"testing"
)

func validMedia(kind Kind) Media {
	return Media{State: StateValid, Kind: kind, Type: "application/test", Charset: "utf-8"}
}

func TestPlanBody_MatchReadsRawBodyRegardlessOfMediaType(t *testing.T) {
	tests := []struct {
		name string
		ctx  BodyContext
		read bool
		skip bool
	}{
		{name: "缺失类型仍匹配", ctx: BodyContext{Media: Media{State: StateMissing}, ContentLength: 10, Limit: 100}, read: true},
		{name: "异常类型仍匹配", ctx: BodyContext{Media: Media{State: StateMalformed}, ContentLength: 10, Limit: 100}, read: true},
		{name: "二进制仍匹配", ctx: BodyContext{Media: validMedia(KindBinary), ContentLength: 10, Limit: 100}, read: true},
		{name: "Trailer 允许匹配", ctx: BodyContext{Media: validMedia(KindText), ContentLength: 10, Limit: 100, HasTrailer: true}, read: true},
		{name: "未知长度仍匹配", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: -1, Limit: 100}, read: true},
		{name: "已加载不重复读取", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: 10, Limit: 100, Loaded: true, BodyBytes: 10}},
		{name: "超限跳过", ctx: BodyContext{Media: validMedia(KindText), ContentLength: 101, Limit: 100}, skip: true},
		{name: "压缩跳过", ctx: BodyContext{Media: validMedia(KindText), ContentLength: 10, Limit: 100, Encoded: true}, skip: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan := PlanBody(test.ctx, NeedMatch)
			if plan.Read != test.read || plan.Skipped() != test.skip {
				t.Fatalf("PlanBody(match) = %+v", plan)
			}
		})
	}
}

func TestPlanBody_ReplaceChecksTextTypeAndStreaming(t *testing.T) {
	tests := []struct {
		name string
		ctx  BodyContext
		read bool
		skip bool
	}{
		{name: "文本", ctx: BodyContext{Media: validMedia(KindText), ContentLength: 10, Limit: 100}, read: true},
		{name: "JSON", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: 10, Limit: 100}, read: true},
		{name: "XML", ctx: BodyContext{Media: validMedia(KindXML), ContentLength: 10, Limit: 100}, read: true},
		{name: "表单", ctx: BodyContext{Media: validMedia(KindForm), ContentLength: 10, Limit: 100}, read: true},
		{name: "缺失类型", ctx: BodyContext{Media: Media{State: StateMissing}, ContentLength: 10, Limit: 100}, read: true},
		{name: "非 UTF-8 文本可替换", ctx: BodyContext{Media: Media{State: StateValid, Kind: KindText, Type: "text/plain", Charset: "iso-8859-1"}, ContentLength: 10, Limit: 100}, read: true},
		{name: "已加载", ctx: BodyContext{Media: validMedia(KindText), ContentLength: 10, Limit: 100, Loaded: true, BodyBytes: 10}},
		{name: "二进制", ctx: BodyContext{Media: validMedia(KindBinary), ContentLength: 10, Limit: 100}, skip: true},
		{name: "multipart", ctx: BodyContext{Media: validMedia(KindMultipart), ContentLength: 10, Limit: 100}, skip: true},
		{name: "异常类型", ctx: BodyContext{Media: Media{State: StateMalformed}, ContentLength: 10, Limit: 100}, skip: true},
		{name: "SSE 流", ctx: BodyContext{Media: validMedia(KindEventStream), ContentLength: 10, Limit: 100}, skip: true},
		{name: "NDJSON 流", ctx: BodyContext{Media: Media{State: StateValid, Type: "application/x-ndjson", Kind: KindUnknown}, ContentLength: 10, Limit: 100}, skip: true},
		{name: "Trailer", ctx: BodyContext{Media: validMedia(KindText), ContentLength: 10, Limit: 100, HasTrailer: true}, skip: true},
		{name: "压缩", ctx: BodyContext{Media: validMedia(KindText), ContentLength: 10, Limit: 100, Encoded: true}, skip: true},
		{name: "超限", ctx: BodyContext{Media: validMedia(KindText), ContentLength: 101, Limit: 100}, skip: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan := PlanBody(test.ctx, NeedReplace)
			if plan.Read != test.read || plan.Skipped() != test.skip {
				t.Fatalf("PlanBody(replace) = %+v", plan)
			}
		})
	}
}

func TestPlanBody_JSONRequiresParseableTypeAndCharset(t *testing.T) {
	tests := []struct {
		name string
		ctx  BodyContext
		read bool
		skip bool
	}{
		{name: "JSON", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: 10, Limit: 100}, read: true},
		{name: "JSON 未知长度", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: -1, Limit: 100}, read: true},
		{name: "JSON 已加载", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: 10, Limit: 100, Loaded: true, BodyBytes: 10}},
		{name: "空正文缺失类型", ctx: BodyContext{Media: Media{State: StateMissing}, ContentLength: 0, Limit: 100}, read: true},
		{name: "空正文已加载缺失类型", ctx: BodyContext{Media: Media{State: StateMissing}, Loaded: true, BodyBytes: 0}},
		{name: "非空正文缺失类型", ctx: BodyContext{Media: Media{State: StateMissing}, ContentLength: 10, Limit: 100}, skip: true},
		{name: "未知长度缺失类型", ctx: BodyContext{Media: Media{State: StateMissing}, ContentLength: -1, Limit: 100}, skip: true},
		{name: "文本类型", ctx: BodyContext{Media: validMedia(KindText), ContentLength: 10, Limit: 100}, skip: true},
		{name: "表单类型", ctx: BodyContext{Media: validMedia(KindForm), ContentLength: 10, Limit: 100}, skip: true},
		{name: "异常类型", ctx: BodyContext{Media: Media{State: StateMalformed}, ContentLength: 10, Limit: 100}, skip: true},
		{name: "multipart", ctx: BodyContext{Media: validMedia(KindMultipart), ContentLength: 10, Limit: 100}, skip: true},
		{name: "非 UTF-8", ctx: BodyContext{Media: Media{State: StateValid, Kind: KindJSON, Type: "application/json", Charset: "iso-8859-1"}, ContentLength: 10, Limit: 100}, skip: true},
		{name: "SSE", ctx: BodyContext{Media: validMedia(KindEventStream), ContentLength: 10, Limit: 100}, skip: true},
		{name: "gRPC JSON 流", ctx: BodyContext{Media: Media{State: StateValid, Kind: KindJSON, Type: "application/grpc+json"}, ContentLength: 10, Limit: 100}, skip: true},
		{name: "Trailer", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: 10, Limit: 100, HasTrailer: true}, skip: true},
		{name: "压缩", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: 10, Limit: 100, Encoded: true}, skip: true},
		{name: "超限", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: 101, Limit: 100}, skip: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan := PlanBody(test.ctx, NeedJSON)
			if plan.Read != test.read || plan.Skipped() != test.skip {
				t.Fatalf("PlanBody(json) = %+v", plan)
			}
			if test.skip && plan.Parse != KindUnknown {
				t.Fatalf("跳过时不应指定解析类型: %+v", plan)
			}
			if !test.skip && plan.Parse != KindJSON {
				t.Fatalf("解析类型 = %v, want %v", plan.Parse, KindJSON)
			}
		})
	}
}

func TestPlanBody_FormRequiresParseableTypeAndCharset(t *testing.T) {
	tests := []struct {
		name string
		ctx  BodyContext
		read bool
		skip bool
	}{
		{name: "表单", ctx: BodyContext{Media: validMedia(KindForm), ContentLength: 10, Limit: 100}, read: true},
		{name: "空正文缺失类型", ctx: BodyContext{Media: Media{State: StateMissing}, ContentLength: 0, Limit: 100}, read: true},
		{name: "已加载空正文缺失类型", ctx: BodyContext{Media: Media{State: StateMissing}, Loaded: true, BodyBytes: 0}},
		{name: "非空缺失类型", ctx: BodyContext{Media: Media{State: StateMissing}, ContentLength: 10, Limit: 100}, skip: true},
		{name: "JSON", ctx: BodyContext{Media: validMedia(KindJSON), ContentLength: 10, Limit: 100}, skip: true},
		{name: "异常类型", ctx: BodyContext{Media: Media{State: StateMalformed}, ContentLength: 10, Limit: 100}, skip: true},
		{name: "multipart", ctx: BodyContext{Media: validMedia(KindMultipart), ContentLength: 10, Limit: 100}, skip: true},
		{name: "非 UTF-8", ctx: BodyContext{Media: Media{State: StateValid, Kind: KindForm, Type: "application/x-www-form-urlencoded", Charset: "iso-8859-1"}, ContentLength: 10, Limit: 100}, skip: true},
		{name: "Trailer", ctx: BodyContext{Media: validMedia(KindForm), ContentLength: 10, Limit: 100, HasTrailer: true}, skip: true},
		{name: "压缩", ctx: BodyContext{Media: validMedia(KindForm), ContentLength: 10, Limit: 100, Encoded: true}, skip: true},
		{name: "超限", ctx: BodyContext{Media: validMedia(KindForm), ContentLength: 101, Limit: 100}, skip: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan := PlanBody(test.ctx, NeedForm)
			if plan.Read != test.read || plan.Skipped() != test.skip {
				t.Fatalf("PlanBody(form) = %+v", plan)
			}
			if !test.skip && plan.Parse != KindForm {
				t.Fatalf("解析类型 = %v, want %v", plan.Parse, KindForm)
			}
		})
	}
}

func TestPlanBody_RejectsUnknownOrCombinedNeed(t *testing.T) {
	ctx := BodyContext{Media: validMedia(KindJSON), ContentLength: 10, Limit: 100}
	for _, need := range []Need{0, NeedMatch | NeedJSON, 1 << 7} {
		t.Run(strings.TrimSpace(needName(need)), func(t *testing.T) {
			plan := PlanBody(ctx, need)
			if !plan.Skipped() || plan.Read {
				t.Fatalf("PlanBody(%d) = %+v", need, plan)
			}
		})
	}
}

func TestPlanBody_ZeroLimitDoesNotSkipLargeBody(t *testing.T) {
	plan := PlanBody(BodyContext{Media: validMedia(KindJSON), ContentLength: 1 << 30}, NeedJSON)
	if plan.Skipped() || !plan.Read || plan.Parse != KindJSON {
		t.Fatalf("零上限应视为不限制: %+v", plan)
	}
}

func needName(need Need) string {
	if need == 0 {
		return "zero"
	}
	return "combined"
}
