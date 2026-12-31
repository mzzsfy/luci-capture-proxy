package flow

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFlow_RequestRewriteLegacyJSONAndStoreCopy(t *testing.T) {
	var legacy Flow
	if err := json.Unmarshal([]byte(`{"id":"legacy","method":"GET","host":"example.com","path":"/old","request_headers":{"X-Test":["1"]}}`), &legacy); err != nil {
		t.Fatalf("旧 flow JSON 解码失败: %v", err)
	}
	if legacy.Rewritten || legacy.RequestRewrite != nil {
		t.Fatalf("旧 flow 不应产生请求修改字段: %+v", legacy)
	}

	store := newTestStore(t, filepath.Join(t.TempDir(), "flows.db"), newFixedClock(testBaseTime))
	input := testFlow("flow-rewrite", testBaseTime)
	input.Rewritten = true
	input.RequestRewrite = &RequestRewrite{
		BodyModified: true,
		Rules: []RequestRewriteRule{{
			ID: "r1", Name: "改写", Outcome: "skipped", Message: strings.Repeat("错", MaxErrorBytes*2),
		}},
		Original: &OriginalRequest{
			Host:              "old.example.com",
			Method:            "POST",
			Path:              "/old",
			RequestHeaders:    http.Header{"X-Test": {"a"}},
			RequestBodySample: []byte("old-body"),
			RequestBodyBytes:  8,
		},
	}
	recordFlows(t, store, input)
	input.RequestRewrite.Original.RequestHeaders["X-Test"][0] = "changed"
	input.RequestRewrite.Original.RequestBodySample[0] = 'X'
	input.RequestRewrite.Rules[0].Message = "changed"
	waitForCount(t, store, 1)
	got, err := store.List(Query{})
	if err != nil || len(got) != 1 {
		t.Fatalf("List: len=%d err=%v", len(got), err)
	}
	record := got[0]
	if !record.Rewritten || record.RequestRewrite == nil || record.RequestRewrite.Original == nil {
		t.Fatalf("请求修改字段未持久化: %+v", record)
	}
	original := record.RequestRewrite.Original
	if original.RequestHeaders.Get("X-Test") != "a" || string(original.RequestBodySample) != "old-body" ||
		original.RequestBodyBytes != 8 || record.RequestRewrite.Rules[0].Outcome != "skipped" {
		t.Fatalf("存储未深拷贝请求修改快照: %+v", record.RequestRewrite)
	}
	if len(record.RequestRewrite.Rules[0].Message) > MaxErrorBytes ||
		!utf8.ValidString(record.RequestRewrite.Rules[0].Message) {
		t.Fatalf("规则消息未按 UTF-8 截断: len=%d", len(record.RequestRewrite.Rules[0].Message))
	}
	summaries, err := store.ListSummaries(Query{})
	if err != nil || len(summaries) != 1 || !summaries[0].Rewritten {
		t.Fatalf("列表摘要应包含改写标记: summaries=%+v err=%v", summaries, err)
	}
}
