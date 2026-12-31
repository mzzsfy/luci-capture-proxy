package rewrite

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func testProgram(t *testing.T, settings RequestModification) *Program {
	t.Helper()
	if err := Normalize(&settings); err != nil {
		t.Fatalf("归一化规则失败: %v", err)
	}
	program, err := Compile(settings)
	if err != nil {
		t.Fatalf("编译规则失败: %v", err)
	}
	return program
}

func testRequest(method, target, body string) *http.Request {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, target, reader)
	request.Host = request.URL.Host
	return request
}

func textMatch(mode, value string) *TextMatch {
	return &TextMatch{Mode: mode, Value: value}
}

func TestApply_OrderedRulesCombineModification(t *testing.T) {
	// Given 一条匹配域名、方法、路径、查询、请求头和正文的规则
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "改写请求", Enabled: true,
			Match: RequestRuleMatch{
				Host:    "example.com",
				Methods: []string{"post"},
				Path:    textMatch(MatchPrefix, "/api/"),
				Query: []QueryMatch{
					{Name: "a", Mode: MatchExact, Value: "1"},
					{Name: "same", Mode: MatchExact, Value: "same"},
					{Name: "dup", Mode: MatchExact, Value: "2"},
					{Name: "missing", Mode: MatchAbsent},
				},
				Headers: []HeaderMatch{
					{Name: "X-Test", Mode: MatchContains, Value: "abc", IgnoreCase: true},
					{Name: "X-Del", Mode: MatchExists},
				},
				Body: textMatch(MatchContains, `"name":"alice"`),
			},
			Action: RequestRuleAction{
				Method: " put ",
				Host:   " new.example.com ",
				Path:   "/v2/新 路径",
				Query: []QueryAction{
					{Op: "set", Name: "a", Value: "2"},
					{Op: "add", Name: "a", Value: "3"},
					{Op: "remove", Name: "b"},
					{Op: "set", Name: "q", Value: "中文 &+"},
				},
				Headers: []HeaderAction{
					{Op: "set", Name: "X-A", Value: "one"},
					{Op: "add", Name: "X-A", Value: "two"},
					{Op: "remove", Name: "X-Del"},
					{Op: "add", Name: "X-Empty", Value: ""},
				},
				Cookies: []CookieAction{
					{Op: "set", Name: "session", Value: "new"},
					{Op: "add", Name: "extra", Value: "1"},
					{Op: "remove", Name: "old"},
				},
				Body: &BodyAction{
					Mode:  BodyJSONMerge,
					Value: `{"name":"bob","flag":true,"drop":null,"n":9007199254740993}`,
				},
			},
		}},
	})
	request := testRequest(http.MethodPost, "https://example.com:8443/api/items?a=1&a=9&b=2&same=same&dup=2", `{"name":"alice","drop":1}`)
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	request.Header.Add("X-Test", "xxABCxx")
	request.Header.Set("X-Del", "remove-me")
	request.Header.Set("Cookie", "old=1; session=old; keep=yes")

	// When 应用规则
	out, result, err := program.Apply(request, "AA:BB:CC:DD:EE:01")
	if err != nil {
		t.Fatalf("应用规则失败: %v", err)
	}

	// Then 原始请求不变，转发请求按动作组合更新
	if request.Method != http.MethodPost || request.URL.Path != "/api/items" || request.Header.Get("X-A") != "" {
		t.Fatalf("原始请求不应被修改: %+v", request)
	}
	if out.Method != http.MethodPut || out.URL.Path != "/v2/新 路径" {
		t.Fatalf("方法或路径未更新: %s %s", out.Method, out.URL.Path)
	}
	if out.URL.RawQuery != "a=2&a=3&dup=2&q=%E4%B8%AD%E6%96%87+%26%2B&same=same" {
		t.Fatalf("查询参数异常: %q", out.URL.RawQuery)
	}
	if out.Host != "new.example.com:8443" || out.URL.EscapedPath() != "/v2/%E6%96%B0%20%E8%B7%AF%E5%BE%84" {
		t.Fatalf("Host 或编码路径异常: Host=%q Path=%q", out.Host, out.URL.EscapedPath())
	}
	if got := out.Header.Values("X-A"); len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("请求头追加异常: %v", got)
	}
	if out.Header.Get("X-Del") != "" || out.Header.Get("X-Empty") != "" {
		t.Fatalf("请求头删除或空值异常: %v", out.Header)
	}
	if out.Header.Get("Cookie") != "session=new; keep=yes; extra=1" {
		t.Fatalf("Cookie 修改异常: %q", out.Header.Get("Cookie"))
	}
	var body map[string]any
	decoder := json.NewDecoder(out.Body)
	decoder.UseNumber()
	if err := decoder.Decode(&body); err != nil {
		t.Fatalf("修改后的正文不是 JSON: %v", err)
	}
	if body["name"] != "bob" || body["flag"] != true || body["n"].(json.Number).String() != "9007199254740993" {
		t.Fatalf("JSON 合并结果异常: %#v", body)
	}
	if _, ok := body["drop"]; ok {
		t.Fatal("null 合并补丁应删除字段")
	}
	if out.ContentLength != int64(len(`{"flag":true,"name":"bob","n":9007199254740993}`)) {
		t.Fatalf("ContentLength 未更新: %d", out.ContentLength)
	}
	if result.EffectiveHost != "new.example.com" || !result.Modified || !result.BodyModified {
		t.Fatalf("结果标记异常: %+v", result)
	}
	if result.OriginalBody == nil || !strings.Contains(string(result.OriginalBody), `"alice"`) {
		t.Fatalf("原始正文快照缺失: %q", result.OriginalBody)
	}
	if len(result.Rules) != 1 || result.Rules[0].Outcome != OutcomeApplied {
		t.Fatalf("规则结果异常: %+v", result.Rules)
	}
}

func TestApply_DisabledOrUnmatchedLeavesForwardedRequestUnchanged(t *testing.T) {
	cases := []struct {
		name     string
		settings RequestModification
	}{
		{
			name: "总开关关闭",
			settings: RequestModification{
				Enabled: false,
				Rules: []RequestRule{{
					ID: "r1", Name: "改写", Enabled: true,
					Action: RequestRuleAction{Path: "/changed"},
				}},
			},
		},
		{
			name: "规则停用",
			settings: RequestModification{
				Enabled: true,
				Rules: []RequestRule{{
					ID: "r1", Name: "改写", Enabled: false,
					Action: RequestRuleAction{Path: "/changed"},
				}},
			},
		},
		{
			name: "未命中路径",
			settings: RequestModification{
				Enabled: true,
				Rules: []RequestRule{{
					ID: "r1", Name: "改写", Enabled: true,
					Match:  RequestRuleMatch{Path: textMatch(MatchExact, "/other")},
					Action: RequestRuleAction{Path: "/changed"},
				}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			program := testProgram(t, tc.settings)
			request := testRequest(http.MethodGet, "https://example.com/keep?x=1", "")
			out, result, err := program.Apply(request, "AA:BB:CC:DD:EE:01")
			if err != nil {
				t.Fatal(err)
			}
			if out != request {
				t.Fatal("无修改时应返回原请求")
			}
			if result.Modified || len(result.Rules) != 0 {
				t.Fatalf("不应产生规则结果: %+v", result)
			}
		})
	}
}

func TestApply_PreviewIgnoresGlobalSwitch(t *testing.T) {
	program := testProgram(t, RequestModification{
		Enabled: false,
		Rules: []RequestRule{{
			ID: "r1", Name: "预览", Enabled: true, Action: RequestRuleAction{Method: "POST"},
		}},
	})
	request := testRequest(http.MethodGet, "https://example.com/", "")
	if out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01"); err != nil || out != request || result.Modified {
		t.Fatalf("总开关关闭时 Apply 不应执行: %+v %v", result, err)
	}
	out, result, err := program.Preview(request, "aa:bb:cc:dd:ee:01")
	if err != nil || out.Method != http.MethodPost || !result.Modified {
		t.Fatalf("预览应执行规则: method=%s result=%+v err=%v", out.Method, result, err)
	}
}

func TestApply_BodyTooLargePreservesStreamAndSkipsRule(t *testing.T) {
	payload := strings.Repeat("a", MaxBodyBytes+128)
	request := testRequest(http.MethodPost, "https://example.com/upload", payload)
	request.Header.Set("Content-Type", "text/plain")
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "替换正文", Enabled: true,
			Match:  RequestRuleMatch{Body: textMatch(MatchContains, "a")},
			Action: RequestRuleAction{Headers: []HeaderAction{{Op: "set", Name: "X-Changed", Value: "1"}}, Body: &BodyAction{Mode: BodyReplace, Value: "small"}},
		}},
	})
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if result.Modified || len(result.Rules) != 1 || result.Rules[0].Outcome != OutcomeSkipped {
		t.Fatalf("超大正文应跳过规则: %+v", result)
	}
	if out.Header.Get("X-Changed") != "" {
		t.Fatal("跳过的规则不能部分应用")
	}
	data, err := io.ReadAll(out.Body)
	if err != nil || len(data) != len(payload) || !bytes.Equal(data, []byte(payload)) {
		t.Fatalf("重建流后正文不一致: len=%d err=%v", len(data), err)
	}
}

func TestApply_BodyMatchDoesNotReadForNonMatchingPath(t *testing.T) {
	reader := &countingBody{Reader: strings.NewReader("body")}
	request := testRequest(http.MethodPost, "https://example.com/other", "")
	request.Body = reader
	request.ContentLength = 4
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "正文", Enabled: true,
			Match:  RequestRuleMatch{Path: textMatch(MatchExact, "/match"), Body: textMatch(MatchContains, "body")},
			Action: RequestRuleAction{Method: "PUT"},
		}},
	})
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil || result.Modified || out != request {
		t.Fatalf("不匹配路径时不应修改或读取正文: %+v %v", result, err)
	}
	if reader.read {
		t.Fatal("正文条件不应在其他条件不满足时读取正文")
	}
}

type countingBody struct {
	io.Reader
	read      bool
	bytesRead int
}

func (b *countingBody) Read(p []byte) (int, error) {
	b.read = true
	n, err := b.Reader.Read(p)
	b.bytesRead += n
	return n, err
}

func (b *countingBody) Close() error { return nil }

func TestApply_SkipsCompressedBodiesWithoutReading(t *testing.T) {
	reader := &countingBody{Reader: strings.NewReader("aaacompressed")}
	request := testRequest(http.MethodPost, "https://example.com/", "")
	request.Body = reader
	request.ContentLength = 12
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("Content-Type", "text/plain")
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "替换", Enabled: true,
			Match:  RequestRuleMatch{Body: textMatch(MatchContains, "aaa")},
			Action: RequestRuleAction{Headers: []HeaderAction{{Op: "set", Name: "X-Fail", Value: "1"}}, Body: &BodyAction{Mode: BodyReplace, Value: "x"}},
		}},
	})
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if result.Modified || len(result.Rules) != 1 || result.Rules[0].Outcome != OutcomeSkipped {
		t.Fatalf("压缩正文应跳过: %+v", result)
	}
	if reader.read || out.Header.Get("X-Fail") != "" || out != request {
		t.Fatalf("压缩请求不应被读取或部分修改: read=%v headers=%v", reader.read, out.Header)
	}
}

func TestApply_TrailerBodyActionRollsBackWholeRule(t *testing.T) {
	request := testRequest(http.MethodPost, "https://example.com/", "old")
	request.Header.Set("Content-Type", "text/plain")
	request.Trailer = http.Header{"X-Trailer": nil}
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{
			{
				ID: "r1", Name: "带 Trailer", Enabled: true,
				Action: RequestRuleAction{
					Headers: []HeaderAction{{Op: "set", Name: "X-First", Value: "1"}},
					Body:    &BodyAction{Mode: BodyReplace, Value: "new"},
				},
			},
			{
				ID: "r2", Name: "失败后的规则", Enabled: true,
				Action: RequestRuleAction{Headers: []HeaderAction{{Op: "set", Name: "X-Second", Value: "2"}}},
			},
		},
	})
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if result.Rules[0].Outcome != OutcomeSkipped || result.Rules[1].Outcome != OutcomeApplied {
		t.Fatalf("规则结果异常: %+v", result.Rules)
	}
	if out.Header.Get("X-First") != "" || out.Header.Get("X-Second") != "2" {
		t.Fatalf("失败规则应整体回滚，后续规则仍执行: %v", out.Header)
	}
	if result.BodyModified {
		t.Fatal("正文不应被修改")
	}
}

func TestApply_UnsupportedBodyTypeRollsBackHeaders(t *testing.T) {
	request := testRequest(http.MethodPost, "https://example.com/", "\x00\x01")
	request.Header.Set("Content-Type", "application/octet-stream")
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "二进制", Enabled: true,
			Action: RequestRuleAction{
				Headers: []HeaderAction{{Op: "set", Name: "X-Partial", Value: "1"}},
				Body:    &BodyAction{Mode: BodyReplace, Value: "text"},
			},
		}},
	})
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if result.Modified || out.Header.Get("X-Partial") != "" {
		t.Fatalf("不支持的类型应整体跳过: %+v headers=%v", result, out.Header)
	}
	if result.Rules[0].Outcome != OutcomeSkipped || result.Rules[0].Message == "" {
		t.Fatalf("缺少跳过原因: %+v", result.Rules)
	}
}

func TestApply_FormAndPlainReplace(t *testing.T) {
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "表单", Enabled: true,
			Action: RequestRuleAction{Body: &BodyAction{
				Mode: BodyForm,
				Form: []FormAction{
					{Op: "set", Name: "name", Value: "new name"},
					{Op: "add", Name: "tag", Value: "b"},
					{Op: "remove", Name: "drop"},
					{Op: "set", Name: "empty", Value: ""},
					{Op: "set", Name: "中文", Value: "值 &+"},
				},
			}},
		}, {
			ID: "r2", Name: "替换", Enabled: true,
			Action: RequestRuleAction{Body: &BodyAction{Mode: BodyReplace, Value: "纯文本\n第二行", ContentType: "text/plain; charset=utf-8"}},
		}},
	})
	request := testRequest(http.MethodPost, "https://example.com/form", "name=old&tag=a&drop=1&keep=yes")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(out.Body)
	if string(data) != "纯文本\n第二行" || out.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("最终正文或类型异常: %q %q", data, out.Header.Get("Content-Type"))
	}
	if len(result.Rules) != 2 || result.Rules[0].Outcome != OutcomeApplied || result.Rules[1].Outcome != OutcomeApplied {
		t.Fatalf("规则结果异常: %+v", result.Rules)
	}
	if out.ContentLength != int64(len("纯文本\n第二行")) {
		t.Fatalf("长度未更新: %d", out.ContentLength)
	}
}

func TestApply_FormRuleAloneProducesEncodedBody(t *testing.T) {
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "表单", Enabled: true,
			Action: RequestRuleAction{Body: &BodyAction{
				Mode: BodyForm,
				Form: []FormAction{
					{Op: "set", Name: "name", Value: "new name"},
					{Op: "add", Name: "tag", Value: "b"},
					{Op: "remove", Name: "drop"},
					{Op: "set", Name: "empty", Value: ""},
					{Op: "set", Name: "中文", Value: "值 &+"},
				},
			}},
		}},
	})
	request := testRequest(http.MethodPost, "https://example.com/form", "name=old&tag=a&drop=1&keep=yes")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(out.Body)
	want := "empty=&keep=yes&name=new+name&tag=a&tag=b&%E4%B8%AD%E6%96%87=%E5%80%BC+%26%2B"
	if string(data) != want {
		t.Fatalf("表单正文异常: %q want %q", data, want)
	}
	if result.Rules[0].Outcome != OutcomeApplied {
		t.Fatalf("规则应生效: %+v", result)
	}
}

func TestApply_QueryEncodingAndEmptyValues(t *testing.T) {
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "查询", Enabled: true,
			Action: RequestRuleAction{Query: []QueryAction{
				{Op: "set", Name: "empty", Value: ""},
				{Op: "add", Name: "space", Value: "a b&c"},
				{Op: "remove", Name: "dup"},
				{Op: "set", Name: "中文", Value: "值"},
			}},
		}},
	})
	request := testRequest(http.MethodGet, "https://example.com/p?dup=1&dup=2&keep=%E4%B8%AD&empty=old", "")
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if out.URL.RawQuery != "empty=&keep=%E4%B8%AD&space=a+b%26c&%E4%B8%AD%E6%96%87=%E5%80%BC" {
		t.Fatalf("查询编码异常: %q", out.URL.RawQuery)
	}
	if !result.Modified || result.Rules[0].Outcome != OutcomeApplied {
		t.Fatalf("查询规则应生效: %+v", result)
	}
}

func TestApply_CookiePreservesUntouchedAndRemovesAll(t *testing.T) {
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "清空 Cookie", Enabled: true,
			Action: RequestRuleAction{Cookies: []CookieAction{{Op: "remove", Name: "a"}}},
		}, {
			ID: "r2", Name: "设置 Cookie", Enabled: true,
			Action: RequestRuleAction{Cookies: []CookieAction{{Op: "set", Name: "a", Value: "1"}, {Op: "add", Name: "a", Value: "2"}}},
		}},
	})
	request := testRequest(http.MethodGet, "https://example.com/", "")
	request.Header.Add("Cookie", "a=old; b=2")
	request.Header.Add("Cookie", "a=old2; broken")
	out, _, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if out.Header.Get("Cookie") != "b=2; broken; a=1; a=2" {
		t.Fatalf("Cookie 顺序或保留项异常: %q", out.Header.Get("Cookie"))
	}
	request.Header.Del("Cookie")
	program = testProgram(t, RequestModification{Enabled: true, Rules: []RequestRule{{
		ID: "r1", Name: "删空", Enabled: true,
		Action: RequestRuleAction{Cookies: []CookieAction{{Op: "remove", Name: "a"}}},
	}}})
	request.Header.Set("Cookie", "a=1; a=2")
	out, _, err = program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Header["Cookie"]; ok {
		t.Fatalf("全部删除后 Cookie 头应移除: %v", out.Header)
	}
}

func TestApply_NoChangeMatchRecordedButNotModified(t *testing.T) {
	request := testRequest(http.MethodGet, "https://example.com/?x=1", "")
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "无变化", Enabled: true,
			Action: RequestRuleAction{Method: "GET", Host: "example.com", Path: "/"},
		}},
	})
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if result.Modified || out != request {
		t.Fatalf("同值动作不应产生净修改: %+v", result)
	}
	if len(result.Rules) != 1 || result.Rules[0].Outcome != OutcomeNoChange {
		t.Fatalf("应记录无变化结果: %+v", result.Rules)
	}
}

func TestApply_BodyContentTypeCases(t *testing.T) {
	t.Run("缺少 Content-Type 的非空正文不能被 JSON 或表单修改", func(t *testing.T) {
		program := testProgram(t, RequestModification{
			Enabled: true,
			Rules: []RequestRule{
				{ID: "r1", Name: "JSON", Enabled: true, Action: RequestRuleAction{Body: &BodyAction{Mode: BodyJSONMerge, Value: `{"x":1}`}}},
				{ID: "r2", Name: "表单", Enabled: true, Action: RequestRuleAction{Body: &BodyAction{Mode: BodyForm, Form: []FormAction{{Op: "set", Name: "x", Value: "1"}}}}},
			},
		})
		request := testRequest(http.MethodPost, "https://example.com/", "abc")
		out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
		if err != nil {
			t.Fatal(err)
		}
		if result.Modified || len(result.Rules) != 2 {
			t.Fatalf("缺少类型时不应修改: %+v", result)
		}
		data, _ := io.ReadAll(out.Body)
		if string(data) != "abc" {
			t.Fatalf("跳过规则后正文异常: %q", data)
		}
		for _, rule := range result.Rules {
			if rule.Outcome != OutcomeSkipped {
				t.Fatalf("应跳过规则: %+v", result.Rules)
			}
		}
	})
	t.Run("JSON 原文非法时跳过且不丢正文", func(t *testing.T) {
		program := testProgram(t, RequestModification{
			Enabled: true,
			Rules:   []RequestRule{{ID: "r1", Name: "JSON", Enabled: true, Action: RequestRuleAction{Body: &BodyAction{Mode: BodyJSONMerge, Value: `{"x":1}`}}}},
		})
		request := testRequest(http.MethodPost, "https://example.com/", "{bad")
		request.Header.Set("Content-Type", "application/json")
		out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
		if err != nil {
			t.Fatal(err)
		}
		if result.Modified || out.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("非法 JSON 不应修改请求: %+v", result)
		}
		data, _ := io.ReadAll(out.Body)
		if string(data) != "{bad" {
			t.Fatalf("失败后正文丢失: %q", data)
		}
	})
}

func TestApply_BodyActionSkipsIncompatibleTypeWithoutReading(t *testing.T) {
	tests := []struct {
		name        string
		contentType []string
		action      BodyAction
		payload     string
	}{
		{
			name:        "JSON 合并遇到二进制类型",
			contentType: []string{"application/octet-stream"},
			action:      BodyAction{Mode: BodyJSONMerge, Value: `{"x":2}`},
			payload:     `{"x":1}`,
		},
		{
			name:        "JSON 合并遇到文件上传类型",
			contentType: []string{"multipart/form-data; boundary=abc"},
			action:      BodyAction{Mode: BodyJSONMerge, Value: `{"x":2}`},
			payload:     `{"x":1}`,
		},
		{
			name:        "JSON 合并遇到格式异常的 Content-Type",
			contentType: []string{"application/json; charset"},
			action:      BodyAction{Mode: BodyJSONMerge, Value: `{"x":2}`},
			payload:     `{"x":1}`,
		},
		{
			name:        "JSON 合并遇到重复 Content-Type",
			contentType: []string{"application/json", "application/json"},
			action:      BodyAction{Mode: BodyJSONMerge, Value: `{"x":2}`},
			payload:     `{"x":1}`,
		},
		{
			name:        "JSON 合并不支持非 UTF-8 字符集",
			contentType: []string{"application/json; charset=iso-8859-1"},
			action:      BodyAction{Mode: BodyJSONMerge, Value: `{"x":2}`},
			payload:     `{"x":1}`,
		},
		{
			name:        "JSON 合并不接受缺失类型",
			contentType: nil,
			action:      BodyAction{Mode: BodyJSONMerge, Value: `{"x":2}`},
			payload:     `{"x":1}`,
		},
		{
			name:        "表单动作遇到 JSON 类型",
			contentType: []string{"application/json"},
			action:      BodyAction{Mode: BodyForm, Form: []FormAction{{Op: ActionSet, Name: "x", Value: "2"}}},
			payload:     `{"x":1}`,
		},
		{
			name:        "表单动作遇到文件上传类型",
			contentType: []string{"multipart/form-data; boundary=abc"},
			action:      BodyAction{Mode: BodyForm, Form: []FormAction{{Op: ActionSet, Name: "x", Value: "2"}}},
			payload:     "x=1",
		},
		{
			name:        "文本替换遇到二进制类型",
			contentType: []string{"application/octet-stream"},
			action:      BodyAction{Mode: BodyReplace, Value: "new"},
			payload:     "original",
		},
		{
			name:        "文本替换遇到文件上传类型",
			contentType: []string{"multipart/form-data; boundary=abc"},
			action:      BodyAction{Mode: BodyReplace, Value: "new"},
			payload:     "original",
		},
		{
			name:        "文本替换遇到格式异常的类型",
			contentType: []string{"text/plain; charset"},
			action:      BodyAction{Mode: BodyReplace, Value: "new"},
			payload:     "original",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Given 正文动作与声明的 Content-Type 不兼容
			program := testProgram(t, RequestModification{
				Enabled: true,
				Rules: []RequestRule{{
					ID: "r1", Name: "类型不兼容", Enabled: true,
					Action: RequestRuleAction{
						Headers: []HeaderAction{{Op: ActionSet, Name: "X-Partial", Value: "1"}},
						Body:    &test.action,
					},
				}},
			})
			request := testRequest(http.MethodPost, "https://example.com/upload", test.payload)
			body := &countingBody{Reader: request.Body}
			request.Body = body
			if test.contentType != nil {
				request.Header["Content-Type"] = append([]string(nil), test.contentType...)
			} else {
				request.Header.Del("Content-Type")
			}

			// When 应用规则
			out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
			if err != nil {
				t.Fatal(err)
			}

			// Then 规则整体跳过且不读取正文
			if result.Modified || out.Header.Get("X-Partial") != "" {
				t.Fatalf("类型不兼容时不应部分修改: %+v headers=%v", result, out.Header)
			}
			if len(result.Rules) != 1 || result.Rules[0].Outcome != OutcomeSkipped || result.Rules[0].Message == "" {
				t.Fatalf("应记录跳过原因: %+v", result.Rules)
			}
			if body.read {
				t.Fatal("类型不兼容时不应读取正文")
			}
		})
	}
}

func TestApply_BodyActionSkipsOversizedBodyByContentLength(t *testing.T) {
	// Given 声明长度超过上限的 JSON 正文
	payload := strings.Repeat("a", MaxBodyBytes+1)
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "超大正文", Enabled: true,
			Action: RequestRuleAction{
				Headers: []HeaderAction{{Op: ActionSet, Name: "X-Partial", Value: "1"}},
				Body:    &BodyAction{Mode: BodyJSONMerge, Value: `{"x":2}`},
			},
		}},
	})
	request := testRequest(http.MethodPost, "https://example.com/upload", payload)
	body := &countingBody{Reader: request.Body}
	request.Body = body
	request.ContentLength = int64(len(payload))
	request.Header.Set("Content-Type", "application/json")

	// When 应用规则
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}

	// Then 按声明长度直接跳过，不读取也不部分修改
	if result.Modified || out.Header.Get("X-Partial") != "" {
		t.Fatalf("超大正文不应部分修改: %+v headers=%v", result, out.Header)
	}
	if len(result.Rules) != 1 || result.Rules[0].Outcome != OutcomeSkipped {
		t.Fatalf("超大正文应跳过规则: %+v", result.Rules)
	}
	if body.read {
		t.Fatal("声明长度已超限时不应读取正文")
	}
}

func TestApply_BodyConditionStillReadsDeclaredBinaryBody(t *testing.T) {
	// Given 显式正文条件与二进制 Content-Type
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "安全检查", Enabled: true,
			Match:  RequestRuleMatch{Body: textMatch(MatchContains, "needle")},
			Action: RequestRuleAction{Method: http.MethodPut},
		}},
	})
	request := testRequest(http.MethodPost, "https://example.com/", "needle")
	body := &countingBody{Reader: request.Body}
	request.Body = body
	request.Header.Set("Content-Type", "application/octet-stream")

	// When 应用规则
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}

	// Then 正文条件仍执行，不因客户端声明类型被跳过
	if out.Method != http.MethodPut || !result.Modified || !body.read {
		t.Fatalf("显式正文条件被跳过: method=%s result=%+v read=%v", out.Method, result, body.read)
	}
}

func TestApply_BodyActionUsesHeaderStageContentType(t *testing.T) {
	// Given 头动作先设置 JSON 类型，再由正文动作合并
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "先改类型", Enabled: true,
			Action: RequestRuleAction{
				Headers: []HeaderAction{{Op: ActionSet, Name: "Content-Type", Value: "application/json"}},
				Body:    &BodyAction{Mode: BodyJSONMerge, Value: `{"added":true}`},
			},
		}},
	})
	request := testRequest(http.MethodPost, "https://example.com/", `{"x":1}`)
	request.Header.Set("Content-Type", "text/plain")

	// When 应用规则
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}

	// Then 正文动作按头动作后的类型解析
	data, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"added":true,"x":1}` || out.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("正文或类型异常: %q %q", data, out.Header.Get("Content-Type"))
	}
	if !result.Modified || len(result.Rules) != 1 || result.Rules[0].Outcome != OutcomeApplied {
		t.Fatalf("规则应生效: %+v", result)
	}
}

func TestApply_EmptyBodyWithoutContentTypeAllowsJSONAndForm(t *testing.T) {
	for _, test := range []struct {
		name     string
		action   BodyAction
		wantBody string
		wantType string
	}{
		{
			name:     "JSON 合并",
			action:   BodyAction{Mode: BodyJSONMerge, Value: `{"x":1}`},
			wantBody: `{"x":1}`,
			wantType: "application/json",
		},
		{
			name:     "表单修改",
			action:   BodyAction{Mode: BodyForm, Form: []FormAction{{Op: ActionSet, Name: "x", Value: "1"}}},
			wantBody: "x=1",
			wantType: "application/x-www-form-urlencoded",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Given 空正文且没有 Content-Type
			program := testProgram(t, RequestModification{
				Enabled: true,
				Rules: []RequestRule{{
					ID: "r1", Name: "创建正文", Enabled: true,
					Action: RequestRuleAction{Body: &test.action},
				}},
			})
			request := testRequest(http.MethodPost, "https://example.com/", "")

			// When 应用规则
			out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
			if err != nil {
				t.Fatal(err)
			}

			// Then 允许创建对应类型正文
			data, err := io.ReadAll(out.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != test.wantBody || out.Header.Get("Content-Type") != test.wantType {
				t.Fatalf("正文或类型异常: %q %q", data, out.Header.Get("Content-Type"))
			}
			if !result.Modified || result.Rules[0].Outcome != OutcomeApplied {
				t.Fatalf("规则应生效: %+v", result)
			}
		})
	}
}

func TestApply_MultipleJSONMergesReuseBodyAndPreserveResult(t *testing.T) {
	// Given 连续 JSON 合并与一个因类型不兼容而跳过的表单规则
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{
			{ID: "r1", Name: "合并一", Enabled: true, Action: RequestRuleAction{Body: &BodyAction{Mode: BodyJSONMerge, Value: `{"first":1,"big":9007199254740993}`}}},
			{ID: "r2", Name: "表单跳过", Enabled: true, Action: RequestRuleAction{Headers: []HeaderAction{{Op: ActionSet, Name: "X-Partial", Value: "1"}}, Body: &BodyAction{Mode: BodyForm, Form: []FormAction{{Op: ActionSet, Name: "x", Value: "2"}}}}},
			{ID: "r3", Name: "合并二", Enabled: true, Action: RequestRuleAction{Body: &BodyAction{Mode: BodyJSONMerge, Value: `{"second":2,"big":9007199254740995}`}}},
		},
	})
	payload := `{"x":1}`
	request := testRequest(http.MethodPost, "https://example.com/", payload)
	body := &countingBody{Reader: request.Body}
	request.Body = body
	request.Header.Set("Content-Type", "application/json")

	// When 应用规则
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}

	// Then 正文只读取一次，跳过的规则不污染解析缓存，大整数不丢失
	data, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"big":9007199254740995,"first":1,"second":2,"x":1}` {
		t.Fatalf("合并结果异常: %q", data)
	}
	if body.bytesRead != len(payload) {
		t.Fatalf("正文读取字节数 = %d, want %d", body.bytesRead, len(payload))
	}
	if out.Header.Get("X-Partial") != "" {
		t.Fatalf("跳过规则不应留下请求头: %v", out.Header)
	}
	if len(result.Rules) != 3 || result.Rules[0].Outcome != OutcomeApplied ||
		result.Rules[1].Outcome != OutcomeSkipped || result.Rules[2].Outcome != OutcomeApplied {
		t.Fatalf("规则结果异常: %+v", result.Rules)
	}
}

func TestApply_MultipleFormActionsReuseBodyAndPreserveResult(t *testing.T) {
	// Given 连续表单修改
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{
			{ID: "r1", Name: "表单一", Enabled: true, Action: RequestRuleAction{Body: &BodyAction{Mode: BodyForm, Form: []FormAction{{Op: ActionSet, Name: "a", Value: "1"}}}}},
			{ID: "r2", Name: "表单二", Enabled: true, Action: RequestRuleAction{Body: &BodyAction{Mode: BodyForm, Form: []FormAction{{Op: ActionSet, Name: "b", Value: "2"}}}}},
		},
	})
	payload := "a=0&c=3"
	request := testRequest(http.MethodPost, "https://example.com/", payload)
	body := &countingBody{Reader: request.Body}
	request.Body = body
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// When 应用规则
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}

	// Then 正文只读取一次且两次修改都生效
	data, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "a=1&b=2&c=3" {
		t.Fatalf("表单结果异常: %q", data)
	}
	if body.bytesRead != len(payload) || len(result.Rules) != 2 ||
		result.Rules[0].Outcome != OutcomeApplied || result.Rules[1].Outcome != OutcomeApplied {
		t.Fatalf("表单重复执行异常: read=%d rules=%+v", body.bytesRead, result.Rules)
	}
}

func TestApply_ValidationRejectsInvalidRules(t *testing.T) {
	validRule := RequestRule{
		ID: "r1", Name: "规则", Enabled: true,
		Action: RequestRuleAction{Headers: []HeaderAction{{Op: "set", Name: "X-A", Value: "1"}}},
	}
	cases := []struct {
		name     string
		settings RequestModification
	}{
		{name: "非法正则", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Enabled: true, Match: RequestRuleMatch{Path: textMatch(MatchRegex, "[")}, Action: validRule.Action}}}},
		{name: "正则带空值", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Enabled: true, Match: RequestRuleMatch{Body: textMatch(MatchRegex, "")}, Action: validRule.Action}}}},
		{name: "规则 ID 重复", settings: RequestModification{Enabled: true, Rules: []RequestRule{validRule, validRule}}},
		{name: "ID 非法", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "bad id", Name: "规则", Action: validRule.Action}}}},
		{name: "缺少名称", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Action: validRule.Action}}}},
		{name: "缺少动作", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则"}}}},
		{name: "方法非法", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Method: "G T"}}}}},
		{name: "Host 带端口", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Host: "example.com:8080"}}}}},
		{name: "路径无斜杠", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Path: "x"}}}}},
		{name: "路径带查询", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Path: "/x?y=1"}}}}},
		{name: "请求头注入", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Headers: []HeaderAction{{Op: "set", Name: "X-A", Value: "a\r\nB: c"}}}}}}},
		{name: "受保护请求头", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Headers: []HeaderAction{{Op: "set", Name: "Content-Length", Value: "1"}}}}}}},
		{name: "编码请求头", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Headers: []HeaderAction{{Op: "set", Name: "Content-Encoding", Value: "gzip"}}}}}}},
		{name: "Cookie 值分号", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Cookies: []CookieAction{{Op: "set", Name: "a", Value: "x;y"}}}}}}},
		{name: "JSON 补丁非法", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Body: &BodyAction{Mode: BodyJSONMerge, Value: "{"}}}}}},
		{name: "替换二进制类型", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Body: &BodyAction{Mode: BodyReplace, Value: "x", ContentType: "application/octet-stream"}}}}}},
		{name: "表单缺少操作", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Body: &BodyAction{Mode: BodyForm}}}}}},
		{name: "正文模式非法", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Action: RequestRuleAction{Body: &BodyAction{Mode: "unknown"}}}}}},
		{name: "Host 条件非法", settings: RequestModification{Enabled: true, Rules: []RequestRule{{ID: "r1", Name: "规则", Match: RequestRuleMatch{Host: "a*"}, Action: validRule.Action}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings := tc.settings
			if err := Normalize(&settings); err != nil {
				return
			}
			if err := Validate(settings); err == nil {
				t.Fatal("非法规则应校验失败")
			}
		})
	}
}

func TestApply_DeviceMACAndRegexMatching(t *testing.T) {
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{
			{
				ID: "other-device", Name: "其他设备", Enabled: true,
				Match:  RequestRuleMatch{DeviceMAC: "aa:bb:cc:dd:ee:02", Host: ".example.com"},
				Action: RequestRuleAction{Headers: []HeaderAction{{Op: "set", Name: "X-Device", Value: "other"}}},
			},
			{
				ID: "regex", Name: "正则", Enabled: true,
				Match: RequestRuleMatch{
					Host:    "*.example.com",
					Path:    &TextMatch{Mode: MatchRegex, Value: "^/api/v[0-9]+/", IgnoreCase: true},
					Headers: []HeaderMatch{{Name: "X-Token", Mode: MatchRegex, Value: "^abc[0-9]+$", IgnoreCase: true}},
				},
				Action: RequestRuleAction{Headers: []HeaderAction{{Op: "set", Name: "X-Regex", Value: "1"}}},
			},
		},
	})
	request := testRequest(http.MethodGet, "https://api.example.com/API/V2/items", "")
	request.Header.Set("X-Token", "ABC123")
	out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if out.Header.Get("X-Device") != "" || out.Header.Get("X-Regex") != "1" {
		t.Fatalf("设备作用域或正则条件异常: %v result=%+v", out.Header, result)
	}
	if len(result.Rules) != 1 || result.Rules[0].ID != "regex" {
		t.Fatalf("规则命中结果异常: %+v", result.Rules)
	}
}

func TestApply_ReadErrorAborts(t *testing.T) {
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "正文", Enabled: true,
			Match:  RequestRuleMatch{Body: textMatch(MatchContains, "x")},
			Action: RequestRuleAction{Method: "POST"},
		}},
	})
	request := testRequest(http.MethodPost, "https://example.com/", "")
	request.Body = failingBody{}
	request.ContentLength = 1
	_, _, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
	if err == nil || !strings.Contains(err.Error(), "读取请求正文失败") {
		t.Fatalf("正文读取错误应返回: %v", err)
	}
}

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("boom") }
func (failingBody) Close() error             { return nil }

func TestApply_ConcurrentRequestsShareImmutableProgram(t *testing.T) {
	program := testProgram(t, RequestModification{
		Enabled: true,
		Rules: []RequestRule{{
			ID: "r1", Name: "并发", Enabled: true,
			Action: RequestRuleAction{
				Path: "/changed",
				Headers: []HeaderAction{
					{Op: "set", Name: "X-A", Value: "1"},
					{Op: "add", Name: "X-B", Value: "2"},
					{Op: "remove", Name: "X-C"},
				},
				Cookies: []CookieAction{{Op: "set", Name: "session", Value: "new"}},
				Body:    &BodyAction{Mode: BodyReplace, Value: "shared"},
			},
		}},
	})
	const workers = 32
	var wait sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			request := testRequest(http.MethodPost, "https://example.com/original", "original")
			request.Header.Set("Cookie", "session=old")
			out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
			if err != nil {
				errs <- err
				return
			}
			data, _ := io.ReadAll(out.Body)
			if !result.Modified || out.URL.Path != "/changed" || string(data) != "shared" ||
				out.Header.Get("Cookie") != "session=new" || request.URL.Path != "/original" {
				errs <- errors.New("并发请求结果异常")
			}
		}()
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
