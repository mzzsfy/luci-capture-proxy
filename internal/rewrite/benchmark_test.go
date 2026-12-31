package rewrite

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/httpmedia"
)

const benchmarkJSONMergeRuleCount = 8

var benchmarkBodyPlan httpmedia.BodyPlan

func benchmarkJSONBody() []byte {
	var builder strings.Builder
	builder.WriteString(`{"user":{"id":12345678901234567890,"name":"alice","roles":["admin","editor"]},"items":[`)
	for index := 0; index < 32; index++ {
		if index > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(`{"id":`)
		builder.WriteString(strconv.Itoa(index))
		builder.WriteString(`,"name":"item","tags":["a","b","c"]}`)
	}
	builder.WriteString(`],"meta":{"region":"cn","enabled":true}}`)
	return []byte(builder.String())
}

func benchmarkJSONPatches() ([][]byte, []any) {
	raw := make([][]byte, 0, benchmarkJSONMergeRuleCount)
	decoded := make([]any, 0, benchmarkJSONMergeRuleCount)
	for index := 0; index < benchmarkJSONMergeRuleCount; index++ {
		patch := []byte(`{"meta":{"rule":` + strconv.Itoa(index) + `,"nested":{"value":` + strconv.Itoa(index) + `}}}`)
		raw = append(raw, patch)
		value, ok := decodeJSONValue(patch)
		if !ok {
			panic("基准 JSON 补丁非法")
		}
		decoded = append(decoded, value)
	}
	return raw, decoded
}

func benchmarkJSONProgram(tb testing.TB, rawPatches [][]byte) *Program {
	tb.Helper()
	rules := make([]RequestRule, 0, len(rawPatches))
	for index, patch := range rawPatches {
		rules = append(rules, RequestRule{
			ID:      "r" + strconv.Itoa(index),
			Name:    "合并",
			Enabled: true,
			Action: RequestRuleAction{
				Body: &BodyAction{Mode: BodyJSONMerge, Value: string(patch)},
			},
		})
	}
	settings := RequestModification{Enabled: true, Rules: rules}
	if err := Normalize(&settings); err != nil {
		tb.Fatalf("归一化规则失败: %v", err)
	}
	program, err := Compile(settings)
	if err != nil {
		tb.Fatalf("编译规则失败: %v", err)
	}
	return program
}

func legacyMergeJSON(base, patch []byte) ([]byte, bool) {
	baseValue, ok := decodeJSONValue(base)
	if !ok {
		return nil, false
	}
	patchValue, ok := decodeJSONValue(patch)
	if !ok {
		return nil, false
	}
	return encodeJSONValue(mergePatch(baseValue, patchValue))
}

func legacyJSONMergeChain(body []byte, patches [][]byte) ([]byte, bool) {
	current := append([]byte(nil), body...)
	for _, patch := range patches {
		merged, ok := legacyMergeJSON(current, patch)
		if !ok {
			return nil, false
		}
		current = merged
	}
	return current, true
}

func cachedJSONMergeChain(body []byte, patches []any) ([]byte, bool) {
	base, ok := decodeJSONValue(body)
	if !ok {
		return nil, false
	}
	var current []byte
	for _, patch := range patches {
		merged := mergePatch(cloneJSONValue(base), patch)
		current, ok = encodeJSONValue(merged)
		if !ok {
			return nil, false
		}
		base = merged
	}
	return current, true
}

func BenchmarkJSONMergeChainCore(b *testing.B) {
	body := benchmarkJSONBody()
	rawPatches, patches := benchmarkJSONPatches()
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.Run("legacy_decode_each_rule", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for index := 0; index < b.N; index++ {
			if _, ok := legacyJSONMergeChain(body, rawPatches); !ok {
				b.Fatal("旧版合并失败")
			}
		}
	})
	b.Run("cached_base_precompiled_patch", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for index := 0; index < b.N; index++ {
			if _, ok := cachedJSONMergeChain(body, patches); !ok {
				b.Fatal("缓存合并失败")
			}
		}
	})
}

func BenchmarkApplyJSONMergeChain(b *testing.B) {
	body := benchmarkJSONBody()
	rawPatches, _ := benchmarkJSONPatches()
	program := benchmarkJSONProgram(b, rawPatches)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		request := httptest.NewRequest(http.MethodPost, "https://example.com/api", bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		out, result, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
		if err != nil {
			b.Fatal(err)
		}
		if len(result.Rules) != benchmarkJSONMergeRuleCount {
			b.Fatalf("规则结果数量异常: %d", len(result.Rules))
		}
		if _, err := io.Copy(io.Discard, out.Body); err != nil {
			b.Fatal(err)
		}
		_ = out.Body.Close()
	}
}

func BenchmarkLargeBodySkipDecision(b *testing.B) {
	large := bytes.Repeat([]byte("a"), MaxBodyBytes*8)
	context := httpmedia.BodyContext{
		Media:         httpmedia.Media{State: httpmedia.StateValid, Type: "application/octet-stream", Kind: httpmedia.KindBinary},
		ContentLength: int64(len(large)),
		Limit:         MaxBodyBytes,
	}
	b.Run("legacy_read_until_limit", func(b *testing.B) {
		b.SetBytes(MaxBodyBytes + 1)
		b.ReportAllocs()
		b.ResetTimer()
		for index := 0; index < b.N; index++ {
			data, err := io.ReadAll(io.LimitReader(bytes.NewReader(large), MaxBodyBytes+1))
			if err != nil {
				b.Fatal(err)
			}
			_ = len(data)
		}
	})
	b.Run("plan_skip_by_content_length", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for index := 0; index < b.N; index++ {
			benchmarkBodyPlan = httpmedia.PlanBody(context, httpmedia.NeedReplace)
		}
	})
}

func BenchmarkApplyLargeBodySkipped(b *testing.B) {
	body := bytes.Repeat([]byte("a"), MaxBodyBytes*8)
	rawPatches, _ := benchmarkJSONPatches()
	program := benchmarkJSONProgram(b, rawPatches[:1])
	b.ReportAllocs()
	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		reader := &countingBody{Reader: bytes.NewReader(body)}
		request := httptest.NewRequest(http.MethodPost, "https://example.com/upload", reader)
		request.Header.Set("Content-Type", "application/octet-stream")
		out, _, err := program.Apply(request, "aa:bb:cc:dd:ee:01")
		if err != nil {
			b.Fatal(err)
		}
		if reader.bytesRead != 0 {
			b.Fatalf("不兼容正文被读取: %d", reader.bytesRead)
		}
		_ = out.Body.Close()
	}
}
