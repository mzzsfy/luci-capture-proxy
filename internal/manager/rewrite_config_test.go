package manager

import (
	"net/http"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

func rewriteProgramRequest(t *testing.T, path string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, "https://example.com"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = request.URL.Host
	return request
}

func TestManager_ApplyConfig_RequestRewriteHotReload(t *testing.T) {
	env := startTestManager(t, testBaseConfig(t))
	original := env.m.currentCompiled().RequestRewrite()
	request := rewriteProgramRequest(t, "/before")
	out, result, err := original.Apply(request, "")
	if err != nil || result.Modified || out != request {
		t.Fatalf("默认配置不应修改请求: out=%p req=%p result=%+v err=%v", out, request, result, err)
	}

	current, rpcErr, code := callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("get_config code=%d err=%+v", code, rpcErr)
	}
	candidate := current.Config
	candidate.RequestModification = rewrite.RequestModification{
		Enabled: true,
		Rules: []rewrite.RequestRule{{
			ID: "reload", Name: "热更新规则", Enabled: true,
			Match: rewrite.RequestRuleMatch{Host: "example.com", Methods: []string{http.MethodGet}},
			Action: rewrite.RequestRuleAction{
				Path:    "/after",
				Headers: []rewrite.HeaderAction{{Op: rewrite.ActionSet, Name: "X-Reloaded", Value: "yes"}},
			},
		}},
	}
	applied, rpcErr, code := callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           candidate,
	})
	if rpcErr != nil || code != 200 || applied.Revision != current.Revision+1 {
		t.Fatalf("应用请求修改配置失败: code=%d err=%+v result=%+v", code, rpcErr, applied)
	}
	reloaded := env.m.currentCompiled().RequestRewrite()
	if reloaded == original {
		t.Fatal("配置更新后应发布新的请求修改程序")
	}
	out, result, err = reloaded.Apply(rewriteProgramRequest(t, "/before"), "")
	if err != nil || !result.Modified || out.URL.Path != "/after" || out.Header.Get("X-Reloaded") != "yes" {
		t.Fatalf("热更新后的请求修改未生效: out=%+v result=%+v err=%v", out, result, err)
	}
	out, result, err = original.Apply(rewriteProgramRequest(t, "/before"), "")
	if err != nil || result.Modified {
		t.Fatalf("旧程序快照不应被新配置修改: out=%+v result=%+v err=%v", out, result, err)
	}

	current, rpcErr, code = callRPC[getConfigResult](t, env.rpc, "get_config", nil)
	if rpcErr != nil || code != 200 {
		t.Fatalf("再次读取配置 code=%d err=%+v", code, rpcErr)
	}
	invalid := current.Config
	invalid.RequestModification.Rules[0].Match.Path = &rewrite.TextMatch{Mode: rewrite.MatchRegex, Value: "("}
	_, rpcErr, code = callRPC[ApplyResult](t, env.rpc, "apply_config", applyConfigParams{
		ExpectedRevision: current.Revision,
		Config:           invalid,
	})
	if rpcErr == nil || rpcErr.Code != CodeInvalidConfig || code != 400 {
		t.Fatalf("非法请求修改规则应被应用阶段拒绝: code=%d err=%+v", code, rpcErr)
	}
	if env.m.currentCompiled().RequestRewrite() != reloaded {
		t.Fatal("非法配置不应替换已生效的请求修改程序")
	}
}
