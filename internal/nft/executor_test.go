package nft

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

type fakeResult struct {
	stdout []byte
	stderr []byte
	err    error
}

type fakeCall struct {
	stdin string
	args  []string
}

type fakeRunner struct {
	calls   []fakeCall
	results []fakeResult
}

func (f *fakeRunner) Run(_ context.Context, stdin []byte, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, fakeCall{stdin: string(stdin), args: append([]string(nil), args...)})
	index := len(f.calls) - 1
	if index >= len(f.results) {
		return nil, nil, nil
	}
	result := f.results[index]
	return result.stdout, result.stderr, result.err
}

var emptyDeviceSpec = Spec{
	Table:        "capture_proxy",
	LANInterface: "br-lan",
	CapturePorts: []uint16{80, 443},
	FakePrefix:   netip.MustParsePrefix("198.18.0.0/16"),
}

const emptyDeviceScript = `# 自有表，由 luci-capture-proxy 管理，不修改其他表
destroy table inet capture_proxy
table inet capture_proxy {
  counter quic_rejected {}
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
  }
}
`

func TestExecutor_Apply_CheckSyntaxThenApply(t *testing.T) {
	// Given 执行器与无设备规则
	// When 分别以检查语法和不检查语法方式应用
	// Then 检查时先执行语法检查再执行应用，不检查时只执行应用，两者都写入同一脚本
	cases := []struct {
		name          string
		check         bool
		wantCallCount int
	}{
		{name: "检查语法", check: true, wantCallCount: 2},
		{name: "跳过语法检查", check: false, wantCallCount: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{}
			executor := NewExecutor(runner)
			if err := executor.Apply(context.Background(), emptyDeviceSpec, ApplyOptions{CheckSyntax: tc.check}); err != nil {
				t.Fatalf("Apply() 错误 = %v", err)
			}
			if len(runner.calls) != tc.wantCallCount {
				t.Fatalf("命令调用次数 = %d, 期望 %d", len(runner.calls), tc.wantCallCount)
			}
			wantArgs := [][]string{{"-f", "-"}}
			if tc.check {
				wantArgs = [][]string{{"-c", "-f", "-"}, {"-f", "-"}}
			}
			for index, call := range runner.calls {
				if strings.Join(call.args, " ") != strings.Join(wantArgs[index], " ") {
					t.Errorf("第 %d 次调用参数 = %v, 期望 %v", index, call.args, wantArgs[index])
				}
				if call.stdin != emptyDeviceScript {
					t.Errorf("第 %d 次调用 stdin =\n%s\n期望 =\n%s", index, call.stdin, emptyDeviceScript)
				}
			}
		})
	}
}

func TestExecutor_Apply_CheckFailureStopsBeforeApply(t *testing.T) {
	// Given 语法检查失败
	// When 应用规则
	// Then 错误包含命令 stderr 与底层错误，且不执行应用命令
	runnerErr := errors.New("exit status 1")
	runner := &fakeRunner{results: []fakeResult{{
		stderr: []byte("Error: syntax error, unexpected newline\n"),
		err:    runnerErr,
	}}}
	executor := NewExecutor(runner)
	err := executor.Apply(context.Background(), emptyDeviceSpec, ApplyOptions{CheckSyntax: true})
	if err == nil {
		t.Fatal("Apply() 期望错误，实际为 nil")
	}
	if !errors.Is(err, runnerErr) {
		t.Errorf("错误未保留底层错误链: %v", err)
	}
	if !strings.Contains(err.Error(), "syntax error, unexpected newline") {
		t.Errorf("错误未暴露 stderr: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Errorf("检查失败后命令调用次数 = %d, 期望 1", len(runner.calls))
	}
}

func TestExecutor_Apply_CommandFailureExposesStderr(t *testing.T) {
	// Given 应用命令失败
	// When 应用规则
	// Then 错误包含命令 stderr 与底层错误
	runnerErr := errors.New("exit status 1")
	runner := &fakeRunner{results: []fakeResult{{
		stderr: []byte("Error: Could not process rule: File exists\n"),
		err:    runnerErr,
	}}}
	executor := NewExecutor(runner)
	err := executor.Apply(context.Background(), emptyDeviceSpec, ApplyOptions{})
	if err == nil {
		t.Fatal("Apply() 期望错误，实际为 nil")
	}
	if !errors.Is(err, runnerErr) {
		t.Errorf("错误未保留底层错误链: %v", err)
	}
	if !strings.Contains(err.Error(), "Could not process rule: File exists") {
		t.Errorf("错误未暴露 stderr: %v", err)
	}
}

func TestExecutor_Apply_InvalidSpecDoesNotRunCommand(t *testing.T) {
	// Given 无效表名
	// When 应用规则
	// Then 返回生成错误且不调用命令
	runner := &fakeRunner{}
	executor := NewExecutor(runner)
	spec := emptyDeviceSpec
	spec.Table = "bad table"
	if err := executor.Apply(context.Background(), spec, ApplyOptions{CheckSyntax: true}); err == nil {
		t.Fatal("Apply() 期望错误，实际为 nil")
	}
	if len(runner.calls) != 0 {
		t.Errorf("无效规格仍调用了命令 %v", runner.calls)
	}
}

func TestExecutor_Clear_DestroysOnlyOwnTable(t *testing.T) {
	// Given 自有表名
	// When 连续清理两次
	// Then 每次都只发送销毁自有表的脚本，不刷新规则集、不触碰其他表，且重复清理成功
	runner := &fakeRunner{}
	executor := NewExecutor(runner)
	for round := 0; round < 2; round++ {
		if err := executor.Clear(context.Background(), "capture_proxy"); err != nil {
			t.Fatalf("第 %d 次 Clear() 错误 = %v", round+1, err)
		}
	}
	if len(runner.calls) != 2 {
		t.Fatalf("Clear() 调用次数 = %d, 期望 2", len(runner.calls))
	}
	for index, call := range runner.calls {
		if strings.Join(call.args, " ") != "-f -" {
			t.Errorf("第 %d 次调用参数 = %v, 期望 [-f -]", index, call.args)
		}
		wantScript := "destroy table inet capture_proxy\n"
		if call.stdin != wantScript {
			t.Errorf("第 %d 次调用 stdin = %q, 期望 %q", index, call.stdin, wantScript)
		}
	}
}

func TestExecutor_Clear_CommandFailureExposesStderr(t *testing.T) {
	// Given 清理命令失败
	// When 清理
	// Then 错误包含 stderr
	runnerErr := errors.New("exit status 1")
	runner := &fakeRunner{results: []fakeResult{{
		stderr: []byte("Error: Could not process rule: Operation not permitted\n"),
		err:    runnerErr,
	}}}
	executor := NewExecutor(runner)
	err := executor.Clear(context.Background(), "capture_proxy")
	if err == nil {
		t.Fatal("Clear() 期望错误，实际为 nil")
	}
	if !errors.Is(err, runnerErr) {
		t.Errorf("错误未保留底层错误链: %v", err)
	}
	if !strings.Contains(err.Error(), "Operation not permitted") {
		t.Errorf("错误未暴露 stderr: %v", err)
	}
}

func TestExecutor_Clear_InvalidTableDoesNotRunCommand(t *testing.T) {
	// Given 无效表名
	// When 清理
	// Then 返回错误且不调用命令
	runner := &fakeRunner{}
	executor := NewExecutor(runner)
	if err := executor.Clear(context.Background(), "bad table"); err == nil {
		t.Fatal("Clear() 期望错误，实际为 nil")
	}
	if len(runner.calls) != 0 {
		t.Errorf("无效表名仍调用了命令 %v", runner.calls)
	}
}

func TestExecutor_QuicRejected_ParsesNamedCounter(t *testing.T) {
	// Given nft 返回带命名计数器的 JSON
	// When 查询 QUIC 拒绝计数
	// Then 返回累计包数，且查询参数指向自有表的命名计数器
	runner := &fakeRunner{results: []fakeResult{{
		stdout: []byte(`{"nftables": [{"metainfo": {"version": "1.0.9", "json_schema_version": 1}}, {"counter": {"family": "inet", "table": "capture_proxy", "name": "quic_rejected", "handle": 3, "packets": 42, "bytes": 1234}}]}`),
	}}}
	executor := NewExecutor(runner)
	packets, err := executor.QuicRejected(context.Background(), "capture_proxy")
	if err != nil {
		t.Fatalf("QuicRejected() 错误 = %v", err)
	}
	if packets != 42 {
		t.Errorf("QuicRejected() = %d, 期望 42", packets)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("命令调用次数 = %d, 期望 1", len(runner.calls))
	}
	wantArgs := []string{"-j", "list", "counter", "inet", "capture_proxy", "quic_rejected"}
	if strings.Join(runner.calls[0].args, " ") != strings.Join(wantArgs, " ") {
		t.Errorf("查询参数 = %v, 期望 %v", runner.calls[0].args, wantArgs)
	}
	if runner.calls[0].stdin != "" {
		t.Errorf("查询不应写入 stdin: %q", runner.calls[0].stdin)
	}
}

func TestExecutor_QuicRejected_ZeroCount(t *testing.T) {
	// Given 命名计数器包数为零
	// When 查询 QUIC 拒绝计数
	// Then 返回零且无错误
	runner := &fakeRunner{results: []fakeResult{{
		stdout: []byte(`{"nftables": [{"counter": {"family": "inet", "table": "capture_proxy", "name": "quic_rejected", "packets": 0, "bytes": 0}}]}`),
	}}}
	executor := NewExecutor(runner)
	packets, err := executor.QuicRejected(context.Background(), "capture_proxy")
	if err != nil {
		t.Fatalf("QuicRejected() 错误 = %v", err)
	}
	if packets != 0 {
		t.Errorf("QuicRejected() = %d, 期望 0", packets)
	}
}

func TestExecutor_QuicRejected_CommandFailureExposesStderr(t *testing.T) {
	// Given 计数查询命令失败
	// When 查询 QUIC 拒绝计数
	// Then 错误包含 stderr
	runnerErr := errors.New("exit status 1")
	runner := &fakeRunner{results: []fakeResult{{
		stderr: []byte("Error: No such file or directory\n"),
		err:    runnerErr,
	}}}
	executor := NewExecutor(runner)
	_, err := executor.QuicRejected(context.Background(), "capture_proxy")
	if err == nil {
		t.Fatal("QuicRejected() 期望错误，实际为 nil")
	}
	if !errors.Is(err, runnerErr) {
		t.Errorf("错误未保留底层错误链: %v", err)
	}
	if !strings.Contains(err.Error(), "No such file or directory") {
		t.Errorf("错误未暴露 stderr: %v", err)
	}
}

func TestExecutor_QuicRejected_InvalidJSONReturnsError(t *testing.T) {
	// Given 命令输出不是合法 JSON
	// When 查询 QUIC 拒绝计数
	// Then 返回解析错误
	runner := &fakeRunner{results: []fakeResult{{stdout: []byte("not json")}}}
	executor := NewExecutor(runner)
	if _, err := executor.QuicRejected(context.Background(), "capture_proxy"); err == nil {
		t.Fatal("QuicRejected() 期望解析错误，实际为 nil")
	}
}

func TestExecutor_QuicRejected_MissingCounterReturnsError(t *testing.T) {
	// Given 输出中没有自有表的命名计数器
	// When 查询 QUIC 拒绝计数
	// Then 返回计数器缺失错误
	runner := &fakeRunner{results: []fakeResult{{
		stdout: []byte(`{"nftables": [{"counter": {"family": "inet", "table": "other_table", "name": "quic_rejected", "packets": 7}}]}`),
	}}}
	executor := NewExecutor(runner)
	if _, err := executor.QuicRejected(context.Background(), "capture_proxy"); err == nil {
		t.Fatal("QuicRejected() 期望缺失错误，实际为 nil")
	}
}

func TestExecutor_QuicRejected_InvalidTableDoesNotRunCommand(t *testing.T) {
	// Given 无效表名
	// When 查询 QUIC 拒绝计数
	// Then 返回错误且不调用命令
	runner := &fakeRunner{}
	executor := NewExecutor(runner)
	if _, err := executor.QuicRejected(context.Background(), "bad table"); err == nil {
		t.Fatal("QuicRejected() 期望错误，实际为 nil")
	}
	if len(runner.calls) != 0 {
		t.Errorf("无效表名仍调用了命令 %v", runner.calls)
	}
}
