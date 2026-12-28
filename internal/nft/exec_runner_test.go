//go:build linux

package nft

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeFakeCommand(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-nft")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatalf("写入伪造命令失败: %v", err)
	}
	return path
}

func TestExecRunner_Run_PassesStdinArgsAndExposesStderr(t *testing.T) {
	// Given 一个回显参数与标准输入的伪造命令，并以非零状态退出
	// When 通过执行器运行
	// Then 返回真实 stdout、stderr 与退出错误
	path := writeFakeCommand(t, `#!/bin/sh
printf 'args:%s\n' "$*"
printf 'stdin:'
cat
printf 'stderr-line\n' >&2
exit 7
`)
	runner := &ExecRunner{Path: path, Timeout: time.Second}
	stdout, stderr, err := runner.Run(context.Background(), []byte("script-body\n"), "-f", "-")
	if err == nil {
		t.Fatal("Run() 期望非零退出错误，实际为 nil")
	}
	if string(stdout) != "args:-f -\nstdin:script-body\n" {
		t.Errorf("stdout = %q", string(stdout))
	}
	if string(stderr) != "stderr-line\n" {
		t.Errorf("stderr = %q", string(stderr))
	}
}

func TestExecRunner_Run_TimeoutCancelsCommand(t *testing.T) {
	// Given 一个长时间运行的伪造命令与很短的超时
	// When 通过执行器运行
	// Then 命令被取消并返回超时错误
	path := writeFakeCommand(t, `#!/bin/sh
sleep 5
`)
	runner := &ExecRunner{Path: path, Timeout: 100 * time.Millisecond}
	started := time.Now()
	_, _, err := runner.Run(context.Background(), nil, "-f", "-")
	if err == nil {
		t.Fatal("Run() 期望超时错误，实际为 nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("错误 = %v, 期望包含超时", err)
	}
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Errorf("超时未及时终止命令，耗时 %s", elapsed)
	}
}

func TestExecRunner_Run_RespectsCanceledContext(t *testing.T) {
	// Given 已取消的上下文
	// When 通过执行器运行
	// Then 不启动命令并返回取消错误
	path := writeFakeCommand(t, `#!/bin/sh
sleep 5
`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runner := &ExecRunner{Path: path, Timeout: time.Second}
	_, _, err := runner.Run(ctx, nil, "-f", "-")
	if err == nil {
		t.Fatal("Run() 期望取消错误，实际为 nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("错误 = %v, 期望包含取消", err)
	}
}
