package nft

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	// DefaultCommandTimeout 是执行 nft 命令的默认超时。
	DefaultCommandTimeout = 10 * time.Second

	nftCommand   = "nft"
	nftListVerb  = "list"
	nftObject    = "counter"
	nftCheckFlag = "-c"
	nftFileFlag  = "-f"
	nftJSONFlag  = "-j"
	nftStdinArg  = "-"

	// commandWaitDelay 是命令被杀后等待输出管道关闭的上限。
	commandWaitDelay = time.Second
)

// ApplyOptions 控制规则应用行为。
type ApplyOptions struct {
	// CheckSyntax 在应用前以 nft 检查模式校验脚本。
	CheckSyntax bool
}

// Runner 执行外部命令，注入用于测试真实命令之外的执行路径。
type Runner interface {
	// Run 以 stdin 作为标准输入执行命令，返回标准输出、标准错误与命令错误。
	Run(ctx context.Context, stdin []byte, args ...string) (stdout, stderr []byte, err error)
}

// ExecRunner 通过 nft 可执行文件执行命令。
type ExecRunner struct {
	// Path 是 nft 可执行文件路径，空值使用 PATH 中的 nft。
	Path string
	// Timeout 是单次命令超时，零值使用默认超时。
	Timeout time.Duration
}

// NewExecRunner 创建使用默认路径与超时的执行器。
func NewExecRunner() *ExecRunner {
	return &ExecRunner{Path: nftCommand, Timeout: DefaultCommandTimeout}
}

// Run 执行一次 nft 命令并在独立超时内采集输出。
func (r *ExecRunner) Run(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, error) {
	path := r.Path
	if path == "" {
		path = nftCommand
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultCommandTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, path, args...)
	cmd.WaitDelay = commandWaitDelay
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil && runCtx.Err() != nil {
		return stdout.Bytes(), stderr.Bytes(), fmt.Errorf("nft 命令未完成: %w", runCtx.Err())
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

// Executor 生成并应用自有表规则，读取计数，执行清理。
type Executor struct {
	runner Runner
}

// NewExecutor 使用给定命令执行器创建规则执行器。
func NewExecutor(runner Runner) *Executor {
	return &Executor{runner: runner}
}

// Apply 生成并单事务应用规则；重建表会重置 QUIC 计数，失败时错误包含 nft 命令的 stderr。
func (e *Executor) Apply(ctx context.Context, spec Spec, opts ApplyOptions) error {
	script, err := Generate(spec)
	if err != nil {
		return fmt.Errorf("生成 nft 规则: %w", err)
	}
	stdin := []byte(script)
	if opts.CheckSyntax {
		if _, stderr, err := e.runner.Run(ctx, stdin, nftCheckFlag, nftFileFlag, nftStdinArg); err != nil {
			return commandError("检查 nft 规则语法", stderr, err)
		}
	}
	if _, stderr, err := e.runner.Run(ctx, stdin, nftFileFlag, nftStdinArg); err != nil {
		return commandError("应用 nft 规则", stderr, err)
	}
	return nil
}

// Clear 幂等销毁自有表，不影响其他表与 conntrack。
func (e *Executor) Clear(ctx context.Context, table string) error {
	if !validTableName(table) {
		return fmt.Errorf("nft 表名非法: %q", table)
	}
	script := fmt.Sprintf("destroy table %s %s\n", familyName, table)
	if _, stderr, err := e.runner.Run(ctx, []byte(script), nftFileFlag, nftStdinArg); err != nil {
		return commandError("清理 nft 表", stderr, err)
	}
	return nil
}

// QuicRejected 读取自有表中 QUIC 拒绝计数器的累计包数；每次 Apply 重建表即重置，表不存在时返回错误。
func (e *Executor) QuicRejected(ctx context.Context, table string) (uint64, error) {
	if !validTableName(table) {
		return 0, fmt.Errorf("nft 表名非法: %q", table)
	}
	stdout, stderr, err := e.runner.Run(ctx, nil, nftJSONFlag, nftListVerb, nftObject, familyName, table, QuicRejectedCounter)
	if err != nil {
		return 0, commandError("查询 QUIC 拒绝计数", stderr, err)
	}
	var payload struct {
		Entries []struct {
			Counter *struct {
				Family  string `json:"family"`
				Table   string `json:"table"`
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(stdout, &payload); err != nil {
		return 0, fmt.Errorf("解析 QUIC 拒绝计数: %w", err)
	}
	for _, entry := range payload.Entries {
		if entry.Counter == nil {
			continue
		}
		if entry.Counter.Family == familyName && entry.Counter.Table == table && entry.Counter.Name == QuicRejectedCounter {
			return entry.Counter.Packets, nil
		}
	}
	return 0, fmt.Errorf("未找到计数器 %s.%s", table, QuicRejectedCounter)
}

func commandError(action string, stderr []byte, err error) error {
	detail := strings.TrimSpace(string(stderr))
	if detail == "" {
		return fmt.Errorf("%s: %w", action, err)
	}
	return fmt.Errorf("%s: %w: %s", action, err, detail)
}
