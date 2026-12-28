// Package guard 在 manager 失效后撤销抓包规则并恢复系统开关。
package guard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/guardstate"
	"github.com/mzzsfy/luci-capture-proxy/internal/heartbeat"
	"github.com/mzzsfy/luci-capture-proxy/internal/system"
)

const (
	defaultPollInterval = time.Second
	defaultStaleAfter   = 5 * time.Second
	defaultStartupGrace = 10 * time.Second
)

// NftClearer 仅撤销 guard 自己的表。
type NftClearer interface {
	Clear(ctx context.Context, table string) error
}

// Options 是 guard 运行参数。
type Options struct {
	HeartbeatPath string
	StatePath     string
	Table         string
	Nft           NftClearer
	Sysctl        system.Sysctl
	Now           func() time.Time
	Logger        *slog.Logger
	PollInterval  time.Duration
	StaleAfter    time.Duration
	StartupGrace  time.Duration
}

// Run 监控心跳；manager 异常或正常停止后执行清理并返回。
func Run(ctx context.Context, opts Options) error {
	applyDefaults(&opts)
	if err := validateOptions(opts); err != nil {
		return err
	}
	seenFresh := false
	var missingSince time.Time
	for {
		if ctx.Err() != nil {
			return nil
		}
		beat, err := heartbeat.Read(opts.HeartbeatPath)
		now := opts.Now()
		fresh := err == nil && !beat.Stopped && now.Sub(beat.UpdatedAt) <= opts.StaleAfter
		if fresh {
			seenFresh = true
			missingSince = time.Time{}
		} else {
			if missingSince.IsZero() {
				missingSince = now
			}
			grace := opts.StaleAfter
			if !seenFresh {
				grace = opts.StartupGrace
			}
			if now.Sub(missingSince) >= grace {
				return cleanupWithRetry(ctx, opts)
			}
		}
		if !sleep(ctx, opts.PollInterval) {
			return nil
		}
	}
}

// cleanupOnce 尝试撤销规则并恢复 sysctl；可重复执行。
func cleanupOnce(ctx context.Context, opts Options) error {
	state, err := guardstate.Read(opts.StatePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("读取 guard 状态: %w", err)
	}
	var failures []error
	table := opts.Table
	if table == "" && state != nil {
		table = state.Table
	}
	if table != "" {
		if err := opts.Nft.Clear(ctx, table); err != nil {
			failures = append(failures, fmt.Errorf("撤销 nft 表: %w", err))
		}
	}
	if state != nil {
		paths := make([]string, 0, len(state.Sysctls))
		for path := range state.Sysctls {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		for _, path := range paths {
			if err := opts.Sysctl.Write(path, state.Sysctls[path]); err != nil && !errors.Is(err, os.ErrNotExist) {
				failures = append(failures, fmt.Errorf("恢复 %s: %w", path, err))
			}
		}
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}
	if err := guardstate.Remove(opts.StatePath); err != nil {
		return fmt.Errorf("删除 guard 状态: %w", err)
	}
	return nil
}

func cleanupWithRetry(ctx context.Context, opts Options) error {
	for {
		err := cleanupOnce(ctx, opts)
		if err == nil {
			return nil
		}
		opts.Logger.Error("guard 清理失败，继续重试", "error", err)
		if !sleep(ctx, opts.PollInterval) {
			return nil
		}
	}
}

func applyDefaults(opts *Options) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultPollInterval
	}
	if opts.StaleAfter <= 0 {
		opts.StaleAfter = defaultStaleAfter
	}
	if opts.StartupGrace <= 0 {
		opts.StartupGrace = defaultStartupGrace
	}
}

func validateOptions(opts Options) error {
	switch {
	case opts.HeartbeatPath == "":
		return errors.New("缺少心跳文件路径")
	case opts.StatePath == "":
		return errors.New("缺少 guard 状态路径")
	case opts.Nft == nil:
		return errors.New("缺少 nft 清理器")
	case opts.Sysctl == nil:
		return errors.New("缺少系统开关")
	default:
		return nil
	}
}

func sleep(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
