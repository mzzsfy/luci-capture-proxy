// Command capture-proxy 是 luci-capture-proxy 的后台与清理进程。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/guard"
	"github.com/mzzsfy/luci-capture-proxy/internal/manager"
	"github.com/mzzsfy/luci-capture-proxy/internal/nft"
	"github.com/mzzsfy/luci-capture-proxy/internal/rpcclient"
	"github.com/mzzsfy/luci-capture-proxy/internal/system"
)

const (
	exitUsage      = 2
	exitFailure    = 1
	defaultRPCTime = 2 * time.Minute
	stopTimeout    = 30 * time.Second
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(exitUsage)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = runManager(logger)
	case "guard":
		err = runGuard(logger)
	case "rpc":
		err = runRPC(os.Args[2:], os.Stdin, os.Stdout)
	case "version", "--version":
		fmt.Println(version)
	case "help", "--help", "-h":
		usage(os.Stdout)
	default:
		usage(os.Stderr)
		os.Exit(exitUsage)
	}
	if err != nil {
		logger.Error("命令失败", "command", os.Args[1], "error", err)
		os.Exit(exitFailure)
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "用法:")
	fmt.Fprintln(w, "  capture-proxy run")
	fmt.Fprintln(w, "  capture-proxy guard")
	fmt.Fprintln(w, "  capture-proxy rpc [--socket PATH] [--stdin | --rpcd] METHOD [PARAMS_JSON]")
	fmt.Fprintln(w, "  capture-proxy version")
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func runManager(logger *slog.Logger) error {
	ctx, stop := signalContext()
	defer stop()
	instance, err := manager.New(manager.Options{
		Version: version,
		Logger:  logger,
		Nft:     nft.NewExecutor(nft.NewExecRunner()),
		Sysctl:  system.ProcSysctl{},
	})
	if err != nil {
		return err
	}
	if err := instance.Start(); err != nil {
		return err
	}
	var fatalErr error
	select {
	case <-ctx.Done():
	case fatalErr = <-instance.Fatal():
		logger.Error("manager 运行故障", "error", fatalErr)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()
	return errors.Join(fatalErr, instance.Stop(shutdownCtx))
}

func runGuard(logger *slog.Logger) error {
	ctx, stop := signalContext()
	defer stop()
	return guard.Run(ctx, guard.Options{
		HeartbeatPath: config.DefaultHeartbeatPath,
		StatePath:     config.DefaultGuardState,
		Table:         nft.TableName,
		Nft:           nft.NewExecutor(nft.NewExecRunner()),
		Sysctl:        system.ProcSysctl{},
		Logger:        logger,
	})
}

func runRPC(args []string, stdin io.Reader, stdout io.Writer) error {
	socketPath := config.DefaultSocketPath
	readStdin := false
	fromRPCD := false
	method := ""
	paramsArg := ""
	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch arg {
		case "--socket":
			if index+1 >= len(args) {
				return errors.New("--socket 缺少路径")
			}
			index++
			socketPath = args[index]
		case "--stdin":
			readStdin = true
		case "--rpcd":
			fromRPCD = true
		default:
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("未知选项: %s", arg)
			}
			switch {
			case method == "":
				method = arg
			case paramsArg == "":
				paramsArg = arg
			default:
				return errors.New("RPC 参数过多")
			}
		}
	}
	if method == "" {
		return errors.New("缺少 RPC 方法")
	}
	var params json.RawMessage
	switch {
	case readStdin || fromRPCD:
		raw, err := io.ReadAll(stdin)
		if err != nil {
			return fmt.Errorf("读取标准输入: %w", err)
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			params = raw
		}
	case paramsArg != "":
		params = json.RawMessage(paramsArg)
	}
	if fromRPCD && len(params) != 0 {
		// LuCI 经 ubus 附带的会话标识不属于 manager 业务参数。
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(params, &fields); err != nil {
			return fmt.Errorf("解析 rpcd 参数: %w", err)
		}
		delete(fields, "ubus_rpc_session")
		encoded, err := json.Marshal(fields)
		if err != nil {
			return fmt.Errorf("编码 rpcd 参数: %w", err)
		}
		params = encoded
	}
	client := &rpcclient.Client{SocketPath: socketPath, Timeout: defaultRPCTime}
	body, status, err := client.Call(context.Background(), method, params)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return fmt.Errorf("管理接口返回空响应（HTTP %d）", status)
	}
	if _, err := stdout.Write(append(body, '\n')); err != nil {
		return err
	}
	if !json.Valid(body) {
		return fmt.Errorf("管理接口返回非 JSON 响应（HTTP %d）", status)
	}
	return nil
}
