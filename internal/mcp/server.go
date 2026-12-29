// Package mcp 提供只读抓包分析用的 MCP 端点。
package mcp

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

const (
	mcpPath              = "/mcp"
	serverImplementation = "luci-capture-proxy"
	bearerScheme         = "Bearer"
	bearerPrefix         = bearerScheme + " "
	maxRequestBytes      = 64 << 10
	readHeaderTimeout    = 5 * time.Second
	readTimeout          = 15 * time.Second
	writeTimeout         = 30 * time.Second
	idleTimeout          = 60 * time.Second
)

// Access 是运行中 MCP 端点当前生效的访问控制快照。
type Access struct {
	Enabled bool
	Listen  string
	Token   string
}

// Flows 是 MCP 工具需要的只读 flow 查询能力。
type Flows interface {
	ListFlows(query flow.Query) ([]flow.Summary, error)
	GetFlow(id string) (flow.Flow, error)
	FlowStats(ctx context.Context, query flow.Query) (flow.Stats, error)
}

// Options 是启动 MCP 端点的依赖与初始访问配置。
type Options struct {
	Listen   string
	Token    string
	Version  string
	Flows    Flows
	Analysis Analysis
	Logger   *slog.Logger
}

// Server 是单个 MCP HTTP 监听的生命周期与访问控制。
type Server struct {
	listen   string
	listener net.Listener
	http     *http.Server
	done     chan struct{}
	flows    Flows
	analysis Analysis
	logger   *slog.Logger
	access   atomic.Pointer[Access]

	errMu    sync.Mutex
	serveErr error
}

// Start 绑定监听并启动 MCP Streamable HTTP 服务。
func Start(opts Options) (*Server, error) {
	if opts.Flows == nil {
		return nil, errors.New("MCP 缺少 flow 查询依赖")
	}
	if opts.Analysis == nil {
		return nil, errors.New("MCP 缺少分析查询依赖")
	}
	if opts.Token == "" {
		return nil, errors.New("MCP 令牌不能为空")
	}
	if opts.Listen == "" {
		return nil, errors.New("MCP 监听地址不能为空")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	inputSchema, err := flowToolInputSchema()
	if err != nil {
		return nil, err
	}
	emptySchema, err := emptyInputSchema()
	if err != nil {
		return nil, err
	}
	diagnoseSchema, err := diagnoseToolInputSchema()
	if err != nil {
		return nil, err
	}

	sdkServer := sdk.NewServer(
		&sdk.Implementation{Name: serverImplementation, Version: opts.Version},
		&sdk.ServerOptions{Instructions: serverInstructions, Logger: opts.Logger},
	)
	server := &Server{
		listen:   opts.Listen,
		flows:    opts.Flows,
		analysis: opts.Analysis,
		logger:   opts.Logger,
		done:     make(chan struct{}),
	}
	server.UpdateAccess(Access{Enabled: true, Listen: opts.Listen, Token: opts.Token})
	sdk.AddTool(sdkServer, &sdk.Tool{
		Name:        flowToolName,
		Description: flowToolDescription(),
		InputSchema: inputSchema,
		Annotations: readOnlyAnnotations(),
	}, server.handleFlows)
	sdk.AddTool(sdkServer, &sdk.Tool{
		Name:        statusToolName,
		Description: statusToolDescription(),
		InputSchema: emptySchema,
		Annotations: readOnlyAnnotations(),
	}, server.handleStatus)
	sdk.AddTool(sdkServer, &sdk.Tool{
		Name:        devicesToolName,
		Description: devicesToolDescription(),
		InputSchema: emptySchema,
		Annotations: readOnlyAnnotations(),
	}, server.handleDevices)
	sdk.AddTool(sdkServer, &sdk.Tool{
		Name:        clientsToolName,
		Description: clientsToolDescription(),
		InputSchema: emptySchema,
		Annotations: readOnlyAnnotations(),
	}, server.handleClients)
	sdk.AddTool(sdkServer, &sdk.Tool{
		Name:        pluginsToolName,
		Description: pluginsToolDescription(),
		InputSchema: emptySchema,
		Annotations: readOnlyAnnotations(),
	}, server.handlePlugins)
	sdk.AddTool(sdkServer, &sdk.Tool{
		Name:        diagnoseToolName,
		Description: diagnoseToolDescription(),
		InputSchema: diagnoseSchema,
		Annotations: readOnlyAnnotations(),
	}, server.handleDiagnose)

	streamable := sdk.NewStreamableHTTPHandler(
		func(*http.Request) *sdk.Server { return sdkServer },
		&sdk.StreamableHTTPOptions{Stateless: true, JSONResponse: true},
	)
	listener, err := net.Listen("tcp4", opts.Listen)
	if err != nil {
		return nil, fmt.Errorf("监听 MCP 地址 %s: %w", opts.Listen, err)
	}
	server.listener = listener
	server.http = &http.Server{
		Handler:           server.httpHandler(streamable),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}
	go func() {
		defer close(server.done)
		err := server.http.Serve(listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			server.setServeError(err)
			server.logger.Error("MCP HTTP 服务异常退出", "error", err)
		}
	}()
	return server, nil
}

// UpdateAccess 替换每次请求鉴权使用的访问控制快照。
func (s *Server) UpdateAccess(access Access) {
	copied := access
	s.access.Store(&copied)
}

// Addr 返回实际绑定的地址。
func (s *Server) Addr() string {
	if s == nil || s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Err 返回监听建立后的服务异常；正常关闭返回 nil。
func (s *Server) Err() error {
	if s == nil {
		return nil
	}
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.serveErr
}

// Close 优雅关闭 HTTP 服务并释放监听。
func (s *Server) Close(ctx context.Context) error {
	if s == nil || s.http == nil {
		return nil
	}
	err := s.http.Shutdown(ctx)
	if err != nil {
		closeErr := s.http.Close()
		<-s.done
		return errors.Join(err, closeErr)
	}
	<-s.done
	return nil
}

func (s *Server) setServeError(err error) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	s.serveErr = err
}

func (s *Server) httpHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != mcpPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.authorized(r) {
			w.Header().Set("WWW-Authenticate", bearerScheme)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authorized(r *http.Request) bool {
	access := s.access.Load()
	if access == nil || !access.Enabled || access.Listen != s.listen || access.Token == "" {
		return false
	}
	header := r.Header.Get("Authorization")
	if len(header) <= len(bearerPrefix) || !strings.EqualFold(header[:len(bearerPrefix)], bearerPrefix) {
		return false
	}
	token := header[len(bearerPrefix):]
	return subtle.ConstantTimeCompare([]byte(token), []byte(access.Token)) == 1
}
