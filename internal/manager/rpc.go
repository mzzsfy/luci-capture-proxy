package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
)

const (
	rpcPath            = "/rpc"
	maxRPCBody         = 8 << 20
	rpcReadHeader      = 5 * time.Second
	rpcReadTimeout     = 30 * time.Second
	rpcWriteTimeout    = 30 * time.Second
	rpcIdleTimeout     = 60 * time.Second
	rpcShutdownTimeout = 10 * time.Second
	rpcSocketMode      = 0o600
	CodeMethodNotFound = "method_not_found"
	CodeInternal       = "internal_error"
)

type rpcRuntime struct {
	server   *http.Server
	listener net.Listener
}

type rpcRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type rpcErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

type rpcResponse struct {
	Result any           `json:"result,omitempty"`
	Error  *rpcErrorBody `json:"error,omitempty"`
}

type applyConfigParams struct {
	ExpectedRevision uint64        `json:"expected_revision"`
	Config           config.Config `json:"config"`
	RiskAcknowledged bool          `json:"risk_acknowledged"`
}

type getConfigResult struct {
	Revision uint64        `json:"revision"`
	Config   config.Config `json:"config"`
}

type caCertResult struct {
	PEM               string `json:"pem"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
}

type getFlowParams struct {
	ID string `json:"id"`
}

type getFlowContentResult struct {
	ProtocolContent          []flow.ProtocolContent `json:"protocol_content"`
	ProtocolContentTruncated bool                   `json:"protocol_content_truncated"`
}

func (m *Manager) checkRPCUnused() error {
	info, err := os.Lstat(m.opts.SocketPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("检查管理套接字: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("管理套接字路径已存在且不是套接字: %s", m.opts.SocketPath)
	}
	conn, err := net.DialTimeout("unix", m.opts.SocketPath, 300*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return errors.New("已有 manager 在运行")
	}
	return nil
}

func (m *Manager) startRPC() error {
	if err := os.MkdirAll(filepath.Dir(m.opts.SocketPath), 0o700); err != nil {
		return fmt.Errorf("创建管理套接字目录: %w", err)
	}
	if err := m.checkRPCUnused(); err != nil {
		return err
	}
	if err := os.Remove(m.opts.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("移除旧管理套接字: %w", err)
	}
	listener, err := net.Listen("unix", m.opts.SocketPath)
	if err != nil {
		return fmt.Errorf("监听管理套接字: %w", err)
	}
	if err := os.Chmod(m.opts.SocketPath, rpcSocketMode); err != nil {
		_ = listener.Close()
		return fmt.Errorf("设置管理套接字权限: %w", err)
	}
	server := &http.Server{
		Handler:           http.HandlerFunc(m.handleRPC),
		ReadHeaderTimeout: rpcReadHeader,
		ReadTimeout:       rpcReadTimeout,
		WriteTimeout:      rpcWriteTimeout,
		IdleTimeout:       rpcIdleTimeout,
	}
	m.rpc = &rpcRuntime{server: server, listener: listener}
	m.rpcWG.Add(1)
	go func() {
		defer m.rpcWG.Done()
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			m.logger.Error("管理监听结束", "error", err)
		}
	}()
	return nil
}

func (m *Manager) shutdownRPC(ctx context.Context) error {
	m.mu.Lock()
	runtime := m.rpc
	m.rpc = nil
	m.mu.Unlock()
	if runtime == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, rpcShutdownTimeout)
	defer cancel()
	err := runtime.server.Shutdown(shutdownCtx)
	if err != nil {
		err = errors.Join(err, runtime.server.Close())
	}
	m.rpcWG.Wait()
	if removeErr := os.Remove(m.opts.SocketPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		err = errors.Join(err, fmt.Errorf("删除管理套接字: %w", removeErr))
	}
	return err
}

func (m *Manager) handleRPC(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != rpcPath {
		writeRPCError(w, http.StatusNotFound, &ApplyError{Code: CodeNotFound, Message: "未知管理路径"})
		return
	}
	m.serveRPC(w, r)
}

func (m *Manager) serveRPC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeRPCError(w, http.StatusMethodNotAllowed, &ApplyError{Code: CodeBadRequest, Message: "仅支持 POST"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxRPCBody)
	var request rpcRequest
	if err := decodeStrict(body, &request); err != nil {
		writeRPCError(w, http.StatusBadRequest, &ApplyError{Code: CodeBadRequest, Message: "解析请求失败: " + err.Error()})
		return
	}
	result, err := m.dispatchRPC(r.Context(), request)
	if err != nil {
		writeRPCError(w, 0, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, rpcResponse{Result: result})
}

func (m *Manager) dispatchRPC(ctx context.Context, request rpcRequest) (any, error) {
	switch request.Method {
	case "status":
		if err := decodeParams(request.Params, &struct{}{}); err != nil {
			return nil, err
		}
		return m.Status(ctx)
	case "get_config":
		if err := decodeParams(request.Params, &struct{}{}); err != nil {
			return nil, err
		}
		cfg, revision, err := m.Config()
		if err != nil {
			return nil, err
		}
		return getConfigResult{Revision: revision, Config: cfg}, nil
	case "get_basic":
		if err := decodeParams(request.Params, &struct{}{}); err != nil {
			return nil, err
		}
		return m.BasicConfig()
	case "apply_basic":
		var params applyBasicParams
		if err := decodeParams(request.Params, &params); err != nil {
			return nil, err
		}
		return m.ApplyBasic(params)
	case "apply_config":
		var params applyConfigParams
		if err := decodeParams(request.Params, &params); err != nil {
			return nil, err
		}
		return m.ApplyConfig(params.ExpectedRevision, params.Config, params.RiskAcknowledged)
	case "preview_request_rules":
		var params PreviewRequestRulesParams
		if err := decodeParams(request.Params, &params); err != nil {
			return nil, err
		}
		return m.PreviewRequestRules(params)
	case "list_flows", "flow_stats":
		var query flow.Query
		if err := decodeParams(request.Params, &query); err != nil {
			return nil, err
		}
		if request.Method == "flow_stats" {
			return m.FlowStats(ctx, query)
		}
		flows, err := m.ListFlows(query)
		if err != nil {
			return nil, err
		}
		return map[string]any{"flows": flows}, nil
	case "get_flow":
		var params getFlowParams
		if err := decodeParams(request.Params, &params); err != nil {
			return nil, err
		}
		found, err := m.GetFlow(params.ID)
		if err != nil {
			return nil, err
		}
		found.ProtocolContent = nil
		return map[string]any{"flow": found}, nil
	case "get_flow_content":
		var params getFlowParams
		if err := decodeParams(request.Params, &params); err != nil {
			return nil, err
		}
		found, err := m.GetFlow(params.ID)
		if err != nil {
			return nil, err
		}
		content := found.ProtocolContent
		if content == nil {
			content = []flow.ProtocolContent{}
		}
		return getFlowContentResult{
			ProtocolContent:          content,
			ProtocolContentTruncated: found.ProtocolContentTruncated,
		}, nil
	case "clear_flows":
		if err := decodeParams(request.Params, &struct{}{}); err != nil {
			return nil, err
		}
		if err := m.ClearFlows(); err != nil {
			return nil, err
		}
		return map[string]any{"cleared": true}, nil
	case "ca_cert":
		if err := decodeParams(request.Params, &struct{}{}); err != nil {
			return nil, err
		}
		pem, fingerprint, err := m.CACertificate()
		if err != nil {
			return nil, err
		}
		return caCertResult{PEM: string(pem), FingerprintSHA256: fingerprint}, nil
	case "diagnose":
		var params DiagnoseRequest
		if err := decodeParams(request.Params, &params); err != nil {
			return nil, err
		}
		return m.Diagnose(params)
	case "test_upstream":
		var params TestUpstreamRequest
		if err := decodeParams(request.Params, &params); err != nil {
			return nil, err
		}
		return m.TestUpstream(ctx, params)
	case "list_clients":
		if err := decodeParams(request.Params, &struct{}{}); err != nil {
			return nil, err
		}
		clients, err := m.ListClients()
		if err != nil {
			return nil, err
		}
		return map[string]any{"clients": clients}, nil
	default:
		return nil, &ApplyError{Code: CodeMethodNotFound, Message: "未知方法: " + request.Method}
	}
}

func decodeParams(raw json.RawMessage, target any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	if err := decodeStrict(bytes.NewReader(trimmed), target); err != nil {
		return &ApplyError{Code: CodeBadRequest, Message: "解析参数失败: " + err.Error()}
	}
	return nil
}

func decodeStrict(reader io.Reader, target any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("请求包含多余 JSON 内容")
		}
		return err
	}
	return nil
}

func writeRPCError(w http.ResponseWriter, status int, err error) {
	body := rpcErrorBody{Code: CodeInternal, Message: err.Error()}
	var applyErr *ApplyError
	if errors.As(err, &applyErr) {
		body = rpcErrorBody{Code: applyErr.Code, Message: applyErr.Message, Details: applyErr.Details}
	}
	if status == 0 {
		status = rpcHTTPStatus(body.Code)
	}
	writeJSONResponse(w, status, rpcResponse{Error: &body})
}

func rpcHTTPStatus(code string) int {
	switch code {
	case CodeRevisionConflict, CodeRiskAcknowledgement:
		return http.StatusConflict
	case CodeBadRequest, CodeInvalidConfig, CodeMethodNotFound:
		return http.StatusBadRequest
	case CodeNotFound:
		return http.StatusNotFound
	case CodeNotReady:
		return http.StatusServiceUnavailable
	case CodeUpstreamTestFailed:
		return http.StatusBadGateway
	default:
		return http.StatusInternalServerError
	}
}

func writeJSONResponse(w http.ResponseWriter, status int, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "编码响应失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
