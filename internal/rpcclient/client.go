// Package rpcclient 通过本机 Unix 套接字调用 manager 管理接口。
package rpcclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	rpcEndpoint     = "http://unix/rpc"
	maxResponseSize = 16 << 20
	defaultTimeout  = 2 * time.Minute
)

// Client 调用指定套接字上的管理接口。
type Client struct {
	SocketPath string
	Timeout    time.Duration
}

type requestBody struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Call 调用一个 RPC 方法，返回原始响应体与 HTTP 状态码。
func (c *Client) Call(ctx context.Context, method string, params json.RawMessage) ([]byte, int, error) {
	if c == nil || c.SocketPath == "" {
		return nil, 0, errors.New("缺少管理套接字路径")
	}
	if method == "" {
		return nil, 0, errors.New("缺少 RPC 方法")
	}
	body, err := json.Marshal(requestBody{Method: method, Params: params})
	if err != nil {
		return nil, 0, fmt.Errorf("编码 RPC 请求: %w", err)
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", c.SocketPath)
		},
		DisableCompression: true,
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	httpClient := &http.Client{Transport: transport, Timeout: timeout}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, rpcEndpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := httpClient.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponseSize))
	if err != nil {
		return nil, response.StatusCode, fmt.Errorf("读取 RPC 响应: %w", err)
	}
	return raw, response.StatusCode, nil
}
