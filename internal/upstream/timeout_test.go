package upstream_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/upstream"
)

func startStallingServer(t *testing.T, accepted chan<- struct{}) *testServer {
	t.Helper()
	return startTestServer(t, nil, func(conn net.Conn) error {
		if accepted != nil {
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
		_, _ = io.Copy(io.Discard, conn)
		return nil
	})
}

func TestDefaultTimeout(t *testing.T) {
	const timeout = 200 * time.Millisecond
	server := startStallingServer(t, nil)
	proxy := proxyConfig(config.SchemeHTTP, server)
	start := time.Now()
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, timeout)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("代理无响应时应超时")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("超时错误未保留 DeadlineExceeded 链: %v", err)
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyConnect {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyConnect)
	}
	if elapsed < timeout/2 || elapsed > 4*time.Second {
		t.Errorf("默认超时耗时异常: %v", elapsed)
	}
}

func TestProxyDialTimeoutOverridesDefaultDown(t *testing.T) {
	const (
		timeout        = 200 * time.Millisecond
		defaultTimeout = 5 * time.Second
	)
	server := startStallingServer(t, nil)
	proxy := proxyConfig(config.SchemeHTTP, server)
	proxy.DialTimeout = config.Duration(timeout)
	start := time.Now()
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultTimeout)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("代理无响应时应超时")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("超时错误未保留 DeadlineExceeded 链: %v", err)
	}
	if elapsed < timeout/2 || elapsed > 2*time.Second {
		t.Errorf("上游连接超时未覆盖默认超时: %v", elapsed)
	}
}

func TestProxyDialTimeoutOverridesDefaultUp(t *testing.T) {
	server := startTestServer(t, nil, func(conn net.Conn) error {
		_, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		time.Sleep(400 * time.Millisecond)
		_, err = io.WriteString(tunnel, "HTTP/1.1 200 Connection Established\r\n\r\n")
		return err
	})
	proxy := proxyConfig(config.SchemeHTTP, server)
	proxy.DialTimeout = config.Duration(3 * time.Second)
	tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("上游连接超时应覆盖默认超时: %v", err)
	}
	tunnel.Close()
}

func TestCancelDuringConnect(t *testing.T) {
	accepted := make(chan struct{}, 1)
	server := startStallingServer(t, accepted)
	proxy := proxyConfig(config.SchemeHTTP, server)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := dialAsync(ctx, proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("测试代理未收到连接")
	}
	cancel()
	result := waitResult(t, results, 2*time.Second)
	if result.conn != nil {
		result.conn.Close()
	}
	if result.err == nil {
		t.Fatal("取消后不应成功")
	}
	if !errors.Is(result.err, context.Canceled) {
		t.Errorf("取消错误未保留 Canceled 链: %v", result.err)
	}
	if got := upstream.KindOf(result.err); got != upstream.KindProxyConnect {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyConnect)
	}
}

func TestPreCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	proxy := config.Upstream{Scheme: config.SchemeHTTP, Host: "192.0.2.1", Port: 8080}
	results := dialAsync(ctx, proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	result := waitResult(t, results, 2*time.Second)
	if result.err == nil {
		result.conn.Close()
		t.Fatal("已取消的上下文不应成功")
	}
	if !errors.Is(result.err, context.Canceled) {
		t.Errorf("错误未保留 Canceled 链: %v", result.err)
	}
	if got := upstream.KindOf(result.err); got != upstream.KindProxyDial {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyDial)
	}
}

func TestDeadlineClearedAfterHandshake(t *testing.T) {
	const (
		timeout = 500 * time.Millisecond
		delay   = 800 * time.Millisecond
	)
	server := startTestServer(t, nil, func(conn net.Conn) error {
		_, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(tunnel, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return err
		}
		time.Sleep(delay)
		_, err = io.WriteString(tunnel, "AFTER")
		return err
	})
	proxy := proxyConfig(config.SchemeHTTP, server)
	tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, timeout)
	if err != nil {
		t.Fatalf("建立隧道失败: %v", err)
	}
	defer tunnel.Close()
	if err := readExact(tunnel, "AFTER"); err != nil {
		t.Fatalf("握手 deadline 未清除或隧道数据读取失败: %v", err)
	}
}

func TestInvalidInputs(t *testing.T) {
	validTarget := upstream.Target{Host: "example.test", Port: 443}
	validProxy := config.Upstream{Scheme: config.SchemeHTTP, Host: "127.0.0.1", Port: 8080}
	cases := []struct {
		name   string
		proxy  config.Upstream
		target upstream.Target
		kind   upstream.ErrorKind
	}{
		{name: "未知方案", proxy: config.Upstream{Scheme: "socks4", Host: "127.0.0.1", Port: 8080}, target: validTarget, kind: upstream.KindInvalidProxy},
		{name: "代理主机为空", proxy: config.Upstream{Scheme: config.SchemeHTTP, Port: 8080}, target: validTarget, kind: upstream.KindInvalidProxy},
		{name: "代理主机含换行", proxy: config.Upstream{Scheme: config.SchemeHTTP, Host: "127.0.0.1\r\nX-Injected: 1", Port: 8080}, target: validTarget, kind: upstream.KindInvalidProxy},
		{name: "代理端口为零", proxy: config.Upstream{Scheme: config.SchemeHTTP, Host: "127.0.0.1", Port: 0}, target: validTarget, kind: upstream.KindInvalidProxy},
		{name: "代理端口过大", proxy: config.Upstream{Scheme: config.SchemeHTTP, Host: "127.0.0.1", Port: 65536}, target: validTarget, kind: upstream.KindInvalidProxy},
		{name: "非 HTTPS 携带 TLS 配置", proxy: config.Upstream{Scheme: config.SchemeSOCKS5, Host: "127.0.0.1", Port: 1080, TLS: config.UpstreamTLS{ServerName: "proxy.test"}}, target: validTarget, kind: upstream.KindInvalidProxy},
		{name: "SOCKS5 只有密码", proxy: config.Upstream{Scheme: config.SchemeSOCKS5, Host: "127.0.0.1", Port: 1080, Password: "secret"}, target: validTarget, kind: upstream.KindInvalidProxy},
		{name: "目标主机为空", proxy: validProxy, target: upstream.Target{Port: 443}, kind: upstream.KindInvalidTarget},
		{name: "目标主机含换行", proxy: validProxy, target: upstream.Target{Host: "example.test\r\nX-Injected: 1", Port: 443}, kind: upstream.KindInvalidTarget},
		{name: "目标主机含空格", proxy: validProxy, target: upstream.Target{Host: "example test", Port: 443}, kind: upstream.KindInvalidTarget},
		{name: "目标端口为零", proxy: validProxy, target: upstream.Target{Host: "example.test", Port: 0}, kind: upstream.KindInvalidTarget},
		{name: "目标端口过大", proxy: validProxy, target: upstream.Target{Host: "example.test", Port: 65536}, kind: upstream.KindInvalidTarget},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := upstream.DialTunnel(context.Background(), tc.proxy, tc.target, time.Second)
			if err == nil {
				t.Fatal("非法参数不应成功")
			}
			if got := upstream.KindOf(err); got != tc.kind {
				t.Errorf("错误类型为 %q，期望 %q: %v", got, tc.kind, err)
			}
		})
	}
}
