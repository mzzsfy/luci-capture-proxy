package upstream_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/upstream"
)

func TestHTTPConnectTunnel(t *testing.T) {
	const (
		targetHost = "unresolvable.invalid"
		targetPort = 8443
	)
	observed := make(chan *http.Request, 1)
	server := startTestServer(t, nil, func(conn net.Conn) error {
		req, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		observed <- req
		if _, err := io.WriteString(tunnel, "HTTP/1.1 200 Connection Established\r\n\r\nEARLY"); err != nil {
			return err
		}
		return echoTunnel(tunnel)
	})
	proxy := proxyConfig(config.SchemeHTTP, server)
	tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: targetHost, Port: targetPort}, defaultDialTimeout)
	if err != nil {
		t.Fatalf("建立 HTTP CONNECT 隧道失败: %v", err)
	}
	defer tunnel.Close()
	tunnel.SetReadDeadline(time.Now().Add(2 * time.Second))

	req := <-observed
	if req.Method != http.MethodConnect {
		t.Errorf("请求方法为 %q，期望 CONNECT", req.Method)
	}
	authority := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	if req.RequestURI != authority {
		t.Errorf("请求目标为 %q，期望 %q", req.RequestURI, authority)
	}
	if req.Host != authority {
		t.Errorf("Host 为 %q，期望 %q", req.Host, authority)
	}
	if got := req.Header.Get("Proxy-Authorization"); got != "" {
		t.Errorf("未配置凭据却发送了 Proxy-Authorization")
	}
	if err := readExact(tunnel, "EARLY"); err != nil {
		t.Fatalf("读取 CONNECT 响应后的预读数据失败: %v", err)
	}
	if _, err := io.WriteString(tunnel, "PING"); err != nil {
		t.Fatalf("写入隧道数据失败: %v", err)
	}
	if err := readExact(tunnel, "PING"); err != nil {
		t.Fatalf("读取隧道回显失败: %v", err)
	}
}

func TestHTTPConnectBasicAuth(t *testing.T) {
	const (
		username = "upstream-user-91"
		password = "P@ssw0rd-very-secret-42"
	)
	observedAuth := make(chan string, 1)
	server := startTestServer(t, nil, func(conn net.Conn) error {
		req, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		auth := req.Header.Get("Proxy-Authorization")
		observedAuth <- auth
		if auth != basicAuthValue(username, password) {
			_, err := io.WriteString(tunnel, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
			return err
		}
		if _, err := io.WriteString(tunnel, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return err
		}
		return echoTunnel(tunnel)
	})
	proxy := proxyConfig(config.SchemeHTTP, server)
	proxy.Username = username
	proxy.Password = password
	tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err != nil {
		t.Fatalf("带认证的 HTTP CONNECT 失败: %v", err)
	}
	defer tunnel.Close()
	if got := <-observedAuth; got != basicAuthValue(username, password) {
		t.Errorf("Proxy-Authorization 为 %q，期望 Basic 凭据", got)
	}
}

func TestHTTPConnectWithoutCredentialsGets407(t *testing.T) {
	server := startTestServer(t, nil, func(conn net.Conn) error {
		req, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		if req.Header.Get("Proxy-Authorization") != "" {
			return fmt.Errorf("未配置凭据却发送了 Proxy-Authorization")
		}
		_, err = io.WriteString(tunnel, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n")
		return err
	})
	proxy := proxyConfig(config.SchemeHTTP, server)
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("代理返回 407 时不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyConnect {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyConnect)
	}
	if !strings.Contains(err.Error(), "407") {
		t.Errorf("错误信息未包含状态码: %v", err)
	}
}

func TestHTTPConnectRejectedCredentialsNotLeaked(t *testing.T) {
	const (
		username = "upstream-user-91"
		password = "P@ssw0rd-very-secret-42"
	)
	server := startTestServer(t, nil, func(conn net.Conn) error {
		req, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		if req.Header.Get("Proxy-Authorization") != basicAuthValue(username, password) {
			return fmt.Errorf("Proxy-Authorization 与预期凭据不一致")
		}
		_, err = io.WriteString(tunnel, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		return err
	})
	proxy := proxyConfig(config.SchemeHTTP, server)
	proxy.Username = username
	proxy.Password = password
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("代理拒绝凭据时不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyConnect {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyConnect)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	assertNoSecret(t, err, username, password, encoded, "Proxy-Authorization")
}

func TestHTTPConnectAcceptsAny2xx(t *testing.T) {
	statuses := []string{"200 Connection Established", "201 Created"}
	for _, status := range statuses {
		t.Run(status, func(t *testing.T) {
			server := startTestServer(t, nil, func(conn net.Conn) error {
				_, tunnel, err := readCONNECT(conn)
				if err != nil {
					return err
				}
				if _, err := io.WriteString(tunnel, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\n\r\n"); err != nil {
					return err
				}
				return echoTunnel(tunnel)
			})
			proxy := proxyConfig(config.SchemeHTTP, server)
			tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
			if err != nil {
				t.Fatalf("2xx 响应 %q 应视为成功: %v", status, err)
			}
			defer tunnel.Close()
			tunnel.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.WriteString(tunnel, "PING"); err != nil {
				t.Fatalf("写入隧道数据失败: %v", err)
			}
			if err := readExact(tunnel, "PING"); err != nil {
				t.Fatalf("读取隧道回显失败: %v", err)
			}
		})
	}
}

func TestHTTPConnectRejectsNon2xx(t *testing.T) {
	statuses := []string{"403 Forbidden", "500 Internal Server Error"}
	for _, status := range statuses {
		t.Run(status, func(t *testing.T) {
			server := startTestServer(t, nil, func(conn net.Conn) error {
				_, tunnel, err := readCONNECT(conn)
				if err != nil {
					return err
				}
				_, err = io.WriteString(tunnel, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\n\r\n")
				return err
			})
			proxy := proxyConfig(config.SchemeHTTP, server)
			_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
			if err == nil {
				t.Fatal("非 2xx 响应不应成功")
			}
			if got := upstream.KindOf(err); got != upstream.KindProxyConnect {
				t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyConnect)
			}
		})
	}
}

func TestHTTPConnectProtocolError(t *testing.T) {
	server := startTestServer(t, nil, func(conn net.Conn) error {
		_, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		_, err = io.WriteString(tunnel, "garbage\r\n\r\n")
		return err
	})
	proxy := proxyConfig(config.SchemeHTTP, server)
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("非法响应不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyConnect {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyConnect)
	}
}

func TestHTTPConnectDialFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听临时端口失败: %v", err)
	}
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		listener.Close()
		t.Fatalf("解析临时端口失败: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		listener.Close()
		t.Fatalf("解析临时端口失败: %v", err)
	}
	listener.Close()

	proxy := config.Upstream{Scheme: config.SchemeHTTP, Host: "127.0.0.1", Port: port}
	_, err = upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("连接已关闭端口不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyDial {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyDial)
	}
}
