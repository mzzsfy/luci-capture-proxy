package upstream_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/upstream"
)

func TestHTTPSProxyWithCustomCA(t *testing.T) {
	pki := newTestPKI(t, nil, []net.IP{net.ParseIP("127.0.0.1")})
	observed := make(chan *http.Request, 1)
	server := startTestServer(t, tlsServerConfig(pki, nil), func(conn net.Conn) error {
		req, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		observed <- req
		if _, err := io.WriteString(tunnel, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return err
		}
		return echoTunnel(tunnel)
	})
	proxy := proxyConfig(config.SchemeHTTPS, server)
	proxy.TLS.CA = pki.caPEM
	tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "unresolvable.invalid", Port: 443}, defaultDialTimeout)
	if err != nil {
		t.Fatalf("带自定义 CA 的 HTTPS 代理失败: %v", err)
	}
	defer tunnel.Close()
	tunnel.SetReadDeadline(time.Now().Add(2 * time.Second))
	req := <-observed
	if req.Method != http.MethodConnect || req.Host != "unresolvable.invalid:443" {
		t.Errorf("CONNECT 请求异常: method=%q host=%q", req.Method, req.Host)
	}
	if _, err := io.WriteString(tunnel, "PING"); err != nil {
		t.Fatalf("写入隧道数据失败: %v", err)
	}
	if err := readExact(tunnel, "PING"); err != nil {
		t.Fatalf("读取隧道回显失败: %v", err)
	}
}

func TestHTTPSProxySNIOverride(t *testing.T) {
	const serverName = "proxy.internal.test"
	pki := newTestPKI(t, []string{serverName}, nil)
	sniRecords := make(chan string, 1)
	server := startTestServer(t, tlsServerConfig(pki, sniRecords), func(conn net.Conn) error {
		req, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		if req.Host != "unresolvable.invalid:443" {
			return fmt.Errorf("CONNECT 目标异常: %s", req.Host)
		}
		_, err = io.WriteString(tunnel, "HTTP/1.1 200 Connection Established\r\n\r\n")
		return err
	})
	proxy := proxyConfig(config.SchemeHTTPS, server)
	proxy.TLS.CA = pki.caPEM
	proxy.TLS.ServerName = serverName
	tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "unresolvable.invalid", Port: 443}, defaultDialTimeout)
	if err != nil {
		t.Fatalf("SNI 覆盖时 HTTPS 代理失败: %v", err)
	}
	tunnel.Close()
	if got := <-sniRecords; got != serverName {
		t.Errorf("代理 TLS ClientHello 的 SNI 为 %q，期望 %q", got, serverName)
	}
}

func TestHTTPSProxyRejectsUntrustedCertificate(t *testing.T) {
	const (
		username = "upstream-user-91"
		password = "P@ssw0rd-very-secret-42"
	)
	pki := newTestPKI(t, nil, []net.IP{net.ParseIP("127.0.0.1")})
	otherPKI := newTestPKI(t, nil, []net.IP{net.ParseIP("127.0.0.1")})
	server := startTestServer(t, tlsServerConfig(pki, nil), func(conn net.Conn) error {
		if _, _, err := readCONNECT(conn); err != nil {
			return nil
		}
		return fmt.Errorf("客户端未通过证书校验却完成了 CONNECT")
	})
	proxy := proxyConfig(config.SchemeHTTPS, server)
	proxy.Username = username
	proxy.Password = password
	proxy.TLS.CA = otherPKI.caPEM
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("错误 CA 不应通过校验")
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyTLSVerify {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyTLSVerify)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	assertNoSecret(t, err, username, password, encoded, "Proxy-Authorization")
}

func TestHTTPSProxyHostnameMismatch(t *testing.T) {
	const serverName = "proxy.internal.test"
	pki := newTestPKI(t, []string{"other.internal.test"}, nil)
	server := startTestServer(t, tlsServerConfig(pki, nil), func(conn net.Conn) error {
		if _, _, err := readCONNECT(conn); err != nil {
			return nil
		}
		return fmt.Errorf("主机名不匹配却完成了 CONNECT")
	})
	proxy := proxyConfig(config.SchemeHTTPS, server)
	proxy.TLS.CA = pki.caPEM
	proxy.TLS.ServerName = serverName
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("SNI 与证书主机名不匹配时不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyTLSVerify {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyTLSVerify)
	}
}

func TestHTTPSProxyHandshakeFailure(t *testing.T) {
	server := startTestServer(t, nil, func(conn net.Conn) error {
		_, err := io.WriteString(conn, "not a TLS server\r\n")
		return err
	})
	proxy := proxyConfig(config.SchemeHTTPS, server)
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("非 TLS 代理不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyTLSHandshake {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyTLSHandshake)
	}
}

func TestHTTPSProxyConnectRejected(t *testing.T) {
	const (
		username = "upstream-user-91"
		password = "P@ssw0rd-very-secret-42"
	)
	pki := newTestPKI(t, nil, []net.IP{net.ParseIP("127.0.0.1")})
	server := startTestServer(t, tlsServerConfig(pki, nil), func(conn net.Conn) error {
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
	proxy := proxyConfig(config.SchemeHTTPS, server)
	proxy.Username = username
	proxy.Password = password
	proxy.TLS.CA = pki.caPEM
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("代理返回 407 不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyConnect {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyConnect)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	assertNoSecret(t, err, username, password, encoded, "Proxy-Authorization")
}

func TestHTTPSProxyHandshakeTimeout(t *testing.T) {
	server := startTestServer(t, nil, func(conn net.Conn) error {
		_, _ = io.Copy(io.Discard, conn)
		return nil
	})
	proxy := proxyConfig(config.SchemeHTTPS, server)
	start := time.Now()
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, 200*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("TLS 握手超时应失败")
	}
	if got := upstream.KindOf(err); got != upstream.KindProxyTLSHandshake {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindProxyTLSHandshake)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("超时错误未保留 DeadlineExceeded 链: %v", err)
	}
	if elapsed < 50*time.Millisecond || elapsed > 3*time.Second {
		t.Errorf("TLS 握手超时耗时异常: %v", elapsed)
	}
}

func TestHTTPSProxyTLSConfigOnlyForHTTPS(t *testing.T) {
	server := startTestServer(t, nil, func(conn net.Conn) error {
		_, tunnel, err := readCONNECT(conn)
		if err != nil {
			return err
		}
		_, err = io.WriteString(tunnel, "HTTP/1.1 200 Connection Established\r\n\r\n")
		return err
	})
	proxy := proxyConfig(config.SchemeHTTP, server)
	proxy.TLS.ServerName = "proxy.internal.test"
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("HTTP 代理携带 TLS 配置时应拒绝")
	}
	if got := upstream.KindOf(err); got != upstream.KindInvalidProxy {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindInvalidProxy)
	}
}
