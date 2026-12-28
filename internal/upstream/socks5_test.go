package upstream_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/upstream"
)

func TestSOCKS5NoAuthDomainTarget(t *testing.T) {
	const (
		targetHost = "unresolvable.invalid"
		targetPort = 443
	)
	methodsCh := make(chan []byte, 1)
	requestCh := make(chan socksRequest, 1)
	server := startTestServer(t, nil, func(conn net.Conn) error {
		methods, err := readSOCKS5Greeting(conn)
		if err != nil {
			return err
		}
		methodsCh <- methods
		if len(methods) != 1 || methods[0] != 0 {
			return fmt.Errorf("无凭据时的认证方法为 %v，期望仅无认证", methods)
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			return err
		}
		request, err := readSOCKS5Request(conn)
		if err != nil {
			return err
		}
		requestCh <- request
		if err := writeSOCKS5Success(conn); err != nil {
			return err
		}
		return echoTunnel(conn)
	})
	proxy := proxyConfig(config.SchemeSOCKS5, server)
	tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: targetHost, Port: targetPort}, defaultDialTimeout)
	if err != nil {
		t.Fatalf("无认证 SOCKS5 隧道失败: %v", err)
	}
	defer tunnel.Close()
	tunnel.SetReadDeadline(time.Now().Add(2 * time.Second))
	if got := <-methodsCh; !bytes.Equal(got, []byte{0}) {
		t.Errorf("认证方法为 %v，期望 [0]", got)
	}
	request := <-requestCh
	if request.atyp != 3 {
		t.Errorf("地址类型为 %d，期望域名类型", request.atyp)
	}
	if request.host != targetHost || request.port != targetPort {
		t.Errorf("目标为 %s:%d，期望 %s:%d", request.host, request.port, targetHost, targetPort)
	}
	if _, err := io.WriteString(tunnel, "PING"); err != nil {
		t.Fatalf("写入隧道数据失败: %v", err)
	}
	if err := readExact(tunnel, "PING"); err != nil {
		t.Fatalf("读取隧道回显失败: %v", err)
	}
}

func TestSOCKS5UsernamePasswordAuth(t *testing.T) {
	const (
		username = "upstream-user-91"
		password = "P@ssw0rd-very-secret-42"
	)
	authCh := make(chan [2]string, 1)
	requestCh := make(chan socksRequest, 1)
	server := startTestServer(t, nil, func(conn net.Conn) error {
		methods, err := readSOCKS5Greeting(conn)
		if err != nil {
			return err
		}
		if len(methods) != 2 || !containsByte(methods, 0) || !containsByte(methods, 2) {
			return fmt.Errorf("配置凭据时的认证方法为 %v，期望无认证与用户名密码", methods)
		}
		if _, err := conn.Write([]byte{5, 2}); err != nil {
			return err
		}
		gotUser, gotPass, err := readSOCKS5UserPass(conn)
		if err != nil {
			return err
		}
		authCh <- [2]string{gotUser, gotPass}
		if gotUser != username || gotPass != password {
			if _, err := conn.Write([]byte{1, 1}); err != nil {
				return err
			}
			return fmt.Errorf("SOCKS5 用户名密码与配置不一致")
		}
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			return err
		}
		request, err := readSOCKS5Request(conn)
		if err != nil {
			return err
		}
		requestCh <- request
		if err := writeSOCKS5Success(conn); err != nil {
			return err
		}
		return echoTunnel(conn)
	})
	proxy := proxyConfig(config.SchemeSOCKS5, server)
	proxy.Username = username
	proxy.Password = password
	tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "unresolvable.invalid", Port: 443}, defaultDialTimeout)
	if err != nil {
		t.Fatalf("用户名密码 SOCKS5 隧道失败: %v", err)
	}
	defer tunnel.Close()
	tunnel.SetReadDeadline(time.Now().Add(2 * time.Second))
	if got := <-authCh; got != [2]string{username, password} {
		t.Errorf("认证凭据与配置不一致")
	}
	if request := <-requestCh; request.host != "unresolvable.invalid" || request.port != 443 {
		t.Errorf("目标为 %s:%d", request.host, request.port)
	}
	if _, err := io.WriteString(tunnel, "PING"); err != nil {
		t.Fatalf("写入隧道数据失败: %v", err)
	}
	if err := readExact(tunnel, "PING"); err != nil {
		t.Fatalf("读取隧道回显失败: %v", err)
	}
}

func TestSOCKS5AuthFailureNotLeaked(t *testing.T) {
	const (
		username = "upstream-user-91"
		password = "P@ssw0rd-very-secret-42"
	)
	server := startTestServer(t, nil, func(conn net.Conn) error {
		if _, err := readSOCKS5Greeting(conn); err != nil {
			return err
		}
		if _, err := conn.Write([]byte{5, 2}); err != nil {
			return err
		}
		gotUser, gotPass, err := readSOCKS5UserPass(conn)
		if err != nil {
			return err
		}
		if gotUser != username || gotPass != password {
			return fmt.Errorf("认证凭据与配置不一致")
		}
		_, err = conn.Write([]byte{1, 1})
		return err
	})
	proxy := proxyConfig(config.SchemeSOCKS5, server)
	proxy.Username = username
	proxy.Password = password
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("认证失败时不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindSOCKS5Handshake {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindSOCKS5Handshake)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	assertNoSecret(t, err, username, password, encoded, "Proxy-Authorization")
}

func TestSOCKS5NoAcceptableMethods(t *testing.T) {
	const (
		username = "upstream-user-91"
		password = "P@ssw0rd-very-secret-42"
	)
	server := startTestServer(t, nil, func(conn net.Conn) error {
		if _, err := readSOCKS5Greeting(conn); err != nil {
			return err
		}
		_, err := conn.Write([]byte{5, 0xff})
		return err
	})
	proxy := proxyConfig(config.SchemeSOCKS5, server)
	proxy.Username = username
	proxy.Password = password
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("代理无可用认证方法时不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindSOCKS5Handshake {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindSOCKS5Handshake)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	assertNoSecret(t, err, username, password, encoded)
}

func TestSOCKS5ServerChoosesPasswordAuthWithoutCredentials(t *testing.T) {
	server := startTestServer(t, nil, func(conn net.Conn) error {
		if _, err := readSOCKS5Greeting(conn); err != nil {
			return err
		}
		_, err := conn.Write([]byte{5, 2})
		return err
	})
	proxy := proxyConfig(config.SchemeSOCKS5, server)
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("未配置凭据却选择用户名密码认证时不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindSOCKS5Handshake {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindSOCKS5Handshake)
	}
}

func TestSOCKS5TargetAddressTypes(t *testing.T) {
	cases := []struct {
		name string
		host string
		atyp byte
	}{
		{name: "IPv4", host: "192.0.2.10", atyp: 1},
		{name: "IPv6", host: "2001:db8::1", atyp: 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requestCh := make(chan socksRequest, 1)
			server := startTestServer(t, nil, func(conn net.Conn) error {
				if _, err := readSOCKS5Greeting(conn); err != nil {
					return err
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return err
				}
				request, err := readSOCKS5Request(conn)
				if err != nil {
					return err
				}
				requestCh <- request
				if err := writeSOCKS5Success(conn); err != nil {
					return err
				}
				return echoTunnel(conn)
			})
			proxy := proxyConfig(config.SchemeSOCKS5, server)
			tunnel, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: tc.host, Port: 8443}, defaultDialTimeout)
			if err != nil {
				t.Fatalf("SOCKS5 %s 目标失败: %v", tc.name, err)
			}
			defer tunnel.Close()
			request := <-requestCh
			if request.atyp != tc.atyp {
				t.Errorf("地址类型为 %d，期望 %d", request.atyp, tc.atyp)
			}
			if request.host != tc.host || request.port != 8443 {
				t.Errorf("目标为 %s:%d，期望 %s:8443", request.host, request.port, tc.host)
			}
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

func TestSOCKS5ReplyFailures(t *testing.T) {
	cases := []struct {
		name    string
		reply   []byte
		readReq bool
	}{
		{name: "连接被拒绝", reply: []byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}, readReq: true},
		{name: "规则禁止", reply: []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}, readReq: true},
		{name: "命令不支持", reply: []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}, readReq: true},
		{name: "回复版本错误", reply: []byte{4, 0, 0, 1, 0, 0, 0, 0, 0, 0}, readReq: true},
		{name: "地址类型非法", reply: []byte{5, 0, 0, 9, 0, 0, 0, 0, 0, 0}, readReq: true},
		{name: "回复截断", reply: []byte{5, 0, 0, 1, 0}, readReq: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := startTestServer(t, nil, func(conn net.Conn) error {
				if _, err := readSOCKS5Greeting(conn); err != nil {
					return err
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return err
				}
				if tc.readReq {
					if _, err := readSOCKS5Request(conn); err != nil {
						return err
					}
				}
				_, err := conn.Write(tc.reply)
				return err
			})
			proxy := proxyConfig(config.SchemeSOCKS5, server)
			_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
			if err == nil {
				t.Fatal("SOCKS5 失败回复不应成功")
			}
			if got := upstream.KindOf(err); got != upstream.KindSOCKS5Handshake {
				t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindSOCKS5Handshake)
			}
		})
	}
}

func TestSOCKS5AuthReplyVersionError(t *testing.T) {
	server := startTestServer(t, nil, func(conn net.Conn) error {
		if _, err := readSOCKS5Greeting(conn); err != nil {
			return err
		}
		if _, err := conn.Write([]byte{5, 2}); err != nil {
			return err
		}
		if _, _, err := readSOCKS5UserPass(conn); err != nil {
			return err
		}
		_, err := conn.Write([]byte{2, 0})
		return err
	})
	proxy := proxyConfig(config.SchemeSOCKS5, server)
	proxy.Username = "upstream-user-91"
	proxy.Password = "P@ssw0rd-very-secret-42"
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("认证回复版本错误不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindSOCKS5Handshake {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindSOCKS5Handshake)
	}
}

func TestSOCKS5TruncatedGreeting(t *testing.T) {
	server := startTestServer(t, nil, func(conn net.Conn) error {
		_, err := conn.Write([]byte{5})
		return err
	})
	proxy := proxyConfig(config.SchemeSOCKS5, server)
	_, err := upstream.DialTunnel(context.Background(), proxy, upstream.Target{Host: "example.test", Port: 443}, defaultDialTimeout)
	if err == nil {
		t.Fatal("截断的问候不应成功")
	}
	if got := upstream.KindOf(err); got != upstream.KindSOCKS5Handshake {
		t.Errorf("错误类型为 %q，期望 %q", got, upstream.KindSOCKS5Handshake)
	}
}
