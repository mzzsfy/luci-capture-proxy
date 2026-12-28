// Package upstream 实现经 HTTP、HTTPS 与 SOCKS5 上游代理建立目标 TCP 隧道。
package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
)

const (
	minPort = 1
	maxPort = 65535
)

// Target 是交给上游代理连接的目标，不要求在本地解析。
type Target struct {
	Host string
	Port int
}

// ErrorKind 标识建立隧道失败的阶段，供调用方分类计数。
type ErrorKind string

const (
	KindInvalidProxy      ErrorKind = "invalid_proxy"
	KindInvalidTarget     ErrorKind = "invalid_target"
	KindProxyDial         ErrorKind = "proxy_dial"
	KindProxyTLSVerify    ErrorKind = "proxy_tls_verify"
	KindProxyTLSHandshake ErrorKind = "proxy_tls_handshake"
	KindProxyConnect      ErrorKind = "proxy_connect"
	KindSOCKS5Handshake   ErrorKind = "socks5_handshake"
)

// Error 携带失败阶段与底层原因；本包不会把凭据写入错误信息。
type Error struct {
	Kind ErrorKind
	Err  error
}

func (e *Error) Error() string {
	return fmt.Sprintf("上游代理[%s]: %v", e.Kind, e.Err)
}

func (e *Error) Unwrap() error {
	return e.Err
}

// KindOf 返回错误链中的协议阶段；非本包产生的错误返回空字符串。
func KindOf(err error) ErrorKind {
	var target *Error
	if errors.As(err, &target) {
		return target.Kind
	}
	return ""
}

type credentials struct {
	username string
	password string
}

func (c credentials) present() bool {
	return c.username != "" || c.password != ""
}

type proxySettings struct {
	scheme string
	host   string
	port   int
	credentials
	tlsConfig *tls.Config
}

func (s proxySettings) address() string {
	return net.JoinHostPort(s.host, strconv.Itoa(s.port))
}

// DialTunnel 经指定上游代理建立到 target 的 TCP 隧道。
// timeout 取 proxy.DialTimeout，未配置时取 defaultTimeout；context 只约束建立过程。
func DialTunnel(ctx context.Context, proxy config.Upstream, target Target, defaultTimeout time.Duration) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	settings, err := resolveProxy(proxy)
	if err != nil {
		return nil, err
	}
	targetHost, err := normalizeTarget(target)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(proxy.DialTimeout)
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if timeout < 0 {
		timeout = 0
	}
	dialCtx := ctx
	cancel := func() {}
	if timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()

	dialer := net.Dialer{Timeout: timeout}
	raw, err := dialer.DialContext(dialCtx, "tcp", settings.address())
	if err != nil {
		return nil, &Error{
			Kind: KindProxyDial,
			Err:  fmt.Errorf("连接代理 %s 失败: %w", settings.address(), withContextError(err, dialCtx)),
		}
	}
	tunnel, err := establish(dialCtx, raw, settings, targetHost, target.Port)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return tunnel, nil
}

func resolveProxy(proxy config.Upstream) (proxySettings, error) {
	switch proxy.Scheme {
	case config.SchemeHTTP, config.SchemeHTTPS, config.SchemeSOCKS5:
	default:
		return proxySettings{}, &Error{
			Kind: KindInvalidProxy,
			Err:  fmt.Errorf("未知代理方案 %q", proxy.Scheme),
		}
	}
	host, err := domain.NormalizeHost(proxy.Host)
	if err != nil {
		return proxySettings{}, &Error{
			Kind: KindInvalidProxy,
			Err:  fmt.Errorf("代理主机非法: %w", err),
		}
	}
	if proxy.Port < minPort || proxy.Port > maxPort {
		return proxySettings{}, &Error{
			Kind: KindInvalidProxy,
			Err:  fmt.Errorf("代理端口非法: %d", proxy.Port),
		}
	}
	if timeout := time.Duration(proxy.DialTimeout); timeout < 0 {
		return proxySettings{}, &Error{
			Kind: KindInvalidProxy,
			Err:  errors.New("代理连接超时不能为负"),
		}
	}
	if proxy.Scheme != config.SchemeHTTPS && (proxy.TLS.CA != "" || proxy.TLS.ServerName != "") {
		return proxySettings{}, &Error{
			Kind: KindInvalidProxy,
			Err:  errors.New("仅 HTTPS 代理支持 TLS 配置"),
		}
	}
	if proxy.PasswordSet && proxy.Password == "" {
		return proxySettings{}, &Error{
			Kind: KindInvalidProxy,
			Err:  errors.New("代理密码未解析"),
		}
	}
	settings := proxySettings{
		scheme: proxy.Scheme,
		host:   host,
		port:   proxy.Port,
		credentials: credentials{
			username: proxy.Username,
			password: proxy.Password,
		},
	}
	if proxy.Scheme == config.SchemeHTTPS {
		tlsConfig, err := buildProxyTLSConfig(proxy, host)
		if err != nil {
			return proxySettings{}, err
		}
		settings.tlsConfig = tlsConfig
	}
	if proxy.Scheme == config.SchemeSOCKS5 && settings.credentials.present() {
		if len(settings.username) == 0 || len(settings.username) > maxCredentialLen ||
			len(settings.password) == 0 || len(settings.password) > maxCredentialLen {
			return proxySettings{}, &Error{
				Kind: KindInvalidProxy,
				Err:  errors.New("SOCKS5 认证需要非空且不超过上限的用户名和密码"),
			}
		}
	}
	return settings, nil
}

func buildProxyTLSConfig(proxy config.Upstream, host string) (*tls.Config, error) {
	serverName := host
	if proxy.TLS.ServerName != "" {
		normalized, err := domain.NormalizeHost(proxy.TLS.ServerName)
		if err != nil {
			return nil, &Error{
				Kind: KindInvalidProxy,
				Err:  fmt.Errorf("代理 TLS ServerName 非法: %w", err),
			}
		}
		serverName = normalized
	}
	var roots *x509.CertPool
	if proxy.TLS.CA != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(proxy.TLS.CA)) {
			return nil, &Error{
				Kind: KindInvalidProxy,
				Err:  errors.New("代理 TLS 自定义 CA 不是合法 PEM"),
			}
		}
		roots = pool
	}
	return &tls.Config{
		ServerName: serverName,
		RootCAs:    roots,
	}, nil
}

func normalizeTarget(target Target) (string, error) {
	if target.Port < minPort || target.Port > maxPort {
		return "", &Error{
			Kind: KindInvalidTarget,
			Err:  fmt.Errorf("目标端口非法: %d", target.Port),
		}
	}
	host, err := domain.NormalizeHost(target.Host)
	if err != nil {
		return "", &Error{
			Kind: KindInvalidTarget,
			Err:  fmt.Errorf("目标主机非法: %w", err),
		}
	}
	return host, nil
}

func establish(ctx context.Context, raw net.Conn, settings proxySettings, targetHost string, targetPort int) (net.Conn, error) {
	guard := &handshakeDeadline{conn: raw}
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, guard.expire)
	tunnel, err := func() (net.Conn, error) {
		switch settings.scheme {
		case config.SchemeHTTP, config.SchemeHTTPS:
			return establishHTTPProxyTunnel(ctx, raw, settings, targetHost, targetPort)
		case config.SchemeSOCKS5:
			return establishSOCKS5Tunnel(raw, settings, targetHost, targetPort)
		default:
			return nil, &Error{Kind: KindInvalidProxy, Err: fmt.Errorf("未知代理方案 %q", settings.scheme)}
		}
	}()
	stop()
	guard.finish()
	if err == nil {
		return tunnel, nil
	}
	return nil, withContextError(err, ctx)
}

// withContextError 把核心超时/取消错误补进错误链，避免定时器与 I/O deadline 的竞态丢失分类依据。
func withContextError(err error, ctx context.Context) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(err, ctxErr) {
			return err
		}
		return errors.Join(err, ctxErr)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return errors.Join(err, context.DeadlineExceeded)
		}
	}
	return err
}

// handshakeDeadline 在取消或超时时打断握手，并与清除 deadline 互斥。
type handshakeDeadline struct {
	conn     net.Conn
	mu       sync.Mutex
	finished bool
}

func (g *handshakeDeadline) expire() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.finished {
		return
	}
	_ = g.conn.SetDeadline(time.Now())
}

func (g *handshakeDeadline) finish() {
	g.mu.Lock()
	g.finished = true
	_ = g.conn.SetDeadline(time.Time{})
	g.mu.Unlock()
}
