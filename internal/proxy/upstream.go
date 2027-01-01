package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/upstream"
)

var upstreamALPN = []string{"h2", "http/1.1"}

type transportKey struct {
	routeID    string
	upstreamID string
	fallback   bool
	host       string
	port       int
	scheme     string
	rerouted   bool
}

type transportEntry struct {
	session   *connSession
	decision  config.RouteDecision
	host      string
	port      int
	rerouted  bool
	transport *http.Transport
}

type upstreamInfo struct {
	name string
	kind string
}

// TLS 失败时请求尚未取得可用连接，仍需保留建立底层连接的实际出口。
type handshakeError struct {
	error
	info upstreamInfo
}

func (e *handshakeError) Unwrap() error { return e.error }

// 出站属于连接而非连接池；复用或并发拨号时由请求实际取用的连接提供。
type routedConn struct {
	net.Conn
	info upstreamInfo
}

type egress struct {
	useProxy bool
	upstream config.Upstream
	name     string
}

func (e egress) info() upstreamInfo {
	kind := flow.UpstreamDirect
	if e.useProxy {
		kind = flow.UpstreamProxy
	}
	return upstreamInfo{name: e.name, kind: kind}
}

func (s *connSession) transportFor(decision config.RouteDecision, host string, port int, rerouted bool) *transportEntry {
	key := transportKey{
		routeID:    decision.RouteID,
		upstreamID: decision.UpstreamID,
		fallback:   decision.FallbackDirect,
		host:       host,
		port:       port,
		scheme:     s.scheme,
		rerouted:   rerouted,
	}
	s.transportMu.Lock()
	defer s.transportMu.Unlock()
	if entry, ok := s.transports[key]; ok {
		return entry
	}
	entry := &transportEntry{
		session:  s,
		decision: decision,
		host:     host,
		port:     port,
		rerouted: rerouted,
	}
	entry.transport = s.newHTTPTransport(entry)
	s.transports[key] = entry
	return entry
}

func defaultUpstreamName(decision config.RouteDecision) string {
	if !decision.Matched {
		return flow.UpstreamDirect
	}
	if decision.UpstreamName != "" {
		return decision.UpstreamName
	}
	return decision.UpstreamID
}

func (s *connSession) newHTTPTransport(entry *transportEntry) *http.Transport {
	base, _ := http.DefaultTransport.(*http.Transport)
	var transport *http.Transport
	if base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.ForceAttemptHTTP2 = s.scheme == "https"
	transport.TLSClientConfig = &tls.Config{NextProtos: append([]string(nil), upstreamALPN...)}
	// 上游响应头与请求头共用同一上限，保证 flow 头部能被管理面完整读取。
	transport.MaxResponseHeaderBytes = int64(s.admission.Config.ProxySettings().SNIReadLimit)

	if s.scheme == "https" {
		transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, used, err := s.dialRawForTarget(ctx, entry.decision, entry.host, entry.port, entry.rerouted)
			if err != nil {
				return nil, err
			}
			verifyHost := entry.host
			if !used.useProxy && s.ipSan && !entry.rerouted {
				verifyHost = s.dest.Addr().String()
			}
			conn, err := s.upgrade(ctx, &routedConn{raw, used.info()}, verifyHost, upstreamALPN, used)
			if err != nil {
				return nil, &handshakeError{err, used.info()}
			}
			return conn, nil
		}
	} else {
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, used, err := s.dialRawForTarget(ctx, entry.decision, entry.host, entry.port, entry.rerouted)
			if err != nil {
				return nil, err
			}
			return &routedConn{conn, used.info()}, nil
		}
	}
	return transport
}

func (s *connSession) roundTrip(
	request *http.Request,
	decision config.RouteDecision,
	host string,
	port int,
	rerouted bool,
) (*http.Response, upstreamInfo, error) {
	entry := s.transportFor(decision, host, port, rerouted)
	info := upstreamInfo{name: defaultUpstreamName(decision)}
	requestTrace := requestTraceFromContext(request.Context())
	trace := &httptrace.ClientTrace{GotConn: func(got httptrace.GotConnInfo) {
		requestTrace.connectionEstablished()
		conn := got.Conn
		if secure, ok := conn.(*tls.Conn); ok {
			conn = secure.NetConn()
		}
		if routed, ok := conn.(*routedConn); ok {
			info = routed.info
		}
	}}
	if requestTrace != nil {
		trace.WroteRequest = func(wrote httptrace.WroteRequestInfo) {
			requestTrace.requestWritten(wrote.Err)
		}
	}
	response, err := entry.transport.RoundTrip(request.WithContext(httptrace.WithClientTrace(request.Context(), trace)))
	var failed *handshakeError
	if err != nil && errors.As(err, &failed) {
		info = failed.info
	}
	return response, info, err
}

func (s *connSession) closeIdleConnections() {
	s.transportMu.Lock()
	defer s.transportMu.Unlock()
	for _, entry := range s.transports {
		entry.transport.CloseIdleConnections()
	}
}

// dialRawForTarget 建立到目标端口或上游代理的明文连接；代理建连失败时才可能回退直连。
func (s *connSession) dialRawForTarget(
	ctx context.Context,
	decision config.RouteDecision,
	host string,
	port int,
	rerouted bool,
) (result net.Conn, used egress, resultErr error) {
	trace := requestTraceFromContext(ctx)
	var span *phaseSpan
	if trace != nil {
		span = trace.startConnect(host, decision.RouteID, defaultUpstreamName(decision))
		defer func() {
			if resultErr != nil {
				trace.markSetupFailed()
			}
			span.finishResult(resultErr, phaseResult{upstream: used.name, routeID: decision.RouteID})
		}()
	}
	cfg := s.admission.Config
	timeout := time.Duration(cfg.Limits().DialTimeout)
	if !decision.Matched {
		conn, err := s.dialDirect(ctx, host, port, rerouted)
		if err != nil {
			return nil, egress{name: flow.UpstreamDirect}, err
		}
		return conn, egress{name: flow.UpstreamDirect}, nil
	}
	upstreamConfig, ok := cfg.UpstreamByID(decision.UpstreamID)
	if !ok {
		return nil, egress{name: defaultUpstreamName(decision)},
			fmt.Errorf("路由引用的上游不存在: %s", decision.UpstreamID)
	}
	name := decision.UpstreamName
	if name == "" {
		name = upstreamConfig.ID
	}
	conn, err := upstream.DialTunnel(ctx, upstreamConfig, upstream.Target{Host: host, Port: port}, timeout)
	if err == nil {
		return conn, egress{useProxy: true, upstream: upstreamConfig, name: name}, nil
	}
	if !decision.FallbackDirect {
		return nil, egress{name: name}, err
	}
	direct, directErr := s.dialDirect(ctx, host, port, rerouted)
	if directErr != nil {
		return nil, egress{name: flow.UpstreamDirect},
			errors.Join(fmt.Errorf("上游代理失败: %w", err), fmt.Errorf("直连回退失败: %w", directErr))
	}
	return direct, egress{name: flow.UpstreamDirect}, nil
}

func (s *connSession) dialDirect(ctx context.Context, host string, port int, rerouted bool) (net.Conn, error) {
	timeout := time.Duration(s.admission.Config.Limits().DialTimeout)
	target := s.dest.Addr()
	if rerouted {
		resolved, err := s.resolveReroutedTarget(ctx, host, timeout)
		if err != nil {
			return nil, err
		}
		target = resolved
	} else if s.mapping != nil {
		resolved, err := resolveViaMapping(ctx, s.mapping.Server, host, s.admission.Config.FakePrefix(), timeout)
		if err != nil {
			return nil, err
		}
		target = resolved
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(target.String(), strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("直连 %s:%d 失败: %w", target, port, err)
	}
	return conn, nil
}

func (s *connSession) resolveReroutedTarget(ctx context.Context, host string, timeout time.Duration) (netip.Addr, error) {
	prefix := s.admission.Config.FakePrefix()
	if s.mapping != nil {
		resolved, err := resolveViaMapping(ctx, s.mapping.Server, host, prefix, timeout)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("解析重定向目标 %s: %w", host, err)
		}
		return resolved, nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if !addr.Is4() || addr.IsUnspecified() || prefix.Contains(addr) {
			return netip.Addr{}, fmt.Errorf("重定向目标 %s 不是可直连的 IPv4 地址", host)
		}
		return addr, nil
	}
	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip4", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("解析重定向目标 %s 失败: %w", host, err)
	}
	for _, address := range addresses {
		address = address.Unmap()
		if !address.Is4() || address.IsUnspecified() || prefix.Contains(address) {
			continue
		}
		return address, nil
	}
	return netip.Addr{}, fmt.Errorf("重定向目标 %s 没有可用的 IPv4 地址", host)
}

func (s *connSession) upgrade(
	ctx context.Context,
	raw net.Conn,
	verifyHost string,
	nextProtos []string,
	used egress,
) (result *tls.Conn, resultErr error) {
	trace := requestTraceFromContext(ctx)
	var span *phaseSpan
	if trace != nil {
		span = trace.startUpstreamTLS(verifyHost, used.name)
		defer func() {
			if resultErr != nil {
				trace.markSetupFailed()
			}
			span.finishResult(resultErr, phaseResult{upstream: used.name})
		}()
	}
	if s.admission.Upgrader == nil {
		_ = raw.Close()
		return nil, errors.New("缺少上游 TLS 校验器")
	}
	timeout := time.Duration(s.admission.Config.Limits().DialTimeout)
	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_ = raw.SetDeadline(time.Now().Add(timeout))
	fetch := func(callCtx context.Context, rawURL string) ([]byte, error) {
		return s.fetchAIA(callCtx, used, rawURL)
	}
	conn, err := s.admission.Upgrader.Handshake(handshakeCtx, raw, verifyHost, nextProtos, fetch)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if conn == nil {
		_ = raw.Close()
		return nil, errors.New("上游 TLS 校验器未返回连接")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
