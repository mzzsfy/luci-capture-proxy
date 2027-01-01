package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/clienthello"
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
)

type action int

const (
	actionClose action = iota
	actionRaw
	actionMITMTLS
	actionMITMHTTP
)

type plan struct {
	action   action
	host     string
	source   flow.HostSource
	mapping  *Mapping
	buffered []byte
	ipSan    bool
	ech      bool
	alpn     []string
	err      error
}

type connSession struct {
	server    *Server
	ctx       context.Context
	client    net.Conn
	deviceMAC string
	admission Admission
	dest      netip.AddrPort
	protocol  string
	now       func() time.Time

	source  flow.HostSource
	host    string
	mapping *Mapping
	ipSan   bool
	scheme  string

	// AIA 取链依赖；为空时使用系统解析器、当前出口与系统根证书。
	aiaLookup func(context.Context, string) ([]net.IPAddr, error)
	aiaDial   func(context.Context, egress, netip.Addr, int) (net.Conn, error)
	aiaRoots  *x509.CertPool

	transportMu sync.Mutex
	transports  map[transportKey]*transportEntry

	lifecycle *connectionLifecycle
}

func (s *connSession) run() {
	settings := s.admission.Config.ProxySettings()
	classifyStart := s.now()
	classifySpan := s.startLifecyclePhase(flow.PhaseScopeConnection, flow.PhaseClassify, "", classifyStart, phaseDetails{})
	p := s.classify(settings)
	if p.err != nil {
		classifySpan.finishError(p.err)
	} else {
		classifySpan.finishError(nil)
	}
	s.recordMetrics(p)
	if p.mapping != nil {
		s.mapping = p.mapping
	}
	switch p.action {
	case actionRaw:
		if p.err != nil {
			s.activateLifecycle(p.host, p.source, s.connectionProtocol())
		}
		s.serveRaw(p)
	case actionMITMTLS:
		s.activateLifecycle(p.host, p.source, s.connectionProtocol())
		s.applyMITMPlan(p)
		s.serveMITMTLS(p)
	case actionMITMHTTP:
		s.activateLifecycle(p.host, p.source, flow.ProtocolHTTP1)
		s.applyMITMPlan(p)
		s.serveHTTP1(newReplayConn(s.client, p.buffered))
	}
}

func (s *connSession) connectionProtocol() flow.Protocol {
	if s.protocol == config.ProtocolHTTP {
		return flow.ProtocolHTTP1
	}
	return ""
}

func (s *connSession) applyMITMPlan(p plan) {
	s.source = p.source
	s.host = p.host
	s.mapping = p.mapping
	s.ipSan = p.ipSan
	s.scheme = "https"
	if s.protocol == config.ProtocolHTTP {
		s.scheme = "http"
	}
}

func (s *connSession) classify(settings config.Proxy) plan {
	cfg := s.admission.Config
	timeout := time.Duration(settings.SNIReadTimeout)
	limit := settings.SNIReadLimit
	fakePrefix := cfg.FakePrefix()

	if fakePrefix.IsValid() && fakePrefix.Contains(s.dest.Addr()) {
		mapping, ok := s.lookupMapping()
		if !ok {
			return plan{action: actionClose}
		}
		host := mapping.Host
		if normalized, err := domain.NormalizeHost(host); err != nil {
			return plan{action: actionClose}
		} else {
			host = normalized
			mapping.Host = normalized
		}
		mappingCopy := mapping
		policiesHit := cfg.MatchPolicy(s.deviceMAC, host)
		if !policiesHit {
			if mapping.LeaseUntil == nil || !s.now().Before(*mapping.LeaseUntil) {
				return plan{action: actionClose}
			}
			return plan{
				action:  actionRaw,
				host:    host,
				source:  flow.HostSourceFake,
				mapping: &mappingCopy,
			}
		}
		switch s.protocol {
		case config.ProtocolTLS:
			hello, raw, err := clienthello.ReadClientHello(s.client, timeout, limit)
			if err != nil {
				return plan{
					action:   actionRaw,
					host:     host,
					source:   flow.HostSourceFake,
					mapping:  &mappingCopy,
					buffered: raw,
					err:      err,
				}
			}
			if hello.ECH {
				return plan{
					action:   actionRaw,
					host:     host,
					source:   flow.HostSourceFake,
					mapping:  &mappingCopy,
					buffered: raw,
					ech:      true,
				}
			}
			return plan{
				action:   actionMITMTLS,
				host:     host,
				source:   flow.HostSourceFake,
				mapping:  &mappingCopy,
				buffered: raw,
				alpn:     hello.ALPN,
			}
		case config.ProtocolHTTP:
			initial := readInitialHTTP(s.client, timeout, limit)
			if initial.err != nil || initial.method == http.MethodConnect {
				var parseErr error
				if initial.err != nil {
					parseErr = initial.err
				}
				return plan{
					action:   actionRaw,
					host:     host,
					source:   flow.HostSourceFake,
					mapping:  &mappingCopy,
					buffered: initial.raw,
					err:      parseErr,
				}
			}
			return plan{
				action:   actionMITMHTTP,
				host:     host,
				source:   flow.HostSourceFake,
				mapping:  &mappingCopy,
				buffered: initial.raw,
			}
		default:
			return plan{action: actionClose}
		}
	}

	switch s.protocol {
	case config.ProtocolTLS:
		hello, raw, err := clienthello.ReadClientHello(s.client, timeout, limit)
		if err != nil {
			return plan{action: actionRaw, buffered: raw, err: err}
		}
		if hello.ECH {
			p := plan{action: actionRaw, buffered: raw, ech: true}
			if sni, ok := normalizeSNI(hello.ServerName); ok {
				p.host = sni
				p.source = flow.HostSourceSNI
			}
			return p
		}
		if hello.ServerName != "" {
			sni, ok := normalizeSNI(hello.ServerName)
			if !ok {
				return plan{action: actionRaw, buffered: raw, err: errors.New("TLS SNI 非法")}
			}
			if cfg.MatchPolicy(s.deviceMAC, sni) {
				return plan{
					action:   actionMITMTLS,
					host:     sni,
					source:   flow.HostSourceSNI,
					buffered: raw,
					alpn:     hello.ALPN,
				}
			}
			return plan{
				action:   actionRaw,
				host:     sni,
				source:   flow.HostSourceSNI,
				buffered: raw,
			}
		}
		device, ok := cfg.DeviceByMAC(s.deviceMAC)
		if ok && device.IPSAN && cfg.CaptureActive(s.deviceMAC) {
			return plan{
				action:   actionMITMTLS,
				host:     s.dest.Addr().String(),
				source:   flow.HostSourceIPSAN,
				buffered: raw,
				ipSan:    true,
				alpn:     hello.ALPN,
			}
		}
		return plan{action: actionRaw, buffered: raw}
	case config.ProtocolHTTP:
		initial := readInitialHTTP(s.client, timeout, limit)
		if initial.err != nil || initial.method == http.MethodConnect {
			var parseErr error
			if initial.err != nil {
				parseErr = initial.err
			}
			return plan{action: actionRaw, buffered: initial.raw, err: parseErr}
		}
		host, err := normalizeAuthority(initial.host)
		if err != nil {
			return plan{action: actionRaw, buffered: initial.raw, err: errors.New("解析请求 Host 失败")}
		}
		if cfg.MatchPolicy(s.deviceMAC, host) {
			return plan{
				action:   actionMITMHTTP,
				host:     host,
				source:   flow.HostSourceHost,
				buffered: initial.raw,
			}
		}
		return plan{
			action:   actionRaw,
			host:     host,
			source:   flow.HostSourceHost,
			buffered: initial.raw,
		}
	default:
		return plan{action: actionClose}
	}
}

func (s *connSession) lookupMapping() (Mapping, bool) {
	if s.server.opts.LookupMapping == nil {
		return Mapping{}, false
	}
	mapping, ok := s.server.opts.LookupMapping(s.deviceMAC, s.dest.Addr())
	if !ok {
		return Mapping{}, false
	}
	return mapping, true
}

func normalizeSNI(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	host, err := domain.NormalizeHost(raw)
	if err != nil {
		return "", false
	}
	return host, true
}

func normalizeAuthority(raw string) (string, error) {
	host, _, err := domain.NormalizeAuthority(raw)
	return host, err
}

type initialHTTP struct {
	host   string
	method string
	raw    []byte
	err    error
}

func readInitialHTTP(conn net.Conn, timeout time.Duration, limit int) initialHTTP {
	if timeout <= 0 || limit <= 0 {
		return initialHTTP{err: errors.New("首部读取参数非法")}
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return initialHTTP{err: err}
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	recorder := &recordingConn{Conn: conn, limit: limit}
	reader := bufio.NewReader(recorder)
	req, err := http.ReadRequest(reader)
	raw := append([]byte(nil), recorder.buffer.Bytes()...)
	if err != nil {
		return initialHTTP{raw: raw, err: initialHTTPError(err)}
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	return initialHTTP{host: host, method: req.Method, raw: raw}
}

func initialHTTPError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, net.ErrClosed):
		return net.ErrClosed
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("HTTP 首包读取不完整")
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errors.New("读取 HTTP 首包超时")
	}
	return errors.New("解析 HTTP 首包失败")
}

func (s *connSession) recordMetrics(p plan) {
	if p.action == actionClose {
		return
	}
	if p.action == actionRaw {
		s.server.metrics.Inc(metrics.Passthrough)
	} else {
		s.server.metrics.Inc(metrics.MITM)
	}
	if p.ech {
		s.server.metrics.Inc(metrics.ECH)
	}
	if p.ipSan {
		s.server.metrics.Inc(metrics.IPSAN)
	}
	switch p.source {
	case flow.HostSourceFake:
		s.server.metrics.Inc(metrics.Fake)
	case flow.HostSourceSNI:
		s.server.metrics.Inc(metrics.SNI)
	case flow.HostSourceHost:
		s.server.metrics.Inc(metrics.Host)
	case flow.HostSourceIPSAN:
		s.server.metrics.Inc(metrics.IPSAN)
	}
}

// httpBodyReader 累加正文，仅复制策略流量使用。
type httpBodyReader struct {
	reader io.Reader
	closer io.Closer
	limit  int
	mu     sync.Mutex
	sample bytes.Buffer
	total  int64
}

func (r *httpBodyReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.total += int64(n)
		if r.limit > 0 && r.sample.Len() < r.limit {
			want := r.limit - r.sample.Len()
			if n < want {
				want = n
			}
			_, _ = r.sample.Write(p[:want])
		}
	}
	return n, err
}

func newHTTPBodyReader(reader io.Reader, limit int) *httpBodyReader {
	if reader == nil {
		reader = http.NoBody
	}
	out := &httpBodyReader{reader: reader, limit: limit}
	if closer, ok := reader.(io.Closer); ok {
		out.closer = closer
	}
	return out
}

func (r *httpBodyReader) Close() error {
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

func (r *httpBodyReader) stats() (int64, []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.total, append([]byte(nil), r.sample.Bytes()...)
}

// idleTimeoutCopy 在任一方向有数据活动时刷新整体空闲计时。
type copyActivity struct {
	mu   sync.Mutex
	last time.Time
}

func (a *copyActivity) touch(now func() time.Time) {
	a.mu.Lock()
	a.last = now()
	a.mu.Unlock()
}

func (a *copyActivity) idleSince(now time.Time) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last.IsZero() {
		return 0
	}
	return now.Sub(a.last)
}
