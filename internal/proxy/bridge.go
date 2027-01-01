package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
)

func (s *connSession) serveRaw(p plan) {
	cfg := s.admission.Config
	decision := cfg.SelectRoute(s.deviceMAC, p.host)
	dialCtx := s.ctx
	if s.lifecycle != nil {
		dialCtx = withRequestTrace(dialCtx, &requestTrace{lifecycle: s.lifecycle})
	}
	upstreamConn, _, err := s.dialRawForTarget(dialCtx, decision, p.host, int(s.dest.Port()), false)
	if err != nil {
		s.activateLifecycle(p.host, p.source, s.connectionProtocol())
		s.server.metrics.Inc(metrics.UpstreamFailure)
		return
	}
	var clientReader io.Reader = s.client
	if len(p.buffered) > 0 {
		clientReader = io.MultiReader(bytes.NewReader(p.buffered), s.client)
	}
	tunnelBidirectional(s.ctx, 0, clientReader, s.client, upstreamConn, upstreamConn)
}

func (s *connSession) serveMITMTLS(p plan) {
	cfg := s.admission.Config
	clientTLSStart := s.now()
	clientTLSSpan := s.startLifecyclePhase(flow.PhaseScopeConnection, flow.PhaseClientTLS, "", clientTLSStart, phaseDetails{host: s.host})
	certificate, err := s.server.opts.CA.ServerCertificate(s.host)
	if err != nil {
		clientTLSSpan.finishError(err)
		return
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{*certificate},
		NextProtos:   intersectALPN([]string{"h2", "http/1.1"}, p.alpn),
	}
	clientTLS := tls.Server(newReplayConn(s.client, p.buffered), tlsConfig)
	timeout := time.Duration(cfg.Limits().DialTimeout)
	handshakeCtx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	_ = clientTLS.SetDeadline(time.Now().Add(timeout))
	if err := clientTLS.HandshakeContext(handshakeCtx); err != nil {
		clientTLSSpan.finishError(err)
		return
	}
	_ = clientTLS.SetDeadline(time.Time{})
	clientTLSSpan.finishError(nil)

	switch clientTLS.ConnectionState().NegotiatedProtocol {
	case "h2":
		s.activateLifecycle(s.host, s.source, flow.ProtocolH2)
		s.server.metrics.Inc(metrics.H2)
		s.serveHTTP2(clientTLS)
		return
	case "http/1.1":
		s.activateLifecycle(s.host, s.source, flow.ProtocolHTTP1)
		s.serveHTTP1(clientTLS)
		return
	}

	settings := cfg.ProxySettings()
	initial := readInitialHTTP(clientTLS, time.Duration(settings.SNIReadTimeout), settings.SNIReadLimit)
	if initial.err == nil && initial.method != http.MethodConnect {
		s.activateLifecycle(s.host, s.source, flow.ProtocolHTTP1)
		s.serveHTTP1(newReplayConn(clientTLS, initial.raw))
		return
	}
	s.serveTLSBridge(clientTLS, p, initial.raw)
}

func (s *connSession) serveTLSBridge(clientTLS net.Conn, p plan, sniffed []byte) {
	cfg := s.admission.Config
	decision := cfg.SelectRoute(s.deviceMAC, s.host)
	ctx := s.ctx
	if s.lifecycle != nil {
		ctx = withRequestTrace(ctx, &requestTrace{lifecycle: s.lifecycle})
	}
	raw, used, err := s.dialRawForTarget(ctx, decision, s.host, int(s.dest.Port()), false)
	if err != nil {
		s.server.metrics.Inc(metrics.UpstreamFailure)
		return
	}
	verifyHost := s.host
	if !used.useProxy && s.ipSan {
		verifyHost = s.dest.Addr().String()
	}
	origin, err := s.upgrade(ctx, raw, verifyHost, p.alpn, used)
	if err != nil {
		s.server.metrics.Inc(metrics.UpstreamFailure)
		return
	}
	var clientReader io.Reader = clientTLS
	if len(sniffed) > 0 {
		clientReader = io.MultiReader(bytes.NewReader(sniffed), clientTLS)
	}
	streamSpan := s.startLifecyclePhase(flow.PhaseScopeConnection, flow.PhaseStream, "", s.now(), phaseDetails{host: s.host})
	tunnelBidirectional(s.ctx, 0, clientReader, clientTLS, origin, origin)
	status, cause := tunnelCompletion(s.ctx)
	streamSpan.complete(status, cause, phaseResult{})
}

func intersectALPN(server []string, client []string) []string {
	if len(client) == 0 {
		return nil
	}
	result := make([]string, 0, len(server))
	for _, candidate := range server {
		for _, offered := range client {
			if strings.EqualFold(candidate, offered) {
				result = append(result, candidate)
				break
			}
		}
	}
	if len(result) == 0 {
		return nil
	}
	return result
}
