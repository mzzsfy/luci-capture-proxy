package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

const httpCopyBufferSize = 32 << 10

type httpCopyBuffer [httpCopyBufferSize]byte

var httpCopyBuffers = sync.Pool{New: func() any { return new(httpCopyBuffer) }}

type flowDraft struct {
	id             string
	connectionID   string
	protocol       flow.Protocol
	host           string
	method         string
	path           string
	requestHeaders http.Header
	started        time.Time
	decision       config.RouteDecision
	requestBody    *httpBodyReader
	requestBytes   int64
	upstream       upstreamInfo
	capture        *protocolCapture
	rewritten      bool
	requestRewrite *flow.RequestRewrite
	trace          *requestTrace
	requestSpan    *phaseSpan
	responseSpan   *phaseSpan
	streamSpan     *phaseSpan
}

func (s *connSession) newFlowDraft(r *http.Request, host string, protocol flow.Protocol, decision config.RouteDecision) *flowDraft {
	path := requestPath(r)
	headers := recordableRequestHeaders(r.Header)
	started := s.now()
	draft := &flowDraft{
		protocol:       protocol,
		host:           host,
		method:         r.Method,
		path:           path,
		requestHeaders: headers,
		started:        started,
		decision:       decision,
	}
	if s.lifecycle != nil {
		draft.id = s.lifecycle.nextRequestID()
		draft.connectionID = s.lifecycle.id
		s.lifecycle.noteRequestFlow()
		draft.requestSpan = s.lifecycle.startPhase(flow.PhaseScopeRequest, flow.PhaseRequest, draft.id, started, phaseDetails{
			host: host, method: r.Method, path: path,
		})
	}
	draft.capture = s.newProtocolCapture()
	return draft
}

func (s *connSession) startResponsePhase(draft *flowDraft) *phaseSpan {
	if draft == nil {
		return nil
	}
	if draft.responseSpan == nil {
		draft.responseSpan = s.startLifecyclePhase(flow.PhaseScopeResponse, flow.PhaseResponse, draft.id, s.now(), phaseDetails{
			host: draft.host, method: draft.method, path: draft.path, upstream: draft.upstream.name,
		})
	}
	return draft.responseSpan
}

func (d *flowDraft) finishRequestError(cause error) {
	if d == nil || d.requestSpan == nil {
		return
	}
	if d.trace != nil && d.trace.setupDidFail() {
		d.requestSpan.complete(flow.PhaseCancelled, errors.New("上游连接建立失败，请求未发送"), phaseResult{})
		return
	}
	d.requestSpan.finishError(cause)
}

func (d *flowDraft) finishResponse(cause error, status int, responseBytes int64) {
	if d == nil || d.responseSpan == nil {
		return
	}
	d.responseSpan.finishResult(cause, phaseResult{statusCode: status, responseBytes: responseBytes})
}

func requestPath(r *http.Request) string {
	path := r.URL.RequestURI()
	if path == "" {
		return "/"
	}
	return path
}

func recordableRequestHeaders(headers http.Header) http.Header {
	out := headers.Clone()
	if out == nil {
		out = make(http.Header)
	}
	out.Del("Proxy-Authorization")
	out.Del("Proxy-Connection")
	return out
}

func (s *connSession) finishFlow(
	draft *flowDraft,
	status int,
	responseHeaders http.Header,
	responseBytes int64,
	responseSample []byte,
	errText string,
) {
	if draft == nil || s.server.opts.Flows == nil {
		return
	}
	completed := s.now()
	requestBytes := draft.requestBytes
	requestSample := []byte(nil)
	if draft.requestBody != nil {
		requestBytes, requestSample = draft.requestBody.stats()
	}
	protocolContent, protocolContentTruncated := draft.capture.finish()
	record := flow.Flow{
		ID:                       draft.id,
		DeviceMAC:                s.deviceMAC,
		Protocol:                 draft.protocol,
		HostSource:               s.source,
		Host:                     draft.host,
		Method:                   draft.method,
		Path:                     draft.path,
		Status:                   status,
		DurationMS:               completed.Sub(draft.started).Milliseconds(),
		RequestBytes:             requestBytes,
		ResponseBytes:            responseBytes,
		RequestHeaders:           draft.requestHeaders,
		ResponseHeaders:          cloneHeader(responseHeaders),
		RequestBodySample:        requestSample,
		ResponseBodySample:       responseSample,
		Upstream:                 draft.upstream.name,
		UpstreamKind:             draft.upstream.kind,
		RouteID:                  draft.decision.RouteID,
		StartedAt:                draft.started,
		CompletedAt:              completed,
		Error:                    errText,
		ProtocolContent:          protocolContent,
		ProtocolContentTruncated: protocolContentTruncated,
		Rewritten:                draft.rewritten,
		RequestRewrite:           draft.requestRewrite,
		ConnectionID:             draft.connectionID,
		Scope:                    flow.ScopeRequest,
	}
	if record.ConnectionID == "" {
		record.Scope = ""
	}
	if record.DurationMS < 0 {
		record.DurationMS = 0
	}
	s.server.opts.Flows.Record(record)
}

func cloneHeader(source http.Header) http.Header {
	if source == nil {
		return nil
	}
	return source.Clone()
}

func (s *connSession) serveHTTP1(conn net.Conn) {
	tracked := newTrackedConn(conn)
	var handlers sync.WaitGroup
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.Add(1)
			defer handlers.Done()
			s.handleRequest(w, r, flow.ProtocolHTTP1, tracked)
		}),
		ReadHeaderTimeout: time.Duration(s.admission.Config.ProxySettings().SNIReadTimeout),
		MaxHeaderBytes:    s.admission.Config.ProxySettings().SNIReadLimit,
		ErrorLog:          log.New(io.Discard, "", 0),
		BaseContext:       func(net.Listener) context.Context { return s.ctx },
	}
	listener := &oneConnListener{conn: tracked, done: tracked.done}
	_ = server.Serve(listener)
	handlers.Wait()
	s.closeIdleConnections()
	_ = tracked.Close()
	_ = conn.Close()
}

func (s *connSession) serveHTTP2(conn net.Conn) {
	limits := s.admission.Config.Limits()
	tracked := newTrackedConn(conn)
	var handlers sync.WaitGroup
	server := &http2.Server{
		MaxConcurrentStreams: uint32(limits.MaxH2StreamsPerConn),
		IdleTimeout:          0,
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		s.handleRequest(w, r, flow.ProtocolH2, nil)
	})
	options := &http2.ServeConnOpts{
		Context:    s.ctx,
		Handler:    handler,
		BaseConfig: &http.Server{MaxHeaderBytes: s.admission.Config.ProxySettings().SNIReadLimit},
	}
	server.ServeConn(tracked, options)
	handlers.Wait()
	s.closeIdleConnections()
	_ = tracked.Close()
}

func (s *connSession) handleRequest(
	w http.ResponseWriter,
	r *http.Request,
	protocol flow.Protocol,
	httpConn *trackedConn,
) {
	if r.Method == http.MethodConnect {
		http.Error(w, "CONNECT is not supported", http.StatusMethodNotAllowed)
		return
	}
	if r.Host == "" {
		http.Error(w, "Host is required", http.StatusBadRequest)
		return
	}
	host, _, err := domain.NormalizeAuthority(r.Host)
	if err != nil {
		http.Error(w, "invalid Host", http.StatusBadRequest)
		return
	}
	cfg := s.admission.Config
	policy := cfg.MatchPolicy(s.deviceMAC, host)
	sampleLimit := cfg.FlowSettings().BodySampleMax
	if protocol == flow.ProtocolHTTP1 && isWebSocketRequest(r) {
		decision := cfg.SelectRoute(s.deviceMAC, host)
		s.handleWebSocket(w, r, host, policy, decision, httpConn)
		return
	}

	decision := cfg.SelectRoute(s.deviceMAC, host)
	var draft *flowDraft
	if policy && s.server.opts.Flows != nil {
		draft = s.newFlowDraft(r, host, protocol, decision)
	}
	req := r
	effectiveHost := host
	rewritten := false
	var rewriteRecord *flow.RequestRewrite
	if policy {
		modified, outcome, err := cfg.RequestRewrite().Apply(r, s.deviceMAC)
		if err != nil {
			if draft != nil {
				draft.finishRequestError(err)
				s.finishFlow(draft, http.StatusBadRequest, nil, 0, nil, err.Error())
			}
			http.Error(w, "request body unreadable", http.StatusBadRequest)
			return
		}
		req = modified
		if outcome.EffectiveHost != "" {
			effectiveHost = outcome.EffectiveHost
		}
		rewritten = outcome.Modified
		if s.server.opts.Flows != nil && (outcome.Modified || len(outcome.Rules) > 0) {
			rewriteRecord = newRequestRewriteRecord(r, host, outcome, sampleLimit)
		}
	}
	decision = cfg.SelectRoute(s.deviceMAC, effectiveHost)
	if draft != nil {
		draft.host = effectiveHost
		draft.method = req.Method
		draft.path = requestPath(req)
		draft.requestHeaders = recordableRequestHeaders(req.Header)
		draft.decision = decision
		draft.rewritten = rewritten
		draft.requestRewrite = rewriteRecord
	}
	out, requestBody := s.buildOutRequest(req, effectiveHost, draft != nil, sampleLimit)
	if draft != nil {
		draft.requestBody = requestBody
		draft.trace = &requestTrace{lifecycle: s.lifecycle, requestID: draft.id, request: draft.requestSpan}
		out = out.WithContext(withRequestTrace(out.Context(), draft.trace))
	}
	response, used, err := s.roundTrip(out, decision, effectiveHost, int(s.dest.Port()), effectiveHost != host)
	if draft != nil {
		draft.upstream = used
		draft.finishRequestError(err)
		if err != nil && !draft.trace.setupDidFail() && !draft.trace.requestWriteDidFail() {
			draft.requestSpan.finishError(nil)
			s.startResponsePhase(draft)
			draft.finishResponse(err, 0, 0)
		}
	}
	if err != nil {
		s.server.metrics.Inc(metrics.UpstreamFailure)
		if draft != nil {
			s.finishFlow(draft, http.StatusBadGateway, nil, 0, nil, err.Error())
		}
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusSwitchingProtocols {
		err = errors.New("源站返回未请求的 101")
		s.server.metrics.Inc(metrics.UpstreamFailure)
		if draft != nil {
			s.startResponsePhase(draft)
			draft.finishResponse(err, response.StatusCode, 0)
			s.finishFlow(draft, http.StatusBadGateway, nil, 0, nil, err.Error())
		}
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	if draft != nil {
		s.startResponsePhase(draft)
	}
	capture := s.openResponseCapture(draft, response)
	transfer := copyHTTPResponse(w, response, draft != nil, sampleLimit, capture)
	if transfer.err != nil {
		if draft != nil {
			draft.finishResponse(transfer.err, response.StatusCode, transfer.bytes)
			s.finishFlow(draft, response.StatusCode, response.Header, transfer.bytes, transfer.sample, transfer.err.Error())
		}
		panic(http.ErrAbortHandler)
	}
	if draft != nil {
		draft.finishResponse(nil, response.StatusCode, transfer.bytes)
		s.finishFlow(draft, response.StatusCode, response.Header, transfer.bytes, transfer.sample, "")
	}
}

func newRequestRewriteRecord(
	original *http.Request,
	originalHost string,
	outcome rewrite.Result,
	sampleLimit int,
) *flow.RequestRewrite {
	record := &flow.RequestRewrite{BodyModified: outcome.BodyModified}
	for _, result := range outcome.Rules {
		record.Rules = append(record.Rules, flow.RequestRewriteRule{
			ID: result.ID, Name: result.Name, Outcome: result.Outcome, Message: result.Message,
		})
	}
	if outcome.Modified {
		record.Original = &flow.OriginalRequest{
			Host:           originalHost,
			Method:         original.Method,
			Path:           requestPath(original),
			RequestHeaders: recordableRequestHeaders(original.Header),
		}
		if outcome.BodyModified {
			record.Original.RequestBodySample = truncateSample(outcome.OriginalBody, sampleLimit)
			record.Original.RequestBodyBytes = int64(len(outcome.OriginalBody))
		}
	}
	return record
}

func truncateSample(data []byte, limit int) []byte {
	if len(data) == 0 || limit <= 0 {
		return nil
	}
	if len(data) > limit {
		data = data[:limit]
	}
	return append([]byte(nil), data...)
}

func (s *connSession) buildOutRequest(
	r *http.Request,
	host string,
	measure bool,
	sampleLimit int,
) (*http.Request, *httpBodyReader) {
	var requestBody *httpBodyReader
	var body io.ReadCloser = http.NoBody
	if r.Body != nil && r.Body != http.NoBody {
		if measure {
			requestBody = newHTTPBodyReader(r.Body, sampleLimit)
			body = requestBody
		} else {
			body = r.Body
		}
	}
	out := new(http.Request)
	*out = *r
	out.URL = new(url.URL)
	*out.URL = *r.URL
	out.URL.Scheme = s.scheme
	out.URL.Host = net.JoinHostPort(host, strconv.Itoa(int(s.dest.Port())))
	out.URL.User = nil
	out.Header = r.Header.Clone()
	// 服务端请求的 trailer 值在 body 读到 EOF 后回填到原 map，不能提前克隆。
	out.Trailer = r.Trailer
	out.Body = body
	out.GetBody = nil
	out.Cancel = nil
	out.Response = nil
	out.RequestURI = ""
	out.Proto = "HTTP/1.1"
	out.ProtoMajor = 1
	out.ProtoMinor = 1
	out.Close = false
	out.TransferEncoding = nil
	if len(out.Trailer) > 0 && body != http.NoBody {
		// HTTP/1.1 只能以 chunked 发送 trailer，同时避免已知长度的 HTTP/2 请求丢失 trailer。
		out.ContentLength = -1
	}
	out.Header.Del("Host")
	out.Header.Del("Content-Length")
	teTrailers := headerValuesContainToken(out.Header["Te"], "trailers")
	removeHopByHop(out.Header)
	if teTrailers {
		out.Header.Set("Te", "trailers")
	}
	suppressDefaultUserAgent(out.Header)
	if requestBody != nil {
		return out, requestBody
	}
	return out, nil
}

func suppressDefaultUserAgent(header http.Header) {
	if _, ok := header["User-Agent"]; !ok {
		header["User-Agent"] = nil
	}
}

func isWebSocketRequest(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	return headerValuesContainToken(r.Header["Connection"], "upgrade") &&
		headerValuesContainToken(r.Header["Upgrade"], "websocket")
}

func headerValuesContainToken(values []string, token string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHop(header http.Header) {
	for _, value := range header["Connection"] {
		for _, token := range strings.Split(value, ",") {
			name := strings.TrimSpace(token)
			if name != "" {
				header.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		header.Del(name)
	}
}

type responseTransfer struct {
	bytes  int64
	sample []byte
	err    error
}

func copyHTTPResponse(
	w http.ResponseWriter,
	response *http.Response,
	measure bool,
	sampleLimit int,
	capture *captureFeed,
) responseTransfer {
	copyResponseHeaders(w.Header(), response.Header)
	if len(response.Trailer) > 0 {
		keys := make([]string, 0, len(response.Trailer))
		for key := range response.Trailer {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			w.Header().Add("Trailer", key)
		}
	}
	w.WriteHeader(response.StatusCode)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	var body io.Reader = response.Body
	var counter *httpBodyReader
	if measure {
		counter = newHTTPBodyReader(response.Body, sampleLimit)
		body = counter
	}
	buffer := httpCopyBuffers.Get().(*httpCopyBuffer)
	defer httpCopyBuffers.Put(buffer)
	transfer := responseTransfer{}
	for {
		n, readErr := body.Read(buffer[:])
		if n > 0 {
			if _, writeErr := w.Write(buffer[:n]); writeErr != nil {
				transfer.err = fmt.Errorf("写入客户端响应失败: %w", writeErr)
				break
			}
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			capture.Write(buffer[:n])
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			transfer.err = fmt.Errorf("读取源站响应失败: %w", readErr)
			break
		}
	}
	if counter != nil {
		transfer.bytes, transfer.sample = counter.stats()
	}
	if transfer.err == nil {
		for key, values := range response.Trailer {
			w.Header()[http.TrailerPrefix+key] = append([]string(nil), values...)
		}
	}
	return transfer
}

func copyResponseHeaders(destination http.Header, source http.Header) {
	headers := source.Clone()
	removeHopByHop(headers)
	for key, values := range headers {
		for _, value := range values {
			destination.Add(key, value)
		}
	}
}

func (s *connSession) handleWebSocket(
	w http.ResponseWriter,
	r *http.Request,
	host string,
	policy bool,
	decision config.RouteDecision,
	httpConn *trackedConn,
) {
	s.server.metrics.Inc(metrics.WebSocket)
	cfg := s.admission.Config
	limits := cfg.Limits()
	sampleLimit := cfg.FlowSettings().BodySampleMax
	var draft *flowDraft
	if policy && s.server.opts.Flows != nil {
		draft = s.newFlowDraft(r, host, flow.ProtocolWebSocket, decision)
	}
	fail := func(status int, message string, cause error) {
		s.server.metrics.Inc(metrics.UpstreamFailure)
		if draft != nil {
			errorText := ""
			if cause != nil {
				errorText = cause.Error()
			}
			draft.finishRequestError(cause)
			draft.finishResponse(cause, 0, 0)
			s.finishFlow(draft, status, nil, 0, nil, errorText)
		}
		http.Error(w, message, status)
	}

	setupCtx, cancelSetup := context.WithTimeout(r.Context(), time.Duration(limits.DialTimeout))
	defer cancelSetup()
	if draft != nil && s.lifecycle != nil {
		draft.trace = &requestTrace{lifecycle: s.lifecycle, requestID: draft.id, request: draft.requestSpan}
		setupCtx = withRequestTrace(setupCtx, draft.trace)
	}
	raw, used, err := s.dialRawForTarget(setupCtx, decision, host, int(s.dest.Port()), false)
	if err != nil {
		if draft != nil {
			draft.upstream.name = defaultUpstreamName(decision)
		}
		fail(http.StatusBadGateway, "upstream unavailable", err)
		return
	}
	if draft != nil {
		draft.upstream = used.info()
	}
	conn := raw
	if s.scheme == "https" {
		verifyHost := host
		if !used.useProxy && s.ipSan {
			verifyHost = s.dest.Addr().String()
		}
		conn, err = s.upgrade(setupCtx, raw, verifyHost, []string{"http/1.1"}, used)
		if err != nil {
			fail(http.StatusBadGateway, "upstream unavailable", err)
			return
		}
	}
	connClosed := false
	defer func() {
		if !connClosed {
			_ = conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(limits.DialTimeout)))
	out := buildWebSocketRequest(r)
	if err := out.Write(conn); err != nil {
		if draft != nil {
			draft.requestSpan.finishError(err)
		}
		fail(http.StatusBadGateway, "upstream unavailable", err)
		return
	}
	if draft != nil {
		draft.requestSpan.finishError(nil)
		s.startResponsePhase(draft)
	}
	upstreamReader := bufio.NewReaderSize(conn, httpCopyBufferSize)
	response, err := http.ReadResponse(upstreamReader, out)
	if err != nil {
		fail(http.StatusBadGateway, "upstream unavailable", err)
		return
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		capture := s.openResponseCapture(draft, response)
		transfer := copyHTTPResponse(w, response, draft != nil, sampleLimit, capture)
		_ = response.Body.Close()
		if draft != nil {
			errorText := ""
			if transfer.err != nil {
				errorText = transfer.err.Error()
			}
			draft.finishResponse(transfer.err, response.StatusCode, transfer.bytes)
			s.finishFlow(draft, response.StatusCode, response.Header, transfer.bytes, transfer.sample, errorText)
		}
		if transfer.err != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}

	_ = conn.SetDeadline(time.Time{})
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		fail(http.StatusInternalServerError, "websocket upgrade unavailable", errors.New("响应写入器不支持连接升级"))
		return
	}
	clientConn, clientRW, err := hijacker.Hijack()
	if err != nil {
		if draft != nil {
			draft.finishResponse(err, http.StatusSwitchingProtocols, 0)
			s.finishFlow(draft, http.StatusSwitchingProtocols, response.Header, 0, nil, err.Error())
		}
		return
	}
	if err := writeRawResponseHead(clientRW.Writer, response); err != nil {
		if draft != nil {
			draft.finishResponse(err, http.StatusSwitchingProtocols, 0)
			s.finishFlow(draft, http.StatusSwitchingProtocols, response.Header, 0, nil, err.Error())
		}
		_ = clientConn.Close()
		connClosed = true
		_ = conn.Close()
		return
	}
	if draft != nil {
		draft.finishResponse(nil, http.StatusSwitchingProtocols, 0)
		s.activateLifecycle(s.host, s.source, flow.ProtocolWebSocket)
	}
	idle := time.Duration(limits.WebSocketIdleTimeout)
	clientCapture, serverCapture := s.openWebSocketCapture(draft, response)
	var clientSource io.Reader = clientRW.Reader
	if clientCapture != nil {
		clientSource = captureReader{source: clientSource, feed: clientCapture}
	}
	var upstreamSource io.Reader = upstreamReader
	if serverCapture != nil {
		upstreamSource = captureReader{source: upstreamSource, feed: serverCapture}
	}
	if draft != nil {
		draft.streamSpan = s.startLifecyclePhase(flow.PhaseScopeResponse, flow.PhaseStream, draft.id, s.now(), phaseDetails{
			host: draft.host, method: draft.method, path: draft.path, upstream: draft.upstream.name,
		})
	}
	requestBytes, responseBytes := tunnelBidirectional(
		s.ctx,
		idle,
		clientSource,
		clientConn,
		upstreamSource,
		conn,
	)
	if draft != nil {
		status, cause := tunnelCompletion(s.ctx)
		draft.streamSpan.complete(status, cause, phaseResult{requestBytes: requestBytes, responseBytes: responseBytes})
		draft.requestBytes = requestBytes
		s.finishFlow(draft, response.StatusCode, response.Header, responseBytes, nil, "")
	}
	connClosed = true
	_ = clientConn.Close()
	_ = conn.Close()
	if httpConn != nil {
		_ = httpConn.Close()
	}
}

func buildWebSocketRequest(r *http.Request) *http.Request {
	out := new(http.Request)
	*out = *r
	out.URL = new(url.URL)
	*out.URL = *r.URL
	out.URL.Scheme = ""
	out.URL.Host = ""
	out.URL.User = nil
	out.Header = r.Header.Clone()
	out.Header.Del("Host")
	out.Header.Del("Content-Length")
	removeHopByHop(out.Header)
	out.Header.Set("Connection", "Upgrade")
	out.Header.Set("Upgrade", "websocket")
	suppressDefaultUserAgent(out.Header)
	out.RequestURI = ""
	out.Proto = "HTTP/1.1"
	out.ProtoMajor = 1
	out.ProtoMinor = 1
	out.Close = false
	out.TransferEncoding = nil
	out.ContentLength = 0
	out.Body = nil
	out.GetBody = nil
	out.Cancel = nil
	out.Response = nil
	out.Trailer = nil
	return out
}

func writeRawResponseHead(writer *bufio.Writer, response *http.Response) error {
	status := response.Status
	if status == "" {
		status = fmt.Sprintf("%d %s", response.StatusCode, http.StatusText(response.StatusCode))
	}
	if _, err := fmt.Fprintf(writer, "HTTP/1.1 %s\r\n", status); err != nil {
		return err
	}
	if err := response.Header.Write(writer); err != nil {
		return err
	}
	if _, err := writer.WriteString("\r\n"); err != nil {
		return err
	}
	return writer.Flush()
}

type wsCopyResult struct {
	clientToUpstream bool
	bytes            int64
}

func tunnelBidirectional(
	ctx context.Context,
	idle time.Duration,
	clientReader io.Reader,
	clientConn net.Conn,
	upstreamReader io.Reader,
	upstreamConn net.Conn,
) (requestBytes, responseBytes int64) {
	lastActivity := &atomic.Int64{}
	lastActivity.Store(time.Now().UnixNano())
	results := make(chan wsCopyResult, 2)
	go copyWebSocketDirection(upstreamConn, clientReader, lastActivity, true, results)
	go copyWebSocketDirection(clientConn, upstreamReader, lastActivity, false, results)

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = clientConn.Close()
			_ = upstreamConn.Close()
		})
	}

	var ticker *time.Ticker
	var tickerChannel <-chan time.Time
	if idle > 0 {
		ticker = time.NewTicker(webSocketIdleCheckInterval(idle))
		defer ticker.Stop()
		tickerChannel = ticker.C
	}
	ctxDone := ctx.Done()
	pending := 2
	for pending > 0 {
		select {
		case result := <-results:
			pending--
			if result.clientToUpstream {
				requestBytes = result.bytes
			} else {
				responseBytes = result.bytes
			}
			if pending == 1 {
				closeBoth()
			}
		case <-ctxDone:
			ctxDone = nil
			closeBoth()
		case now := <-tickerChannel:
			idleFor := now.Sub(time.Unix(0, lastActivity.Load()))
			if idleFor >= idle {
				closeBoth()
			}
		}
	}
	closeBoth()
	return requestBytes, responseBytes
}

func webSocketIdleCheckInterval(idle time.Duration) time.Duration {
	interval := idle / 4
	if interval > time.Second {
		interval = time.Second
	}
	if interval <= 0 {
		interval = time.Millisecond
	}
	return interval
}

func copyWebSocketDirection(
	destination net.Conn,
	source io.Reader,
	lastActivity *atomic.Int64,
	clientToUpstream bool,
	results chan<- wsCopyResult,
) {
	buffer := httpCopyBuffers.Get().(*httpCopyBuffer)
	defer httpCopyBuffers.Put(buffer)
	var written int64
	for {
		n, readErr := source.Read(buffer[:])
		if n > 0 {
			count, writeErr := destination.Write(buffer[:n])
			written += int64(count)
			if count > 0 {
				lastActivity.Store(time.Now().UnixNano())
			}
			if writeErr != nil {
				break
			}
			if count != n {
				break
			}
		}
		if readErr != nil {
			break
		}
	}
	results <- wsCopyResult{clientToUpstream: clientToUpstream, bytes: written}
}
