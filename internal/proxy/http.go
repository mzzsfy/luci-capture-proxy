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
)

const httpCopyBufferSize = 32 << 10

type flowDraft struct {
	protocol       flow.Protocol
	host           string
	method         string
	path           string
	requestHeaders http.Header
	started        time.Time
	decision       config.RouteDecision
	requestBody    *httpBodyReader
	requestBytes   int64
	upstream       string
	capture        *protocolCapture
}

func (s *connSession) newFlowDraft(r *http.Request, host string, protocol flow.Protocol, decision config.RouteDecision) *flowDraft {
	path := r.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	headers := r.Header.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	headers.Del("Proxy-Authorization")
	headers.Del("Proxy-Connection")
	draft := &flowDraft{
		protocol:       protocol,
		host:           host,
		method:         r.Method,
		path:           path,
		requestHeaders: headers,
		started:        s.now(),
		decision:       decision,
	}
	draft.capture = s.newProtocolCapture()
	return draft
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
		Upstream:                 draft.upstream,
		RouteID:                  draft.decision.RouteID,
		StartedAt:                draft.started,
		CompletedAt:              completed,
		Error:                    errText,
		ProtocolContent:          protocolContent,
		ProtocolContentTruncated: protocolContentTruncated,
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
	decision := cfg.SelectRoute(s.deviceMAC, host)

	if protocol == flow.ProtocolHTTP1 && isWebSocketRequest(r) {
		s.handleWebSocket(w, r, host, policy, decision, httpConn)
		return
	}

	sampleLimit := cfg.FlowSettings().BodySampleMax
	var draft *flowDraft
	if policy {
		draft = s.newFlowDraft(r, host, protocol, decision)
	}
	out, requestBody := s.buildOutRequest(r, host, policy, sampleLimit)
	if draft != nil {
		draft.requestBody = requestBody
	}
	response, upstreamName, err := s.roundTrip(r.Context(), out, decision, host, int(s.dest.Port()))
	if draft != nil {
		draft.upstream = upstreamName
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
			s.finishFlow(draft, http.StatusBadGateway, nil, 0, nil, err.Error())
		}
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	capture := s.openResponseCapture(draft, response)
	transfer := copyHTTPResponse(w, response, policy, sampleLimit, capture)
	if transfer.err != nil {
		if draft != nil {
			s.finishFlow(draft, response.StatusCode, response.Header, transfer.bytes, transfer.sample, transfer.err.Error())
		}
		panic(http.ErrAbortHandler)
	}
	if draft != nil {
		s.finishFlow(draft, response.StatusCode, response.Header, transfer.bytes, transfer.sample, "")
	}
}

func (s *connSession) buildOutRequest(
	r *http.Request,
	host string,
	policy bool,
	sampleLimit int,
) (*http.Request, *httpBodyReader) {
	var requestBody *httpBodyReader
	var body io.ReadCloser = http.NoBody
	if r.Body != nil && r.Body != http.NoBody {
		if policy {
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
	buffer := make([]byte, httpCopyBufferSize)
	transfer := responseTransfer{}
	for {
		n, readErr := body.Read(buffer)
		if n > 0 {
			capture.Write(buffer[:n])
			if _, writeErr := w.Write(buffer[:n]); writeErr != nil {
				transfer.err = fmt.Errorf("写入客户端响应失败: %w", writeErr)
				break
			}
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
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
	if policy {
		draft = s.newFlowDraft(r, host, flow.ProtocolWebSocket, decision)
	}
	fail := func(status int, message string, cause error, upstream string) {
		s.server.metrics.Inc(metrics.UpstreamFailure)
		if draft != nil {
			draft.upstream = upstream
			errorText := ""
			if cause != nil {
				errorText = cause.Error()
			}
			s.finishFlow(draft, status, nil, 0, nil, errorText)
		}
		http.Error(w, message, status)
	}

	setupCtx, cancelSetup := context.WithTimeout(r.Context(), time.Duration(limits.DialTimeout))
	defer cancelSetup()
	raw, used, err := s.dialRawForTarget(setupCtx, decision, host, int(s.dest.Port()))
	if err != nil {
		fail(http.StatusBadGateway, "upstream unavailable", err, defaultUpstreamName(decision))
		return
	}
	upstreamName := used.name
	conn := raw
	if s.scheme == "https" {
		verifyHost := host
		if !used.useProxy && s.ipSan {
			verifyHost = s.dest.Addr().String()
		}
		conn, err = s.upgrade(setupCtx, raw, verifyHost, []string{"http/1.1"}, used)
		if err != nil {
			fail(http.StatusBadGateway, "upstream unavailable", err, upstreamName)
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
		fail(http.StatusBadGateway, "upstream unavailable", err, upstreamName)
		return
	}
	upstreamReader := bufio.NewReaderSize(conn, httpCopyBufferSize)
	response, err := http.ReadResponse(upstreamReader, out)
	if err != nil {
		fail(http.StatusBadGateway, "upstream unavailable", err, upstreamName)
		return
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		capture := s.openResponseCapture(draft, response)
		transfer := copyHTTPResponse(w, response, policy, sampleLimit, capture)
		_ = response.Body.Close()
		if draft != nil {
			draft.upstream = upstreamName
			errorText := ""
			if transfer.err != nil {
				errorText = transfer.err.Error()
			}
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
		fail(http.StatusInternalServerError, "websocket upgrade unavailable", errors.New("响应写入器不支持连接升级"), upstreamName)
		return
	}
	clientConn, clientRW, err := hijacker.Hijack()
	if err != nil {
		if draft != nil {
			draft.upstream = upstreamName
			s.finishFlow(draft, http.StatusSwitchingProtocols, response.Header, 0, nil, err.Error())
		}
		return
	}
	if err := writeRawResponseHead(clientRW.Writer, response); err != nil {
		if draft != nil {
			draft.upstream = upstreamName
			s.finishFlow(draft, http.StatusSwitchingProtocols, response.Header, 0, nil, err.Error())
		}
		_ = clientConn.Close()
		connClosed = true
		_ = conn.Close()
		return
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
	requestBytes, responseBytes := tunnelBidirectional(
		s.ctx,
		idle,
		clientSource,
		clientConn,
		upstreamSource,
		conn,
	)
	if draft != nil {
		draft.requestBytes = requestBytes
		draft.upstream = upstreamName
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
	buffer := make([]byte, httpCopyBufferSize)
	var written int64
	for {
		n, readErr := source.Read(buffer)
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
