package proxy

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"unicode/utf8"

	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

// protocolCapture 将命中策略的流量只读投喂给协议内容插件，并在 flow 结束时收集内容。
type protocolCapture struct {
	plugins      []plugin.CaptureDefinition
	maxDataBytes int
	maxRecords   int
	logger       *slog.Logger
	entries      []*captureStreamEntry
	failed       bool
	finished     bool
}

type captureStreamEntry struct {
	pluginID   string
	direction  flow.ContentDirection
	stream     plugin.CaptureStream
	maxRecords int
	logger     *slog.Logger
	failed     bool
	finished   bool
}

type captureFeed struct {
	entries []*captureStreamEntry
}

func (s *connSession) newProtocolCapture() *protocolCapture {
	if s.server.opts.Flows == nil || len(s.server.opts.ProtocolPlugins) == 0 {
		return nil
	}
	maxDataBytes := s.admission.Config.FlowSettings().BodySampleMax
	if maxDataBytes <= 0 {
		return nil
	}
	return &protocolCapture{
		plugins:      append([]plugin.CaptureDefinition(nil), s.server.opts.ProtocolPlugins...),
		maxDataBytes: maxDataBytes,
		maxRecords:   plugin.MaxCaptureRecords,
		logger:       s.server.logger,
	}
}

func (c *protocolCapture) open(direction flow.ContentDirection, meta plugin.CaptureMeta, limits plugin.CaptureLimits) *captureFeed {
	if c == nil {
		return nil
	}
	feed := &captureFeed{}
	for _, definition := range c.plugins {
		if definition.Plugin == nil {
			continue
		}
		pluginMeta := meta
		pluginMeta.RequestHeaders = cloneHeader(meta.RequestHeaders)
		pluginMeta.ResponseHeaders = cloneHeader(meta.ResponseHeaders)
		stream, panicked := openCaptureStream(definition, pluginMeta, limits, c.logger)
		if panicked {
			c.failed = true
		}
		if stream == nil {
			continue
		}
		entry := &captureStreamEntry{
			pluginID:   definition.ID,
			direction:  direction,
			stream:     stream,
			maxRecords: limits.MaxRecords,
			logger:     c.logger,
		}
		c.entries = append(c.entries, entry)
		feed.entries = append(feed.entries, entry)
	}
	if len(feed.entries) == 0 {
		return nil
	}
	return feed
}

func openCaptureStream(definition plugin.CaptureDefinition, meta plugin.CaptureMeta, limits plugin.CaptureLimits, logger *slog.Logger) (stream plugin.CaptureStream, panicked bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logCapturePanic(logger, definition.ID, "打开流", recovered)
			stream = nil
			panicked = true
		}
	}()
	return definition.Plugin.OpenStream(meta, limits), false
}

func (f *captureFeed) Write(data []byte) {
	if f == nil || len(data) == 0 {
		return
	}
	for _, entry := range f.entries {
		entry.write(data)
	}
}

func (e *captureStreamEntry) write(data []byte) {
	if e.failed || e.finished {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			e.failed = true
			logCapturePanic(e.logger, e.pluginID, "写入流", recovered)
		}
	}()
	e.stream.Write(cloneBytesForCapture(data))
}

func (e *captureStreamEntry) finish() (records []plugin.CaptureRecord) {
	if e.failed || e.finished {
		return nil
	}
	e.finished = true
	defer func() {
		if recovered := recover(); recovered != nil {
			e.failed = true
			logCapturePanic(e.logger, e.pluginID, "结束流", recovered)
			records = nil
		}
	}()
	return e.stream.Finish()
}

func logCapturePanic(logger *slog.Logger, pluginID, stage string, recovered any) {
	if logger == nil {
		return
	}
	logger.Warn("协议内容插件异常", "plugin", pluginID, "stage", stage, "panic", fmt.Sprint(recovered))
}

func (c *protocolCapture) finish() ([]flow.ProtocolContent, bool) {
	if c == nil || c.finished {
		return nil, false
	}
	c.finished = true
	var contents []flow.ProtocolContent
	truncated := c.failed
	remainingBytes := c.maxDataBytes
	metadataBudget := plugin.MaxCaptureMetadataBytes
	for _, entry := range c.entries {
		if len(contents) >= c.maxRecords {
			truncated = true
			break
		}
		entryRecords := 0
		for _, record := range entry.finish() {
			if len(contents) >= c.maxRecords {
				truncated = true
				break
			}
			content, recordTruncated := convertCaptureRecord(entry, record, remainingBytes, &metadataBudget)
			remainingBytes -= len(content.Data)
			if recordTruncated {
				truncated = true
			}
			contents = append(contents, content)
			entryRecords++
		}
		if entry.failed {
			truncated = true
		}
		if entry.maxRecords > 0 && entryRecords >= entry.maxRecords {
			// 到达该流分配额度即无法确认是否还有后续内容。
			truncated = true
		}
		if len(contents) >= c.maxRecords {
			// 插件与宿主记录上限一致；到达上限即无法确认是否还有后续内容。
			truncated = true
		}
	}
	return contents, truncated
}

func convertCaptureRecord(entry *captureStreamEntry, record plugin.CaptureRecord, remainingBytes int, metadataBudget *int) (flow.ProtocolContent, bool) {
	dataBytes := record.DataBytes
	if dataBytes < int64(len(record.Data)) {
		dataBytes = int64(len(record.Data))
	}
	data := record.Data
	kind, kindTruncated := truncateUTF8Bytes(record.Kind, plugin.MaxCaptureKindBytes)
	attributes, attributesTruncated := convertCaptureAttributes(record.Attributes, metadataBudget)
	truncated := record.Truncated || kindTruncated || attributesTruncated
	if len(data) > remainingBytes {
		data = data[:remainingBytes]
		truncated = true
	}
	if remainingBytes <= 0 && dataBytes > 0 {
		truncated = true
	}
	if int64(len(data)) < dataBytes {
		truncated = true
	}
	return flow.ProtocolContent{
		Plugin:     entry.pluginID,
		Direction:  entry.direction,
		Kind:       kind,
		Text:       record.Text,
		Attributes: attributes,
		Data:       cloneBytesForCapture(data),
		DataBytes:  dataBytes,
		Truncated:  truncated,
	}, truncated
}

func cloneBytesForCapture(data []byte) []byte {
	if data == nil {
		return nil
	}
	cloned := make([]byte, len(data))
	copy(cloned, data)
	return cloned
}

func truncateUTF8Bytes(value string, limit int) (string, bool) {
	end := 0
	for end < len(value) {
		r, width := utf8.DecodeRuneInString(value[end:])
		if r == utf8.RuneError && width == 1 {
			break
		}
		if end+width > limit {
			break
		}
		end += width
	}
	return value[:end], end < len(value)
}

func convertCaptureAttributes(values map[string]string, budget *int) (map[string]string, bool) {
	if len(values) == 0 {
		return nil, false
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	attributes := make(map[string]string, min(len(values), plugin.MaxCaptureAttributeCount))
	truncated := false
	for index, rawKey := range keys {
		if index >= plugin.MaxCaptureAttributeCount {
			truncated = true
			break
		}
		key, keyTruncated := truncateUTF8Bytes(rawKey, plugin.MaxCaptureAttributeKeyBytes)
		value, valueTruncated := truncateUTF8Bytes(values[rawKey], plugin.MaxCaptureAttributeValueBytes)
		if keyTruncated || valueTruncated {
			truncated = true
		}
		cost := len(key) + len(value)
		if cost > *budget {
			truncated = true
			continue
		}
		*budget -= cost
		attributes[key] = value
	}
	if len(attributes) == 0 {
		return nil, truncated
	}
	return attributes, truncated
}

func (s *connSession) openResponseCapture(draft *flowDraft, response *http.Response) *captureFeed {
	if draft == nil || draft.capture == nil || response == nil {
		return nil
	}
	meta := plugin.CaptureMeta{
		Kind:            plugin.CaptureStreamHTTPResponse,
		Protocol:        string(draft.protocol),
		DeviceMAC:       s.deviceMAC,
		Host:            draft.host,
		Method:          draft.method,
		Path:            draft.path,
		Status:          response.StatusCode,
		RequestHeaders:  draft.requestHeaders,
		ResponseHeaders: response.Header,
	}
	limits := plugin.CaptureLimits{
		MaxDataBytes: draft.capture.maxDataBytes,
		MaxRecords:   draft.capture.maxRecords,
	}
	return draft.capture.open(flow.ContentServerToClient, meta, limits)
}

func splitCaptureBudget(total int) (int, int) {
	return total / 2, total - total/2
}

func (s *connSession) openWebSocketCapture(draft *flowDraft, response *http.Response) (clientToServer, serverToClient *captureFeed) {
	if draft == nil || draft.capture == nil || response == nil {
		return nil, nil
	}
	clientData, serverData := splitCaptureBudget(draft.capture.maxDataBytes)
	clientRecords, serverRecords := splitCaptureBudget(draft.capture.maxRecords)
	meta := plugin.CaptureMeta{
		Protocol:        string(draft.protocol),
		DeviceMAC:       s.deviceMAC,
		Host:            draft.host,
		Method:          draft.method,
		Path:            draft.path,
		Status:          response.StatusCode,
		RequestHeaders:  draft.requestHeaders,
		ResponseHeaders: response.Header,
	}
	clientMeta := meta
	clientMeta.Kind = plugin.CaptureStreamWebSocketClientToServer
	clientToServer = draft.capture.open(
		flow.ContentClientToServer,
		clientMeta,
		plugin.CaptureLimits{MaxDataBytes: clientData, MaxRecords: clientRecords},
	)
	serverMeta := meta
	serverMeta.Kind = plugin.CaptureStreamWebSocketServerToClient
	serverToClient = draft.capture.open(
		flow.ContentServerToClient,
		serverMeta,
		plugin.CaptureLimits{MaxDataBytes: serverData, MaxRecords: serverRecords},
	)
	return clientToServer, serverToClient
}

type captureReader struct {
	source io.Reader
	feed   *captureFeed
}

func (r captureReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	if n > 0 {
		r.feed.Write(p[:n])
	}
	return n, err
}
