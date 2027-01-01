package flow

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"go.etcd.io/bbolt"
)

const (
	flowsBucket                 = "flows"
	connectionsBucket           = "connections"
	phasesBucket                = "phases"
	keyTimeBytes                = 8
	defaultPruneInterval        = time.Minute
	writeBatchLimit             = 64
	openTimeout                 = time.Second
	databaseFileMode            = 0o600
	databaseDirMode             = 0o700
	tempDatabasePattern         = "luci-capture-proxy-flows-*.db"
	generatedIDPrefix           = "f"
	generatedConnectionIDPrefix = "c"
	generatedPhaseIDPrefix      = "p"
	phaseKeySequenceBytes       = 8
)

var (
	// ErrClosed 表示 Store 已关闭。
	ErrClosed = errors.New("flows: store 已关闭")
	// ErrInvalidRetention 表示保留期非正。
	ErrInvalidRetention = errors.New("flows: 保留期必须为正")
	// ErrInvalidQueueSize 表示队列容量非正。
	ErrInvalidQueueSize = errors.New("flows: 队列容量必须为正")
)

var errInvalidPruneInterval = errors.New("flows: 清理周期必须为正")

type writeKind uint8

const (
	writeFlow writeKind = iota
	writeConnection
	writePhase
)

type writeRequest struct {
	kind       writeKind
	record     Flow
	connection Connection
	phase      Phase
	clear      chan error
}

// Store 用 bbolt 持久化 flow，并经有界队列异步批量写入。
type Store struct {
	db         *bbolt.DB
	tempPath   string
	retention  atomic.Int64
	now        func() time.Time
	queue      chan writeRequest
	workers    sync.WaitGroup
	idSequence atomic.Uint64

	mu     sync.RWMutex
	closed bool

	closeOnce sync.Once
	closeErr  error

	errMu   sync.RWMutex
	lastErr error
}

// Open 打开或创建 flow 存储；path 为空时使用随 Close 删除的临时数据库。
func Open(path string, retention time.Duration, queueSize int, now func() time.Time) (*Store, error) {
	return open(path, retention, queueSize, now, defaultPruneInterval)
}

func open(path string, retention time.Duration, queueSize int, now func() time.Time, pruneInterval time.Duration) (*Store, error) {
	if retention <= 0 {
		return nil, ErrInvalidRetention
	}
	if queueSize <= 0 {
		return nil, ErrInvalidQueueSize
	}
	if pruneInterval <= 0 {
		return nil, errInvalidPruneInterval
	}
	if now == nil {
		now = time.Now
	}

	tempPath := ""
	if path == "" {
		file, err := os.CreateTemp("", tempDatabasePattern)
		if err != nil {
			return nil, fmt.Errorf("创建临时 flows 数据库: %w", err)
		}
		tempPath = file.Name()
		if err := file.Close(); err != nil {
			return nil, errors.Join(fmt.Errorf("关闭临时 flows 数据库文件: %w", err), removeTemp(tempPath))
		}
		path = tempPath
	} else if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, databaseDirMode); err != nil {
			return nil, fmt.Errorf("创建 flows 数据库目录: %w", err)
		}
	}

	db, err := bbolt.Open(path, databaseFileMode, &bbolt.Options{Timeout: openTimeout})
	if err != nil {
		return nil, errors.Join(fmt.Errorf("打开 flows 数据库: %w", err), removeTemp(tempPath))
	}

	store := &Store{
		db:       db,
		tempPath: tempPath,
		now:      now,
		queue:    make(chan writeRequest, queueSize),
	}
	store.retention.Store(int64(retention))
	if err := db.Update(func(tx *bbolt.Tx) error {
		for _, name := range []string{flowsBucket, connectionsBucket, phasesBucket} {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		return pruneTx(tx, now().Add(-retention))
	}); err != nil {
		return nil, errors.Join(fmt.Errorf("初始化 flows 数据库: %w", err), db.Close(), removeTemp(tempPath))
	}

	store.workers.Add(1)
	go store.run(pruneInterval)
	return store, nil
}

// Record 尝试把 flow 放入异步写入队列；队列满或 Store 已关闭时返回 false。
func (s *Store) Record(flow Flow) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return false
	}
	prepared := s.prepare(flow)
	select {
	case s.queue <- writeRequest{kind: writeFlow, record: prepared}:
		return true
	default:
		return false
	}
}

// RecordConnection 尝试把连接元数据放入异步写入队列；相同连接重复记录表示更新元数据。
func (s *Store) RecordConnection(connection Connection) bool {
	if connection.ID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return false
	}
	connection = s.prepareConnection(connection)
	select {
	case s.queue <- writeRequest{kind: writeConnection, connection: connection}:
		return true
	default:
		return false
	}
}

// RecordPhase 尝试把单个阶段追加到异步写入队列；阶段必须关联连接。
func (s *Store) RecordPhase(phase Phase) bool {
	if phase.ConnectionID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return false
	}
	phase = s.preparePhase(phase)
	select {
	case s.queue <- writeRequest{kind: writePhase, phase: phase}:
		return true
	default:
		return false
	}
}

func (s *Store) prepare(flow Flow) Flow {
	now := s.now()
	if flow.CompletedAt.IsZero() {
		flow.CompletedAt = now
	}
	if flow.StartedAt.IsZero() {
		flow.StartedAt = flow.CompletedAt
	}
	if flow.ID == "" {
		flow.ID = fmt.Sprintf("%s-%x-%d", generatedIDPrefix, now.UnixNano(), s.idSequence.Add(1))
	}
	flow.RequestHeaders = cloneHeader(flow.RequestHeaders)
	flow.ResponseHeaders = cloneHeader(flow.ResponseHeaders)
	flow.RequestBodySample = cloneBytes(flow.RequestBodySample)
	flow.ResponseBodySample = cloneBytes(flow.ResponseBodySample)
	flow.ProtocolContent = cloneProtocolContent(flow.ProtocolContent)
	flow.RequestRewrite = cloneRequestRewrite(flow.RequestRewrite)
	flow.Error = truncateUTF8(flow.Error, MaxErrorBytes)
	flow.Connection = nil
	return flow
}

func (s *Store) prepareConnection(connection Connection) Connection {
	now := s.now()
	if connection.ID == "" {
		connection.ID = fmt.Sprintf("%s-%x-%d", generatedConnectionIDPrefix, now.UnixNano(), s.idSequence.Add(1))
	}
	if connection.StartedAt.IsZero() {
		connection.StartedAt = now
	}
	connection.Host = truncateUTF8(connection.Host, summaryMaxHostBytes)
	connection.Error = truncateUTF8(connection.Error, MaxErrorBytes)
	connection.Phases = nil
	connection.Requests = nil
	connection.PhaseCount = 0
	connection.RequestCount = 0
	connection.PhasesTruncated = false
	connection.RequestsTruncated = false
	if !connection.CompletedAt.IsZero() {
		connection.DurationMS = connection.CompletedAt.Sub(connection.StartedAt).Milliseconds()
		if connection.DurationMS < 0 {
			connection.DurationMS = 0
		}
	}
	return connection
}

func (s *Store) preparePhase(phase Phase) Phase {
	now := s.now()
	if phase.ID == "" {
		phase.ID = fmt.Sprintf("%s-%x-%d", generatedPhaseIDPrefix, now.UnixNano(), s.idSequence.Add(1))
	}
	if phase.CompletedAt.IsZero() {
		phase.CompletedAt = now
	}
	if phase.StartedAt.IsZero() {
		phase.StartedAt = phase.CompletedAt
	}
	phase.DurationMS = phase.CompletedAt.Sub(phase.StartedAt).Milliseconds()
	if phase.DurationMS < 0 {
		phase.DurationMS = 0
	}
	phase.Host = truncateUTF8(phase.Host, summaryMaxHostBytes)
	phase.Method = truncateUTF8(phase.Method, summaryMaxMethodBytes)
	phase.Path = truncateUTF8(phase.Path, summaryMaxPathBytes)
	phase.Upstream = truncateUTF8(phase.Upstream, summaryMaxUpstreamBytes)
	phase.Error = truncateUTF8(phase.Error, MaxErrorBytes)
	return phase
}

func cloneRequestRewrite(value *RequestRewrite) *RequestRewrite {
	if value == nil {
		return nil
	}
	out := &RequestRewrite{
		Rules:        make([]RequestRewriteRule, len(value.Rules)),
		BodyModified: value.BodyModified,
	}
	copy(out.Rules, value.Rules)
	for i := range out.Rules {
		out.Rules[i].Message = truncateUTF8(out.Rules[i].Message, MaxErrorBytes)
	}
	if value.Original != nil {
		original := *value.Original
		original.RequestHeaders = cloneHeader(value.Original.RequestHeaders)
		original.RequestBodySample = cloneBytes(value.Original.RequestBodySample)
		out.Original = &original
	}
	return out
}

func truncateUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

func cloneHeader(header http.Header) http.Header {
	if header == nil {
		return nil
	}
	cloned := make(http.Header, len(header))
	for key, values := range header {
		cloned[key] = append([]string(nil), values...)
	}
	return cloned
}

func cloneBytes(data []byte) []byte {
	if data == nil {
		return nil
	}
	cloned := make([]byte, len(data))
	copy(cloned, data)
	return cloned
}

func cloneProtocolContent(items []ProtocolContent) []ProtocolContent {
	if items == nil {
		return nil
	}
	cloned := make([]ProtocolContent, len(items))
	for index, item := range items {
		cloned[index] = item
		cloned[index].Data = cloneBytes(item.Data)
		cloned[index].Attributes = cloneStringMap(item.Attributes)
	}
	return cloned
}

func cloneStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	cloned := make(map[string]string, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}

// List 按 StartedAt 最新优先返回满足条件的 flow；非正 Limit 表示不限制数量。
func (s *Store) List(query Query) ([]Flow, error) {
	return listFlowViews(s, query, func(filter *queryFilter, f *Flow) bool {
		return filter.matches(&Summary{
			DeviceMAC: f.DeviceMAC, Host: f.Host, Upstream: f.Upstream,
			Method: f.Method, Protocol: f.Protocol, Status: f.Status, Error: f.Error, Path: f.Path,
			ConnectionID: f.ConnectionID, Scope: f.Scope,
		})
	})
}

// ListSummaries 与 List 的过滤、分页与排序语义一致，但只返回列表轻量视图。
func (s *Store) ListSummaries(query Query) ([]Summary, error) {
	items, err := listFlowViews(s, query, (*queryFilter).matches)
	for i := range items {
		truncateSummary(&items[i])
	}
	return items, err
}

func truncateSummary(summary *Summary) {
	summary.Host = truncateUTF8(summary.Host, summaryMaxHostBytes)
	summary.Method = truncateUTF8(summary.Method, summaryMaxMethodBytes)
	summary.Path = truncateUTF8(summary.Path, summaryMaxPathBytes)
	summary.Upstream = truncateUTF8(summary.Upstream, summaryMaxUpstreamBytes)
	summary.Error = truncateUTF8(summary.Error, summaryMaxErrorBytes)
}

func listFlowViews[T any](s *Store, query Query, match func(*queryFilter, *T) bool) ([]T, error) {
	items := make([]T, 0)
	skipped := 0
	err := scanFlowViews(context.Background(), s, query, match, func(item *T) bool {
		if skipped < query.Offset {
			skipped++
			return true
		}
		items = append(items, *item)
		return query.Limit <= 0 || len(items) < query.Limit
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

// scanFlowViews 在同一快照中按时间倒序遍历原始匹配项，visit 返回 false 时停止。
func scanFlowViews[T any](ctx context.Context, s *Store, query Query, match func(*queryFilter, *T) bool, visit func(*T) bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	filter, err := query.filter()
	if err != nil {
		return err
	}
	return s.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(flowsBucket))
		if bucket == nil {
			return nil
		}
		cursor := bucket.Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			startedAt, ok := startedAtFromKey(key)
			if !ok {
				continue
			}
			if !query.Until.IsZero() && !startedAt.Before(query.Until) {
				continue
			}
			if !query.Since.IsZero() && startedAt.Before(query.Since) {
				break
			}
			var item T
			if err := json.Unmarshal(value, &item); err != nil {
				return fmt.Errorf("解析 flow: %w", err)
			}
			if match(&filter, &item) && !visit(&item) {
				break
			}
		}
		return ctx.Err()
	})
}

// Get 按 Flow ID 返回完整记录；不存在时 ok 为 false。
func (s *Store) Get(id string) (Flow, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return Flow{}, false, ErrClosed
	}
	var found Flow
	ok := false
	err := s.db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(flowsBucket))
		if bucket == nil {
			return nil
		}
		cursor := bucket.Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			if _, ok := startedAtFromKey(key); !ok {
				continue
			}
			var flow Flow
			if err := json.Unmarshal(value, &flow); err != nil {
				return fmt.Errorf("解析 flow: %w", err)
			}
			if flow.ID == id {
				found = flow
				ok = true
				if flow.ConnectionID == "" {
					return nil
				}
				connection, exists, err := loadConnectionTx(tx, flow.ConnectionID)
				if err != nil {
					return err
				}
				if !exists {
					phases := connection.Phases
					requests := connection.Requests
					phaseCount, requestCount := connection.PhaseCount, connection.RequestCount
					phasesTruncated, requestsTruncated := connection.PhasesTruncated, connection.RequestsTruncated
					connection = connectionFromFlow(flow)
					connection.Phases = phases
					connection.Requests = requests
					connection.PhaseCount = phaseCount
					connection.RequestCount = requestCount
					connection.PhasesTruncated = phasesTruncated
					connection.RequestsTruncated = requestsTruncated
					trimConnectionDetail(&connection)
				}
				found.Connection = &connection
				return nil
			}
		}
		return nil
	})
	if err != nil {
		return Flow{}, false, err
	}
	return found, ok, nil
}

func loadConnectionTx(tx *bbolt.Tx, id string) (Connection, bool, error) {
	if id == "" {
		return Connection{}, false, nil
	}
	connection := Connection{ID: id}
	exists := false
	if bucket := tx.Bucket([]byte(connectionsBucket)); bucket != nil {
		if value := bucket.Get([]byte(id)); value != nil {
			if err := json.Unmarshal(value, &connection); err != nil {
				return Connection{}, false, fmt.Errorf("解析 connection: %w", err)
			}
			exists = true
		}
	}
	if bucket := tx.Bucket([]byte(phasesBucket)); bucket != nil {
		prefix := []byte(id + "\x00")
		cursor := bucket.Cursor()
		for key, value := cursor.Seek(prefix); key != nil && strings.HasPrefix(string(key), string(prefix)); key, value = cursor.Next() {
			var phase Phase
			if err := json.Unmarshal(value, &phase); err != nil {
				return Connection{}, false, fmt.Errorf("解析 phase: %w", err)
			}
			connection.Phases = append(connection.Phases, phase)
		}
		sortPhases(connection.Phases)
		connection.PhaseCount = len(connection.Phases)
		if len(connection.Phases) > connectionDetailPhaseLimit {
			connection.Phases = connection.Phases[len(connection.Phases)-connectionDetailPhaseLimit:]
			connection.PhasesTruncated = true
		}
	}
	if bucket := tx.Bucket([]byte(flowsBucket)); bucket != nil {
		cursor := bucket.Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			if _, ok := startedAtFromKey(key); !ok {
				continue
			}
			var flow Flow
			if err := json.Unmarshal(value, &flow); err != nil {
				return Connection{}, false, fmt.Errorf("解析 flow: %w", err)
			}
			if flow.ConnectionID != id || flow.Scope == ScopeConnection {
				continue
			}
			connection.Requests = append(connection.Requests, summaryFromFlow(flow))
		}
		sort.Slice(connection.Requests, func(i, j int) bool {
			if connection.Requests[i].StartedAt.Equal(connection.Requests[j].StartedAt) {
				return connection.Requests[i].ID < connection.Requests[j].ID
			}
			return connection.Requests[i].StartedAt.Before(connection.Requests[j].StartedAt)
		})
		connection.RequestCount = len(connection.Requests)
		if len(connection.Requests) > connectionDetailRequestLimit {
			connection.Requests = connection.Requests[len(connection.Requests)-connectionDetailRequestLimit:]
			connection.RequestsTruncated = true
		}
	}
	trimConnectionDetail(&connection)
	return connection, exists, nil
}

func trimConnectionDetail(connection *Connection) {
	for len(connection.Phases) > 0 || len(connection.Requests) > 0 {
		raw, err := json.Marshal(connection)
		if err == nil && len(raw) <= connectionDetailMaxBytes {
			return
		}
		dropPhase := false
		switch {
		case len(connection.Phases) == 0:
		case len(connection.Requests) == 0:
			dropPhase = true
		default:
			phaseIndex := oldestPhaseIndex(connection.Phases)
			dropPhase = !connection.Requests[0].StartedAt.Before(connection.Phases[phaseIndex].StartedAt)
		}
		if dropPhase {
			phaseIndex := oldestPhaseIndex(connection.Phases)
			connection.Phases = append(connection.Phases[:phaseIndex], connection.Phases[phaseIndex+1:]...)
			connection.PhasesTruncated = true
		} else {
			connection.Requests = connection.Requests[1:]
			connection.RequestsTruncated = true
		}
	}
}

func oldestPhaseIndex(phases []Phase) int {
	index := 0
	for i := 1; i < len(phases); i++ {
		if phases[i].StartedAt.Before(phases[index].StartedAt) {
			index = i
		}
	}
	return index
}

func connectionFromFlow(flow Flow) Connection {
	return Connection{
		ID:          flow.ConnectionID,
		DeviceMAC:   flow.DeviceMAC,
		Protocol:    flow.Protocol,
		HostSource:  flow.HostSource,
		Host:        flow.Host,
		StartedAt:   flow.StartedAt,
		CompletedAt: flow.CompletedAt,
		DurationMS:  flow.DurationMS,
		Error:       flow.Error,
	}
}

func sortPhases(phases []Phase) {
	sort.SliceStable(phases, func(i, j int) bool {
		if phases[i].Sequence != phases[j].Sequence {
			return phases[i].Sequence < phases[j].Sequence
		}
		if !phases[i].StartedAt.Equal(phases[j].StartedAt) {
			return phases[i].StartedAt.Before(phases[j].StartedAt)
		}
		return phases[i].ID < phases[j].ID
	})
}

func summaryFromFlow(flow Flow) Summary {
	summary := Summary{
		ID:            flow.ID,
		DeviceMAC:     flow.DeviceMAC,
		Protocol:      flow.Protocol,
		HostSource:    flow.HostSource,
		Host:          flow.Host,
		Method:        flow.Method,
		Path:          flow.Path,
		Status:        flow.Status,
		DurationMS:    flow.DurationMS,
		RequestBytes:  flow.RequestBytes,
		ResponseBytes: flow.ResponseBytes,
		Upstream:      flow.Upstream,
		UpstreamKind:  flow.UpstreamKind,
		StartedAt:     flow.StartedAt,
		CompletedAt:   flow.CompletedAt,
		Error:         flow.Error,
		Rewritten:     flow.Rewritten,
		ConnectionID:  flow.ConnectionID,
		Scope:         flow.Scope,
	}
	truncateSummary(&summary)
	return summary
}

type queryFilter struct {
	Query
	matchStatus func(int, string) bool
}

// ValidateFilters 检查协议与状态过滤条件，不依赖存储是否就绪。
func (q Query) ValidateFilters() error {
	_, err := q.filter()
	return err
}

func (q Query) filter() (queryFilter, error) {
	q.Method = strings.TrimSpace(q.Method)
	q.Protocol = Protocol(strings.ToLower(strings.TrimSpace(string(q.Protocol))))
	switch q.Protocol {
	case "", ProtocolHTTP1, ProtocolH2, ProtocolWebSocket:
	default:
		return queryFilter{}, errors.New("protocol 过滤条件非法")
	}
	q.Keyword = strings.ToLower(strings.TrimSpace(q.Keyword))
	matchStatus, err := statusFilter(strings.ToLower(strings.TrimSpace(q.Status)))
	return queryFilter{Query: q, matchStatus: matchStatus}, err
}

const (
	statusClassSize = 100
	maxHTTPStatus   = 599
)

func failed(code int, message string) bool {
	return message != "" || (code >= http.StatusBadRequest && code <= maxHTTPStatus)
}

func statusFilter(status string) (func(int, string) bool, error) {
	switch status {
	case "":
		return nil, nil
	case "error":
		return func(_ int, message string) bool { return message != "" }, nil
	case "failed":
		return failed, nil
	}
	if len(status) == 3 && status[0] >= '1' && status[0] <= '5' {
		if status[1:] == "xx" {
			class := int(status[0] - '0')
			return func(code int, _ string) bool { return code/statusClassSize == class }, nil
		}
		if exact, err := strconv.Atoi(status); err == nil {
			return func(code int, _ string) bool { return code == exact }, nil
		}
	}
	return nil, errors.New("status 过滤条件非法")
}

func (q *queryFilter) matches(f *Summary) bool {
	if q.DeviceMAC != "" && !strings.EqualFold(f.DeviceMAC, q.DeviceMAC) {
		return false
	}
	if q.Host != "" && !strings.EqualFold(f.Host, q.Host) {
		return false
	}
	if q.Upstream != "" && f.Upstream != q.Upstream {
		return false
	}
	if q.Method != "" && !strings.EqualFold(f.Method, q.Method) {
		return false
	}
	if q.Protocol != "" && f.Protocol != q.Protocol {
		return false
	}
	if q.matchStatus != nil && !q.matchStatus(f.Status, f.Error) {
		return false
	}
	return q.Keyword == "" || strings.Contains(strings.ToLower(f.Host), q.Keyword) ||
		strings.Contains(strings.ToLower(f.Path), q.Keyword)
}

// Clear 与写入按入队顺序执行，已取出的旧批次也不能在清空后写回。
func (s *Store) Clear() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	done := make(chan error, 1)
	s.queue <- writeRequest{clear: done}
	return <-done
}

func (s *Store) clearPersisted() error {
	err := s.db.Update(func(tx *bbolt.Tx) error {
		for _, name := range []string{flowsBucket, connectionsBucket, phasesBucket} {
			if err := tx.DeleteBucket([]byte(name)); err != nil && !errors.Is(err, bbolt.ErrBucketNotFound) {
				return err
			}
			if _, err := tx.CreateBucket([]byte(name)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("清空 flows: %w", err)
	}
	return nil
}

// Prune 按 StartedAt 删除超过保留期的 flow。
func (s *Store) Prune() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	return s.prune()
}

// SetRetention 更新后续清理使用的保留期；只影响之后执行的清理。
func (s *Store) SetRetention(retention time.Duration) error {
	if retention <= 0 {
		return ErrInvalidRetention
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	s.retention.Store(int64(retention))
	return nil
}

func (s *Store) prune() error {
	cutoff := s.now().Add(-time.Duration(s.retention.Load()))
	err := s.db.Update(func(tx *bbolt.Tx) error {
		return pruneTx(tx, cutoff)
	})
	if err != nil {
		return fmt.Errorf("清理过期 flow: %w", err)
	}
	return nil
}

func pruneTx(tx *bbolt.Tx, cutoff time.Time) error {
	if err := pruneFlowsTx(tx, cutoff); err != nil {
		return err
	}
	return pruneConnectionsTx(tx, cutoff)
}

func pruneFlowsTx(tx *bbolt.Tx, cutoff time.Time) error {
	bucket := tx.Bucket([]byte(flowsBucket))
	if bucket == nil {
		return nil
	}
	var expired [][]byte
	cursor := bucket.Cursor()
	for key, _ := cursor.Last(); key != nil; key, _ = cursor.Prev() {
		startedAt, ok := startedAtFromKey(key)
		if !ok {
			continue
		}
		if !startedAt.Before(cutoff) {
			break
		}
		expired = append(expired, append([]byte(nil), key...))
	}
	for _, key := range expired {
		if err := bucket.Delete(key); err != nil {
			return fmt.Errorf("删除过期 flow: %w", err)
		}
	}
	return nil
}

func pruneConnectionsTx(tx *bbolt.Tx, cutoff time.Time) error {
	connections := tx.Bucket([]byte(connectionsBucket))
	phases := tx.Bucket([]byte(phasesBucket))
	if connections == nil && phases == nil {
		return nil
	}
	referenced := make(map[string]struct{})
	if phases != nil {
		var expired [][]byte
		cursor := phases.Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			var phase Phase
			if err := json.Unmarshal(value, &phase); err != nil {
				return fmt.Errorf("解析 phase: %w", err)
			}
			if phase.StartedAt.Before(cutoff) {
				expired = append(expired, append([]byte(nil), key...))
				continue
			}
			referenced[phase.ConnectionID] = struct{}{}
		}
		for _, key := range expired {
			if err := phases.Delete(key); err != nil {
				return fmt.Errorf("删除过期 phase: %w", err)
			}
		}
	}
	if bucket := tx.Bucket([]byte(flowsBucket)); bucket != nil {
		cursor := bucket.Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			if _, ok := startedAtFromKey(key); !ok {
				continue
			}
			var flow struct {
				ConnectionID string `json:"connection_id"`
			}
			if err := json.Unmarshal(value, &flow); err != nil {
				return fmt.Errorf("解析 flow: %w", err)
			}
			if flow.ConnectionID != "" {
				referenced[flow.ConnectionID] = struct{}{}
			}
		}
	}
	if connections != nil {
		var expired [][]byte
		cursor := connections.Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			var connection Connection
			if err := json.Unmarshal(value, &connection); err != nil {
				return fmt.Errorf("解析 connection: %w", err)
			}
			if !connection.StartedAt.Before(cutoff) {
				continue
			}
			if _, ok := referenced[connection.ID]; ok {
				continue
			}
			expired = append(expired, append([]byte(nil), key...))
		}
		for _, key := range expired {
			if err := connections.Delete(key); err != nil {
				return fmt.Errorf("删除过期 connection: %w", err)
			}
		}
	}
	return nil
}

// Close 停止接收新记录、排空队列并关闭数据库；可重复调用。
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		close(s.queue)
		s.mu.Unlock()

		s.workers.Wait()

		s.mu.Lock()
		closeErr := s.db.Close()
		removeErr := removeTemp(s.tempPath)
		s.mu.Unlock()

		if closeErr != nil {
			closeErr = fmt.Errorf("关闭 flows 数据库: %w", closeErr)
		}
		s.closeErr = errors.Join(closeErr, removeErr)
	})
	return s.closeErr
}

// LastError 返回后台写入或清理最近一次失败。
func (s *Store) LastError() error {
	s.errMu.RLock()
	defer s.errMu.RUnlock()
	return s.lastErr
}

func (s *Store) run(pruneInterval time.Duration) {
	defer s.workers.Done()
	ticker := time.NewTicker(pruneInterval)
	defer ticker.Stop()
	for {
		select {
		case first, ok := <-s.queue:
			if !ok {
				return
			}
			s.processBatch(first)
		case <-ticker.C:
			if err := s.prune(); err != nil {
				s.reportError(err)
			}
		}
	}
}

func (s *Store) processBatch(req writeRequest) {
	batch := make([]writeRequest, 0, writeBatchLimit)
collect:
	for req.clear == nil {
		batch = append(batch, req)
		if len(batch) == writeBatchLimit {
			break
		}
		select {
		case next, ok := <-s.queue:
			if !ok {
				break collect
			}
			req = next
		default:
			break collect
		}
	}
	if len(batch) > 0 {
		s.reportError(s.writeRequests(batch))
	}
	if req.clear != nil {
		req.clear <- s.clearPersisted()
	}
}

func (s *Store) writeBatch(batch []Flow) error {
	requests := make([]writeRequest, 0, len(batch))
	for _, flow := range batch {
		requests = append(requests, writeRequest{kind: writeFlow, record: flow})
	}
	return s.writeRequests(requests)
}

func (s *Store) writeRequests(batch []writeRequest) error {
	err := s.db.Update(func(tx *bbolt.Tx) error {
		flows := tx.Bucket([]byte(flowsBucket))
		connections := tx.Bucket([]byte(connectionsBucket))
		phases := tx.Bucket([]byte(phasesBucket))
		if flows == nil || connections == nil || phases == nil {
			return errors.New("flows 存储 bucket 不存在")
		}
		for _, request := range batch {
			switch request.kind {
			case writeFlow:
				value, err := json.Marshal(request.record)
				if err != nil {
					return fmt.Errorf("序列化 flow: %w", err)
				}
				if err := flows.Put(flowKey(request.record), value); err != nil {
					return fmt.Errorf("写入 flow: %w", err)
				}
			case writeConnection:
				value, err := json.Marshal(request.connection)
				if err != nil {
					return fmt.Errorf("序列化 connection: %w", err)
				}
				if err := connections.Put([]byte(request.connection.ID), value); err != nil {
					return fmt.Errorf("写入 connection: %w", err)
				}
			case writePhase:
				value, err := json.Marshal(request.phase)
				if err != nil {
					return fmt.Errorf("序列化 phase: %w", err)
				}
				if err := phases.Put(phaseKey(request.phase), value); err != nil {
					return fmt.Errorf("写入 phase: %w", err)
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("批量写入 %d 条记录: %w", len(batch), err)
	}
	return nil
}

func (s *Store) reportError(err error) {
	if err == nil {
		return
	}
	s.errMu.Lock()
	s.lastErr = err
	s.errMu.Unlock()
	log.Printf("flows: %v", err)
}

func flowKey(flow Flow) []byte {
	key := make([]byte, keyTimeBytes+len(flow.ID))
	binary.BigEndian.PutUint64(key[:keyTimeBytes], ^uint64(flow.StartedAt.UnixNano()))
	copy(key[keyTimeBytes:], flow.ID)
	return key
}

func phaseKey(phase Phase) []byte {
	key := make([]byte, 0, len(phase.ConnectionID)+1+phaseKeySequenceBytes+1+len(phase.ID))
	key = append(key, phase.ConnectionID...)
	key = append(key, 0)
	var sequence [phaseKeySequenceBytes]byte
	binary.BigEndian.PutUint64(sequence[:], phase.Sequence)
	key = append(key, sequence[:]...)
	key = append(key, 0)
	key = append(key, phase.ID...)
	return key
}

func startedAtFromKey(key []byte) (time.Time, bool) {
	if len(key) < keyTimeBytes {
		return time.Time{}, false
	}
	nanos := int64(^binary.BigEndian.Uint64(key[:keyTimeBytes]))
	return time.Unix(0, nanos).UTC(), true
}

func removeTemp(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("删除临时 flows 数据库: %w", err)
	}
	return nil
}
