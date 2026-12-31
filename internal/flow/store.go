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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"go.etcd.io/bbolt"
)

const (
	flowsBucket          = "flows"
	keyTimeBytes         = 8
	defaultPruneInterval = time.Minute
	writeBatchLimit      = 64
	openTimeout          = time.Second
	databaseFileMode     = 0o600
	databaseDirMode      = 0o700
	tempDatabasePattern  = "luci-capture-proxy-flows-*.db"
	generatedIDPrefix    = "f"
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

type writeRequest struct {
	record Flow
	clear  chan error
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
		if _, err := tx.CreateBucketIfNotExists([]byte(flowsBucket)); err != nil {
			return err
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
	case s.queue <- writeRequest{record: prepared}:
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
	return flow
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
		})
	})
}

// ListSummaries 与 List 的过滤、分页与排序语义一致，但只返回列表轻量视图。
func (s *Store) ListSummaries(query Query) ([]Summary, error) {
	items, err := listFlowViews(s, query, (*queryFilter).matches)
	for i := range items {
		summary := &items[i]
		summary.Host = truncateUTF8(summary.Host, summaryMaxHostBytes)
		summary.Method = truncateUTF8(summary.Method, summaryMaxMethodBytes)
		summary.Path = truncateUTF8(summary.Path, summaryMaxPathBytes)
		summary.Upstream = truncateUTF8(summary.Upstream, summaryMaxUpstreamBytes)
		summary.Error = truncateUTF8(summary.Error, summaryMaxErrorBytes)
	}
	return items, err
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
		if err := tx.DeleteBucket([]byte(flowsBucket)); err != nil && !errors.Is(err, bbolt.ErrBucketNotFound) {
			return err
		}
		_, err := tx.CreateBucket([]byte(flowsBucket))
		return err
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
	batch := make([]Flow, 0, writeBatchLimit)
collect:
	for req.clear == nil {
		batch = append(batch, req.record)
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
		s.reportError(s.writeBatch(batch))
	}
	if req.clear != nil {
		req.clear <- s.clearPersisted()
	}
}

func (s *Store) writeBatch(batch []Flow) error {
	err := s.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(flowsBucket))
		if bucket == nil {
			return errors.New("flows bucket 不存在")
		}
		for _, flow := range batch {
			value, err := json.Marshal(flow)
			if err != nil {
				return fmt.Errorf("序列化 flow: %w", err)
			}
			if err := bucket.Put(flowKey(flow), value); err != nil {
				return fmt.Errorf("写入 flow: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("批量写入 %d 条 flow: %w", len(batch), err)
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
