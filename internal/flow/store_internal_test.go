package flow

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.etcd.io/bbolt"
)

const (
	testQueueFullSize      = 2
	testBackgroundPruneGap = 5 * time.Millisecond
)

func TestStore_Record_QueueFullReturnsFalseAndRecovers(t *testing.T) {
	// Given 队列已满且没有后台消费者
	clock := newFixedClock(testBaseTime)
	store := &Store{queue: make(chan writeRequest, testQueueFullSize), now: clock.Now}
	for i := range testQueueFullSize {
		f := testFlow("queued", testBaseTime.Add(time.Duration(i)*time.Millisecond))
		if !store.Record(f) {
			t.Fatalf("第 %d 条入队被拒绝", i)
		}
	}

	// When 队列已满时继续记录
	rejected := testFlow("rejected", testBaseTime.Add(time.Hour))

	// Then 返回 false 不阻塞且不覆盖已有队列
	if store.Record(rejected) {
		t.Fatal("队列已满仍返回 true")
	}
	if got := len(store.queue); got != testQueueFullSize {
		t.Errorf("队列长度 = %d, want %d", got, testQueueFullSize)
	}

	// When 消费一条释放容量
	<-store.queue

	// Then 记录重新被接受
	if !store.Record(testFlow("after-drain", testBaseTime)) {
		t.Error("容量释放后 Record 仍返回 false")
	}
}

func TestStore_Clear_OrdersQueuedWritesBeforeDeletion(t *testing.T) {
	clock := newFixedClock(testBaseTime)
	path := filepath.Join(t.TempDir(), "flows.db")
	// 先构造完整的队列次序，避免依赖 goroutine 调度或磁盘速度。
	db, err := bbolt.Open(path, databaseFileMode, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{db: db, now: clock.Now, queue: make(chan writeRequest, testQueueSize)}
	store.retention.Store(int64(testRetention))
	if err := db.Update(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucket([]byte(flowsBucket))
		return err
	}); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	start := sync.OnceFunc(func() {
		store.workers.Add(1)
		go store.run(defaultPruneInterval)
	})
	t.Cleanup(func() { start(); _ = store.Close() })
	for i := range writeBatchLimit + 1 {
		if !store.Record(testFlow("old", testBaseTime.Add(time.Duration(i)))) {
			t.Fatal("旧记录入队失败")
		}
	}
	done := make(chan error, 1)
	go func() { done <- store.Clear() }()
	waitFor(t, "清空排在旧记录之后", func() bool { return len(store.queue) == writeBatchLimit+2 })
	recordFlows(t, store, testFlow("new", testBaseTime))
	start()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := newTestStore(t, path, clock)
	rows, err := reopened.ListSummaries(Query{})
	if err != nil || len(rows) != 1 || rows[0].ID != "new" {
		t.Fatalf("清空前的记录重新出现，记录数=%d err=%v", len(rows), err)
	}
}

func TestStore_BackgroundPrune_RemovesExpiredByInjectedClock(t *testing.T) {
	// Given 以注入时钟和短清理周期打开的 store
	clock := newFixedClock(testBaseTime)
	store, err := open(filepath.Join(t.TempDir(), "flows.db"), testRetention, testQueueSize, clock.Now, testBackgroundPruneGap)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if !store.Record(testFlow("fresh", testBaseTime)) {
		t.Fatal("Record 返回 false")
	}
	waitForCount(t, store, 1)

	// When 时钟推进到记录过期
	clock.Advance(testRetention + time.Second)

	// Then 后台清理删除该记录
	waitFor(t, "后台清理过期记录", func() bool {
		got, err := store.List(Query{})
		return err == nil && len(got) == 0
	})
}

func TestOpen_EmptyPath_UsesTempDatabaseAndRemovesOnClose(t *testing.T) {
	// Given 空路径打开
	clock := newFixedClock(testBaseTime)
	store, err := Open("", testRetention, testQueueSize, clock.Now)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tempPath := store.tempPath
	if tempPath == "" {
		t.Fatal("空路径未创建临时数据库")
	}
	if _, err := os.Stat(tempPath); err != nil {
		t.Fatalf("临时数据库文件不存在: %v", err)
	}
	if !store.Record(testFlow("f", testBaseTime)) {
		t.Fatal("Record 返回 false")
	}
	waitForCount(t, store, 1)

	// When 关闭
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Then 临时数据库被删除
	if _, err := os.Stat(tempPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("关闭后临时数据库仍存在: %v", err)
	}
}

func TestStore_WriteFailure_ReportsLastErrorWithoutPanic(t *testing.T) {
	// Given 底层数据库已不可写
	clock := newFixedClock(testBaseTime)
	store, err := Open(filepath.Join(t.TempDir(), "flows.db"), testRetention, testQueueSize, clock.Now)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.db.Close(); err != nil {
		t.Fatalf("关闭底层数据库: %v", err)
	}
	if store.LastError() != nil {
		t.Fatalf("初始 LastError = %v, want nil", store.LastError())
	}

	// When 记录触发后台写入失败
	if !store.Record(testFlow("f", testBaseTime)) {
		t.Fatal("Record 返回 false")
	}

	// Then 错误通过 LastError 暴露且 Close 不 panic
	waitFor(t, "写入失败写入 LastError", func() bool { return store.LastError() != nil })
	if lastErr := store.LastError(); !errors.Is(lastErr, bbolt.ErrDatabaseNotOpen) {
		t.Errorf("LastError = %v, want 包装 %v", lastErr, bbolt.ErrDatabaseNotOpen)
	}
	if err := store.Close(); err != nil {
		t.Logf("底层数据库已关闭时 Close 返回: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Logf("重复 Close 返回: %v", err)
	}
}
