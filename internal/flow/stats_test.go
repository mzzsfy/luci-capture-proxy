package flow

import (
	"context"
	"errors"
	"testing"
	"time"
)

// FLOW-08：跨页汇总只能使用一个读快照。
func TestStore_Stats_OneReadTransaction(t *testing.T) {
	store := newTestStore(t, "", newFixedClock(testBaseTime))
	flows := make([]Flow, testQueueSize)
	for i := range flows {
		flows[i] = testFlow("flow", testBaseTime.Add(time.Duration(i)*time.Second))
	}
	if err := store.writeBatch(flows); err != nil {
		t.Fatal(err)
	}
	before := store.db.Stats()
	got, err := store.Stats(context.Background(), Query{})
	if err != nil || got.Count != testQueueSize {
		t.Fatalf("Stats count=%d err=%v", got.Count, err)
	}
	after := store.db.Stats()
	if after.TxN-before.TxN != 1 || after.OpenTxN != before.OpenTxN {
		t.Fatalf("读事务数变化=%d，未释放=%d", after.TxN-before.TxN, after.OpenTxN-before.OpenTxN)
	}
}

func TestScanFlowViews_CancelStopsBeforeNextRecord(t *testing.T) {
	store := newTestStore(t, "", newFixedClock(testBaseTime))
	if err := store.writeBatch([]Flow{testFlow("a", testBaseTime), testFlow("b", testBaseTime)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	visited := 0
	err := scanFlowViews(ctx, store, Query{}, (*queryFilter).matches, func(*Summary) bool {
		visited++
		cancel()
		return true
	})
	if !errors.Is(err, context.Canceled) || visited != 1 || store.db.Stats().OpenTxN != 0 {
		t.Fatalf("扫描取消后 visited=%d err=%v 未释放读事务=%d", visited, err, store.db.Stats().OpenTxN)
	}
}
