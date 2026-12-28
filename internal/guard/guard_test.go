package guard

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/guardstate"
	"github.com/mzzsfy/luci-capture-proxy/internal/heartbeat"
)

type fakeNft struct {
	mu     sync.Mutex
	tables []string
	err    error
}

func (f *fakeNft) Clear(_ context.Context, table string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tables = append(f.tables, table)
	return f.err
}

type fakeSysctl struct {
	mu      sync.Mutex
	values  map[string]string
	writes  []string
	failFor string
}

func (f *fakeSysctl) Read(path string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.values[path], nil
}

func (f *fakeSysctl) Write(path, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, path+"="+value)
	if path == f.failFor {
		return errors.New("恢复失败")
	}
	if f.values == nil {
		f.values = make(map[string]string)
	}
	f.values[path] = value
	return nil
}

func testOptions(t *testing.T, nft NftClearer, sysctl *fakeSysctl) (Options, string) {
	t.Helper()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "guard-state.json")
	state := guardstate.New("capture_proxy", map[string]string{
		"/proc/sys/a": "0",
		"/proc/sys/b": "1",
	}, 123)
	if err := guardstate.Write(statePath, state); err != nil {
		t.Fatal(err)
	}
	return Options{
		HeartbeatPath: filepath.Join(dir, "heartbeat.json"),
		StatePath:     statePath,
		Table:         "capture_proxy",
		Nft:           nft,
		Sysctl:        sysctl,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		PollInterval:  5 * time.Millisecond,
		StaleAfter:    15 * time.Millisecond,
		StartupGrace:  20 * time.Millisecond,
	}, statePath
}

func TestRun_StaleHeartbeatTriggersCleanup(t *testing.T) {
	nft := &fakeNft{}
	sysctl := &fakeSysctl{values: map[string]string{"/proc/sys/a": "1", "/proc/sys/b": "1"}}
	opts, statePath := testOptions(t, nft, sysctl)
	if err := heartbeat.Write(opts.HeartbeatPath, heartbeat.New(1, 2, time.Now().Add(-time.Second), false)); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if len(nft.tables) != 1 || nft.tables[0] != "capture_proxy" {
		t.Fatalf("nft 清理表 = %v", nft.tables)
	}
	if sysctl.values["/proc/sys/a"] != "0" || sysctl.values["/proc/sys/b"] != "1" {
		t.Fatalf("恢复后的值 = %v", sysctl.values)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("状态文件应删除: %v", err)
	}
}

func TestRun_FreshHeartbeatThenStaleTriggersCleanup(t *testing.T) {
	nft := &fakeNft{}
	sysctl := &fakeSysctl{values: map[string]string{"/proc/sys/a": "1", "/proc/sys/b": "1"}}
	opts, statePath := testOptions(t, nft, sysctl)
	if err := heartbeat.Write(opts.HeartbeatPath, heartbeat.New(1, 2, time.Now(), false)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), opts) }()
	time.Sleep(3 * opts.PollInterval)
	if err := heartbeat.Write(opts.HeartbeatPath, heartbeat.New(1, 2, time.Now().Add(-time.Second), false)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("心跳过期后 Run 未清理退出")
	}
	if len(nft.tables) != 1 || nft.tables[0] != "capture_proxy" {
		t.Fatalf("nft 清理表 = %v", nft.tables)
	}
	if sysctl.values["/proc/sys/a"] != "0" || sysctl.values["/proc/sys/b"] != "1" {
		t.Fatalf("恢复后的值 = %v", sysctl.values)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("状态文件应删除: %v", err)
	}
}

func TestRun_RetriesCleanupUntilSuccess(t *testing.T) {
	nft := &fakeNft{}
	sysctl := &fakeSysctl{values: map[string]string{"/proc/sys/a": "1", "/proc/sys/b": "1"}, failFor: "/proc/sys/b"}
	opts, statePath := testOptions(t, nft, sysctl)
	opts.StartupGrace = 10 * time.Millisecond
	if err := heartbeat.Write(opts.HeartbeatPath, heartbeat.New(1, 2, time.Now().Add(-time.Second), false)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), opts) }()
	time.Sleep(4 * opts.PollInterval)
	sysctl.mu.Lock()
	sysctl.failFor = ""
	sysctl.mu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("清理未重试成功")
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("状态文件应删除: %v", err)
	}
}

func TestRun_StoppedHeartbeatTriggersCleanup(t *testing.T) {
	nft := &fakeNft{}
	sysctl := &fakeSysctl{values: map[string]string{"/proc/sys/a": "1", "/proc/sys/b": "1"}}
	opts, _ := testOptions(t, nft, sysctl)
	if err := heartbeat.Write(opts.HeartbeatPath, heartbeat.New(1, 2, time.Now(), true)); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if len(nft.tables) != 1 {
		t.Fatalf("nft 清理次数 = %d", len(nft.tables))
	}
}
