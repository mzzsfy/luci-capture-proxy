package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
)

// Server 在一个或多个设备监听器上处理透明代理连接。
type Server struct {
	opts    Options
	now     func() time.Time
	metrics *metrics.Registry
	logger  *slog.Logger

	mu      sync.Mutex
	total   int
	perDev  map[string]int
	connsWG sync.WaitGroup

	connectionSequence atomic.Uint64
}

// NewServer 校验依赖并创建数据面服务。
func NewServer(opts Options) (*Server, error) {
	if opts.Admission == nil {
		return nil, errors.New("缺少设备准入回调")
	}
	if opts.ResolveDestination == nil {
		return nil, errors.New("缺少原始目的地址解析器")
	}
	if opts.CA == nil {
		return nil, errors.New("缺少 CA")
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.NewRegistry()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{
		opts:    opts,
		now:     opts.Now,
		metrics: opts.Metrics,
		logger:  opts.Logger,
		perDev:  make(map[string]int),
	}, nil
}

// Serve 接受指定设备端口上的连接，直到监听器关闭或服务上下文结束。
func (s *Server) Serve(ctx context.Context, mac string, listener net.Listener) error {
	stop := closeListenerWhenDone(ctx, listener)
	defer stop()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return err
		}
		s.connsWG.Add(1)
		go func() {
			defer s.connsWG.Done()
			defer s.recoverConn()
			s.handleConn(ctx, mac, conn)
		}()
	}
}

func closeListenerWhenDone(ctx context.Context, listener net.Listener) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

// Wait 等待已接受连接全部结束；调用前应先关闭监听器并取消服务上下文。
func (s *Server) Wait() {
	s.connsWG.Wait()
}

func (s *Server) recoverConn() {
	if recovered := recover(); recovered != nil {
		s.logger.Error("连接处理异常", "panic", fmt.Sprint(recovered))
	}
}

func (s *Server) handleConn(ctx context.Context, mac string, raw net.Conn) {
	defer raw.Close()
	acceptedAt := s.now()
	dest, err := s.opts.ResolveDestination(raw)
	if err != nil || !dest.IsValid() || !dest.Addr().Is4() {
		return
	}
	admission, ok := s.opts.Admission(mac)
	if !ok {
		return
	}
	limits := admission.Config.Limits()
	if !s.acquire(mac, limits) {
		return
	}
	defer s.release(mac)
	protocol, ok := admission.Config.PortProtocol(int(dest.Port()))
	if !ok {
		return
	}

	client := newTrackedConn(raw)
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
		case <-stopWatch:
		}
	}()

	session := &connSession{
		server:     s,
		ctx:        ctx,
		client:     client,
		deviceMAC:  mac,
		admission:  admission,
		dest:       dest,
		protocol:   protocol,
		now:        s.now,
		transports: make(map[transportKey]*transportEntry),
	}
	if recorder, ok := s.opts.Flows.(lifecycleRecorder); ok {
		session.lifecycle = newConnectionLifecycle(recorder, s.nextConnectionID(acceptedAt), mac, acceptedAt, s.now)
		accept := session.lifecycle.startPhaseAt(flow.PhaseScopeConnection, flow.PhaseAccept, "", acceptedAt, phaseDetails{})
		accept.finishError(nil)
		defer session.finishLifecycle()
	}
	session.run()
}

func (s *Server) nextConnectionID(startedAt time.Time) string {
	return fmt.Sprintf("c-%x-%d", startedAt.UnixNano(), s.connectionSequence.Add(1))
}

func (s *Server) acquire(mac string, limits config.Limits) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limits.MaxConnectionsTotal > 0 && s.total >= limits.MaxConnectionsTotal {
		return false
	}
	if limits.MaxConnectionsPerDevice > 0 && s.perDev[mac] >= limits.MaxConnectionsPerDevice {
		return false
	}
	s.total++
	s.perDev[mac]++
	return true
}

func (s *Server) release(mac string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total > 0 {
		s.total--
	}
	if s.perDev[mac] > 1 {
		s.perDev[mac]--
	} else {
		delete(s.perDev, mac)
	}
}

// ActiveConnections 返回当前活跃连接总数与按设备分布的快照。
func (s *Server) ActiveConnections() (int, map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byDevice := make(map[string]int, len(s.perDev))
	for mac, count := range s.perDev {
		byDevice[mac] = count
	}
	return s.total, byDevice
}

// ResolveDestination 的默认形式由管理面注入原始目的地址读取器。
type DestinationResolver func(net.Conn) (netip.AddrPort, error)
