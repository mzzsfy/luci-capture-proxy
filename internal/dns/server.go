package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/mzzsfy/luci-capture-proxy/internal/origdst"
)

const (
	networkUDP              = "udp"
	networkTCP              = "tcp"
	udpControlBufferSize    = 128
	maxConcurrentUDPQueries = 64
	// DefaultTCPIdleTimeout 是 TCP DNS 连接空闲超时默认值。
	DefaultTCPIdleTimeout = 30 * time.Second
	// DefaultTCPMaxLifetime 是 TCP DNS 连接最大寿命默认值。
	DefaultTCPMaxLifetime = 10 * time.Minute
	// DefaultTCPMaxConnections 是 DNS TCP 并发连接数默认上限。
	DefaultTCPMaxConnections = 64
)

// Server 提供每设备的 UDP 与 TCP DNS 监听。
type Server struct {
	Handler           *Handler
	Resolver          origdst.Resolver
	TCPIdleTimeout    time.Duration
	TCPMaxLifetime    time.Duration
	TCPMaxConnections int

	mu       sync.Mutex
	closers  map[io.Closer]struct{}
	tcpConns int
	closed   bool
}

// NewServer 创建 DNS 监听服务；Resolver 为空时使用系统原始目的地址接口。
func NewServer(handler *Handler, resolver origdst.Resolver) *Server {
	return &Server{
		Handler:           handler,
		Resolver:          resolver,
		TCPIdleTimeout:    DefaultTCPIdleTimeout,
		TCPMaxLifetime:    DefaultTCPMaxLifetime,
		TCPMaxConnections: DefaultTCPMaxConnections,
	}
}

type tcpLimits struct {
	idleTimeout    time.Duration
	maxLifetime    time.Duration
	maxConnections int
}

func (s *Server) effectiveTCPLimits() tcpLimits {
	limits := tcpLimits{
		idleTimeout:    s.TCPIdleTimeout,
		maxLifetime:    s.TCPMaxLifetime,
		maxConnections: s.TCPMaxConnections,
	}
	if limits.idleTimeout <= 0 {
		limits.idleTimeout = DefaultTCPIdleTimeout
	}
	if limits.maxLifetime <= 0 {
		limits.maxLifetime = DefaultTCPMaxLifetime
	}
	if limits.maxConnections <= 0 {
		limits.maxConnections = DefaultTCPMaxConnections
	}
	return limits
}

// ServeUDP 在 conn 上处理透明重定向后的 UDP DNS 查询。
func (s *Server) ServeUDP(ctx context.Context, conn *net.UDPConn) error {
	if s.Handler == nil {
		return errors.New("DNS 服务缺少 Handler")
	}
	if conn == nil {
		return errors.New("UDP 连接为空")
	}
	if !s.track(conn) {
		_ = conn.Close()
		return net.ErrClosed
	}
	defer func() {
		s.untrack(conn)
		_ = conn.Close()
	}()
	resolver := s.Resolver
	if resolver == nil {
		if err := origdst.EnableUDP(conn); err != nil {
			return fmt.Errorf("启用 UDP 原始目的地址: %w", err)
		}
		resolver = origdst.Default
	}
	stop := closeWhenDone(ctx, conn)
	defer stop()

	semaphore := make(chan struct{}, maxConcurrentUDPQueries)
	buffer := make([]byte, dns.MaxMsgSize)
	oob := make([]byte, udpControlBufferSize)
	for {
		n, oobn, _, clientAddr, err := conn.ReadMsgUDP(buffer, oob)
		if err != nil {
			if ctx.Err() != nil || s.isClosed() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if n == 0 || clientAddr == nil {
			continue
		}
		destination, err := resolver.UDPControlMessage(oob[:oobn])
		if err != nil || !destination.IsValid() {
			continue
		}
		select {
		case semaphore <- struct{}{}:
		default:
			continue
		}
		query := append([]byte(nil), buffer[:n]...)
		client := clientAddr.AddrPort()
		upstream := destination.String()
		go func() {
			defer func() { <-semaphore }()
			response, err := s.Handler.Handle(ctx, networkUDP, query, upstream)
			if err != nil || len(response) == 0 {
				return
			}
			_, _ = conn.WriteToUDPAddrPort(response, client)
		}()
	}
}

// ServeTCP 在 listener 上处理透明重定向后的 TCP DNS 查询。
func (s *Server) ServeTCP(ctx context.Context, listener net.Listener) error {
	if s.Handler == nil {
		return errors.New("DNS 服务缺少 Handler")
	}
	if listener == nil {
		return errors.New("TCP 监听为空")
	}
	if !s.track(listener) {
		_ = listener.Close()
		return net.ErrClosed
	}
	defer func() {
		s.untrack(listener)
		_ = listener.Close()
	}()
	stop := closeWhenDone(ctx, listener)
	defer stop()
	limits := s.effectiveTCPLimits()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || s.isClosed() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if !s.trackTCPConn(conn, limits.maxConnections) {
			_ = conn.Close()
			continue
		}
		go s.serveTCPConn(ctx, conn, limits.idleTimeout, limits.maxLifetime)
	}
}

// ListenUDP 监听地址并处理 UDP DNS 查询。
func (s *Server) ListenUDP(ctx context.Context, address string) error {
	udpAddr, err := net.ResolveUDPAddr("udp4", address)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return err
	}
	return s.ServeUDP(ctx, conn)
}

// ListenTCP 监听地址并处理 TCP DNS 查询。
func (s *Server) ListenTCP(ctx context.Context, address string) error {
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return err
	}
	return s.ServeTCP(ctx, listener)
}

// Close 关闭全部监听与已建立连接。
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	var firstErr error
	for closer := range s.closers {
		if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	s.closers = nil
	return firstErr
}

func (s *Server) serveTCPConn(ctx context.Context, conn net.Conn, idleTimeout, maxLifetime time.Duration) {
	defer func() {
		s.untrackTCPConn(conn)
		_ = conn.Close()
	}()
	lifetimeDeadline := time.Now().Add(maxLifetime)
	resolver := s.Resolver
	if resolver == nil {
		resolver = origdst.Default
	}
	destination, err := resolver.TCPSocket(conn)
	if err != nil || !destination.IsValid() {
		return
	}
	stop := closeWhenDone(ctx, conn)
	defer stop()
	upstream := destination.String()
	var lengthBuffer [2]byte
	for {
		setTCPDeadline(conn, idleTimeout, lifetimeDeadline)
		if _, err := io.ReadFull(conn, lengthBuffer[:]); err != nil {
			return
		}
		length := binary.BigEndian.Uint16(lengthBuffer[:])
		if length == 0 {
			return
		}
		query := make([]byte, int(length))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		response, err := s.Handler.Handle(ctx, networkTCP, query, upstream)
		if err != nil || len(response) == 0 || len(response) > dns.MaxMsgSize {
			return
		}
		frame := make([]byte, 2+len(response))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(response)))
		copy(frame[2:], response)
		setTCPDeadline(conn, idleTimeout, lifetimeDeadline)
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

func setTCPDeadline(conn net.Conn, idleTimeout time.Duration, lifetimeDeadline time.Time) {
	deadline := time.Now().Add(idleTimeout)
	if deadline.After(lifetimeDeadline) {
		deadline = lifetimeDeadline
	}
	_ = conn.SetDeadline(deadline)
}

func (s *Server) track(closer io.Closer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.closers == nil {
		s.closers = make(map[io.Closer]struct{})
	}
	s.closers[closer] = struct{}{}
	return true
}

func (s *Server) trackTCPConn(conn net.Conn, maxConnections int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.tcpConns >= maxConnections {
		return false
	}
	s.tcpConns++
	if s.closers == nil {
		s.closers = make(map[io.Closer]struct{})
	}
	s.closers[conn] = struct{}{}
	return true
}

func (s *Server) untrackTCPConn(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.closers, conn)
	if s.tcpConns > 0 {
		s.tcpConns--
	}
}

func (s *Server) untrack(closer io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.closers, closer)
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func closeWhenDone(ctx context.Context, closer io.Closer) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = closer.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}
