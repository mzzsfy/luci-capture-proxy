package proxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

var errListenerClosed = errors.New("代理监听器已关闭")

// replayConn 先消费分类阶段已读取的字节，再读取底层连接。
type replayConn struct {
	net.Conn
	reader io.Reader
}

func newReplayConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	return &replayConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(prefix), conn)}
}

func (c *replayConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

// CloseWriter 在底层连接支持时转发写半关闭。
func (c *replayConn) CloseWrite() error {
	if writer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return c.Conn.Close()
}

// trackedConn 在关闭时通知等待方，用于结束单连接 HTTP 服务。
type trackedConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func newTrackedConn(conn net.Conn) *trackedConn {
	return &trackedConn{Conn: conn, done: make(chan struct{})}
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// recordingConn 记录读取的字节并在达到上限后拒绝继续读取。
type recordingConn struct {
	net.Conn
	buffer bytes.Buffer
	limit  int
}

func (c *recordingConn) Read(p []byte) (int, error) {
	remaining := c.limit - c.buffer.Len()
	if remaining <= 0 {
		return 0, errHeaderTooLarge
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		_, _ = c.buffer.Write(p[:n])
	}
	return n, err
}

var errHeaderTooLarge = errors.New("首部超过读取上限")

// oneConnListener 只交付一条连接，等待连接结束后让 Serve 返回。
type oneConnListener struct {
	conn     net.Conn
	done     <-chan struct{}
	accepted bool
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.accepted {
		<-l.done
		return nil, errListenerClosed
	}
	l.accepted = true
	return l.conn, nil
}

func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// deadlineFor 返回有上限的读取截止时间。
func deadlineFor(timeout time.Duration) time.Time {
	if timeout <= 0 {
		return time.Time{}
	}
	return time.Now().Add(timeout)
}
