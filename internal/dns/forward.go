package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/miekg/dns"
)

const (
	// DefaultUpstreamTimeout 是未显式配置时等待 DNS 上游响应的上限。
	DefaultUpstreamTimeout = 5 * time.Second
	dnsHeaderSize          = 12
)

var (
	errUnexpectedResponse = errors.New("DNS 上游响应与查询不匹配")
	errMessageSize        = errors.New("DNS 报文长度非法")
)

// Forwarder 将原始 DNS 报文转发给上游，不做改写或缓存。
type Forwarder struct {
	Timeout time.Duration
}

// Exchange 以 UDP 或 TCP 交换一条原始 DNS 报文。
func (f *Forwarder) Exchange(ctx context.Context, network, upstream string, query []byte) ([]byte, error) {
	if len(query) < dnsHeaderSize || len(query) > dns.MaxMsgSize {
		return nil, fmt.Errorf("%w: 查询长度 %d", errMessageSize, len(query))
	}
	isTCP, err := forwardNetwork(network)
	if err != nil {
		return nil, err
	}
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = DefaultUpstreamTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, network, upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	var response []byte
	if isTCP {
		response, err = exchangeTCP(conn, query)
	} else {
		response, err = exchangeUDP(conn, query)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if len(response) < dnsHeaderSize || response[0] != query[0] || response[1] != query[1] {
		return nil, errUnexpectedResponse
	}
	return response, nil
}

func forwardNetwork(network string) (bool, error) {
	switch network {
	case "udp", "udp4", "udp6":
		return false, nil
	case "tcp", "tcp4", "tcp6":
		return true, nil
	default:
		return false, fmt.Errorf("不支持的 DNS 上游网络: %q", network)
	}
}

func exchangeUDP(conn net.Conn, query []byte) ([]byte, error) {
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buffer := make([]byte, dns.MaxMsgSize)
	n, err := conn.Read(buffer)
	if err != nil {
		return nil, err
	}
	return buffer[:n], nil
}

func exchangeTCP(conn net.Conn, query []byte) ([]byte, error) {
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(length[:]))
	if size == 0 {
		return nil, errMessageSize
	}
	response := make([]byte, size)
	if _, err := io.ReadFull(conn, response); err != nil {
		return nil, err
	}
	return response, nil
}
