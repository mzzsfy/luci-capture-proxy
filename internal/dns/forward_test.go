package dns

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestForwarder_UDPRoundTripExact(t *testing.T) {
	sent := make(chan []byte, 1)
	upstream := startUDPUpstream(t, func(query []byte) []byte {
		response := realAReply(query, net.ParseIP(testRealIPv4), 120)
		sent <- response
		return response
	})
	query := newQuery(t, "example.net", dns.TypeA)
	forwarder := &Forwarder{Timeout: time.Second}
	response, err := forwarder.Exchange(context.Background(), "udp", upstream.addr, query)
	if err != nil {
		t.Fatalf("exchange udp: %v", err)
	}
	if want := <-sent; !bytes.Equal(response, want) {
		t.Fatalf("UDP 响应应原样返回\n got=%x\nwant=%x", response, want)
	}
	select {
	case received := <-upstream.received:
		if !bytes.Equal(received, query) {
			t.Fatalf("UDP 查询应原样发送\n got=%x\nwant=%x", received, query)
		}
	case <-time.After(time.Second):
		t.Fatal("UDP 上游未收到查询")
	}
}

func TestForwarder_TCPRoundTripExact(t *testing.T) {
	sent := make(chan []byte, 1)
	upstream := startTCPUpstream(t, func(query []byte) []byte {
		response := realAReply(query, net.ParseIP(testRealIPv4), 120)
		sent <- response
		return response
	})
	query := newQuery(t, "example.net", dns.TypeA)
	forwarder := &Forwarder{Timeout: time.Second}
	response, err := forwarder.Exchange(context.Background(), "tcp", upstream.addr, query)
	if err != nil {
		t.Fatalf("exchange tcp: %v", err)
	}
	if want := <-sent; !bytes.Equal(response, want) {
		t.Fatalf("TCP 响应应原样返回\n got=%x\nwant=%x", response, want)
	}
	select {
	case received := <-upstream.received:
		if !bytes.Equal(received, query) {
			t.Fatalf("TCP 查询应原样发送\n got=%x\nwant=%x", received, query)
		}
	case <-time.After(time.Second):
		t.Fatal("TCP 上游未收到查询")
	}
}

func TestForwarder_Timeout(t *testing.T) {
	t.Run("udp", func(t *testing.T) {
		upstream := startUDPUpstream(t, nil)
		forwarder := &Forwarder{Timeout: 50 * time.Millisecond}
		if _, err := forwarder.Exchange(context.Background(), "udp", upstream.addr, newQuery(t, "example.net", dns.TypeA)); err == nil {
			t.Fatal("UDP 上游无响应应超时")
		}
	})
	t.Run("tcp", func(t *testing.T) {
		upstream := startTCPUpstream(t, nil)
		forwarder := &Forwarder{Timeout: 50 * time.Millisecond}
		if _, err := forwarder.Exchange(context.Background(), "tcp", upstream.addr, newQuery(t, "example.net", dns.TypeA)); err == nil {
			t.Fatal("TCP 上游无响应应超时")
		}
	})
}

func TestForwarder_RejectsIDMismatch(t *testing.T) {
	upstream := startUDPUpstream(t, func(query []byte) []byte {
		request := new(dns.Msg)
		if err := request.Unpack(query); err != nil {
			return nil
		}
		response := new(dns.Msg).SetReply(request)
		response.Id++
		return mustPackNoT(response)
	})
	forwarder := &Forwarder{Timeout: time.Second}
	if _, err := forwarder.Exchange(context.Background(), "udp", upstream.addr, newQuery(t, "example.net", dns.TypeA)); err == nil {
		t.Fatal("ID 不匹配的上游响应应被拒绝")
	}
}

func TestForwarder_RejectsUnsupportedNetwork(t *testing.T) {
	forwarder := &Forwarder{Timeout: time.Second}
	if _, err := forwarder.Exchange(context.Background(), "icmp", "192.0.2.53:53", newQuery(t, "example.net", dns.TypeA)); err == nil {
		t.Fatal("不支持的 network 应报错")
	}
}
