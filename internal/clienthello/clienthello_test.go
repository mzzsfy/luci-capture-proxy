package clienthello

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type memoryConn struct {
	reader *bytes.Reader
}

func (c *memoryConn) Read(p []byte) (int, error)       { return c.reader.Read(p) }
func (c *memoryConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *memoryConn) Close() error                     { return nil }
func (c *memoryConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *memoryConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *memoryConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr string

func (a dummyAddr) Network() string { return "tcp" }
func (a dummyAddr) String() string  { return string(a) }

func TestReadClientHello_FragmentedSNIAndALPN(t *testing.T) {
	// Given 一条跨多个 TLS record 的 ClientHello
	recordBytes := buildClientHello(t, "API.Example.com", []string{"h2", "http/1.1"}, false)
	fragmented := refragment(t, recordBytes, 1, 3, 7, 11, 19)

	// When 解析
	hello, raw, err := ReadClientHello(&memoryConn{reader: bytes.NewReader(fragmented)}, time.Second, 32*1024)
	if err != nil {
		t.Fatal(err)
	}

	// Then 得到 SNI、ALPN，原始字节可完整回放
	if hello.ServerName != "API.Example.com" {
		t.Errorf("ServerName = %q", hello.ServerName)
	}
	if len(hello.ALPN) != 2 || hello.ALPN[0] != "h2" || hello.ALPN[1] != "http/1.1" {
		t.Errorf("ALPN = %v", hello.ALPN)
	}
	if hello.ECH {
		t.Error("未发送 ECH 却标记为 true")
	}
	if !bytes.Equal(raw, fragmented) {
		t.Error("raw 与读取的 TLS record 不一致")
	}
}

func TestReadClientHello_ECHAndNoSNI(t *testing.T) {
	hello, raw, err := ReadClientHello(&memoryConn{reader: bytes.NewReader(buildClientHello(t, "", []string{"http/1.1"}, true))}, time.Second, 32*1024)
	if err != nil {
		t.Fatal(err)
	}
	if !hello.ECH {
		t.Error("应识别 ECH 扩展")
	}
	if hello.ServerName != "" {
		t.Errorf("SNI = %q", hello.ServerName)
	}
	if len(raw) == 0 {
		t.Error("应返回已读取字节")
	}
}

func TestReadClientHello_RejectsMalformedOrBoundedInput(t *testing.T) {
	valid := buildClientHello(t, "example.com", []string{"h2"}, false)

	tests := []struct {
		name  string
		input []byte
		limit int
	}{
		{name: "HTTP 首部", input: []byte("GET / HTTP/1.1\r\n\r\n"), limit: 1024},
		{name: "截断", input: valid[:len(valid)-3], limit: 1024},
		{name: "超过读取上限", input: valid, limit: 16},
		{name: "TLS record 过大", input: append([]byte{22, 3, 3, 0x40, 0x01}, make([]byte, 4)...), limit: 32 * 1024},
		{name: "record 长度为零", input: []byte{22, 3, 3, 0, 0}, limit: 1024},
		{name: "未知 record 类型", input: []byte{23, 3, 3, 0, 1, 0}, limit: 1024},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, raw, err := ReadClientHello(&memoryConn{reader: bytes.NewReader(tt.input)}, time.Second, tt.limit)
			if err == nil {
				t.Fatal("应返回错误")
			}
			if len(raw) > tt.limit {
				t.Errorf("读取字节超过上限: %d > %d", len(raw), tt.limit)
			}
		})
	}
}

func TestReadClientHello_RejectsDuplicateSNI(t *testing.T) {
	payload := clientHelloBase(t)
	two := append(sniExt("example.com"), sniExt("evil.example.com")...)
	payload = appendWithExtensions(t, payload, two)
	handshake := append([]byte{1, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}, payload...)
	record := tlsRecord(handshake)
	if _, _, err := ReadClientHello(&memoryConn{reader: bytes.NewReader(record)}, time.Second, 32*1024); err == nil {
		t.Fatal("重复 SNI 应拒绝")
	}
}

func TestReadClientHello_Timeout(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	start := time.Now()
	_, _, err := ReadClientHello(server, 30*time.Millisecond, 1024)
	if err == nil {
		t.Fatal("无数据应超时")
	}
	if !errors.Is(err, io.ErrClosedPipe) && !isTimeout(err) {
		t.Logf("timeout error kind = %T %v", err, err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("超时耗时过长: %v", elapsed)
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func buildClientHello(t *testing.T, serverName string, alpn []string, ech bool) []byte {
	t.Helper()
	payload := clientHelloPayload(t, serverName, alpn, ech)
	handshake := append([]byte{1, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}, payload...)
	return tlsRecord(handshake)
}

func clientHelloPayload(t *testing.T, serverName string, alpn []string, ech bool) []byte {
	t.Helper()
	body := clientHelloBase(t)
	extensions := []byte{}
	if serverName != "" {
		extensions = append(extensions, sniExt(serverName)...)
	}
	if len(alpn) > 0 {
		extensions = append(extensions, alpnExt(alpn)...)
	}
	if ech {
		extensions = append(extensions, 0xfe, 0x0d, 0, 0)
	}
	return appendWithExtensions(t, body, extensions)
}

func clientHelloBase(t *testing.T) []byte {
	t.Helper()
	body := []byte{3, 3}
	body = append(body, bytes.Repeat([]byte{0x42}, 32)...)
	body = append(body, 0)
	body = append(body, 0, 2, 0x13, 0x01)
	body = append(body, 1, 0)
	return body
}

func appendWithExtensions(t *testing.T, body, extensions []byte) []byte {
	t.Helper()
	if len(body) < 36 {
		t.Fatal("测试构造的基础 ClientHello 太短")
	}
	out := append([]byte(nil), body...)
	out = append(out, byte(len(extensions)>>8), byte(len(extensions)))
	out = append(out, extensions...)
	return out
}

func sniExt(serverName string) []byte {
	listLen := 1 + 2 + len(serverName)
	data := make([]byte, 0, 2+listLen)
	data = append(data, byte(listLen>>8), byte(listLen), 0, byte(len(serverName)>>8), byte(len(serverName)))
	data = append(data, serverName...)
	out := []byte{0, 0, byte(len(data) >> 8), byte(len(data))}
	return append(out, data...)
}

func alpnExt(protocols []string) []byte {
	list := []byte{}
	for _, p := range protocols {
		list = append(list, byte(len(p)))
		list = append(list, p...)
	}
	data := []byte{byte(len(list) >> 8), byte(len(list))}
	data = append(data, list...)
	out := []byte{0, 16, byte(len(data) >> 8), byte(len(data))}
	return append(out, data...)
}

func tlsRecord(payload []byte) []byte {
	out := []byte{22, 3, 1, byte(len(payload) >> 8), byte(len(payload))}
	return append(out, payload...)
}

func refragment(t *testing.T, oneRecord []byte, cuts ...int) []byte {
	t.Helper()
	if len(oneRecord) < 5 {
		t.Fatal("记录太短")
	}
	payload := oneRecord[5:]
	out := []byte{}
	prev := 0
	for _, cut := range cuts {
		if cut <= prev || cut >= len(payload) {
			continue
		}
		record := make([]byte, 5)
		record[0], record[1], record[2] = 22, 3, 1
		binary.BigEndian.PutUint16(record[3:], uint16(cut-prev))
		record = append(record, payload[prev:cut]...)
		out = append(out, record...)
		prev = cut
	}
	record := make([]byte, 5)
	record[0], record[1], record[2] = 22, 3, 1
	binary.BigEndian.PutUint16(record[3:], uint16(len(payload)-prev))
	record = append(record, payload[prev:]...)
	return append(out, record...)
}

func TestReadClientHello_EmptyALPNProtocolRejected(t *testing.T) {
	payload := clientHelloBase(t)
	bad := []byte{0, 16, 0, 3, 0, 2, 0}
	payload = appendWithExtensions(t, payload, bad)
	handshake := append([]byte{1, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}, payload...)
	if _, _, err := ReadClientHello(&memoryConn{reader: bytes.NewReader(tlsRecord(handshake))}, time.Second, 1024); err == nil {
		t.Fatal("ALPN 空协议应拒绝")
	}
}

func TestReadClientHello_SNIASCIIOnly(t *testing.T) {
	payload := clientHelloPayload(t, "example.com", nil, false)
	// 替换最后一个 host 字节为高位字符
	idx := bytes.LastIndex(payload, []byte("example.com"))
	payload[idx+len("example.com")-1] = 0xff
	handshake := append([]byte{1, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}, payload...)
	if _, _, err := ReadClientHello(&memoryConn{reader: bytes.NewReader(tlsRecord(handshake))}, time.Second, 1024); err == nil || !strings.Contains(err.Error(), "SNI") {
		t.Errorf("非 ASCII SNI 应拒绝, err=%v", err)
	}
}
