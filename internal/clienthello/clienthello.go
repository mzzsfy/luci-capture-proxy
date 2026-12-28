package clienthello

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	recordHeaderSize    = 5
	recordTypeHandshake = 22
	tlsMajorVersion     = 3
	maxRecordPayload    = 1 << 14
	handshakeTypeHello  = 1
	extensionSNI        = 0
	extensionALPN       = 16
	extensionECH        = 0xfe0d
	minimumHelloBytes   = 4
)

var (
	ErrNotTLS    = errors.New("不是 TLS ClientHello")
	ErrReadLimit = errors.New("ClientHello 超过读取上限")
	ErrMalformed = errors.New("ClientHello 格式错误")
)

type Hello struct {
	ServerName string
	ALPN       []string
	ECH        bool
}

func ReadClientHello(conn net.Conn, timeout time.Duration, limit int) (Hello, []byte, error) {
	if conn == nil {
		return Hello{}, nil, fmt.Errorf("%w: 连接为空", ErrMalformed)
	}
	if timeout <= 0 || limit < recordHeaderSize {
		return Hello{}, nil, fmt.Errorf("%w: 读取参数非法", ErrMalformed)
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return Hello{}, nil, fmt.Errorf("设置首部读取超时: %w", err)
	}
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()
	return readHello(conn, limit)
}

func readHello(conn io.Reader, limit int) (Hello, []byte, error) {
	raw := make([]byte, 0, min(limit, maxRecordPayload))
	handshake := make([]byte, 0, min(limit, maxRecordPayload))
	for {
		header := make([]byte, recordHeaderSize)
		if err := readLimited(conn, header, &raw, limit); err != nil {
			return Hello{}, raw, fmt.Errorf("读取 TLS record 首部: %w", err)
		}
		if header[0] != recordTypeHandshake {
			return Hello{}, raw, fmt.Errorf("%w: record 类型 %d", ErrNotTLS, header[0])
		}
		if header[1] != tlsMajorVersion || header[2] > latestTLSVersionMinor {
			return Hello{}, raw, fmt.Errorf("%w: record 版本 %d.%d", ErrNotTLS, header[1], header[2])
		}
		length := int(binary.BigEndian.Uint16(header[3:]))
		if length <= 0 || length > maxRecordPayload {
			return Hello{}, raw, fmt.Errorf("%w: record 长度 %d", ErrMalformed, length)
		}
		if len(raw)+length > limit {
			return Hello{}, raw, ErrReadLimit
		}
		payload := make([]byte, length)
		if err := readLimited(conn, payload, &raw, limit); err != nil {
			return Hello{}, raw, fmt.Errorf("读取 TLS record 负载: %w", err)
		}
		handshake = append(handshake, payload...)
		if len(handshake) < minimumHelloBytes {
			continue
		}
		if handshake[0] != handshakeTypeHello {
			return Hello{}, raw, fmt.Errorf("%w: 首个握手类型 %d", ErrNotTLS, handshake[0])
		}
		bodyLength := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		total := minimumHelloBytes + bodyLength
		if total > limit {
			return Hello{}, raw, ErrReadLimit
		}
		if len(handshake) < total {
			continue
		}
		hello, err := parseHelloBody(handshake[minimumHelloBytes:total])
		if err != nil {
			return Hello{}, raw, err
		}
		return hello, raw, nil
	}
}

const latestTLSVersionMinor = 3

func readLimited(reader io.Reader, buf []byte, raw *[]byte, limit int) error {
	if len(*raw)+len(buf) > limit {
		return ErrReadLimit
	}
	n, err := io.ReadFull(reader, buf)
	*raw = append(*raw, buf[:n]...)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		return err
	}
	return nil
}

func parseHelloBody(body []byte) (Hello, error) {
	var hello Hello
	if len(body) < 2+32 {
		return hello, fmt.Errorf("%w: ClientHello 过短", ErrMalformed)
	}
	if body[0] != tlsMajorVersion {
		return hello, fmt.Errorf("%w: ClientHello 版本 %d", ErrNotTLS, body[0])
	}
	offset := 2 + 32
	sessionLen := int(body[offset])
	offset++
	if sessionLen > 32 || offset+sessionLen > len(body) {
		return hello, fmt.Errorf("%w: session_id", ErrMalformed)
	}
	offset += sessionLen
	if offset+2 > len(body) {
		return hello, fmt.Errorf("%w: cipher_suites 长度", ErrMalformed)
	}
	cipherLen := int(binary.BigEndian.Uint16(body[offset:]))
	offset += 2
	if cipherLen == 0 || cipherLen%2 != 0 || offset+cipherLen > len(body) {
		return hello, fmt.Errorf("%w: cipher_suites", ErrMalformed)
	}
	offset += cipherLen
	if offset+1 > len(body) {
		return hello, fmt.Errorf("%w: compression_methods", ErrMalformed)
	}
	compressionLen := int(body[offset])
	offset++
	if compressionLen == 0 || offset+compressionLen > len(body) {
		return hello, fmt.Errorf("%w: compression_methods", ErrMalformed)
	}
	offset += compressionLen
	if offset == len(body) {
		return hello, nil
	}
	if offset+2 > len(body) {
		return hello, fmt.Errorf("%w: extensions 长度", ErrMalformed)
	}
	extensionsLen := int(binary.BigEndian.Uint16(body[offset:]))
	offset += 2
	if offset+extensionsLen != len(body) {
		return hello, fmt.Errorf("%w: extensions 边界", ErrMalformed)
	}
	end := offset + extensionsLen
	seen := make(map[uint16]struct{})
	for offset < end {
		if offset+4 > end {
			return hello, fmt.Errorf("%w: extension 首部", ErrMalformed)
		}
		kind := binary.BigEndian.Uint16(body[offset:])
		length := int(binary.BigEndian.Uint16(body[offset+2:]))
		offset += 4
		if offset+length > end {
			return hello, fmt.Errorf("%w: extension 负载", ErrMalformed)
		}
		data := body[offset : offset+length]
		offset += length
		switch kind {
		case extensionSNI, extensionALPN, extensionECH:
			if _, exists := seen[kind]; exists {
				return hello, fmt.Errorf("%w: 重复 extension %d", ErrMalformed, kind)
			}
			seen[kind] = struct{}{}
		}
		switch kind {
		case extensionSNI:
			name, err := parseSNI(data)
			if err != nil {
				return hello, err
			}
			hello.ServerName = name
		case extensionALPN:
			protocols, err := parseALPN(data)
			if err != nil {
				return hello, err
			}
			hello.ALPN = protocols
		case extensionECH:
			hello.ECH = true
		}
	}
	return hello, nil
}

func parseSNI(data []byte) (string, error) {
	if len(data) < 2 {
		return "", fmt.Errorf("%w: SNI 长度", ErrMalformed)
	}
	listLen := int(binary.BigEndian.Uint16(data))
	if listLen != len(data)-2 {
		return "", fmt.Errorf("%w: SNI 列表边界", ErrMalformed)
	}
	offset := 2
	var host string
	for offset < len(data) {
		if offset+3 > len(data) {
			return "", fmt.Errorf("%w: SNI 条目", ErrMalformed)
		}
		nameType := data[offset]
		nameLen := int(binary.BigEndian.Uint16(data[offset+1:]))
		offset += 3
		if nameLen == 0 || offset+nameLen > len(data) {
			return "", fmt.Errorf("%w: SNI 主机长度", ErrMalformed)
		}
		nameBytes := data[offset : offset+nameLen]
		offset += nameLen
		if nameType != 0 {
			continue
		}
		if host != "" {
			return "", fmt.Errorf("%w: 多个 SNI host_name", ErrMalformed)
		}
		for _, b := range nameBytes {
			if b < 0x21 || b > 0x7e {
				return "", fmt.Errorf("%w: SNI 非可打印 ASCII", ErrMalformed)
			}
		}
		host = string(nameBytes)
	}
	return host, nil
}

func parseALPN(data []byte) ([]string, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("%w: ALPN 长度", ErrMalformed)
	}
	listLen := int(binary.BigEndian.Uint16(data))
	if listLen != len(data)-2 || listLen == 0 {
		return nil, fmt.Errorf("%w: ALPN 列表边界", ErrMalformed)
	}
	offset := 2
	protocols := make([]string, 0, 2)
	for offset < len(data) {
		length := int(data[offset])
		offset++
		if length == 0 || offset+length > len(data) {
			return nil, fmt.Errorf("%w: ALPN 协议长度", ErrMalformed)
		}
		protocols = append(protocols, string(data[offset:offset+length]))
		offset += length
	}
	return protocols, nil
}
