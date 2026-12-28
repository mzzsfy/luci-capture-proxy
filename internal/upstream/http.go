package upstream

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

const (
	maxConnectResponseBytes = 64 << 10
	connectReadBufferBytes  = 4 << 10
)

func establishHTTPProxyTunnel(ctx context.Context, raw net.Conn, settings proxySettings, targetHost string, targetPort int) (net.Conn, error) {
	conn := raw
	if settings.scheme == config.SchemeHTTPS {
		tlsConn := tls.Client(raw, settings.tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, proxyTLSHandshakeError(settings, err)
		}
		conn = tlsConn
	}
	return connectThroughHTTPProxy(conn, settings, targetHost, targetPort)
}

func proxyTLSHandshakeError(settings proxySettings, err error) error {
	kind := KindProxyTLSHandshake
	if isCertificateVerificationError(err) {
		kind = KindProxyTLSVerify
	}
	return &Error{
		Kind: kind,
		Err:  fmt.Errorf("与代理 %s 进行 TLS 握手失败: %w", settings.address(), err),
	}
}

func isCertificateVerificationError(err error) bool {
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return true
	}
	var hostname x509.HostnameError
	if errors.As(err, &hostname) {
		return true
	}
	var invalid x509.CertificateInvalidError
	return errors.As(err, &invalid)
}

func connectThroughHTTPProxy(conn net.Conn, settings proxySettings, targetHost string, targetPort int) (net.Conn, error) {
	authority := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	request := buildConnectRequest(authority, settings.credentials)
	if err := writeFull(conn, []byte(request)); err != nil {
		return nil, &Error{
			Kind: KindProxyConnect,
			Err:  fmt.Errorf("向代理 %s 发送 CONNECT %s 失败: %w", settings.address(), authority, err),
		}
	}
	limited := &io.LimitedReader{R: conn, N: maxConnectResponseBytes}
	buffered := bufio.NewReaderSize(limited, connectReadBufferBytes)
	response, err := http.ReadResponse(buffered, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, &Error{
			Kind: KindProxyConnect,
			Err:  fmt.Errorf("读取代理 %s 的 CONNECT %s 响应失败: %w", settings.address(), authority, err),
		}
	}
	if response.StatusCode < http.StatusOK || response.StatusCode > http.StatusMultipleChoices-1 {
		return nil, &Error{
			Kind: KindProxyConnect,
			Err:  fmt.Errorf("代理 %s 拒绝 CONNECT %s: %s", settings.address(), authority, response.Status),
		}
	}
	// 响应头读取阶段限制读取量，成功后放开，隧道数据不受该限制。
	limited.N = math.MaxInt64
	if buffered.Buffered() == 0 {
		return conn, nil
	}
	return &bufferedConn{Conn: conn, reader: buffered}, nil
}

func buildConnectRequest(authority string, creds credentials) string {
	var builder strings.Builder
	builder.WriteString("CONNECT ")
	builder.WriteString(authority)
	builder.WriteString(" HTTP/1.1\r\nHost: ")
	builder.WriteString(authority)
	builder.WriteString("\r\n")
	if creds.present() {
		builder.WriteString("Proxy-Authorization: Basic ")
		builder.WriteString(base64.StdEncoding.EncodeToString([]byte(creds.username + ":" + creds.password)))
		builder.WriteString("\r\n")
	}
	builder.WriteString("\r\n")
	return builder.String()
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func writeFull(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
