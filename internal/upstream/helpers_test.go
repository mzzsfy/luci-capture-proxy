package upstream_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/upstream"
)

const defaultDialTimeout = 5 * time.Second

type testServer struct {
	Host       string
	Port       int
	ln         net.Listener
	wg         sync.WaitGroup
	mu         sync.Mutex
	errs       []error
	conns      map[net.Conn]struct{}
	acceptDone chan struct{}
	closing    bool
}

func startTestServer(t *testing.T, tlsConfig *tls.Config, handler func(net.Conn) error) *testServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听测试代理失败: %v", err)
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		listener.Close()
		t.Fatalf("解析测试代理地址失败: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		listener.Close()
		t.Fatalf("解析测试代理端口失败: %v", err)
	}
	server := &testServer{
		Host:       host,
		Port:       port,
		ln:         listener,
		conns:      make(map[net.Conn]struct{}),
		acceptDone: make(chan struct{}),
	}
	t.Cleanup(func() {
		server.ln.Close()
		<-server.acceptDone
		server.mu.Lock()
		server.closing = true
		for conn := range server.conns {
			conn.Close()
		}
		server.mu.Unlock()
		server.wg.Wait()
		server.mu.Lock()
		errs := append([]error(nil), server.errs...)
		server.mu.Unlock()
		for _, err := range errs {
			t.Errorf("测试代理处理连接失败: %v", err)
		}
	})
	go server.serve(handler)
	return server
}

func (s *testServer) serve(handler func(net.Conn) error) {
	defer close(s.acceptDone)
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
				conn.Close()
			}()
			if err := handler(conn); err != nil {
				s.mu.Lock()
				if !s.closing {
					s.errs = append(s.errs, err)
				}
				s.mu.Unlock()
			}
		}()
	}
}

func proxyConfig(scheme string, server *testServer) config.Upstream {
	return config.Upstream{Scheme: scheme, Host: server.Host, Port: server.Port}
}

func basicAuthValue(username, password string) string {
	credentials := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	return "Basic " + credentials
}

func assertNoSecret(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("期望返回错误")
	}
	message := err.Error()
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if strings.Contains(message, secret) {
			t.Errorf("错误信息包含敏感内容 %q: %v", secret, err)
		}
	}
}

type readerConn struct {
	net.Conn
	reader io.Reader
}

func (c *readerConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func readCONNECT(conn net.Conn) (*http.Request, net.Conn, error) {
	buffered := bufio.NewReader(conn)
	req, err := http.ReadRequest(buffered)
	if err != nil {
		return nil, nil, fmt.Errorf("读取 CONNECT 请求: %w", err)
	}
	return req, &readerConn{Conn: conn, reader: buffered}, nil
}

func echoTunnel(conn net.Conn) error {
	if _, err := io.Copy(conn, conn); err != nil {
		return fmt.Errorf("回显隧道数据: %w", err)
	}
	return nil
}

func readExact(conn net.Conn, want string) error {
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if string(buf) != want {
		return fmt.Errorf("读取到 %q，期望 %q", buf, want)
	}
	return nil
}

func readSOCKS5Greeting(conn net.Conn) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, fmt.Errorf("读取 SOCKS5 问候: %w", err)
	}
	if head[0] != 5 {
		return nil, fmt.Errorf("SOCKS5 问候版本非法: %d", head[0])
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return nil, fmt.Errorf("读取 SOCKS5 认证方法: %w", err)
	}
	return methods, nil
}

type socksRequest struct {
	atyp byte
	host string
	port int
}

func readSOCKS5Request(conn net.Conn) (socksRequest, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return socksRequest{}, fmt.Errorf("读取 SOCKS5 请求: %w", err)
	}
	if head[0] != 5 {
		return socksRequest{}, fmt.Errorf("SOCKS5 请求版本非法: %d", head[0])
	}
	if head[1] != 1 {
		return socksRequest{}, fmt.Errorf("SOCKS5 命令不是 CONNECT: %d", head[1])
	}
	if head[2] != 0 {
		return socksRequest{}, fmt.Errorf("SOCKS5 保留字节非法: %d", head[2])
	}
	request := socksRequest{atyp: head[3]}
	switch head[3] {
	case 1:
		addr := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return socksRequest{}, fmt.Errorf("读取 SOCKS5 IPv4 地址: %w", err)
		}
		request.host = net.IP(addr).String()
	case 4:
		addr := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return socksRequest{}, fmt.Errorf("读取 SOCKS5 IPv6 地址: %w", err)
		}
		request.host = net.IP(addr).String()
	case 3:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return socksRequest{}, fmt.Errorf("读取 SOCKS5 域名长度: %w", err)
		}
		name := make([]byte, int(length[0]))
		if _, err := io.ReadFull(conn, name); err != nil {
			return socksRequest{}, fmt.Errorf("读取 SOCKS5 域名: %w", err)
		}
		request.host = string(name)
	default:
		return socksRequest{}, fmt.Errorf("SOCKS5 地址类型非法: %d", head[3])
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return socksRequest{}, fmt.Errorf("读取 SOCKS5 端口: %w", err)
	}
	request.port = int(binary.BigEndian.Uint16(port))
	return request, nil
}

func readSOCKS5UserPass(conn net.Conn) (string, string, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", "", fmt.Errorf("读取 SOCKS5 认证请求: %w", err)
	}
	if head[0] != 1 {
		return "", "", fmt.Errorf("SOCKS5 认证版本非法: %d", head[0])
	}
	username := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, username); err != nil {
		return "", "", fmt.Errorf("读取 SOCKS5 用户名: %w", err)
	}
	length := make([]byte, 1)
	if _, err := io.ReadFull(conn, length); err != nil {
		return "", "", fmt.Errorf("读取 SOCKS5 密码长度: %w", err)
	}
	password := make([]byte, int(length[0]))
	if _, err := io.ReadFull(conn, password); err != nil {
		return "", "", fmt.Errorf("读取 SOCKS5 密码: %w", err)
	}
	return string(username), string(password), nil
}

func writeSOCKS5Success(conn net.Conn) error {
	_, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	return err
}

func containsByte(values []byte, want byte) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

type testPKI struct {
	caPEM      string
	serverCert tls.Certificate
}

func randomSerial(t *testing.T) *big.Int {
	t.Helper()
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		t.Fatalf("生成证书序列号失败: %v", err)
	}
	return serial
}

func newTestPKI(t *testing.T, dnsNames []string, ips []net.IP) testPKI {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成测试 CA 私钥失败: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          randomSerial(t),
		Subject:               pkix.Name{CommonName: "上游代理测试 CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("签发测试 CA 失败: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("解析测试 CA 失败: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成测试代理私钥失败: %v", err)
	}
	commonName := "test proxy"
	if len(dnsNames) > 0 {
		commonName = dnsNames[0]
	} else if len(ips) > 0 {
		commonName = ips[0].String()
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("签发测试代理证书失败: %v", err)
	}
	return testPKI{
		caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		serverCert: tls.Certificate{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		},
	}
}

func tlsServerConfig(pki testPKI, sniRecords chan<- string) *tls.Config {
	cfg := &tls.Config{Certificates: []tls.Certificate{pki.serverCert}}
	if sniRecords != nil {
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case sniRecords <- hello.ServerName:
			default:
			}
			return nil, nil
		}
	}
	return cfg
}

func waitResult(t *testing.T, results <-chan dialResult, timeout time.Duration) dialResult {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(timeout):
		t.Fatal("等待 DialTunnel 返回超时")
		return dialResult{}
	}
}

type dialResult struct {
	conn net.Conn
	err  error
}

func dialAsync(ctx context.Context, proxy config.Upstream, target upstream.Target, defaultTimeout time.Duration) <-chan dialResult {
	results := make(chan dialResult, 1)
	go func() {
		conn, err := upstream.DialTunnel(ctx, proxy, target, defaultTimeout)
		results <- dialResult{conn: conn, err: err}
	}()
	return results
}
