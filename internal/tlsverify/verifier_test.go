package tlsverify

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugins/tlsaia"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugins/tlsemudhra"
)

var (
	testNow  = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	serialNo atomic.Int64
)

type authority struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func nextSerial() *big.Int {
	return big.NewInt(serialNo.Add(1))
}

func newKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func issueCert(t *testing.T, template, parent *x509.Certificate, signer crypto.Signer, publicKey crypto.PublicKey) *x509.Certificate {
	t.Helper()
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newAuthority(t *testing.T, cn string, notBefore, notAfter time.Time) authority {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	cert := issueCert(t, template, template, key, key.Public())
	return authority{cert: cert, key: key}
}

func newIntermediate(t *testing.T, cn string, parent authority, notBefore, notAfter time.Time, aia ...string) authority {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		IssuingCertificateURL: aia,
	}
	cert := issueCert(t, template, parent.cert, parent.key, key.Public())
	return authority{cert: cert, key: key}
}

func newLeaf(t *testing.T, parent authority, dnsNames []string, ips []net.IP, notBefore, notAfter time.Time, aia ...string) authority {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: "leaf"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		IssuingCertificateURL: aia,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	cert := issueCert(t, template, parent.cert, parent.key, key.Public())
	return authority{cert: cert, key: key}
}

func rootsOf(t *testing.T, certs ...*x509.Certificate) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return pool
}

func newVerifier(t *testing.T, roots *x509.CertPool, plugins []plugin.Active, observer plugin.Observer) *Verifier {
	t.Helper()
	v, err := New(Config{
		Roots:    roots,
		Now:      func() time.Time { return testNow },
		Plugins:  plugins,
		Observer: observer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type fakeHost struct {
	mu        sync.Mutex
	calls     []string
	responses map[string][]byte
	err       error
}

func (h *fakeHost) FetchAIA(ctx context.Context, rawURL string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, rawURL)
	if h.err != nil {
		return nil, h.err
	}
	if data, ok := h.responses[rawURL]; ok {
		return data, nil
	}
	return nil, fmt.Errorf("未预期 AIA URL: %s", rawURL)
}

func (h *fakeHost) callCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.calls)
}

type chainPlugin struct {
	mu    sync.Mutex
	certs []*x509.Certificate
	err   error
	calls []plugin.ChainRequest
}

func (p *chainPlugin) ProvideChain(ctx context.Context, req plugin.ChainRequest) ([]*x509.Certificate, error) {
	p.mu.Lock()
	p.calls = append(p.calls, req)
	p.mu.Unlock()
	return p.certs, p.err
}

func (p *chainPlugin) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

type constraintPlugin struct {
	mu         sync.Mutex
	err        error
	emitUnsafe bool
	calls      int
}

func (p *constraintPlugin) Check(ctx context.Context, req plugin.ConstraintRequest) error {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	if p.emitUnsafe && req.Observer != nil {
		req.Observer.Observe(plugin.Event{Kind: plugin.EventUnsafeCompatAllowed, Host: req.Hostname, PluginID: "constraint"})
	}
	return p.err
}

func (p *constraintPlugin) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func active(id string, instance any) plugin.Active {
	return plugin.Active{Definition: plugin.Definition{ID: id}, Instance: instance}
}

type eventRecorder struct {
	mu     sync.Mutex
	events []plugin.Event
}

func (r *eventRecorder) Observe(event plugin.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *eventRecorder) kinds() []plugin.EventKind {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]plugin.EventKind, 0, len(r.events))
	for _, event := range r.events {
		out = append(out, event.Kind)
	}
	return out
}

func TestVerifySuccess(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	recorder := &eventRecorder{}
	constraint := &constraintPlugin{}
	v := newVerifier(t, rootsOf(t, root.cert), []plugin.Active{active("guard", constraint)}, recorder)

	result, err := v.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.VerifiedChains) != 1 || len(result.AddedIntermediates) != 0 {
		t.Fatalf("结果错误: %+v", result)
	}
	if constraint.callCount() != 1 {
		t.Fatalf("约束调用次数 = %d", constraint.callCount())
	}
	if got := v.Stats(); got.Verified != 1 || got.Failed != 0 {
		t.Fatalf("统计错误: %+v", got)
	}
	events := recorder.kinds()
	if len(events) == 0 || events[len(events)-1] != plugin.EventVerifySucceeded {
		t.Fatalf("事件 = %v", events)
	}
}

func TestVerifyMissingChainFails(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	v := newVerifier(t, rootsOf(t, root.cert), nil, nil)

	_, err := v.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert}, nil, nil)
	if err == nil {
		t.Fatal("缺中间证书应失败")
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("错误应为未知权威: %v", err)
	}
	if got := v.Stats(); got.Verified != 0 || got.Failed != 1 {
		t.Fatalf("统计错误: %+v", got)
	}
}

func TestVerifyChainProviderSupplements(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour), "http://aia.test/leaf")
	provider := &chainPlugin{certs: []*x509.Certificate{inter.cert}}
	host := &fakeHost{responses: map[string][]byte{"http://aia.test/leaf": inter.cert.Raw}}
	recorder := &eventRecorder{}
	v := newVerifier(t, rootsOf(t, root.cert), []plugin.Active{active("tls_aia", provider)}, recorder)

	result, err := v.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert}, nil, host)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.AddedIntermediates) != 1 || result.AddedIntermediates[0] != inter.cert {
		t.Fatalf("补充证书错误: %+v", result.AddedIntermediates)
	}
	if provider.callCount() != 1 {
		t.Fatalf("提供者调用次数 = %d", provider.callCount())
	}
	req := provider.calls[0]
	if req.Hostname != "example.com" || len(req.Certs) != 1 || req.Certs[0] != leaf.cert || req.Host != host {
		t.Fatalf("提供者请求错误: %+v", req)
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(req.Err, &unknown) {
		t.Fatalf("提供者应收到未知权威错误: %v", req.Err)
	}
	stats := v.Stats()
	if stats.ChainRequests != 1 || stats.ChainSupplied != 1 || stats.Verified != 1 {
		t.Fatalf("统计错误: %+v", stats)
	}
	if host.callCount() != 0 {
		t.Fatal("校验器不应自行调用 Host")
	}
}

func TestVerifyOtherFailuresDoNotInvokeChainProvider(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	provider := &chainPlugin{certs: []*x509.Certificate{inter.cert}}
	constraint := &constraintPlugin{}
	v := newVerifier(t, rootsOf(t, root.cert), []plugin.Active{active("aia", provider), active("guard", constraint)}, nil)

	_, err := v.Verify(context.Background(), "other.example", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil)
	if err == nil {
		t.Fatal("主机名不匹配应失败")
	}
	var hostErr x509.HostnameError
	if !errors.As(err, &hostErr) {
		t.Fatalf("错误应为主机名不匹配: %v", err)
	}
	if provider.callCount() != 0 {
		t.Fatal("非缺链失败不应调用链补充")
	}
	if constraint.callCount() != 0 {
		t.Fatal("标准校验失败不应调用约束")
	}
}

func TestVerifyProviderRootDoesNotTrust(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	provider := &chainPlugin{certs: []*x509.Certificate{root.cert}}
	v := newVerifier(t, rootsOf(t), []plugin.Active{active("aia", provider)}, nil)

	_, err := v.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert}, nil, nil)
	if err == nil {
		t.Fatal("补充根证书到中间池不应建立信任")
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("错误应为未知权威: %v", err)
	}
}

func TestVerifyChainProvidersOrderedAndAggregated(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	interA := newIntermediate(t, "inter-a", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	interB := newIntermediate(t, "inter-b", interA, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, interB, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	second := &chainPlugin{certs: []*x509.Certificate{interA.cert}}
	first := &chainPlugin{certs: []*x509.Certificate{interB.cert}}
	v := newVerifier(t, rootsOf(t, root.cert), []plugin.Active{active("z_second", second), active("a_first", first)}, nil)

	if _, err := v.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if first.callCount() != 1 || second.callCount() != 1 {
		t.Fatalf("提供者调用次数 = %d/%d", first.callCount(), second.callCount())
	}
	if got := v.Stats(); got.ChainRequests != 2 || got.ChainSupplied != 2 {
		t.Fatalf("统计错误: %+v", got)
	}
}

func TestVerifyConstraintsOrderedAndDenialShortCircuits(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	allow := &constraintPlugin{}
	deny := &constraintPlugin{err: errors.New("拒绝")}
	recorder := &eventRecorder{}
	v := newVerifier(t, rootsOf(t, root.cert), []plugin.Active{active("z_deny", deny), active("a_allow", allow)}, recorder)

	_, err := v.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil)
	if err == nil {
		t.Fatal("约束拒绝应导致失败")
	}
	if allow.callCount() != 1 || deny.callCount() != 1 {
		t.Fatalf("约束调用次数 = %d/%d", allow.callCount(), deny.callCount())
	}
	stats := v.Stats()
	if stats.ConstraintRejections != 1 || stats.Failed != 1 || stats.Verified != 0 {
		t.Fatalf("统计错误: %+v", stats)
	}
	events := recorder.kinds()
	foundRejected := false
	for _, kind := range events {
		if kind == plugin.EventConstraintRejected {
			foundRejected = true
		}
	}
	if !foundRejected {
		t.Fatalf("事件缺少约束拒绝: %v", events)
	}

	shortCircuit := &constraintPlugin{err: errors.New("先拒绝")}
	never := &constraintPlugin{}
	v2 := newVerifier(t, rootsOf(t, root.cert), []plugin.Active{active("a_deny", shortCircuit), active("b_never", never)}, nil)
	if _, err := v2.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil); err == nil {
		t.Fatal("应失败")
	}
	if never.callCount() != 0 {
		t.Fatal("拒绝后不应继续调用后续约束")
	}
}

func TestVerifyUnsafeEventCounted(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	guard := &constraintPlugin{emitUnsafe: true}
	recorder := &eventRecorder{}
	v := newVerifier(t, rootsOf(t, root.cert), []plugin.Active{active("guard", guard)}, recorder)
	if _, err := v.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := v.Stats(); got.UnsafeCompatAllows != 1 {
		t.Fatalf("风险统计错误: %+v", got)
	}
	found := false
	for _, kind := range recorder.kinds() {
		if kind == plugin.EventUnsafeCompatAllowed {
			found = true
		}
	}
	if !found {
		t.Fatal("外部观测器未收到风险事件")
	}
}

func TestVerifyUsesInjectedClock(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-2*time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-2*time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-2*time.Hour), testNow.Add(time.Minute))
	v := newVerifier(t, rootsOf(t, root.cert), nil, nil)
	if _, err := v.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil); err != nil {
		t.Fatal(err)
	}
	expired, err := New(Config{Roots: rootsOf(t, root.cert), Now: func() time.Time { return testNow.Add(2 * time.Minute) }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := expired.Verify(context.Background(), "example.com", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil); err == nil {
		t.Fatal("注入时钟过期后应失败")
	}
}

func TestVerifyFromRawCertsAndRejectsBadInput(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	v := newVerifier(t, rootsOf(t, root.cert), nil, nil)
	raw := [][]byte{leaf.cert.Raw, inter.cert.Raw}
	if _, err := v.Verify(context.Background(), "example.com", nil, raw, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), "example.com", nil, [][]byte{{1, 2, 3}}, nil); err == nil {
		t.Fatal("非法 raw 证书应失败")
	}
	if _, err := v.Verify(context.Background(), "", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil); err == nil {
		t.Fatal("空主机名应失败")
	}
	if _, err := v.Verify(context.Background(), "example.com", nil, nil, nil); err == nil {
		t.Fatal("无证书应失败")
	}
}

func TestNewRejectsInvalidPluginList(t *testing.T) {
	if _, err := New(Config{Plugins: []plugin.Active{{Definition: plugin.Definition{ID: "a"}, Instance: nil}}}); err == nil {
		t.Fatal("空实例应失败")
	}
	if _, err := New(Config{Plugins: []plugin.Active{active("", &constraintPlugin{})}}); err == nil {
		t.Fatal("空 ID 应失败")
	}
	if _, err := New(Config{Plugins: []plugin.Active{active("same", &constraintPlugin{}), active("same", &constraintPlugin{})}}); err == nil {
		t.Fatal("重复 ID 应失败")
	}
}

func drainHandshake(t *testing.T, serverName string, serverChain [][]byte, serverKey crypto.Signer, configure func(*tls.Config)) error {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		serverTLS := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: serverChain, PrivateKey: serverKey}},
		})
		serverErr <- serverTLS.Handshake()
	}()
	rawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	clientConfig := &tls.Config{}
	if configure != nil {
		configure(clientConfig)
	} else {
		clientConfig.ServerName = serverName
	}
	clientTLS := tls.Client(rawConn, clientConfig)
	defer clientTLS.Close()
	err = clientTLS.Handshake()
	if err != nil {
		clientTLS.Close()
		rawConn.Close()
		select {
		case <-serverErr:
		case <-time.After(5 * time.Second):
		}
		return err
	}
	select {
	case err := <-serverErr:
		if err != nil {
			return fmt.Errorf("服务端握手失败: %w", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("服务端握手超时")
	}
	return nil
}

func TestTLSHandshakeSuccessAndFailures(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	chain := [][]byte{leaf.cert.Raw, inter.cert.Raw}
	roots := rootsOf(t, root.cert)
	v := newVerifier(t, roots, nil, nil)

	t.Run("合格证书", func(t *testing.T) {
		err := drainHandshake(t, "example.com", chain, leaf.key, func(cfg *tls.Config) {
			cfg.ServerName = "example.com"
			*cfg = *v.TLSConfig(cfg, "example.com", nil)
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("主机名不匹配", func(t *testing.T) {
		err := drainHandshake(t, "other.example", chain, leaf.key, func(cfg *tls.Config) {
			cfg.ServerName = "other.example"
			*cfg = *v.TLSConfig(cfg, "other.example", nil)
		})
		if err == nil {
			t.Fatal("主机名不匹配应失败")
		}
	})
	t.Run("缺中间证书且未启用补链", func(t *testing.T) {
		err := drainHandshake(t, "example.com", [][]byte{leaf.cert.Raw}, leaf.key, func(cfg *tls.Config) {
			cfg.ServerName = "example.com"
			*cfg = *v.TLSConfig(cfg, "example.com", nil)
		})
		if err == nil {
			t.Fatal("缺链应失败")
		}
	})
	t.Run("约束否决", func(t *testing.T) {
		guard := &constraintPlugin{err: errors.New("策略拒绝")}
		denyV := newVerifier(t, roots, []plugin.Active{active("guard", guard)}, nil)
		err := drainHandshake(t, "example.com", chain, leaf.key, func(cfg *tls.Config) {
			cfg.ServerName = "example.com"
			*cfg = *denyV.TLSConfig(cfg, "example.com", nil)
		})
		if err == nil {
			t.Fatal("约束否决应失败")
		}
		if guard.callCount() != 1 {
			t.Fatalf("约束调用次数 = %d", guard.callCount())
		}
	})
}

func TestTLSHandshakeIPSan(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, nil, []net.IP{net.ParseIP("127.0.0.1")}, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	v := newVerifier(t, rootsOf(t, root.cert), nil, nil)
	err := drainHandshake(t, "127.0.0.1", [][]byte{leaf.cert.Raw, inter.cert.Raw}, leaf.key, func(cfg *tls.Config) {
		cfg.ServerName = "127.0.0.1"
		*cfg = *v.TLSConfig(cfg, "127.0.0.1", nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), "127.0.0.1", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), "127.0.0.2", []*x509.Certificate{leaf.cert, inter.cert}, nil, nil); err == nil {
		t.Fatal("错误 IP 应失败")
	}
}

func TestTLSHandshakeWithAIAChainRepair(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	const aiaURL = "http://aia.test/inter"
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour), aiaURL)
	dataDir := t.TempDir()
	dataPath := filepath.Join(dataDir, "tls_aia", "data.json")
	if err := os.MkdirAll(filepath.Dir(dataPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataPath, []byte(`{"version":"1","source":"测试","data":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	active, err := tlsaia.Definition().Build(nil, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	host := &fakeHost{responses: map[string][]byte{aiaURL: inter.cert.Raw}}
	recorder := &eventRecorder{}
	v, err := New(Config{
		Roots:    rootsOf(t, root.cert),
		Now:      func() time.Time { return testNow },
		Plugins:  []plugin.Active{active},
		Observer: recorder,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = drainHandshake(t, "example.com", [][]byte{leaf.cert.Raw}, leaf.key, func(cfg *tls.Config) {
		cfg.ServerName = "example.com"
		*cfg = *v.TLSConfig(cfg, "example.com", host)
	})
	if err != nil {
		t.Fatalf("AIA 补链后握手应成功: %v", err)
	}
	if host.callCount() != 1 || host.calls[0] != aiaURL {
		t.Fatalf("AIA 调用错误: %v", host.calls)
	}
	stats := v.Stats()
	if stats.ChainRequests != 1 || stats.ChainSupplied != 1 || stats.Verified != 1 {
		t.Fatalf("统计错误: %+v", stats)
	}
	events := recorder.kinds()
	if len(events) == 0 || events[len(events)-1] != plugin.EventVerifySucceeded {
		t.Fatalf("事件错误: %v", events)
	}

	disabledActive, err := tlsaia.Definition().Build(nil, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	disabled := newVerifier(t, rootsOf(t, root.cert), []plugin.Active{disabledActive}, nil)
	err = drainHandshake(t, "example.com", [][]byte{leaf.cert.Raw}, leaf.key, func(cfg *tls.Config) {
		cfg.ServerName = "example.com"
		*cfg = *disabled.TLSConfig(cfg, "example.com", nil)
	})
	if err == nil {
		t.Fatal("禁用 AIA 取链时缺链应失败")
	}
}

func spkiHex(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func buildEmudhra(t *testing.T, dataDir, params string, banned *x509.Certificate) plugin.Active {
	t.Helper()
	dataPath := filepath.Join(dataDir, "tls_emudhra", "data.json")
	if err := os.MkdirAll(filepath.Dir(dataPath), 0o700); err != nil {
		t.Fatal(err)
	}
	content := fmt.Sprintf(`{"version":"1","source":"测试","data":{"banned_spki_sha256":["%s"],"removed_root_spki_sha256":[]}}`, spkiHex(banned))
	if err := os.WriteFile(dataPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	active, err := tlsemudhra.Definition().Build([]byte(params), dataDir)
	if err != nil {
		t.Fatal(err)
	}
	return active
}

func TestTLSHandshakeWithEmudhraGuard(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	inter := newIntermediate(t, "inter", root, testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	leaf := newLeaf(t, inter, []string{"example.com"}, nil, testNow.Add(-time.Hour), testNow.Add(12*time.Hour))
	chain := [][]byte{leaf.cert.Raw, inter.cert.Raw}
	roots := rootsOf(t, root.cert)

	t.Run("默认拒绝移除根", func(t *testing.T) {
		active := buildEmudhra(t, t.TempDir(), `{}`, root.cert)
		recorder := &eventRecorder{}
		v, err := New(Config{Roots: roots, Now: func() time.Time { return testNow }, Plugins: []plugin.Active{active}, Observer: recorder})
		if err != nil {
			t.Fatal(err)
		}
		err = drainHandshake(t, "example.com", chain, leaf.key, func(cfg *tls.Config) {
			cfg.ServerName = "example.com"
			*cfg = *v.TLSConfig(cfg, "example.com", nil)
		})
		if err == nil {
			t.Fatal("命中移除根应拒绝")
		}
		if stats := v.Stats(); stats.ConstraintRejections != 1 || stats.Failed != 1 {
			t.Fatalf("统计错误: %+v", stats)
		}
	})

	t.Run("兼容 pin 放行与不匹配拒绝", func(t *testing.T) {
		allowParams := fmt.Sprintf(`{"compat":[{"pattern":"example.com","pin_sha256":"%s"}]}`, spkiHex(leaf.cert))
		active := buildEmudhra(t, t.TempDir(), allowParams, root.cert)
		v, err := New(Config{Roots: roots, Now: func() time.Time { return testNow }, Plugins: []plugin.Active{active}})
		if err != nil {
			t.Fatal(err)
		}
		err = drainHandshake(t, "example.com", chain, leaf.key, func(cfg *tls.Config) {
			cfg.ServerName = "example.com"
			*cfg = *v.TLSConfig(cfg, "example.com", nil)
		})
		if err != nil {
			t.Fatalf("pin 匹配应放行: %v", err)
		}

		mismatchParams := fmt.Sprintf(`{"compat":[{"pattern":"example.com","pin_sha256":"%s"}]}`, spkiHex(inter.cert))
		active = buildEmudhra(t, t.TempDir(), mismatchParams, root.cert)
		v, err = New(Config{Roots: roots, Now: func() time.Time { return testNow }, Plugins: []plugin.Active{active}})
		if err != nil {
			t.Fatal(err)
		}
		err = drainHandshake(t, "example.com", chain, leaf.key, func(cfg *tls.Config) {
			cfg.ServerName = "example.com"
			*cfg = *v.TLSConfig(cfg, "example.com", nil)
		})
		if err == nil {
			t.Fatal("pin 不匹配应拒绝")
		}
	})

	t.Run("显式 unsafe 放行并统计风险", func(t *testing.T) {
		active := buildEmudhra(t, t.TempDir(), `{"compat":[{"pattern":"example.com","unsafe":true}]}`, root.cert)
		recorder := &eventRecorder{}
		v, err := New(Config{Roots: roots, Now: func() time.Time { return testNow }, Plugins: []plugin.Active{active}, Observer: recorder})
		if err != nil {
			t.Fatal(err)
		}
		err = drainHandshake(t, "example.com", chain, leaf.key, func(cfg *tls.Config) {
			cfg.ServerName = "example.com"
			*cfg = *v.TLSConfig(cfg, "example.com", nil)
		})
		if err != nil {
			t.Fatalf("显式 unsafe 应放行: %v", err)
		}
		if stats := v.Stats(); stats.UnsafeCompatAllows != 1 || stats.Verified != 1 {
			t.Fatalf("统计错误: %+v", stats)
		}
	})
}

func TestTLSConfigPreservesCallerFields(t *testing.T) {
	root := newAuthority(t, "root", testNow.Add(-time.Hour), testNow.Add(24*time.Hour))
	v := newVerifier(t, rootsOf(t, root.cert), nil, nil)
	base := &tls.Config{ServerName: "custom.example", NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12}
	got := v.TLSConfig(base, "example.com", nil)
	if got == base || base.InsecureSkipVerify {
		t.Fatal("TLSConfig 必须返回副本且不修改入参")
	}
	if got.ServerName != "custom.example" || len(got.NextProtos) != 1 || got.MinVersion != tls.VersionTLS12 {
		t.Fatalf("调用方字段丢失: %+v", got)
	}
	if !got.InsecureSkipVerify || got.VerifyConnection == nil {
		t.Fatal("TLSConfig 未安装完整校验")
	}
	got2 := v.TLSConfig(nil, "example.com", nil)
	if got2.ServerName != "example.com" {
		t.Fatalf("ServerName = %q", got2.ServerName)
	}
}
