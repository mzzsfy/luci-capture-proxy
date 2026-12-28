package tlsemudhra

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

var serial atomic.Int64

type testCert struct {
	cert *x509.Certificate
	hash string
}

func makeTestCert(t *testing.T, cn string) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return testCert{cert: cert, hash: strings.ToUpper(hex.EncodeToString(sum[:]))}
}

func dataContent(t *testing.T, banned, removed []testCert) string {
	t.Helper()
	payload := map[string]any{
		"banned_spki_sha256":       hashes(banned),
		"removed_root_spki_sha256": hashes(removed),
	}
	envelope := map[string]any{"version": "2026.1", "source": "测试", "data": payload}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func hashes(certs []testCert) []string {
	out := make([]string, 0, len(certs))
	for _, cert := range certs {
		out = append(out, cert.hash)
	}
	return out
}

func writeData(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newTestPlugin(t *testing.T, params string, data string) *Plugin {
	t.Helper()
	if params == "" {
		params = "{}"
	}
	instance, err := New(plugin.Config{Params: json.RawMessage(params), DataPath: writeData(t, data)})
	if err != nil {
		t.Fatal(err)
	}
	p, ok := instance.(*Plugin)
	if !ok {
		t.Fatalf("类型错误: %T", instance)
	}
	return p
}

type recorder struct {
	mu     sync.Mutex
	events []plugin.Event
}

func (r *recorder) Observe(event plugin.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recorder) list() []plugin.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]plugin.Event(nil), r.events...)
}

func TestDefinition(t *testing.T) {
	def := Definition()
	if def.ID != "tls_emudhra" || def.Name == "" || def.Version == "" || def.Description == "" || def.Source == "" {
		t.Fatalf("定义不完整: %+v", def)
	}
	if def.DataFile != "tls_emudhra/data.json" {
		t.Fatalf("DataFile = %q", def.DataFile)
	}
	if err := def.Validate(); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, builtin := range plugin.Builtins() {
		if builtin.ID == def.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("tls_emudhra 未注册")
	}
}

func TestNewRejectsBadData(t *testing.T) {
	cert := makeTestCert(t, "bad")
	cases := map[string]string{
		"缺 banned 数组":  fmt.Sprintf(`{"version":"1","source":"x","data":{"removed_root_spki_sha256":["%s"]}}`, cert.hash),
		"缺 removed 数组": fmt.Sprintf(`{"version":"1","source":"x","data":{"banned_spki_sha256":["%s"]}}`, cert.hash),
		"数组为 null":     `{"version":"1","source":"x","data":{"banned_spki_sha256":null,"removed_root_spki_sha256":[]}}`,
		"非法 hash 长度":   `{"version":"1","source":"x","data":{"banned_spki_sha256":["abc"],"removed_root_spki_sha256":[]}}`,
		"非法 hash 字符":   `{"version":"1","source":"x","data":{"banned_spki_sha256":["zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"],"removed_root_spki_sha256":[]}}`,
		"两列表重复":        fmt.Sprintf(`{"version":"1","source":"x","data":{"banned_spki_sha256":["%s"],"removed_root_spki_sha256":["%s"]}}`, cert.hash, strings.ToLower(cert.hash)),
		"同列表重复":        fmt.Sprintf(`{"version":"1","source":"x","data":{"banned_spki_sha256":["%s","%s"],"removed_root_spki_sha256":[]}}`, cert.hash, cert.hash),
		"未知数据字段":       `{"version":"1","source":"x","data":{"banned_spki_sha256":[],"removed_root_spki_sha256":[],"extra":1}}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(plugin.Config{Params: json.RawMessage(`{}`), DataPath: writeData(t, content)}); err == nil {
				t.Fatal("应拒绝非法数据")
			}
		})
	}
	valid := dataContent(t, nil, nil)
	if _, err := New(plugin.Config{Params: json.RawMessage(`{}`), DataPath: ""}); err == nil {
		t.Fatal("缺数据文件应失败")
	}
	badEnvelope := writeData(t, `{"version":"1","source":"x","data":{}}`)
	if _, err := New(plugin.Config{Params: json.RawMessage(`{}`), DataPath: badEnvelope}); err == nil {
		t.Fatal("缺数组应失败")
	}
	path := writeData(t, valid)
	if _, err := New(plugin.Config{Params: json.RawMessage(`{bad`), DataPath: path}); err == nil {
		t.Fatal("非法参数应失败")
	}
}

func TestNewRejectsBadCompat(t *testing.T) {
	validData := dataContent(t, nil, nil)
	pin := strings.Repeat("a", sha256.Size*2)
	shortPin := strings.Repeat("a", sha256.Size*2-1)
	params := map[string]string{
		"无 pin 无 unsafe": fmt.Sprintf(`{"compat":[{"pattern":"api.example.com"}]}`),
		"pin unsafe 同时":  fmt.Sprintf(`{"compat":[{"pattern":"api.example.com","pin_sha256":"%s","unsafe":true}]}`, pin),
		"pin 长度":         fmt.Sprintf(`{"compat":[{"pattern":"api.example.com","pin_sha256":"%s"}]}`, shortPin),
		"pin 非 hex":      `{"compat":[{"pattern":"api.example.com","pin_sha256":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}]}`,
		"pattern 非法":     fmt.Sprintf(`{"compat":[{"pattern":"*.","pin_sha256":"%s"}]}`, pin),
		"pattern 为 IP":   fmt.Sprintf(`{"compat":[{"pattern":"127.0.0.1","pin_sha256":"%s"}]}`, pin),
		"重复 pattern":     fmt.Sprintf(`{"compat":[{"pattern":"api.example.com","pin_sha256":"%s"},{"pattern":"api.example.com","pin_sha256":"%s"}]}`, pin, pin),
		"未知参数":           fmt.Sprintf(`{"compat":[{"pattern":"api.example.com","pin_sha256":"%s","extra":1}]}`, pin),
	}
	for name, paramsJSON := range params {
		t.Run(name, func(t *testing.T) {
			if _, err := New(plugin.Config{Params: json.RawMessage(paramsJSON), DataPath: writeData(t, validData)}); err == nil {
				t.Fatal("应拒绝非法参数")
			}
		})
	}
	if _, err := New(plugin.Config{Params: json.RawMessage(`{"compat":null}`), DataPath: writeData(t, validData)}); err != nil {
		t.Fatalf("空 compat 应允许: %v", err)
	}
	if _, err := New(plugin.Config{Params: nil, DataPath: writeData(t, validData)}); err != nil {
		t.Fatalf("空参数应允许: %v", err)
	}
}

func TestCheckAllowsChainWithoutBannedSPKI(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	inter := makeTestCert(t, "inter")
	root := makeTestCert(t, "root")
	p := newTestPlugin(t, "", dataContent(t, nil, nil))
	err := p.Check(context.Background(), plugin.ConstraintRequest{
		Hostname:       "example.com",
		Certs:          []*x509.Certificate{leaf.cert, inter.cert},
		VerifiedChains: [][]*x509.Certificate{{leaf.cert, inter.cert, root.cert}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCheckDeniesBannedInServerChain(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	bad := makeTestCert(t, "bad")
	p := newTestPlugin(t, "", dataContent(t, []testCert{bad}, nil))
	err := p.Check(context.Background(), plugin.ConstraintRequest{
		Hostname: "example.com",
		Certs:    []*x509.Certificate{leaf.cert, bad.cert},
	})
	if err == nil {
		t.Fatal("命中封禁中间证书应拒绝")
	}
}

func TestCheckDeniesBannedInVerifiedChainOnly(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	inter := makeTestCert(t, "inter")
	bad := makeTestCert(t, "bad")
	root := makeTestCert(t, "root")
	p := newTestPlugin(t, "", dataContent(t, []testCert{bad}, nil))
	err := p.Check(context.Background(), plugin.ConstraintRequest{
		Hostname:       "example.com",
		Certs:          []*x509.Certificate{leaf.cert, inter.cert},
		VerifiedChains: [][]*x509.Certificate{{leaf.cert, inter.cert, bad.cert}, {leaf.cert, inter.cert, root.cert}},
	})
	if err == nil {
		t.Fatal("验收链命中封禁应拒绝")
	}
}

func TestCheckDeniesRemovedRoot(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	inter := makeTestCert(t, "inter")
	root := makeTestCert(t, "root")
	p := newTestPlugin(t, "", dataContent(t, nil, []testCert{root}))
	err := p.Check(context.Background(), plugin.ConstraintRequest{
		Hostname:       "example.com",
		Certs:          []*x509.Certificate{leaf.cert, inter.cert},
		VerifiedChains: [][]*x509.Certificate{{leaf.cert, inter.cert, root.cert}},
	})
	if err == nil {
		t.Fatal("命中移除根应拒绝")
	}
}

func TestCheckCompatPin(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	bad := makeTestCert(t, "bad")
	data := dataContent(t, []testCert{bad}, nil)
	params := func(pin string) string {
		return fmt.Sprintf(`{"compat":[{"pattern":"api.example.com","pin_sha256":"%s"}]}`, pin)
	}
	req := plugin.ConstraintRequest{
		Hostname: "api.example.com",
		Certs:    []*x509.Certificate{leaf.cert, bad.cert},
	}

	p := newTestPlugin(t, params(strings.ToLower(leaf.hash)), data)
	if err := p.Check(context.Background(), req); err != nil {
		t.Fatalf("pin 匹配应放行: %v", err)
	}

	p = newTestPlugin(t, params(bad.hash), data)
	if err := p.Check(context.Background(), req); err == nil {
		t.Fatal("pin 不匹配应拒绝")
	}
}

func TestCheckCompatUnsafeReportsRisk(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	bad := makeTestCert(t, "bad")
	data := dataContent(t, []testCert{bad}, nil)
	p := newTestPlugin(t, `{"compat":[{"pattern":"api.example.com","unsafe":true}]}`, data)
	observer := &recorder{}
	req := plugin.ConstraintRequest{
		Hostname: "api.example.com",
		Certs:    []*x509.Certificate{leaf.cert, bad.cert},
		Observer: observer,
	}
	if err := p.Check(context.Background(), req); err != nil {
		t.Fatalf("显式 unsafe 应放行: %v", err)
	}
	events := observer.list()
	if len(events) != 1 || events[0].Kind != plugin.EventUnsafeCompatAllowed || events[0].Host != "api.example.com" || events[0].PluginID != "tls_emudhra" {
		t.Fatalf("风险事件错误: %+v", events)
	}
	req.Observer = nil
	if err := p.Check(context.Background(), req); err != nil {
		t.Fatalf("无观测器时 unsafe 仍应放行: %v", err)
	}
}

func TestCheckCompatPatternMatching(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	bad := makeTestCert(t, "bad")
	data := dataContent(t, []testCert{bad}, nil)
	makeParams := func(pattern string) string {
		return fmt.Sprintf(`{"compat":[{"pattern":"%s","pin_sha256":"%s"}]}`, pattern, leaf.hash)
	}
	cases := []struct {
		pattern string
		host    string
		allowed bool
	}{
		{pattern: "api.example.com", host: "API.Example.COM.", allowed: true},
		{pattern: "*.example.com", host: "a.example.com", allowed: true},
		{pattern: "*.example.com", host: "example.com", allowed: false},
		{pattern: ".example.com", host: "example.com", allowed: true},
		{pattern: ".example.com", host: "a.example.com", allowed: true},
		{pattern: "api.example.com", host: "other.example.com", allowed: false},
		{pattern: "api.example.com", host: "127.0.0.1", allowed: false},
	}
	for _, tc := range cases {
		t.Run(tc.pattern+"/"+tc.host, func(t *testing.T) {
			p := newTestPlugin(t, makeParams(tc.pattern), data)
			err := p.Check(context.Background(), plugin.ConstraintRequest{
				Hostname: tc.host,
				Certs:    []*x509.Certificate{leaf.cert, bad.cert},
			})
			if tc.allowed && err != nil {
				t.Fatalf("应放行: %v", err)
			}
			if !tc.allowed && err == nil {
				t.Fatal("应拒绝")
			}
		})
	}
}

func TestCheckAmbiguousCompatDenies(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	bad := makeTestCert(t, "bad")
	data := dataContent(t, []testCert{bad}, nil)
	params := fmt.Sprintf(`{"compat":[{"pattern":"*.example.com","pin_sha256":"%s"},{"pattern":"api.example.com","pin_sha256":"%s"}]}`, leaf.hash, leaf.hash)
	p := newTestPlugin(t, params, data)
	err := p.Check(context.Background(), plugin.ConstraintRequest{
		Hostname: "api.example.com",
		Certs:    []*x509.Certificate{leaf.cert, bad.cert},
	})
	if err == nil {
		t.Fatal("多个兼容条目命中应拒绝")
	}
}

func TestCheckNoBannedSkipsCompat(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	bad := makeTestCert(t, "bad")
	p := newTestPlugin(t, `{"compat":[{"pattern":"api.example.com","unsafe":true}]}`, dataContent(t, nil, nil))
	if err := p.Check(context.Background(), plugin.ConstraintRequest{
		Hostname: "unrelated.example",
		Certs:    []*x509.Certificate{leaf.cert, bad.cert},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckBannedLeafDenied(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	p := newTestPlugin(t, "", dataContent(t, []testCert{leaf}, nil))
	err := p.Check(context.Background(), plugin.ConstraintRequest{
		Hostname: "example.com",
		Certs:    []*x509.Certificate{leaf.cert},
	})
	if err == nil {
		t.Fatal("叶子 SPKI 命中应拒绝")
	}
}

func TestCheckContextDoesNotMatter(t *testing.T) {
	leaf := makeTestCert(t, "leaf")
	bad := makeTestCert(t, "bad")
	p := newTestPlugin(t, "", dataContent(t, []testCert{bad}, nil))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Check(ctx, plugin.ConstraintRequest{
		Hostname: "example.com",
		Certs:    []*x509.Certificate{leaf.cert, bad.cert},
	}); err == nil {
		t.Fatal("封禁证书即使上下文取消也应拒绝")
	}
}
