package tlsaia

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

var serial atomic.Int64

func makeCert(t *testing.T, cn string, aia ...string) (*x509.Certificate, []byte) {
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
		IssuingCertificateURL: aia,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, der
}

func pemOf(ders ...[]byte) []byte {
	var out []byte
	for _, der := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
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

func validDataPath(t *testing.T) string {
	t.Helper()
	return writeData(t, `{"version":"2026.1","source":"测试","data":{}}`)
}

func newTestPlugin(t *testing.T, params, dataPath string) *Plugin {
	t.Helper()
	if params == "" {
		params = "{}"
	}
	instance, err := New(plugin.Config{Params: json.RawMessage(params), DataPath: dataPath})
	if err != nil {
		t.Fatal(err)
	}
	instancePlugin, ok := instance.(*Plugin)
	if !ok {
		t.Fatalf("构造结果类型错误: %T", instance)
	}
	return instancePlugin
}

func missingChainErr() error {
	return x509.UnknownAuthorityError{}
}

type fakeHost struct {
	mu        sync.Mutex
	calls     []string
	responses map[string][]byte
	err       error
	gotCtx    context.Context
}

func (h *fakeHost) FetchAIA(ctx context.Context, rawURL string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, rawURL)
	h.gotCtx = ctx
	if h.err != nil {
		return nil, h.err
	}
	data, ok := h.responses[rawURL]
	if !ok {
		return nil, fmt.Errorf("未预期 AIA URL: %s", rawURL)
	}
	return data, nil
}

func (h *fakeHost) callCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.calls)
}

func (h *fakeHost) call(index int) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls[index]
}

func TestDefinition(t *testing.T) {
	def := Definition()
	if def.ID != "tls_aia" || def.Name == "" || def.Version == "" || def.Description == "" || def.Source == "" {
		t.Fatalf("定义不完整: %+v", def)
	}
	if def.DataFile != "tls_aia/data.json" {
		t.Fatalf("DataFile = %q", def.DataFile)
	}
	if def.New == nil {
		t.Fatal("缺少构造工厂")
	}
	if err := def.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	cases := map[string]func(t *testing.T) plugin.Config{
		"缺参数 JSON": func(t *testing.T) plugin.Config {
			return plugin.Config{Params: json.RawMessage(`{bad`), DataPath: validDataPath(t)}
		},
		"未知参数": func(t *testing.T) plugin.Config {
			return plugin.Config{Params: json.RawMessage(`{"offline_bundle":1,"unknown":2}`), DataPath: validDataPath(t)}
		},
		"参数类型错误": func(t *testing.T) plugin.Config {
			return plugin.Config{Params: json.RawMessage(`{"offline_bundle":1}`), DataPath: validDataPath(t)}
		},
		"缺数据文件": func(t *testing.T) plugin.Config {
			return plugin.Config{Params: json.RawMessage(`{}`), DataPath: ""}
		},
		"数据文件不存在": func(t *testing.T) plugin.Config {
			return plugin.Config{Params: json.RawMessage(`{}`), DataPath: filepath.Join(t.TempDir(), "missing.json")}
		},
		"数据 envelope 非法": func(t *testing.T) plugin.Config {
			return plugin.Config{Params: json.RawMessage(`{}`), DataPath: writeData(t, `{"version":"1","data":{}}`)}
		},
		"离线 bundle 不存在": func(t *testing.T) plugin.Config {
			params, _ := json.Marshal(map[string]string{"offline_bundle": filepath.Join(t.TempDir(), "missing.pem")})
			return plugin.Config{Params: params, DataPath: validDataPath(t)}
		},
		"离线 bundle 无证书": func(t *testing.T) plugin.Config {
			path := filepath.Join(t.TempDir(), "empty.pem")
			if err := os.WriteFile(path, []byte("not a cert"), 0o600); err != nil {
				t.Fatal(err)
			}
			params, _ := json.Marshal(map[string]string{"offline_bundle": path})
			return plugin.Config{Params: params, DataPath: validDataPath(t)}
		},
	}
	for name, buildConfig := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(buildConfig(t)); err == nil {
				t.Fatal("应拒绝非法配置")
			}
		})
	}
}

func TestProvideChainOnlyOnMissingChain(t *testing.T) {
	leaf, _ := makeCert(t, "leaf", "http://aia.test/inter")
	cases := map[string]error{
		"成功":  nil,
		"主机名": x509.HostnameError{Certificate: leaf, Host: "x"},
		"过期":  x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired},
	}
	for name, verifyErr := range cases {
		t.Run(name, func(t *testing.T) {
			p := newTestPlugin(t, "", validDataPath(t))
			host := &fakeHost{responses: map[string][]byte{"http://aia.test/inter": pemOf(mustCert(t, leaf))}}
			got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
				Hostname: "example.com",
				Certs:    []*x509.Certificate{leaf},
				Err:      verifyErr,
				Host:     host,
			})
			if err != nil || got != nil || host.callCount() != 0 {
				t.Fatalf("非缺链不应触发: certs=%v err=%v calls=%d", got, err, host.callCount())
			}
		})
	}
}

func mustCert(t *testing.T, cert *x509.Certificate) []byte {
	t.Helper()
	if cert == nil {
		t.Fatal("证书为空")
	}
	return cert.Raw
}

func TestProvideChainFetchesDERAndPEM(t *testing.T) {
	leaf, _ := makeCert(t, "leaf", "http://aia.test/der", "https://aia.test/pem")
	inter1, der1 := makeCert(t, "inter1")
	inter2, der2 := makeCert(t, "inter2")
	p := newTestPlugin(t, "", validDataPath(t))

	host := &fakeHost{responses: map[string][]byte{
		"http://aia.test/der":  der1,
		"https://aia.test/pem": pemOf(der2),
	}}
	got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Hostname: "example.com",
		Certs:    []*x509.Certificate{leaf},
		Err:      missingChainErr(),
		Host:     host,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Equal(inter1) {
		t.Fatalf("DER 结果错误: %v", got)
	}
	if host.callCount() != 1 || host.call(0) != "http://aia.test/der" {
		t.Fatalf("Host 调用错误: %v", host.calls)
	}

	got, err = p.ProvideChain(context.Background(), plugin.ChainRequest{
		Hostname: "example.com",
		Certs:    []*x509.Certificate{leaf},
		Err:      missingChainErr(),
		Host:     host,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Equal(inter1) {
		t.Fatalf("缓存结果错误: %v", got)
	}

	leaf2, _ := makeCert(t, "leaf2", "https://aia.test/pem")
	got, err = p.ProvideChain(context.Background(), plugin.ChainRequest{
		Hostname: "example.com",
		Certs:    []*x509.Certificate{leaf2},
		Err:      missingChainErr(),
		Host:     host,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Equal(inter2) {
		t.Fatalf("PEM 结果错误: %v", got)
	}
}

func TestProvideChainSkipsDisallowedSchemes(t *testing.T) {
	leaf, _ := makeCert(t, "leaf", "ldap://aia.test/ca", "file:///etc/passwd", "ftp://aia.test/x")
	p := newTestPlugin(t, "", validDataPath(t))
	host := &fakeHost{responses: map[string][]byte{}}
	got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Hostname: "example.com",
		Certs:    []*x509.Certificate{leaf},
		Err:      missingChainErr(),
		Host:     host,
	})
	if err != nil || got != nil {
		t.Fatalf("非法协议不应取链: %v %v", got, err)
	}
	if host.callCount() != 0 {
		t.Fatalf("Host 不应被调用: %v", host.calls)
	}
}

func TestProvideChainUsesAllowedURLAmongInvalid(t *testing.T) {
	leaf, _ := makeCert(t, "leaf", "ldap://bad", "http://good.test/inter")
	inter, der := makeCert(t, "inter")
	p := newTestPlugin(t, "", validDataPath(t))
	host := &fakeHost{responses: map[string][]byte{"http://good.test/inter": der}}
	got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
		Host:  host,
	})
	if err != nil || len(got) != 1 || !got[0].Equal(inter) {
		t.Fatalf("结果错误: %v %v", got, err)
	}
	if host.callCount() != 1 || host.call(0) != "http://good.test/inter" {
		t.Fatalf("Host 调用错误: %v", host.calls)
	}
}

func TestProvideChainFallsBackToOfflineBundle(t *testing.T) {
	leaf, _ := makeCert(t, "leaf", "http://aia.test/inter")
	offline, offlineDER := makeCert(t, "offline")
	path := filepath.Join(t.TempDir(), "bundle.pem")
	if err := os.WriteFile(path, pemOf(offlineDER), 0o600); err != nil {
		t.Fatal(err)
	}
	params, _ := json.Marshal(map[string]string{"offline_bundle": path})
	p := newTestPlugin(t, string(params), validDataPath(t))

	host := &fakeHost{err: errors.New("取链失败")}
	got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
		Host:  host,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Equal(offline) {
		t.Fatalf("离线兜底结果错误: %v", got)
	}
	if host.callCount() != 1 {
		t.Fatalf("Host 调用次数 = %d", host.callCount())
	}

	got, err = p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
	})
	if err != nil || len(got) != 1 || !got[0].Equal(offline) {
		t.Fatalf("禁用 AIA 时应使用离线兜底: %v %v", got, err)
	}

	leafNoAIA, _ := makeCert(t, "leaf-no-aia")
	got, err = p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leafNoAIA},
		Err:   missingChainErr(),
		Host:  host,
	})
	if err != nil || len(got) != 1 || !got[0].Equal(offline) {
		t.Fatalf("无 AIA URL 时也应使用离线兜底: %v %v", got, err)
	}
}

func TestProvideChainFetchErrorsWithoutOffline(t *testing.T) {
	leaf, _ := makeCert(t, "leaf", "http://aia.test/inter")
	p := newTestPlugin(t, "", validDataPath(t))
	host := &fakeHost{err: errors.New("取链失败")}
	if got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
		Host:  host,
	}); err == nil || got != nil {
		t.Fatalf("取链失败应返回错误: %v %v", got, err)
	}

	host = &fakeHost{responses: map[string][]byte{"http://aia.test/inter": []byte("junk")}}
	if got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
		Host:  host,
	}); err == nil || got != nil {
		t.Fatalf("非法证书数据应返回错误: %v %v", got, err)
	}
}

func TestProvideChainCachesAndExpires(t *testing.T) {
	leaf, _ := makeCert(t, "leaf", "http://aia.test/inter")
	inter, der := makeCert(t, "inter")
	p := newTestPlugin(t, "", validDataPath(t))
	now := time.Unix(1_700_000_000, 0)
	p.now = func() time.Time { return now }
	host := &fakeHost{responses: map[string][]byte{"http://aia.test/inter": der}}

	for i := 0; i < 2; i++ {
		got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
			Certs: []*x509.Certificate{leaf},
			Err:   missingChainErr(),
			Host:  host,
		})
		if err != nil || len(got) != 1 || !got[0].Equal(inter) {
			t.Fatalf("结果错误: %v %v", got, err)
		}
	}
	if host.callCount() != 1 {
		t.Fatalf("缓存未生效: %d", host.callCount())
	}
	now = now.Add(cacheTTL + time.Second)
	if _, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
		Host:  host,
	}); err != nil {
		t.Fatal(err)
	}
	if host.callCount() != 2 {
		t.Fatalf("过期后未重新取链: %d", host.callCount())
	}
}

func TestProvideChainCacheBounded(t *testing.T) {
	p := newTestPlugin(t, "", validDataPath(t))
	p.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	responses := make(map[string][]byte)
	leaves := make([]*x509.Certificate, 0, maxCacheEntries+1)
	for i := 0; i <= maxCacheEntries; i++ {
		rawURL := fmt.Sprintf("http://aia.test/inter/%d", i)
		_, der := makeCert(t, fmt.Sprintf("inter-%d", i))
		responses[rawURL] = der
		leaf, _ := makeCert(t, fmt.Sprintf("leaf-%d", i), rawURL)
		leaves = append(leaves, leaf)
	}
	host := &fakeHost{responses: responses}
	for index, leaf := range leaves {
		if _, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
			Certs: []*x509.Certificate{leaf},
			Err:   missingChainErr(),
			Host:  host,
		}); err != nil {
			t.Fatalf("第 %d 个: %v (urls=%v)", index, err, leaf.IssuingCertificateURL)
		}
	}
	if len(p.cache.entries) > maxCacheEntries {
		t.Fatalf("缓存无界: %d", len(p.cache.entries))
	}
	before := host.callCount()
	if _, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaves[0]},
		Err:   missingChainErr(),
		Host:  host,
	}); err != nil {
		t.Fatal(err)
	}
	if host.callCount() != before+1 {
		t.Fatalf("最旧缓存未被淘汰: before=%d after=%d", before, host.callCount())
	}
}

func TestProvideChainLimitsCertificates(t *testing.T) {
	leaf, _ := makeCert(t, "leaf", "http://aia.test/many")
	var ders [][]byte
	for i := 0; i <= maxResponseCertificates; i++ {
		_, der := makeCert(t, fmt.Sprintf("inter-%d", i))
		ders = append(ders, der)
	}
	p := newTestPlugin(t, "", validDataPath(t))
	host := &fakeHost{responses: map[string][]byte{"http://aia.test/many": pemOf(ders...)}}
	if got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
		Host:  host,
	}); err == nil || got != nil {
		t.Fatalf("超量证书应失败: %v %v", got, err)
	}
}

func TestProvideChainPassesContext(t *testing.T) {
	leaf, _ := makeCert(t, "leaf", "http://aia.test/inter")
	_, der := makeCert(t, "inter")
	p := newTestPlugin(t, "", validDataPath(t))
	host := &fakeHost{responses: map[string][]byte{"http://aia.test/inter": der}}
	ctx := context.WithValue(context.Background(), struct{}{}, "test")
	if _, err := p.ProvideChain(ctx, plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
		Host:  host,
	}); err != nil {
		t.Fatal(err)
	}
	if host.gotCtx != ctx {
		t.Fatal("上下文未透传")
	}
}

func TestProvideChainRejectsEmptyOrBadChain(t *testing.T) {
	p := newTestPlugin(t, "", validDataPath(t))
	if got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{Err: missingChainErr()}); err != nil || got != nil {
		t.Fatalf("空链应无操作: %v %v", got, err)
	}
	leaf, _ := makeCert(t, "leaf", "http://aia.test/inter")
	leaf.IssuingCertificateURL = []string{"://bad", "http:///nohost"}
	host := &fakeHost{responses: map[string][]byte{}}
	if got, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
		Host:  host,
	}); err != nil || got != nil || host.callCount() != 0 {
		t.Fatalf("非法 URL 不应触发: %v %v %d", got, err, host.callCount())
	}
}

func TestParseCertificatesRejectsPKCS7(t *testing.T) {
	if _, err := parseCertificates([]byte{0x30, 0x03, 0x02, 0x01, 0x01}, maxResponseCertificates); err == nil {
		t.Fatal("非法 DER 应失败")
	}
	if _, err := parseCertificates(nil, maxResponseCertificates); err == nil {
		t.Fatal("空数据应失败")
	}
}

func TestDefinitionRegistered(t *testing.T) {
	found := false
	for _, def := range plugin.Builtins() {
		if def.ID == "tls_aia" {
			found = true
		}
	}
	if !found {
		t.Fatal("tls_aia 未注册")
	}
}

func TestOfflineBundleAllowsTrailingGarbage(t *testing.T) {
	_, der := makeCert(t, "inter")
	path := filepath.Join(t.TempDir(), "bundle.pem")
	content := append(pemOf(der), []byte("garbage")...)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	params, _ := json.Marshal(map[string]string{"offline_bundle": path})
	p := newTestPlugin(t, string(params), validDataPath(t))
	if len(p.offline) != 1 {
		t.Fatalf("离线 bundle 解析错误: %d", len(p.offline))
	}
}

func TestAIAURLCountLimited(t *testing.T) {
	leaf, _ := makeCert(t, "leaf")
	var urls []string
	for i := 0; i < maxAIAURLs+3; i++ {
		urls = append(urls, fmt.Sprintf("http://aia.test/%d", i))
	}
	leaf.IssuingCertificateURL = urls
	p := newTestPlugin(t, "", validDataPath(t))
	host := &fakeHost{err: errors.New("取链失败")}
	if _, err := p.ProvideChain(context.Background(), plugin.ChainRequest{
		Certs: []*x509.Certificate{leaf},
		Err:   missingChainErr(),
		Host:  host,
	}); err == nil {
		t.Fatal("应失败")
	}
	if host.callCount() != maxAIAURLs {
		t.Fatalf("AIA URL 尝试次数 = %d", host.callCount())
	}
}
