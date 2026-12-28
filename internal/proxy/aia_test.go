package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

type aiaDialCall struct {
	useProxy bool
	ip       netip.Addr
	port     int
}

type aiaHit struct {
	host       string
	method     string
	requestURI string
	userAgent  string
}

// aiaHarness 用本地 HTTP(S) 服务、伪造解析结果与固定拨号路径验证 AIA 取链。
type aiaHarness struct {
	t       *testing.T
	origin  netip.AddrPort
	mu      sync.Mutex
	lookups []string
	dials   []aiaDialCall
	hits    []aiaHit
	answers map[string][]net.IP
}

func newAIAHarness(t *testing.T, tlsCert *tls.Certificate, answers map[string][]net.IP) *aiaHarness {
	t.Helper()
	harness := &aiaHarness{t: t, answers: answers}
	handler := newAIALocalHandler()
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		harness.mu.Lock()
		harness.hits = append(harness.hits, aiaHit{
			host:       r.Host,
			method:     r.Method,
			requestURI: r.URL.RequestURI(),
			userAgent:  r.Header.Get("User-Agent"),
		})
		harness.mu.Unlock()
		handler.ServeHTTP(w, r)
	})
	if tlsCert == nil {
		harness.origin = startHTTPOrigin(t, wrapped)
	} else {
		harness.origin = startTLSOrigin(t, *tlsCert, false, wrapped)
	}
	return harness
}

func newAIALocalHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, err := net.SplitHostPort(r.Host)
		if err != nil {
			http.Error(w, "bad host", http.StatusBadRequest)
			return
		}
		redirect := func(target string) {
			http.Redirect(w, r, target, http.StatusFound)
		}
		switch r.URL.Path {
		case "/start":
			redirect("http://second.aia.test:" + port + "/final")
		case "/final":
			_, _ = io.WriteString(w, "aia-ok")
		case "/rebind":
			_, _ = io.WriteString(w, "rebound-ok")
		case "/private-redirect":
			redirect("http://private.aia.test:" + port + "/final")
		case "/mix-redirect":
			redirect("http://mix.aia.test:" + port + "/final")
		case "/ftp-redirect":
			redirect("ftp://second.aia.test/x")
		case "/missing-location":
			w.WriteHeader(http.StatusFound)
		case "/loop":
			redirect("/loop")
		case "/status-500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "error")
		case "/body-too-large":
			_, _ = w.Write(bytes.Repeat([]byte("a"), aiaMaxBodyBytes+1))
		case "/body-at-limit":
			_, _ = w.Write(bytes.Repeat([]byte("a"), aiaMaxBodyBytes))
		case "/header-too-large":
			w.Header().Set("X-Big", strings.Repeat("a", aiaMaxHeaderBytes))
			_, _ = io.WriteString(w, "ok")
		case "/ca":
			_, _ = io.WriteString(w, "https-aia-ok")
		case "/proxy":
			_, _ = io.WriteString(w, "proxy-aia-ok")
		default:
			http.NotFound(w, r)
		}
	})
}

func (h *aiaHarness) lookup(_ context.Context, host string) ([]net.IPAddr, error) {
	h.mu.Lock()
	h.lookups = append(h.lookups, host)
	answers := append([]net.IP(nil), h.answers[host]...)
	h.mu.Unlock()
	if len(answers) == 0 {
		return nil, fmt.Errorf("测试未配置 %s 的解析结果", host)
	}
	out := make([]net.IPAddr, 0, len(answers))
	for _, ip := range answers {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

func (h *aiaHarness) dial(ctx context.Context, used egress, ip netip.Addr, port int) (net.Conn, error) {
	h.mu.Lock()
	h.dials = append(h.dials, aiaDialCall{useProxy: used.useProxy, ip: ip, port: port})
	h.mu.Unlock()
	dialer := &net.Dialer{Timeout: testDialTimeout}
	return dialer.DialContext(ctx, "tcp4", h.origin.String())
}

func (h *aiaHarness) session(roots *x509.CertPool) *connSession {
	compiled := compileTestConfig(h.t, nil)
	return &connSession{
		admission: Admission{Config: compiled},
		aiaLookup: h.lookup,
		aiaDial:   h.dial,
		aiaRoots:  roots,
	}
}

func (h *aiaHarness) url(scheme, host, path string) string {
	return scheme + "://" + host + ":" + strconv.Itoa(int(h.origin.Port())) + path
}

func (h *aiaHarness) lookupSnapshot() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.lookups...)
}

func (h *aiaHarness) dialSnapshot() []aiaDialCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]aiaDialCall(nil), h.dials...)
}

func (h *aiaHarness) hitSnapshot() []aiaHit {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]aiaHit(nil), h.hits...)
}

func aiaIPs(values ...string) []net.IP {
	out := make([]net.IP, 0, len(values))
	for _, value := range values {
		out = append(out, net.ParseIP(value))
	}
	return out
}

func TestAIA_ParseTarget(t *testing.T) {
	valid := []struct {
		name           string
		raw            string
		host           string
		port           int
		hostHeader     string
		scheme         string
		expectFragment string
	}{
		{
			name:       "HTTP默认端口",
			raw:        "http://example.com/ca.cer",
			host:       "example.com",
			port:       defaultAIAHTTPPort,
			hostHeader: "example.com",
			scheme:     "http",
		},
		{
			name:       "HTTPS大小写与自定义端口",
			raw:        "HTTPS://Example.COM.:8443/a?b=c#frag",
			host:       "example.com",
			port:       8443,
			hostHeader: "example.com:8443",
			scheme:     "https",
		},
		{
			name:       "IPv6默认端口",
			raw:        "https://[2001:db8::1]/x",
			host:       "2001:db8::1",
			port:       defaultAIAHTTPSPort,
			hostHeader: "[2001:db8::1]",
			scheme:     "https",
		},
		{
			name:       "IPv6自定义端口",
			raw:        "http://[2001:db8::1]:8080/x",
			host:       "2001:db8::1",
			port:       8080,
			hostHeader: "[2001:db8::1]:8080",
			scheme:     "http",
		},
	}
	for _, item := range valid {
		t.Run(item.name, func(t *testing.T) {
			target, err := parseAIATarget(item.raw)
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if target.host != item.host || target.port != item.port ||
				target.hostHeader != item.hostHeader || target.url.Scheme != item.scheme {
				t.Fatalf("解析结果异常: %+v", target)
			}
			if target.url.Fragment != "" || target.url.RawFragment != "" {
				t.Fatalf("片段应被移除: %+v", target.url)
			}
		})
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{name: "空地址", raw: ""},
		{name: "控制字符", raw: "http://example.com/a\r\nX: y"},
		{name: "非HTTP协议", raw: "ftp://example.com/x"},
		{name: "缺少协议", raw: "example.com/x"},
		{name: "携带凭据", raw: "http://user:pass@example.com/x"},
		{name: "Opaque格式", raw: "http:example.com"},
		{name: "缺少主机", raw: "http:///path"},
		{name: "非法主机字符", raw: "http://exa mple.com/"},
		{name: "端口为零", raw: "http://example.com:0/"},
		{name: "端口非法", raw: "http://example.com:99999/"},
		{name: "带Zone的IPv6", raw: "http://[fe80::1%25eth0]/"},
	}
	for _, item := range invalid {
		t.Run(item.name, func(t *testing.T) {
			if _, err := parseAIATarget(item.raw); err == nil {
				t.Fatalf("地址应被拒绝: %q", item.raw)
			}
		})
	}
}

func TestAIA_AddressPolicy(t *testing.T) {
	cases := []struct {
		address string
		public  bool
	}{
		{address: "8.8.8.8", public: true},
		{address: "93.184.216.34", public: true},
		{address: "2606:4700:4700::1111", public: true},
		{address: "2001:4860:4860::8888", public: true},
		{address: "::ffff:8.8.8.8", public: true},
		{address: "0.0.0.0", public: false},
		{address: "10.1.2.3", public: false},
		{address: "100.64.0.1", public: false},
		{address: "127.0.0.1", public: false},
		{address: "169.254.169.254", public: false},
		{address: "172.16.0.1", public: false},
		{address: "192.0.0.1", public: false},
		{address: "192.0.2.1", public: false},
		{address: "192.168.1.1", public: false},
		{address: "192.88.99.1", public: false},
		{address: "198.18.0.1", public: false},
		{address: "198.51.100.1", public: false},
		{address: "203.0.113.1", public: false},
		{address: "224.0.0.1", public: false},
		{address: "240.0.0.1", public: false},
		{address: "255.255.255.255", public: false},
		{address: "::", public: false},
		{address: "::1", public: false},
		{address: "fc00::1", public: false},
		{address: "fe80::1", public: false},
		{address: "ff02::1", public: false},
		{address: "2001:db8::1", public: false},
		{address: "2001:2::1", public: false},
		{address: "3fff::1", public: false},
		{address: "::ffff:127.0.0.1", public: false},
		{address: "64:ff9b::1", public: false},
	}
	for _, item := range cases {
		t.Run(item.address, func(t *testing.T) {
			addr := netip.MustParseAddr(item.address)
			if got := isPublicAIAAddress(addr); got != item.public {
				t.Fatalf("isPublicAIAAddress(%s)=%v want %v", item.address, got, item.public)
			}
		})
	}
	if isPublicAIAAddress(netip.Addr{}) {
		t.Fatal("无效地址不应视为公网")
	}
}

func TestAIA_ResolvePublic(t *testing.T) {
	type resolveCase struct {
		name        string
		host        string
		answers     []net.IP
		lookupErr   error
		malformed   bool
		want        string
		wantErrPart string
		wantLookups int
	}
	lookupFailure := fmt.Errorf("模拟解析失败")
	cases := []resolveCase{
		{
			name:        "优先选择IPv4",
			host:        "dual.aia.test",
			answers:     aiaIPs("2606:4700:4700::1111", "93.184.216.34"),
			want:        "93.184.216.34",
			wantLookups: 1,
		},
		{
			name:        "仅IPv6",
			host:        "v6.aia.test",
			answers:     aiaIPs("2606:4700:4700::1111"),
			want:        "2606:4700:4700::1111",
			wantLookups: 1,
		},
		{
			name:        "混合结果整体拒绝",
			host:        "mixed.aia.test",
			answers:     aiaIPs("93.184.216.34", "10.0.0.1"),
			wantErrPart: "不在公网范围",
			wantLookups: 1,
		},
		{
			name:        "全部私网拒绝",
			host:        "private.aia.test",
			answers:     aiaIPs("192.168.1.1", "fe80::1"),
			wantErrPart: "不在公网范围",
			wantLookups: 1,
		},
		{
			name:        "空解析结果",
			host:        "empty.aia.test",
			wantErrPart: "没有可用地址",
			wantLookups: 1,
		},
		{
			name:        "解析失败",
			host:        "fail.aia.test",
			lookupErr:   lookupFailure,
			wantErrPart: "解析失败",
			wantLookups: 1,
		},
		{
			name:        "解析结果非法",
			host:        "bad.aia.test",
			malformed:   true,
			wantErrPart: "解析结果非法",
			wantLookups: 1,
		},
		{
			name:        "公网IP字面量",
			host:        "8.8.8.8",
			want:        "8.8.8.8",
			wantLookups: 0,
		},
		{
			name:        "IPv4映射公网地址",
			host:        "::ffff:8.8.8.8",
			want:        "8.8.8.8",
			wantLookups: 0,
		},
		{
			name:        "私网IP字面量",
			host:        "10.0.0.1",
			wantErrPart: "不在公网范围",
			wantLookups: 0,
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			lookups := 0
			lookup := func(context.Context, string) ([]net.IPAddr, error) {
				lookups++
				if item.lookupErr != nil {
					return nil, item.lookupErr
				}
				if item.malformed {
					return []net.IPAddr{{IP: net.IP{1, 2, 3}}}, nil
				}
				out := make([]net.IPAddr, 0, len(item.answers))
				for _, ip := range item.answers {
					out = append(out, net.IPAddr{IP: ip})
				}
				return out, nil
			}
			addr, err := resolvePublicAIA(context.Background(), item.host, lookup)
			if item.wantErrPart != "" {
				if err == nil || !strings.Contains(err.Error(), item.wantErrPart) {
					t.Fatalf("错误异常: got %v want包含 %q", err, item.wantErrPart)
				}
			} else {
				if err != nil {
					t.Fatalf("解析失败: %v", err)
				}
				if addr.String() != item.want {
					t.Fatalf("解析结果异常: got %s want %s", addr, item.want)
				}
			}
			if lookups != item.wantLookups {
				t.Fatalf("解析调用次数异常: got %d want %d", lookups, item.wantLookups)
			}
		})
	}
}

func TestAIA_FetchRedirectReResolvesAndPinsIP(t *testing.T) {
	harness := newAIAHarness(t, nil, map[string][]net.IP{
		"first.aia.test":  aiaIPs("93.184.216.34"),
		"second.aia.test": aiaIPs("93.184.216.35"),
	})
	session := harness.session(nil)
	body, err := session.fetchAIA(context.Background(), egress{}, harness.url("http", "first.aia.test", "/start?x=1"))
	if err != nil {
		t.Fatalf("AIA 取链失败: %v", err)
	}
	if string(body) != "aia-ok" {
		t.Fatalf("AIA 正文异常: %q", body)
	}
	lookups := harness.lookupSnapshot()
	if len(lookups) != 2 || lookups[0] != "first.aia.test" || lookups[1] != "second.aia.test" {
		t.Fatalf("每个重定向目标应各解析一次: %v", lookups)
	}
	dials := harness.dialSnapshot()
	if len(dials) != 2 {
		t.Fatalf("拨号次数异常: %+v", dials)
	}
	wantPort := int(harness.origin.Port())
	if dials[0].ip.String() != "93.184.216.34" || dials[1].ip.String() != "93.184.216.35" {
		t.Fatalf("应连接已校验 IP: %+v", dials)
	}
	for _, dial := range dials {
		if dial.port != wantPort || dial.useProxy {
			t.Fatalf("拨号参数异常: %+v", dial)
		}
	}
	hits := harness.hitSnapshot()
	if len(hits) != 2 {
		t.Fatalf("源站命中次数异常: %+v", hits)
	}
	if hits[0].host != "first.aia.test:"+strconv.Itoa(wantPort) ||
		hits[0].requestURI != "/start?x=1" ||
		hits[0].userAgent != aiaUserAgent {
		t.Fatalf("AIA 请求首行/Host/UA 异常: %+v", hits[0])
	}
	if hits[1].host != "second.aia.test:"+strconv.Itoa(wantPort) {
		t.Fatalf("重定向后 Host 异常: %+v", hits[1])
	}
}

func TestAIA_FetchDoesNotReResolveAfterCheck(t *testing.T) {
	harness := newAIAHarness(t, nil, nil)
	session := harness.session(nil)
	lookups := 0
	session.aiaLookup = func(context.Context, string) ([]net.IPAddr, error) {
		lookups++
		if lookups == 1 {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("10.0.0.9")}}, nil
	}
	body, err := session.fetchAIA(context.Background(), egress{}, harness.url("http", "rebind.aia.test", "/rebind"))
	if err != nil {
		t.Fatalf("固定 IP 后不应再次解析: %v", err)
	}
	if string(body) != "rebound-ok" {
		t.Fatalf("AIA 正文异常: %q", body)
	}
	if lookups != 1 {
		t.Fatalf("同一目标不应重复解析: %d", lookups)
	}
	dials := harness.dialSnapshot()
	if len(dials) != 1 || dials[0].ip.String() != "93.184.216.34" {
		t.Fatalf("应连接首次校验通过的 IP: %+v", dials)
	}
}

func TestAIA_FetchRejectsUnsafeTargets(t *testing.T) {
	answers := map[string][]net.IP{
		"first.aia.test":   aiaIPs("93.184.216.34"),
		"second.aia.test":  aiaIPs("93.184.216.35"),
		"private.aia.test": aiaIPs("10.0.0.8"),
		"mix.aia.test":     aiaIPs("93.184.216.36", "192.168.1.1"),
		"limits.aia.test":  aiaIPs("93.184.216.37"),
		"loop.aia.test":    aiaIPs("93.184.216.38"),
	}
	cases := []struct {
		name        string
		host        string
		path        string
		wantErrPart string
		wantDials   int
		wantHits    int
		wantLookups int
	}{
		{
			name:        "重定向到私网",
			host:        "first.aia.test",
			path:        "/private-redirect",
			wantErrPart: "不在公网范围",
			wantDials:   1,
			wantHits:    1,
			wantLookups: 2,
		},
		{
			name:        "DNS多结果含私网",
			host:        "mix.aia.test",
			path:        "/x",
			wantErrPart: "不在公网范围",
			wantDials:   0,
			wantHits:    0,
			wantLookups: 1,
		},
		{
			name:        "重定向协议非法",
			host:        "first.aia.test",
			path:        "/ftp-redirect",
			wantErrPart: "协议非法",
			wantDials:   1,
			wantHits:    1,
			wantLookups: 1,
		},
		{
			name:        "重定向缺少Location",
			host:        "first.aia.test",
			path:        "/missing-location",
			wantErrPart: "缺少 Location",
			wantDials:   1,
			wantHits:    1,
			wantLookups: 1,
		},
		{
			name:        "重定向次数上限",
			host:        "loop.aia.test",
			path:        "/loop",
			wantErrPart: "重定向次数超过上限",
			wantDials:   6,
			wantHits:    6,
			wantLookups: 6,
		},
		{
			name:        "HTTP状态码失败",
			host:        "limits.aia.test",
			path:        "/status-500",
			wantErrPart: "状态码 500",
			wantDials:   1,
			wantHits:    1,
			wantLookups: 1,
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			harness := newAIAHarness(t, nil, answers)
			session := harness.session(nil)
			_, err := session.fetchAIA(context.Background(), egress{}, harness.url("http", item.host, item.path))
			if err == nil || !strings.Contains(err.Error(), item.wantErrPart) {
				t.Fatalf("错误异常: got %v want包含 %q", err, item.wantErrPart)
			}
			if got := len(harness.dialSnapshot()); got != item.wantDials {
				t.Fatalf("拨号次数异常: got %d want %d", got, item.wantDials)
			}
			if got := len(harness.hitSnapshot()); got != item.wantHits {
				t.Fatalf("请求次数异常: got %d want %d", got, item.wantHits)
			}
			if got := len(harness.lookupSnapshot()); got != item.wantLookups {
				t.Fatalf("解析次数异常: got %d want %d", got, item.wantLookups)
			}
		})
	}
}

func TestAIA_ResponseLimits(t *testing.T) {
	answers := map[string][]net.IP{"limits.aia.test": aiaIPs("93.184.216.37")}
	t.Run("正文达到上限", func(t *testing.T) {
		harness := newAIAHarness(t, nil, answers)
		body, err := harness.session(nil).fetchAIA(context.Background(), egress{}, harness.url("http", "limits.aia.test", "/body-at-limit"))
		if err != nil {
			t.Fatalf("正文等于上限应成功: %v", err)
		}
		if len(body) != aiaMaxBodyBytes {
			t.Fatalf("正文长度异常: %d", len(body))
		}
	})
	t.Run("正文超限", func(t *testing.T) {
		harness := newAIAHarness(t, nil, answers)
		_, err := harness.session(nil).fetchAIA(context.Background(), egress{}, harness.url("http", "limits.aia.test", "/body-too-large"))
		if err == nil || !strings.Contains(err.Error(), "正文超过上限") {
			t.Fatalf("正文超限错误异常: %v", err)
		}
		if len(harness.hitSnapshot()) != 1 {
			t.Fatalf("应实际请求一次源站: %d", len(harness.hitSnapshot()))
		}
	})
	t.Run("首部超限", func(t *testing.T) {
		harness := newAIAHarness(t, nil, answers)
		_, err := harness.session(nil).fetchAIA(context.Background(), egress{}, harness.url("http", "limits.aia.test", "/header-too-large"))
		if err == nil || !strings.Contains(err.Error(), "首部超过上限") {
			t.Fatalf("首部超限错误异常: %v", err)
		}
		if len(harness.hitSnapshot()) != 1 {
			t.Fatalf("应实际请求一次源站: %d", len(harness.hitSnapshot()))
		}
	})
}

func TestAIA_HTTPSVerifiesCertificateAndHost(t *testing.T) {
	pki := newTestPKI(t)
	t.Run("证书与主机名匹配", func(t *testing.T) {
		harness := newAIAHarness(t, &pki.leaf, map[string][]net.IP{
			"aia.test": aiaIPs("93.184.216.39"),
		})
		body, err := harness.session(pki.roots).fetchAIA(context.Background(), egress{}, harness.url("https", "aia.test", "/ca"))
		if err != nil {
			t.Fatalf("HTTPS AIA 取链失败: %v", err)
		}
		if string(body) != "https-aia-ok" {
			t.Fatalf("HTTPS AIA 正文异常: %q", body)
		}
		hits := harness.hitSnapshot()
		if len(hits) != 1 || hits[0].host != "aia.test:"+strconv.Itoa(int(harness.origin.Port())) {
			t.Fatalf("HTTPS AIA Host 异常: %+v", hits)
		}
		dials := harness.dialSnapshot()
		if len(dials) != 1 || dials[0].ip.String() != "93.184.216.39" {
			t.Fatalf("HTTPS AIA 应拨固定公网 IP: %+v", dials)
		}
	})
	t.Run("证书主机名不匹配", func(t *testing.T) {
		wrongLeaf := pki.issue(t, []string{"wrong.test"}, nil)
		harness := newAIAHarness(t, &wrongLeaf, map[string][]net.IP{
			"aia.test": aiaIPs("93.184.216.39"),
		})
		_, err := harness.session(pki.roots).fetchAIA(context.Background(), egress{}, harness.url("https", "aia.test", "/ca"))
		if err == nil || !strings.Contains(err.Error(), "HTTPS 握手失败") {
			t.Fatalf("主机名不匹配应失败: %v", err)
		}
		if len(harness.hitSnapshot()) != 0 {
			t.Fatalf("握手失败不应发送 HTTP 请求: %+v", harness.hitSnapshot())
		}
		if len(harness.dialSnapshot()) != 1 {
			t.Fatalf("应尝试一次固定 IP 连接: %+v", harness.dialSnapshot())
		}
	})
}

func TestAIA_ViaUpstreamProxyUsesPinnedIP(t *testing.T) {
	answers := map[string][]net.IP{"proxy.aia.test": aiaIPs("93.184.216.41")}
	t.Run("代理以IP为目标", func(t *testing.T) {
		harness := newAIAHarness(t, nil, answers)
		connect := startConnectProxy(t, func(string) string { return harness.origin.String() })
		session := &connSession{
			admission: Admission{Config: compileTestConfig(t, nil)},
			aiaLookup: harness.lookup,
		}
		used := egress{
			useProxy: true,
			upstream: config.Upstream{
				ID:     "up1",
				Name:   "上游一",
				Scheme: config.SchemeHTTP,
				Host:   "127.0.0.1",
				Port:   int(connect.Addr().Port()),
			},
			name: "上游一",
		}
		body, err := session.fetchAIA(context.Background(), used, harness.url("http", "proxy.aia.test", "/proxy"))
		if err != nil {
			t.Fatalf("经代理取链失败: %v", err)
		}
		if string(body) != "proxy-aia-ok" {
			t.Fatalf("经代理取链正文异常: %q", body)
		}
		wantTarget := net.JoinHostPort("93.184.216.41", strconv.Itoa(int(harness.origin.Port())))
		targets := connect.Targets()
		if len(targets) != 1 || targets[0] != wantTarget {
			t.Fatalf("代理 CONNECT 目标应为已校验 IP: got %v want %q", targets, wantTarget)
		}
		hits := harness.hitSnapshot()
		if len(hits) != 1 || hits[0].host != "proxy.aia.test:"+strconv.Itoa(int(harness.origin.Port())) {
			t.Fatalf("隧道内 Host 应保留 AIA 主机名: %+v", hits)
		}
	})
	t.Run("代理失败不回退直连", func(t *testing.T) {
		harness := newAIAHarness(t, nil, answers)
		connect := startConnectProxy(t, nil)
		session := &connSession{
			admission: Admission{Config: compileTestConfig(t, nil)},
			aiaLookup: harness.lookup,
		}
		used := egress{
			useProxy: true,
			upstream: config.Upstream{
				ID:     "up1",
				Name:   "上游一",
				Scheme: config.SchemeHTTP,
				Host:   "127.0.0.1",
				Port:   int(connect.Addr().Port()),
			},
			name: "上游一",
		}
		if _, err := session.fetchAIA(context.Background(), used, harness.url("http", "proxy.aia.test", "/proxy")); err == nil {
			t.Fatal("代理解析/隧道失败时取链应失败")
		}
		if len(connect.Targets()) == 0 {
			t.Fatal("应尝试经代理建立隧道")
		}
		if len(harness.hitSnapshot()) != 0 {
			t.Fatalf("代理失败不得回退直连: %+v", harness.hitSnapshot())
		}
	})
}
