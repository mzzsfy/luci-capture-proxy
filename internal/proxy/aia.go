package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/upstream"
)

const (
	aiaFetchTimeout     = 10 * time.Second
	aiaMaxRedirects     = 5
	aiaMaxBodyBytes     = 1 << 20
	aiaMaxHeaderBytes   = 64 << 10
	aiaHeaderReadBuffer = 16 << 10
	aiaUserAgent        = "luci-capture-proxy"
	defaultAIAHTTPPort  = 80
	defaultAIAHTTPSPort = 443
)

var (
	aiaBlockedIPv4 = mustPrefixes(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"192.88.99.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
	)
	aiaGlobalIPv6  = netip.MustParsePrefix("2000::/3")
	aiaBlockedIPv6 = mustPrefixes(
		"2001::/23",
		"2001:db8::/32",
		"3fff::/20",
	)
)

func mustPrefixes(values ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefixes = append(prefixes, netip.MustParsePrefix(value))
	}
	return prefixes
}

type aiaTarget struct {
	url        *url.URL
	host       string
	hostHeader string
	port       int
}

func (s *connSession) fetchAIA(ctx context.Context, used egress, rawURL string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fetchCtx, cancel := context.WithTimeout(ctx, aiaFetchTimeout)
	defer cancel()

	current := rawURL
	for redirects := 0; ; redirects++ {
		target, err := parseAIATarget(current)
		if err != nil {
			return nil, err
		}
		lookup := s.aiaLookup
		if lookup == nil {
			lookup = net.DefaultResolver.LookupIPAddr
		}
		ip, err := resolvePublicAIA(fetchCtx, target.host, lookup)
		if err != nil {
			return nil, err
		}
		status, location, body, err := s.fetchAIAHop(fetchCtx, used, target, ip)
		if err != nil {
			return nil, err
		}
		if status >= http.StatusOK && status < http.StatusMultipleChoices {
			return body, nil
		}
		if isRedirectStatus(status) {
			if location == "" {
				return nil, fmt.Errorf("AIA 重定向缺少 Location（状态码 %d）", status)
			}
			if redirects >= aiaMaxRedirects {
				return nil, errors.New("AIA 重定向次数超过上限")
			}
			next, err := target.url.Parse(location)
			if err != nil {
				return nil, fmt.Errorf("AIA 重定向地址非法: %w", err)
			}
			current = next.String()
			continue
		}
		return nil, fmt.Errorf("AIA 获取失败: HTTP 状态码 %d", status)
	}
}

func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func parseAIATarget(raw string) (aiaTarget, error) {
	if raw == "" {
		return aiaTarget{}, errors.New("AIA 地址为空")
	}
	if strings.ContainsAny(raw, "\r\n\t") {
		return aiaTarget{}, errors.New("AIA 地址包含非法控制字符")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return aiaTarget{}, fmt.Errorf("AIA 地址非法: %w", err)
	}
	if parsed.User != nil {
		return aiaTarget{}, errors.New("AIA 地址不允许携带凭据")
	}
	if parsed.Opaque != "" {
		return aiaTarget{}, errors.New("AIA 地址格式非法")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return aiaTarget{}, fmt.Errorf("AIA 地址协议非法: %s", parsed.Scheme)
	}
	parsed.Scheme = scheme
	parsed.Fragment = ""
	parsed.RawFragment = ""
	hostInput := parsed.Hostname()
	if hostInput == "" {
		return aiaTarget{}, errors.New("AIA 地址缺少主机名")
	}
	port := defaultAIAHTTPPort
	if scheme == "https" {
		port = defaultAIAHTTPSPort
	}
	if portText := parsed.Port(); portText != "" {
		number, err := strconv.Atoi(portText)
		if err != nil || number <= 0 || number > 65535 {
			return aiaTarget{}, errors.New("AIA 地址端口非法")
		}
		port = number
	}
	host, err := domain.NormalizeHost(hostInput)
	if err != nil {
		return aiaTarget{}, fmt.Errorf("AIA 主机名非法: %w", err)
	}
	hostHeader := host
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		hostHeader = "[" + host + "]"
	}
	if port != defaultPortForScheme(scheme) {
		hostHeader = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return aiaTarget{url: parsed, host: host, hostHeader: hostHeader, port: port}, nil
}

func defaultPortForScheme(scheme string) int {
	if scheme == "https" {
		return defaultAIAHTTPSPort
	}
	return defaultAIAHTTPPort
}

func resolvePublicAIA(
	ctx context.Context,
	host string,
	lookup func(context.Context, string) ([]net.IPAddr, error),
) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if !isPublicAIAAddress(addr) {
			return netip.Addr{}, errors.New("AIA 目标地址不在公网范围")
		}
		return addr, nil
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	resolved, err := lookup(ctx, host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("AIA 目标域名解析失败: %w", err)
	}
	if len(resolved) == 0 {
		return netip.Addr{}, errors.New("AIA 目标域名没有可用地址")
	}
	addresses := make([]netip.Addr, 0, len(resolved))
	for _, item := range resolved {
		addr, ok := netip.AddrFromSlice(item.IP)
		if !ok {
			return netip.Addr{}, errors.New("AIA 目标域名解析结果非法")
		}
		addr = addr.Unmap()
		if !isPublicAIAAddress(addr) {
			return netip.Addr{}, errors.New("AIA 目标域名解析结果不在公网范围")
		}
		addresses = append(addresses, addr)
	}
	for _, addr := range addresses {
		if addr.Is4() {
			return addr, nil
		}
	}
	return addresses[0], nil
}

func isPublicAIAAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() {
		return false
	}
	if addr.Is4() {
		for _, prefix := range aiaBlockedIPv4 {
			if prefix.Contains(addr) {
				return false
			}
		}
		return true
	}
	if !aiaGlobalIPv6.Contains(addr) {
		return false
	}
	for _, prefix := range aiaBlockedIPv6 {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func (s *connSession) fetchAIAHop(
	ctx context.Context,
	used egress,
	target aiaTarget,
	ip netip.Addr,
) (status int, location string, body []byte, err error) {
	conn, err := s.dialAIA(ctx, used, ip, target.port)
	if err != nil {
		return 0, "", nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if target.url.Scheme == "https" {
		tlsConfig := &tls.Config{
			ServerName: target.host,
			NextProtos: []string{"http/1.1"},
		}
		if s.aiaRoots != nil {
			tlsConfig.RootCAs = s.aiaRoots
		}
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return 0, "", nil, fmt.Errorf("AIA HTTPS 握手失败: %w", err)
		}
		conn = tlsConn
		defer conn.Close()
	}

	requestURL := *target.url
	requestURL.Scheme = ""
	requestURL.Host = ""
	requestURL.User = nil
	request := &http.Request{
		Method: http.MethodGet,
		URL:    &requestURL,
		Host:   target.hostHeader,
		Header: make(http.Header),
		Close:  true,
	}
	request.Header.Set("User-Agent", aiaUserAgent)
	request.Header.Set("Accept", "*/*")
	if err := request.Write(conn); err != nil {
		return 0, "", nil, fmt.Errorf("AIA 请求发送失败: %w", err)
	}

	capped := &aiaCappedReader{reader: conn, limit: aiaMaxHeaderBytes + aiaHeaderReadBuffer}
	reader := bufio.NewReaderSize(capped, aiaHeaderReadBuffer)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return 0, "", nil, fmt.Errorf("AIA 响应首部非法: %w", err)
	}
	headerBytes := capped.read - int64(reader.Buffered())
	if headerBytes > aiaMaxHeaderBytes {
		_ = response.Body.Close()
		return 0, "", nil, errors.New("AIA 响应首部超过上限")
	}
	defer response.Body.Close()

	if isRedirectStatus(response.StatusCode) {
		return response.StatusCode, response.Header.Get("Location"), nil, nil
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return response.StatusCode, "", nil, nil
	}
	capped.limit = capped.read + aiaMaxBodyBytes + aiaHeaderReadBuffer
	limited := io.LimitReader(response.Body, aiaMaxBodyBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return 0, "", nil, fmt.Errorf("AIA 响应正文读取失败: %w", err)
	}
	if len(data) > aiaMaxBodyBytes {
		return 0, "", nil, errors.New("AIA 响应正文超过上限")
	}
	return response.StatusCode, "", data, nil
}

func (s *connSession) dialAIA(ctx context.Context, used egress, ip netip.Addr, port int) (net.Conn, error) {
	if s.aiaDial != nil {
		return s.aiaDial(ctx, used, ip, port)
	}
	timeout := time.Duration(s.admission.Config.Limits().DialTimeout)
	if used.useProxy {
		return upstream.DialTunnel(ctx, used.upstream, upstream.Target{
			Host: ip.String(),
			Port: port,
		}, timeout)
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &net.Dialer{}
	return dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
}

type aiaCappedReader struct {
	reader io.Reader
	read   int64
	limit  int64
}

func (r *aiaCappedReader) Read(p []byte) (int, error) {
	remaining := r.limit - r.read
	if remaining <= 0 {
		return 0, errors.New("AIA 响应超过安全上限")
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := r.reader.Read(p)
	r.read += int64(n)
	return n, err
}
