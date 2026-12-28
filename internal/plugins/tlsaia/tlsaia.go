// Package tlsaia 提供缺中间证书时的 AIA 补链插件。
package tlsaia

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

const (
	pluginID                = "tls_aia"
	pluginVersion           = "1.0.0"
	dataFile                = "tls_aia/data.json"
	cacheTTL                = time.Hour
	maxCacheEntries         = 32
	maxAIAURLs              = 4
	maxResponseCertificates = 8
	maxBundleIntermediates  = 64
	schemeHTTP              = "http"
	schemeHTTPS             = "https"
	pemCertificate          = "CERTIFICATE"
)

var pkcs7SignedDataOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

type pluginData struct{}

type parameters struct {
	OfflineBundle string `json:"offline_bundle"`
}

type cacheEntry struct {
	certs   []*x509.Certificate
	expires time.Time
	seq     uint64
}

type certCache struct {
	mu      sync.Mutex
	entries map[string]cacheEntry
	nextSeq uint64
}

func newCertCache() *certCache {
	return &certCache{entries: make(map[string]cacheEntry)}
}

func (c *certCache) get(key string, now time.Time) ([]*x509.Certificate, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, exists := c.entries[key]
	if !exists {
		return nil, false
	}
	if !now.Before(entry.expires) {
		delete(c.entries, key)
		return nil, false
	}
	return append([]*x509.Certificate(nil), entry.certs...), true
}

func (c *certCache) put(key string, certs []*x509.Certificate, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists {
		for len(c.entries) >= maxCacheEntries {
			c.evictLocked(now)
		}
	}
	seq := c.nextSeq
	c.nextSeq++
	c.entries[key] = cacheEntry{
		certs:   append([]*x509.Certificate(nil), certs...),
		expires: now.Add(cacheTTL),
		seq:     seq,
	}
}

func (c *certCache) evictLocked(now time.Time) {
	for key, entry := range c.entries {
		if !now.Before(entry.expires) {
			delete(c.entries, key)
		}
	}
	for len(c.entries) >= maxCacheEntries {
		var oldestKey string
		var oldestSeq uint64
		first := true
		for key, entry := range c.entries {
			if first || entry.seq < oldestSeq {
				oldestKey = key
				oldestSeq = entry.seq
				first = false
			}
		}
		delete(c.entries, oldestKey)
	}
}

// Plugin 实现缺链时的 AIA 补链能力。
type Plugin struct {
	offline []*x509.Certificate
	cache   *certCache
	now     func() time.Time
}

var _ plugin.ChainProvider = (*Plugin)(nil)

// Definition 返回插件元数据与构造工厂。
func Definition() plugin.Definition {
	return plugin.Definition{
		ID:          pluginID,
		Name:        "AIA 补链",
		Version:     pluginVersion,
		Description: "标准校验因缺中间证书失败时，经宿主受控出口读取叶子 AIA caIssuers 并补充中间证书",
		Source:      "luci-capture-proxy 内置",
		DataFile:    dataFile,
		New:         New,
	}
}

func init() {
	plugin.Register(Definition())
}

// New 加载数据文件与可选离线 bundle。
func New(cfg plugin.Config) (any, error) {
	var params parameters
	if err := plugin.DecodeStrict(cfg.Params, &params); err != nil {
		return nil, fmt.Errorf("解析 %s 参数: %w", pluginID, err)
	}
	if cfg.DataPath == "" {
		return nil, fmt.Errorf("%s 缺少数据文件", pluginID)
	}
	if _, err := plugin.LoadData[pluginData](cfg.DataPath); err != nil {
		return nil, fmt.Errorf("%s 加载数据文件: %w", pluginID, err)
	}
	offline, err := loadOfflineBundle(params.OfflineBundle)
	if err != nil {
		return nil, err
	}
	return &Plugin{offline: offline, cache: newCertCache(), now: time.Now}, nil
}

func loadOfflineBundle(path string) ([]*x509.Certificate, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取离线 bundle: %w", err)
	}
	certs, err := parseCertificates(content, maxBundleIntermediates)
	if err != nil {
		return nil, fmt.Errorf("解析离线 bundle: %w", err)
	}
	return certs, nil
}

// ProvideChain 仅在标准校验因缺链失败时补充中间证书。
func (p *Plugin) ProvideChain(ctx context.Context, req plugin.ChainRequest) ([]*x509.Certificate, error) {
	var unknown x509.UnknownAuthorityError
	if req.Err == nil || !errors.As(req.Err, &unknown) {
		return nil, nil
	}
	if len(req.Certs) == 0 || req.Certs[0] == nil {
		return nil, nil
	}
	urls := allowedAIAURLs(req.Certs[0].IssuingCertificateURL)
	now := p.now()
	for _, rawURL := range urls {
		if certs, ok := p.cache.get(rawURL, now); ok {
			return certs, nil
		}
	}
	var fetchErr error
	if req.Host != nil {
		for _, rawURL := range urls {
			if err := ctx.Err(); err != nil {
				fetchErr = err
				break
			}
			raw, err := req.Host.FetchAIA(ctx, rawURL)
			if err != nil {
				fetchErr = fmt.Errorf("获取 AIA 证书失败: %w", err)
				continue
			}
			certs, err := parseCertificates(raw, maxResponseCertificates)
			if err != nil {
				fetchErr = fmt.Errorf("解析 AIA 证书: %w", err)
				continue
			}
			p.cache.put(rawURL, certs, p.now())
			return certs, nil
		}
	}
	if len(p.offline) > 0 {
		return append([]*x509.Certificate(nil), p.offline...), nil
	}
	if fetchErr != nil {
		return nil, fetchErr
	}
	return nil, nil
}

func allowedAIAURLs(candidates []string) []string {
	allowed := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		if len(allowed) >= maxAIAURLs {
			break
		}
		parsed, err := url.Parse(candidate)
		if err != nil || parsed.Host == "" {
			continue
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != schemeHTTP && scheme != schemeHTTPS {
			continue
		}
		if _, exists := seen[candidate]; exists {
			continue
		}
		seen[candidate] = struct{}{}
		allowed = append(allowed, candidate)
	}
	return allowed
}

func parseCertificates(raw []byte, limit int) ([]*x509.Certificate, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("证书数据为空")
	}
	if block, rest := pem.Decode(raw); block != nil {
		var certs []*x509.Certificate
		for block != nil {
			if block.Type != pemCertificate {
				block, rest = pem.Decode(rest)
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("解析 PEM 证书: %w", err)
			}
			certs = append(certs, cert)
			if len(certs) > limit {
				return nil, fmt.Errorf("证书数量超过上限 %d", limit)
			}
			block, rest = pem.Decode(rest)
		}
		if len(certs) == 0 {
			return nil, errors.New("PEM 中没有证书")
		}
		return certs, nil
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		if isPKCS7(raw) {
			return nil, errors.New("不支持 PKCS#7 证书容器")
		}
		return nil, fmt.Errorf("解析 DER 证书: %w", err)
	}
	return []*x509.Certificate{cert}, nil
}

func isPKCS7(raw []byte) bool {
	var contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0,optional"`
	}
	if _, err := asn1.Unmarshal(raw, &contentInfo); err != nil {
		return false
	}
	return contentInfo.ContentType.Equal(pkcs7SignedDataOID)
}
