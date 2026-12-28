// Package tlsverify 负责上游 TLS 的完整标准校验与插件编排。
package tlsverify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

// Config 是校验器配置；Roots 为 nil 时使用系统根，Now 为 nil 时使用当前时间。
type Config struct {
	Roots    *x509.CertPool
	Now      func() time.Time
	Plugins  []plugin.Active
	Observer plugin.Observer
}

// Result 保留已验证链与本次补充的中间证书。
type Result struct {
	VerifiedChains     [][]*x509.Certificate
	AddedIntermediates []*x509.Certificate
}

// Stats 是只读计数快照。
type Stats struct {
	Verified             uint64
	Failed               uint64
	ChainRequests        uint64
	ChainSupplied        uint64
	ChainFailures        uint64
	ConstraintRejections uint64
	UnsafeCompatAllows   uint64
}

type chainEntry struct {
	id       string
	provider plugin.ChainProvider
}

type constraintEntry struct {
	id         string
	constraint plugin.Constraint
}

type counters struct {
	verified             atomic.Uint64
	failed               atomic.Uint64
	chainRequests        atomic.Uint64
	chainSupplied        atomic.Uint64
	chainFailures        atomic.Uint64
	constraintRejections atomic.Uint64
	unsafeCompatAllows   atomic.Uint64
}

// Verifier 是并发安全的校验器；每个上游连接持有一份插件实例快照。
type Verifier struct {
	roots          *x509.CertPool
	now            func() time.Time
	chainProviders []chainEntry
	constraints    []constraintEntry
	counters       *counters
	observer       plugin.Observer
}

// New 校验插件集合、固定执行顺序并准备根证书池。
func New(cfg Config) (*Verifier, error) {
	roots := cfg.Roots
	if roots == nil {
		system, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("读取系统根证书: %w", err)
		}
		roots = system
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	active := append([]plugin.Active(nil), cfg.Plugins...)
	sort.Slice(active, func(i, j int) bool {
		return active[i].Definition.ID < active[j].Definition.ID
	})
	counters := &counters{}
	v := &Verifier{
		roots:    roots,
		now:      now,
		counters: counters,
	}
	for i, entry := range active {
		if strings.TrimSpace(entry.Definition.ID) == "" {
			return nil, fmt.Errorf("插件 ID 为空")
		}
		if entry.Instance == nil {
			return nil, fmt.Errorf("插件 %s 实例为空", entry.Definition.ID)
		}
		if i > 0 && active[i-1].Definition.ID == entry.Definition.ID {
			return nil, fmt.Errorf("插件重复: %s", entry.Definition.ID)
		}
		supported := false
		if provider, ok := entry.Instance.(plugin.ChainProvider); ok {
			v.chainProviders = append(v.chainProviders, chainEntry{id: entry.Definition.ID, provider: provider})
			supported = true
		}
		if constraint, ok := entry.Instance.(plugin.Constraint); ok {
			v.constraints = append(v.constraints, constraintEntry{id: entry.Definition.ID, constraint: constraint})
			supported = true
		}
		if !supported {
			return nil, fmt.Errorf("插件 %s 未实现 TLS 校验能力", entry.Definition.ID)
		}
	}
	next := cfg.Observer
	v.observer = plugin.ObserverFunc(func(event plugin.Event) {
		switch event.Kind {
		case plugin.EventVerifySucceeded:
			counters.verified.Add(1)
		case plugin.EventVerifyFailed:
			counters.failed.Add(1)
		case plugin.EventChainRequested:
			counters.chainRequests.Add(1)
		case plugin.EventChainSupplied:
			counters.chainSupplied.Add(1)
		case plugin.EventChainFailed:
			counters.chainFailures.Add(1)
		case plugin.EventConstraintRejected:
			counters.constraintRejections.Add(1)
		case plugin.EventUnsafeCompatAllowed:
			counters.unsafeCompatAllows.Add(1)
		}
		if next != nil {
			next.Observe(event)
		}
	})
	return v, nil
}

// Verify 执行完整标准校验；仅在缺链失败时补链并重跑校验，成功后执行约束。
func (v *Verifier) Verify(ctx context.Context, host string, certs []*x509.Certificate, rawCerts [][]byte, hostEnv plugin.Host) (Result, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return v.fail("", Result{}, errors.New("校验主机名为空"))
	}
	if err := ctx.Err(); err != nil {
		return v.fail(host, Result{}, err)
	}
	if len(certs) == 0 {
		if len(rawCerts) == 0 {
			return v.fail(host, Result{}, errors.New("证书链为空"))
		}
		parsed := make([]*x509.Certificate, 0, len(rawCerts))
		for index, raw := range rawCerts {
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return v.fail(host, Result{}, fmt.Errorf("解析第 %d 个原始证书: %w", index, err))
			}
			parsed = append(parsed, cert)
		}
		certs = parsed
	}
	for index, cert := range certs {
		if cert == nil {
			return v.fail(host, Result{}, fmt.Errorf("证书链第 %d 项为空", index))
		}
	}

	result := Result{}
	chains, err := v.standardVerify(host, certs, nil)
	if err != nil {
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			return v.fail(host, Result{}, fmt.Errorf("上游证书校验失败: %w", err))
		}
		added := v.supplement(ctx, host, certs, err, hostEnv)
		if len(added) > 0 {
			result.AddedIntermediates = added
			chains, err = v.standardVerify(host, certs, added)
		}
		if err != nil {
			return v.fail(host, result, fmt.Errorf("上游证书校验失败: %w", err))
		}
	}
	result.VerifiedChains = chains

	for _, entry := range v.constraints {
		checkErr := entry.constraint.Check(ctx, plugin.ConstraintRequest{
			Hostname:       host,
			Certs:          certs,
			VerifiedChains: chains,
			Observer:       v.observer,
		})
		if checkErr != nil {
			v.observe(plugin.Event{Kind: plugin.EventConstraintRejected, Host: host, PluginID: entry.id, Err: checkErr})
			return v.fail(host, result, fmt.Errorf("插件 %s 否决上游证书: %w", entry.id, checkErr))
		}
	}
	v.observe(plugin.Event{Kind: plugin.EventVerifySucceeded, Host: host})
	return result, nil
}

func (v *Verifier) supplement(ctx context.Context, host string, certs []*x509.Certificate, verifyErr error, hostEnv plugin.Host) []*x509.Certificate {
	if len(v.chainProviders) == 0 {
		return nil
	}
	var added []*x509.Certificate
	seen := make(map[string]struct{})
	for _, entry := range v.chainProviders {
		v.observe(plugin.Event{Kind: plugin.EventChainRequested, Host: host, PluginID: entry.id})
		certsFromPlugin, err := entry.provider.ProvideChain(ctx, plugin.ChainRequest{
			Hostname: host,
			Certs:    certs,
			Err:      verifyErr,
			Host:     hostEnv,
			Observer: v.observer,
		})
		if err != nil {
			v.observe(plugin.Event{Kind: plugin.EventChainFailed, Host: host, PluginID: entry.id, Err: err})
			continue
		}
		if len(certsFromPlugin) == 0 {
			continue
		}
		v.observe(plugin.Event{Kind: plugin.EventChainSupplied, Host: host, PluginID: entry.id})
		for _, cert := range certsFromPlugin {
			if cert == nil {
				continue
			}
			key := string(cert.Raw)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			added = append(added, cert)
		}
	}
	return added
}

func (v *Verifier) standardVerify(host string, certs []*x509.Certificate, extra []*x509.Certificate) ([][]*x509.Certificate, error) {
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	for _, cert := range extra {
		intermediates.AddCert(cert)
	}
	return certs[0].Verify(x509.VerifyOptions{
		Roots:         v.roots,
		Intermediates: intermediates,
		CurrentTime:   v.now(),
		DNSName:       host,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
}

func (v *Verifier) fail(host string, result Result, err error) (Result, error) {
	v.observe(plugin.Event{Kind: plugin.EventVerifyFailed, Host: host, Err: err})
	return result, err
}

func (v *Verifier) observe(event plugin.Event) {
	v.observer.Observe(event)
}

// Stats 返回当前计数快照。
func (v *Verifier) Stats() Stats {
	return Stats{
		Verified:             v.counters.verified.Load(),
		Failed:               v.counters.failed.Load(),
		ChainRequests:        v.counters.chainRequests.Load(),
		ChainSupplied:        v.counters.chainSupplied.Load(),
		ChainFailures:        v.counters.chainFailures.Load(),
		ConstraintRejections: v.counters.constraintRejections.Load(),
		UnsafeCompatAllows:   v.counters.unsafeCompatAllows.Load(),
	}
}

// TLSConfig 返回强制完整校验的 tls.Config 副本。
func (v *Verifier) TLSConfig(base *tls.Config, host string, hostEnv plugin.Host) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.InsecureSkipVerify = true
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	cfg.VerifyConnection = v.VerifyConnection(host, hostEnv)
	return cfg
}

// VerifyConnection 生成 tls.Config.VerifyConnection 回调。
func (v *Verifier) VerifyConnection(host string, hostEnv plugin.Host) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		rawCerts := make([][]byte, 0, len(state.PeerCertificates))
		for _, cert := range state.PeerCertificates {
			if cert != nil {
				rawCerts = append(rawCerts, cert.Raw)
			}
		}
		_, err := v.Verify(context.Background(), host, state.PeerCertificates, rawCerts, hostEnv)
		return err
	}
}
