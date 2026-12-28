// Package tlsemudhra 提供 eMudhra 平台封禁基线与域名级兼容约束。
package tlsemudhra

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

const (
	pluginID      = "tls_emudhra"
	pluginVersion = "1.0.0"
	dataFile      = "tls_emudhra/data.json"
	spkiHexLength = sha256.Size * 2
	pinParamName  = "pin_sha256"
	patternParam  = "pattern"
)

type pluginData struct {
	BannedSPKI      []string `json:"banned_spki_sha256"`
	RemovedRootSPKI []string `json:"removed_root_spki_sha256"`
}

type compatParam struct {
	Pattern   string `json:"pattern"`
	PinSHA256 string `json:"pin_sha256"`
	Unsafe    bool   `json:"unsafe"`
}

type params struct {
	Compat []compatParam `json:"compat"`
}

type compatEntry struct {
	pattern domain.Pattern
	hasPin  bool
	pin     [sha256.Size]byte
	unsafe  bool
}

// Plugin 在标准校验通过后执行封禁匹配与兼容放行。
type Plugin struct {
	banned map[[sha256.Size]byte]struct{}
	compat []compatEntry
}

var _ plugin.Constraint = (*Plugin)(nil)

// Definition 返回插件元数据与构造工厂。
func Definition() plugin.Definition {
	return plugin.Definition{
		ID:          pluginID,
		Name:        "eMudhra 安全基线",
		Version:     pluginVersion,
		Description: "按版本化数据匹配平台封禁/移除证书 SPKI，默认拒绝并支持域名级 pin 或显式 unsafe 兼容",
		Source:      "luci-capture-proxy 内置；数据来源见随包 data.json",
		DataFile:    dataFile,
		New:         New,
	}
}

func init() {
	plugin.Register(Definition())
}

// New 校验参数与数据文件；任何无法解析的输入都失败关闭。
func New(cfg plugin.Config) (any, error) {
	var config params
	if err := plugin.DecodeStrict(cfg.Params, &config); err != nil {
		return nil, fmt.Errorf("解析 %s 参数: %w", pluginID, err)
	}
	if cfg.DataPath == "" {
		return nil, fmt.Errorf("%s 缺少数据文件", pluginID)
	}
	data, err := plugin.LoadData[pluginData](cfg.DataPath)
	if err != nil {
		return nil, fmt.Errorf("%s 加载数据文件: %w", pluginID, err)
	}
	banned, err := buildBanned(data.Value.BannedSPKI, data.Value.RemovedRootSPKI)
	if err != nil {
		return nil, fmt.Errorf("%s 数据文件: %w", pluginID, err)
	}
	compat, err := buildCompat(config.Compat)
	if err != nil {
		return nil, fmt.Errorf("%s 参数: %w", pluginID, err)
	}
	return &Plugin{banned: banned, compat: compat}, nil
}

func buildBanned(banned, removed []string) (map[[sha256.Size]byte]struct{}, error) {
	if banned == nil || removed == nil {
		return nil, errors.New("封禁列表与移除根列表必须同时存在")
	}
	set := make(map[[sha256.Size]byte]struct{}, len(banned)+len(removed))
	for _, list := range [][]string{banned, removed} {
		for _, value := range list {
			hash, err := parseSPKIHash(value)
			if err != nil {
				return nil, err
			}
			if _, exists := set[hash]; exists {
				return nil, fmt.Errorf("SPKI 重复: %s", value)
			}
			set[hash] = struct{}{}
		}
	}
	return set, nil
}

func buildCompat(entries []compatParam) ([]compatEntry, error) {
	seen := make(map[string]struct{}, len(entries))
	out := make([]compatEntry, 0, len(entries))
	for index, entry := range entries {
		pattern, err := domain.ParsePattern(entry.Pattern)
		if err != nil {
			return nil, fmt.Errorf("第 %d 项 %s: %w", index, patternParam, err)
		}
		key := pattern.String()
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("重复 pattern: %s", key)
		}
		seen[key] = struct{}{}
		pinSet := entry.PinSHA256 != ""
		if !pinSet && !entry.Unsafe {
			return nil, fmt.Errorf("pattern %s 无 pin 时必须显式 unsafe", key)
		}
		if pinSet && entry.Unsafe {
			return nil, fmt.Errorf("pattern %s 不能同时设置 pin 与 unsafe", key)
		}
		compiled := compatEntry{pattern: pattern, unsafe: entry.Unsafe}
		if pinSet {
			pin, err := parseSPKIHash(entry.PinSHA256)
			if err != nil {
				return nil, fmt.Errorf("pattern %s %s: %w", key, pinParamName, err)
			}
			compiled.hasPin = true
			compiled.pin = pin
		}
		out = append(out, compiled)
	}
	return out, nil
}

func parseSPKIHash(value string) ([sha256.Size]byte, error) {
	var hash [sha256.Size]byte
	if len(value) != spkiHexLength {
		return hash, fmt.Errorf("SPKI 哈希必须为 %d 位十六进制", spkiHexLength)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return hash, fmt.Errorf("SPKI 哈希不是合法十六进制: %w", err)
	}
	copy(hash[:], decoded)
	return hash, nil
}

func certSPKI(cert *x509.Certificate) [sha256.Size]byte {
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo)
}

// Check 命中封禁 SPKI 时默认拒绝，仅按域名兼容策略放行。
func (p *Plugin) Check(_ context.Context, req plugin.ConstraintRequest) error {
	if !p.containsBanned(req.Certs, req.VerifiedChains) {
		return nil
	}
	entry, err := p.matchCompat(req.Hostname)
	if err != nil {
		return fmt.Errorf("eMudhra 安全基线拒绝: %w", err)
	}
	leaf := leafCertificate(req.Certs, req.VerifiedChains)
	if leaf == nil {
		return errors.New("eMudhra 安全基线拒绝: 缺少叶子证书")
	}
	if entry.hasPin {
		if certSPKI(leaf) != entry.pin {
			return errors.New("eMudhra 安全基线拒绝: 兼容 pin 不匹配")
		}
		return nil
	}
	if !entry.unsafe {
		return errors.New("eMudhra 安全基线拒绝: 缺少兼容授权")
	}
	if req.Observer != nil {
		req.Observer.Observe(plugin.Event{
			Kind:     plugin.EventUnsafeCompatAllowed,
			Host:     req.Hostname,
			PluginID: pluginID,
		})
	}
	return nil
}

func (p *Plugin) containsBanned(certs []*x509.Certificate, chains [][]*x509.Certificate) bool {
	for _, cert := range certs {
		if p.isBanned(cert) {
			return true
		}
	}
	for _, chain := range chains {
		for _, cert := range chain {
			if p.isBanned(cert) {
				return true
			}
		}
	}
	return false
}

func (p *Plugin) isBanned(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	_, exists := p.banned[certSPKI(cert)]
	return exists
}

func (p *Plugin) matchCompat(host string) (compatEntry, error) {
	var matched compatEntry
	count := 0
	for _, entry := range p.compat {
		if entry.pattern.Match(host) {
			matched = entry
			count++
		}
	}
	if count == 0 {
		return compatEntry{}, errors.New("域名未配置兼容")
	}
	if count > 1 {
		return compatEntry{}, errors.New("多个兼容条目同时匹配")
	}
	return matched, nil
}

func leafCertificate(certs []*x509.Certificate, chains [][]*x509.Certificate) *x509.Certificate {
	for _, cert := range certs {
		if cert != nil {
			return cert
		}
	}
	for _, chain := range chains {
		for _, cert := range chain {
			if cert != nil {
				return cert
			}
		}
	}
	return nil
}
