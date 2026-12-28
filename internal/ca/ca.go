package ca

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
)

const (
	rootCertFile    = "ca.crt"
	rootKeyFile     = "ca.key"
	rootCommonName  = "luci-capture-proxy Root CA"
	rootOrg         = "luci-capture-proxy"
	rootValidity    = 10 * 365 * 24 * time.Hour
	leafValidity    = 365 * 24 * time.Hour
	clockSkew       = time.Hour
	serialBits      = 128
	subjectKeyBytes = 20
	leafCacheLimit  = 4096
)

var (
	ErrRootExpired = errors.New("根 CA 已过期")
	ErrCertBusy    = errors.New("证书缓存异常")
)

type Authority struct {
	mu         sync.Mutex
	root       *x509.Certificate
	rootKey    *ecdsa.PrivateKey
	rootPEM    []byte
	now        func() time.Time
	cache      map[string]*list.Element
	cacheOrder *list.List
}

type cacheEntry struct {
	host     string
	cert     *tls.Certificate
	notAfter time.Time
}

func LoadOrCreate(dir string, now func() time.Time) (*Authority, error) {
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("创建 CA 目录: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("设置 CA 目录权限: %w", err)
	}
	certPath := filepath.Join(dir, rootCertFile)
	keyPath := filepath.Join(dir, rootKeyFile)
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
		if err := createRoot(certPath, keyPath, now()); err != nil {
			return nil, err
		}
	} else if certErr != nil {
		return nil, fmt.Errorf("读取 CA 证书: %w", certErr)
	} else if keyErr != nil {
		return nil, fmt.Errorf("读取 CA 私钥: %w", keyErr)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("读取 CA 证书: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("读取 CA 私钥: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("CA 证书 PEM 无效")
	}
	root, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CA 证书: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("CA 私钥 PEM 无效")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("解析 CA 私钥: %w", err)
	}
	rootKey, ok := parsedKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("CA 私钥类型不受支持")
	}
	publicKey, ok := root.PublicKey.(*ecdsa.PublicKey)
	if !ok || !publicKey.Equal(&rootKey.PublicKey) {
		return nil, fmt.Errorf("CA 证书与私钥不匹配")
	}
	if !root.IsCA {
		return nil, fmt.Errorf("CA 证书缺少 CA 约束")
	}
	return &Authority{
		root:       root,
		rootKey:    rootKey,
		rootPEM:    certPEM,
		now:        now,
		cache:      make(map[string]*list.Element),
		cacheOrder: list.New(),
	}, nil
}

func createRoot(certPath, keyPath string, now time.Time) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("生成 CA 私钥: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	subjectKey, err := randomID()
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   rootCommonName,
			Organization: []string{rootOrg},
		},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(rootValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          subjectKey,
		AuthorityKeyId:        subjectKey,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("签发 CA 证书: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("编码 CA 私钥: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := writeNewFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := writeNewFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("创建 %s: %w", filepath.Base(path), err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("写入 %s: %w", filepath.Base(path), err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("同步 %s: %w", filepath.Base(path), err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("关闭 %s: %w", filepath.Base(path), err)
	}
	return nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), serialBits)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("生成证书序列号: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

func randomID() ([]byte, error) {
	id := make([]byte, subjectKeyBytes)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("生成证书标识: %w", err)
	}
	return id, nil
}

func (a *Authority) RootCertificate() *x509.Certificate {
	return a.root
}

func (a *Authority) CertificatePEM() []byte {
	return append([]byte(nil), a.rootPEM...)
}

func (a *Authority) FingerprintSHA256() string {
	sum := sha256.Sum256(a.root.Raw)
	parts := make([]string, 0, len(sum))
	for _, b := range sum {
		parts = append(parts, hex.EncodeToString([]byte{b}))
	}
	return strings.ToUpper(strings.Join(parts, ":"))
}

func (a *Authority) ServerCertificate(host string) (*tls.Certificate, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("证书主机名为空")
	}
	ip, isIP := parseIP(host)
	var normalized string
	var err error
	if isIP {
		normalized = ip.String()
	} else {
		normalized, err = domain.NormalizeHost(host)
		if err != nil {
			return nil, fmt.Errorf("证书主机名非法: %w", err)
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if !now.Before(a.root.NotAfter) {
		return nil, ErrRootExpired
	}
	if element, ok := a.cache[normalized]; ok {
		entry := element.Value.(*cacheEntry)
		if now.Add(clockSkew).Before(entry.notAfter) {
			a.cacheOrder.MoveToFront(element)
			return cloneTLSCert(entry.cert), nil
		}
		a.cacheOrder.Remove(element)
		delete(a.cache, normalized)
	}
	cert, notAfter, err := a.issueLocked(normalized, ip, isIP, now)
	if err != nil {
		return nil, err
	}
	element := a.cacheOrder.PushFront(&cacheEntry{host: normalized, cert: cert, notAfter: notAfter})
	a.cache[normalized] = element
	for a.cacheOrder.Len() > leafCacheLimit {
		oldest := a.cacheOrder.Back()
		a.cacheOrder.Remove(oldest)
		delete(a.cache, oldest.Value.(*cacheEntry).host)
	}
	return cloneTLSCert(cert), nil
}

func (a *Authority) issueLocked(host string, ip netip.Addr, isIP bool, now time.Time) (*tls.Certificate, time.Time, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("生成叶子私钥: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	subjectKey, err := randomID()
	if err != nil {
		return nil, time.Time{}, err
	}
	notAfter := now.Add(leafValidity)
	if notAfter.After(a.root.NotAfter) {
		notAfter = a.root.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          subjectKey,
		AuthorityKeyId:        a.root.SubjectKeyId,
	}
	if isIP {
		template.IPAddresses = []net.IP{net.IP(ip.AsSlice())}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.root, &key.PublicKey, a.rootKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("签发叶子证书: %w", err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        nil,
	}, notAfter, nil
}

func parseIP(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	if addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr, true
}

func cloneTLSCert(cert *tls.Certificate) *tls.Certificate {
	out := *cert
	out.Certificate = make([][]byte, len(cert.Certificate))
	for i, der := range cert.Certificate {
		out.Certificate[i] = append([]byte(nil), der...)
	}
	return &out
}
