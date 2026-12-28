package ca

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoadOrCreate_GeneratesPersistentRoot(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	// Given 空目录
	first, err := LoadOrCreate(dir, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	// Then 根证书可由自身校验且持久化
	root := first.RootCertificate()
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := root.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Fatalf("root self verification failed: %v", err)
	}
	if !root.IsCA || root.MaxPathLen != 0 {
		t.Errorf("root constraints invalid: isCA=%v maxPathLen=%d", root.IsCA, root.MaxPathLen)
	}
	if got := first.FingerprintSHA256(); !strings.Contains(got, ":") || strings.Contains(got, " ") {
		t.Errorf("fingerprint format = %q", got)
	}
	if pemBlock, _ := pem.Decode(first.CertificatePEM()); pemBlock == nil || pemBlock.Type != "CERTIFICATE" {
		t.Error("CA PEM 无效")
	}

	// When 重新加载，证书和密钥保持不变
	second, err := LoadOrCreate(dir, func() time.Time { return now.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	if second.FingerprintSHA256() != first.FingerprintSHA256() {
		t.Error("重新加载后根证书发生变化")
	}

	if runtime.GOOS != "windows" {
		keyInfo, err := os.Stat(dir + "/ca.key")
		if err != nil {
			t.Fatal(err)
		}
		if keyInfo.Mode().Perm() != 0o600 {
			t.Errorf("ca.key mode = %o", keyInfo.Mode().Perm())
		}
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm()&0o077 != 0 {
			t.Errorf("CA directory allows group/other access: %o", dirInfo.Mode().Perm())
		}
	}
}

func TestServerCertificate_DNSAndIP(t *testing.T) {
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	authority, err := LoadOrCreate(t.TempDir(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		host     string
		wantDNS  bool
		expected string
	}{
		{name: "DNS 规范化", host: "API.Example.COM.", wantDNS: true, expected: "api.example.com"},
		{name: "IDNA", host: "bücher.example", wantDNS: true, expected: "xn--bcher-kva.example"},
		{name: "IPv4", host: "192.0.2.10", expected: "192.0.2.10"},
		{name: "IPv6", host: "2001:db8::1", expected: "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert, err := authority.ServerCertificate(tt.host)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if leaf.NotBefore.After(now) || !leaf.NotAfter.After(now) {
				t.Errorf("validity invalid: %v - %v", leaf.NotBefore, leaf.NotAfter)
			}
			if leaf.NotAfter.After(authority.RootCertificate().NotAfter) {
				t.Error("leaf outlives root")
			}
			pool := x509.NewCertPool()
			pool.AddCert(authority.RootCertificate())
			if _, err := leaf.Verify(x509.VerifyOptions{
				Roots:       pool,
				CurrentTime: now,
				DNSName:     tt.expected,
				KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err != nil {
				t.Fatalf("leaf verify failed: %v", err)
			}
			if tt.wantDNS {
				if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != tt.expected {
					t.Errorf("DNSNames = %v", leaf.DNSNames)
				}
			} else {
				if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != tt.expected {
					t.Errorf("IPAddresses = %v", leaf.IPAddresses)
				}
			}
			if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
				t.Error("leaf 缺少 DigitalSignature")
			}
			if leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
				t.Error("leaf 缺少 ServerAuth")
			}
			if leaf.IsCA {
				t.Error("leaf 不能是 CA")
			}
		})
	}
}

func TestServerCertificate_CachesAndSeparatesHosts(t *testing.T) {
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	authority, err := LoadOrCreate(t.TempDir(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	first, err := authority.ServerCertificate("example.com")
	if err != nil {
		t.Fatal(err)
	}
	again, err := authority.ServerCertificate("EXAMPLE.COM.")
	if err != nil {
		t.Fatal(err)
	}
	if string(first.Certificate[0]) != string(again.Certificate[0]) {
		t.Error("同主机应从缓存返回同一叶子证书")
	}
	other, err := authority.ServerCertificate("other.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(first.Certificate[0]) == string(other.Certificate[0]) {
		t.Error("不同主机应签发不同叶子证书")
	}
	if _, err := authority.ServerCertificate(""); err == nil {
		t.Error("空主机名应失败")
	}
}

func TestServerCertificate_RenewsBeforeLeafExpiry(t *testing.T) {
	now := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	current := now
	authority, err := LoadOrCreate(t.TempDir(), func() time.Time { return current })
	if err != nil {
		t.Fatal(err)
	}

	first, err := authority.ServerCertificate("renew.example.com")
	if err != nil {
		t.Fatal(err)
	}

	current = now.Add(leafValidity - 2*clockSkew)
	stillCached, err := authority.ServerCertificate("renew.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(stillCached.Certificate[0]) != string(first.Certificate[0]) {
		t.Fatal("未到续签窗口时不应重新签发")
	}

	current = now.Add(leafValidity - clockSkew/2)
	renewed, err := authority.ServerCertificate("renew.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if string(renewed.Certificate[0]) == string(first.Certificate[0]) {
		t.Fatal("进入续签窗口后应重新签发叶子证书")
	}
	leaf, err := x509.ParseCertificate(renewed.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.NotBefore.Equal(current.Add(-clockSkew)) || !leaf.NotAfter.Equal(current.Add(leafValidity)) {
		t.Fatalf("续签叶子有效期错误: %v - %v", leaf.NotBefore, leaf.NotAfter)
	}
	pool := x509.NewCertPool()
	pool.AddCert(authority.RootCertificate())
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: current,
		DNSName:     "renew.example.com",
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("续签叶子校验失败: %v", err)
	}
}

func TestServerCertificate_RejectsExpiredRootForCachedLeaf(t *testing.T) {
	now := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
	current := now
	authority, err := LoadOrCreate(t.TempDir(), func() time.Time { return current })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.ServerCertificate("cached.example.com"); err != nil {
		t.Fatal(err)
	}
	current = now.Add(rootValidity)
	if _, err := authority.ServerCertificate("cached.example.com"); !errors.Is(err, ErrRootExpired) {
		t.Fatalf("根证书过期后缓存命中应返回 ErrRootExpired，实际 %v", err)
	}
}

func TestLoadOrCreate_RejectsBrokenFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/ca.crt", []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/ca.key", []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir, time.Now); err == nil {
		t.Fatal("损坏的 CA 文件应报错")
	}
}

func TestAuthority_ServerCertificateVerifyWithTLS(t *testing.T) {
	// Given 根 CA 与签发给 example.com 的叶子
	now := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	authority, err := LoadOrCreate(t.TempDir(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	cert, err := authority.ServerCertificate("example.com")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(authority.RootCertificate())
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])

	// When 使用根池按主机名校验
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "example.com", CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "wrong.example.com", CurrentTime: now}); err == nil {
		t.Error("错误主机名应校验失败")
	}
	if net.ParseIP("example.com") != nil {
		t.Fatal("测试前提错误")
	}
}
