//go:build linux

package nft

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const integrationEnv = "CAPTURE_PROXY_NFT_INTEGRATION"

func requireNFTIntegration(t *testing.T) {
	t.Helper()
	if os.Getenv(integrationEnv) != "1" {
		t.Skipf("设置 %s=1 后在具备 nft 与 NET_ADMIN 的 Linux 环境运行", integrationEnv)
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Fatalf("集成测试需要 nft 命令: %v", err)
	}
}

func runNFT(t *testing.T, ctx context.Context, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, "nft", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nft %v 失败: %v\n%s", args, err, output)
	}
	return string(output)
}

func TestIntegration_RealNFT_ApplyQueryClear(t *testing.T) {
	// Given 真实 nft 环境与一个无关的其他表
	// When 依次检查语法并应用多种规格，随后查询计数并清理自有表
	// Then 全部脚本被真实 nft 接受，其他表不受影响，清理幂等
	requireNFTIntegration(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	table := fmt.Sprintf("capture_proxy_it_%d", os.Getpid())
	other := fmt.Sprintf("capture_proxy_it_other_%d", os.Getpid())
	executor := NewExecutor(NewExecRunner())
	if err := executor.Clear(ctx, table); err != nil {
		t.Fatalf("清理残留自有表失败: %v", err)
	}
	runNFT(t, ctx, "destroy", "table", "inet", other)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
		defer cleanupCancel()
		if err := executor.Clear(cleanupCtx, table); err != nil {
			t.Errorf("清理自有表失败: %v", err)
		}
		if err := executor.Clear(cleanupCtx, other); err != nil {
			t.Errorf("清理无关表失败: %v", err)
		}
	})
	runNFT(t, ctx, "add", "table", "inet", other)
	runNFT(t, ctx, "add", "chain", "inet", other, "keep", "{ type filter hook input priority 0; }")
	runNFT(t, ctx, "add", "rule", "inet", other, "keep", "counter")

	activeMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	leaseMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	base := Spec{
		Table:           table,
		LANInterface:    "lo",
		ExcludePrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("127.0.0.0/8")},
		CapturePorts:    []uint16{80, 443},
		FakePrefix:      netip.MustParsePrefix("198.18.0.0/16"),
		Devices: []Device{
			{
				MAC:           activeMAC,
				ProxyPort:     15999,
				DNSPort:       25999,
				CaptureActive: true,
			},
			{
				MAC:       leaseMAC,
				ProxyPort: 15998,
				HasLease:  true,
			},
		},
	}
	variants := []struct {
		name string
		spec Spec
	}{
		{"捕获设备与租约设备", base},
		{"空规则", Spec{
			Table:        table,
			LANInterface: "lo",
			CapturePorts: []uint16{80, 443},
			FakePrefix:   netip.MustParsePrefix("198.18.0.0/16"),
		}},
		{"无排除前缀", Spec{
			Table:        table,
			LANInterface: "lo",
			CapturePorts: []uint16{80},
			FakePrefix:   netip.MustParsePrefix("198.18.0.0/16"),
			Devices: []Device{{
				MAC:           activeMAC,
				ProxyPort:     15999,
				DNSPort:       25999,
				CaptureActive: true,
			}},
		}},
		{"仅租约设备", Spec{
			Table:           table,
			LANInterface:    "lo",
			ExcludePrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
			CapturePorts:    []uint16{80, 443},
			FakePrefix:      netip.MustParsePrefix("198.18.0.0/16"),
			Devices: []Device{{
				MAC:       leaseMAC,
				ProxyPort: 15998,
				HasLease:  true,
			}},
		}},
	}
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			if err := executor.Apply(ctx, variant.spec, ApplyOptions{CheckSyntax: true}); err != nil {
				t.Fatalf("真实 nft 检查/应用失败: %v", err)
			}
		})
	}

	if err := executor.Apply(ctx, base, ApplyOptions{CheckSyntax: true}); err != nil {
		t.Fatalf("最终应用失败: %v", err)
	}
	listing := runNFT(t, ctx, "list", "table", "inet", table)
	for _, want := range []string{
		`counter quic_rejected {`,
		`udp dport 53 dnat ip to 127.0.0.1:25999`,
		`tcp dport 53 dnat ip to 127.0.0.1:25999`,
		`tcp dport { 80, 443 } dnat ip to 127.0.0.1:15999`,
		`ip daddr 198.18.0.0/16`,
		`udp dport 443 counter name "quic_rejected" reject with icmp port-unreachable`,
	} {
		if !strings.Contains(listing, want) {
			t.Errorf("真实表缺少内容 %q:\n%s", want, listing)
		}
	}

	packets, err := executor.QuicRejected(ctx, table)
	if err != nil {
		t.Fatalf("查询 QUIC 计数失败: %v", err)
	}
	if packets != 0 {
		t.Errorf("初始 QUIC 计数 = %d, 期望 0", packets)
	}
	if err := executor.Apply(ctx, base, ApplyOptions{}); err != nil {
		t.Fatalf("二次应用失败: %v", err)
	}
	if listing := runNFT(t, ctx, "list", "table", "inet", other); !strings.Contains(listing, "keep") {
		t.Errorf("应用规则后其他表被破坏:\n%s", listing)
	}
	if err := executor.Clear(ctx, table); err != nil {
		t.Fatalf("第一次清理失败: %v", err)
	}
	if output, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", table).CombinedOutput(); err == nil {
		t.Errorf("清理后自有表仍存在:\n%s", output)
	}
	if err := executor.Clear(ctx, table); err != nil {
		t.Fatalf("第二次清理（幂等）失败: %v", err)
	}
	if listing := runNFT(t, ctx, "list", "table", "inet", other); !strings.Contains(listing, "keep") {
		t.Errorf("清理后其他表被破坏:\n%s", listing)
	}
}
