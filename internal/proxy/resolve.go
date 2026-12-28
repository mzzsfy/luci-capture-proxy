package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

// resolveViaMapping 通过映射建立时记录的 DNS 服务器解析外部域名，避免使用系统解析器。
func resolveViaMapping(
	ctx context.Context,
	server netip.AddrPort,
	host string,
	fakePrefix netip.Prefix,
	timeout time.Duration,
) (netip.Addr, error) {
	if !server.IsValid() {
		return netip.Addr{}, errors.New("映射缺少 DNS 服务器")
	}
	if timeout <= 0 {
		return netip.Addr{}, errors.New("外部解析超时非法")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if fakePrefix.IsValid() && fakePrefix.Contains(addr) {
			return netip.Addr{}, errors.New("外部解析返回 fake 地址")
		}
		return addr, nil
	}

	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn(host), dns.TypeA)
	request.RecursionDesired = true

	client := &dns.Client{Net: "udp", Timeout: timeout}
	response, _, err := client.ExchangeContext(queryCtx, request, server.String())
	if err != nil {
		return netip.Addr{}, fmt.Errorf("映射 DNS 解析失败: %w", err)
	}
	if response.Truncated {
		client = &dns.Client{Net: "tcp", Timeout: timeout}
		response, _, err = client.ExchangeContext(queryCtx, request, server.String())
		if err != nil {
			return netip.Addr{}, fmt.Errorf("映射 DNS TCP 解析失败: %w", err)
		}
	}
	if response.Rcode != dns.RcodeSuccess {
		return netip.Addr{}, fmt.Errorf("映射 DNS 返回错误码 %s", dns.RcodeToString[response.Rcode])
	}
	for _, answer := range response.Answer {
		record, ok := answer.(*dns.A)
		if !ok || record.A == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(record.A.To4())
		if !ok || !addr.IsValid() || addr.IsUnspecified() {
			continue
		}
		addr = addr.Unmap()
		if fakePrefix.IsValid() && fakePrefix.Contains(addr) {
			continue
		}
		return addr, nil
	}
	return netip.Addr{}, errors.New("映射 DNS 未返回可用 A 记录")
}
