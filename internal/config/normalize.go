package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func NormalizeMAC(input string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(input))
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("非法 MAC %q", input)
	}
	allZero := true
	for _, octet := range hw {
		if octet != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", fmt.Errorf("MAC %q 不能全零", input)
	}
	if hw[0]&1 != 0 {
		return "", fmt.Errorf("MAC %q 是组播地址", input)
	}
	return hw.String(), nil
}

func (c *Config) Normalize() error {
	c.Network.LANInterface = strings.TrimSpace(c.Network.LANInterface)
	c.Web.Username = strings.TrimSpace(c.Web.Username)
	c.Web.Listen = strings.TrimSpace(c.Web.Listen)
	if listen, err := parseWebListen(c.Web.Listen); err == nil {
		c.Web.Listen = listen
	}
	if listen, err := parseMCPListen(c.MCP.Listen); err == nil {
		c.MCP.Listen = listen
	} else {
		c.MCP.Listen = strings.TrimSpace(c.MCP.Listen)
	}
	for i, cidr := range c.Network.ExcludeCIDRs {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil {
			c.Network.ExcludeCIDRs[i] = prefix.Masked().String()
		} else {
			c.Network.ExcludeCIDRs[i] = strings.TrimSpace(cidr)
		}
	}
	if prefix, err := netip.ParsePrefix(c.DNS.FakePrefix); err == nil {
		c.DNS.FakePrefix = prefix.Masked().String()
	}
	for i, port := range c.Proxy.CapturePorts {
		c.Proxy.CapturePorts[i].Protocol = strings.ToLower(strings.TrimSpace(port.Protocol))
	}
	for i := range c.Devices {
		device := &c.Devices[i]
		device.Name = strings.TrimSpace(device.Name)
		mac, err := NormalizeMAC(device.MAC)
		if err != nil {
			return fmt.Errorf("设备 %q: %w", device.Name, err)
		}
		device.MAC = mac
		for j, raw := range device.Policies {
			pattern, err := domain.ParsePattern(raw)
			if err != nil {
				return fmt.Errorf("设备 %s 策略 %q: %w", mac, raw, err)
			}
			device.Policies[j] = pattern.String()
		}
		for j := range device.Plugins {
			plugin := &device.Plugins[j]
			plugin.ID = strings.TrimSpace(plugin.ID)
			if len(plugin.Params) > 0 {
				var compact bytes.Buffer
				if err := json.Compact(&compact, plugin.Params); err == nil {
					plugin.Params = append(json.RawMessage(nil), compact.Bytes()...)
				}
			}
		}
	}
	for i := range c.Upstreams {
		upstream := &c.Upstreams[i]
		upstream.ID = strings.TrimSpace(upstream.ID)
		upstream.Name = strings.TrimSpace(upstream.Name)
		upstream.Scheme = strings.ToLower(strings.TrimSpace(upstream.Scheme))
		upstream.Host = strings.TrimSpace(upstream.Host)
		if host, err := domain.NormalizeHost(upstream.Host); err == nil {
			upstream.Host = host
		}
		upstream.TLS.CA = strings.TrimSpace(upstream.TLS.CA)
		upstream.TLS.ServerName = strings.TrimSpace(upstream.TLS.ServerName)
		if upstream.TLS.ServerName != "" {
			if serverName, err := domain.NormalizeHost(upstream.TLS.ServerName); err == nil {
				upstream.TLS.ServerName = serverName
			}
		}
	}
	for i := range c.Routes {
		route := &c.Routes[i]
		route.ID = strings.TrimSpace(route.ID)
		route.UpstreamID = strings.TrimSpace(route.UpstreamID)
		if route.DeviceMAC != "" {
			mac, err := NormalizeMAC(route.DeviceMAC)
			if err != nil {
				return fmt.Errorf("路由 %s: %w", route.ID, err)
			}
			route.DeviceMAC = mac
		}
		pattern, err := domain.ParsePattern(route.Pattern)
		if err != nil {
			return fmt.Errorf("路由 %s: %w", route.ID, err)
		}
		route.Pattern = pattern.String()
	}
	if err := rewrite.Normalize(&c.RequestModification); err != nil {
		return err
	}
	return nil
}
