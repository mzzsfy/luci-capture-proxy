package config

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/domain"
	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

type RouteDecision struct {
	Matched        bool
	RouteID        string
	Pattern        string
	UpstreamID     string
	UpstreamName   string
	FallbackDirect bool
}

type compiledRoute struct {
	route    Route
	pattern  domain.Pattern
	fallback bool
	priority int
}

type compiledDevice struct {
	device   Device
	policies []domain.Pattern
}

type Compiled struct {
	cfg          Config
	devices      map[string]*compiledDevice
	bySlot       map[int]*compiledDevice
	captures     map[int]string
	upstreams    map[string]Upstream
	globalRoutes []compiledRoute
	deviceRoutes map[string][]compiledRoute
	rewrite      *rewrite.Program
}

func Compile(cfg Config) (*Compiled, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cloned := cfg.Clone()
	out := &Compiled{
		cfg:          cloned,
		devices:      make(map[string]*compiledDevice, len(cloned.Devices)),
		bySlot:       make(map[int]*compiledDevice, len(cloned.Devices)),
		captures:     make(map[int]string, len(cloned.Proxy.CapturePorts)),
		upstreams:    make(map[string]Upstream, len(cloned.Upstreams)),
		deviceRoutes: make(map[string][]compiledRoute),
	}
	for _, capture := range cloned.Proxy.CapturePorts {
		out.captures[capture.Port] = capture.Protocol
	}
	for _, upstream := range cloned.Upstreams {
		out.upstreams[upstream.ID] = upstream
	}
	for i := range cloned.Devices {
		device := cloned.Devices[i]
		cd := &compiledDevice{device: device}
		for _, raw := range device.Policies {
			pattern, err := domain.ParsePattern(raw)
			if err != nil {
				return nil, fmt.Errorf("设备 %s 策略 %q: %w", device.MAC, raw, err)
			}
			cd.policies = append(cd.policies, pattern)
		}
		out.devices[device.MAC] = cd
		out.bySlot[device.Slot] = cd
	}
	for _, route := range cloned.Routes {
		pattern, err := domain.ParsePattern(route.Pattern)
		if err != nil {
			return nil, fmt.Errorf("路由 %s: %w", route.ID, err)
		}
		item := compiledRoute{route: route, pattern: pattern}
		item.fallback = cloned.RouteDefaults.FallbackDirect
		if route.FallbackDirect != nil {
			item.fallback = *route.FallbackDirect
		}
		item.priority = cloned.RouteDefaults.Priority
		if route.Priority != nil {
			item.priority = *route.Priority
		}
		if route.DeviceMAC == "" {
			out.globalRoutes = append(out.globalRoutes, item)
		} else {
			out.deviceRoutes[route.DeviceMAC] = append(out.deviceRoutes[route.DeviceMAC], item)
		}
	}
	sortRoutes(out.globalRoutes)
	for mac := range out.deviceRoutes {
		sortRoutes(out.deviceRoutes[mac])
	}
	program, err := rewrite.Compile(cloned.RequestModification)
	if err != nil {
		return nil, err
	}
	out.rewrite = program
	return out, nil
}

func sortRoutes(routes []compiledRoute) {
	sort.SliceStable(routes, func(i, j int) bool {
		a, b := routes[i], routes[j]
		if a.pattern.SpecificityLabels() != b.pattern.SpecificityLabels() {
			return a.pattern.SpecificityLabels() > b.pattern.SpecificityLabels()
		}
		if a.pattern.KindRank() != b.pattern.KindRank() {
			return a.pattern.KindRank() > b.pattern.KindRank()
		}
		if a.priority != b.priority {
			return a.priority > b.priority
		}
		return a.route.ID < b.route.ID
	})
}

func (c *Compiled) Config() Config {
	return c.cfg.Clone()
}

func (c *Compiled) ProxySettings() Proxy {
	out := c.cfg.Proxy
	out.CapturePorts = append([]CapturePort(nil), c.cfg.Proxy.CapturePorts...)
	return out
}

func (c *Compiled) DNSSettings() DNS {
	return c.cfg.DNS
}

func (c *Compiled) Limits() Limits {
	return c.cfg.Limits
}

func (c *Compiled) FlowSettings() Flows {
	return c.cfg.Flows
}

// RequestRewrite 返回当前配置对应的只读请求修改程序。
func (c *Compiled) RequestRewrite() *rewrite.Program {
	return c.rewrite
}

// RequestModification 返回请求修改配置的副本。
func (c *Compiled) RequestModification() rewrite.RequestModification {
	return c.cfg.RequestModification.Clone()
}

func (c *Compiled) FakePrefix() netip.Prefix {
	prefix, err := netip.ParsePrefix(c.cfg.DNS.FakePrefix)
	if err != nil {
		return netip.Prefix{}
	}
	return prefix
}

func (c *Compiled) FakeTTL() time.Duration {
	return time.Duration(c.cfg.DNS.FakeTTL)
}

func (c *Compiled) Devices() []Device {
	out := make([]Device, 0, len(c.cfg.Devices))
	for _, device := range c.cfg.Devices {
		out = append(out, cloneDevice(device))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

func (c *Compiled) DeviceByMAC(mac string) (Device, bool) {
	device, ok := c.devices[mac]
	if !ok {
		return Device{}, false
	}
	return cloneDevice(device.device), true
}

func (c *Compiled) DeviceBySlot(slot int) (Device, bool) {
	device, ok := c.bySlot[slot]
	if !ok {
		return Device{}, false
	}
	return cloneDevice(device.device), true
}

func (c *Compiled) CaptureEnabled() bool {
	return c.cfg.CaptureEnabled
}

func (c *Compiled) CaptureActive(mac string) bool {
	device, ok := c.devices[mac]
	return ok && c.cfg.CaptureEnabled && device.device.Enabled
}

func (c *Compiled) MatchPolicy(mac, host string) bool {
	if !c.CaptureActive(mac) {
		return false
	}
	device := c.devices[mac]
	for _, pattern := range device.policies {
		if pattern.Match(host) {
			return true
		}
	}
	return false
}

func (c *Compiled) SelectRoute(mac, host string) RouteDecision {
	if _, err := domain.NormalizeHost(host); err != nil {
		return RouteDecision{}
	}
	if routes := c.deviceRoutes[mac]; len(routes) > 0 {
		if route, ok := firstMatchingRoute(routes, host); ok {
			return c.decision(route)
		}
	}
	if route, ok := firstMatchingRoute(c.globalRoutes, host); ok {
		return c.decision(route)
	}
	return RouteDecision{}
}

func firstMatchingRoute(routes []compiledRoute, host string) (compiledRoute, bool) {
	for _, route := range routes {
		if route.route.Enabled && route.pattern.Match(host) {
			return route, true
		}
	}
	return compiledRoute{}, false
}

func (c *Compiled) decision(route compiledRoute) RouteDecision {
	decision := RouteDecision{
		Matched:        true,
		RouteID:        route.route.ID,
		Pattern:        route.pattern.String(),
		UpstreamID:     route.route.UpstreamID,
		FallbackDirect: route.fallback,
	}
	if upstream, ok := c.upstreams[route.route.UpstreamID]; ok {
		decision.UpstreamName = upstream.Name
	}
	return decision
}

func (c *Compiled) UpstreamByID(id string) (Upstream, bool) {
	upstream, ok := c.upstreams[id]
	return upstream, ok
}

func (c *Compiled) PortProtocol(port int) (string, bool) {
	protocol, ok := c.captures[port]
	return protocol, ok
}

func (c *Compiled) ProxyPort(slot int) int {
	return c.cfg.Proxy.PortBase + slot
}

func (c *Compiled) DNSPort(slot int) int {
	return c.cfg.DNS.PortBase + slot
}

func (c *Compiled) MACBySlot(slot int) (string, bool) {
	device, ok := c.bySlot[slot]
	if !ok {
		return "", false
	}
	return device.device.MAC, true
}
