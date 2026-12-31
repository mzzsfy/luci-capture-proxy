package config

import (
	"encoding/json"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

const (
	DefaultSchemaVersion = 1
	ProtocolHTTP         = "http"
	ProtocolTLS          = "tls"
	SchemeHTTP           = "http"
	SchemeHTTPS          = "https"
	SchemeSOCKS5         = "socks5"
)

type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(text)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

type Config struct {
	SchemaVersion  int        `json:"schema_version"`
	Revision       uint64     `json:"revision"`
	CaptureEnabled bool       `json:"capture_enabled"`
	Network        Network    `json:"network"`
	DNS            DNS        `json:"dns"`
	Proxy          Proxy      `json:"proxy"`
	Devices        []Device   `json:"devices"`
	Upstreams      []Upstream `json:"upstreams"`
	Routes         []Route    `json:"routes"`
	// RequestModification 在命中设备策略的 HTTP 请求上按顺序执行。
	RequestModification rewrite.RequestModification `json:"request_modification"`
	RouteDefaults       RouteDefault                `json:"route_defaults"`
	Plugins             Plugins                     `json:"plugins"`
	Flows               Flows                       `json:"flows"`
	Limits              Limits                      `json:"limits"`
	MCP                 MCP                         `json:"mcp"`
	Web                 Web                         `json:"web"`
}

type Network struct {
	LANInterface string   `json:"lan_interface"`
	ExcludeCIDRs []string `json:"exclude_cidrs"`
}

type DNS struct {
	FakePrefix  string   `json:"fake_prefix"`
	FakeTTL     Duration `json:"fake_ttl"`
	NegativeTTL Duration `json:"negative_ttl"`
	PortBase    int      `json:"port_base"`
}

type Proxy struct {
	CapturePorts   []CapturePort `json:"capture_ports"`
	SNIReadTimeout Duration      `json:"sni_read_timeout"`
	SNIReadLimit   int           `json:"sni_read_limit"`
	PortBase       int           `json:"port_base"`
}

type CapturePort struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

type Device struct {
	Name     string         `json:"name"`
	MAC      string         `json:"mac"`
	Slot     int            `json:"slot"`
	Enabled  bool           `json:"enabled"`
	IPSAN    bool           `json:"ip_san"`
	Policies []string       `json:"policies"`
	Plugins  []DevicePlugin `json:"plugins"`
}

type DevicePlugin struct {
	ID      string          `json:"id"`
	Enabled *bool           `json:"enabled,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type Upstream struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Scheme      string      `json:"scheme"`
	Host        string      `json:"host"`
	Port        int         `json:"port"`
	Username    string      `json:"username"`
	Password    string      `json:"password,omitempty"`
	PasswordSet bool        `json:"password_set,omitempty"`
	TLS         UpstreamTLS `json:"tls"`
	DialTimeout Duration    `json:"dial_timeout"`
}

type UpstreamTLS struct {
	CA         string `json:"ca,omitempty"`
	ServerName string `json:"server_name,omitempty"`
}

type Route struct {
	ID             string `json:"id"`
	Pattern        string `json:"pattern"`
	UpstreamID     string `json:"upstream_id"`
	DeviceMAC      string `json:"device_mac,omitempty"`
	Enabled        bool   `json:"enabled"`
	FallbackDirect *bool  `json:"fallback_direct,omitempty"`
	Priority       *int   `json:"priority,omitempty"`
}

type RouteDefault struct {
	FallbackDirect bool `json:"fallback_direct"`
	Priority       int  `json:"priority"`
}

type Plugins struct {
	DefaultEnabled bool          `json:"default_enabled"`
	EmudhraGuard   EmudhraConfig `json:"emudhra_guard"`
}

type EmudhraConfig struct {
	DefaultEnabled bool `json:"default_enabled"`
}

type Flows struct {
	BodySampleMax int      `json:"body_sample_max"`
	Retention     Duration `json:"retention"`
}

type MCP struct {
	Enabled  bool   `json:"enabled"`
	Listen   string `json:"listen"`
	Token    string `json:"token,omitempty"`
	TokenSet bool   `json:"token_set,omitempty"`
}

type Web struct {
	Listen       string `json:"listen"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash,omitempty"`
	PasswordSet  bool   `json:"password_set,omitempty"`
}

type Limits struct {
	WebSocketIdleTimeout    Duration `json:"websocket_idle_timeout"`
	MaxDevices              int      `json:"max_devices"`
	MaxConnectionsPerDevice int      `json:"max_connections_per_device"`
	MaxConnectionsTotal     int      `json:"max_connections_total"`
	MaxH2StreamsPerConn     int      `json:"max_h2_streams_per_connection"`
	MaxDNSQueriesPerSecond  int      `json:"max_dns_queries_per_second"`
	FlowQueueSize           int      `json:"flow_queue_size"`
	DialTimeout             Duration `json:"dial_timeout"`
}

func (c Config) Clone() Config {
	out := c
	out.Network.ExcludeCIDRs = append([]string(nil), c.Network.ExcludeCIDRs...)
	out.Proxy.CapturePorts = append([]CapturePort(nil), c.Proxy.CapturePorts...)
	out.Devices = make([]Device, len(c.Devices))
	for i, device := range c.Devices {
		out.Devices[i] = cloneDevice(device)
	}
	out.Upstreams = append([]Upstream(nil), c.Upstreams...)
	out.RequestModification = c.RequestModification.Clone()
	out.Routes = make([]Route, len(c.Routes))
	for i, route := range c.Routes {
		out.Routes[i] = route
		if route.FallbackDirect != nil {
			value := *route.FallbackDirect
			out.Routes[i].FallbackDirect = &value
		}
		if route.Priority != nil {
			value := *route.Priority
			out.Routes[i].Priority = &value
		}
	}
	return out
}

func cloneDevice(device Device) Device {
	out := device
	out.Policies = append([]string(nil), device.Policies...)
	out.Plugins = make([]DevicePlugin, len(device.Plugins))
	for i, plugin := range device.Plugins {
		out.Plugins[i] = plugin
		if plugin.Enabled != nil {
			value := *plugin.Enabled
			out.Plugins[i].Enabled = &value
		}
		out.Plugins[i].Params = append(json.RawMessage(nil), plugin.Params...)
	}
	return out
}
