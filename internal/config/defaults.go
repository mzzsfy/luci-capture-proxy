package config

import (
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/rewrite"
)

const (
	defaultLANInterface    = "br-lan"
	defaultFakePrefix      = "198.18.0.0/16"
	defaultFakeTTL         = 30 * time.Second
	defaultNegativeTTL     = time.Duration(0)
	defaultDNSPortBase     = 25000
	defaultProxyPortBase   = 15000
	defaultSNIReadTimeout  = 5 * time.Second
	defaultSNIReadLimit    = 32 * 1024
	defaultCaptureHTTPPort = 80
	defaultCaptureTLSPort  = 443
	defaultBodySampleMax   = 64 * 1024
	defaultFlowRetention   = 24 * time.Hour
	defaultWebSocketIdle   = 10 * time.Minute
	defaultMaxDevices      = 256
	defaultMaxConnsPerDev  = 1024
	defaultMaxConnsTotal   = 4096
	defaultMaxH2Streams    = 256
	defaultDNSRate         = 256
	defaultFlowQueueSize   = 1024
	defaultDialTimeout     = 10 * time.Second
	defaultMCPListen       = "127.0.0.1:8787"
	defaultWebListen       = ":9876"
	defaultWebUsername     = "admin"
)

// 头部与正文样本的配置上限共同约束单个 flow 详情的传输体积。
const (
	MaxSNIReadLimit  = defaultSNIReadLimit
	MaxBodySampleMax = 128 * 1024
	// MaxUpstreamNameBytes 限制上游名称，避免长标签放大 flow 视图。
	MaxUpstreamNameBytes = 128
	// MinMCPTokenBytes 限制 MCP Bearer 令牌的最短长度。
	MinMCPTokenBytes = 16
)

func Default() Config {
	return Config{
		SchemaVersion: DefaultSchemaVersion,
		Revision:      1,
		Network: Network{
			LANInterface: defaultLANInterface,
			ExcludeCIDRs: []string{},
		},
		DNS: DNS{
			FakePrefix:  defaultFakePrefix,
			FakeTTL:     Duration(defaultFakeTTL),
			NegativeTTL: Duration(defaultNegativeTTL),
			PortBase:    defaultDNSPortBase,
		},
		Proxy: Proxy{
			CapturePorts: []CapturePort{
				{Port: defaultCaptureHTTPPort, Protocol: ProtocolHTTP},
				{Port: defaultCaptureTLSPort, Protocol: ProtocolTLS},
			},
			SNIReadTimeout: Duration(defaultSNIReadTimeout),
			SNIReadLimit:   defaultSNIReadLimit,
			PortBase:       defaultProxyPortBase,
		},
		Devices:   []Device{},
		Upstreams: []Upstream{},
		Routes:    []Route{},
		RequestModification: rewrite.RequestModification{
			Rules: []rewrite.RequestRule{},
		},
		RouteDefaults: RouteDefault{
			FallbackDirect: false,
			Priority:       0,
		},
		Plugins: Plugins{
			DefaultEnabled: false,
			EmudhraGuard: EmudhraConfig{
				DefaultEnabled: true,
			},
		},
		Flows: Flows{
			BodySampleMax: defaultBodySampleMax,
			Retention:     Duration(defaultFlowRetention),
		},
		Limits: Limits{
			WebSocketIdleTimeout:    Duration(defaultWebSocketIdle),
			MaxDevices:              defaultMaxDevices,
			MaxConnectionsPerDevice: defaultMaxConnsPerDev,
			MaxConnectionsTotal:     defaultMaxConnsTotal,
			MaxH2StreamsPerConn:     defaultMaxH2Streams,
			MaxDNSQueriesPerSecond:  defaultDNSRate,
			FlowQueueSize:           defaultFlowQueueSize,
			DialTimeout:             Duration(defaultDialTimeout),
		},
		MCP: MCP{
			Enabled: false,
			Listen:  defaultMCPListen,
		},
		Web: Web{
			Listen:   defaultWebListen,
			Username: defaultWebUsername,
		},
	}
}
