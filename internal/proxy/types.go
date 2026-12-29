// Package proxy 实现透明代理的数据面：连接分类、TLS MITM、HTTP 转发与上游选择。
package proxy

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/ca"
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

// AIAFetch 是 TLS 插件在宿主约束下获取 AIA 数据的唯一网络入口。
type AIAFetch func(ctx context.Context, rawURL string) ([]byte, error)

// TLSUpgrader 将到源站的明文 TCP 隧道升级为完成校验的 TLS 连接。
// 实现由管理面按连接建立时的设备配置与插件集合固定。
type TLSUpgrader interface {
	Handshake(ctx context.Context, raw net.Conn, host string, nextProtos []string, fetch AIAFetch) (*tls.Conn, error)
}

// Admission 是连接建立时冻结的设备策略与上游 TLS 校验器。
type Admission struct {
	Config   *config.Compiled
	Upgrader TLSUpgrader
}

// AdmissionFunc 返回指定设备的当前准入信息。
type AdmissionFunc func(mac string) (Admission, bool)

// Mapping 是 fake 地址池中的一条映射快照。
type Mapping struct {
	DeviceMAC  string
	Host       string
	Server     netip.AddrPort
	LeaseUntil *time.Time
}

// FlowRecorder 接收已完成或失败的策略流量记录。
type FlowRecorder interface {
	Record(flow.Flow) bool
}

// Options 是代理数据面的外部依赖。
type Options struct {
	Admission          AdmissionFunc
	LookupMapping      func(mac string, ip netip.Addr) (Mapping, bool)
	Flows              FlowRecorder
	Metrics            *metrics.Registry
	CA                 *ca.Authority
	Now                func() time.Time
	ResolveDestination func(net.Conn) (netip.AddrPort, error)
	Logger             *slog.Logger
	// ProtocolPlugins 是编入二进制的协议内容插件；只读观察命中策略的流量。
	ProtocolPlugins []plugin.CaptureDefinition
}
