// Package manager 组合配置、监听器、DNS、代理、nft 与插件运行时。
package manager

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/ca"
	"github.com/mzzsfy/luci-capture-proxy/internal/config"
	"github.com/mzzsfy/luci-capture-proxy/internal/dns"
	"github.com/mzzsfy/luci-capture-proxy/internal/flow"
	"github.com/mzzsfy/luci-capture-proxy/internal/guardstate"
	"github.com/mzzsfy/luci-capture-proxy/internal/heartbeat"
	mcpserver "github.com/mzzsfy/luci-capture-proxy/internal/mcp"
	"github.com/mzzsfy/luci-capture-proxy/internal/metrics"
	"github.com/mzzsfy/luci-capture-proxy/internal/nft"
	"github.com/mzzsfy/luci-capture-proxy/internal/origdst"
	"github.com/mzzsfy/luci-capture-proxy/internal/pluginregistry"
	"github.com/mzzsfy/luci-capture-proxy/internal/proxy"
	"github.com/mzzsfy/luci-capture-proxy/internal/system"
)

const (
	defaultHeartbeatPeriod = time.Second
	defaultListenAddress   = "127.0.0.1"
	defaultVersion         = "dev"
	startStopTimeout       = 15 * time.Second
)

// Options 是 manager 的路径与外部依赖。
type Options struct {
	ConfigPath     string
	StatePath      string
	CADir          string
	FlowsPath      string
	PluginDataDir  string
	SocketPath     string
	HeartbeatPath  string
	GuardStatePath string
	ListenAddress  string
	Version        string
	Now            func() time.Time
	Logger         *slog.Logger
	Resolver       origdst.Resolver
	Nft            NFT
	Sysctl         system.Sysctl
	// Interfaces 读取本机接口地址，用于推导捕获排除前缀。
	Interfaces     InterfaceProvider
	HeartbeatEvery time.Duration
	ReaperEvery    time.Duration
}

// Manager 是后台服务的管理者。
type Manager struct {
	opts         Options
	now          func() time.Time
	logger       *slog.Logger
	metrics      *metrics.Registry
	interfaces   InterfaceProvider
	tcpResolver  origdst.Resolver
	dnsResolver  origdst.Resolver
	systemRoots  *x509.CertPool
	plugins      *pluginCatalog
	ca           *ca.Authority
	flows        *flow.Store
	catalog      *dns.Catalog
	proxy        *proxy.Server
	mcpServer    *mcpserver.Server
	mcpListen    string
	mcpLastError string
	mcpStale     bool

	mu       sync.Mutex
	stopping atomic.Bool
	started  bool
	state    atomic.Pointer[runtimeState]
	revision atomic.Uint64
	fatal    chan error

	serviceCtx   context.Context
	cancel       context.CancelFunc
	serveWG      sync.WaitGroup
	bgWG         sync.WaitGroup
	rpcWG        sync.WaitGroup
	webWG        sync.WaitGroup
	listeners    map[string]*deviceListeners
	rpc          *rpcRuntime
	web          *webRuntime
	webLastError string

	guardSysctls        map[string]string
	appliedScript       string
	nftSummary          nftSummary
	lastNftError        string
	lastNftAttempt      time.Time
	lastNftSuccess      time.Time
	lastApply           lastApplyInfo
	excludeRefreshError string
	guardWritten        bool
	heartbeatOn         bool
}

type deviceListeners struct {
	mac       string
	proxyPort int
	dnsPort   int
	proxy     net.Listener
	dnsUDP    *net.UDPConn
	dnsTCP    net.Listener
	dns       *dns.Server
	serving   bool
}

// New 应用路径默认值并校验必要依赖。
func New(opts Options) (*Manager, error) {
	if opts.ConfigPath == "" {
		opts.ConfigPath = config.DefaultConfigPath
	}
	if opts.StatePath == "" {
		opts.StatePath = config.DefaultStatePath
	}
	if opts.CADir == "" {
		opts.CADir = config.DefaultCADir
	}
	if opts.FlowsPath == "" {
		opts.FlowsPath = config.DefaultFlowsPath
	}
	if opts.PluginDataDir == "" {
		opts.PluginDataDir = config.DefaultPluginDataDir
	}
	if opts.SocketPath == "" {
		opts.SocketPath = config.DefaultSocketPath
	}
	if opts.HeartbeatPath == "" {
		opts.HeartbeatPath = config.DefaultHeartbeatPath
	}
	if opts.GuardStatePath == "" {
		opts.GuardStatePath = config.DefaultGuardState
	}
	if opts.ListenAddress == "" {
		opts.ListenAddress = defaultListenAddress
	}
	if opts.Version == "" {
		opts.Version = defaultVersion
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Sysctl == nil {
		opts.Sysctl = system.ProcSysctl{}
	}
	if opts.Interfaces == nil {
		opts.Interfaces = netInterfaceProvider{}
	}
	if opts.Nft == nil {
		return nil, errors.New("缺少 nft 执行器")
	}
	if opts.HeartbeatEvery <= 0 {
		opts.HeartbeatEvery = defaultHeartbeatPeriod
	}
	address, err := netip.ParseAddr(opts.ListenAddress)
	if err != nil || !address.Is4() || !address.IsLoopback() {
		return nil, fmt.Errorf("监听地址必须为 IPv4 回环地址: %q", opts.ListenAddress)
	}
	tcpResolver := opts.Resolver
	if tcpResolver == nil {
		tcpResolver = origdst.Default
	}
	return &Manager{
		opts:         opts,
		now:          opts.Now,
		logger:       opts.Logger,
		metrics:      metrics.NewRegistry(),
		interfaces:   opts.Interfaces,
		tcpResolver:  tcpResolver,
		dnsResolver:  opts.Resolver,
		listeners:    make(map[string]*deviceListeners),
		guardSysctls: make(map[string]string),
		nftSummary:   nftSummary{Table: nft.TableName},
		fatal:        make(chan error, 1),
	}, nil
}

// Metrics 返回服务指标注册表。
func (m *Manager) Metrics() *metrics.Registry {
	return m.metrics
}

// Fatal 返回无法自行恢复的运行故障；调用方应停止 manager。
func (m *Manager) Fatal() <-chan error {
	return m.fatal
}

func (m *Manager) reportFatal(err error) {
	select {
	case m.fatal <- err:
	default:
	}
}

// Start 加载持久配置并启动数据面与管理面。
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return errors.New("manager 已启动")
	}
	if err := m.checkRPCUnused(); err != nil {
		return err
	}
	m.stopping.Store(false)
	m.serviceCtx, m.cancel = context.WithCancel(context.Background())
	started := false
	defer func() {
		if !started {
			m.cleanupStartLocked()
		}
	}()

	cfg, err := loadOrCreateConfig(m.opts.ConfigPath)
	if err != nil {
		return err
	}
	if err := m.ensureWebPassword(&cfg); err != nil {
		return err
	}
	compiled, err := config.Compile(cfg)
	if err != nil {
		return fmt.Errorf("编译配置: %w", err)
	}
	m.revision.Store(compiled.Config().Revision)
	if m.ca, err = ca.LoadOrCreate(m.opts.CADir, m.now); err != nil {
		return err
	}
	if m.flows, err = flow.Open(m.opts.FlowsPath, time.Duration(cfg.Flows.Retention), cfg.Limits.FlowQueueSize, m.now); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.opts.StatePath), 0o700); err != nil {
		return fmt.Errorf("创建映射目录: %w", err)
	}
	if m.catalog, err = dns.NewCatalog(m.opts.StatePath, m.now); err != nil {
		return err
	}
	if m.systemRoots, err = x509.SystemCertPool(); err != nil {
		return fmt.Errorf("读取系统根证书: %w", err)
	}
	if m.plugins, err = loadPluginCatalog(m.opts.PluginDataDir, m.logger); err != nil {
		return err
	}
	state, err := m.buildRuntimeState(compiled)
	if err != nil {
		return err
	}
	excludes, err := m.resolveExcludePrefixes(compiled)
	if err != nil {
		return fmt.Errorf("推导排除网段: %w", err)
	}
	state.excludes = excludes
	m.proxy, err = proxy.NewServer(proxy.Options{
		Admission:       m.admit,
		LookupMapping:   m.lookupMapping,
		Flows:           m.flows,
		Metrics:         m.metrics,
		CA:              m.ca,
		Now:             m.now,
		ProtocolPlugins: pluginregistry.CaptureDefinitions(),
		ResolveDestination: func(conn net.Conn) (netip.AddrPort, error) {
			return m.tcpResolver.TCPSocket(conn)
		},
		Logger: m.logger,
	})
	if err != nil {
		return err
	}
	originals, err := m.readSysctlOriginals(cfg.Network.LANInterface)
	if err != nil {
		return err
	}
	m.guardSysctls = originals
	if err := m.writeGuardState(originals); err != nil {
		return fmt.Errorf("写入 guard 状态: %w", err)
	}
	m.guardWritten = true
	if err := m.startHeartbeat(); err != nil {
		return err
	}
	m.heartbeatOn = true
	if err := m.enableSysctls(originals); err != nil {
		return err
	}
	listeners, err := m.bindMissingDevices(compiled, nil)
	if err != nil {
		return err
	}
	m.listeners = listeners
	if err := m.catalog.Reconcile(compiled); err != nil {
		return fmt.Errorf("校准 fake 映射: %w", err)
	}
	leases := m.catalog.DevicesWithLeases()
	spec, _, err := m.nftSpec(compiled, leases, state.excludes)
	if err != nil {
		return err
	}
	applyCtx, cancelApply := context.WithTimeout(m.serviceCtx, nftOperationTimeout)
	defer cancelApply()
	if err := m.applyNFTLocked(applyCtx, spec); err != nil {
		return fmt.Errorf("应用 nft 规则: %w", err)
	}
	m.state.Store(state)
	m.startListeners(listeners)
	if err := m.startRPC(); err != nil {
		return err
	}
	m.logConfigurationRisks(state.compiled.Config(), "启动")
	m.started = true
	started = true
	m.startReaper()
	m.startMCPLocked(cfg)
	m.startWebLocked(cfg)
	return nil
}

func loadOrCreateConfig(path string) (config.Config, error) {
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg := config.Default()
		if err := config.SaveFile(path, cfg); err != nil {
			return config.Config{}, err
		}
		return cfg, nil
	}
	if err != nil {
		return config.Config{}, fmt.Errorf("检查配置: %w", err)
	}
	cfg, err := config.LoadFile(path)
	if err != nil {
		return config.Config{}, err
	}
	if err := cfg.Normalize(); err != nil {
		return config.Config{}, fmt.Errorf("归一化配置: %w", err)
	}
	return cfg, nil
}

func (m *Manager) lookupMapping(mac string, ip netip.Addr) (proxy.Mapping, bool) {
	if m.catalog == nil {
		return proxy.Mapping{}, false
	}
	mapping, ok := m.catalog.LookupByFakeIP(mac, ip)
	if !ok {
		return proxy.Mapping{}, false
	}
	server, err := netip.ParseAddrPort(mapping.DNSServer)
	if err != nil {
		return proxy.Mapping{}, false
	}
	return proxy.Mapping{
		DeviceMAC:  mapping.DeviceMAC,
		Host:       mapping.Host,
		Server:     server,
		LeaseUntil: mapping.LeaseUntil,
	}, true
}

func (m *Manager) readSysctlOriginals(lan string) (map[string]string, error) {
	values := make(map[string]string)
	for _, path := range system.RouteLocalnetPaths(lan) {
		value, err := m.opts.Sysctl.Read(path)
		if err != nil {
			return nil, fmt.Errorf("读取 sysctl %s: %w", path, err)
		}
		values[path] = value
	}
	return values, nil
}

func (m *Manager) enableSysctls(values map[string]string) error {
	paths := sortedKeys(values)
	for _, path := range paths {
		if err := m.opts.Sysctl.Write(path, system.RouteLocalnetEnabled()); err != nil {
			return fmt.Errorf("设置 sysctl %s: %w", path, err)
		}
	}
	return nil
}

func (m *Manager) restoreSysctls(values map[string]string) error {
	var failures []error
	for _, path := range sortedKeys(values) {
		if err := m.opts.Sysctl.Write(path, values[path]); err != nil && !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, fmt.Errorf("恢复 sysctl %s: %w", path, err))
		}
	}
	return errors.Join(failures...)
}

func (m *Manager) writeGuardState(values map[string]string) error {
	return guardstate.Write(
		m.opts.GuardStatePath,
		guardstate.New(nft.TableName, values, os.Getpid()),
	)
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func (m *Manager) startHeartbeat() error {
	beat := heartbeat.New(os.Getpid(), m.revision.Load(), m.now(), false)
	if err := heartbeat.Write(m.opts.HeartbeatPath, beat); err != nil {
		return fmt.Errorf("写入心跳: %w", err)
	}
	interval := m.opts.HeartbeatEvery
	m.bgWG.Add(1)
	go func() {
		defer m.bgWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-m.serviceCtx.Done():
				return
			case <-ticker.C:
				next := heartbeat.New(os.Getpid(), m.revision.Load(), m.now(), false)
				if err := heartbeat.Write(m.opts.HeartbeatPath, next); err != nil {
					m.logger.Error("写入心跳失败，停止服务", "error", err)
					m.reportFatal(fmt.Errorf("写入心跳: %w", err))
					return
				}
			}
		}
	}()
	return nil
}

func (m *Manager) writeStoppedHeartbeat() {
	beat := heartbeat.New(os.Getpid(), m.revision.Load(), m.now(), true)
	if err := heartbeat.Write(m.opts.HeartbeatPath, beat); err != nil {
		m.logger.Warn("写入停止心跳失败", "error", err)
	}
}

func (m *Manager) bindMissingDevices(compiled *config.Compiled, existing map[string]*deviceListeners) (map[string]*deviceListeners, error) {
	reused, toBind := m.planListeners(compiled, existing)
	created, err := m.bindDevices(compiled, toBind)
	if err != nil {
		return nil, err
	}
	for mac, listener := range created {
		reused[mac] = listener
	}
	return reused, nil
}

func (m *Manager) planListeners(compiled *config.Compiled, existing map[string]*deviceListeners) (map[string]*deviceListeners, []config.Device) {
	reused := make(map[string]*deviceListeners, len(compiled.Devices()))
	toBind := make([]config.Device, 0, len(compiled.Devices()))
	for _, device := range compiled.Devices() {
		if listener, ok := existing[device.MAC]; ok && listener.matches(compiled, device) {
			reused[device.MAC] = listener
			continue
		}
		toBind = append(toBind, device)
	}
	return reused, toBind
}

func (l *deviceListeners) matches(compiled *config.Compiled, device config.Device) bool {
	return l != nil &&
		l.proxyPort == compiled.ProxyPort(device.Slot) &&
		l.dnsPort == compiled.DNSPort(device.Slot)
}

func (m *Manager) bindDevices(compiled *config.Compiled, devices []config.Device) (map[string]*deviceListeners, error) {
	out := make(map[string]*deviceListeners, len(devices))
	for _, device := range devices {
		listener, err := m.bindDevice(compiled, device)
		if err != nil {
			for _, bound := range out {
				bound.close()
			}
			return nil, err
		}
		out[device.MAC] = listener
	}
	return out, nil
}

func conflictingListeners(compiled *config.Compiled, existing, reused map[string]*deviceListeners, toBind []config.Device) []*deviceListeners {
	neededPorts := make(map[int]struct{}, 2*len(toBind))
	for _, device := range toBind {
		neededPorts[compiled.ProxyPort(device.Slot)] = struct{}{}
		neededPorts[compiled.DNSPort(device.Slot)] = struct{}{}
	}
	conflicts := make([]*deviceListeners, 0)
	for mac, listener := range existing {
		if _, ok := reused[mac]; ok {
			continue
		}
		_, proxyConflict := neededPorts[listener.proxyPort]
		_, dnsConflict := neededPorts[listener.dnsPort]
		if proxyConflict || dnsConflict {
			conflicts = append(conflicts, listener)
		}
	}
	sort.Slice(conflicts, func(i, j int) bool { return conflicts[i].mac < conflicts[j].mac })
	return conflicts
}

func (m *Manager) restoreClosedListeners(compiled *config.Compiled, closed []*deviceListeners) error {
	var errs []error
	for _, old := range closed {
		device, ok := compiled.DeviceByMAC(old.mac)
		if !ok {
			continue
		}
		fresh, err := m.bindDevice(compiled, device)
		if err != nil {
			errs = append(errs, fmt.Errorf("恢复设备 %s 的监听器: %w", old.mac, err))
			continue
		}
		m.listeners[old.mac] = fresh
		m.startListeners(map[string]*deviceListeners{old.mac: fresh})
	}
	return errors.Join(errs...)
}

func (m *Manager) bindDevice(compiled *config.Compiled, device config.Device) (*deviceListeners, error) {
	proxyAddress := net.JoinHostPort(m.opts.ListenAddress, strconv.Itoa(compiled.ProxyPort(device.Slot)))
	proxyListener, err := net.Listen("tcp4", proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("监听设备 %s 代理端口 %s: %w", device.MAC, proxyAddress, err)
	}
	dnsAddress := net.JoinHostPort(m.opts.ListenAddress, strconv.Itoa(compiled.DNSPort(device.Slot)))
	udpAddress, err := net.ResolveUDPAddr("udp4", dnsAddress)
	if err != nil {
		_ = proxyListener.Close()
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp4", udpAddress)
	if err != nil {
		_ = proxyListener.Close()
		return nil, fmt.Errorf("监听设备 %s DNS UDP 端口 %s: %w", device.MAC, dnsAddress, err)
	}
	dnsTCP, err := net.Listen("tcp4", dnsAddress)
	if err != nil {
		_ = proxyListener.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("监听设备 %s DNS TCP 端口 %s: %w", device.MAC, dnsAddress, err)
	}
	handler := dns.NewHandler(dns.HandlerConfig{
		MAC:     device.MAC,
		Catalog: m.catalog,
		Config:  m.currentCompiled,
		Now:     m.now,
	})
	return &deviceListeners{
		mac:       device.MAC,
		proxyPort: compiled.ProxyPort(device.Slot),
		dnsPort:   compiled.DNSPort(device.Slot),
		proxy:     proxyListener,
		dnsUDP:    udpConn,
		dnsTCP:    dnsTCP,
		dns:       dns.NewServer(handler, m.dnsResolver),
	}, nil
}

func (l *deviceListeners) close() {
	if l == nil {
		return
	}
	if l.proxy != nil {
		_ = l.proxy.Close()
	}
	if l.dns != nil {
		_ = l.dns.Close()
	}
	if l.dnsUDP != nil {
		_ = l.dnsUDP.Close()
	}
	if l.dnsTCP != nil {
		_ = l.dnsTCP.Close()
	}
}

func (m *Manager) startListeners(listeners map[string]*deviceListeners) {
	for _, listener := range listeners {
		if listener.serving {
			continue
		}
		listener.serving = true
		m.serveWG.Add(1)
		go func(listener *deviceListeners) {
			defer m.serveWG.Done()
			if err := m.proxy.Serve(m.serviceCtx, listener.mac, listener.proxy); err != nil && m.serviceCtx.Err() == nil {
				m.logger.Error("代理监听结束", "mac", listener.mac, "error", err)
				m.metrics.Inc(metrics.ConfigFailure)
			}
		}(listener)
		m.serveWG.Add(2)
		go func(listener *deviceListeners) {
			defer m.serveWG.Done()
			if err := listener.dns.ServeUDP(m.serviceCtx, listener.dnsUDP); err != nil && m.serviceCtx.Err() == nil {
				m.logger.Error("DNS UDP 监听结束", "mac", listener.mac, "error", err)
				m.metrics.Inc(metrics.ConfigFailure)
			}
		}(listener)
		go func(listener *deviceListeners) {
			defer m.serveWG.Done()
			if err := listener.dns.ServeTCP(m.serviceCtx, listener.dnsTCP); err != nil && m.serviceCtx.Err() == nil {
				m.logger.Error("DNS TCP 监听结束", "mac", listener.mac, "error", err)
				m.metrics.Inc(metrics.ConfigFailure)
			}
		}(listener)
	}
}

func (m *Manager) cleanupStartLocked() {
	guardRetain := false
	if m.cancel != nil {
		m.cancel()
	}
	if m.appliedScript != "" {
		ctx, cancel := context.WithTimeout(context.Background(), startStopTimeout)
		if err := m.opts.Nft.Clear(ctx, nft.TableName); err != nil {
			m.logger.Warn("启动失败后清理 nft 失败", "error", err)
			guardRetain = true
		}
		cancel()
	}
	for _, listener := range m.listeners {
		listener.close()
	}
	m.serveWG.Wait()
	if m.proxy != nil {
		m.proxy.Wait()
	}
	m.bgWG.Wait()
	if err := m.restoreSysctls(m.guardSysctls); err != nil {
		m.logger.Warn("启动失败后恢复 sysctl 失败", "error", err)
		guardRetain = true
	}
	if m.guardWritten && !guardRetain {
		if err := guardstate.Remove(m.opts.GuardStatePath); err != nil {
			m.logger.Warn("启动失败后删除 guard 状态失败", "error", err)
		}
		m.guardWritten = false
	}
	if m.heartbeatOn {
		m.writeStoppedHeartbeat()
		m.heartbeatOn = false
	}
	m.state.Store(nil)
	m.listeners = make(map[string]*deviceListeners)
	m.appliedScript = ""
	m.nftSummary = nftSummary{Table: nft.TableName}
	m.guardSysctls = make(map[string]string)
	if m.flows != nil {
		_ = m.flows.Close()
		m.flows = nil
	}
	m.started = false
}

// Stop 撤销规则、关闭监听、恢复系统状态并关闭 RPC。
func (m *Manager) Stop(ctx context.Context) error {
	m.stopping.Store(true)
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		return nil
	}
	m.started = false
	teardownCtx, cancelTeardown := context.WithTimeout(context.Background(), startStopTimeout)
	defer cancelTeardown()
	var failures []error
	nftCleared := true
	if err := m.opts.Nft.Clear(teardownCtx, nft.TableName); err != nil {
		failures = append(failures, fmt.Errorf("撤销 nft: %w", err))
		nftCleared = false
	}
	if m.cancel != nil {
		m.cancel()
	}
	m.state.Store(nil)
	mcpServer := m.detachMCPLocked()
	for _, listener := range m.listeners {
		listener.close()
	}
	m.mu.Unlock()

	if err := m.shutdownWeb(teardownCtx); err != nil {
		failures = append(failures, err)
	}
	if err := closeMCP(teardownCtx, mcpServer); err != nil {
		failures = append(failures, err)
	}
	m.serveWG.Wait()
	if m.proxy != nil {
		m.proxy.Wait()
	}
	m.bgWG.Wait()

	m.mu.Lock()
	restoreErr := m.restoreSysctls(m.guardSysctls)
	if restoreErr != nil {
		failures = append(failures, restoreErr)
	} else {
		m.guardSysctls = make(map[string]string)
	}
	if restoreErr == nil && nftCleared {
		if err := guardstate.Remove(m.opts.GuardStatePath); err != nil {
			failures = append(failures, fmt.Errorf("删除 guard 状态: %w", err))
		} else {
			m.guardWritten = false
		}
	}
	m.listeners = make(map[string]*deviceListeners)
	m.appliedScript = ""
	m.nftSummary = nftSummary{Table: nft.TableName}
	m.writeStoppedHeartbeat()
	m.heartbeatOn = false
	m.mu.Unlock()

	if err := m.shutdownRPC(ctx); err != nil {
		failures = append(failures, err)
	}
	m.mu.Lock()
	if m.flows != nil {
		if err := m.flows.Close(); err != nil {
			failures = append(failures, err)
		}
		m.flows = nil
	}
	m.proxy = nil
	m.mu.Unlock()
	return errors.Join(failures...)
}
