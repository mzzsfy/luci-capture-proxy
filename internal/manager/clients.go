package manager

import (
	"bufio"
	"errors"
	"io"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/config"
)

const (
	dhcpLeasePath = "/tmp/dhcp.leases"
	arpTablePath  = "/proc/net/arp"
)

// Client 是管理界面可选择的局域网客户端。
type Client struct {
	MAC        string   `json:"mac"`
	IP         string   `json:"ip,omitempty"`
	Hostname   string   `json:"hostname,omitempty"`
	Sources    []string `json:"sources"`
	Configured bool     `json:"configured"`
}

type leaseRecord struct {
	expiresUnix int64
	mac         string
	ip          string
	hostname    string
}

type arpRecord struct {
	ip  string
	mac string
}

// ListClients 合并 DHCP 租约与 ARP 邻居表，并标记已配置设备。
func (m *Manager) ListClients() ([]Client, error) {
	state := m.state.Load()
	configured := make(map[string]bool)
	if state != nil {
		for _, device := range state.compiled.Config().Devices {
			configured[device.MAC] = true
		}
	}
	return listClients(configured, dhcpLeasePath, arpTablePath, m.now(), m.logger)
}

func listClients(configured map[string]bool, leasePath, arpPath string, now time.Time, logger *slog.Logger) ([]Client, error) {
	leaseFile, err := os.Open(leasePath)
	leases := make([]leaseRecord, 0)
	if err == nil {
		leases, err = parseLeases(leaseFile, now)
		_ = leaseFile.Close()
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, clientReadError(logger, "读取 DHCP 租约", err)
	}
	arpFile, err := os.Open(arpPath)
	arp := make([]arpRecord, 0)
	if err == nil {
		arp, err = parseARP(arpFile)
		_ = arpFile.Close()
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, clientReadError(logger, "读取 ARP 邻居表", err)
	}
	return mergeClients(leases, arp, configured), nil
}

func clientReadError(logger *slog.Logger, source string, err error) error {
	if logger != nil {
		logger.Warn(source+"失败", "error", err)
	}
	return errors.New(source + "失败")
}

func parseLeases(reader io.Reader, now time.Time) ([]leaseRecord, error) {
	scanner := bufio.NewScanner(reader)
	out := make([]leaseRecord, 0)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		if expiry > 0 && expiry <= now.Unix() {
			continue
		}
		mac, err := config.NormalizeMAC(fields[1])
		if err != nil {
			continue
		}
		hostname := fields[3]
		if hostname == "*" {
			hostname = ""
		}
		out = append(out, leaseRecord{expiresUnix: expiry, mac: mac, ip: fields[2], hostname: hostname})
	}
	return out, scanner.Err()
}

func parseARP(reader io.Reader) ([]arpRecord, error) {
	scanner := bufio.NewScanner(reader)
	out := make([]arpRecord, 0)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 {
			continue
		}
		flags, err := strconv.ParseUint(fields[2], 0, 32)
		if err != nil || flags&0x2 == 0 {
			continue
		}
		mac, err := config.NormalizeMAC(fields[3])
		if err != nil {
			continue
		}
		out = append(out, arpRecord{ip: fields[0], mac: mac})
	}
	return out, scanner.Err()
}

func mergeClients(leases []leaseRecord, arp []arpRecord, configured map[string]bool) []Client {
	byMAC := make(map[string]*Client, len(leases)+len(arp))
	add := func(mac, source, ip, hostname string) {
		client, ok := byMAC[mac]
		if !ok {
			client = &Client{MAC: mac, IP: ip, Hostname: hostname, Sources: []string{source}, Configured: configured[mac]}
			byMAC[mac] = client
			return
		}
		client.Sources = append(client.Sources, source)
		if client.IP == "" {
			client.IP = ip
		}
		if client.Hostname == "" {
			client.Hostname = hostname
		}
	}
	sort.SliceStable(leases, func(i, j int) bool { return leases[i].mac < leases[j].mac })
	for _, lease := range leases {
		add(lease.mac, "lease", lease.ip, lease.hostname)
	}
	sort.SliceStable(arp, func(i, j int) bool { return arp[i].mac < arp[j].mac })
	for _, entry := range arp {
		add(entry.mac, "arp", entry.ip, "")
	}
	out := make([]Client, 0, len(byMAC))
	for _, client := range byMAC {
		sort.Strings(client.Sources)
		out = append(out, *client)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}
