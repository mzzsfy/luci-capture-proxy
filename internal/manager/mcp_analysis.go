package manager

import (
	"context"

	mcpserver "github.com/mzzsfy/luci-capture-proxy/internal/mcp"
)

type mcpAnalysis struct {
	manager *Manager
}

func (a mcpAnalysis) Overview(ctx context.Context) (mcpserver.Overview, error) {
	status, err := a.manager.Status(ctx)
	if err != nil {
		return mcpserver.Overview{}, err
	}
	return mcpOverview(status), nil
}

func (a mcpAnalysis) Clients(ctx context.Context) ([]mcpserver.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	clients, err := a.manager.ListClients()
	if err != nil {
		return nil, err
	}
	out := make([]mcpserver.Client, 0, len(clients))
	for _, client := range clients {
		out = append(out, mcpserver.Client{
			MAC:        client.MAC,
			IP:         client.IP,
			Hostname:   client.Hostname,
			Sources:    append([]string{}, client.Sources...),
			Configured: client.Configured,
		})
	}
	return out, nil
}

func (a mcpAnalysis) Diagnose(ctx context.Context, request mcpserver.DiagnoseRequest) (mcpserver.DiagnoseResult, error) {
	if err := ctx.Err(); err != nil {
		return mcpserver.DiagnoseResult{}, err
	}
	result, err := a.manager.Diagnose(DiagnoseRequest{
		DeviceMAC:     request.DeviceMAC,
		DestinationIP: request.DestinationIP,
		Port:          request.Port,
		SNI:           request.SNI,
		Host:          request.Host,
		Method:        request.Method,
		ALPN:          request.ALPN,
		ECH:           request.ECH,
	})
	if err != nil {
		return mcpserver.DiagnoseResult{}, err
	}
	return mcpserver.DiagnoseResult{
		Path:           result.Path,
		Reason:         result.Reason,
		Protocol:       result.Protocol,
		Host:           result.Host,
		HostSource:     result.HostSource,
		PolicyHit:      result.PolicyHit,
		CaptureActive:  result.CaptureActive,
		ECH:            result.ECH,
		ALPN:           append([]string{}, result.ALPN...),
		MappingFound:   result.MappingFound,
		LeaseUntil:     result.LeaseUntil,
		EnabledPlugins: append([]string{}, result.EnabledPlugins...),
		AppliedPlugins: append([]string{}, result.AppliedPlugins...),
		Route: mcpserver.DiagnoseRoute{
			Matched:        result.Route.Matched,
			RouteID:        result.Route.RouteID,
			UpstreamID:     result.Route.UpstreamID,
			UpstreamName:   result.Route.UpstreamName,
			FallbackDirect: result.Route.FallbackDirect,
		},
	}, nil
}

func mcpOverview(status *Status) mcpserver.Overview {
	overview := mcpserver.Overview{
		Status: mcpserver.Status{
			Version:        status.Version,
			Revision:       status.Revision,
			CaptureEnabled: status.CaptureEnabled,
			BuildTags:      append([]string{}, status.BuildTags...),
			LANInterface:   status.LANInterface,
			ListenAddress:  status.ListenAddress,
			Listeners:      status.Listeners,
			MappingCount:   status.MappingCount,
			LeaseCount:     status.LeaseCount,
			DeviceCount:    len(status.Devices),
			NFT: mcpserver.NFTStatus{
				Table:             status.NFT.Table,
				Applied:           status.NFT.Applied,
				Rules:             status.NFT.Rules,
				ActiveDevices:     status.NFT.ActiveDevices,
				LeaseDevices:      status.NFT.LeaseDevices,
				CapturePorts:      status.NFT.CapturePorts,
				LastError:         publicNFTError(status.NFT.LastError, "nft 应用存在错误"),
				LastAttemptAt:     status.NFT.LastAttemptAt,
				LastSuccessAt:     status.NFT.LastSuccessAt,
				QuicRejected:      status.NFT.QuicRejected,
				QuicRejectedError: publicNFTError(status.NFT.QuicRejectedError, "QUIC 拒绝状态查询失败"),
			},
			Connections: mcpserver.Connections{
				Total:     status.Connections.Total,
				PerDevice: copyIntMap(status.Connections.PerDevice),
			},
			Metrics: copyInt64Map(status.Metrics),
			Risks:   make([]mcpserver.Risk, 0, len(status.Risks)),
		},
		Devices:         make([]mcpserver.Device, 0, len(status.Devices)),
		Plugins:         make([]mcpserver.Plugin, 0, len(status.Plugins)),
		ProtocolPlugins: make([]mcpserver.ProtocolPlugin, 0, len(status.ProtocolPlugins)),
	}
	for _, risk := range status.Risks {
		overview.Status.Risks = append(overview.Status.Risks, mcpserver.Risk{
			Level:     risk.Level,
			Code:      risk.Code,
			Message:   risk.Message,
			DeviceMAC: risk.DeviceMAC,
			Pattern:   risk.Pattern,
		})
	}
	for _, device := range status.Devices {
		if device.CaptureActive {
			overview.Status.CapturingDeviceCount++
		}
		overview.Devices = append(overview.Devices, mcpserver.Device{
			Name:          device.Name,
			MAC:           device.MAC,
			Slot:          device.Slot,
			Enabled:       device.Enabled,
			IPSAN:         device.IPSAN,
			Policies:      append([]string{}, device.Policies...),
			ProxyPort:     device.ProxyPort,
			DNSPort:       device.DNSPort,
			CaptureActive: device.CaptureActive,
			HasLease:      device.HasLease,
			LeaseCount:    device.LeaseCount,
			Plugins:       append([]string{}, device.Plugins...),
		})
	}
	for _, plugin := range status.Plugins {
		overview.Plugins = append(overview.Plugins, mcpserver.Plugin{
			ID:             plugin.ID,
			Name:           plugin.Name,
			Version:        plugin.Version,
			Description:    plugin.Description,
			Available:      plugin.Available,
			DefaultEnabled: plugin.DefaultEnabled,
			Reason:         plugin.Reason,
			Hits:           plugin.Hits,
			Failures:       plugin.Failures,
		})
	}
	for _, plugin := range status.ProtocolPlugins {
		overview.ProtocolPlugins = append(overview.ProtocolPlugins, mcpserver.ProtocolPlugin{
			ID:          plugin.ID,
			Name:        plugin.Name,
			Version:     plugin.Version,
			Description: plugin.Description,
			Available:   plugin.Available,
			BuildTag:    plugin.BuildTag,
			Reason:      plugin.Reason,
		})
	}
	return overview
}

func publicNFTError(raw, public string) string {
	if raw == "" {
		return ""
	}
	return public
}

func copyIntMap(source map[string]int) map[string]int {
	out := make(map[string]int, len(source))
	for key, value := range source {
		out[key] = value
	}
	return out
}

func copyInt64Map(source map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(source))
	for key, value := range source {
		out[key] = value
	}
	return out
}
