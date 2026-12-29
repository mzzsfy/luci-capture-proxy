// Package protocolws 提供 WebSocket 帧的只读内容解析插件。
package protocolws

import "github.com/mzzsfy/luci-capture-proxy/internal/plugin"

const (
	pluginID          = "protocol_ws"
	pluginName        = "WebSocket 内容解析"
	pluginVersion     = "1.0.0"
	pluginDescription = "解析 WebSocket 双向文本、二进制与关闭消息；不自动解压扩展负载"
	pluginSource      = "luci-capture-proxy 内置"
)

type capturePlugin struct{}

var _ plugin.CapturePlugin = capturePlugin{}

// OpenStream 仅在 WebSocket 流且记录额度为正、数据额度非负时创建解析流；零数据额度仍保留消息元数据。
func (capturePlugin) OpenStream(meta plugin.CaptureMeta, limits plugin.CaptureLimits) plugin.CaptureStream {
	switch meta.Kind {
	case plugin.CaptureStreamWebSocketClientToServer, plugin.CaptureStreamWebSocketServerToClient:
	default:
		return nil
	}
	if limits.MaxDataBytes < 0 || limits.MaxRecords <= 0 {
		return nil
	}
	return newCaptureStream(limits)
}

// Definition 返回插件元数据与实例。
func Definition() plugin.CaptureDefinition {
	return plugin.CaptureDefinition{
		ID:          pluginID,
		Name:        pluginName,
		Version:     pluginVersion,
		Description: pluginDescription,
		Source:      pluginSource,
		Plugin:      capturePlugin{},
	}
}

func init() {
	plugin.RegisterCapture(Definition())
}
