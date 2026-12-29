// Package pluginregistry 将带 build tag 的插件注册进二进制并暴露官方插件目录。
package pluginregistry

import (
	"runtime/debug"
	"sort"
	"strings"
	"unicode"

	"github.com/mzzsfy/luci-capture-proxy/internal/plugin"
)

const (
	BuildTagAIA     = "plugin_tls_aia"
	BuildTagEmudhra = "plugin_tls_emudhra"
	OfficialAIA     = "tls_aia"
	OfficialEmudhra = "tls_emudhra"

	BuildTagProtocolWS  = "plugin_protocol_ws"
	BuildTagProtocolSSE = "plugin_protocol_sse"
	OfficialProtocolWS  = "protocol_ws"
	OfficialProtocolSSE = "protocol_sse"
)

// PluginInfo 是状态页使用的插件元数据与编译可用性。
type PluginInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Source      string `json:"source"`
	DataFile    string `json:"data_file"`
	BuildTag    string `json:"build_tag,omitempty"`
	Available   bool   `json:"available"`
}

// CaptureInfo 是状态页使用的协议内容插件元数据与编译可用性。
type CaptureInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Source      string `json:"source"`
	BuildTag    string `json:"build_tag,omitempty"`
	Available   bool   `json:"available"`
}

var officialCatalog = []PluginInfo{
	{
		ID:          OfficialAIA,
		Name:        "AIA 补链",
		Version:     "1.0.0",
		Description: "标准校验因缺中间证书失败时，经宿主受控出口读取叶子 AIA caIssuers 并补充中间证书",
		Source:      "luci-capture-proxy 内置",
		DataFile:    "tls_aia/data.json",
		BuildTag:    BuildTagAIA,
		Available:   false,
	},
	{
		ID:          OfficialEmudhra,
		Name:        "eMudhra 安全基线",
		Version:     "1.0.0",
		Description: "按版本化数据匹配平台封禁/移除证书 SPKI，默认拒绝并支持域名级 pin 或显式 unsafe 兼容",
		Source:      "luci-capture-proxy 内置；数据来源见随包 data.json",
		DataFile:    "tls_emudhra/data.json",
		BuildTag:    BuildTagEmudhra,
		Available:   false,
	},
}

var officialCaptureCatalog = []CaptureInfo{
	{
		ID:          OfficialProtocolWS,
		Name:        "WebSocket 内容解析",
		Version:     "1.0.0",
		Description: "解析 WebSocket 双向文本、二进制与关闭消息；不自动解压扩展负载",
		Source:      "luci-capture-proxy 内置",
		BuildTag:    BuildTagProtocolWS,
	},
	{
		ID:          OfficialProtocolSSE,
		Name:        "SSE 事件解析",
		Version:     "1.0.0",
		Description: "解析 text/event-stream 的 data、event 与 id 字段；不解析压缩响应",
		Source:      "luci-capture-proxy 内置",
		BuildTag:    BuildTagProtocolSSE,
	},
}

// Catalog 合并官方目录与实际编译的插件，未编译项 available=false。
func Catalog() []PluginInfo {
	return mergeCatalog(plugin.Builtins(), officialCatalog)
}

// Definitions 返回当前二进制已编译的插件定义。
func Definitions() []plugin.Definition {
	return plugin.Builtins()
}

func CaptureCatalog() []CaptureInfo {
	return mergeCaptureCatalog(plugin.CaptureBuiltins(), officialCaptureCatalog)
}

func CaptureDefinitions() []plugin.CaptureDefinition {
	return plugin.CaptureBuiltins()
}

func mergeCaptureCatalog(builtins []plugin.CaptureDefinition, base []CaptureInfo) []CaptureInfo {
	merged := make(map[string]CaptureInfo, len(base)+len(builtins))
	for _, info := range base {
		merged[info.ID] = info
	}
	for _, def := range builtins {
		info := merged[def.ID]
		info.ID = def.ID
		info.Name = def.Name
		info.Version = def.Version
		info.Description = def.Description
		info.Source = def.Source
		info.Available = true
		merged[def.ID] = info
	}
	out := make([]CaptureInfo, 0, len(merged))
	for _, info := range merged {
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func mergeCatalog(builtins []plugin.Definition, base []PluginInfo) []PluginInfo {
	merged := make(map[string]PluginInfo, len(base)+len(builtins))
	for _, info := range base {
		merged[info.ID] = info
	}
	for _, def := range builtins {
		info := merged[def.ID]
		info.ID = def.ID
		info.Name = def.Name
		info.Version = def.Version
		info.Description = def.Description
		info.Source = def.Source
		info.DataFile = def.DataFile
		info.Available = true
		merged[def.ID] = info
	}
	out := make([]PluginInfo, 0, len(merged))
	for _, info := range merged {
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// BuildTags 返回实际编译进二进制的官方插件 tag 与构建信息记录的 tag。
func BuildTags() []string {
	tags := make([]string, 0)
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "-tags" {
				tags = append(tags, parseBuildTags(setting.Value)...)
				break
			}
		}
	}
	// 部分 Go 版本的 go test 二进制不记录 -tags，编译进入口本身才是可用性的权威来源。
	for _, info := range Catalog() {
		if info.Available && info.BuildTag != "" {
			tags = append(tags, info.BuildTag)
		}
	}
	for _, info := range CaptureCatalog() {
		if info.Available && info.BuildTag != "" {
			tags = append(tags, info.BuildTag)
		}
	}
	sort.Strings(tags)
	out := tags[:0]
	seen := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		if _, exists := seen[tag]; exists {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
	}
	return out
}

func parseBuildTags(value string) []string {
	fields := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if _, exists := seen[field]; exists {
			continue
		}
		seen[field] = struct{}{}
		out = append(out, field)
	}
	sort.Strings(out)
	return out
}
