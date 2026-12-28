// Package system 封装代理运行依赖的操作系统开关。
package system

import (
	"os"
	"strings"
)

const (
	routeLocalnetAllPath = "/proc/sys/net/ipv4/conf/all/route_localnet"
	routeLocalnetFormat  = "/proc/sys/net/ipv4/conf/%s/route_localnet"
	routeLocalnetEnabled = "1"
)

// Sysctl 读写按路径指定的内核开关。
type Sysctl interface {
	Read(path string) (string, error)
	Write(path, value string) error
}

// ProcSysctl 直接读写 /proc/sys 文件。
type ProcSysctl struct{}

// Read 读取开关当前值。
func (ProcSysctl) Read(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// Write 写入开关值。
func (ProcSysctl) Write(path, value string) error {
	return os.WriteFile(path, []byte(value+"\n"), 0o644)
}

// RouteLocalnetPaths 返回使设备回环 DNAT 生效需要调整的开关路径。
func RouteLocalnetPaths(interfaceName string) []string {
	return []string{
		routeLocalnetAllPath,
		routeLocalnetInterfacePath(interfaceName),
	}
}

// RouteLocalnetEnabled 是 route_localnet 的启用值。
func RouteLocalnetEnabled() string {
	return routeLocalnetEnabled
}

func routeLocalnetInterfacePath(interfaceName string) string {
	return "/proc/sys/net/ipv4/conf/" + interfaceName + "/route_localnet"
}
