// Package guardstate 保存崩溃清理所需的系统状态。
package guardstate

import (
	"fmt"

	"github.com/mzzsfy/luci-capture-proxy/internal/atomicfile"
)

const stateVersion = 1

// State 是 manager 交给 guard 的清理依据。
type State struct {
	Version    int               `json:"version"`
	Table      string            `json:"table"`
	Sysctls    map[string]string `json:"sysctls"`
	ManagerPID int               `json:"manager_pid"`
}

// New 创建当前格式的状态。
func New(table string, sysctls map[string]string, managerPID int) State {
	copied := make(map[string]string, len(sysctls))
	for path, value := range sysctls {
		copied[path] = value
	}
	return State{Version: stateVersion, Table: table, Sysctls: copied, ManagerPID: managerPID}
}

// Read 读取并校验状态文件。
func Read(path string) (*State, error) {
	var state State
	if err := atomicfile.ReadJSON(path, &state); err != nil {
		return nil, err
	}
	if state.Version != stateVersion {
		return nil, fmt.Errorf("不支持的 guard 状态版本: %d", state.Version)
	}
	if state.Sysctls == nil {
		state.Sysctls = make(map[string]string)
	}
	return &state, nil
}

// Write 原子写入状态文件。
func Write(path string, state State) error {
	state.Version = stateVersion
	return atomicfile.WriteJSON(path, state)
}

// Remove 删除状态文件。
func Remove(path string) error {
	return atomicfile.RemoveIfExists(path)
}
