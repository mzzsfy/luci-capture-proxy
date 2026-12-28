// Package heartbeat 保存 manager 的存活声明。
package heartbeat

import (
	"fmt"
	"time"

	"github.com/mzzsfy/luci-capture-proxy/internal/atomicfile"
)

const beatVersion = 1

// Beat 是 manager 周期写入的存活文件。
type Beat struct {
	Version   int       `json:"version"`
	PID       int       `json:"pid"`
	Revision  uint64    `json:"revision"`
	UpdatedAt time.Time `json:"updated_at"`
	Stopped   bool      `json:"stopped,omitempty"`
}

// New 创建当前格式的心跳。
func New(pid int, revision uint64, updatedAt time.Time, stopped bool) Beat {
	return Beat{Version: beatVersion, PID: pid, Revision: revision, UpdatedAt: updatedAt, Stopped: stopped}
}

// Read 读取并校验心跳。
func Read(path string) (Beat, error) {
	var beat Beat
	if err := atomicfile.ReadJSON(path, &beat); err != nil {
		return Beat{}, err
	}
	if beat.Version != beatVersion {
		return Beat{}, fmt.Errorf("不支持的心跳版本: %d", beat.Version)
	}
	return beat, nil
}

// Write 原子写入心跳。
func Write(path string, beat Beat) error {
	beat.Version = beatVersion
	return atomicfile.WriteJSON(path, beat)
}
