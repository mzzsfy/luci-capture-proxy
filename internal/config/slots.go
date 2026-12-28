package config

import "fmt"

func AssignDeviceSlots(cfg *Config, previous []Device) error {
	old := make(map[string]int, len(previous))
	for _, device := range previous {
		old[device.MAC] = device.Slot
	}
	used := make(map[int]struct{}, len(cfg.Devices))
	for i := range cfg.Devices {
		device := &cfg.Devices[i]
		if slot, ok := old[device.MAC]; ok {
			device.Slot = slot
			used[slot] = struct{}{}
		}
	}
	for i := range cfg.Devices {
		device := &cfg.Devices[i]
		if _, exists := old[device.MAC]; exists {
			continue
		}
		slot := -1
		for candidate := 0; candidate < cfg.Limits.MaxDevices; candidate++ {
			if _, taken := used[candidate]; !taken {
				slot = candidate
				break
			}
		}
		if slot < 0 {
			return fmt.Errorf("设备槽位已用尽，最多 %d 台", cfg.Limits.MaxDevices)
		}
		device.Slot = slot
		used[slot] = struct{}{}
	}
	return nil
}
