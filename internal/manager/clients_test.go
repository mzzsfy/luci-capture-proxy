package manager

import (
	"strings"
	"testing"
	"time"
)

func TestParseLeases_SkipsExpiredAndNormalizes(t *testing.T) {
	now := time.Unix(1000, 0)
	input := strings.Join([]string{
		"2000 aa-bb-cc-dd-ee-01 192.168.1.10 host1 *",
		"900 aa-bb-cc-dd-ee-02 192.168.1.11 host2 *",
		"bad aa-bb-cc-dd-ee-03 192.168.1.12 host3 *",
		"2000 aa:bb:cc:dd:ee:04 192.168.1.13 * *",
	}, "\n")
	leases, err := parseLeases(strings.NewReader(input), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 2 {
		t.Fatalf("租约数 = %d", len(leases))
	}
	if leases[0].mac != "aa:bb:cc:dd:ee:01" || leases[0].hostname != "host1" {
		t.Fatalf("租约 = %+v", leases[0])
	}
	if leases[1].hostname != "" {
		t.Fatalf("通配主机名未转空: %+v", leases[1])
	}
}

func TestParseARP_UsesCompleteEntries(t *testing.T) {
	input := strings.Join([]string{
		"IP address       HW type     Flags       HW address            Mask     Device",
		"192.168.1.10     0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan",
		"192.168.1.11     0x1         0x0         aa:bb:cc:dd:ee:02     *        br-lan",
		"192.168.1.12     0x1         0x2         00:00:00:00:00:00     *        br-lan",
	}, "\n")
	arp, err := parseARP(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(arp) != 1 || arp[0].mac != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("ARP = %+v", arp)
	}
}

func TestMergeClients_CombinesAndMarksConfigured(t *testing.T) {
	leases := []leaseRecord{{mac: "aa:bb:cc:dd:ee:01", ip: "192.168.1.10", hostname: "host1"}}
	arp := []arpRecord{{mac: "aa:bb:cc:dd:ee:01", ip: "192.168.1.10"}, {mac: "aa:bb:cc:dd:ee:02", ip: "192.168.1.11"}}
	clients := mergeClients(leases, arp, map[string]bool{"aa:bb:cc:dd:ee:01": true})
	if len(clients) != 2 {
		t.Fatalf("客户端数 = %d", len(clients))
	}
	if clients[0].MAC != "aa:bb:cc:dd:ee:01" || !clients[0].Configured || len(clients[0].Sources) != 2 {
		t.Fatalf("合并结果 = %+v", clients[0])
	}
	if clients[1].IP != "192.168.1.11" || clients[1].Hostname != "" {
		t.Fatalf("ARP 客户端 = %+v", clients[1])
	}
}
