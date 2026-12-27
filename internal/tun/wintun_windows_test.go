//go:build windows

package tun

import (
	"net"
	"testing"
)

func TestIsStalePhysicalBypassRow(t *testing.T) {
	gw := net.IPv4(192, 168, 2, 1)
	mask32 := net.IPv4(255, 255, 255, 255)
	mask24 := net.IPv4(255, 255, 255, 0)

	cases := []struct {
		name      string
		dest      net.IP
		mask      net.IP
		nextHop   net.IP
		proto     uint32
		metric    uint32
		ifMetric  uint32
		physGW    net.IP
		wantStale bool
	}{
		{"stale CDN /32 NetMgmt metric 1", net.IPv4(8, 6, 112, 0), mask32, gw, 3, 1, 0, gw, true},
		{"stale CDN /32 NetMgmt effective metric 1+35", net.IPv4(8, 6, 112, 0), mask32, gw, 3, 36, 35, gw, true},
		{"stale proxy /32 NetMgmt effective metric 1+25", net.IPv4(104, 24, 92, 11), mask32, gw, 3, 26, 25, gw, true},
		{"AG /24 subnet preserved", net.IPv4(142, 250, 74, 0), mask24, gw, 3, 36, 35, gw, false},
		{"physical gateway /32 preserved", gw, mask32, gw, 3, 36, 35, gw, false},
		{"private LAN route preserved", net.IPv4(10, 0, 0, 5), mask32, gw, 3, 36, 35, gw, false},
		{"loopback preserved", net.IPv4(127, 0, 0, 1), mask32, gw, 3, 1, 0, gw, false},
		{"different route metric preserved", net.IPv4(8, 6, 112, 0), mask32, gw, 3, 256, 35, gw, false},
		{"non-NetMgmt proto preserved", net.IPv4(8, 6, 112, 0), mask32, gw, 2, 36, 35, gw, false},
		{"zero next-hop preserved", net.IPv4(8, 6, 112, 0), mask32, net.IPv4zero, 3, 1, 0, gw, false},
		{"other gateway preserved", net.IPv4(8, 6, 112, 0), mask32, net.IPv4(192, 168, 1, 1), 3, 36, 35, gw, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isStalePhysicalBypassRow(tc.dest, tc.mask, tc.nextHop, tc.proto, tc.metric, tc.ifMetric, tc.physGW); got != tc.wantStale {
				t.Fatalf("isStalePhysicalBypassRow(%s) = %v, want %v", tc.name, got, tc.wantStale)
			}
		})
	}
}
