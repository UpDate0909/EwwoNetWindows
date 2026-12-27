//go:build !windows

package perf

import "time"

// ProbeGatewayRTT returns default unmeasured gateway metrics on non-Windows platforms.
func ProbeGatewayRTT(_ uint32, _ time.Duration) GatewaySpecs {
	return GatewaySpecs{
		LinkType:    "unknown",
		RouterRTTMS: -1,
	}
}
