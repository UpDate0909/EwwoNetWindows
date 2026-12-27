//go:build !windows

package perf

import (
	"os"
	"runtime"
)

// DetectHardware reports host CPU count, memory from /proc/meminfo on Linux/Android,
// and non-Windows platform defaults.
func DetectHardware(_ uint32) HardwareSnapshot {
	hw := HardwareSnapshot{
		CPULogical:  runtime.NumCPU(),
		LinkType:    "unknown",
		RouterRTTMS: -1,
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		hw.TotalRAMMB, hw.FreeRAMMB = ParseProcMemInfo(data)
	}
	if runtime.GOOS == "android" {
		hw.LinkType = "wifi"
	}
	return hw
}
