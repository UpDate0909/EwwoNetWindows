//go:build !windows

package sysproxy

// DiscoverDeadLoopbackCompatPorts is a no-op on non-Windows platforms.
func DiscoverDeadLoopbackCompatPorts(_ ...int) CompatDiscovery {
	return CompatDiscovery{}
}
