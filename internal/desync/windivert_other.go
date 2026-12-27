//go:build !windows

package desync

import (
	"errors"
	"net"
)

// KernelEngine is a safe non-Windows stub implementing the same surface API.
type KernelEngine struct{}

var globalKernelInst = &KernelEngine{}

// GlobalKernelEngine returns the stubbed kernel engine on non-Windows hosts.
func GlobalKernelEngine() *KernelEngine { return globalKernelInst }

func (k *KernelEngine) IsActive() bool                 { return false }
func (k *KernelEngine) LastError() string              { return "" }
func (k *KernelEngine) Stats() KernelStats             { return KernelStats{} }
func (k *KernelEngine) ObservedHops(string) int                 { return 0 }
func (k *KernelEngine) SetActiveStrategy(Strategy)              {}
func (k *KernelEngine) ActiveStrategy() Strategy                { return Strategy{} }
func (k *KernelEngine) SetSocketStrategyOverride(uint16, Strategy) {}
func (k *KernelEngine) ClearSocketStrategyOverride(uint16)      {}
func (k *KernelEngine) LookupSocketStrategyOverride(uint16) (Strategy, bool) { return Strategy{}, false }
func (k *KernelEngine) ProbeOverrideCount() int                  { return 0 }
func (k *KernelEngine) IsProbeActive() bool                      { return false }
func (k *KernelEngine) SetActiveForTest(bool) func()             { return func() {} }
func (k *KernelEngine) SetExcludedProxyIPs([]net.IP)   {}
func (k *KernelEngine) AllowTargetIP(net.IP)           {}
func (k *KernelEngine) AllowTargetDomain(string)       {}
func (k *KernelEngine) Start(uint32, Strategy) error   { return errors.New("WinDivert unsupported on this OS") }
func (k *KernelEngine) Stop() error                    { return nil }

// StopWinDivertService is a no-op on non-Windows platforms.
func StopWinDivertService() error { return nil }
