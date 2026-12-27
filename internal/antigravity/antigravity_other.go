//go:build !windows

package antigravity

import "context"

type antigravityPlatformState struct{}

// BroadcastEnvironmentChange is a no-op on non-Windows platforms.
func BroadcastEnvironmentChange() {}

// CleanupStaleLoopbackProxyEnv is a no-op on non-Windows platforms.
func CleanupStaleLoopbackProxyEnv(_ int) {}

// ConfigureEnvironment is a no-op on non-Windows platforms.
func ConfigureEnvironment(_ int) {}

// CleanupEnvironment is a no-op on non-Windows platforms.
func CleanupEnvironment() {}

// EnsureNRPTRules is a no-op on non-Windows platforms.
func EnsureNRPTRules() {}

// EnsureNRPTRulesWithChecker is a no-op on non-Windows platforms.
func EnsureNRPTRulesWithChecker(_ bool) {}

// RemoveNRPTRules is a no-op on non-Windows platforms.
func RemoveNRPTRules() {}

func (e *Engine) shouldManageEnv() bool {
	if e != nil && e.deps.ShouldManageEnv != nil {
		return e.deps.ShouldManageEnv()
	}
	return false
}

func (e *Engine) configureEnvironment(_ int) {}

func (e *Engine) configureShieldEnvironment(_ context.Context, _ int) {}

func (e *Engine) cleanupEnvironment() {}

// IsShieldManagedEnv returns false on non-Windows platforms.
func (e *Engine) IsShieldManagedEnv() bool {
	return false
}

func (e *Engine) ensureNRPTRulesWithContext(_ context.Context) {}

func (e *Engine) removeNRPTRules() {}

func (e *Engine) removeNRPTRulesWithContext(_ context.Context) {}
