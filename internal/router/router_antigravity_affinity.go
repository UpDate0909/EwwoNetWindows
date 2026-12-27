package router

import (
	"runtime"

	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
)

// shouldDisableCrossNodeHedgeForOAuth disables parallel staggered racing across a second
// proxy IP whenever dialing Google OAuth/login/consent/token hosts, Android GMS/OAuth
// companion hosts, or when an active Antigravity OAuth session IP pin is held.
func (r *Router) shouldDisableCrossNodeHedgeForOAuth(targetLabel, appName string) bool {
	hasPin := r != nil && r.pm != nil && r.pm.PinnedAntigravityOAuthNodeKey() != ""
	return r.shouldDisableCrossNodeHedgeForOAuthForOS(runtime.GOOS, targetLabel, appName, hasPin)
}

func (r *Router) shouldDisableCrossNodeHedgeForOAuthForOS(goos, targetLabel, appName string, hasPin bool) bool {
	if dns.IsGoogleOAuthSessionHost(targetLabel) || shouldShareAndroidGoogleOAuthPinForOS(goos, targetLabel) {
		return true
	}
	if hasPin {
		return isAntigravityTarget(targetLabel, appName) || dns.IsGoogleAuthHost(targetLabel)
	}
	return false
}

func (r *Router) recordAntigravityOAuthSuccessIfApplicable(targetLabel, appName string, node *harvester.ProxyNode) {
	if r == nil || r.pm == nil || node == nil {
		return
	}
	if isAntigravityTarget(targetLabel, appName) || dns.IsGoogleOAuthSessionHost(targetLabel) || dns.IsGoogleAuthHost(targetLabel) {
		r.pm.RecordAntigravityOAuthSuccess(targetLabel, node)
	}
	if shouldShareAndroidGoogleOAuthPinForOS(runtime.GOOS, targetLabel) {
		r.pm.SetAndroidOAuthFallbackPin(targetLabel, node)
	}
}
