package router

import (
	"net"
	"strings"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/dns"
)

const aiPostHandshakeReadTimeout = 180 * time.Second

// shouldBypassAndroidForeignQUIC443ForOS reports whether Android TUN should reject
// foreign UDP:443 (QUIC) regardless of UDP relay availability so mobile browsers and
// apps (Chrome, WebView, GMS, NumBuster, Qwen, workers.dev) immediately fall back to
// HTTP/2 over TCP:443 instead of stalling on UDP QUIC handshakes.
// Desktop platforms (e.g. Windows) always return false.
func shouldBypassAndroidForeignQUIC443ForOS(goos, dstAddr, domain, appName string, cfg config.AppConfig) bool {
	if goos != "android" || !cfg.MasterEnabled || !cfg.OverseasEnabled {
		return false
	}
	if isSelfProcessApp(appName) || dns.IsBuiltInDirectApp(appName, "") || isDirectAppMatch(appName, cfg) {
		return false
	}

	host, port, err := net.SplitHostPort(strings.TrimSpace(dstAddr))
	if err != nil || port != "443" {
		return false
	}

	cleanDomain := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), "."), "[]")
	if cleanDomain != "" {
		if dns.IsLocalOrLAN(cleanDomain) ||
			dns.IsRussianDomain(cleanDomain) ||
			isRawRussianIPv4(cleanDomain) ||
			dns.IsConnectivityCheckDomain(cleanDomain) ||
			dns.IsDirectGameDomain(cleanDomain) ||
			dns.IsZennoControlPlaneDomain(cleanDomain) {
			return false
		}
	}

	cleanHost := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), "[]")
	if cleanHost != "" && !isBenchmarkOrTunFakeIP(cleanHost) {
		if dns.IsLocalOrLAN(cleanHost) ||
			dns.IsRussianDomain(cleanHost) ||
			isRawRussianIPv4(cleanHost) ||
			dns.IsConnectivityCheckDomain(cleanHost) ||
			dns.IsDirectGameDomain(cleanHost) ||
			dns.IsZennoControlPlaneDomain(cleanHost) {
			return false
		}
	} else if cleanHost == "" && cleanDomain == "" {
		return false
	}

	return true
}

func isDirectAppMatch(appName string, cfg config.AppConfig) bool {
	trimmedApp := strings.TrimSpace(appName)
	if trimmedApp == "" {
		return false
	}
	if config.IsAppDirect(trimmedApp) {
		return true
	}
	canonApp := config.CanonicalAppName(trimmedApp)
	for _, entry := range cfg.DirectApps {
		trimmedEntry := strings.TrimSpace(entry)
		if trimmedEntry == "" {
			continue
		}
		if strings.EqualFold(trimmedEntry, trimmedApp) {
			return true
		}
		if canonApp != "" && strings.EqualFold(config.CanonicalAppName(trimmedEntry), canonApp) {
			return true
		}
	}
	return false
}

func isAITimeoutTarget(targetLabel, appName string) bool {
	if dns.IsAIDomain(targetLabel) || isStrictAIHostOrApp(targetLabel, appName) {
		return true
	}
	clean := normalizeRouterHost(targetLabel)
	if clean != "" {
		if dns.IsLocalOrLAN(clean) || dns.IsRussianDomain(clean) || dns.IsConnectivityCheckDomain(clean) {
			return false
		}
		for _, suffix := range []string{"umeng.com", "aliyun.com", "aliyuncs.com", "alicdn.com", "jetski-webchannel.googleapis.com"} {
			if clean == suffix || strings.HasSuffix(clean, "."+suffix) {
				return true
			}
		}
		if strings.Contains(clean, "qwen") || strings.Contains(clean, "alicdn") {
			return true
		}
	}
	lowApp := strings.ToLower(strings.TrimSpace(appName))
	return strings.Contains(lowApp, "qwen") || strings.Contains(lowApp, "tongyi")
}

// postHandshakeReadTimeoutForTarget returns the post-TLS-handshake read timeout for
// overseasFirstWriteConn, giving AI/LLM streaming endpoints (180s) headroom for slow
// reasoning pauses and idle TLS 1.3 pre-connections over general overseas targets (6s).
func postHandshakeReadTimeoutForTarget(targetLabel, appName string) time.Duration {
	if isAITimeoutTarget(targetLabel, appName) {
		return aiPostHandshakeReadTimeout
	}
	return overseasPostHandshakeReadTimeout
}

// shouldShareAndroidGoogleOAuthPinForOS reports whether target host on Android should
// share the unified Google OAuth / Antigravity exit-IP pin across GMS and WebView sign-in.
func shouldShareAndroidGoogleOAuthPinForOS(goos, domainHint string) bool {
	if goos != "android" {
		return false
	}
	return dns.IsAndroidGoogleOAuthCompanionHost(domainHint) ||
		dns.IsGoogleOAuthSessionHost(domainHint) ||
		dns.IsGoogleAuthHost(domainHint)
}
