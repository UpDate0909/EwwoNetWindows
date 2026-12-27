package router

import (
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"ewwonet/internal/config"
	"ewwonet/internal/desync"
	"ewwonet/internal/dns"
	"ewwonet/internal/kb"
)

type laneKind string

const (
	laneDirectBypass laneKind = "direct_bypass"
	laneDirect       laneKind = "direct"
	laneDesync       laneKind = "desync"
	laneSmartDNS     laneKind = "smartdns"
	laneOverseas     laneKind = "overseas"
	laneAutoHeal     laneKind = "auto_heal"
)

func isAutoLearnedKBRecord(rec kb.KBRecord) bool {
	if rec.IsLocked {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(rec.Category), "auto_learned") {
		return true
	}
	if rec.OptimalParams != nil && strings.EqualFold(strings.TrimSpace(rec.OptimalParams["auto_detected"]), "true") {
		return true
	}
	return false
}

func isProtectedDesyncDomain(cfg config.AppConfig, host string) bool {
	if cfg.YouTubeDesync && (dns.IsYouTubeDomain(host) || dns.IsGoogleVideoDomain(host)) {
		return true
	}
	if cfg.DiscordDesync && isDiscordDomain(host) {
		return true
	}
	return false
}

func isSelfProcessApp(appName string) bool {
	trimmed := strings.TrimSpace(appName)
	if trimmed == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(trimmed, `\`, `/`)))
	return base == "ewwonet_core.exe" || base == "ewwonet_core"
}

func isLoopbackHost(host string) bool {
	clean := strings.Trim(strings.TrimSpace(host), "[]")
	if clean == "" {
		return false
	}
	if strings.EqualFold(clean, "localhost") {
		return true
	}
	if ip := net.ParseIP(clean); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func isKernelDPIActive() bool {
	k := desync.GlobalKernelEngine()
	return k != nil && k.IsActive()
}

func isAndroidNoKernelOverseasPreferred(goos string, kernelActive bool, cfg config.AppConfig, hasOverseas bool) bool {
	return goos == "android" && !kernelActive && cfg.OverseasEnabled && hasOverseas
}

func (r *Router) hasHealthyOverseasForMobile() bool {
	if r == nil || r.pm == nil {
		return false
	}
	if r.pm.GetActiveNode() != nil {
		return true
	}
	br, _ := r.pm.ReadinessCounts()
	return br > 0
}

func (r *Router) classifyTarget(cfg config.AppConfig, targetAddr, domainHint, appName string) (laneKind, string) {
	return r.classifyTargetWithPath(cfg, targetAddr, domainHint, appName, "")
}

func (r *Router) classifyTargetWithPath(cfg config.AppConfig, targetAddr, domainHint, appName, appPath string) (laneKind, string) {
	return r.classifyTargetWithPathForOS(runtime.GOOS, isKernelDPIActive(), cfg, targetAddr, domainHint, appName, appPath)
}

func (r *Router) classifyTargetWithPathForOS(goos string, kernelActive bool, cfg config.AppConfig, targetAddr, domainHint, appName, appPath string) (laneKind, string) {
	host := strings.TrimSpace(domainHint)
	if host == "" {
		if h, _, err := net.SplitHostPort(targetAddr); err == nil {
			host = h
		} else {
			host = targetAddr
		}
	}
	host = strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."), "[]")

	if !cfg.MasterEnabled {
		return laneDirectBypass, host
	}

	if isSelfProcessApp(appName) {
		if isLoopbackHost(host) {
			return laneDirect, host
		}
		return laneDirectBypass, host
	}

	// Lane 1 (Direct): LAN/loopback, Russian domains, Russian raw IPv4s, NCSI connectivity checks, built-in direct game domains/apps, or DirectApps exclusions.
	if dns.IsLocalOrLAN(host) || dns.IsRussianDomain(host) || dns.IsConnectivityCheckDomain(host) || dns.IsDirectGameDomain(host) {
		return laneDirect, host
	}
	if (strings.TrimSpace(domainHint) == "" || net.ParseIP(strings.Trim(strings.TrimSpace(domainHint), "[]")) != nil) && isRawRussianIPv4(host) {
		return laneDirect, host
	}
	if dns.IsBuiltInDirectApp(appName, appPath) || (appName != "" && config.IsAppDirect(appName)) {
		return laneDirect, host
	}

	// Lane 3-Strict (Always Overseas): Telegram (desktop apps, domains, DC CIDRs), AI/Google Auth,
	// strict geo-sanctioned desktop apps, and public IP checkers must never leak via direct/SmartDNS.
	if cfg.OverseasEnabled {
		if dns.IsTelegramTarget(host, appName) || isAntigravityTarget(host, appName) || isAntigravityAppOrPath(appName, appPath) || dns.IsAIDomain(host) || isOverseasAIApp(appName) || dns.IsIPChecker(host) {
			return laneOverseas, host
		}
	}

	// ZennoLab control-plane/auth/license/deployment endpoints (*.zenno.services, zennolab.com, zenno.club)
	// are directly reachable and must not be forced onto overseas tunnels, SmartDNS, or stale KB entries.
	// Evaluated after strict AI/Telegram/Google-Auth so AI/Google traffic from Zenno browsers never leaks.
	if dns.IsZennoControlPlaneDomain(host) {
		if dns.IsZennoControlPlaneApp(appName, appPath) || (strings.TrimSpace(appName) == "" && dns.IsZennoServiceDomain(host)) {
			return laneDirect, host
		}
		return laneAutoHeal, host
	}

	// Lane 2 (Max-Speed YouTube DPI Desync with Adaptive Overseas Shield):
	// Route YouTube web, Shorts, and GoogleVideo CDNs through direct DPI desync (WinDivert 2.2
	// on Windows, unprivileged ByeDPI IP_TTL/MSG_OOB sockets on Android) for maximum ISP speed
	// while keeping auth hosts (accounts.youtube.com) and all other foreign sites/apps on
	// laneOverseas so real IP remains hidden everywhere else. Falls back to laneOverseas on
	// ISP throttling (isYouTubeMediaOverseasActive) or mobile socket desync cooldown.
	if cfg.YouTubeDesync && !dns.IsGoogleAuthHost(host) && (dns.IsYouTubeDomain(host) || dns.IsGoogleVideoDomain(host)) {
		if dns.IsGoogleVideoDomain(host) && r.isYouTubeMediaOverseasActive(cfg) {
			return laneOverseas, host
		}
		if !kernelActive && cfg.OverseasEnabled && r.isDesyncTargetInCooldown(host, kernelActive) && r.hasHealthyOverseasForMobile() {
			return laneOverseas, host
		}
		return laneDesync, host
	}

	// Strict IP Privacy Mode (OverseasEnabled = true): route ALL remaining foreign sites, nodes,
	// programs, games, Discord, and raw public non-RU IPs through laneOverseas so the user's
	// real IP address is hidden on every foreign target and blocked traffic works everywhere.
	if cfg.OverseasEnabled {
		return laneOverseas, host
	}

	rec, hasKB := kb.Lookup(host)
	kbAllowed := hasKB && (cfg.SmartAutoDetect || !isAutoLearnedKBRecord(rec))
	if kbAllowed && cfg.OverseasEnabled && rec.FailCount == 0 && !(cfg.YouTubeDesync && dns.IsYouTubeMediaOrBeaconDomain(host)) {
		switch strings.ToLower(strings.TrimSpace(rec.RoutingPolicy)) {
		case "overseas", "overseas_tunnel":
			return laneOverseas, host
		}
	}

	if cfg.DiscordDesync && isDiscordDomain(host) {
		if isAndroidNoKernelOverseasPreferred(goos, kernelActive, cfg, r.hasHealthyOverseasForMobile()) {
			return laneOverseas, host
		}
		return laneDesync, host
	}

	// Adaptive KB policies checked before broad Overseas fallback so SmartDNS entries use DNS-first.
	if kbAllowed {
		switch strings.ToLower(strings.TrimSpace(rec.RoutingPolicy)) {
		case "direct":
			if isAutoLearnedKBRecord(rec) && rec.FailCount > 0 {
				break
			}
			return laneDirect, host
		case "smartdns":
			if r.EffectiveSmartDNSURL() != "" {
				return laneSmartDNS, host
			}
		case "desync":
			if isDiscordDomain(host) && !cfg.DiscordDesync && !rec.IsLocked {
				break
			}
			if (dns.IsYouTubeDomain(host) || dns.IsGoogleVideoDomain(host)) && !cfg.YouTubeDesync && !rec.IsLocked {
				break
			}
			return laneDesync, host
		case "overseas", "overseas_tunnel":
			if cfg.OverseasEnabled {
				return laneOverseas, host
			}
		}
	}

	// Lane 2.5 (SmartDNS-First): blocked/throttled games, media, social, and dev tools try fast SmartDNS first
	// with automatic DPI Desync -> Overseas proxy fallback on RST, timeout, or resolution failure.
	if (cfg.AutoSmartDNS || cfg.SmartDNSURL != "") && r.EffectiveSmartDNSURL() != "" && dns.IsSmartDNSPriorityTarget(host, appName) {
		return laneSmartDNS, host
	}

	// Lane 3 (Overseas Tunnel): Remaining geo-restricted targets or fallback when SmartDNS is unavailable.
	if cfg.OverseasEnabled && dns.IsOverseasTarget(host) {
		return laneOverseas, host
	}

	// Lane 4 (Default Direct / Auto-Heal)
	return laneAutoHeal, host
}

func isForeignTarget(host string) bool {
	if host == "" {
		return false
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return !dns.IsLocalOrLAN(host) && !dns.IsRussianIP(ip)
	}
	return !dns.IsLocalOrLAN(host) && !dns.IsRussianDomain(host) && !dns.IsConnectivityCheckDomain(host) && !dns.IsDirectGameDomain(host)
}

func isOverseasAIApp(appName string) bool {
	return dns.IsStrictOverseasApp(appName)
}

func isDiscordDomain(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "discord.com" || strings.HasSuffix(h, ".discord.com") ||
		h == "discord.gg" || strings.HasSuffix(h, ".discord.gg") ||
		h == "discordapp.com" || strings.HasSuffix(h, ".discordapp.com") ||
		h == "discordapp.net" || strings.HasSuffix(h, ".discordapp.net") ||
		h == "discord.media" || strings.HasSuffix(h, ".discord.media")
}

func isGeminiServiceTarget(host, appName string) bool {
	if dns.IsGoogleAIHost(host) {
		return true
	}
	lowHost := strings.ToLower(strings.TrimSpace(host))
	lowApp := strings.ToLower(strings.TrimSpace(appName))
	return strings.Contains(lowHost, "gemini") ||
		strings.Contains(lowHost, "aistudio") ||
		strings.Contains(lowHost, "makersuite") ||
		strings.Contains(lowApp, "gemini")
}

func isAntigravityDomain(host string) bool {
	return dns.IsAIRegionRestrictedHost(host)
}

func isAntigravityAppName(appName string) bool {
	return dns.IsAntigravityApp(appName)
}

func isAntigravityAppOrPath(appName, appPath string) bool {
	return dns.IsAntigravityAppOrPath(appName, appPath)
}

func isAntigravityTarget(cleanHost, appName string) bool {
	return isAntigravityTargetWithPath(cleanHost, appName, "")
}

func isAntigravityTargetWithPath(cleanHost, appName, appPath string) bool {
	clean := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cleanHost)), "."), "[]")
	if isAntigravityDomain(clean) {
		return true
	}
	if clean != "" {
		if ip := net.ParseIP(clean); ip != nil {
			return dns.IsGoogleIP(clean)
		}
		return false
	}
	return isAntigravityAppOrPath(appName, appPath)
}

func isStrictAIHostOrApp(host, appName string) bool {
	if isSelfProcessApp(appName) {
		return false
	}
	clean := strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(clean); err == nil {
		clean = h
	}
	clean = strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(clean)), "."), "[]")
	if clean != "" {
		if dns.IsLocalOrLAN(clean) || dns.IsRussianDomain(clean) || dns.IsConnectivityCheckDomain(clean) {
			return false
		}
	}
	if appName != "" && config.IsAppDirect(appName) {
		return false
	}
	return dns.IsAIRegionRestrictedHost(clean) ||
		dns.IsAIDomain(clean) ||
		isAntigravityTarget(clean, appName) ||
		isOverseasAIApp(appName) ||
		isAntigravityAppName(appName)
}

func isAntigravityCountryAllowed(code string) bool {
	return config.IsAntigravityCountryAllowed(code)
}

func overseasDialAddrForTarget(targetAddr, targetLabel string) string {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(targetAddr))
	if err != nil {
		return targetAddr
	}
	cleanLabel := strings.Trim(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetLabel)), "."), "[]")
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && !ip.IsLoopback() && cleanLabel != "" && net.ParseIP(cleanLabel) == nil &&
		(dns.IsGoogleVideoDomain(cleanLabel) || dns.IsYouTubeDomain(cleanLabel)) {
		return net.JoinHostPort(cleanLabel, portStr)
	}
	return targetAddr
}
