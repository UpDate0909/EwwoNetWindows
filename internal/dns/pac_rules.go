package dns

import (
	"net"
	"strings"
)

func cleanHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h
}

func matchesDomainList(host string, domains []string) bool {
	h := cleanHost(host)
	if h == "" {
		return false
	}
	for _, d := range domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

var russianExactOrSuffix = []string{
	"yandex.ru", "yandex.com", "ya.ru", "yastatic.net", "yandex.net",
	"vk.com", "vk.ru", "vk.me", "vkuservideo.net", "vkuseraudio.net", "userapi.com", "mvk.com",
	"ok.ru", "odnoklassniki.ru", "mail.ru", "mycdn.me", "imgsmail.ru",
	"ozon.ru", "wildberries.ru", "wb.ru", "wbstatic.net", "avito.ru",
	"sberbank.ru", "sber.ru", "tbank.ru", "tinkoff.ru", "alfabank.ru", "vtb.ru",
	"gosuslugi.ru", "nalog.gov.ru", "mos.ru", "rzd.ru", "pochta.ru",
	"rutube.ru", "kinopoisk.ru", "ivi.ru", "okko.tv", "start.ru", "wink.ru",
	"24h.tv", "smotreshka.tv", "peers.tv", "limehd.tv", "premier.one", "more.tv",
	"dzen.ru", "2gis.ru", "gismeteo.ru", "hh.ru", "habr.com", "pikabu.ru",
	"lenta.ru", "rbc.ru", "ria.ru", "tass.ru", "rambler.ru",
	"kaspersky.ru", "kaspersky.com", "drweb.ru", "cdek.ru", "dns-shop.ru",
}

// IsRussianDomain returns true if host belongs to Russian TLDs (.ru, .su, .xn--p1ai) or known Russian services.
func IsRussianDomain(host string) bool {
	h := cleanHost(host)
	if h == "" {
		return false
	}
	if strings.HasSuffix(h, ".ru") || strings.HasSuffix(h, ".su") || strings.HasSuffix(h, ".xn--p1ai") {
		return true
	}
	return matchesDomainList(h, russianExactOrSuffix)
}

var (
	cgnatNet = func() *net.IPNet {
		_, n, _ := net.ParseCIDR("100.64.0.0/10")
		return n
	}()
	tunBenchNet = func() *net.IPNet {
		_, n, _ := net.ParseCIDR("198.18.0.0/15")
		return n
	}()
)

// IsLocalOrLAN returns true if host is localhost, a local DNS suffix, or a private/loopback/link-local/CGNAT/TUN IP.
func IsLocalOrLAN(host string) bool {
	h := cleanHost(host)
	if h == "" {
		return true
	}
	if h == "localhost" ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".localdomain") ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".lan") ||
		strings.HasSuffix(h, ".home") ||
		strings.HasSuffix(h, ".corp") ||
		strings.HasSuffix(h, ".arpa") ||
		!strings.Contains(h, ".") {
		// Single-label hostnames (unless IPv6 parsed below) are local.
		if ip := net.ParseIP(h); ip == nil {
			return true
		}
	}

	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return true
		}
		if ip4 := ip.To4(); ip4 != nil {
			if cgnatNet.Contains(ip4) || tunBenchNet.Contains(ip4) {
				return true
			}
		}
	}
	return false
}

var connectivityCheckDomains = []string{
	"msftconnecttest.com",
	"msftncsi.com",
	"www.msftconnecttest.com",
	"ipv6.msftconnecttest.com",
	"dns.msftncsi.com",
	"www.msftncsi.com",
	"connectivitycheck.gstatic.com",
	"connectivitycheck.android.com",
}

// IsAndroidInfraGoogleHost returns true for Google push (FCM mtalk) and WebRTC STUN hosts
// that should not be forced onto strict Antigravity-only AI egress policies.
func IsAndroidInfraGoogleHost(host string) bool {
	h := cleanHost(host)
	if h == "" {
		return false
	}
	if h == "mtalk.google.com" || strings.HasSuffix(h, "-mtalk.google.com") || h == "dl.google.com" || h == "android.clients.google.com" {
		return true
	}
	if h == "stun.l.google.com" {
		return true
	}
	return strings.HasPrefix(h, "stun") && strings.HasSuffix(h, ".l.google.com")
}

var androidGoogleOAuthCompanionDomains = []string{
	"android.clients.google.com",
	"android.googleapis.com",
	"cryptauth-pa.googleapis.com",
	"people-pa.googleapis.com",
	"identitytoolkit.googleapis.com",
	"securetoken.googleapis.com",
	"firebaseinstallations.googleapis.com",
	"play.googleapis.com",
	"play.google.com",
	"oauthaccountmanager.googleapis.com",
	"www.googleapis.com",
	"apis.google.com",
	"clientservices.googleapis.com",
}

// IsAndroidGoogleOAuthCompanionHost returns true for Android GMS / WebView OAuth
// companion hosts that should share the active Google OAuth egress IP pin on Android
// when available, without fail-closing general GMS connectivity.
func IsAndroidGoogleOAuthCompanionHost(host string) bool {
	return matchesDomainList(host, androidGoogleOAuthCompanionDomains)
}

// IsConnectivityCheckDomain returns true for Windows NCSI and Android/Chrome captive-portal probes.
func IsConnectivityCheckDomain(host string) bool {
	return matchesDomainList(host, connectivityCheckDomains)
}

var directGameDomains = []string{
	"37games.com",
	"pnsofficial.com",
	"hwrescdn.com",
	"37hwdata.com",
}

// IsDirectGameDomain returns true for domestic-routed game launcher, login, patch, and CDN domains
// (such as Puzzles & Survival / 37games) that rely on native physical-ISP routing and geoDNS.
func IsDirectGameDomain(host string) bool {
	return matchesDomainList(host, directGameDomains)
}

var builtInDirectExactApps = []string{
	"puzzles && survival.exe",
	"puzzles & survival.exe",
	"puzzlesandsurvival.exe",
	"puzzles-and-survival.exe",
}

var builtInDirectGamePathMarkers = []string{
	"/37games/",
	"/puzzles & survival/",
	"/puzzles-and-survival/",
	"/puzzlesandsurvival/",
	"/ztmslg/",
}

// IsBuiltInDirectApp reports whether an application executable name or full path belongs to a
// built-in direct-bypass game client (e.g. Puzzles & Survival launcher, downloader, or 37games\...\game.exe).
// Ambiguous executable names like game.exe or downloader.exe match ONLY when appPath proves the 37games tree.
func IsBuiltInDirectApp(appName, appPath string) bool {
	normName := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(appName)), `\`, `/`)
	normPath := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(appPath)), `\`, `/`)

	base := ""
	if normName != "" {
		if idx := strings.LastIndexByte(normName, '/'); idx >= 0 {
			base = normName[idx+1:]
		} else {
			base = normName
		}
	}
	if base == "" && normPath != "" {
		if idx := strings.LastIndexByte(normPath, '/'); idx >= 0 {
			base = normPath[idx+1:]
		} else {
			base = normPath
		}
	}
	if base == "" {
		return false
	}

	for _, exact := range builtInDirectExactApps {
		if base == exact {
			return true
		}
	}

	if base == "game.exe" || base == "downloader.exe" {
		checkPath := normPath
		if checkPath == "" && strings.Contains(normName, "/") {
			checkPath = normName
		}
		for _, marker := range builtInDirectGamePathMarkers {
			if strings.Contains(checkPath, marker) {
				return true
			}
		}
	}
	return false
}

var zennoControlPlaneDomains = []string{
	"zennolab.com",
	"zenno.services",
	"zenno.club",
}

var zennoServiceDomains = []string{
	"zenno.services",
}

// IsZennoControlPlaneDomain returns true for ZennoLab infrastructure, auth, license,
// preset, cloudprofiles, and deployment endpoints that are directly reachable and must
// not be hijacked onto overseas proxies or SmartDNS.
func IsZennoControlPlaneDomain(host string) bool {
	return matchesDomainList(host, zennoControlPlaneDomains)
}

// IsZennoServiceDomain returns true for ZennoLab backend gRPC/API service endpoints (*.zenno.services).
func IsZennoServiceDomain(host string) bool {
	return matchesDomainList(host, zennoServiceDomains)
}

var zennoControlPlaneAppKeywords = []string{
	"zennobrowser",
	"zennolab",
	"deployagent",
	"supervisor",
	"zennoposter",
}

var zennoControlPlanePathMarkers = []string{
	"/zennolab/",
	"/zennobrowser/",
	"/zennoposter/",
}

// IsZennoControlPlaneApp reports whether an application executable name or full path belongs to a
// ZennoLab platform/control-plane process (Supervisor, ZennoBrowser.Apps, DeployAgent, ZennoPoster).
// It explicitly excludes zbe1.exe so Zenno profile browser tabs still route AI/Google-Auth over overseas tunnels.
func IsZennoControlPlaneApp(appName, appPath string) bool {
	normName := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(appName)), `\`, `/`)
	normPath := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(appPath)), `\`, `/`)
	base := ""
	if normName != "" {
		if idx := strings.LastIndexByte(normName, '/'); idx >= 0 {
			base = normName[idx+1:]
		} else {
			base = normName
		}
	}
	if base == "" && normPath != "" {
		if idx := strings.LastIndexByte(normPath, '/'); idx >= 0 {
			base = normPath[idx+1:]
		} else {
			base = normPath
		}
	}
	if base == "zbe1.exe" || base == "zbe1" {
		return false
	}
	for _, kw := range zennoControlPlaneAppKeywords {
		if (base != "" && strings.Contains(base, kw)) || (normName != "" && strings.Contains(normName, kw)) {
			return true
		}
	}
	checkPath := normPath
	if checkPath == "" && strings.Contains(normName, "/") {
		checkPath = normName
	}
	if checkPath != "" {
		for _, marker := range zennoControlPlanePathMarkers {
			if strings.Contains(checkPath, marker) {
				return true
			}
		}
	}
	return false
}

var youtubeDomains = []string{
	"youtube.com",
	"c.youtube.com",
	"youtu.be",
	"ytimg.com",
	"yt3.ggpht.com",
	"yt4.ggpht.com",
	"ggpht.com",
	"youtubei.googleapis.com",
	"youtube.googleapis.com",
	"jnn-pa.googleapis.com",
	"yt3.googleusercontent.com",
	"yt4.googleusercontent.com",
	"redirector.gvt1.com",
	"beacons.gcp.gvt2.com",
	"youtube-nocookie.com",
	"youtubekids.com",
	"googlevideo.com",
}

var youtubeAvatarAndBeaconExactOrSuffix = []string{
	"yt3.googleusercontent.com",
	"yt4.googleusercontent.com",
	"youtubei.googleapis.com",
	"youtube.googleapis.com",
	"jnn-pa.googleapis.com",
	"redirector.gvt1.com",
	"beacons.gcp.gvt2.com",
}

// IsYouTubeMediaOrBeaconDomain returns true for non-auth YouTube Shorts/Web media,
// avatar, BotGuard attestation, and CDN latency beacon hosts that must not be diverted
// by broad Google/AI overseas suffix rules (e.g. gvt1.com, gvt2.com, googleusercontent.com).
func IsYouTubeMediaOrBeaconDomain(host string) bool {
	h := cleanHost(host)
	if h == "" {
		return false
	}
	if matchesDomainList(h, youtubeAvatarAndBeaconExactOrSuffix) {
		return true
	}
	return strings.HasPrefix(h, "beacons") && (strings.HasSuffix(h, ".gvt2.com") || strings.HasSuffix(h, ".gvt3.com"))
}

func isExcludedYouTubeHost(host string) bool {
	if IsGoogleAuthHost(host) {
		return false
	}
	return IsYouTubeMediaOrBeaconDomain(host) || IsYouTubeDomain(host)
}

// IsYouTubeDomain returns true for YouTube web, Shorts, API, CDN, beacon, and video media domains.
func IsYouTubeDomain(host string) bool {
	return matchesDomainList(host, youtubeDomains) || IsYouTubeMediaOrBeaconDomain(host)
}

// IsGoogleVideoDomain returns true specifically for YouTube streaming CDN endpoints
// (both googlevideo.com shards and Shorts c.youtube.com GGC shards).
func IsGoogleVideoDomain(host string) bool {
	return matchesDomainList(host, []string{"googlevideo.com", "c.youtube.com"})
}

var googleSearchAndWorkspaceDomains = []string{
	"google.com",
	"gstatic.com",
	"googleusercontent.com",
	"clients6.google.com",
	"withgoogle.com",
	"g.co",
	"goo.gl",
	"www.google.com",
	"www.gstatic.com",
	"gemini.gstatic.com",
	"ssl.gstatic.com",
	"fonts.gstatic.com",
	"fonts.googleapis.com",
	"encrypted-tbn0.gstatic.com",
	"encrypted-tbn1.gstatic.com",
	"encrypted-tbn2.gstatic.com",
	"encrypted-tbn3.gstatic.com",
	"translate.google.com",
	"csp.withgoogle.com",
	"waa-pa.googleapis.com",
	"play.google.com",
}

// IsGoogleSearchOrWorkspaceHost returns true for Google Search, static UI assets, Translate,
// Play, shortlinks, and Workspace companion hosts unified with Antigravity/Gemini on the strict
// non-RU/non-HK AI egress policy (excluding YouTube media/beacon and connectivity check hosts).
func IsGoogleSearchOrWorkspaceHost(host string) bool {
	if isExcludedYouTubeHost(host) || IsConnectivityCheckDomain(host) || IsAndroidInfraGoogleHost(host) {
		return false
	}
	return matchesDomainList(host, googleSearchAndWorkspaceDomains)
}

var aiDomains = []string{
	"openai.com",
	"api.openai.com",
	"auth.openai.com",
	"chat.openai.com",
	"platform.openai.com",
	"auth0.openai.com",
	"chatgpt.com",
	"ab.chatgpt.com",
	"ws.chatgpt.com",
	"realtime.chatgpt.com",
	"sora.chatgpt.com",
	"sora.com",
	"codex.openai.com",
	"oaistatic.com",
	"cdn.oaistatic.com",
	"persistent.oaistatic.com",
	"oaiusercontent.com",
	"anthropic.com",
	"api.anthropic.com",
	"console.anthropic.com",
	"assets-proxy.anthropic.com",
	"statsig.anthropic.com",
	"claude.ai",
	"assets.claude.ai",
	"claude.com",
	"claude.usercontent.com",
	"support.claude.com",
	"a-cdn.claude.ai",
	"statsigapi.net",
	"featureassets.org",
	"assetsconfigcdn.org",
	"prodregistryv2.org",
	"intercom.io",
	"api-iam.intercom.io",
	"intercomcdn.com",
	"js.intercomcdn.com",
	"challenges.cloudflare.com",
	"turnstile.cloudflare.com",
	"browser-intake-datadoghq.com",
	"google.com",
	"gstatic.com",
	"clients6.google.com",
	"withgoogle.com",
	"g.co",
	"goo.gl",
	"www.google.com",
	"www.gstatic.com",
	"gemini.gstatic.com",
	"ssl.gstatic.com",
	"fonts.gstatic.com",
	"fonts.googleapis.com",
	"encrypted-tbn0.gstatic.com",
	"encrypted-tbn1.gstatic.com",
	"encrypted-tbn2.gstatic.com",
	"encrypted-tbn3.gstatic.com",
	"translate.google.com",
	"csp.withgoogle.com",
	"waa-pa.googleapis.com",
	"play.google.com",
	"ogs.google.com",
	"waa-pa.clients6.google.com",
	"oauthaccountmanager.googleapis.com",
	"accounts.youtube.com",
	"gemini.google.com",
	"bard.google.com",
	"aistudio.google.com",
	"makersuite.google.com",
	"generativelanguage.googleapis.com",
	"alkalimakersuite-pa.clients6.google.com",
	"aisandbox-pa.googleapis.com",
	"optimizationguide-pa.googleapis.com",
	"geller-pa.googleapis.com",
	"chromegemini-pa.googleapis.com",
	"proactivebackend-pa.googleapis.com",
	"clientservices.googleapis.com",
	"daily-cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.sandbox.googleapis.com",
	"cloudcode-pa.googleapis.com",
	"cloudcode-pa.sandbox.googleapis.com",
	"autopush-cloudcode-pa.googleapis.com",
	"staging-cloudcode-pa.googleapis.com",
	"cloudaicompanion.googleapis.com",
	"aicode.googleapis.com",
	"businessaicode.googleapis.com",
	"codeassist.google.com",
	"aiplatform.googleapis.com",
	"cloudresourcemanager.googleapis.com",
	"play.googleapis.com",
	"oauth2.googleapis.com",
	"www.googleapis.com",
	"accounts.google.com",
	"apis.google.com",
	"myaccount.google.com",
	"signaler-pa.clients6.google.com",
	"googleusercontent.com",
	"lh3.googleusercontent.com",
	"storage.googleapis.com",
	"edgedl.me.gvt1.com",
	"gvt1.com",
	"gvt2.com",
	"antigravity.google",
	"antigravity.googleapis.com",
	"antigravity.dev",
	"antigravity-unleash.goog",
	"antigravity-auto-updater-974169037036.us-central1.run.app",
	"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
	"labs.google",
	"labs.google.com",
	"flow.google.com",
	"jules.google.com",
	"notebook.google.com",
	"notebooklm.google.com",
	"opal.google",
	"opal.withgoogle.com",
	"stitch.withgoogle.com",
	"deepmind.google",
	"cloud.google.com",
	"console.cloud.google.com",
	"firebase.google.com",
	"colab.research.google.com",
	"x.ai",
	"grok.com",
	"perplexity.ai",
	"cursor.sh",
	"cursor.com",
	"copilot.microsoft.com",
	"githubcopilot.com",
	"mistral.ai",
	"deepseek.com",
	"chat.deepseek.com",
	"fe-static.deepseek.com",
	"cdn.deepseek.com",
	"static.deepseek.com",
	"api.deepseek.com",
	"huggingface.co",
	"hf.co",
	"midjourney.com",
	"elevenlabs.io",
	"character.ai",
	"poe.com",
	"cohere.com",
	"civitai.com",
	"krea.ai",
	"higgsfield.ai",
	"assets.higgsfield.ai",
	"l10n.higgsfield.ai",
	"cdn.higgsfield.ai",
	"api.higgsfield.ai",
	"clerk.higgsfield.ai",
	"accounts.higgsfield.ai",
	"clerk.accounts.dev",
	"cdn-prod.securiti.ai",
	"magi.com",
	"sand.ai",
	"tensor.art",
	"openart.ai",
	"hedra.com",
	"recraft.ai",
	"runwayml.com",
	"runway.ml",
	"vidnoz.com",
	"leonardo.ai",
	"dzine.ai",
	"vivago.ai",
	"glif.app",
	"glif.xyz",
	"suno.com",
	"suno.ai",
	"kling.ai",
	"klingai.com",
	"ideogram.ai",
	"lumalabs.ai",
	"luma.com",
	"hailuoai.video",
	"hailuo.ai",
	"minimax.io",
	"qwen.ai",
	"chat.qwen.ai",
	"passport.qwen.ai",
	"api.qwen.ai",
	"cdn.qwen.ai",
	"qwenlm.ai",
	"chat.qwenlm.ai",
	"aliyun.com",
	"aliyuncs.com",
	"dashscope.aliyuncs.com",
	"dashscope-intl.aliyuncs.com",
	"tongyi.aliyun.com",
	"qianwen.aliyun.com",
	"qwen.alibaba.com",
	"umeng.com",
	"alogus.umeng.com",
	"alogsus.umeng.com",
	"alicdn.com",
	"g.alicdn.com",
	"assets.alicdn.com",
	"at.alicdn.com",
	"o.alicdn.com",
	"img.alicdn.com",
	"openrouter.ai",
	"lovable.dev",
	"bolt.new",
	"replit.com",
	"roocode.com",
	"cline.bot",
	"kiro.dev",
	"trae.ai",
	"lmarena.ai",
	"replicate.com",
	"fal.ai",
	"manus.im",
}

// IsAIDomain returns true for AI/LLM platforms, SPA CDNs/Auth/BotCheck hosts, and unified Google Search/Workspace companion hosts.
func IsAIDomain(host string) bool {
	if isExcludedYouTubeHost(host) || IsConnectivityCheckDomain(host) || IsAndroidInfraGoogleHost(host) {
		return false
	}
	return matchesDomainList(host, aiDomains)
}

var antigravityDomains = []string{
	"antigravity.google",
	"antigravity.googleapis.com",
	"antigravity.dev",
	"antigravity-unleash.goog",
	"antigravity-auto-updater-974169037036.us-central1.run.app",
	"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
	"daily-cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.sandbox.googleapis.com",
	"cloudcode-pa.googleapis.com",
	"cloudcode-pa.sandbox.googleapis.com",
	"autopush-cloudcode-pa.googleapis.com",
	"staging-cloudcode-pa.googleapis.com",
	"cloudaicompanion.googleapis.com",
	"aicode.googleapis.com",
	"businessaicode.googleapis.com",
	"codeassist.google.com",
	"aisandbox-pa.googleapis.com",
	"aiplatform.googleapis.com",
	"generativelanguage.googleapis.com",
	"cloudresourcemanager.googleapis.com",
	"oauth2.googleapis.com",
	"accounts.google.com",
	"play.googleapis.com",
	"www.googleapis.com",
	"googleusercontent.com",
	"lh3.googleusercontent.com",
	"edgedl.me.gvt1.com",
	"storage.googleapis.com",
}

// IsAntigravityHost returns true if host belongs to Google Antigravity, CloudCode,
// auth/OAuth, or asset/update endpoints required by Antigravity IDE.
func IsAntigravityHost(host string) bool {
	if isExcludedYouTubeHost(host) {
		return false
	}
	return matchesDomainList(host, antigravityDomains)
}

var googleAIDomains = []string{
	"gemini.google.com",
	"aistudio.google.com",
	"makersuite.google.com",
	"alkalimakersuite-pa.clients6.google.com",
	"bard.google.com",
	"labs.google",
	"labs.google.com",
	"flow.google.com",
	"jules.google.com",
	"notebook.google.com",
	"notebooklm.google.com",
	"opal.google",
	"opal.withgoogle.com",
	"stitch.withgoogle.com",
	"generativelanguage.googleapis.com",
	"aiplatform.googleapis.com",
	"aisandbox-pa.googleapis.com",
	"optimizationguide-pa.googleapis.com",
	"geller-pa.googleapis.com",
	"chromegemini-pa.googleapis.com",
	"proactivebackend-pa.googleapis.com",
	"clientservices.googleapis.com",
}

// IsGoogleAIHost returns true if host belongs to Google browser/PWA AI regional domains
// (Gemini, Chrome built-in Gemini/Variations, AI Studio, Flow, Labs, NotebookLM, Jules, Opal, Stitch, and Gemini APIs).
func IsGoogleAIHost(host string) bool {
	if isExcludedYouTubeHost(host) {
		return false
	}
	return matchesDomainList(host, googleAIDomains)
}

var googleAuthDomains = []string{
	"ogs.google.com",
	"accounts.youtube.com",
	"consent.youtube.com",
	"clients1.google.com",
	"clients2.google.com",
	"clients3.google.com",
	"clients4.google.com",
	"clients5.google.com",
	"clients6.google.com",
	"signaler-pa.clients6.google.com",
	"apis.google.com",
	"myaccount.google.com",
	"oauthaccountmanager.googleapis.com",
	"recaptcha.net",
}

// IsGoogleAuthHost returns true for Google identity, sign-in, CAPTCHA, and client sync
// endpoints that must share non-RU/non-HK AI egress to avoid account session mismatches.
func IsGoogleAuthHost(host string) bool {
	return matchesDomainList(host, googleAuthDomains)
}

// IsAIRegionRestrictedHost returns true if host belongs to Google Antigravity/CloudCode,
// Google Auth/session endpoints, regional Google AI services, or unified Google Search/Workspace
// companion hosts so all Google/AI traffic follows ONE unified strict Antigravity/Google egress policy.
func IsAIRegionRestrictedHost(host string) bool {
	if isExcludedYouTubeHost(host) || IsConnectivityCheckDomain(host) || IsAndroidInfraGoogleHost(host) {
		return false
	}
	return IsAntigravityHost(host) || IsGoogleAIHost(host) || IsGoogleAuthHost(host) || IsGoogleSearchOrWorkspaceHost(host)
}

// IsAntigravityApp returns true if appName matches Antigravity IDE, its language_server binary, or ag_dns.
func IsAntigravityApp(appName string) bool {
	lower := strings.ToLower(strings.TrimSpace(appName))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "antigravity") || strings.Contains(lower, "language_server") || strings.Contains(lower, "ag_dns")
}

// IsAntigravityAppOrPath returns true when either appName or its full executable path
// (e.g. remoting_network.exe or node.exe spawned from the Antigravity directory) identifies Antigravity.
func IsAntigravityAppOrPath(appName, appPath string) bool {
	return IsAntigravityApp(appName) || IsAntigravityApp(appPath)
}

var telegramDomains = []string{
	"t.me",
	"telegram.org",
	"telegram.me",
	"telegra.ph",
	"telesco.pe",
	"tdesktop.com",
	"cdn-telegram.org",
	"web.telegram.org",
	"pluto.web.telegram.org",
	"venus.web.telegram.org",
	"aurora.web.telegram.org",
	"vesta.web.telegram.org",
	"flora.web.telegram.org",
	"tg.dev",
	"fragment.com",
}

var telegramCIDRStrings = []string{
	"149.154.160.0/20",
	"91.108.4.0/22",
	"91.108.8.0/22",
	"91.108.12.0/22",
	"91.108.16.0/22",
	"91.108.20.0/22",
	"91.108.56.0/22",
	"91.105.192.0/23",
	"185.76.151.0/24",
	"95.161.64.0/20",
	"2001:b28:f23d::/48",
	"2001:b28:f23f::/48",
	"2001:67c:4e8::/48",
}

var telegramCIDRs = parseCIDRList(telegramCIDRStrings)

func parseCIDRList(cidrs []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		if _, ipNet, err := net.ParseCIDR(raw); err == nil && ipNet != nil {
			out = append(out, ipNet)
		}
	}
	return out
}

func matchesAppKeywords(appName string, keywords []string) bool {
	lower := strings.ToLower(strings.TrimSpace(appName))
	if lower == "" {
		return false
	}
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// IsTelegramDomain returns true for Telegram web, media, and link domains.
func IsTelegramDomain(host string) bool {
	return matchesDomainList(host, telegramDomains)
}

// IsTelegramIP returns true when host parses to an IP inside official Telegram DC CIDRs.
func IsTelegramIP(host string) bool {
	ip := net.ParseIP(cleanHost(host))
	if ip == nil {
		return false
	}
	for _, ipNet := range telegramCIDRs {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

var telegramAppKeywords = []string{
	"telegram", "ayugram", "kotatogram", "unigram", "64gram", "telegreat",
}

// IsTelegramApp returns true when appName identifies Telegram Desktop or official/alt clients.
func IsTelegramApp(appName string) bool {
	return matchesAppKeywords(appName, telegramAppKeywords)
}

// IsTelegramTarget returns true if target matches Telegram domains, DC IPs, or Telegram desktop clients.
func IsTelegramTarget(host, appName string) bool {
	return IsTelegramDomain(host) || IsTelegramIP(host) || IsTelegramApp(appName)
}

var strictOverseasAppKeywords = []string{
	"language_server", "antigravity", "claude", "anthropic", "gemini", "chatgpt", "openai", "codex",
	"cursor", "windsurf", "trae", "zed", "kiro", "perplexity", "poe",
	"signal", "viber", "proton", "linkedin", "adobe", "creative cloud",
	"autodesk", "fusion360", "figma", "miro", "canva", "notion", "slack",
	"atlassian", "jira", "confluence", "loom", "grammarly", "deepl",
}

// IsStrictOverseasApp returns true for AI IDEs/clients and RU-blocked or geo-sanctioned desktop apps
// that require an overseas egress IP rather than direct/SmartDNS connections.
func IsStrictOverseasApp(appName string) bool {
	return matchesAppKeywords(appName, strictOverseasAppKeywords)
}

var smartDNSPriorityDomains = []string{
	// Blocked / geo-restricted games and launchers (fast direct clean IP + Desync -> auto Overseas fallback)
	"roblox.com", "rbxcdn.com", "robloxlabs.com",
	"supercell.com", "supercellid.com", "brawlstars.com", "clashroyale.com", "clashofclans.com",
	"riotgames.com", "playvalorant.com", "leagueoflegends.com", "rgpub.io", "pvp.net",
	"epicgames.com", "unrealengine.com", "fortnite.com", "easy.ac", "eac-cdn.com",
	"battle.net", "blizzard.com", "blz-contentstack.com",
	"ea.com", "origin.com", "ubisoft.com", "ubi.com",
	"rockstargames.com", "rsg.sc", "wargaming.net", "worldoftanks.eu", "worldofwarships.eu",
	"gog.com", "gogalaxy.com", "vrchat.com", "bluestacks.com", "now.gg",
	"chess.com", "nexusmods.com", "curseforge.com", "modrinth.com", "itch.io",
	// Streaming, music, social & CDNs eligible for DNS-first unblocking
	"spotify.com", "scdn.co", "spotifycdn.com", "tidal.com",
	"soundcloud.com", "sndcdn.com", "deezer.com",
	"netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net",
	"crunchyroll.com", "twitch.tv", "ttvnw.net", "jtvnw.net", "kick.com",
	"vimeo.com", "vimeocdn.com", "tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly",
	"pinterest.com", "pinimg.com", "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com",
	"imgur.com", "patreon.com", "medium.com", "substack.com", "quora.com",
	"whatsapp.com", "whatsapp.net", "wa.me", "speedtest.net", "ooklaserver.net",
	// Blocked / throttled developer registries & platforms eligible for DNS-first routing
	"docker.com", "docker.io", "hub.docker.com", "registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com",
	"jetbrains.com", "plugins.jetbrains.com", "download.jetbrains.com", "account.jetbrains.com",
	"github.com", "githubusercontent.com", "raw.githubusercontent.com", "gist.github.com", "gitlab.com",
	"vercel.com", "vercel.app", "supabase.com", "supabase.co",
	"npmjs.org", "registry.npmjs.org", "jsdelivr.net",
	"pkg.go.dev", "proxy.golang.org", "sum.golang.org", "pypi.org", "crates.io", "dash.cloudflare.com",
}

var smartDNSPriorityAppKeywords = []string{
	"roblox", "brawlstars", "supercell", "clashroyale", "clashofclans",
	"riotclient", "valorant", "leagueclient", "epicgames", "fortnite",
	"easyanticheat", "battle.net", "battlenet", "eadesktop", "ubisoft",
	"rockstar", "galaxyclient", "vrchat", "bluestacks", "hd-player",
	"spotify", "tidal", "whatsapp", "docker", "jetbrains", "idea64",
	"pycharm64", "goland64", "webstorm64", "rider64", "clion64", "datagrip64",
	"curseforge", "modrinth",
}

// IsSmartDNSPriorityDomain returns true for domains configured for DNS-first (SmartDNS) unblocking
// with automatic Desync/Overseas fallback on reset or block.
func IsSmartDNSPriorityDomain(host string) bool {
	if IsLocalOrLAN(host) || IsRussianDomain(host) {
		return false
	}
	return matchesDomainList(host, smartDNSPriorityDomains)
}

// IsSmartDNSPriorityApp returns true for desktop apps whose traffic prefers SmartDNS-first routing
// with automatic fallback to Overseas proxies if direct clean resolution fails.
func IsSmartDNSPriorityApp(appName string) bool {
	return matchesAppKeywords(appName, smartDNSPriorityAppKeywords)
}

// IsSmartDNSPriorityTarget combines domain and process matching for DNS-first routing,
// excluding Telegram, AI/sanctioned targets, and local/RU destinations.
func IsSmartDNSPriorityTarget(host, appName string) bool {
	if IsLocalOrLAN(host) || IsRussianDomain(host) || IsConnectivityCheckDomain(host) || IsDirectGameDomain(host) || IsZennoControlPlaneDomain(host) {
		return false
	}
	if IsBuiltInDirectApp(appName, "") {
		return false
	}
	if IsTelegramTarget(host, appName) || IsAIRegionRestrictedHost(host) || IsAIDomain(host) || IsStrictOverseasApp(appName) {
		return false
	}
	return IsSmartDNSPriorityDomain(host) || IsSmartDNSPriorityApp(appName)
}

var discordDomains = []string{
	"discord.com",
	"discord.gg",
	"discordapp.com",
	"discordapp.net",
	"discord.media",
	"discordcdn.com",
	"discordstatus.com",
}

// IsDiscordDomain returns true for Discord web, API, CDN, gateway, and voice/media domains.
func IsDiscordDomain(host string) bool {
	return matchesDomainList(host, discordDomains)
}

var ipCheckerDomains = []string{
	"api.ipify.org",
	"ipify.org",
	"ip-api.com",
	"ifconfig.me",
	"icanhazip.com",
	"2ip.io",
	"ipleak.net",
	"browserleaks.com",
	"whoer.net",
	"ipinfo.io",
	"checkip.amazonaws.com",
	"ident.me",
	"myip.com",
	"whatismyipaddress.com",
	"ipwho.is",
	"ipapi.co",
}

// IsIPChecker returns true for public egress IP and GeoIP diagnostic domains.
func IsIPChecker(host string) bool {
	return matchesDomainList(host, ipCheckerDomains)
}

var overseasTargetDomains = []string{
	"google.com", "gstatic.com", "googleusercontent.com", "clients6.google.com", "withgoogle.com", "g.co", "goo.gl",
	"www.google.com", "www.gstatic.com", "gemini.gstatic.com", "ssl.gstatic.com", "fonts.gstatic.com", "fonts.googleapis.com",
	"encrypted-tbn0.gstatic.com", "encrypted-tbn1.gstatic.com", "encrypted-tbn2.gstatic.com", "encrypted-tbn3.gstatic.com",
	"translate.google.com", "csp.withgoogle.com", "waa-pa.googleapis.com", "play.google.com", "lh3.googleusercontent.com",
	"ogs.google.com", "waa-pa.clients6.google.com", "signaler-pa.clients6.google.com", "oauthaccountmanager.googleapis.com",
	"accounts.youtube.com", "apis.google.com", "myaccount.google.com", "makersuite.google.com",
	"cdn.oaistatic.com", "persistent.oaistatic.com", "auth.openai.com",
	"assets-proxy.anthropic.com", "assets.claude.ai",
	"statsigapi.net", "featureassets.org", "assetsconfigcdn.org", "prodregistryv2.org",
	"intercomcdn.com", "js.intercomcdn.com", "api-iam.intercom.io",
	"challenges.cloudflare.com", "turnstile.cloudflare.com", "cloudflare-ech.com", "browser-intake-datadoghq.com",
	"qwen.ai", "chat.qwen.ai", "passport.qwen.ai", "api.qwen.ai", "cdn.qwen.ai", "qwenlm.ai", "chat.qwenlm.ai",
	"aliyun.com", "aliyuncs.com", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "tongyi.aliyun.com", "qianwen.aliyun.com", "qwen.alibaba.com",
	"umeng.com", "alogus.umeng.com", "alogsus.umeng.com",
	"alicdn.com", "g.alicdn.com", "assets.alicdn.com", "at.alicdn.com", "o.alicdn.com", "img.alicdn.com",
	"deepseek.com", "chat.deepseek.com", "fe-static.deepseek.com", "cdn.deepseek.com", "static.deepseek.com", "api.deepseek.com",
	"higgsfield.ai", "assets.higgsfield.ai", "l10n.higgsfield.ai", "cdn.higgsfield.ai", "api.higgsfield.ai",
	"clerk.higgsfield.ai", "accounts.higgsfield.ai", "clerk.accounts.dev", "cdn-prod.securiti.ai", "magi.com", "sand.ai",
	"instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "threads.net",
	"x.com", "twitter.com", "twimg.com", "t.co",
	"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
	"spotify.com", "scdn.co", "spotifycdn.com",
	"linkedin.com", "licdn.com",
	"netflix.com", "nflxvideo.net", "nflximg.net",
	"patreon.com", "medium.com", "notion.so", "canva.com", "figma.com",
	"soundcloud.com", "sndcdn.com", "twitch.tv", "ttvnw.net",
	"rutracker.org", "kinozal.tv", "hdrezka-home.tv", "nnmclub.to",
	"flibusta.is", "lostfilm.tv", "4pda.to", "archive.org",
	"raw.githubusercontent.com", "gist.github.com", "github.com", "githubusercontent.com",
	"sentry.io", "intercom.io",
	"vercel.com", "vercel.app", "workers.dev", "pages.dev", "supabase.com", "mobbin.com",
	"freepik.com", "npmjs.org", "registry.npmjs.org", "jsdelivr.net",
	"proton.me", "protonvpn.com", "runpod.io",
	"signal.org", "viber.com", "deepl.com", "loom.com", "grammarly.com",
	"atlassian.com", "jira.com", "trello.com", "adobe.com", "autodesk.com", "linear.app", "miro.com", "slack.com",
	"roblox.com", "rbxcdn.com", "supercell.com", "brawlstars.com", "riotgames.com", "playvalorant.com",
	"epicgames.com", "battle.net", "blizzard.com", "ea.com", "ubisoft.com", "rockstargames.com",
	"wargaming.net", "gog.com", "vrchat.com", "bluestacks.com",
	"docker.com", "docker.io", "jetbrains.com", "gitlab.com", "pkg.go.dev", "pypi.org", "crates.io",
	"reddit.com", "tiktok.com", "pinterest.com", "crunchyroll.com", "kick.com", "whatsapp.com", "whatsapp.net", "tidal.com",
}

var googleCIDRStrings = []string{
	"142.250.0.0/15",
	"172.217.0.0/16",
	"172.253.0.0/16",
	"173.194.0.0/16",
	"192.178.0.0/15",
	"216.58.192.0/19",
	"216.239.32.0/19",
	"74.125.0.0/16",
	"64.233.160.0/19",
	"66.102.0.0/20",
	"66.249.64.0/19",
	"72.14.192.0/18",
	"108.177.0.0/17",
	"209.85.128.0/17",
}

var googleCIDRs = parseCIDRList(googleCIDRStrings)

// IsGoogleIP returns true when host parses to an IPv4 address inside Google LLC AS15169 CIDRs.
func IsGoogleIP(host string) bool {
	ip := net.ParseIP(cleanHost(host))
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	for _, ipNet := range googleCIDRs {
		if ipNet.Contains(ip4) {
			return true
		}
	}
	return false
}

// IsOverseasTarget returns true if host requires overseas tunnel routing (AI, Google Auth, geo-restricted services, IP checkers).
func IsOverseasTarget(host string) bool {
	if IsLocalOrLAN(host) || IsRussianDomain(host) || IsConnectivityCheckDomain(host) || IsDirectGameDomain(host) || IsZennoControlPlaneDomain(host) {
		return false
	}
	if isExcludedYouTubeHost(host) {
		return false
	}
	if IsAIDomain(host) || IsGoogleAuthHost(host) || IsIPChecker(host) {
		return true
	}
	return matchesDomainList(host, overseasTargetDomains)
}
