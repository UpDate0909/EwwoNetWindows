package dns

import (
	"strings"
	"testing"
)

func TestIsAntigravityApp_IncludesAGDNS(t *testing.T) {
	positives := []string{
		"antigravity",
		"Antigravity.exe",
		"language_server",
		"language_server_windows_x64.exe",
		"ag_dns",
		"ag_dns.exe",
		"AG_DNS.EXE",
		`C:\ProgramData\AGUnlocker\ag_dns.exe`,
	}
	for _, app := range positives {
		if !IsAntigravityApp(app) {
			t.Fatalf("expected IsAntigravityApp(%q) == true", app)
		}
	}

	negatives := []string{
		"",
		"   ",
		"chrome.exe",
		"ewwonet_core.exe",
		"nekobox.exe",
		"dns.exe",
	}
	for _, app := range negatives {
		if IsAntigravityApp(app) {
			t.Fatalf("expected IsAntigravityApp(%q) == false", app)
		}
	}
	if !IsAntigravityHost("antigravity.googleapis.com") || !IsAIDomain("antigravity.googleapis.com") {
		t.Fatal("expected antigravity.googleapis.com to match both IsAntigravityHost and IsAIDomain")
	}
	if !IsAntigravityAppOrPath("remoting_network.exe", `C:\Users\user\AppData\Local\Programs\Antigravity\resources\app\remoting_network.exe`) {
		t.Fatal("expected IsAntigravityAppOrPath to identify remoting_network.exe running from Antigravity directory")
	}
	if IsAntigravityAppOrPath("remoting_network.exe", `C:\Program Files\OtherApp\remoting_network.exe`) {
		t.Fatal("did not expect unrelated remoting_network.exe path to match IsAntigravityAppOrPath")
	}
}

func TestWorkersPagesOverseasAndGoogleIPCIDRs(t *testing.T) {
	for _, cfHost := range []string{
		"workers.dev",
		"ewwonet.ewwo.workers.dev",
		"pages.dev",
		"app-preview.pages.dev:443",
	} {
		if !IsOverseasTarget(cfHost) {
			t.Fatalf("expected IsOverseasTarget(%q) == true", cfHost)
		}
		if IsAIDomain(cfHost) {
			t.Fatalf("expected IsAIDomain(%q) == false", cfHost)
		}
		if IsSmartDNSPriorityTarget(cfHost, "chrome.exe") {
			t.Fatalf("expected IsSmartDNSPriorityTarget(%q) == false", cfHost)
		}
	}
	for _, nonCF := range []string{"notworkers.dev", "notpages.dev", "example.com"} {
		if IsOverseasTarget(nonCF) {
			t.Fatalf("expected IsOverseasTarget(%q) == false", nonCF)
		}
	}

	for _, agGoogleHost := range []string{
		"generativelanguage.googleapis.com",
		"aiplatform.googleapis.com",
		"cloudresourcemanager.googleapis.com",
		"storage.googleapis.com",
		"edgedl.me.gvt1.com",
		"apis.google.com",
		"myaccount.google.com",
		"oauthaccountmanager.googleapis.com",
		"waa-pa.googleapis.com",
		"fonts.googleapis.com",
		"play.googleapis.com",
		"signaler-pa.clients6.google.com",
		"makersuite.google.com",
	} {
		if !IsAIRegionRestrictedHost(agGoogleHost) || !IsAIDomain(agGoogleHost) || !IsOverseasTarget(agGoogleHost) {
			t.Fatalf("expected %q to match AI/Restricted/Overseas (restricted=%v ai=%v overseas=%v)",
				agGoogleHost, IsAIRegionRestrictedHost(agGoogleHost), IsAIDomain(agGoogleHost), IsOverseasTarget(agGoogleHost))
		}
	}

	googleIPs := []string{
		"142.250.74.14",
		"142.251.1.100:443",
		"172.217.114.4",
		"173.194.151.65:443",
		"216.58.200.1",
		"216.239.38.120",
		"74.125.168.199",
		"64.233.165.100",
		"108.177.14.100",
		"209.85.200.100",
	}
	for _, gip := range googleIPs {
		if !IsGoogleIP(gip) {
			t.Fatalf("expected IsGoogleIP(%q) == true", gip)
		}
		if IsOverseasTarget(gip) {
			t.Fatalf("raw Google IP %q MUST NOT match IsOverseasTarget (would break YouTube Desync)", gip)
		}
	}

	nonGoogle := []string{
		"",
		"8.8.8.8",
		"1.1.1.1",
		"192.168.1.1",
		"127.0.0.1",
		"142.249.255.254",
		"142.252.0.1",
		"2001:4860:4860::8888",
		"google.com",
	}
	for _, host := range nonGoogle {
		if IsGoogleIP(host) {
			t.Fatalf("expected IsGoogleIP(%q) == false", host)
		}
	}
}

func TestAIClientAppsAndDomains_ClaudeChatGPTCodex(t *testing.T) {
	for _, host := range []string{
		"claude.ai",
		"api.anthropic.com",
		"console.anthropic.com",
		"claude.usercontent.com",
		"chatgpt.com",
		"api.openai.com",
		"auth.openai.com",
		"codex.openai.com",
		"sora.com",
	} {
		if !IsAIDomain(host) || !IsOverseasTarget(host) {
			t.Fatalf("expected AI domain %q to match IsAIDomain & IsOverseasTarget", host)
		}
		if IsSmartDNSPriorityTarget(host, "chrome.exe") {
			t.Fatalf("AI domain %q must never classify as SmartDNS priority", host)
		}
	}

	for _, app := range []string{"Claude.exe", "ChatGPT.exe", "codex.exe", "Anthropic.exe", "Antigravity.exe"} {
		if !IsStrictOverseasApp(app) {
			t.Fatalf("expected IsStrictOverseasApp(%q) == true", app)
		}
		if IsSmartDNSPriorityTarget("example.com", app) {
			t.Fatalf("strict AI app %q must never classify as SmartDNS priority", app)
		}
	}
}

func TestChromeGeminiAndGoogleVariationsHosts(t *testing.T) {
	chromeGeminiHosts := []string{
		"optimizationguide-pa.googleapis.com",
		"geller-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"clientservices.googleapis.com",
	}

	for _, host := range chromeGeminiHosts {
		for _, variant := range []string{host, strings.ToUpper(host) + ":443", "sub." + host + "."} {
			if !IsGoogleAIHost(variant) {
				t.Fatalf("expected IsGoogleAIHost(%q) == true", variant)
			}
			if !IsAIRegionRestrictedHost(variant) {
				t.Fatalf("expected IsAIRegionRestrictedHost(%q) == true", variant)
			}
			if !IsAIDomain(variant) {
				t.Fatalf("expected IsAIDomain(%q) == true", variant)
			}
			if !IsOverseasTarget(variant) {
				t.Fatalf("expected IsOverseasTarget(%q) == true", variant)
			}
			if IsSmartDNSPriorityTarget(variant, "chrome.exe") {
				t.Fatalf("expected IsSmartDNSPriorityTarget(%q) == false", variant)
			}
			if IsConnectivityCheckDomain(variant) {
				t.Fatalf("expected IsConnectivityCheckDomain(%q) == false", variant)
			}
			if IsYouTubeDomain(variant) || IsYouTubeMediaOrBeaconDomain(variant) {
				t.Fatalf("expected YouTube predicates false for %q", variant)
			}
		}
	}

	// Ensure connectivity check and YouTube media/beacon exclusions remain intact.
	for _, excluded := range []string{
		"connectivitycheck.gstatic.com",
		"youtube.com",
		"www.youtube.com",
		"googlevideo.com",
		"yt3.googleusercontent.com",
		"youtubei.googleapis.com",
		"jnn-pa.googleapis.com",
		"redirector.gvt1.com",
		"beacons.gcp.gvt2.com",
		"beacons2.gvt2.com",
	} {
		if IsGoogleAIHost(excluded) || IsAIRegionRestrictedHost(excluded) || IsAIDomain(excluded) {
			t.Fatalf("expected excluded host %q to stay false for GoogleAI/AIRestricted/AI", excluded)
		}
	}

	for _, extraAGHost := range []string{
		"autopush-cloudcode-pa.googleapis.com",
		"staging-cloudcode-pa.googleapis.com",
		"codeassist.google.com",
		"antigravity.dev",
	} {
		if !IsAntigravityHost(extraAGHost) || !IsAIRegionRestrictedHost(extraAGHost) || !IsAIDomain(extraAGHost) {
			t.Fatalf("expected %q to match Antigravity/AIRestricted/AI", extraAGHost)
		}
	}
	for _, extraGIP := range []string{"172.253.118.10", "192.178.10.5", "66.102.1.100", "66.249.64.5", "72.14.192.10"} {
		if !IsGoogleIP(extraGIP) {
			t.Fatalf("expected IsGoogleIP(%q) == true", extraGIP)
		}
	}
}

func TestZennoControlPlaneDomainsAndApps(t *testing.T) {
	zennoHosts := []string{
		"zennolab.com",
		"www.zennolab.com:443",
		"limitservice.zp.zenno.services",
		"sessions.zp.zenno.services:443",
		"deployment.zp.zenno.services",
		"auth.zp.zenno.services",
		"ZENNO.CLUB.",
		"forum.zenno.club",
	}
	for _, h := range zennoHosts {
		if !IsZennoControlPlaneDomain(h) {
			t.Fatalf("expected IsZennoControlPlaneDomain(%q) == true", h)
		}
		if IsOverseasTarget(h) {
			t.Fatalf("expected IsOverseasTarget(%q) == false", h)
		}
		if IsSmartDNSPriorityTarget(h, "chrome.exe") {
			t.Fatalf("expected IsSmartDNSPriorityTarget(%q) == false", h)
		}
	}

	if !IsZennoServiceDomain("limitservice.zp.zenno.services") || !IsZennoServiceDomain("sessions.zp.zenno.services:443") {
		t.Fatal("expected IsZennoServiceDomain == true for *.zenno.services")
	}
	if IsZennoServiceDomain("zennolab.com") || IsZennoServiceDomain("zenno.club") {
		t.Fatal("expected IsZennoServiceDomain == false for zennolab.com / zenno.club")
	}

	for _, nonZenno := range []string{"notzennolab.com", "daily-cloudcode-pa.googleapis.com", "accounts.google.com", "gemini.google.com", "chatgpt.com"} {
		if IsZennoControlPlaneDomain(nonZenno) {
			t.Fatalf("expected IsZennoControlPlaneDomain(%q) == false", nonZenno)
		}
	}
	for _, aiHost := range []string{"daily-cloudcode-pa.googleapis.com", "accounts.google.com", "gemini.google.com", "chatgpt.com"} {
		if !IsOverseasTarget(aiHost) {
			t.Fatalf("expected IsOverseasTarget(%q) == true", aiHost)
		}
	}

	for _, tc := range []struct {
		app  string
		path string
		want bool
	}{
		{"ZennoLab.Platform.ZennoBrowser.Apps.exe", "", true},
		{"ZennoLab.Platform.Supervisor.exe", "", true},
		{"DeployAgent.exe", "", true},
		{"ZennoPoster.exe", "", true},
		{"helper.exe", `C:\Program Files\ZennoLab\DeployAgent\helper.exe`, true},
		{"zbe1.exe", "", false},
		{"zbe1.exe", `C:\Program Files\ZennoLab\ZennoBrowser\zbe1.exe`, false},
		{"chrome.exe", "", false},
		{"msedge.exe", "", false},
		{"Antigravity.exe", "", false},
	} {
		if got := IsZennoControlPlaneApp(tc.app, tc.path); got != tc.want {
			t.Fatalf("IsZennoControlPlaneApp(%q, %q) = %v, want %v", tc.app, tc.path, got, tc.want)
		}
		if IsBuiltInDirectApp(tc.app, tc.path) {
			t.Fatalf("Zenno/browser app %q must NOT be in IsBuiltInDirectApp", tc.app)
		}
	}
}

func TestAndroidInfraHostsExcludedFromStrictAIRegionRestrictions(t *testing.T) {
	if !IsConnectivityCheckDomain("connectivitycheck.android.com") {
		t.Fatal("expected connectivitycheck.android.com to match IsConnectivityCheckDomain")
	}
	for _, ruTV := range []string{
		"24h.tv",
		"cdn.media.24h.tv",
		"mskix.24h.tv",
		"okko.tv",
		"smotreshka.tv",
		"peers.tv",
		"limehd.tv",
		"premier.one",
		"more.tv",
	} {
		if !IsRussianDomain(ruTV) {
			t.Fatalf("expected Russian TV/OTT host %q to match IsRussianDomain", ruTV)
		}
	}
	for _, h := range []string{
		"mtalk.google.com",
		"alt2-mtalk.google.com:5228",
		"stun.l.google.com:19302",
		"stun1.l.google.com:19302",
		"dl.google.com",
		"android.clients.google.com",
	} {
		if !IsAndroidInfraGoogleHost(h) {
			t.Fatalf("expected IsAndroidInfraGoogleHost(%q) == true", h)
		}
		if IsAIRegionRestrictedHost(h) || IsAIDomain(h) {
			t.Fatalf("expected Android infra host %q excluded from AIRegionRestricted/AIDomain", h)
		}
	}
	if IsAndroidInfraGoogleHost("gemini.google.com") || IsAndroidInfraGoogleHost("accounts.google.com") {
		t.Fatal("AI/Auth hosts must NOT match IsAndroidInfraGoogleHost")
	}
}

func TestAndroidGoogleOAuthCompanionAndQwenAndCloudflareECHRules(t *testing.T) {
	for _, h := range []string{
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
	} {
		if !IsAndroidGoogleOAuthCompanionHost(h) {
			t.Fatalf("expected IsAndroidGoogleOAuthCompanionHost(%q) == true", h)
		}
	}
	if IsAndroidInfraGoogleHost("play.googleapis.com") || IsAndroidInfraGoogleHost("clientservices.googleapis.com") {
		t.Fatal("IsAndroidInfraGoogleHost must remain unmodified for non-infra OAuth/Play hosts")
	}
	if IsAndroidGoogleOAuthCompanionHost("www.youtube.com") || IsAndroidGoogleOAuthCompanionHost("example.com") {
		t.Fatal("unrelated hosts must not match IsAndroidGoogleOAuthCompanionHost")
	}

	if !IsOverseasTarget("cloudflare-ech.com") {
		t.Fatal("expected IsOverseasTarget(\"cloudflare-ech.com\") == true")
	}

	for _, h := range []string{
		"passport.qwen.ai",
		"api.qwen.ai",
		"cdn.qwen.ai",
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
		"sub.alicdn.com",
	} {
		if !IsAIDomain(h) {
			t.Fatalf("expected IsAIDomain(%q) == true", h)
		}
		if !IsOverseasTarget(h) {
			t.Fatalf("expected IsOverseasTarget(%q) == true", h)
		}
	}
}
