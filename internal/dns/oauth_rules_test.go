package dns

import "testing"

func TestGoogleOAuthSessionAndUnifiedAuthHosts(t *testing.T) {
	mustMatch := []string{
		"accounts.google.com",
		"accounts.youtube.com",
		"oauth2.googleapis.com",
		"oauthaccountmanager.googleapis.com",
		"consent.google.com",
		"consent.youtube.com",
		"myaccount.google.com",
		"ogs.google.com",
		"apis.google.com",
		"clients6.google.com",
		"signaler-pa.clients6.google.com",
		"recaptcha.net",
		"www.gstatic.com",
		"ssl.gstatic.com",
		"waa-pa.googleapis.com",
		"csp.withgoogle.com",
	}
	for _, host := range mustMatch {
		if !IsGoogleOAuthSessionHost(host) {
			t.Fatalf("expected IsGoogleOAuthSessionHost(%q) == true", host)
		}
		if !IsAntigravityUnifiedAuthOrAPIHost(host) {
			t.Fatalf("expected IsAntigravityUnifiedAuthOrAPIHost(%q) == true", host)
		}
		if !IsAIRegionRestrictedHost(host) {
			t.Fatalf("expected IsAIRegionRestrictedHost(%q) == true", host)
		}
	}

	if !IsAntigravityUnifiedAuthOrAPIHost("daily-cloudcode-pa.googleapis.com") {
		t.Fatal("expected daily-cloudcode-pa.googleapis.com in unified Antigravity host check")
	}
	if IsGoogleOAuthSessionHost("www.google.com") {
		t.Fatal("did not expect www.google.com search homepage in Google OAuth session set")
	}
	if IsGoogleOAuthSessionHost("rr2---sn-aj5go5-53.googlevideo.com") {
		t.Fatal("did not expect googlevideo CDN in OAuth session set")
	}
	if IsAntigravityUnifiedAuthOrAPIHost("i.ytimg.com") || IsAntigravityUnifiedAuthOrAPIHost("rr1.c.youtube.com") {
		t.Fatal("expected YouTube media hosts excluded from unified Antigravity OAuth/API")
	}
}
