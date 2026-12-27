package dns

// googleOAuthSessionDomains lists all Google OAuth, login, consent, CAPTCHA, and identity
// companion hosts touched between the user's browser and Antigravity IDE during sign-in.
// All of these hosts must stay pinned to the same Antigravity egress IP to prevent session
// and token exchange IP mismatches.
var googleOAuthSessionDomains = []string{
	"accounts.google.com",
	"accounts.youtube.com",
	"oauth2.googleapis.com",
	"oauthaccountmanager.googleapis.com",
	"consent.google.com",
	"consent.youtube.com",
	"myaccount.google.com",
	"ogs.google.com",
	"apis.google.com",
	"clients1.google.com",
	"clients2.google.com",
	"clients3.google.com",
	"clients4.google.com",
	"clients5.google.com",
	"clients6.google.com",
	"signaler-pa.clients6.google.com",
	"recaptcha.net",
	"www.gstatic.com",
	"ssl.gstatic.com",
	"fonts.gstatic.com",
	"waa-pa.googleapis.com",
	"csp.withgoogle.com",
}

// IsGoogleOAuthSessionHost reports whether host participates in browser-to-IDE Google
// OAuth login, consent, CAPTCHA, or token exchange and must share one egress IP.
func IsGoogleOAuthSessionHost(host string) bool {
	return matchesDomainList(host, googleOAuthSessionDomains)
}

// IsAntigravityUnifiedAuthOrAPIHost reports whether host belongs either to Antigravity
// CloudCode endpoints or to the unified Google OAuth browser sign-in flow.
func IsAntigravityUnifiedAuthOrAPIHost(host string) bool {
	if isExcludedYouTubeHost(host) {
		return false
	}
	return IsAntigravityHost(host) || IsGoogleOAuthSessionHost(host)
}
