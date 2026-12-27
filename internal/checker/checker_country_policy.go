package checker

import (
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"net"
	"strings"
	"unicode/utf8"
)

// DefaultGeoIPURLs are the endpoints queried through verified proxies to resolve real exit IP & country.
// Real non-Cloudflare direct GeoIP endpoints go first (including ipinfo.io with Org/ASN) before Cloudflare trace.
var DefaultGeoIPURLs = []string{
	"http://ip-api.com/json/?fields=query,countryCode,org,as,isp",
	"https://api.country.is/",
	"https://ipinfo.io/json",
	"https://cloudflare.com/cdn-cgi/trace",
	"http://cloudflare.com/cdn-cgi/trace",
}

// GetCountryName returns the Russian display name for an ISO-3166-1 alpha-2 country code.
func GetCountryName(code string) string {
	return harvester.CountryNameRU(code)
}

// CountryCodeToFlag converts a 2-letter ISO country code into its Unicode flag emoji.
func CountryCodeToFlag(code string) string {
	norm := strings.ToUpper(strings.TrimSpace(code))
	if norm == "UK" {
		norm = "GB"
	}
	if len(norm) != 2 || norm[0] < 'A' || norm[0] > 'Z' || norm[1] < 'A' || norm[1] > 'Z' {
		return "🌐"
	}
	r1 := rune(0x1F1E6) + rune(norm[0]-'A')
	r2 := rune(0x1F1E6) + rune(norm[1]-'A')
	return string([]rune{r1, r2})
}

func isASCIIUpperLetter(b byte) bool {
	return b >= 'A' && b <= 'Z'
}

func isASCIIAlnumUpper(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func hasWordToken(s, token string, strictAlnum bool) bool {
	if s == "" || token == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(s[start:], token)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := true
		if abs > 0 {
			prev := s[abs-1]
			if strictAlnum {
				leftOK = !isASCIIAlnumUpper(prev)
			} else {
				leftOK = !isASCIIUpperLetter(prev)
			}
		}
		rightOK := true
		end := abs + len(token)
		if end < len(s) {
			next := s[end]
			if strictAlnum {
				rightOK = !isASCIIAlnumUpper(next)
			} else {
				rightOK = !isASCIIUpperLetter(next)
			}
		}
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

var inferKeywordTokens = []struct {
	token string
	code  string
}{
	{"GERMANY", "DE"}, {"DEUTSCHLAND", "DE"}, {"FRANKFURT", "DE"}, {"BERLIN", "DE"}, {"NUREMBERG", "DE"},
	{"NETHERLANDS", "NL"}, {"HOLLAND", "NL"}, {"AMSTERDAM", "NL"},
	{"FRANCE", "FR"}, {"PARIS", "FR"},
	{"SWEDEN", "SE"}, {"STOCKHOLM", "SE"},
	{"UNITED STATES", "US"}, {"USA", "US"}, {"ASHBURN", "US"}, {"NEW YORK", "US"}, {"LOS ANGELES", "US"},
	{"UNITED KINGDOM", "GB"}, {"LONDON", "GB"}, {"ENGLAND", "GB"},
	{"AUSTRIA", "AT"}, {"VIENNA", "AT"},
	{"POLAND", "PL"}, {"WARSAW", "PL"},
	{"JAPAN", "JP"}, {"TOKYO", "JP"},
	{"FINLAND", "FI"}, {"HELSINKI", "FI"},
	{"SWITZERLAND", "CH"}, {"ZURICH", "CH"},
	{"CANADA", "CA"}, {"TORONTO", "CA"},
	{"SINGAPORE", "SG"},
	{"TURKEY", "TR"}, {"ISTANBUL", "TR"},
	{"SLOVENIA", "SI"}, {"IRELAND", "IE"}, {"ITALY", "IT"}, {"SPAIN", "ES"}, {"BRAZIL", "BR"},
	{"RUSSIA", "RU"}, {"MOSCOW", "RU"}, {"BELARUS", "BY"}, {"CHINA", "CN"}, {"IRAN", "IR"},
}

var inferTLDSuffixes = []struct {
	suf  string
	code string
}{
	{".de", "DE"}, {".nl", "NL"}, {".fr", "FR"}, {".se", "SE"}, {".us", "US"},
	{".uk", "GB"}, {".at", "AT"}, {".pl", "PL"}, {".jp", "JP"}, {".fi", "FI"},
	{".ch", "CH"}, {".ca", "CA"}, {".sg", "SG"}, {".it", "IT"}, {".es", "ES"},
	{".br", "BR"}, {".si", "SI"}, {".ie", "IE"}, {".tr", "TR"},
	{".ru", "RU"}, {".by", "BY"}, {".cn", "CN"}, {".ir", "IR"}, {".kp", "KP"},
}

func extractFlagCodeFast(txt string) string {
	if strings.IndexByte(txt, 0xF0) < 0 {
		return ""
	}
	var prev rune
	for len(txt) > 0 {
		r, size := utf8.DecodeRuneInString(txt)
		txt = txt[size:]
		if r >= 0x1F1E6 && r <= 0x1F1FF {
			if prev >= 0x1F1E6 && prev <= 0x1F1FF {
				c := string([]byte{byte('A' + (prev - 0x1F1E6)), byte('A' + (r - 0x1F1E6))})
				if c == "UK" {
					c = "GB"
				}
				return c
			}
			prev = r
		} else {
			prev = 0
		}
	}
	return ""
}

// InferCountry extracts country code, Russian name, and flag emoji from node metadata.
func InferCountry(remark, host, rawURL string) (code, name, flag string) {
	for _, txt := range []string{remark, rawURL} {
		if c := extractFlagCodeFast(txt); c != "" {
			return c, GetCountryName(c), CountryCodeToFlag(c)
		}
	}

	upperRemark := strings.ToUpper(strings.TrimSpace(remark))
	upperHost := strings.ToUpper(strings.TrimSpace(host))
	for _, kw := range inferKeywordTokens {
		if hasWordToken(upperRemark, kw.token, false) || hasWordToken(upperHost, kw.token, false) {
			return kw.code, GetCountryName(kw.code), CountryCodeToFlag(kw.code)
		}
	}

	if c := harvester.MatchRemarkCountryCode(upperRemark); c != "" {
		return c, GetCountryName(c), CountryCodeToFlag(c)
	}

	lowerHost := strings.ToLower(strings.TrimSpace(host))
	for _, tld := range inferTLDSuffixes {
		if strings.HasSuffix(lowerHost, tld.suf) {
			return tld.code, GetCountryName(tld.code), CountryCodeToFlag(tld.code)
		}
	}

	return "", "Неизвестно", "🌐"
}

var bannedKeywordTokens = []struct {
	token string
	code  string
}{
	{"RUSSIA", "RU"}, {"MOSCOW", "RU"}, {"BELARUS", "BY"}, {"CHINA", "CN"}, {"IRAN", "IR"},
}

var coreBannedDelimiters = func() []struct {
	code   string
	brack  string
	paren  string
	pipeSp string
} {
	out := make([]struct {
		code   string
		brack  string
		paren  string
		pipeSp string
	}, 0, len(config.CoreBannedCountries))
	for _, c := range config.CoreBannedCountries {
		out = append(out, struct {
			code   string
			brack  string
			paren  string
			pipeSp string
		}{c, "[" + c + "]", "(" + c + ")", "| " + c})
	}
	return out
}()

// HasBannedCountrySignal reports whether remark, host, or rawURL contains an explicit
// blacklisted country flag, token, keyword, or ccTLD (RU, BY, CN, IR, KP), even when paired
// with a misleading priority flag/label.
func HasBannedCountrySignal(remark, host, rawURL string) bool {
	for _, txt := range []string{remark, rawURL} {
		if c := extractFlagCodeFast(txt); c != "" && config.IsCountryBanned(c) {
			return true
		}
		// Check second/subsequent flags too if a remark pairs a clean flag with a banned flag.
		if strings.IndexByte(txt, 0xF0) >= 0 {
			s := txt
			var prev rune
			for len(s) > 0 {
				r, sz := utf8.DecodeRuneInString(s)
				s = s[sz:]
				if r >= 0x1F1E6 && r <= 0x1F1FF {
					if prev >= 0x1F1E6 && prev <= 0x1F1FF {
						c := string([]byte{byte('A' + (prev - 0x1F1E6)), byte('A' + (r - 0x1F1E6))})
						if config.IsCountryBanned(c) {
							return true
						}
					}
					prev = r
				} else {
					prev = 0
				}
			}
		}
	}

	upperRemark := strings.ToUpper(strings.TrimSpace(remark))
	upperHost := strings.ToUpper(strings.TrimSpace(host))
	for _, kw := range bannedKeywordTokens {
		if config.IsCountryBanned(kw.code) && (hasWordToken(upperRemark, kw.token, false) || hasWordToken(upperHost, kw.token, false)) {
			return true
		}
	}

	for _, bc := range coreBannedDelimiters {
		if strings.Contains(upperRemark, bc.brack) ||
			strings.Contains(upperRemark, bc.paren) ||
			strings.Contains(upperRemark, bc.pipeSp) ||
			hasWordToken(upperRemark, bc.code, true) {
			return true
		}
	}

	lowerHost := strings.ToLower(strings.TrimSpace(host))
	return isBannedHostTLD(lowerHost)
}

var bannedHostingDomains = []string{
	"yandex-cloud.org",
	"yandex-cloud.ru",
	"yandexcloud.net",
	"yandex.cloud",
	"yandex.ru",
	"yandex.net",
	"vk.cloud",
	"vkcloud.ru",
	"selectel.ru",
	"selectel.org",
	"timeweb.ru",
	"timeweb.cloud",
	"timeweb.com",
	"reg.ru",
	"beget.com",
	"beget.ru",
	"mail.ru",
	"sbercloud.ru",
	"cloud.ru",
	"mtscloud.ru",
	"vdsina.ru",
	"vdsina.com",
	"firstvds.ru",
	"ruvds.com",
	"aeza.net",
}

func normalizeBannedHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(h, ".")
}

func isBannedHostingDomain(lowerHost string) bool {
	h := normalizeBannedHost(lowerHost)
	if h == "" {
		return false
	}
	if strings.Contains(h, "yandex-cloud") || strings.Contains(h, "yandexcloud") {
		return true
	}
	for _, root := range bannedHostingDomains {
		if h == root || strings.HasSuffix(h, "."+root) {
			return true
		}
	}
	return false
}

func isBannedHostTLD(lowerHost string) bool {
	h := normalizeBannedHost(lowerHost)
	if h == "" {
		return false
	}
	for _, tld := range []string{".ru", ".by", ".cn", ".ir", ".kp"} {
		if strings.HasSuffix(h, tld) {
			return true
		}
	}
	return isBannedHostingDomain(h)
}

// IsBannedNode rejects nodes from blacklisted countries (RU, BY, CN, IR, KP), RU-owned hosting domains,
// cached banned entry-IP countries, or known broken hosts.
// Strictly synchronous: never performs network I/O. There is strictly NO country whitelist.
func IsBannedNode(countryCode, host, remark string) bool {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	if cc == "UK" {
		cc = "GB"
	}
	if config.IsCountryBanned(cc) {
		return true
	}
	lowerHost := strings.ToLower(strings.TrimSpace(host))
	normHost := normalizeBannedHost(lowerHost)
	if _, broken := harvester.BrokenHosts[lowerHost]; broken {
		return true
	}
	if _, broken := harvester.BrokenHosts[normHost]; broken {
		return true
	}
	if Tombstones.IsTombstoned(lowerHost) || Tombstones.IsTombstoned(normHost) {
		return true
	}
	if isBannedHostTLD(normHost) || isBannedHostingDomain(normHost) {
		return true
	}
	if cachedEntry, ok := entryIPGeoCache.get(normHost); ok {
		if config.IsCountryBanned(cachedEntry.countryCode) {
			return true
		}
		if cachedEntry.resolvedIP != "" && Tombstones.IsTombstoned(cachedEntry.resolvedIP) {
			return true
		}
	}
	if cc == "" {
		inferred, _, _ := InferCountry(remark, host, "")
		return config.IsCountryBanned(inferred)
	}
	return false
}

// IsNodeWithEntryBanned rejects nodes whose egress country, entry relay country (explicit or cached),
// host TLD/domain, tombstone status, or broken host matches the blacklist.
// Strictly synchronous: never performs network I/O.
func IsNodeWithEntryBanned(countryCode, entryCountry, host, remark string) bool {
	if IsBannedNode(countryCode, host, remark) {
		return true
	}
	ec := strings.ToUpper(strings.TrimSpace(entryCountry))
	if ec == "UK" {
		ec = "GB"
	}
	return config.IsCountryBanned(ec)
}

// IsCountryAllowed returns true if code is NOT in the blacklist (Zero Whitelist policy).
func IsCountryAllowed(code string) bool {
	return !config.IsCountryBanned(code)
}

var aiGeoBlockedASNs = []string{
	"AS45102",
	"AS37963",
	"AS24429",
	"AS45090",
	"AS132203",
	"AS55990",
	"AS136907",
	"AS38365",
}

var aiGeoBlockedOrgKeywords = []string{
	"alibaba",
	"aliyun",
	"alicloud",
	"tencent",
	"huawei cloud",
	"baidu",
}

// IsAIGeoBlockedASN reports whether an ASN or organization string belongs to
// Chinese-owned / AI-geo-blocked cloud hosting providers (Alibaba, Tencent, Huawei Cloud, Baidu).
// Generic Western/European VPS hosts are never blocked (Zero Whitelist policy).
func IsAIGeoBlockedASN(asnOrOrg string) bool {
	trimmed := strings.TrimSpace(asnOrOrg)
	if trimmed == "" {
		return false
	}
	upper := strings.ToUpper(trimmed)
	for _, asn := range aiGeoBlockedASNs {
		if hasWordToken(upper, asn, true) {
			return true
		}
	}
	lower := strings.ToLower(trimmed)
	for _, kw := range aiGeoBlockedOrgKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// IsAICDNFrontedOrWorkerNode reports whether a proxy node exits through Cloudflare CDN / Workers / Pages
// (AS13335 or org containing "cloudflare") or uses domain-fronted CDN proxy hosts (.pages.dev, .workers.dev,
// .zoom.us, .trycloudflare.com, .cfargotunnel.com, .fastly.net, cdn.*), which misroute or drop Google Antigravity / AI sessions.
func IsAICDNFrontedOrWorkerNode(n harvester.ProxyNode) bool {
	asn := strings.TrimSpace(n.EgressASN)
	if asn != "" {
		if hasWordToken(strings.ToUpper(asn), "AS13335", true) || strings.Contains(strings.ToLower(asn), "cloudflare") {
			return true
		}
	}
	isCDNProxyHost := func(raw string, checkCDNPrefix bool) bool {
		h := normalizeBannedHost(raw)
		if h == "" {
			return false
		}
		if h == "pages.dev" || strings.HasSuffix(h, ".pages.dev") ||
			h == "workers.dev" || strings.HasSuffix(h, ".workers.dev") ||
			h == "zoom.us" || strings.HasSuffix(h, ".zoom.us") ||
			h == "trycloudflare.com" || strings.HasSuffix(h, ".trycloudflare.com") ||
			h == "cfargotunnel.com" || strings.HasSuffix(h, ".cfargotunnel.com") ||
			h == "fastly.net" || strings.HasSuffix(h, ".fastly.net") {
			return true
		}
		return checkCDNPrefix && strings.HasPrefix(h, "cdn.")
	}
	if isCDNProxyHost(n.Host, true) {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(n.Security), "reality") {
		if isCDNProxyHost(n.HostHeader, false) || isCDNProxyHost(n.SNI, false) {
			return true
		}
		lowRemark := strings.ToLower(strings.TrimSpace(n.Remark))
		for _, tok := range []string{".pages.dev", ".workers.dev", ".zoom.us", ".trycloudflare.com", ".cfargotunnel.com"} {
			if strings.Contains(lowRemark, tok) {
				return true
			}
		}
	}
	return false
}
