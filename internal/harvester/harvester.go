package harvester

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"ewwonet/internal/config"
)

// BrokenHosts lists known permanently broken or toxic hosts that must always be excluded.
var BrokenHosts = map[string]struct{}{
	"app.streamru9.net": {},
	"4.144.146.21":      {},
}

// ProxyNode represents an outbound proxy server matching data/verified_overseas_pool.json.
type ProxyNode struct {
	ID              string  `json:"id"`
	Protocol        string  `json:"protocol"`
	Host            string  `json:"host"`
	Port            int     `json:"port"`
	UUID            string  `json:"uuid"`
	Flow            string  `json:"flow"`
	Transport       string  `json:"transport"`
	Path            string  `json:"path"`
	HostHeader      string  `json:"host_header"`
	SNI             string  `json:"sni"`
	Security        string  `json:"security"`
	PublicKey       string  `json:"public_key"`
	ShortID         string  `json:"short_id"`
	Fingerprint     string  `json:"fingerprint"`
	Method          string  `json:"method"`
	Mode            string  `json:"mode,omitempty"`
	ServiceName     string  `json:"service_name,omitempty"`
	Remark          string  `json:"remark"`
	CountryCode     string  `json:"country_code"`
	CountryName     string  `json:"country_name"`
	Flag            string  `json:"flag"`
	PingMs          int     `json:"ping_ms"`
	SpeedMbps       float64 `json:"speed_mbps"`
	UploadMbps      float64 `json:"upload_mbps,omitempty"`
	EgressIP        string  `json:"egress_ip"`
	EntryCountry    string  `json:"entry_country,omitempty"`
	EgressASN       string  `json:"egress_asn,omitempty"`
	IsAlive         bool    `json:"is_alive"`
	E2EVerified     bool    `json:"e2e_verified,omitempty"`
	BrowserVerified bool    `json:"browser_verified,omitempty"`
	AIVerified      bool    `json:"ai_verified,omitempty"`
	AIGeoBlocked    *bool   `json:"ai_geo_blocked,omitempty"`
	CFClean         *bool   `json:"cf_clean,omitempty"`
	GoogleClean     *bool   `json:"google_clean,omitempty"`
	ClaudeClean     *bool   `json:"claude_clean,omitempty"`
	OpenAIClean     *bool   `json:"openai_clean,omitempty"`
	GeminiClean     *bool   `json:"gemini_clean,omitempty"`
	UDPSupported    *bool   `json:"udp_supported,omitempty"`
	RawURL          string  `json:"raw_url"`
	IsAnchor        bool    `json:"is_anchor"`
	SourceURL       string  `json:"source_url,omitempty"`
	LastTested      string  `json:"last_tested,omitempty"`
	Username        string  `json:"username,omitempty"`
	Password        string  `json:"password,omitempty"`
	Plugin          string  `json:"plugin,omitempty"`
	PrivateKey      string  `json:"private_key,omitempty"`
	AWGJc           int     `json:"awg_jc,omitempty"`
	AWGJmin         int     `json:"awg_jmin,omitempty"`
	AWGJmax         int     `json:"awg_jmax,omitempty"`
	AWGH1           int     `json:"awg_h1,omitempty"`
	AWGH2           int     `json:"awg_h2,omitempty"`
	AWGH3           int     `json:"awg_h3,omitempty"`
	AWGH4           int     `json:"awg_h4,omitempty"`
	AWGS1           int     `json:"awg_s1,omitempty"`
	AWGS2           int     `json:"awg_s2,omitempty"`
	AWGS3           int     `json:"awg_s3,omitempty"`
	AWGS4           int     `json:"awg_s4,omitempty"`
	AWGI1           string  `json:"awg_i1,omitempty"`
	AWGI2           string  `json:"awg_i2,omitempty"`
	AWGI3           string  `json:"awg_i3,omitempty"`
	AWGI4           string  `json:"awg_i4,omitempty"`
	AWGI5           string  `json:"awg_i5,omitempty"`
}

func makeNodeID(proto, host string, port int, variant ...string) string {
	base := fmt.Sprintf("%s_%s_%d", strings.ToLower(strings.TrimSpace(proto)), strings.ToLower(strings.TrimSpace(host)), port)
	hasExtra := false
	for _, v := range variant {
		if strings.TrimSpace(v) != "" {
			hasExtra = true
			break
		}
	}
	if !hasExtra {
		return base
	}
	h := sha256.New()
	for i, v := range variant {
		if i > 0 {
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte(strings.TrimSpace(v)))
	}
	sum := h.Sum(nil)
	return fmt.Sprintf("%s_%x", base, sum[:4])
}

func makeNodeIDForNode(n ProxyNode) string {
	hasAWG10 := n.PrivateKey != "" || n.AWGJc != 0 || n.AWGJmin != 0 || n.AWGJmax != 0 ||
		n.AWGH1 != 0 || n.AWGH2 != 0 || n.AWGH3 != 0 || n.AWGH4 != 0
	hasAWG15 := n.AWGS1 != 0 || n.AWGS2 != 0 || n.AWGS3 != 0 || n.AWGS4 != 0 ||
		n.AWGI1 != "" || n.AWGI2 != "" || n.AWGI3 != "" || n.AWGI4 != "" || n.AWGI5 != ""
	hasTransportExt := strings.TrimSpace(n.Mode) != "" || strings.TrimSpace(n.ServiceName) != ""
	if !hasAWG10 && !hasAWG15 && !hasTransportExt {
		return makeNodeID(
			n.Protocol, n.Host, n.Port,
			n.Transport, n.UUID, n.Password, n.Username, n.Path, n.HostHeader, n.SNI, n.Security, n.PublicKey, n.Method, n.Plugin,
		)
	}
	variants := []string{
		n.Transport, n.UUID, n.Password, n.Username, n.Path, n.HostHeader, n.SNI, n.Security, n.PublicKey, n.Method, n.Plugin,
	}
	if hasTransportExt {
		variants = append(variants, strings.TrimSpace(n.Mode), strings.TrimSpace(n.ServiceName))
	}
	if hasAWG10 || hasAWG15 {
		awgSig := fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d", n.AWGJc, n.AWGJmin, n.AWGJmax, n.AWGH1, n.AWGH2, n.AWGH3, n.AWGH4)
		if hasAWG15 {
			awgSig += fmt.Sprintf("|%d:%d:%d:%d|%s|%s|%s|%s|%s",
				n.AWGS1, n.AWGS2, n.AWGS3, n.AWGS4, n.AWGI1, n.AWGI2, n.AWGI3, n.AWGI4, n.AWGI5)
		}
		variants = append(variants, n.PrivateKey, awgSig)
	}
	return makeNodeID(n.Protocol, n.Host, n.Port, variants...)
}

func isHostBroken(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return true
	}
	_, broken := BrokenHosts[h]
	return broken
}

func isNodeDisallowed(node *ProxyNode) bool {
	if node == nil || strings.TrimSpace(node.Host) == "" || node.Port <= 0 || node.Port > 65535 {
		return true
	}
	if isHostBroken(node.Host) {
		return true
	}
	if config.IsCountryBanned(node.CountryCode) || config.IsCountryBanned(node.EntryCountry) {
		return true
	}
	// Check explicit banned TLDs or flag emojis even if CountryCode wasn't extracted.
	lowerHost := strings.ToLower(node.Host)
	for _, tld := range []string{".ru", ".by", ".cn", ".ir", ".kp"} {
		if strings.HasSuffix(lowerHost, tld) {
			return true
		}
	}
	for _, flag := range []string{"🇷🇺", "🇧🇾", "🇨🇳", "🇮🇷", "🇰🇵"} {
		if strings.Contains(node.Remark, flag) || strings.Contains(node.RawURL, flag) {
			return true
		}
	}
	return false
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	// Try padding manually
	if rem := len(s) % 4; rem != 0 {
		padded := s + strings.Repeat("=", 4-rem)
		if b, err := base64.StdEncoding.DecodeString(padded); err == nil {
			return b, nil
		}
		if b, err := base64.URLEncoding.DecodeString(padded); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 payload")
}

func parseHostPortParts(hostPort string, defaultPort int) (string, int, error) {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return "", 0, errors.New("empty host")
	}
	if strings.Contains(hostPort, ":") {
		cleanIP := strings.Trim(hostPort, "[]")
		if ip := net.ParseIP(cleanIP); ip != nil {
			if defaultPort > 0 {
				return ip.String(), defaultPort, nil
			}
			return "", 0, fmt.Errorf("missing port in %q", hostPort)
		}
		h, pStr, err := net.SplitHostPort(hostPort)
		if err != nil {
			return "", 0, fmt.Errorf("invalid host:port %q: %w", hostPort, err)
		}
		h = strings.TrimSpace(strings.Trim(h, "[]"))
		if h == "" {
			return "", 0, errors.New("empty host")
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", pStr)
		}
		return h, p, nil
	}
	if defaultPort > 0 {
		return hostPort, defaultPort, nil
	}
	return "", 0, fmt.Errorf("missing port in %q", hostPort)
}

func populateInferredGeo(n *ProxyNode) {
	if n == nil {
		return
	}
	code := strings.ToUpper(strings.TrimSpace(n.CountryCode))
	if code == "UK" {
		code = "GB"
	}
	if code == "" {
		code = inferCountryCode(n.Remark, n.Host, n.RawURL)
	}
	if code == "UK" {
		code = "GB"
	}
	n.CountryCode = code
	if n.Flag == "" && len(code) == 2 {
		n.Flag = codeToFlagEmoji(code)
	}
	if n.Flag == "" {
		n.Flag = "🌐"
	}
	if n.CountryName == "" && len(code) == 2 {
		n.CountryName = countryNameRU(code)
	}
}

func codeToFlagEmoji(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "UK" {
		code = "GB"
	}
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "🌐"
	}
	r1 := rune(0x1F1E6) + rune(code[0]-'A')
	r2 := rune(0x1F1E6) + rune(code[1]-'A')
	return string([]rune{r1, r2})
}

func isASCIIUpperLetter(b byte) bool {
	return b >= 'A' && b <= 'Z'
}

func isASCIIAlnumUpper(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// hasWordToken checks for token in s with word boundaries (non-letter on keywords; non-alnum when strict=true).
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

func inferCountryCode(remark, host, rawURL string) string {
	for _, text := range []string{remark, rawURL} {
		if code := extractFlagCountryCode(text); code != "" {
			if code == "UK" {
				return "GB"
			}
			return code
		}
	}
	upperRemark := strings.ToUpper(strings.TrimSpace(remark))
	upperHost := strings.ToUpper(strings.TrimSpace(host))
	for _, kw := range countryKeywordTokens {
		if hasWordToken(upperRemark, kw.token, false) || hasWordToken(upperHost, kw.token, false) {
			return kw.code
		}
	}

	// Bracketed, delimited, or bare 2-letter codes in deterministic sorted order.
	if code := MatchRemarkCountryCode(upperRemark); code != "" {
		return code
	}

	lowerHost := strings.ToLower(strings.TrimSpace(host))
	for _, tld := range tldCountrySuffixes {
		if strings.HasSuffix(lowerHost, tld.suffix) {
			return tld.code
		}
	}
	return ""
}

// MatchRemarkCountryCode scans an already-uppercased node remark in a single O(n) pass
// without heap allocations, matching the deterministic sorted order of KnownCountryCodes().
func MatchRemarkCountryCode(upperRemark string) string {
	n := len(upperRemark)
	var best0, best1 byte
	for i := 0; i+1 < n; i++ {
		c0, c1 := upperRemark[i], upperRemark[i+1]
		if c0 < 'A' || c0 > 'Z' || c1 < 'A' || c1 > 'Z' {
			continue
		}
		r0, r1 := c0-'A', c1-'A'
		if !validCountryCodeTable[r0][r1] {
			continue
		}
		matched := (i > 0 && upperRemark[i-1] == '[' && i+2 < n && upperRemark[i+2] == ']') ||
			(i > 0 && upperRemark[i-1] == '(' && i+2 < n && upperRemark[i+2] == ')') ||
			(i >= 2 && upperRemark[i-2] == '|' && upperRemark[i-1] == ' ')
		if !matched && !ambiguousBareCodeTable[r0][r1] {
			leftOK := i == 0 || !isASCIIAlnumUpper(upperRemark[i-1])
			rightOK := i+2 == n || !isASCIIAlnumUpper(upperRemark[i+2])
			matched = leftOK && rightOK
		}
		if matched {
			if best0 == 0 || c0 < best0 || (c0 == best0 && c1 < best1) {
				best0, best1 = c0, c1
			}
		}
	}
	if best0 == 0 {
		return ""
	}
	if best0 == 'U' && best1 == 'K' {
		return "GB"
	}
	return string([]byte{best0, best1})
}

var countryKeywordTokens = []struct {
	token string
	code  string
}{
	{"GERMANY", "DE"}, {"DEUTSCHLAND", "DE"}, {"FRANKFURT", "DE"}, {"BERLIN", "DE"}, {"NUREMBERG", "DE"}, {"FALKENSTEIN", "DE"},
	{"NETHERLANDS", "NL"}, {"HOLLAND", "NL"}, {"AMSTERDAM", "NL"}, {"ROTTERDAM", "NL"},
	{"FRANCE", "FR"}, {"PARIS", "FR"}, {"MARSEILLE", "FR"}, {"STRASBOURG", "FR"},
	{"SWEDEN", "SE"}, {"STOCKHOLM", "SE"},
	{"UNITED STATES", "US"}, {"USA", "US"}, {"ASHBURN", "US"}, {"NEW YORK", "US"}, {"LOS ANGELES", "US"}, {"DALLAS", "US"}, {"MIAMI", "US"}, {"SEATTLE", "US"}, {"CHICAGO", "US"},
	{"UNITED KINGDOM", "GB"}, {"LONDON", "GB"}, {"ENGLAND", "GB"}, {"MANCHESTER", "GB"},
	{"AUSTRIA", "AT"}, {"VIENNA", "AT"},
	{"POLAND", "PL"}, {"WARSAW", "PL"},
	{"JAPAN", "JP"}, {"TOKYO", "JP"}, {"OSAKA", "JP"},
	{"FINLAND", "FI"}, {"HELSINKI", "FI"},
	{"SWITZERLAND", "CH"}, {"ZURICH", "CH"},
	{"CANADA", "CA"}, {"TORONTO", "CA"}, {"MONTREAL", "CA"},
	{"SINGAPORE", "SG"},
	{"TURKEY", "TR"}, {"ISTANBUL", "TR"},
	{"SLOVENIA", "SI"}, {"IRELAND", "IE"}, {"ITALY", "IT"}, {"SPAIN", "ES"}, {"ESTONIA", "EE"}, {"LATVIA", "LV"}, {"LITHUANIA", "LT"}, {"CZECH", "CZ"}, {"NORWAY", "NO"},
	{"RUSSIA", "RU"}, {"MOSCOW", "RU"}, {"BELARUS", "BY"}, {"MINSK", "BY"}, {"CHINA", "CN"}, {"BEIJING", "CN"}, {"IRAN", "IR"}, {"TEHRAN", "IR"},
}

var tldCountrySuffixes = []struct {
	suffix string
	code   string
}{
	{".de", "DE"}, {".nl", "NL"}, {".fr", "FR"}, {".se", "SE"}, {".us", "US"},
	{".uk", "GB"}, {".at", "AT"}, {".pl", "PL"}, {".jp", "JP"}, {".fi", "FI"},
	{".ch", "CH"}, {".ca", "CA"}, {".sg", "SG"}, {".it", "IT"}, {".es", "ES"},
	{".ru", "RU"}, {".by", "BY"}, {".cn", "CN"}, {".ir", "IR"}, {".kp", "KP"},
}

// ambiguousBareCountryTokens prevents proxy protocol/tech acronyms (WS, SS, CF, AI, etc.)
// from matching unbracketed remark tokens while still allowing explicit [CODE]/(CODE)/| CODE tags.
var ambiguousBareCountryTokens = map[string]bool{
	"AI": true, "AS": true, "CC": true, "CD": true, "CF": true,
	"DM": true, "FM": true, "IO": true, "MS": true, "PM": true,
	"PS": true, "SH": true, "SS": true, "TK": true, "TL": true,
	"TO": true, "TV": true, "VI": true, "VU": true, "WS": true,
}

func extractFlagCountryCode(s string) string {
	// Fast path: all UTF-8 Regional Indicator symbols (U+1F1E6..U+1F1FF) start with lead byte 0xF0.
	if strings.IndexByte(s, 0xF0) < 0 {
		return ""
	}
	var prev rune
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r >= 0x1F1E6 && r <= 0x1F1FF {
			if prev >= 0x1F1E6 && prev <= 0x1F1FF {
				c1 := byte('A' + (prev - 0x1F1E6))
				c2 := byte('A' + (r - 0x1F1E6))
				return string([]byte{c1, c2})
			}
			prev = r
		} else {
			prev = 0
		}
	}
	return ""
}

var countryNamesRU = map[string]string{
	// Priority countries (10)
	"DE": "Германия", "NL": "Нидерланды", "FR": "Франция", "SE": "Швеция",
	"US": "США", "GB": "Великобритания", "UK": "Великобритания", "AT": "Австрия",
	"PL": "Польша", "JP": "Япония", "FI": "Финляндия",
	// Global & Antigravity territories (ISO-3166-1 alpha-2 + XK)
	"AD": "Андорра", "AE": "ОАЭ", "AF": "Афганистан", "AG": "Антигуа и Барбуда",
	"AI": "Ангилья", "AL": "Албания", "AM": "Армения", "AO": "Ангола",
	"AQ": "Антарктида", "AR": "Аргентина", "AS": "Американское Самоа", "AU": "Австралия",
	"AW": "Аруба", "AX": "Аландские острова", "AZ": "Азербайджан", "BA": "Босния и Герцеговина",
	"BB": "Барбадос", "BD": "Бангладеш", "BE": "Бельгия", "BF": "Буркина-Фасо",
	"BG": "Болгария", "BH": "Бахрейн", "BI": "Бурунди", "BJ": "Бенин",
	"BL": "Сен-Бартелеми", "BM": "Бермуды", "BN": "Бруней", "BO": "Боливия",
	"BQ": "Бонэйр, Синт-Эстатиус и Саба", "BR": "Бразилия", "BS": "Багамы", "BT": "Бутан",
	"BV": "Остров Буве", "BW": "Ботсвана", "BZ": "Белиз", "CA": "Канада",
	"CC": "Кокосовые острова", "CD": "ДР Конго", "CF": "ЦАР", "CG": "Республика Конго",
	"CH": "Швейцария", "CI": "Кот-д’Ивуар", "CK": "Острова Кука", "CL": "Чили",
	"CM": "Камерун", "CO": "Колумбия", "CR": "Коста-Рика", "CU": "Куба",
	"CV": "Кабо-Верде", "CW": "Кюрасао", "CX": "Остров Рождества", "CY": "Кипр",
	"CZ": "Чехия", "DJ": "Джибути", "DK": "Дания", "DM": "Доминика",
	"DO": "Доминикана", "DZ": "Алжир", "EC": "Эквадор", "EE": "Эстония",
	"EG": "Египет", "EH": "Западная Сахара", "ER": "Эритрея", "ES": "Испания",
	"ET": "Эфиопия", "FJ": "Фиджи", "FK": "Фолклендские острова", "FM": "Микронезия",
	"FO": "Фарерские острова", "GA": "Габон", "GD": "Гренада", "GE": "Грузия",
	"GF": "Французская Гвиана", "GG": "Гернси", "GH": "Гана", "GI": "Гибралтар",
	"GL": "Гренландия", "GM": "Гамбия", "GN": "Гвинея", "GP": "Гваделупа",
	"GQ": "Экваториальная Гвинея", "GR": "Греция", "GS": "Южная Георгия и Южные Сандвичевы острова", "GT": "Гватемала",
	"GU": "Гуам", "GW": "Гвинея-Бисау", "GY": "Гайана", "HK": "Гонконг",
	"HM": "Остров Херд и острова Макдональд", "HN": "Гондурас", "HR": "Хорватия", "HT": "Гаити",
	"HU": "Венгрия", "ID": "Индонезия", "IE": "Ирландия", "IL": "Израиль",
	"IM": "Остров Мэн", "IN": "Индия", "IO": "Британская территория в Индийском океане", "IQ": "Ирак",
	"IS": "Исландия", "IT": "Италия", "JE": "Джерси", "JM": "Ямайка",
	"JO": "Иордания", "KE": "Кения", "KG": "Кыргызстан", "KH": "Камбоджа",
	"KI": "Кирибати", "KM": "Коморы", "KN": "Сент-Китс и Невис", "KR": "Южная Корея",
	"KW": "Кувейт", "KY": "Каймановы острова", "KZ": "Казахстан", "LA": "Лаос",
	"LB": "Ливан", "LC": "Сент-Люсия", "LI": "Лихтенштейн", "LK": "Шри-Ланка",
	"LR": "Либерия", "LS": "Лесото", "LT": "Литва", "LU": "Люксембург",
	"LV": "Латвия", "LY": "Ливия", "MA": "Марокко", "MC": "Монако",
	"MD": "Молдова", "ME": "Черногория", "MF": "Сен-Мартен", "MG": "Мадагаскар",
	"MH": "Маршалловы Острова", "MK": "Северная Македония", "ML": "Мали", "MM": "Мьянма",
	"MN": "Монголия", "MO": "Макао", "MP": "Северные Марианские острова", "MQ": "Мартиника",
	"MR": "Мавритания", "MS": "Монтсеррат", "MT": "Мальта", "MU": "Маврикий",
	"MV": "Мальдивы", "MW": "Малави", "MX": "Мексика", "MY": "Малайзия",
	"MZ": "Мозамбик", "NA": "Намибия", "NC": "Новая Каледония", "NE": "Нигер",
	"NF": "Остров Норфолк", "NG": "Нигерия", "NI": "Никарагуа", "NO": "Норвегия",
	"NP": "Непал", "NR": "Науру", "NU": "Ниуэ", "NZ": "Новая Зеландия",
	"OM": "Оман", "PA": "Панама", "PE": "Перу", "PF": "Французская Полинезия",
	"PG": "Папуа — Новая Гвинея", "PH": "Филиппины", "PK": "Пакистан", "PM": "Сен-Пьер и Микелон",
	"PN": "Острова Питкэрн", "PR": "Пуэрто-Рико", "PS": "Палестина", "PT": "Португалия",
	"PW": "Палау", "PY": "Парагвай", "QA": "Катар", "RE": "Реюньон",
	"RO": "Румыния", "RS": "Сербия", "RW": "Руанда", "SA": "Саудовская Аравия",
	"SB": "Соломоновы Острова", "SC": "Сейшелы", "SD": "Судан", "SG": "Сингапур",
	"SH": "Остров Святой Елены", "SI": "Словения", "SJ": "Шпицберген и Ян-Майен", "SK": "Словакия",
	"SL": "Сьерра-Леоне", "SM": "Сан-Марино", "SN": "Сенегал", "SO": "Сомали",
	"SR": "Суринам", "SS": "Южный Судан", "ST": "Сан-Томе и Принсипи", "SV": "Сальвадор",
	"SX": "Синт-Мартен", "SY": "Сирия", "SZ": "Эсватини", "TC": "Теркс и Кайкос",
	"TD": "Чад", "TF": "Французские Южные территории", "TG": "Того", "TH": "Таиланд",
	"TJ": "Таджикистан", "TK": "Токелау", "TL": "Восточный Тимор", "TM": "Туркменистан",
	"TN": "Тунис", "TO": "Тонга", "TR": "Турция", "TT": "Тринидад и Тобаго",
	"TV": "Тувалу", "TW": "Тайвань", "TZ": "Танзания", "UA": "Украина",
	"UG": "Уганда", "UM": "США (острова)", "UY": "Уругвай", "UZ": "Узбекистан",
	"VA": "Ватикан", "VC": "Сент-Винсент и Гренадины", "VE": "Венесуэла", "VG": "Британские Виргинские острова",
	"VI": "Американские Виргинские острова", "VN": "Вьетнам", "VU": "Вануату", "WF": "Уоллис и Футуна",
	"WS": "Самоа", "XK": "Косово", "YE": "Йемен", "YT": "Майотта",
	"ZA": "ЮАР", "ZM": "Замбия", "ZW": "Зимбабве",
	// Blacklisted countries (displayed for transparency if ever parsed before rejection)
	"RU": "Россия", "BY": "Беларусь", "CN": "Китай", "IR": "Иран", "KP": "КНДР",
}

// CountryNameRU returns the Russian display name for an ISO-3166-1 alpha-2 country code.
func CountryNameRU(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "UK" {
		code = "GB"
	}
	if code == "" {
		return "Неизвестно"
	}
	if name, ok := countryNamesRU[code]; ok {
		return name
	}
	return "Зарубежный узел"
}

var (
	sortedKnownCountryCodes []string
	validCountryCodeTable   [26][26]bool
	ambiguousBareCodeTable  [26][26]bool
)

func init() {
	sortedKnownCountryCodes = make([]string, 0, len(countryNamesRU))
	for c := range countryNamesRU {
		sortedKnownCountryCodes = append(sortedKnownCountryCodes, c)
		if len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z' {
			validCountryCodeTable[c[0]-'A'][c[1]-'A'] = true
			if ambiguousBareCountryTokens[c] {
				ambiguousBareCodeTable[c[0]-'A'][c[1]-'A'] = true
			}
		}
	}
	sort.Strings(sortedKnownCountryCodes)
}

// KnownCountryCodes returns all known ISO country codes in deterministic order.
func KnownCountryCodes() []string {
	out := make([]string, len(sortedKnownCountryCodes))
	copy(out, sortedKnownCountryCodes)
	return out
}

func countryNameRU(code string) string {
	return CountryNameRU(code)
}

func inferCountryFromSourceURL(rawURL string) string {
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	if lower == "" {
		return ""
	}
	if idx := strings.Index(lower, "/countries/"); idx >= 0 {
		rest := lower[idx+len("/countries/"):]
		seg := rest
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			seg = rest[:slash]
		}
		if len(seg) == 2 && seg[0] >= 'a' && seg[0] <= 'z' && seg[1] >= 'a' && seg[1] <= 'z' {
			cc := strings.ToUpper(seg)
			if cc == "UK" {
				cc = "GB"
			}
			if !config.IsCountryBanned(cc) {
				return cc
			}
			return ""
		}
		if cc := inferCountryCode(strings.ReplaceAll(seg, "_", " "), "", ""); cc != "" && !config.IsCountryBanned(cc) {
			return cc
		}
	}
	return ""
}

func isSocks5FeedURL(rawURL string) bool {
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "protocol=socks5") ||
		strings.Contains(lower, "socks5.txt") ||
		strings.Contains(lower, "socks5_raw.txt") ||
		strings.Contains(lower, "socks5_proxies.txt") ||
		strings.HasSuffix(lower, "/socks5") ||
		strings.Contains(lower, "/socks5/") ||
		strings.Contains(lower, "/socks5_list/")
}

func bareFeedScheme(rawURL string) string {
	if isSocks5FeedURL(rawURL) {
		return "socks5://"
	}
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	if strings.Contains(lower, "protocol=https") ||
		strings.Contains(lower, "/https/") ||
		strings.HasSuffix(lower, "/https.txt") ||
		strings.HasSuffix(lower, "/https") {
		return "https://"
	}
	if strings.Contains(lower, "protocol=http") ||
		strings.Contains(lower, "/http/") ||
		strings.HasSuffix(lower, "/http.txt") {
		return "http://"
	}
	return ""
}

func decodeFragment(raw string) string {
	if raw == "" {
		return ""
	}
	if decoded, err := url.QueryUnescape(raw); err == nil && utf8.ValidString(decoded) {
		return decoded
	}
	return raw
}

func extractModeFromVlessExtra(rawExtra string) string {
	rawExtra = strings.TrimSpace(rawExtra)
	if rawExtra == "" {
		return ""
	}
	var payload struct {
		Mode          string `json:"mode"`
		XHTTPSettings *struct {
			Mode string `json:"mode"`
		} `json:"xhttpSettings"`
		SplitHTTPSettings *struct {
			Mode string `json:"mode"`
		} `json:"splithttpSettings"`
	}
	if err := json.Unmarshal([]byte(rawExtra), &payload); err != nil {
		return ""
	}
	if m := strings.TrimSpace(payload.Mode); m != "" {
		return m
	}
	if payload.XHTTPSettings != nil {
		if m := strings.TrimSpace(payload.XHTTPSettings.Mode); m != "" {
			return m
		}
	}
	if payload.SplitHTTPSettings != nil {
		if m := strings.TrimSpace(payload.SplitHTTPSettings.Mode); m != "" {
			return m
		}
	}
	return ""
}

// ParseVlessURL parses a vless:// URI into a ProxyNode.
func ParseVlessURL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "vless://") {
		return nil, errors.New("not a vless:// URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse vless URL: %w", err)
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if uuid == "" {
		return nil, errors.New("vless URL missing UUID")
	}
	host, port, err := parseHostPortParts(u.Host, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	transport := q.Get("type")
	if transport == "" {
		transport = "tcp"
	}
	tLower := strings.ToLower(strings.TrimSpace(transport))
	if tLower == "splithttp" {
		tLower = "xhttp"
	}
	secLower := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if secLower == "false" || secLower == "0" || secLower == "off" {
		secLower = "none"
	}
	path := q.Get("path")
	hostHdr := q.Get("host")
	sni := q.Get("sni")
	if sni == "" {
		sni = hostHdr
	}
	pbk := q.Get("pbk")
	mode := strings.TrimSpace(q.Get("mode"))
	if mode == "" {
		mode = extractModeFromVlessExtra(q.Get("extra"))
	}
	serviceName := strings.TrimSpace(q.Get("serviceName"))
	if serviceName == "" {
		serviceName = strings.TrimSpace(q.Get("servicename"))
	}
	node := &ProxyNode{
		ID:          makeNodeID("vless", host, port, tLower, uuid, path, hostHdr, sni, secLower, pbk),
		Protocol:    "vless",
		Host:        host,
		Port:        port,
		UUID:        uuid,
		Flow:        q.Get("flow"),
		Transport:   tLower,
		Path:        path,
		HostHeader:  hostHdr,
		SNI:         sni,
		Security:    secLower,
		PublicKey:   pbk,
		ShortID:     q.Get("sid"),
		Fingerprint: q.Get("fp"),
		Mode:        mode,
		ServiceName: serviceName,
		Remark:      decodeFragment(u.Fragment),
		RawURL:      raw,
	}
	if mode != "" || serviceName != "" {
		node.ID = makeNodeIDForNode(*node)
	}
	populateInferredGeo(node)
	return node, nil
}

type vmessJSON struct {
	Add  string `json:"add"`
	Port any    `json:"port"`
	ID   string `json:"id"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	TLS  string `json:"tls"`
	SNI  string `json:"sni"`
	FP   string `json:"fp"`
	PS   string `json:"ps"`
	Scy  string `json:"scy"`
}

func parseAnyPort(v any) int {
	switch val := v.(type) {
	case float64:
		return int(val)
	case int:
		return val
	case string:
		p, _ := strconv.Atoi(strings.TrimSpace(val))
		return p
	default:
		return 0
	}
}

// ParseVmessURL parses both base64-JSON vmess:// links and URI-style vmess://uuid@host:port links.
func ParseVmessURL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "vmess://") {
		return nil, errors.New("not a vmess:// URL")
	}
	body := raw[len("vmess://"):]

	// URI-style vmess://uuid@host:port?...#remark
	beforeQF := body
	if qIdx := strings.IndexAny(beforeQF, "?#"); qIdx >= 0 {
		beforeQF = beforeQF[:qIdx]
	}
	if strings.Contains(beforeQF, "@") {
		u, err := url.Parse(raw)
		if err == nil && u.User != nil && u.Host != "" {
			host, port, err := parseHostPortParts(u.Host, 443)
			if err != nil {
				return nil, err
			}
			q := u.Query()
			transport := q.Get("type")
			if transport == "" {
				transport = "tcp"
			}
			tLower := strings.ToLower(strings.TrimSpace(transport))
			secLower := strings.ToLower(strings.TrimSpace(q.Get("security")))
			if secLower == "false" || secLower == "0" || secLower == "off" {
				secLower = "none"
			}
			uuidVal := u.User.Username()
			pathVal := q.Get("path")
			hostHdr := q.Get("host")
			sni := q.Get("sni")
			method := q.Get("encryption")
			node := &ProxyNode{
				ID:          makeNodeID("vmess", host, port, tLower, uuidVal, pathVal, hostHdr, sni, secLower, method),
				Protocol:    "vmess",
				Host:        host,
				Port:        port,
				UUID:        uuidVal,
				Transport:   tLower,
				Path:        pathVal,
				HostHeader:  hostHdr,
				SNI:         sni,
				Security:    secLower,
				Fingerprint: q.Get("fp"),
				Method:      method,
				Remark:      decodeFragment(u.Fragment),
				RawURL:      raw,
			}
			populateInferredGeo(node)
			return node, nil
		}
	}

	// Standard base64-JSON vmess://
	fragRemark := ""
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		fragRemark = decodeFragment(body[idx+1:])
		body = body[:idx]
	}
	decoded, err := decodeBase64Flexible(body)
	if err != nil {
		return nil, fmt.Errorf("decode vmess base64: %w", err)
	}
	var cfg vmessJSON
	if err := json.Unmarshal(decoded, &cfg); err != nil {
		return nil, fmt.Errorf("parse vmess JSON: %w", err)
	}
	cfg.Add = strings.TrimSpace(cfg.Add)
	cfg.ID = strings.TrimSpace(cfg.ID)
	port := parseAnyPort(cfg.Port)
	if cfg.Add == "" || port <= 0 || port > 65535 || cfg.ID == "" {
		return nil, errors.New("vmess JSON missing required add/port/id")
	}
	transport := strings.ToLower(strings.TrimSpace(cfg.Net))
	if transport == "" {
		transport = "tcp"
	}
	secLower := strings.ToLower(strings.TrimSpace(cfg.TLS))
	sni := strings.TrimSpace(cfg.SNI)
	if sni == "" && secLower == "tls" {
		if strings.TrimSpace(cfg.Host) != "" {
			sni = strings.TrimSpace(cfg.Host)
		} else {
			sni = cfg.Add
		}
	}
	remark := strings.TrimSpace(cfg.PS)
	if remark == "" {
		remark = fragRemark
	}
	node := &ProxyNode{
		ID:          makeNodeID("vmess", cfg.Add, port, transport, cfg.ID, cfg.Path, cfg.Host, sni, secLower, cfg.Scy),
		Protocol:    "vmess",
		Host:        cfg.Add,
		Port:        port,
		UUID:        cfg.ID,
		Transport:   transport,
		Path:        cfg.Path,
		HostHeader:  cfg.Host,
		SNI:         sni,
		Security:    secLower,
		Fingerprint: cfg.FP,
		Method:      cfg.Scy,
		Remark:      remark,
		RawURL:      raw,
	}
	populateInferredGeo(node)
	return node, nil
}

// ParseTrojanURL parses a trojan:// URI into a ProxyNode.
func ParseTrojanURL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "trojan://") {
		return nil, errors.New("not a trojan:// URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse trojan URL: %w", err)
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
		if p2, ok := u.User.Password(); ok {
			pass += ":" + p2
		}
	}
	if pass == "" {
		return nil, errors.New("trojan URL missing password")
	}
	host, port, err := parseHostPortParts(u.Host, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	transport := q.Get("type")
	if transport == "" {
		transport = "tcp"
	}
	tLower := strings.ToLower(strings.TrimSpace(transport))
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "tls"
	}
	pathVal := q.Get("path")
	hostHdr := q.Get("host")
	sni := q.Get("sni")
	if sni == "" {
		sni = host
	}
	node := &ProxyNode{
		ID:          makeNodeID("trojan", host, port, tLower, pass, pathVal, hostHdr, sni, sec),
		Protocol:    "trojan",
		Host:        host,
		Port:        port,
		UUID:        pass,
		Password:    pass,
		Transport:   tLower,
		Path:        pathVal,
		HostHeader:  hostHdr,
		SNI:         sni,
		Security:    sec,
		Fingerprint: q.Get("fp"),
		Remark:      decodeFragment(u.Fragment),
		RawURL:      raw,
	}
	populateInferredGeo(node)
	return node, nil
}

// ParseHysteria2URL parses a hysteria2:// or hy2:// URI into a ProxyNode.
func ParseHysteria2URL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "hysteria2://") && !strings.HasPrefix(lower, "hy2://") {
		return nil, errors.New("not a hysteria2:// URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse hysteria2 URL: %w", err)
	}
	auth := ""
	if u.User != nil {
		auth = u.User.Username()
		if p2, ok := u.User.Password(); ok {
			auth += ":" + p2
		}
	}
	host, port, err := parseHostPortParts(u.Host, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = host
	}
	obfsMethod := strings.TrimSpace(q.Get("obfs"))
	obfsPass := q.Get("obfs-password")
	pinSHA := q.Get("pinSHA256")
	node := &ProxyNode{
		ID:         makeNodeID("hysteria2", host, port, "udp", auth, sni, obfsMethod, obfsPass, pinSHA),
		Protocol:   "hysteria2",
		Host:       host,
		Port:       port,
		UUID:       auth,
		Password:   auth,
		Transport:  "udp",
		SNI:        sni,
		Security:   "tls",
		Method:     obfsMethod,
		PublicKey:  obfsPass,
		HostHeader: pinSHA,
		Remark:     decodeFragment(u.Fragment),
		RawURL:     raw,
	}
	populateInferredGeo(node)
	return node, nil
}

// ParseShadowsocksURL parses SIP002 and legacy ss:// URIs into a ProxyNode.
func ParseShadowsocksURL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "ss://") {
		return nil, errors.New("not an ss:// URL")
	}

	rest := raw[len("ss://"):]
	remark := ""
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		remark = decodeFragment(rest[idx+1:])
		rest = rest[:idx]
	}
	// Parse query parameters (including SIP003 plugin) before stripping for host/port extraction.
	plugin := ""
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		rawQuery := rest[idx+1:]
		if vals, qErr := url.ParseQuery(rawQuery); qErr == nil {
			plugin = strings.TrimSpace(vals.Get("plugin"))
		}
		rest = rest[:idx]
	}

	var method, password, hostPort string
	if atIdx := strings.LastIndexByte(rest, '@'); atIdx >= 0 {
		userInfo := rest[:atIdx]
		hostPort = rest[atIdx+1:]
		if strings.Contains(userInfo, ":") {
			parts := strings.SplitN(userInfo, ":", 2)
			method, password = parts[0], parts[1]
			if decM, uErr := url.PathUnescape(method); uErr == nil {
				method = decM
			}
			if decP, uErr := url.PathUnescape(password); uErr == nil {
				password = decP
			}
		} else if decoded, err := decodeBase64Flexible(userInfo); err == nil && strings.Contains(string(decoded), ":") {
			parts := strings.SplitN(string(decoded), ":", 2)
			method, password = parts[0], parts[1]
		} else if decUserInfo, uErr := url.PathUnescape(userInfo); uErr == nil && strings.Contains(decUserInfo, ":") {
			parts := strings.SplitN(decUserInfo, ":", 2)
			method, password = parts[0], parts[1]
		} else {
			return nil, errors.New("invalid ss userinfo format")
		}
	} else {
		decoded, err := decodeBase64Flexible(rest)
		if err != nil {
			return nil, fmt.Errorf("decode legacy ss URI: %w", err)
		}
		decStr := string(decoded)
		at := strings.LastIndexByte(decStr, '@')
		if at < 0 {
			return nil, errors.New("invalid legacy ss URI missing @")
		}
		cred := decStr[:at]
		hostPort = decStr[at+1:]
		parts := strings.SplitN(cred, ":", 2)
		if len(parts) != 2 {
			return nil, errors.New("invalid legacy ss credentials")
		}
		method, password = parts[0], parts[1]
	}

	if slashIdx := strings.IndexByte(hostPort, '/'); slashIdx >= 0 {
		hostPort = hostPort[:slashIdx]
	}

	host, port, err := parseHostPortParts(hostPort, 0)
	if err != nil {
		return nil, err
	}
	method = strings.TrimSpace(method)
	if method == "" {
		return nil, errors.New("ss URL missing encryption method")
	}

	node := &ProxyNode{
		ID:        makeNodeID("shadowsocks", host, port, method, password, plugin),
		Protocol:  "shadowsocks",
		Host:      host,
		Port:      port,
		Method:    method,
		Password:  password,
		UUID:      password,
		Plugin:    plugin,
		Transport: "tcp",
		Remark:    remark,
		RawURL:    raw,
	}
	populateInferredGeo(node)
	return node, nil
}

// ParseSocks5URL parses socks5:// or socks:// URIs into a ProxyNode.
func ParseSocks5URL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "socks5://") && !strings.HasPrefix(lower, "socks://") {
		return nil, errors.New("not a socks5:// URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse socks5 URL: %w", err)
	}
	host, port, err := parseHostPortParts(u.Host, 1080)
	if err != nil {
		return nil, err
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	node := &ProxyNode{
		ID:        makeNodeID("socks5", host, port, user, pass),
		Protocol:  "socks5",
		Host:      host,
		Port:      port,
		Username:  user,
		Password:  pass,
		Transport: "tcp",
		Remark:    decodeFragment(u.Fragment),
		RawURL:    raw,
	}
	populateInferredGeo(node)
	return node, nil
}

// ParseHttpProxyURL parses http:// or https:// proxy URIs into a ProxyNode.
func ParseHttpProxyURL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return nil, errors.New("not an http(s):// proxy URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse http proxy URL: %w", err)
	}
	defPort := 80
	sec := ""
	proto := "http"
	if strings.EqualFold(u.Scheme, "https") {
		defPort = 443
		sec = "tls"
		proto = "https"
	}
	host, port, err := parseHostPortParts(u.Host, defPort)
	if err != nil {
		return nil, err
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	sni := strings.TrimSpace(u.Query().Get("sni"))
	if sni == "" {
		sni = host
	}
	node := &ProxyNode{
		ID:        makeNodeID(proto, host, port, sec, sni, user, pass),
		Protocol:  proto,
		Host:      host,
		Port:      port,
		Username:  user,
		Password:  pass,
		Security:  sec,
		SNI:       sni,
		Transport: "tcp",
		Remark:    decodeFragment(u.Fragment),
		RawURL:    raw,
	}
	populateInferredGeo(node)
	return node, nil
}

// ParseTuicURL parses a tuic:// URI into a ProxyNode.
func ParseTuicURL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "tuic://") {
		return nil, errors.New("not a tuic:// URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse tuic URL: %w", err)
	}
	if u.User == nil {
		return nil, errors.New("tuic URL missing UUID")
	}
	uuid := strings.TrimSpace(u.User.Username())
	if uuid == "" {
		return nil, errors.New("tuic URL missing UUID")
	}
	password, _ := u.User.Password()
	host, port, err := parseHostPortParts(u.Host, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if password == "" {
		password = q.Get("password")
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}
	cc := strings.ToLower(strings.TrimSpace(q.Get("congestion_control")))
	if cc == "" {
		cc = strings.ToLower(strings.TrimSpace(q.Get("congestion-control")))
	}
	udpMode := strings.ToLower(strings.TrimSpace(q.Get("udp_relay_mode")))
	if udpMode == "" {
		udpMode = strings.ToLower(strings.TrimSpace(q.Get("udp-relay-mode")))
	}
	node := &ProxyNode{
		Protocol:    "tuic",
		Host:        host,
		Port:        port,
		UUID:        uuid,
		Password:    password,
		Transport:   "udp",
		SNI:         sni,
		Security:    "tls",
		Fingerprint: strings.TrimSpace(q.Get("fp")),
		Method:      cc,
		Mode:        udpMode,
		Remark:      decodeFragment(u.Fragment),
		RawURL:      raw,
	}
	node.ID = makeNodeIDForNode(*node)
	populateInferredGeo(node)
	if isNodeDisallowed(node) {
		return nil, fmt.Errorf("tuic node rejected by blacklist or broken-host policy: %s (%s)", node.Host, node.CountryCode)
	}
	return node, nil
}

// ParseAnyTLSURL parses an anytls:// URI into a ProxyNode.
func ParseAnyTLSURL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), "anytls://") {
		return nil, errors.New("not an anytls:// URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse anytls URL: %w", err)
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
		if p2, ok := u.User.Password(); ok {
			if pass == "" {
				pass = p2
			} else {
				pass += ":" + p2
			}
		}
	}
	host, port, err := parseHostPortParts(u.Host, 443)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if pass == "" {
		pass = q.Get("password")
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = strings.TrimSpace(q.Get("peer"))
	}
	if sni == "" {
		sni = host
	}
	node := &ProxyNode{
		Protocol:    "anytls",
		Host:        host,
		Port:        port,
		Password:    pass,
		Transport:   "tcp",
		SNI:         sni,
		Security:    "tls",
		Fingerprint: strings.TrimSpace(q.Get("fp")),
		Remark:      decodeFragment(u.Fragment),
		RawURL:      raw,
	}
	node.ID = makeNodeIDForNode(*node)
	populateInferredGeo(node)
	if isNodeDisallowed(node) {
		return nil, fmt.Errorf("anytls node rejected by blacklist or broken-host policy: %s (%s)", node.Host, node.CountryCode)
	}
	return node, nil
}

// ParseProxyLine parses any supported proxy URL scheme into a validated ProxyNode.
func ParseProxyLine(line string) (*ProxyNode, error) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") {
		return nil, errors.New("empty or comment line")
	}
	lower := strings.ToLower(s)
	var (
		node *ProxyNode
		err  error
	)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		node, err = ParseVlessURL(s)
	case strings.HasPrefix(lower, "vmess://"):
		node, err = ParseVmessURL(s)
	case strings.HasPrefix(lower, "trojan://"):
		node, err = ParseTrojanURL(s)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		node, err = ParseHysteria2URL(s)
	case strings.HasPrefix(lower, "tuic://"):
		node, err = ParseTuicURL(s)
	case strings.HasPrefix(lower, "anytls://"):
		node, err = ParseAnyTLSURL(s)
	case strings.HasPrefix(lower, "ss://"):
		node, err = ParseShadowsocksURL(s)
	case strings.HasPrefix(lower, "socks5://"), strings.HasPrefix(lower, "socks://"):
		node, err = ParseSocks5URL(s)
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		node, err = ParseHttpProxyURL(s)
	case strings.HasPrefix(lower, "amneziawg://"),
		strings.HasPrefix(lower, "awg://"),
		strings.HasPrefix(lower, "wireguard://"),
		strings.HasPrefix(lower, "wg://"):
		node, err = ParseAmneziaWGURL(s)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme: %s", s)
	}
	if err != nil {
		return nil, err
	}
	if isNodeDisallowed(node) {
		return nil, fmt.Errorf("node rejected by blacklist or broken-host policy: %s (%s)", node.Host, node.CountryCode)
	}
	return node, nil
}

// ParseSubscriptionBody parses raw subscription content (plaintext lines or base64-encoded list),
// rejecting RU/BY/CN/IR/KP and known broken hosts while keeping all other valid nodes.
func ParseSubscriptionBody(body []byte, sourceURL string) []ProxyNode {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return []ProxyNode{}
	}

	// Check only non-comment lines before deciding whether body is base64-encoded.
	hasScheme := false
	nonComment := make([]string, 0, 16)
	for _, rawLine := range strings.Split(text, "\n") {
		l := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
			continue
		}
		nonComment = append(nonComment, l)
		if strings.Contains(l, "://") {
			hasScheme = true
		}
	}
	if !hasScheme && len(nonComment) > 0 {
		if decoded, err := decodeBase64Flexible(strings.Join(nonComment, "")); err == nil {
			decStr := strings.TrimSpace(string(decoded))
			if strings.Contains(decStr, "://") || (bareFeedScheme(sourceURL) != "" && strings.Contains(decStr, ":")) {
				text = decStr
			}
		}
	}

	lines := strings.Split(text, "\n")
	seen := make(map[string]struct{}, len(lines))
	nodes := make([]ProxyNode, 0, len(lines))
	bareScheme := bareFeedScheme(sourceURL)
	for _, line := range lines {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "//") && !strings.Contains(line, "://") && bareScheme != "" && strings.Contains(line, ":") {
			line = bareScheme + line
		}
		node, err := ParseProxyLine(line)
		if err != nil || node == nil {
			continue
		}
		if sourceURL != "" {
			node.SourceURL = sourceURL
			if node.CountryCode == "" {
				if cc := inferCountryFromSourceURL(sourceURL); cc != "" {
					node.CountryCode = cc
					node.CountryName = countryNameRU(cc)
					node.Flag = codeToFlagEmoji(cc)
				}
			}
		}
		if _, dup := seen[node.ID]; dup {
			continue
		}
		seen[node.ID] = struct{}{}
		nodes = append(nodes, *node)
	}
	return nodes
}

// LoadVerifiedPool loads cached nodes from path, filtering out any blacklisted or broken entries.
func LoadVerifiedPool(path string) ([]ProxyNode, error) {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "verified_overseas_pool.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []ProxyNode{}, nil
		}
		return nil, fmt.Errorf("read verified pool %s: %w", path, err)
	}
	var raw []ProxyNode
	if len(strings.TrimSpace(string(data))) == 0 {
		return []ProxyNode{}, nil
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse verified pool %s: %w", path, err)
	}

	out := make([]ProxyNode, 0, len(raw))
	for i := range raw {
		n := raw[i]
		if n.ID == "" && n.Host != "" && n.Port > 0 {
			n.ID = makeNodeIDForNode(n)
		}
		populateInferredGeo(&n)
		if isNodeDisallowed(&n) {
			continue
		}
		out = append(out, n)
	}
	return out, nil
}

// SaveVerifiedPool atomically writes nodes to path, excluding any blacklisted or broken hosts.
func SaveVerifiedPool(path string, nodes []ProxyNode) error {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "verified_overseas_pool.json")
	}
	filtered := make([]ProxyNode, 0, len(nodes))
	for i := range nodes {
		n := nodes[i]
		populateInferredGeo(&n)
		if isNodeDisallowed(&n) {
			continue
		}
		filtered = append(filtered, n)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create pool dir %s: %w", dir, err)
	}

	payload, err := json.MarshalIndent(filtered, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal verified pool: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".verified_pool_*.tmp")
	if err != nil {
		return fmt.Errorf("create temp verified pool: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
