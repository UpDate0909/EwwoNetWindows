package config

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
)

// Version is the EwwoNet core version, injectable at build time via -ldflags.
var Version = "2.10.266"

// CurrentConfigSchemaVersion is the persisted JSON schema revision for AppConfig migrations.
const CurrentConfigSchemaVersion = 2

// Core pool and discovery target quotas across subsystems.
const (
	TargetUDPNodes         = 8
	TargetAICleanNodes     = 15
	TargetDoHNodes         = 10
	TargetSmartDNSNodes    = 5
	TargetDesyncPoolSize   = 31
	TargetMinSpeedMbps     = 15.0
	TargetMinUploadMbps    = 15.0
	EmergencyMinSpeedMbps  = 1.5
	TargetFastSpeedNodes   = 5
	TargetMaxPingMs        = 300
	Tier0MaxPingMs         = 500
	TargetFastLatencyNodes = 8
	SoftMaxFallbackPingMs  = 1200

	// Comfort bidirectional speed & latency tier thresholds (v2.10.211).
	ComfortMinSpeedMbps  = 8.0
	ComfortMinUploadMbps = 4.0
	ComfortMaxPingMs     = 350
)

// CoreBannedCountries are permanently blacklisted and can never be unbanned.
var CoreBannedCountries = []string{"RU", "BY", "CN", "IR", "KP"}

// DefaultPriorityCountries defines the highest-ranked overseas egress regions.
var DefaultPriorityCountries = []string{"DE", "NL", "FR", "SE", "US", "GB", "AT", "PL", "JP", "FI"}

// DefaultAntigravityAllowedCountries defines the official supported countries/territories
// for Google Antigravity / CloudCode from https://antigravity.google/docs/faq
// (Americas 51 + Europe 47 + Africa 56 + Asia 42 [FAQ summary 43] + Oceania & Antarctica 26 [FAQ summary 27];
// explicitly excluding RU, BY, CN, HK, MO, IR, KP, CU, SY, AF, AD, MC, SM, VA, MD, MM).
// This applies exclusively to Antigravity / Google CloudCode targets and never restricts general internet routing.
var DefaultAntigravityAllowedCountries = []string{
	// Americas (51)
	"AS", "AI", "AG", "AR", "AW", "BS", "BB", "BZ", "BM", "BO",
	"BR", "VG", "CA", "BQ", "KY", "CL", "CO", "CR", "CW", "DM",
	"DO", "EC", "SV", "FK", "GL", "GD", "GT", "GY", "HT", "HN",
	"JM", "MX", "MS", "NI", "PA", "PY", "PE", "PR", "BL", "KN",
	"LC", "PM", "VC", "GS", "SR", "TT", "TC", "US", "UY", "VI",
	"VE",
	// Europe (47)
	"AL", "AM", "AT", "AZ", "BE", "BA", "BG", "HR", "CY", "CZ",
	"DK", "EE", "FO", "FI", "FR", "GE", "DE", "GI", "GR", "GG",
	"HU", "IS", "IE", "IM", "IT", "JE", "XK", "LV", "LI", "LT",
	"LU", "MT", "ME", "NL", "MK", "NO", "PL", "PT", "RO", "RS",
	"SK", "SI", "ES", "SE", "CH", "UA", "GB",
	// Africa (56)
	"DZ", "AO", "BJ", "BW", "BF", "BI", "CV", "CM", "CF", "TD",
	"KM", "CI", "CD", "DJ", "EG", "GQ", "ER", "SZ", "ET", "GA",
	"GM", "GH", "GN", "GW", "KE", "LS", "LR", "LY", "MG", "MW",
	"ML", "MR", "MU", "MA", "MZ", "NA", "NE", "NG", "CG", "RW",
	"SH", "ST", "SN", "SC", "SL", "SO", "ZA", "SS", "SD", "TZ",
	"TG", "TN", "UG", "EH", "ZM", "ZW",
	// Asia (42 listed in FAQ under Asia)
	"BH", "BD", "BT", "IO", "BN", "KH", "CX", "CC", "IN", "ID",
	"IQ", "IL", "JP", "JO", "KZ", "KW", "KG", "LA", "LB", "MY",
	"MV", "MN", "NP", "OM", "PK", "PS", "PH", "QA", "SA", "SG",
	"KR", "LK", "TW", "TJ", "TH", "TL", "TR", "TM", "AE", "UZ",
	"VN", "YE",
	// Oceania and Antarctica (26 listed in FAQ under Oceania and Antarctica)
	"AQ", "AU", "CK", "FJ", "GU", "HM", "KI", "MH", "FM", "NR",
	"NC", "NZ", "NU", "NF", "MP", "PW", "PG", "PN", "WS", "SB",
	"TK", "TO", "TV", "UM", "VU", "WF",
}

// AppConfig represents the EwwoNet configuration persisted in ewwonet_config.json.
type AppConfig struct {
	ConfigSchemaVersion         int      `json:"config_schema_version,omitempty"`
	ProxyPort                   int      `json:"proxy_port"`
	DashboardPort               int      `json:"dashboard_port"`
	MasterEnabled               bool     `json:"master_enabled"`
	OverseasEnabled             bool     `json:"overseas_enabled"`
	TunMode                     bool     `json:"tun_mode"`
	ProxyBrowsers               bool     `json:"proxy_browsers"`
	ProxyApps                   bool     `json:"proxy_apps"`
	AutoStart                   bool     `json:"auto_start"`
	AutoArm                     bool     `json:"auto_arm"`
	YouTubeDesync               bool     `json:"youtube_desync"`
	DiscordDesync               bool     `json:"discord_desync"`
	AIRouting                   bool     `json:"ai_routing"`
	SmartAutoDetect             bool     `json:"smart_auto_detect"`
	AutoSmartDNS                bool     `json:"auto_smart_dns"`
	AutoTakeoverConflicts       bool     `json:"auto_takeover_conflicts"`
	SmartDNSURL                 string   `json:"smart_dns_url"`
	CustomDNSURLs               []string `json:"custom_dns_urls"`
	DNSSourceURLs               []string `json:"dns_source_urls"`
	SelectedCountry             string   `json:"selected_country"`
	PriorityCountries           []string `json:"priority_countries"`
	BlacklistCountries          []string `json:"blacklist_countries"`
	AntigravityAllowedCountries []string `json:"antigravity_allowed_countries"`
	DesyncPreset                string   `json:"desync_preset"`
	DirectApps                  []string `json:"direct_apps"`
	SubscriptionURLs            []string `json:"subscription_urls"`
	CustomProxies               []string `json:"custom_proxies"`
	BlacklistURLs               []string `json:"blacklist_urls"`
}

var (
	mu         sync.RWMutex
	saveMu     sync.Mutex
	globalCfg  = DefaultConfig()
	configPath string
)

// DefaultConfig returns a fresh AppConfig populated with EwwoNet v2.10.266 defaults.
func DefaultConfig() AppConfig {
	return AppConfig{
		ConfigSchemaVersion:         CurrentConfigSchemaVersion,
		ProxyPort:                   9090,
		DashboardPort:               9099,
		MasterEnabled:               true,
		OverseasEnabled:             true,
		TunMode:                     true,
		ProxyBrowsers:               true,
		ProxyApps:                   false,
		AutoStart:                   true,
		AutoArm:                     true,
		YouTubeDesync:               true,
		DiscordDesync:               true,
		AIRouting:                   true,
		SmartAutoDetect:             true,
		AutoSmartDNS:                true,
		AutoTakeoverConflicts:       true,
		SmartDNSURL:                 "",
		CustomDNSURLs:               []string{},
		DNSSourceURLs:               []string{},
		SelectedCountry:             "AUTO",
		PriorityCountries:           append([]string(nil), DefaultPriorityCountries...),
		BlacklistCountries:          append([]string(nil), CoreBannedCountries...),
		AntigravityAllowedCountries: append([]string(nil), DefaultAntigravityAllowedCountries...),
		DesyncPreset:                "split-fake-oob",
		DirectApps:                  []string{},
		SubscriptionURLs:            []string{},
		CustomProxies:               []string{},
		BlacklistURLs:               []string{},
	}
}

func (c AppConfig) clone() AppConfig {
	out := c
	out.CustomDNSURLs = nonNilSlice(c.CustomDNSURLs)
	out.DNSSourceURLs = nonNilSlice(c.DNSSourceURLs)
	out.PriorityCountries = nonNilSlice(c.PriorityCountries)
	out.BlacklistCountries = nonNilSlice(c.BlacklistCountries)
	out.AntigravityAllowedCountries = nonNilSlice(c.AntigravityAllowedCountries)
	out.DirectApps = nonNilSlice(c.DirectApps)
	out.SubscriptionURLs = nonNilSlice(c.SubscriptionURLs)
	out.CustomProxies = nonNilSlice(c.CustomProxies)
	out.BlacklistURLs = nonNilSlice(c.BlacklistURLs)
	return out
}

func nonNilSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func normalizeCountryCode(raw string) string {
	code := strings.ToUpper(strings.TrimSpace(raw))
	if code == "UK" {
		return "GB"
	}
	return code
}

func normalizeCountryList(codes []string) []string {
	seen := make(map[string]struct{}, len(codes))
	out := make([]string, 0, len(codes))
	for _, raw := range codes {
		code := normalizeCountryCode(raw)
		if len(code) != 2 {
			continue
		}
		if _, ok := seen[code]; ok {
			continue
		}
		seen[code] = struct{}{}
		out = append(out, code)
	}
	return out
}

func normalizeStringList(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func normalizeConfig(cfg *AppConfig) {
	if cfg.ProxyPort <= 0 || cfg.ProxyPort > 65535 {
		cfg.ProxyPort = 9090
	}
	if cfg.DashboardPort <= 0 || cfg.DashboardPort > 65535 {
		cfg.DashboardPort = 9099
	}
	if strings.TrimSpace(cfg.DesyncPreset) == "" {
		cfg.DesyncPreset = "split-fake-oob"
	}

	// Ensure core banned countries are always present.
	blacklist := normalizeCountryList(append(append([]string(nil), CoreBannedCountries...), cfg.BlacklistCountries...))
	bannedSet := make(map[string]struct{}, len(blacklist))
	for _, code := range blacklist {
		bannedSet[code] = struct{}{}
	}
	cfg.BlacklistCountries = blacklist

	// Normalize priority countries and strip any blacklisted country.
	rawPriority := cfg.PriorityCountries
	if rawPriority == nil {
		rawPriority = DefaultPriorityCountries
	}
	priority := make([]string, 0, len(rawPriority))
	for _, code := range normalizeCountryList(rawPriority) {
		if _, banned := bannedSet[code]; banned {
			continue
		}
		priority = append(priority, code)
	}
	cfg.PriorityCountries = priority

	// Normalize Antigravity allowed countries and strip any blacklisted country.
	rawAG := cfg.AntigravityAllowedCountries
	if rawAG == nil {
		rawAG = DefaultAntigravityAllowedCountries
	}
	agAllowed := make([]string, 0, len(rawAG))
	for _, code := range normalizeCountryList(rawAG) {
		if _, banned := bannedSet[code]; banned {
			continue
		}
		agAllowed = append(agAllowed, code)
	}
	cfg.AntigravityAllowedCountries = agAllowed

	sel := strings.ToUpper(strings.TrimSpace(cfg.SelectedCountry))
	if sel == "" {
		sel = "AUTO"
	}
	if sel != "AUTO" {
		sel = normalizeCountryCode(sel)
		if _, banned := bannedSet[sel]; banned {
			sel = "AUTO"
		}
	}
	cfg.SelectedCountry = sel

	// Normalize direct apps canonically.
	directApps := make([]string, 0, len(cfg.DirectApps))
	directSeen := make(map[string]struct{}, len(cfg.DirectApps))
	for _, app := range cfg.DirectApps {
		canon := CanonicalAppName(app)
		if canon == "" {
			continue
		}
		if _, ok := directSeen[canon]; ok {
			continue
		}
		directSeen[canon] = struct{}{}
		directApps = append(directApps, canon)
	}
	cfg.DirectApps = directApps

	cfg.SubscriptionURLs = normalizeStringList(cfg.SubscriptionURLs)
	cfg.CustomProxies = normalizeStringList(cfg.CustomProxies)
	cfg.BlacklistURLs = normalizeStringList(cfg.BlacklistURLs)

	customDNS := make([]string, 0, len(cfg.CustomDNSURLs))
	customDNSSeen := make(map[string]struct{}, len(cfg.CustomDNSURLs))
	for _, raw := range cfg.CustomDNSURLs {
		kind, cleanURL, err := normalizeCustomDNSEntryWithList(raw, cfg.BlacklistCountries)
		if err != nil {
			continue
		}
		entry := kind + "|" + cleanURL
		if _, ok := customDNSSeen[entry]; ok {
			continue
		}
		customDNSSeen[entry] = struct{}{}
		customDNS = append(customDNS, entry)
	}
	cfg.CustomDNSURLs = customDNS

	dnsSources := make([]string, 0, len(cfg.DNSSourceURLs))
	dnsSourceSeen := make(map[string]struct{}, len(cfg.DNSSourceURLs))
	for _, raw := range cfg.DNSSourceURLs {
		cleanURL, err := ValidateSmartDNSURL(raw)
		if err != nil || cleanURL == "" {
			continue
		}
		if u, parseErr := url.Parse(cleanURL); parseErr != nil || cfg.IsBlacklistedDNSHost(u.Hostname()) {
			continue
		}
		if _, ok := dnsSourceSeen[cleanURL]; ok {
			continue
		}
		dnsSourceSeen[cleanURL] = struct{}{}
		dnsSources = append(dnsSources, cleanURL)
	}
	cfg.DNSSourceURLs = dnsSources

	if cleanDNS, err := ValidateSmartDNSURL(cfg.SmartDNSURL); err == nil {
		if cleanDNS != "" {
			if u, parseErr := url.Parse(cleanDNS); parseErr == nil && cfg.IsBlacklistedDNSHost(u.Hostname()) {
				cleanDNS = ""
			}
		}
		cfg.SmartDNSURL = cleanDNS
	} else {
		cfg.SmartDNSURL = ""
	}
}

var coreBannedDNSTLDs = []string{"ru", "su", "xn--p1ai"}

// IsBlacklistedDNSHost returns true if host belongs to .ru, .su, .xn--p1ai (.рф),
// CoreBannedCountries (RU, BY, CN, IR, KP), or dynamically configured BlacklistCountries.
func IsBlacklistedDNSHost(host string) bool {
	mu.RLock()
	extra := globalCfg.BlacklistCountries
	mu.RUnlock()
	return isBlacklistedDNSHostWithList(host, extra)
}

// IsBlacklistedDNSHost checks if host belongs to .ru, .su, .xn--p1ai (.рф),
// CoreBannedCountries, or this config's BlacklistCountries.
func (c AppConfig) IsBlacklistedDNSHost(host string) bool {
	return isBlacklistedDNSHostWithList(host, c.BlacklistCountries)
}

func isBlacklistedDNSHostWithList(host string, extra []string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
	if h == "" {
		return false
	}
	for _, tld := range coreBannedDNSTLDs {
		if h == tld || strings.HasSuffix(h, "."+tld) {
			return true
		}
	}
	for _, code := range CoreBannedCountries {
		tld := strings.ToLower(strings.TrimSpace(code))
		if tld != "" && (h == tld || strings.HasSuffix(h, "."+tld)) {
			return true
		}
	}
	for _, code := range extra {
		tld := strings.ToLower(strings.TrimSpace(code))
		if tld != "" && (h == tld || strings.HasSuffix(h, "."+tld)) {
			return true
		}
	}
	return false
}

// NormalizeCustomDNSEntry parses and validates a custom DNS entry in the form
// "doh|https://...", "smartdns|https://...", or bare "https://..." (defaulting to "smartdns").
// Entries pointing to blacklisted country hostnames or non-HTTPS URLs are rejected.
func NormalizeCustomDNSEntry(raw string) (kind string, cleanURL string, err error) {
	mu.RLock()
	extra := globalCfg.BlacklistCountries
	mu.RUnlock()
	return normalizeCustomDNSEntryWithList(raw, extra)
}

func normalizeCustomDNSEntryWithList(raw string, blacklist []string) (kind string, cleanURL string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", errors.New("empty DNS entry")
	}

	kind = "smartdns"
	urlPart := trimmed
	if idx := strings.IndexByte(trimmed, '|'); idx >= 0 {
		prefix := strings.ToLower(strings.TrimSpace(trimmed[:idx]))
		urlPart = strings.TrimSpace(trimmed[idx+1:])
		if prefix != "doh" && prefix != "smartdns" {
			return "", "", fmt.Errorf("invalid DNS kind %q: must be doh or smartdns", prefix)
		}
		kind = prefix
	}

	cleanURL, err = ValidateSmartDNSURL(urlPart)
	if err != nil || cleanURL == "" {
		if err != nil {
			return "", "", err
		}
		return "", "", errors.New("empty DNS URL")
	}

	u, err := url.Parse(cleanURL)
	if err != nil {
		return "", "", err
	}
	if isBlacklistedDNSHostWithList(u.Hostname(), blacklist) {
		return "", "", fmt.Errorf("rejected blacklisted country DNS hostname %q", u.Hostname())
	}
	return kind, cleanURL, nil
}

// ValidateSmartDNSURL trims raw and verifies that any non-empty SmartDNS DoH URL
// uses the https:// scheme with a non-empty host. Empty strings are accepted to clear SmartDNS.
func ValidateSmartDNSURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" || strings.TrimSpace(u.Hostname()) == "" {
		return "", fmt.Errorf("invalid SmartDNS URL %q: must be a valid https:// URL with non-empty host", raw)
	}
	return trimmed, nil
}

// Load reads configuration from path, sets the global config, and persists defaults if missing.
func Load(path string) (AppConfig, error) {
	if strings.TrimSpace(path) == "" {
		path = "ewwonet_config.json"
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}

	saveMu.Lock()
	defer saveMu.Unlock()
	mu.Lock()
	defer mu.Unlock()

	data, err := os.ReadFile(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			def := DefaultConfig()
			normalizeConfig(&def)
			if saveErr := SaveAtomic(absPath, def); saveErr != nil {
				return def, saveErr
			}
			globalCfg = def.clone()
			configPath = absPath
			return def, nil
		}
		return AppConfig{}, fmt.Errorf("read config %s: %w", absPath, err)
	}

	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cfg := DefaultConfig()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return AppConfig{}, fmt.Errorf("parse config %s: %w", absPath, err)
	}
	var probe struct {
		ConfigSchemaVersion *int  `json:"config_schema_version"`
		SmartAutoDetect     *bool `json:"smart_auto_detect"`
		AutoSmartDNS        *bool `json:"auto_smart_dns"`
	}
	rawSchemaVer := 0
	if err := json.Unmarshal(data, &probe); err == nil {
		if probe.ConfigSchemaVersion != nil {
			rawSchemaVer = *probe.ConfigSchemaVersion
		}
		if probe.SmartAutoDetect == nil {
			cfg.SmartAutoDetect = true
		} else {
			cfg.SmartAutoDetect = *probe.SmartAutoDetect
		}
		if probe.AutoSmartDNS == nil {
			cfg.AutoSmartDNS = true
		} else {
			cfg.AutoSmartDNS = *probe.AutoSmartDNS
		}
	}
	needsMigrationSave := false
	if rawSchemaVer < CurrentConfigSchemaVersion {
		cfg.AutoTakeoverConflicts = true
		cfg.ConfigSchemaVersion = CurrentConfigSchemaVersion
		needsMigrationSave = true
	} else {
		cfg.ConfigSchemaVersion = rawSchemaVer
	}
	normalizeConfig(&cfg)
	if needsMigrationSave {
		if saveErr := SaveAtomic(absPath, cfg); saveErr != nil {
			globalCfg = cfg.clone()
			configPath = absPath
			return cfg.clone(), saveErr
		}
	}

	globalCfg = cfg.clone()
	configPath = absPath

	return cfg.clone(), nil
}

// SetConfigPath sets the persistence path used by Update without reading from disk.
func SetConfigPath(path string) {
	trimmed := strings.TrimSpace(path)
	if trimmed != "" {
		if absPath, err := filepath.Abs(trimmed); err == nil {
			trimmed = absPath
		}
	}
	saveMu.Lock()
	defer saveMu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	configPath = trimmed
}

// Get returns a thread-safe deep copy of the active global configuration.
func Get() AppConfig {
	mu.RLock()
	defer mu.RUnlock()
	return globalCfg.clone()
}

// Update mutates the global configuration, normalizes it, and atomically saves if a path is configured.
// Disk writes are serialized via saveMu without holding mu so concurrent Get() readers never stall on disk I/O.
func Update(fn func(*AppConfig)) error {
	if fn == nil {
		return nil
	}

	saveMu.Lock()
	defer saveMu.Unlock()

	mu.RLock()
	next := globalCfg.clone()
	path := configPath
	mu.RUnlock()

	fn(&next)
	normalizeConfig(&next)

	if path != "" {
		if err := SaveAtomic(path, next); err != nil {
			return err
		}
	}

	mu.Lock()
	globalCfg = next.clone()
	mu.Unlock()
	return nil
}

// SaveAtomic writes cfg to a temporary file in the same directory as path and renames it atomically.
func SaveAtomic(path string, cfg AppConfig) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("config path is empty")
	}
	normalizeConfig(&cfg)

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create config dir %s: %w", dir, err)
	}

	payload, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	payload = append(payload, '\n')

	tmpFile, err := os.CreateTemp(dir, ".ewwonet_config_*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp config to %s: %w", path, err)
	}
	cleanup = false
	return nil
}

// IsCountryBanned returns true if code is in CoreBannedCountries or configured BlacklistCountries.
// There is strictly NO country whitelist.
func IsCountryBanned(code string) bool {
	mu.RLock()
	cfg := globalCfg
	mu.RUnlock()
	return cfg.IsCountryBanned(code)
}

// IsCountryBanned checks if code is blacklisted in this config (always includes RU, BY, CN, IR, KP).
func (c AppConfig) IsCountryBanned(code string) bool {
	norm := normalizeCountryCode(code)
	if norm == "" {
		return false
	}
	for _, b := range CoreBannedCountries {
		if norm == b {
			return true
		}
	}
	for _, b := range c.BlacklistCountries {
		if norm == normalizeCountryCode(b) {
			return true
		}
	}
	return false
}

// IsCountryPriority returns true if code is in PriorityCountries and not blacklisted.
func IsCountryPriority(code string) bool {
	mu.RLock()
	cfg := globalCfg
	mu.RUnlock()
	return cfg.IsCountryPriority(code)
}

// IsCountryPriority checks if code is in this config's PriorityCountries and not banned.
func (c AppConfig) IsCountryPriority(code string) bool {
	norm := normalizeCountryCode(code)
	if norm == "" || c.IsCountryBanned(norm) {
		return false
	}
	for _, p := range c.PriorityCountries {
		if norm == normalizeCountryCode(p) {
			return true
		}
	}
	return false
}

// GetCountryPriorityRank returns 0..N-1 for priority countries, 1000 for other non-banned countries, and -1 for banned countries.
func GetCountryPriorityRank(code string) int {
	mu.RLock()
	cfg := globalCfg
	mu.RUnlock()
	return cfg.GetCountryPriorityRank(code)
}

// GetCountryPriorityRank returns 0..N-1 for priority countries, 1000 for any other non-banned country, and -1 for banned.
func (c AppConfig) GetCountryPriorityRank(code string) int {
	norm := normalizeCountryCode(code)
	if c.IsCountryBanned(norm) {
		return -1
	}
	for idx, p := range c.PriorityCountries {
		if norm == normalizeCountryCode(p) {
			return idx
		}
	}
	return 1000
}

// IsAntigravityCountryAllowed returns true if code is not banned and is allowed for
// Google Antigravity / CloudCode endpoints according to the active global configuration.
func IsAntigravityCountryAllowed(code string) bool {
	mu.RLock()
	cfg := globalCfg
	mu.RUnlock()
	return cfg.IsAntigravityCountryAllowed(code)
}

// IsAntigravityCountryAllowed checks if code is permitted for Google Antigravity / CloudCode
// targets. Blacklisted countries are ALWAYS checked first and rejected.
func (c AppConfig) IsAntigravityCountryAllowed(code string) bool {
	norm := normalizeCountryCode(code)
	if len(norm) != 2 || c.IsCountryBanned(norm) {
		return false
	}
	allowed := c.AntigravityAllowedCountries
	if len(allowed) == 0 {
		allowed = DefaultAntigravityAllowedCountries
	}
	for _, entry := range allowed {
		if norm == normalizeCountryCode(entry) {
			return true
		}
	}
	return false
}

// aiServiceRestrictedRegions lists non-blacklist territories (e.g., HK/MO/sanctioned) where
// major AI APIs (Gemini, Claude, OpenAI) enforce regional blocks despite open general web access.
var aiServiceRestrictedRegions = map[string]struct{}{
	"HK": {}, "MO": {}, "CU": {}, "SY": {}, "AF": {}, "MM": {},
}

// IsServiceCountryAllowed checks whether country code is allowed for the specified service
// ("antigravity", "gemini", "claude", "openai", or "" for general Zero-Whitelist web routing).
func IsServiceCountryAllowed(service, code string) bool {
	mu.RLock()
	cfg := globalCfg
	mu.RUnlock()
	return cfg.IsServiceCountryAllowed(service, code)
}

// IsServiceCountryAllowed checks per-service country eligibility while preserving strict
// Zero-Whitelist behavior for general web/browser traffic and enforcing CoreBannedCountries everywhere.
func (c AppConfig) IsServiceCountryAllowed(service, code string) bool {
	norm := normalizeCountryCode(code)
	if norm != "" && c.IsCountryBanned(norm) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "antigravity":
		return c.IsAntigravityCountryAllowed(norm)
	case "gemini", "google_ai", "claude", "openai":
		if _, restricted := aiServiceRestrictedRegions[norm]; restricted {
			return false
		}
		return true
	default:
		// General web / YouTube / sites: strictly blacklist-only (Zero Whitelist).
		return true
	}
}

// CanonicalAppName resolves .lnk shortcuts if needed, extracts the executable basename,
// lowercases it, and ensures an .exe suffix for bare process names.
func CanonicalAppName(input string) string {
	s := strings.TrimSpace(input)
	s = strings.Trim(s, `"'`)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}

	if strings.HasSuffix(strings.ToLower(s), ".lnk") {
		if target, err := ResolveShortcutTarget(s); err == nil && strings.TrimSpace(target) != "" {
			s = target
		}
	}

	return canonicalAppNameNoDisk(s)
}

func canonicalAppNameNoDisk(input string) string {
	s := strings.TrimSpace(input)
	s = strings.Trim(s, `"'`)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Normalize both Windows and POSIX separators before taking the base name.
	s = strings.ReplaceAll(s, "\\", "/")
	base := filepath.Base(s)
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == "/" {
		return ""
	}
	lower := strings.ToLower(base)
	if !strings.HasSuffix(lower, ".exe") && filepath.Ext(lower) == "" {
		lower += ".exe"
	}
	return lower
}

// ResolveShortcutTarget parses a Windows .lnk (MS-SHLLINK) binary shortcut and returns its target path.
func ResolveShortcutTarget(lnkPath string) (string, error) {
	cleaned := strings.TrimSpace(strings.Trim(lnkPath, `"'`))
	if cleaned == "" {
		return "", errors.New("empty shortcut path")
	}
	if !strings.HasSuffix(strings.ToLower(cleaned), ".lnk") {
		return cleaned, nil
	}

	data, err := os.ReadFile(cleaned)
	if err != nil {
		return "", fmt.Errorf("read shortcut %s: %w", cleaned, err)
	}
	if len(data) < 76 {
		return "", errors.New("shortcut file too small")
	}
	headerSize := binary.LittleEndian.Uint32(data[0:4])
	if headerSize != 0x4C {
		return "", fmt.Errorf("invalid lnk header size: 0x%x", headerSize)
	}

	linkFlags := binary.LittleEndian.Uint32(data[20:24])
	const (
		flagHasLinkTargetIDList = 0x00000001
		flagHasLinkInfo         = 0x00000002
		flagHasName             = 0x00000004
		flagHasRelativePath     = 0x00000008
		flagHasWorkingDir       = 0x00000010
		flagIsUnicode           = 0x00000080
	)

	pos := 76
	if linkFlags&flagHasLinkTargetIDList != 0 {
		if pos+2 > len(data) {
			return "", errors.New("truncated lnk IDList")
		}
		idListSize := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		pos += 2 + idListSize
		if pos > len(data) {
			return "", errors.New("lnk IDList out of bounds")
		}
	}

	if linkFlags&flagHasLinkInfo != 0 {
		if pos+28 > len(data) {
			return "", errors.New("truncated lnk LinkInfo")
		}
		linkInfoStart := pos
		linkInfoSize := int(binary.LittleEndian.Uint32(data[pos : pos+4]))
		linkInfoHeaderSize := binary.LittleEndian.Uint32(data[pos+4 : pos+8])
		linkInfoFlags := binary.LittleEndian.Uint32(data[pos+8 : pos+12])
		linkInfoEnd := linkInfoStart + linkInfoSize
		if linkInfoSize < 28 || linkInfoEnd > len(data) {
			return "", errors.New("invalid lnk LinkInfo size")
		}

		if linkInfoFlags&0x01 != 0 {
			if linkInfoHeaderSize >= 0x24 && pos+36 <= linkInfoEnd {
				localBaseUniOff := int(binary.LittleEndian.Uint32(data[pos+28 : pos+32]))
				suffixUniOff := int(binary.LittleEndian.Uint32(data[pos+32 : pos+36]))
				if localBaseUniOff > 0 && linkInfoStart+localBaseUniOff < linkInfoEnd {
					base := readNullTermUTF16LE(data[linkInfoStart+localBaseUniOff : linkInfoEnd])
					var suffix string
					if suffixUniOff > 0 && linkInfoStart+suffixUniOff < linkInfoEnd {
						suffix = readNullTermUTF16LE(data[linkInfoStart+suffixUniOff : linkInfoEnd])
					}
					if target := joinLinkBaseAndSuffix(base, suffix); target != "" {
						return target, nil
					}
				}
			}

			localBaseOff := int(binary.LittleEndian.Uint32(data[pos+16 : pos+20]))
			suffixOff := int(binary.LittleEndian.Uint32(data[pos+24 : pos+28]))
			if localBaseOff > 0 && linkInfoStart+localBaseOff < linkInfoEnd {
				base := readNullTermASCII(data[linkInfoStart+localBaseOff : linkInfoEnd])
				var suffix string
				if suffixOff > 0 && linkInfoStart+suffixOff < linkInfoEnd {
					suffix = readNullTermASCII(data[linkInfoStart+suffixOff : linkInfoEnd])
				}
				if target := joinLinkBaseAndSuffix(base, suffix); target != "" {
					return target, nil
				}
			}
		}
		pos = linkInfoEnd
	}

	// Fallback to StringData RelativePath + WorkingDir if LinkInfo was absent.
	isUnicode := (linkFlags & flagIsUnicode) != 0
	var relPath, workDir string
	readStringData := func() string {
		if pos+2 > len(data) {
			return ""
		}
		charCount := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		pos += 2
		byteLen := charCount
		if isUnicode {
			byteLen *= 2
		}
		if pos+byteLen > len(data) {
			pos = len(data)
			return ""
		}
		raw := data[pos : pos+byteLen]
		pos += byteLen
		if isUnicode {
			return decodeUTF16LE(raw)
		}
		return string(raw)
	}

	if linkFlags&flagHasName != 0 {
		_ = readStringData()
	}
	if linkFlags&flagHasRelativePath != 0 {
		relPath = readStringData()
	}
	if linkFlags&flagHasWorkingDir != 0 {
		workDir = readStringData()
	}
	if relPath != "" {
		if workDir != "" && !filepath.IsAbs(relPath) && !strings.Contains(relPath, ":") {
			return filepath.Clean(workDir + `\` + relPath), nil
		}
		return relPath, nil
	}
	return "", errors.New("shortcut target path not found")
}

func joinLinkBaseAndSuffix(base, suffix string) string {
	base = strings.TrimSpace(base)
	suffix = strings.TrimSpace(suffix)
	if base == "" {
		return suffix
	}
	if suffix == "" {
		return base
	}
	if strings.HasSuffix(base, `\`) || strings.HasSuffix(base, `/`) {
		return base + suffix
	}
	return base + `\` + suffix
}

func readNullTermASCII(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

func readNullTermUTF16LE(b []byte) string {
	n := len(b) - (len(b) % 2)
	u := make([]uint16, 0, n/2)
	for i := 0; i+1 < n; i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

func decodeUTF16LE(b []byte) string {
	n := len(b) - (len(b) % 2)
	u := make([]uint16, 0, n/2)
	for i := 0; i+1 < n; i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u))
}

// IsAppDirect returns true if exeName matches an app in DirectApps.
func IsAppDirect(exeName string) bool {
	canon := CanonicalAppName(exeName)
	if canon == "" {
		return false
	}
	mu.RLock()
	defer mu.RUnlock()
	for _, app := range globalCfg.DirectApps {
		if strings.EqualFold(canonicalAppNameNoDisk(app), canon) {
			return true
		}
	}
	return false
}

// AddDirectApp normalizes appOrPath (resolving .lnk if applicable) and adds it to DirectApps.
func AddDirectApp(appOrPath string) error {
	canon := CanonicalAppName(appOrPath)
	if canon == "" {
		return errors.New("invalid or empty application name")
	}
	return Update(func(cfg *AppConfig) {
		for _, existing := range cfg.DirectApps {
			if strings.EqualFold(existing, canon) {
				return
			}
		}
		cfg.DirectApps = append(cfg.DirectApps, canon)
	})
}

// RemoveDirectApp removes the matching canonical app name from DirectApps.
func RemoveDirectApp(appOrPath string) error {
	canon := CanonicalAppName(appOrPath)
	if canon == "" {
		return errors.New("invalid or empty application name")
	}
	return Update(func(cfg *AppConfig) {
		filtered := make([]string, 0, len(cfg.DirectApps))
		for _, existing := range cfg.DirectApps {
			if !strings.EqualFold(existing, canon) {
				filtered = append(filtered, existing)
			}
		}
		cfg.DirectApps = filtered
	})
}

// AddCustomProxy adds a proxy URI to CustomProxies if non-empty and not already present.
func AddCustomProxy(proxyURL string) error {
	trimmed := strings.TrimSpace(proxyURL)
	if trimmed == "" {
		return errors.New("proxy URL is empty")
	}
	return Update(func(cfg *AppConfig) {
		for _, existing := range cfg.CustomProxies {
			if existing == trimmed {
				return
			}
		}
		cfg.CustomProxies = append(cfg.CustomProxies, trimmed)
	})
}

// RemoveCustomProxy removes a custom proxy matching target (raw URL, normalized proto_host:port,
// legacy base64 vmess:// or ss:// endpoints, or bare host:port).
func RemoveCustomProxy(target string) error {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return errors.New("proxy key or URL is empty")
	}
	targetTokens := customProxyMatchTokens(trimmed, false)
	return Update(func(cfg *AppConfig) {
		filtered := make([]string, 0, len(cfg.CustomProxies))
		for _, existing := range cfg.CustomProxies {
			if existing == trimmed {
				continue
			}
			existingTokens := customProxyMatchTokens(existing, true)
			if customProxyTokensMatch(existingTokens, targetTokens) {
				continue
			}
			filtered = append(filtered, existing)
		}
		cfg.CustomProxies = filtered
	})
}

func customProxyTokensMatch(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if strings.EqualFold(x, y) {
				return true
			}
		}
	}
	return false
}

func normalizeProxySchemeAlias(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "hy2", "hysteria2":
		return "hysteria2"
	case "ss", "shadowsocks":
		return "shadowsocks"
	case "socks", "socks5":
		return "socks5"
	case "http":
		return "http"
	case "https":
		return "https"
	case "vless":
		return "vless"
	case "vmess":
		return "vmess"
	case "trojan":
		return "trojan"
	default:
		return strings.ToLower(strings.TrimSpace(scheme))
	}
}

func defaultProxyPortForScheme(proto string) int {
	switch proto {
	case "vless", "vmess", "trojan", "hysteria2", "https":
		return 443
	case "http":
		return 80
	case "socks5":
		return 1080
	default:
		return 0
	}
}

func decodeBase64ConfigFlexible(s string) ([]byte, error) {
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

func splitProxyHostPort(hostPort string, defPort int) (string, int, bool) {
	hp := strings.TrimSpace(hostPort)
	if hp == "" {
		return "", 0, false
	}
	if h, pStr, err := net.SplitHostPort(hp); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
			return strings.Trim(h, "[]"), p, true
		}
		return "", 0, false
	}
	if defPort > 0 && !strings.Contains(hp, ":") {
		return strings.Trim(hp, "[]"), defPort, true
	}
	// Bare bracketed IPv6 without port e.g. "[2001:db8::1]"
	if defPort > 0 && strings.HasPrefix(hp, "[") && strings.HasSuffix(hp, "]") {
		return strings.Trim(hp, "[]"), defPort, true
	}
	return "", 0, false
}

func appendProxyEndpointTokens(out []string, proto, host string, port int, includeBareHostPort bool) []string {
	bareHost := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if bareHost == "" || port <= 0 || port > 65535 {
		return out
	}
	hpBare := fmt.Sprintf("%s:%d", bareHost, port)
	hpJoined := net.JoinHostPort(bareHost, strconv.Itoa(port))
	if includeBareHostPort || proto == "" {
		out = append(out, hpBare)
		if hpJoined != hpBare {
			out = append(out, hpJoined)
		}
	}
	if proto != "" {
		out = append(out,
			fmt.Sprintf("%s_%s", proto, hpBare),
			fmt.Sprintf("%s_%s_%d", proto, bareHost, port),
		)
		if hpJoined != hpBare {
			out = append(out, fmt.Sprintf("%s_%s", proto, hpJoined))
		}
	}
	return out
}

func customProxyMatchTokens(raw string, includeBareHostPort bool) []string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	tokens := []string{s}
	lower := strings.ToLower(s)

	// Handle key format like "hy2_host:443", "ss_host:8388", "socks_host:1080".
	if !strings.Contains(s, "://") {
		if idx := strings.IndexByte(s, '_'); idx > 0 {
			prefix := normalizeProxySchemeAlias(s[:idx])
			rest := s[idx+1:]
			tokens = append(tokens, prefix+"_"+rest)
			if h, p, ok := splitProxyHostPort(rest, defaultProxyPortForScheme(prefix)); ok {
				tokens = appendProxyEndpointTokens(tokens, prefix, h, p, includeBareHostPort)
			}
		} else if h, p, ok := splitProxyHostPort(s, 0); ok {
			tokens = appendProxyEndpointTokens(tokens, "", h, p, true)
		}
		return tokens
	}

	// Legacy base64-JSON vmess://
	if strings.HasPrefix(lower, "vmess://") {
		body := s[len("vmess://"):]
		if !strings.Contains(body, "@") || strings.HasPrefix(body, "ey") {
			if frag := strings.IndexByte(body, '#'); frag >= 0 {
				body = body[:frag]
			}
			if decoded, err := decodeBase64ConfigFlexible(body); err == nil {
				var vj struct {
					Add  string `json:"add"`
					Port any    `json:"port"`
				}
				if json.Unmarshal(decoded, &vj) == nil && strings.TrimSpace(vj.Add) != "" {
					var p int
					switch v := vj.Port.(type) {
					case float64:
						p = int(v)
					case int:
						p = v
					case string:
						p, _ = strconv.Atoi(strings.TrimSpace(v))
					}
					if p <= 0 {
						p = 443
					}
					return appendProxyEndpointTokens(tokens, "vmess", vj.Add, p, includeBareHostPort)
				}
			}
		}
	}

	// SIP002 or legacy base64 ss://
	if strings.HasPrefix(lower, "ss://") {
		rest := s[len("ss://"):]
		if idx := strings.IndexByte(rest, '#'); idx >= 0 {
			rest = rest[:idx]
		}
		if idx := strings.IndexByte(rest, '?'); idx >= 0 {
			rest = rest[:idx]
		}
		var hostPort string
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			hostPort = rest[at+1:]
		} else if decoded, err := decodeBase64ConfigFlexible(rest); err == nil {
			decStr := string(decoded)
			if at := strings.LastIndexByte(decStr, '@'); at >= 0 {
				hostPort = decStr[at+1:]
			}
		}
		if h, p, ok := splitProxyHostPort(hostPort, 0); ok {
			return appendProxyEndpointTokens(tokens, "shadowsocks", h, p, includeBareHostPort)
		}
	}

	if u, err := url.Parse(s); err == nil && u.Host != "" {
		proto := normalizeProxySchemeAlias(u.Scheme)
		defPort := defaultProxyPortForScheme(proto)
		if h, p, ok := splitProxyHostPort(u.Host, defPort); ok {
			tokens = appendProxyEndpointTokens(tokens, proto, h, p, includeBareHostPort)
		} else {
			tokens = append(tokens, fmt.Sprintf("%s_%s", proto, u.Host))
			if includeBareHostPort {
				tokens = append(tokens, u.Host)
			}
		}
	}
	return tokens
}

// AddSubscriptionURL validates and adds an HTTP/HTTPS subscription source URL.
func AddSubscriptionURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid subscription URL: %q", rawURL)
	}
	return Update(func(cfg *AppConfig) {
		for _, existing := range cfg.SubscriptionURLs {
			if existing == trimmed {
				return
			}
		}
		cfg.SubscriptionURLs = append(cfg.SubscriptionURLs, trimmed)
	})
}

// RemoveSubscriptionURL removes a subscription URL from SubscriptionURLs.
func RemoveSubscriptionURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("subscription URL is empty")
	}
	return Update(func(cfg *AppConfig) {
		filtered := make([]string, 0, len(cfg.SubscriptionURLs))
		for _, existing := range cfg.SubscriptionURLs {
			if existing != trimmed {
				filtered = append(filtered, existing)
			}
		}
		cfg.SubscriptionURLs = filtered
	})
}
