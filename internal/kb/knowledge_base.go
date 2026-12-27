package kb

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/dns"
)

// KBRecord represents a domain/service routing knowledge entry persisted in knowledge_base.json.
type KBRecord struct {
	ID                       string            `json:"id"`
	Name                     string            `json:"name"`
	Category                 string            `json:"category"`
	Domains                  []string          `json:"domains"`
	RelatedAPIs              []string          `json:"related_apis,omitempty"`
	RequiredProtocols        []string          `json:"required_protocols,omitempty"`
	AppType                  string            `json:"app_type"`
	RoutingPolicy            string            `json:"routing_policy"`
	ConnectionMethod         string            `json:"connection_method"`
	VerifiedOverseasExit     string            `json:"verified_overseas_exit,omitempty"`
	IsLocked                 bool              `json:"is_locked,omitempty"`
	LastSuccessTime          string            `json:"last_success_time,omitempty"`
	LastTestedTime           string            `json:"last_tested_time,omitempty"`
	SuccessCount             int               `json:"success_count"`
	FailCount                int               `json:"fail_count"`
	OptimalParams            map[string]string `json:"optimal_params,omitempty"`
	PreviousSuccessfulConfig string            `json:"previous_successful_config,omitempty"`
}

func (r KBRecord) clone() KBRecord {
	out := r
	if r.Domains != nil {
		out.Domains = append([]string(nil), r.Domains...)
	} else {
		out.Domains = []string{}
	}
	if r.RelatedAPIs != nil {
		out.RelatedAPIs = append([]string(nil), r.RelatedAPIs...)
	}
	if r.RequiredProtocols != nil {
		out.RequiredProtocols = append([]string(nil), r.RequiredProtocols...)
	}
	if r.OptimalParams != nil {
		out.OptimalParams = make(map[string]string, len(r.OptimalParams))
		for k, v := range r.OptimalParams {
			out.OptimalParams[k] = v
		}
	}
	return out
}

// KnowledgeBase manages thread-safe domain routing knowledge records.
type KnowledgeBase struct {
	mu      sync.RWMutex
	saveMu  sync.Mutex
	path    string
	records []KBRecord
}

var defaultKB = NewKnowledgeBase()

// NewKnowledgeBase returns an empty in-memory KnowledgeBase.
func NewKnowledgeBase() *KnowledgeBase {
	return &KnowledgeBase{
		records: []KBRecord{},
	}
}

// Init loads the global KnowledgeBase from path (e.g. data/knowledge_base.json).
func Init(path string) error {
	return defaultKB.Load(path)
}

// Lookup queries the global KnowledgeBase for a domain.
func Lookup(domain string) (KBRecord, bool) {
	return defaultKB.Lookup(domain)
}

// RecordSuccess records a successful connection in the global KnowledgeBase.
func RecordSuccess(domain, policy, method, exitCountry string) {
	defaultKB.RecordSuccess(domain, policy, method, exitCountry)
}

// RecordFailure records a failed connection attempt in the global KnowledgeBase.
func RecordFailure(domain string) {
	defaultKB.RecordFailure(domain)
}

// GetAllRecords returns all records from the global KnowledgeBase.
func GetAllRecords() []KBRecord {
	return defaultKB.GetAllRecords()
}

// Save persists the global KnowledgeBase atomically to its configured path.
func Save() error {
	return defaultKB.Save()
}

// SetDomainDecision creates or updates an exact domain decision in the global KnowledgeBase.
func SetDomainDecision(domain, policy, method, exitCountry, reason string, params map[string]string) {
	defaultKB.SetDomainDecision(domain, policy, method, exitCountry, reason, params)
}

// MarkNodeRejectedForDomain records a rejected node ID for domain in the global KnowledgeBase.
func MarkNodeRejectedForDomain(domain, nodeID string) {
	defaultKB.MarkNodeRejectedForDomain(domain, nodeID)
}

// GetPreferredNodeForDomain returns the sticky node ID and excluded node IDs for domain from the global KnowledgeBase.
func GetPreferredNodeForDomain(domain string) (stickyNodeID string, excludedNodes map[string]bool) {
	return defaultKB.GetPreferredNodeForDomain(domain)
}

// CountAutoDetected returns the number of auto-detected records in the global KnowledgeBase.
func CountAutoDetected() int {
	return defaultKB.CountAutoDetected()
}

// Load reads KB records from path. If the file does not exist, initializes an empty KB bound to path.
func (kb *KnowledgeBase) Load(path string) error {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "knowledge_base.json")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}

	data, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			kb.mu.Lock()
			kb.path = abs
			kb.records = []KBRecord{}
			kb.mu.Unlock()
			return nil
		}
		return fmt.Errorf("read knowledge base %s: %w", abs, err)
	}

	var recs []KBRecord
	if len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &recs); err != nil {
			return fmt.Errorf("parse knowledge base %s: %w", abs, err)
		}
	}
	if recs == nil {
		recs = []KBRecord{}
	}

	kb.mu.Lock()
	kb.path = abs
	kb.records = recs
	dirty := kb.reconcileLoadedRecordsLocked()
	kb.mu.Unlock()
	if dirty {
		_ = kb.Save()
	}
	return nil
}

func appendMissingUniqueDomains(domains []string, required []string) []string {
	present := make(map[string]struct{}, len(domains)+len(required))
	out := make([]string, 0, len(domains)+len(required))
	for _, d := range domains {
		if norm := normalizeDomain(d); norm != "" {
			if _, ok := present[norm]; ok {
				continue
			}
			present[norm] = struct{}{}
			out = append(out, d)
		}
	}
	for _, req := range required {
		if norm := normalizeDomain(req); norm != "" {
			if _, ok := present[norm]; !ok {
				out = append(out, req)
				present[norm] = struct{}{}
			}
		}
	}
	return out
}

func removeDomainsFromSlice(domains []string, drop map[string]struct{}) []string {
	cleaned := make([]string, 0, len(domains))
	for _, d := range domains {
		if _, remove := drop[normalizeDomain(d)]; remove {
			continue
		}
		cleaned = append(cleaned, d)
	}
	return cleaned
}

func (kb *KnowledgeBase) reconcileLoadedRecordsLocked() bool {
	dirty := false
	nowUnix := time.Now().Unix()
	staleAutoYouTubeOverseasHosts := map[string]struct{}{
		"c.youtube.com":             {},
		"youtube.googleapis.com":    {},
		"youtubei.googleapis.com":   {},
		"yt3.googleusercontent.com": {},
		"yt4.googleusercontent.com": {},
		"jnn-pa.googleapis.com":     {},
		"redirector.gvt1.com":       {},
		"beacons.gcp.gvt2.com":      {},
	}
	staleAutoDirectOrSmartDNSHosts := map[string]struct{}{
		"google.com":                                                     {},
		"gstatic.com":                                                    {},
		"gemini.gstatic.com":                                             {},
		"googleusercontent.com":                                          {},
		"clients6.google.com":                                            {},
		"withgoogle.com":                                                 {},
		"g.co":                                                           {},
		"goo.gl":                                                         {},
		"www.google.com":                                                 {},
		"www.gstatic.com":                                                {},
		"fonts.gstatic.com":                                              {},
		"ssl.gstatic.com":                                                {},
		"fonts.googleapis.com":                                           {},
		"encrypted-tbn0.gstatic.com":                                     {},
		"encrypted-tbn1.gstatic.com":                                     {},
		"encrypted-tbn2.gstatic.com":                                     {},
		"encrypted-tbn3.gstatic.com":                                     {},
		"translate.google.com":                                           {},
		"play.google.com":                                                {},
		"waa-pa.googleapis.com":                                          {},
		"csp.withgoogle.com":                                             {},
		"waa-pa.clients6.google.com":                                     {},
		"ogs.google.com":                                                 {},
		"oauthaccountmanager.googleapis.com":                             {},
		"optimizationguide-pa.googleapis.com":                            {},
		"geller-pa.googleapis.com":                                       {},
		"chromegemini-pa.googleapis.com":                                 {},
		"proactivebackend-pa.googleapis.com":                             {},
		"clientservices.googleapis.com":                                  {},
		"lh3.googleusercontent.com":                                      {},
		"cdn-prod.securiti.ai":                                           {},
		"featureassets.org":                                              {},
		"assetsconfigcdn.org":                                            {},
		"prodregistryv2.org":                                             {},
		"statsigapi.net":                                                 {},
		"cdn.oaistatic.com":                                              {},
		"persistent.oaistatic.com":                                       {},
		"assets-proxy.anthropic.com":                                     {},
		"assets.claude.ai":                                               {},
		"intercomcdn.com":                                                {},
		"js.intercomcdn.com":                                             {},
		"api-iam.intercom.io":                                            {},
		"challenges.cloudflare.com":                                      {},
		"turnstile.cloudflare.com":                                       {},
		"browser-intake-datadoghq.com":                                   {},
		"chat.qwen.ai":                                                   {},
		"qwenlm.ai":                                                      {},
		"chat.qwenlm.ai":                                                 {},
		"g.alicdn.com":                                                   {},
		"assets.alicdn.com":                                              {},
		"at.alicdn.com":                                                  {},
		"o.alicdn.com":                                                   {},
		"img.alicdn.com":                                                 {},
		"fe-static.deepseek.com":                                         {},
		"cdn.deepseek.com":                                               {},
		"static.deepseek.com":                                            {},
		"api.deepseek.com":                                               {},
		"assets.higgsfield.ai":                                           {},
		"l10n.higgsfield.ai":                                             {},
		"cdn.higgsfield.ai":                                              {},
		"api.higgsfield.ai":                                              {},
		"clerk.higgsfield.ai":                                            {},
		"accounts.higgsfield.ai":                                         {},
		"clerk.accounts.dev":                                             {},
		"magi.com":                                                       {},
		"sand.ai":                                                        {},
		"antigravity-auto-updater-974169037036.us-central1.run.app":      {},
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app":  {},
		"daily-cloudcode-pa.sandbox.googleapis.com":                      {},
		"cloudcode-pa.sandbox.googleapis.com":                            {},
		"cloudaicompanion.googleapis.com":                                {},
		"businessaicode.googleapis.com":                                  {},
	}
	legacyAntigravityDrop := map[string]struct{}{
		"google.com":            {},
		"gstatic.com":           {},
		"googleusercontent.com": {},
		"gvt2.com":              {},
		"gvt1.com":              {},
	}
	requiredAntigravityDomains := []string{
		"edgedl.me.gvt1.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"cloudaicompanion.googleapis.com",
		"businessaicode.googleapis.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
		"lh3.googleusercontent.com",
	}
	requiredGoogleGeminiDomains := []string{
		"gemini.google.com",
		"generativelanguage.googleapis.com",
		"aistudio.google.com",
		"clients6.google.com",
		"alkalimakersuite-pa.clients6.google.com",
		"accounts.google.com",
		"myaccount.google.com",
		"oauth2.googleapis.com",
		"apis.google.com",
		"cloudcode.googleapis.com",
		"google.com",
		"gstatic.com",
		"gemini.gstatic.com",
		"googleusercontent.com",
		"withgoogle.com",
		"g.co",
		"goo.gl",
		"accounts.youtube.com",
		"www.google.com",
		"www.gstatic.com",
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
		"waa-pa.clients6.google.com",
		"ogs.google.com",
		"oauthaccountmanager.googleapis.com",
		"optimizationguide-pa.googleapis.com",
		"geller-pa.googleapis.com",
		"chromegemini-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"clientservices.googleapis.com",
	}
	requiredOpenAIDomains := []string{
		"cdn.oaistatic.com",
		"persistent.oaistatic.com",
		"statsigapi.net",
		"featureassets.org",
		"assetsconfigcdn.org",
		"prodregistryv2.org",
		"challenges.cloudflare.com",
		"turnstile.cloudflare.com",
		"browser-intake-datadoghq.com",
	}
	requiredClaudeDomains := []string{
		"assets-proxy.anthropic.com",
		"assets.claude.ai",
		"intercomcdn.com",
		"js.intercomcdn.com",
		"api-iam.intercom.io",
	}
	requiredAICreativeDomains := []string{
		"chat.qwen.ai",
		"qwenlm.ai",
		"chat.qwenlm.ai",
		"g.alicdn.com",
		"assets.alicdn.com",
		"at.alicdn.com",
		"o.alicdn.com",
		"img.alicdn.com",
		"fe-static.deepseek.com",
		"cdn.deepseek.com",
		"static.deepseek.com",
		"api.deepseek.com",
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
	}
	requiredYouTubeWebDomains := []string{
		"youtubei.googleapis.com",
		"youtube.googleapis.com",
		"jnn-pa.googleapis.com",
		"yt3.googleusercontent.com",
		"yt4.googleusercontent.com",
		"redirector.gvt1.com",
		"beacons.gcp.gvt2.com",
		"beacons.gvt2.com",
		"beacons5.gvt3.com",
	}
	isYouTubeBeaconHost := func(h string) bool {
		return strings.HasPrefix(h, "beacons") && (strings.HasSuffix(h, ".gvt2.com") || strings.HasSuffix(h, ".gvt3.com"))
	}
	isStaleWorkersOrQwenHost := func(h string) bool {
		for _, root := range []string{"workers.dev", "pages.dev", "qwen.ai", "qwenlm.ai"} {
			if h == root || strings.HasSuffix(h, "."+root) {
				return true
			}
		}
		return false
	}

	isTransientOrSiteRecord := func(rec KBRecord) bool {
		if rec.IsLocked {
			return false
		}
		cat := strings.ToLower(strings.TrimSpace(rec.Category))
		id := strings.ToLower(strings.TrimSpace(rec.ID))
		return cat == "auto_learned" || cat == "smartdns" || cat == "direct" || cat == "" || strings.HasPrefix(id, "site-")
	}

	// First pass: reconcile built-in records and collect domains owned by non-transient built-in records
	// so stale auto_learned/smartdns/direct duplicates cannot shadow locked policies.
	sawAntigravity := false
	sawGoogleGemini := false
	ownedByBuiltin := make(map[string]struct{})
	reconciled := make([]KBRecord, 0, len(kb.records)+1)

	for _, rec := range kb.records {
		switch rec.ID {
		case "ai-antigravity-cloudcode":
			sawAntigravity = true
			rec.Domains = removeDomainsFromSlice(rec.Domains, legacyAntigravityDrop)
			rec.Domains = appendMissingUniqueDomains(rec.Domains, requiredAntigravityDomains)
		case "google-gemini":
			sawGoogleGemini = true
			rec.Domains = removeDomainsFromSlice(rec.Domains, map[string]struct{}{"lh3.googleusercontent.com": {}})
			rec.Domains = appendMissingUniqueDomains(rec.Domains, requiredGoogleGeminiDomains)
			rec.RoutingPolicy = "overseas"
			if strings.TrimSpace(rec.ConnectionMethod) == "" {
				rec.ConnectionMethod = "Overseas-Tunnel"
			}
			rec.IsLocked = true
		case "openai-chatgpt":
			rec.Domains = appendMissingUniqueDomains(rec.Domains, requiredOpenAIDomains)
		case "anthropic-claude":
			rec.Domains = appendMissingUniqueDomains(rec.Domains, requiredClaudeDomains)
		case "ai-bookmarks-creative":
			rec.Domains = appendMissingUniqueDomains(rec.Domains, requiredAICreativeDomains)
		case "youtube-video":
			rec.Domains = appendMissingUniqueDomains(rec.Domains, []string{"c.youtube.com"})
		case "youtube-web":
			rec.Domains = appendMissingUniqueDomains(rec.Domains, requiredYouTubeWebDomains)
		}
		if !isTransientOrSiteRecord(rec) {
			for _, d := range rec.Domains {
				if norm := normalizeDomain(d); norm != "" {
					ownedByBuiltin[norm] = struct{}{}
				}
			}
		}
		reconciled = append(reconciled, rec)
	}

	if sawAntigravity && !sawGoogleGemini {
		geminiRec := KBRecord{
			ID:                   "google-gemini",
			Name:                 "Google Gemini AI & Search (Unified Overseas)",
			Category:             "ai",
			Domains:              append([]string(nil), requiredGoogleGeminiDomains...),
			RelatedAPIs:          []string{"accounts.google.com", "oauth2.googleapis.com", "apis.google.com"},
			RequiredProtocols:    []string{"TCP", "TLS1.3", "HTTP/2"},
			AppType:              "AI / LLM",
			RoutingPolicy:        "overseas",
			ConnectionMethod:     "Overseas-Tunnel",
			VerifiedOverseasExit: "US",
			IsLocked:             true,
			SuccessCount:         103,
		}
		for _, d := range geminiRec.Domains {
			if norm := normalizeDomain(d); norm != "" {
				ownedByBuiltin[norm] = struct{}{}
			}
		}
		reconciled = append(reconciled, geminiRec)
	}

	// Second pass: drop stale auto_learned / smartdns / direct / legacy records
	// (raw IPs, YouTube Shorts/beacons, Google/Gemini/gstatic/AI smartdns/direct/desync/"" leaks,
	// or built-in duplicates).
	filtered := make([]KBRecord, 0, len(reconciled))
	for _, rec := range reconciled {
		if !rec.IsLocked {
			cat := strings.ToLower(strings.TrimSpace(rec.Category))
			policy := strings.ToLower(strings.TrimSpace(rec.RoutingPolicy))
			transient := isTransientOrSiteRecord(rec)
			drop := false
			for _, d := range rec.Domains {
				norm := normalizeDomain(d)
				if norm == "" {
					continue
				}
				if transient {
					if net.ParseIP(norm) != nil {
						drop = true
						break
					}
					if _, owned := ownedByBuiltin[norm]; owned {
						drop = true
						break
					}
					if policy == "overseas" || policy == "overseas_tunnel" {
						if _, ok := staleAutoYouTubeOverseasHosts[norm]; ok || isYouTubeBeaconHost(norm) {
							drop = true
							break
						}
					}
				}
				if policy == "" || policy == "smartdns" || policy == "direct" || policy == "desync" || cat == "smartdns" || cat == "direct" {
					if _, ok := staleAutoDirectOrSmartDNSHosts[norm]; ok ||
						dns.IsGoogleSearchOrWorkspaceHost(norm) ||
						dns.IsAIRegionRestrictedHost(norm) ||
						dns.IsAIDomain(norm) ||
						isStaleWorkersOrQwenHost(norm) {
						drop = true
						break
					}
				}
			}
			if drop {
				dirty = true
				continue
			}
		}
		if _, _, _, bChanged := normalizeBlockedNodesLocked(&rec, nowUnix); bChanged {
			dirty = true
		}
		filtered = append(filtered, rec)
	}
	if len(filtered) != len(kb.records) {
		dirty = true
	}
	kb.records = filtered
	return dirty
}

// Save atomically writes all KB records to disk using write-temp + rename.
func (kb *KnowledgeBase) Save() error {
	kb.saveMu.Lock()
	defer kb.saveMu.Unlock()

	kb.mu.RLock()
	path := kb.path
	if path == "" {
		kb.mu.RUnlock()
		return errors.New("knowledge base path not configured")
	}
	snapshot := make([]KBRecord, len(kb.records))
	for i, r := range kb.records {
		snapshot[i] = r.clone()
	}
	kb.mu.RUnlock()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create kb dir %s: %w", dir, err)
	}

	payload, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal knowledge base: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".knowledge_base_*.tmp")
	if err != nil {
		return fmt.Errorf("create temp kb: %w", err)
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
		return fmt.Errorf("write temp kb: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp kb: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp kb: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp kb to %s: %w", path, err)
	}
	cleanup = false
	return nil
}

func normalizeDomain(raw string) string {
	d := strings.TrimSpace(raw)
	if d == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(d); err == nil {
		d = h
	}
	d = strings.TrimSuffix(strings.ToLower(d), ".")
	return d
}

func domainMatches(host, pattern string) bool {
	pattern = normalizeDomain(pattern)
	if pattern == "" {
		return false
	}
	return host == pattern || strings.HasSuffix(host, "."+pattern)
}

func (kb *KnowledgeBase) findIndexLocked(host string) int {
	// Prefer exact match first, then longest suffix match.
	bestIdx := -1
	bestLen := -1
	for i, rec := range kb.records {
		for _, d := range rec.Domains {
			norm := normalizeDomain(d)
			if norm == "" {
				continue
			}
			if host == norm {
				return i
			}
			if strings.HasSuffix(host, "."+norm) && len(norm) > bestLen {
				bestIdx = i
				bestLen = len(norm)
			}
		}
	}
	return bestIdx
}

func (kb *KnowledgeBase) findExactIndexLocked(host string) int {
	for i, rec := range kb.records {
		for _, d := range rec.Domains {
			if normalizeDomain(d) == host {
				return i
			}
		}
	}
	return -1
}

// Lookup finds the best matching KBRecord for domain (exact or parent domain match).
func (kb *KnowledgeBase) Lookup(domain string) (KBRecord, bool) {
	host := normalizeDomain(domain)
	if host == "" {
		return KBRecord{}, false
	}

	kb.mu.RLock()
	defer kb.mu.RUnlock()
	idx := kb.findIndexLocked(host)
	if idx < 0 {
		return KBRecord{}, false
	}
	return kb.records[idx].clone(), true
}

// RecordSuccess updates an existing record or learns a new auto_learned record for domain.
func (kb *KnowledgeBase) RecordSuccess(domain, policy, method, exitCountry string) {
	kb.RecordSuccessWithParams(domain, policy, method, exitCountry, nil)
}

// RecordSuccessWithParams records a successful connection along with optional optimal parameters.
func (kb *KnowledgeBase) RecordSuccessWithParams(domain, policy, method, exitCountry string, params map[string]string) {
	host := normalizeDomain(domain)
	if host == "" {
		return
	}
	now := time.Now().Format(time.RFC3339Nano)
	exitCountry = strings.ToUpper(strings.TrimSpace(exitCountry))

	kb.mu.Lock()
	defer kb.mu.Unlock()

	idx := kb.findIndexLocked(host)
	if idx >= 0 {
		rec := &kb.records[idx]
		rec.SuccessCount++
		rec.FailCount = 0
		rec.LastSuccessTime = now
		rec.LastTestedTime = now
		if !rec.IsLocked {
			if policy != "" {
				rec.RoutingPolicy = policy
			}
			if method != "" {
				rec.ConnectionMethod = method
			}
			if exitCountry != "" {
				rec.VerifiedOverseasExit = exitCountry
			}
		}
		if len(params) > 0 {
			if rec.OptimalParams == nil {
				rec.OptimalParams = make(map[string]string, len(params))
			}
			for k, v := range params {
				rec.OptimalParams[k] = v
			}
		}
		return
	}

	id := "site-" + strings.ReplaceAll(host, ".", "-")
	var clonedParams map[string]string
	if len(params) > 0 {
		clonedParams = make(map[string]string, len(params))
		for k, v := range params {
			clonedParams[k] = v
		}
	}

	kb.records = append(kb.records, KBRecord{
		ID:                   id,
		Name:                 host,
		Category:             "auto_learned",
		Domains:              []string{host},
		RoutingPolicy:        policy,
		ConnectionMethod:     method,
		VerifiedOverseasExit: exitCountry,
		LastSuccessTime:      now,
		LastTestedTime:       now,
		SuccessCount:         1,
		FailCount:            0,
		OptimalParams:        clonedParams,
	})
}

// RecordFailure increments FailCount and updates LastTestedTime for domain if present (or creates a record with 0 successes).
func (kb *KnowledgeBase) RecordFailure(domain string) {
	host := normalizeDomain(domain)
	if host == "" {
		return
	}
	now := time.Now().Format(time.RFC3339Nano)

	kb.mu.Lock()
	defer kb.mu.Unlock()

	idx := kb.findIndexLocked(host)
	if idx >= 0 {
		rec := &kb.records[idx]
		rec.FailCount++
		rec.LastTestedTime = now
		return
	}

	kb.records = append(kb.records, KBRecord{
		ID:             "site-" + strings.ReplaceAll(host, ".", "-"),
		Name:           host,
		Category:       "auto_learned",
		Domains:        []string{host},
		LastTestedTime: now,
		SuccessCount:   0,
		FailCount:      1,
	})
}

// GetAllRecords returns a deep copy of all KB records.
func (kb *KnowledgeBase) GetAllRecords() []KBRecord {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]KBRecord, len(kb.records))
	for i, r := range kb.records {
		out[i] = r.clone()
	}
	return out
}

const (
	maxBlockedNodesPerDomain = 12
	blockedNodeTTL           = 20 * time.Minute
)

func isSyntheticBlockedNodeID(id string) bool {
	return strings.EqualFold(strings.TrimSpace(id), "tgws_builtin")
}

func parseBlockedNodeTimes(raw string) map[string]int64 {
	out := make(map[string]int64)
	if strings.TrimSpace(raw) == "" {
		return out
	}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		eq := strings.LastIndex(part, "=")
		if eq <= 0 || eq >= len(part)-1 {
			continue
		}
		id := strings.TrimSpace(part[:eq])
		ts, err := strconv.ParseInt(strings.TrimSpace(part[eq+1:]), 10, 64)
		if id != "" && err == nil && ts > 0 {
			out[id] = ts
		}
	}
	return out
}

func formatBlockedNodeTimes(ids []string, times map[string]int64) string {
	if len(ids) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		if ts := times[id]; ts > 0 {
			parts = append(parts, id+"="+strconv.FormatInt(ts, 10))
		}
	}
	return strings.Join(parts, ",")
}

// normalizeBlockedNodesLocked filters synthetic IDs and expired entries (> blockedNodeTTL).
// Legacy entries missing a timestamp are stamped with nowUnix once (changed=true) so they
// expire cleanly after blockedNodeTTL rather than perpetually riding LastTestedTime.
func normalizeBlockedNodesLocked(rec *KBRecord, nowUnix int64) (map[string]bool, []string, map[string]int64, bool) {
	active := make(map[string]bool)
	if rec == nil || rec.OptimalParams == nil {
		return active, nil, nil, false
	}
	rawBlocked := strings.TrimSpace(rec.OptimalParams["blocked_nodes"])
	rawTimes := strings.TrimSpace(rec.OptimalParams["blocked_node_times"])
	if rawBlocked == "" && rawTimes == "" {
		return active, nil, nil, false
	}
	times := parseBlockedNodeTimes(rawTimes)
	ttlSec := int64(blockedNodeTTL.Seconds())
	changed := false
	seen := make(map[string]struct{})
	kept := make([]string, 0)
	keptTimes := make(map[string]int64)

	if rawBlocked != "" {
		for _, part := range strings.Split(rawBlocked, ",") {
			id := strings.TrimSpace(part)
			if id == "" || isSyntheticBlockedNodeID(id) {
				if id != "" {
					changed = true
				}
				continue
			}
			if _, dup := seen[id]; dup {
				changed = true
				continue
			}
			seen[id] = struct{}{}
			ts, hasTS := times[id]
			if !hasTS || ts <= 0 {
				ts = nowUnix
				changed = true
			}
			if nowUnix-ts > ttlSec {
				changed = true
				continue
			}
			kept = append(kept, id)
			keptTimes[id] = ts
			active[id] = true
		}
	}
	if len(kept) > maxBlockedNodesPerDomain {
		kept = kept[len(kept)-maxBlockedNodesPerDomain:]
		trimmedActive := make(map[string]bool, len(kept))
		trimmedTimes := make(map[string]int64, len(kept))
		for _, id := range kept {
			trimmedActive[id] = true
			trimmedTimes[id] = keptTimes[id]
		}
		active = trimmedActive
		keptTimes = trimmedTimes
		changed = true
	}

	newBlocked := strings.Join(kept, ",")
	newTimes := formatBlockedNodeTimes(kept, keptTimes)
	if newBlocked != rawBlocked {
		changed = true
	}
	if newTimes != rawTimes {
		changed = true
	}
	if changed {
		if len(kept) == 0 {
			delete(rec.OptimalParams, "blocked_nodes")
			delete(rec.OptimalParams, "blocked_node_times")
		} else {
			rec.OptimalParams["blocked_nodes"] = newBlocked
			rec.OptimalParams["blocked_node_times"] = newTimes
		}
	}
	return active, kept, keptTimes, changed
}

// SetDomainDecision creates or updates the exact KB record for domain with auto-detected routing metadata.
func (kb *KnowledgeBase) SetDomainDecision(domain, policy, method, exitCountry, reason string, params map[string]string) {
	host := normalizeDomain(domain)
	if host == "" {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	exitCountry = strings.ToUpper(strings.TrimSpace(exitCountry))
	reason = strings.TrimSpace(reason)

	kb.mu.Lock()
	defer kb.mu.Unlock()

	idx := kb.findExactIndexLocked(host)
	if idx >= 0 {
		rec := &kb.records[idx]
		rec.FailCount = 0
		rec.LastTestedTime = now
		if !rec.IsLocked {
			if policy != "" {
				rec.RoutingPolicy = policy
			}
			if method != "" {
				rec.ConnectionMethod = method
			}
			if exitCountry != "" {
				rec.VerifiedOverseasExit = exitCountry
			}
		}
		if rec.OptimalParams == nil {
			rec.OptimalParams = make(map[string]string, len(params)+2)
		}
		for k, v := range params {
			rec.OptimalParams[k] = v
		}
		if !rec.IsLocked {
			rec.OptimalParams["auto_detected"] = "true"
			rec.OptimalParams["probe_reason"] = reason
		}
		return
	}

	mergedParams := make(map[string]string, len(params)+2)
	for k, v := range params {
		mergedParams[k] = v
	}
	mergedParams["auto_detected"] = "true"
	mergedParams["probe_reason"] = reason

	kb.records = append(kb.records, KBRecord{
		ID:                   "site-" + strings.ReplaceAll(host, ".", "-"),
		Name:                 host,
		Category:             "auto_learned",
		Domains:              []string{host},
		RoutingPolicy:        policy,
		ConnectionMethod:     method,
		VerifiedOverseasExit: exitCountry,
		LastTestedTime:       now,
		OptimalParams:        mergedParams,
	})
}

// MarkNodeRejectedForDomain records nodeID into OptimalParams["blocked_nodes"] (deduped, capped at 12,
// with 20m TTL timestamp in blocked_node_times) and clears sticky_node_id (and VerifiedOverseasExit) if it matched nodeID.
func (kb *KnowledgeBase) MarkNodeRejectedForDomain(domain, nodeID string) {
	host := normalizeDomain(domain)
	nodeID = strings.TrimSpace(nodeID)
	if host == "" || nodeID == "" || isSyntheticBlockedNodeID(nodeID) {
		return
	}
	nowUnix := time.Now().Unix()

	kb.mu.Lock()
	defer kb.mu.Unlock()

	idx := kb.findExactIndexLocked(host)
	if idx < 0 {
		newRec := KBRecord{
			ID:       "site-" + strings.ReplaceAll(host, ".", "-"),
			Name:     host,
			Category: "auto_learned",
			Domains:  []string{host},
			OptimalParams: map[string]string{
				"blocked_nodes":      nodeID,
				"blocked_node_times": nodeID + "=" + strconv.FormatInt(nowUnix, 10),
			},
		}
		if parentIdx := kb.findIndexLocked(host); parentIdx >= 0 {
			parent := kb.records[parentIdx]
			newRec.Category = parent.Category
			newRec.RoutingPolicy = parent.RoutingPolicy
			newRec.ConnectionMethod = parent.ConnectionMethod
			newRec.VerifiedOverseasExit = parent.VerifiedOverseasExit
		}
		kb.records = append(kb.records, newRec)
		return
	}

	rec := &kb.records[idx]
	if rec.OptimalParams == nil {
		rec.OptimalParams = make(map[string]string)
	}

	_, kept, keptTimes, _ := normalizeBlockedNodesLocked(rec, nowUnix)
	if keptTimes == nil {
		keptTimes = make(map[string]int64, 1)
	}
	filtered := make([]string, 0, len(kept)+1)
	for _, id := range kept {
		if id != nodeID {
			filtered = append(filtered, id)
		}
	}
	filtered = append(filtered, nodeID)
	keptTimes[nodeID] = nowUnix
	if len(filtered) > maxBlockedNodesPerDomain {
		filtered = filtered[len(filtered)-maxBlockedNodesPerDomain:]
	}
	rec.OptimalParams["blocked_nodes"] = strings.Join(filtered, ",")
	rec.OptimalParams["blocked_node_times"] = formatBlockedNodeTimes(filtered, keptTimes)

	if strings.TrimSpace(rec.OptimalParams["sticky_node_id"]) == nodeID {
		delete(rec.OptimalParams, "sticky_node_id")
		rec.VerifiedOverseasExit = ""
	}
}

// GetPreferredNodeForDomain returns the sticky node ID (unless actively blocked within TTL)
// and the set of non-expired blocked node IDs for domain.
func (kb *KnowledgeBase) GetPreferredNodeForDomain(domain string) (stickyNodeID string, excludedNodes map[string]bool) {
	excludedNodes = make(map[string]bool)
	host := normalizeDomain(domain)
	if host == "" {
		return "", excludedNodes
	}
	nowUnix := time.Now().Unix()
	ttlSec := int64(blockedNodeTTL.Seconds())

	kb.mu.RLock()
	defer kb.mu.RUnlock()

	idx := kb.findIndexLocked(host)
	if idx < 0 {
		return "", excludedNodes
	}

	rec := kb.records[idx]
	if rawBlocked := strings.TrimSpace(rec.OptimalParams["blocked_nodes"]); rawBlocked != "" {
		times := parseBlockedNodeTimes(rec.OptimalParams["blocked_node_times"])
		for _, part := range strings.Split(rawBlocked, ",") {
			id := strings.TrimSpace(part)
			if id == "" || isSyntheticBlockedNodeID(id) {
				continue
			}
			if ts, hasTS := times[id]; hasTS && ts > 0 && nowUnix-ts > ttlSec {
				continue
			}
			excludedNodes[id] = true
		}
	}

	stickyNodeID = strings.TrimSpace(rec.OptimalParams["sticky_node_id"])
	if stickyNodeID != "" && excludedNodes[stickyNodeID] {
		stickyNodeID = ""
	}
	return stickyNodeID, excludedNodes
}

// CountAutoDetected returns the number of KB records with OptimalParams["auto_detected"] == "true".
func (kb *KnowledgeBase) CountAutoDetected() int {
	kb.mu.RLock()
	defer kb.mu.RUnlock()

	count := 0
	for _, rec := range kb.records {
		if rec.OptimalParams["auto_detected"] == "true" {
			count++
		}
	}
	return count
}

func parseCommaListWithout(raw, exclude string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		id := strings.TrimSpace(p)
		if id == "" || id == exclude {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}
