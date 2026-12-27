package kb

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestKnowledgeBaseLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "knowledge_base.json")

	store := NewKnowledgeBase()
	if err := store.Load(path); err != nil {
		t.Fatalf("Load missing KB failed: %v", err)
	}
	if got := store.GetAllRecords(); len(got) != 0 {
		t.Fatalf("expected 0 records initially, got %d", len(got))
	}

	store.RecordSuccess("chat.openai.com", "overseas_tunnel", "Overseas-Tunnel", "DE")
	rec, ok := store.Lookup("api.chat.openai.com:443")
	if !ok {
		t.Fatalf("expected suffix lookup match for api.chat.openai.com:443")
	}
	if rec.SuccessCount != 1 || rec.FailCount != 0 || rec.VerifiedOverseasExit != "DE" {
		t.Fatalf("unexpected record values: %+v", rec)
	}

	store.RecordFailure("chat.openai.com")
	rec, _ = store.Lookup("chat.openai.com")
	if rec.FailCount != 1 {
		t.Fatalf("expected FailCount=1, got %d", rec.FailCount)
	}

	if err := store.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	reloaded := NewKnowledgeBase()
	if err := reloaded.Load(path); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	all := reloaded.GetAllRecords()
	if len(all) != 1 || all[0].SuccessCount != 1 || all[0].FailCount != 1 {
		t.Fatalf("unexpected reloaded records: %+v", all)
	}
}

func TestLoadRealDataKnowledgeBase(t *testing.T) {
	realPath := filepath.Join("..", "..", "data", "knowledge_base.json")
	store := NewKnowledgeBase()
	if err := store.Load(realPath); err != nil {
		t.Fatalf("Load real knowledge_base.json failed: %v", err)
	}
	all := store.GetAllRecords()
	if len(all) == 0 {
		t.Fatalf("expected non-empty records from data/knowledge_base.json")
	}

	rec, ok := store.Lookup("rr1---sn-test.googlevideo.com")
	if !ok {
		t.Fatalf("expected youtube-video record lookup for googlevideo.com")
	}
	if rec.RoutingPolicy != "desync" || !rec.IsLocked {
		t.Fatalf("unexpected youtube-video record: %+v", rec)
	}
}

func TestSmartDomainDecisionsAndStickyNodeAffinity(t *testing.T) {
	store := NewKnowledgeBase()
	if got := store.CountAutoDetected(); got != 0 {
		t.Fatalf("expected 0 auto-detected records initially, got %d", got)
	}

	// SetDomainDecision creates exact record and populates auto_detected + probe_reason + sticky_node_id.
	store.SetDomainDecision("Claude.AI:443", "overseas", "Overseas-Auto", "nl", "geo_blocked_direct", map[string]string{
		"sticky_node_id": "vless_nl_1",
		"overseas_ms":    "120",
	})
	if got := store.CountAutoDetected(); got != 1 {
		t.Fatalf("expected CountAutoDetected=1, got %d", got)
	}

	rec, ok := store.Lookup("claude.ai")
	if !ok {
		t.Fatalf("expected claude.ai record")
	}
	if rec.RoutingPolicy != "overseas" || rec.ConnectionMethod != "Overseas-Auto" || rec.VerifiedOverseasExit != "NL" {
		t.Fatalf("unexpected decision fields: %+v", rec)
	}
	if rec.OptimalParams["auto_detected"] != "true" || rec.OptimalParams["probe_reason"] != "geo_blocked_direct" {
		t.Fatalf("unexpected optimal params: %+v", rec.OptimalParams)
	}
	if _, err := time.Parse(time.RFC3339, rec.LastTestedTime); err != nil {
		t.Fatalf("expected RFC3339 LastTestedTime, got %q: %v", rec.LastTestedTime, err)
	}

	// Exact record creation for subdomain should not overwrite parent domain record.
	store.SetDomainDecision("api.claude.ai", "direct", "Direct-Wire", "", "direct_ok", map[string]string{
		"direct_ms": "42",
	})
	if got := store.CountAutoDetected(); got != 2 {
		t.Fatalf("expected CountAutoDetected=2, got %d", got)
	}
	parentRec, _ := store.Lookup("claude.ai")
	if parentRec.RoutingPolicy != "overseas" {
		t.Fatalf("expected parent claude.ai to stay overseas, got %q", parentRec.RoutingPolicy)
	}

	// GetPreferredNodeForDomain returns sticky_node_id when not blocked.
	sticky, excluded := store.GetPreferredNodeForDomain("claude.ai")
	if sticky != "vless_nl_1" || len(excluded) != 0 {
		t.Fatalf("expected sticky=vless_nl_1 and empty excluded, got sticky=%q excluded=%v", sticky, excluded)
	}

	// MarkNodeRejectedForDomain for a non-sticky node adds to blocked_nodes without clearing sticky.
	store.MarkNodeRejectedForDomain("claude.ai", "vless_de_1")
	sticky, excluded = store.GetPreferredNodeForDomain("claude.ai")
	if sticky != "vless_nl_1" || !excluded["vless_de_1"] {
		t.Fatalf("expected sticky=vless_nl_1 and vless_de_1 excluded, got sticky=%q excluded=%v", sticky, excluded)
	}

	// MarkNodeRejectedForDomain matching sticky_node_id clears sticky_node_id and VerifiedOverseasExit.
	store.MarkNodeRejectedForDomain("claude.ai", "vless_nl_1")
	sticky, excluded = store.GetPreferredNodeForDomain("claude.ai")
	if sticky != "" || !excluded["vless_nl_1"] || !excluded["vless_de_1"] {
		t.Fatalf("expected sticky cleared and both nodes excluded, got sticky=%q excluded=%v", sticky, excluded)
	}
	updatedRec, _ := store.Lookup("claude.ai")
	if updatedRec.VerifiedOverseasExit != "" {
		t.Fatalf("expected VerifiedOverseasExit cleared when sticky rejected, got %q", updatedRec.VerifiedOverseasExit)
	}

	// Dedupe and cap at 12 blocked_nodes.
	for i := 0; i < 15; i++ {
		store.MarkNodeRejectedForDomain("claude.ai", fmt.Sprintf("node_%02d", i))
	}
	store.MarkNodeRejectedForDomain("claude.ai", "node_14") // duplicate
	finalRec, _ := store.Lookup("claude.ai")
	parts := strings.Split(finalRec.OptimalParams["blocked_nodes"], ",")
	if len(parts) != 12 {
		t.Fatalf("expected blocked_nodes capped at 12, got %d (%q)", len(parts), finalRec.OptimalParams["blocked_nodes"])
	}

	// If sticky_node_id is somehow inside blocked_nodes, GetPreferredNodeForDomain skips stickyNodeID.
	store.SetDomainDecision("blocked-sticky.example.com", "overseas", "Overseas-Auto", "FR", "test", map[string]string{
		"sticky_node_id": "vless_fr_1",
		"blocked_nodes":  "vless_de_1,vless_fr_1",
	})
	s2, ex2 := store.GetPreferredNodeForDomain("blocked-sticky.example.com")
	if s2 != "" || !ex2["vless_fr_1"] || !ex2["vless_de_1"] {
		t.Fatalf("expected sticky skipped when inside blocked_nodes, got sticky=%q excluded=%v", s2, ex2)
	}

	// Package-level wrappers & concurrency check.
	dir := t.TempDir()
	if err := Init(filepath.Join(dir, "global_kb.json")); err != nil {
		t.Fatalf("Init global KB failed: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			dom := fmt.Sprintf("svc%d.example.org", idx)
			SetDomainDecision(dom, "overseas", "Overseas-Auto", "DE", "probe", map[string]string{
				"sticky_node_id": "n1",
			})
			MarkNodeRejectedForDomain(dom, "n2")
			_, _ = GetPreferredNodeForDomain(dom)
			_ = CountAutoDetected()
		}(i)
	}
	wg.Wait()
	if got := CountAutoDetected(); got != 8 {
		t.Fatalf("expected global CountAutoDetected=8, got %d", got)
	}
}

func TestKBProtectedLockedResetFailCountInheritParentAndRealKB(t *testing.T) {
	store := NewKnowledgeBase()
	path := filepath.Join(t.TempDir(), "kb.json")
	if err := store.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}

	store.mu.Lock()
	store.records = append(store.records, KBRecord{
		ID:               "parent-rule",
		Name:             "parent",
		Category:         "ai",
		Domains:          []string{"locked-parent.example"},
		RoutingPolicy:    "overseas_tunnel",
		ConnectionMethod: "Overseas-Tunnel",
		IsLocked:         true,
		FailCount:        3,
	})
	store.mu.Unlock()

	// SetDomainDecision must reset FailCount and preserve IsLocked policy/method.
	store.SetDomainDecision("locked-parent.example", "direct", "Direct-Wire", "", "override_attempt", map[string]string{"direct_ms": "5"})
	rec, ok := store.Lookup("locked-parent.example")
	if !ok || rec.RoutingPolicy != "overseas_tunnel" || rec.ConnectionMethod != "Overseas-Tunnel" || rec.FailCount != 0 {
		t.Fatalf("expected locked record protected and FailCount=0, got %+v", rec)
	}

	// MarkNodeRejectedForDomain on subdomain must inherit parent RoutingPolicy/ConnectionMethod.
	store.MarkNodeRejectedForDomain("api.locked-parent.example", "bad_node")
	subRec, ok := store.Lookup("api.locked-parent.example")
	if !ok || subRec.RoutingPolicy != "overseas_tunnel" || subRec.ConnectionMethod != "Overseas-Tunnel" {
		t.Fatalf("expected subdomain to inherit parent policy/method, got %+v", subRec)
	}

	// Concurrent Save() calls must be serialized safely without rename races.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- store.Save()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Save error: %v", err)
		}
	}

	// Verify real data/knowledge_base.json has zero duplicate domains and discord-voice == desync.
	realKB := NewKnowledgeBase()
	if err := realKB.Load(filepath.Join("..", "..", "data", "knowledge_base.json")); err != nil {
		t.Fatalf("load real KB: %v", err)
	}
	seenDomains := make(map[string]string)
	for _, r := range realKB.GetAllRecords() {
		if r.ID == "discord-voice" && r.RoutingPolicy != "desync" {
			t.Fatalf("expected discord-voice routing_policy=desync, got %q", r.RoutingPolicy)
		}
		for _, dom := range r.Domains {
			dl := strings.ToLower(strings.TrimSpace(dom))
			if prev, dup := seenDomains[dl]; dup {
				t.Fatalf("duplicate domain %q in records %q and %q", dom, prev, r.ID)
			}
			seenDomains[dl] = r.ID
		}
	}

	if rec, ok := realKB.Lookup("rr1---sn-test.c.youtube.com"); !ok || rec.RoutingPolicy != "desync" {
		t.Fatalf("expected c.youtube.com Shorts CDN mapped to desync, got %+v (ok=%v)", rec, ok)
	}
	for _, h := range []string{"yt3.googleusercontent.com", "jnn-pa.googleapis.com", "beacons.gcp.gvt2.com", "redirector.gvt1.com"} {
		if rec, ok := realKB.Lookup(h); !ok || rec.RoutingPolicy != "desync" {
			t.Fatalf("expected %s mapped to desync in real KB, got %+v (ok=%v)", h, rec, ok)
		}
	}
	for _, h := range []string{
		"google.com",
		"gstatic.com",
		"gemini.gstatic.com",
		"googleusercontent.com",
		"clients6.google.com",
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
	} {
		rec, ok := realKB.Lookup(h)
		if !ok || rec.ID != "google-gemini" || rec.RoutingPolicy != "overseas" || !rec.IsLocked {
			t.Fatalf("expected %s unified in locked google-gemini overseas in real KB, got %+v (ok=%v)", h, rec, ok)
		}
	}

	for _, h := range []string{
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"cloudaicompanion.googleapis.com",
		"businessaicode.googleapis.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
		"lh3.googleusercontent.com",
	} {
		rec, ok := realKB.Lookup(h)
		if !ok || rec.ID != "ai-antigravity-cloudcode" || rec.RoutingPolicy != "overseas_tunnel" || !rec.IsLocked {
			t.Fatalf("expected %s mapped to ai-antigravity-cloudcode in real KB, got %+v (ok=%v)", h, rec, ok)
		}
	}

	for _, h := range []string{
		"cdn.oaistatic.com",
		"persistent.oaistatic.com",
		"statsigapi.net",
		"featureassets.org",
		"assetsconfigcdn.org",
		"prodregistryv2.org",
		"challenges.cloudflare.com",
		"turnstile.cloudflare.com",
		"browser-intake-datadoghq.com",
		"assets-proxy.anthropic.com",
		"assets.claude.ai",
		"intercomcdn.com",
		"js.intercomcdn.com",
		"api-iam.intercom.io",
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
	} {
		rec, ok := realKB.Lookup(h)
		if !ok || rec.RoutingPolicy != "overseas_tunnel" {
			t.Fatalf("expected AI SPA host %s mapped to overseas_tunnel in real KB, got %+v (ok=%v)", h, rec, ok)
		}
	}
}

func TestKnowledgeBaseReconcilesStaleGoogleAndShortsRecordsOnLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "knowledge_base.json")

	legacy := NewKnowledgeBase()
	if err := legacy.Load(path); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	legacy.mu.Lock()
	legacy.records = []KBRecord{
		{
			ID:            "google-gemini",
			Category:      "ai",
			IsLocked:      false,
			RoutingPolicy: "overseas_tunnel",
			Domains:       []string{"gemini.google.com", "accounts.google.com", "lh3.googleusercontent.com"},
		},
		{
			ID:            "ai-antigravity-cloudcode",
			Category:      "ai",
			IsLocked:      true,
			RoutingPolicy: "overseas_tunnel",
			Domains:       []string{"antigravity.google", "googleusercontent.com", "google.com", "gstatic.com", "gvt1.com", "gvt2.com"},
		},
		{
			ID:            "youtube-video",
			Category:      "media",
			IsLocked:      true,
			RoutingPolicy: "desync",
			Domains:       []string{"googlevideo.com"},
		},
		{
			ID:            "youtube-web",
			Category:      "media",
			IsLocked:      true,
			RoutingPolicy: "desync",
			Domains:       []string{"youtube.com", "www.youtube.com", "m.youtube.com", "ytimg.com", "youtu.be"},
		},
		{
			ID:            "site-www-google-com",
			Category:      "auto_learned",
			RoutingPolicy: "direct",
			Domains:       []string{"www.google.com"},
		},
		{
			ID:            "site-fonts-gstatic-com",
			Category:      "auto_learned",
			RoutingPolicy: "smartdns",
			Domains:       []string{"fonts.gstatic.com"},
		},
		{
			ID:            "site-translate-google-com",
			Category:      "auto_learned",
			RoutingPolicy: "desync",
			Domains:       []string{"translate.google.com"},
		},
		{
			ID:            "site-featureassets-org",
			Category:      "auto_learned",
			RoutingPolicy: "",
			Domains:       []string{"featureassets.org"},
		},
		{
			ID:            "site-cdn-prod-securiti-ai",
			Category:      "auto_learned",
			RoutingPolicy: "smartdns",
			Domains:       []string{"cdn-prod.securiti.ai"},
		},
		{
			ID:            "site-oauthaccountmanager-googleapis-com",
			Category:      "auto_learned",
			RoutingPolicy: "direct",
			Domains:       []string{"oauthaccountmanager.googleapis.com"},
		},
		{
			ID:            "site-antigravity-updater",
			Category:      "auto_learned",
			RoutingPolicy: "smartdns",
			Domains:       []string{"antigravity-auto-updater-974169037036.us-central1.run.app"},
		},
		{
			ID:            "site-raw-ip-v4",
			Category:      "auto_learned",
			RoutingPolicy: "direct",
			Domains:       []string{"142.250.74.14"},
		},
		{
			ID:            "site-raw-ip-v6",
			Category:      "auto_learned",
			RoutingPolicy: "smartdns",
			Domains:       []string{"2a00:1450:4010::200e"},
		},
		{
			ID:            "site-beacons2-gvt2-com",
			Category:      "auto_learned",
			RoutingPolicy: "overseas",
			Domains:       []string{"beacons2.gvt2.com"},
		},
		{
			ID:            "site-youtube-googleapis-com",
			Category:      "auto_learned",
			RoutingPolicy: "overseas",
			Domains:       []string{"youtube.googleapis.com"},
		},
		{
			ID:            "site-gemini-gstatic-com",
			Category:      "smartdns",
			RoutingPolicy: "smartdns",
			Domains:       []string{"gemini.gstatic.com"},
		},
		{
			ID:            "site-gemini-gstatic-auto",
			Category:      "auto_learned",
			RoutingPolicy: "smartdns",
			Domains:       []string{"gemini.gstatic.com"},
		},
		{
			ID:            "site-drive-google-direct",
			Category:      "direct",
			RoutingPolicy: "direct",
			Domains:       []string{"drive.google.com"},
		},
		{
			ID:            "site-docs-googleusercontent-smartdns",
			Category:      "smartdns",
			RoutingPolicy: "smartdns",
			Domains:       []string{"doc-0s-9c-docs.googleusercontent.com"},
		},
		{
			ID:            "site-withgoogle-smartdns",
			Category:      "auto_learned",
			RoutingPolicy: "smartdns",
			Domains:       []string{"experiments.withgoogle.com"},
		},
		{
			ID:            "site-g-co-direct",
			Category:      "auto_learned",
			RoutingPolicy: "direct",
			Domains:       []string{"g.co"},
		},
		{
			ID:            "site-goo-gl-direct",
			Category:      "auto_learned",
			RoutingPolicy: "direct",
			Domains:       []string{"goo.gl"},
		},
		{
			ID:            "legacy-google-search",
			Category:      "search",
			RoutingPolicy: "direct",
			Domains:       []string{"news.google.com"},
		},
		{
			ID:            "site-fastly-jsdelivr-net",
			Category:      "smartdns",
			RoutingPolicy: "smartdns",
			Domains:       []string{"fastly.jsdelivr.net"},
		},
	}
	legacy.mu.Unlock()
	if err := legacy.Save(); err != nil {
		t.Fatalf("Save legacy KB failed: %v", err)
	}

	reloaded := NewKnowledgeBase()
	if err := reloaded.Load(path); err != nil {
		t.Fatalf("Reload legacy KB failed: %v", err)
	}

	// Ensure zero duplicate domains even after migrating legacy KB.
	seen := make(map[string]string)
	for _, r := range reloaded.GetAllRecords() {
		if r.ID == "site-gemini-gstatic-com" || r.ID == "site-gemini-gstatic-auto" ||
			r.ID == "site-drive-google-direct" || r.ID == "site-docs-googleusercontent-smartdns" ||
			r.ID == "site-withgoogle-smartdns" || r.ID == "site-g-co-direct" || r.ID == "site-goo-gl-direct" ||
			r.ID == "legacy-google-search" {
			t.Fatalf("expected stale Google/Gemini/gstatic record %q stripped on Load", r.ID)
		}
		for _, dom := range r.Domains {
			dl := strings.ToLower(strings.TrimSpace(dom))
			if prev, dup := seen[dl]; dup {
				t.Fatalf("duplicate domain %q after reconciliation in %q and %q", dom, prev, r.ID)
			}
			seen[dl] = r.ID
		}
	}

	// Unified Google Search & Workspace hosts MUST reconcile into locked google-gemini (overseas).
	for _, h := range []string{
		"google.com",
		"gstatic.com",
		"gemini.gstatic.com",
		"googleusercontent.com",
		"clients6.google.com",
		"withgoogle.com",
		"g.co",
		"goo.gl",
		"accounts.youtube.com",
		"drive.google.com",
		"doc-0s-9c-docs.googleusercontent.com",
		"experiments.withgoogle.com",
		"www.google.com",
		"www.gstatic.com",
		"ssl.gstatic.com",
		"fonts.gstatic.com",
		"fonts.googleapis.com",
		"translate.google.com",
		"waa-pa.googleapis.com",
		"csp.withgoogle.com",
		"play.google.com",
		"oauthaccountmanager.googleapis.com",
	} {
		rec, ok := reloaded.Lookup(h)
		if !ok || rec.ID != "google-gemini" || rec.RoutingPolicy != "overseas" || !rec.IsLocked {
			t.Fatalf("expected %s reconciled into locked google-gemini overseas, got %+v (ok=%v)", h, rec, ok)
		}
	}
	if rec, ok := reloaded.Lookup("fastly.jsdelivr.net"); !ok || rec.ID != "site-fastly-jsdelivr-net" || rec.RoutingPolicy != "smartdns" {
		t.Fatalf("expected non-Google SmartDNS record fastly.jsdelivr.net preserved, got %+v (ok=%v)", rec, ok)
	}

	// Stale auto_learned AI CDN & raw IP records must be stripped.
	for _, gone := range []string{
		"beacons2.gvt2.com",
		"featureassets.org",
		"cdn-prod.securiti.ai",
		"142.250.74.14",
		"2a00:1450:4010::200e",
	} {
		if rec, ok := reloaded.Lookup(gone); ok {
			t.Fatalf("expected stale auto_learned %s removed on Load, still got %+v", gone, rec)
		}
	}

	if rec, ok := reloaded.Lookup("edgedl.me.gvt1.com"); !ok || rec.RoutingPolicy != "overseas_tunnel" {
		t.Fatalf("expected edgedl.me.gvt1.com preserved for Antigravity, got %+v (ok=%v)", rec, ok)
	}
	for _, agHost := range []string{
		"lh3.googleusercontent.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.sandbox.googleapis.com",
		"cloudaicompanion.googleapis.com",
		"businessaicode.googleapis.com",
		"antigravity-auto-updater-974169037036.us-central1.run.app",
		"antigravity-hub-auto-updater-974169037036.us-central1.run.app",
	} {
		if rec, ok := reloaded.Lookup(agHost); !ok || rec.ID != "ai-antigravity-cloudcode" || rec.RoutingPolicy != "overseas_tunnel" {
			t.Fatalf("expected %s reconciled onto ai-antigravity-cloudcode, got %+v (ok=%v)", agHost, rec, ok)
		}
	}
	if rec, ok := reloaded.Lookup("rr1---sn-test.c.youtube.com"); !ok || rec.RoutingPolicy != "desync" {
		t.Fatalf("expected c.youtube.com migrated into youtube-video, got %+v (ok=%v)", rec, ok)
	}
	for _, h := range []string{
		"yt3.googleusercontent.com",
		"yt4.googleusercontent.com",
		"youtube.googleapis.com",
		"youtubei.googleapis.com",
		"jnn-pa.googleapis.com",
		"redirector.gvt1.com",
		"beacons.gcp.gvt2.com",
		"beacons5.gvt3.com",
	} {
		if rec, ok := reloaded.Lookup(h); !ok || rec.ID != "youtube-web" || rec.RoutingPolicy != "desync" {
			t.Fatalf("expected %s migrated into youtube-web desync, got %+v (ok=%v)", h, rec, ok)
		}
	}

	// Verify synthesis fallback when legacy KB has ai-antigravity-cloudcode without google-gemini.
	noGeminiPath := filepath.Join(dir, "legacy_no_gemini.json")
	noGemini := NewKnowledgeBase()
	_ = noGemini.Load(noGeminiPath)
	noGemini.mu.Lock()
	noGemini.records = []KBRecord{
		{
			ID:            "ai-antigravity-cloudcode",
			Category:      "ai",
			IsLocked:      true,
			RoutingPolicy: "overseas_tunnel",
			Domains:       []string{"antigravity.google", "google.com", "gstatic.com"},
		},
	}
	noGemini.mu.Unlock()
	if err := noGemini.Save(); err != nil {
		t.Fatalf("Save noGemini failed: %v", err)
	}
	noGeminiReloaded := NewKnowledgeBase()
	if err := noGeminiReloaded.Load(noGeminiPath); err != nil {
		t.Fatalf("Reload noGemini failed: %v", err)
	}
	if rec, ok := noGeminiReloaded.Lookup("www.google.com"); !ok || rec.ID != "google-gemini" || rec.RoutingPolicy != "overseas" || !rec.IsLocked {
		t.Fatalf("expected google-gemini synthesized with www.google.com on Load, got %+v (ok=%v)", rec, ok)
	}
}

func TestKnowledgeBaseCleansStaleWorkersPagesAndQwenRecordsOnLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kb_stale_workers_qwen.json")

	kbInst := NewKnowledgeBase()
	if err := kbInst.Load(path); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	kbInst.mu.Lock()
	kbInst.records = []KBRecord{
		{
			ID:            "site-ewwonet-ewwo-workers-dev",
			Category:      "auto_learned",
			RoutingPolicy: "direct",
			Domains:       []string{"ewwonet.ewwo.workers.dev"},
			OptimalParams: map[string]string{"auto_detected": "true"},
		},
		{
			ID:            "site-preview-pages-dev",
			Category:      "auto_learned",
			RoutingPolicy: "smartdns",
			Domains:       []string{"preview.pages.dev"},
			OptimalParams: map[string]string{"auto_detected": "true"},
		},
		{
			ID:            "site-passport-qwen-ai",
			Category:      "auto_learned",
			RoutingPolicy: "direct",
			Domains:       []string{"passport.qwen.ai"},
			OptimalParams: map[string]string{"auto_detected": "true"},
		},
		{
			ID:            "site-chat-qwenlm-ai",
			Category:      "auto_learned",
			RoutingPolicy: "smartdns",
			Domains:       []string{"chat.qwenlm.ai"},
			OptimalParams: map[string]string{"auto_detected": "true"},
		},
		{
			ID:            "site-overseas-workers-dev",
			Category:      "auto_learned",
			RoutingPolicy: "overseas",
			Domains:       []string{"keep.workers.dev"},
			OptimalParams: map[string]string{"auto_detected": "true"},
		},
	}
	kbInst.mu.Unlock()
	if err := kbInst.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	reloaded := NewKnowledgeBase()
	if err := reloaded.Load(path); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}

	for _, gone := range []string{
		"ewwonet.ewwo.workers.dev",
		"preview.pages.dev",
		"passport.qwen.ai",
		"chat.qwenlm.ai",
	} {
		if rec, ok := reloaded.Lookup(gone); ok {
			t.Fatalf("expected stale auto_detected direct/smartdns %s cleaned on Load, still got %+v", gone, rec)
		}
	}
	if rec, ok := reloaded.Lookup("keep.workers.dev"); !ok || rec.RoutingPolicy != "overseas" {
		t.Fatalf("expected overseas record keep.workers.dev preserved, got %+v (ok=%v)", rec, ok)
	}
}

func TestBlockedNodesTTLSyntheticPurgeAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "knowledge_base.json")
	store := NewKnowledgeBase()
	if err := store.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}

	expiredTS := time.Now().Add(-25 * time.Minute).Unix()
	freshTS := time.Now().Unix()

	store.mu.Lock()
	store.records = []KBRecord{
		{
			ID:            "site-ttl-test",
			Category:      "auto_learned",
			RoutingPolicy: "overseas",
			Domains:       []string{"ttl.example"},
			OptimalParams: map[string]string{
				"blocked_nodes":      "tgws_builtin,expired_node,fresh_node,legacy_no_ts",
				"blocked_node_times": fmt.Sprintf("expired_node=%d,fresh_node=%d", expiredTS, freshTS),
				"sticky_node_id":     "fresh_node",
			},
			LastTestedTime: time.Now().Format(time.RFC3339),
		},
	}
	store.mu.Unlock()
	if err := store.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded := NewKnowledgeBase()
	if err := reloaded.Load(path); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	sticky, excluded := reloaded.GetPreferredNodeForDomain("ttl.example")
	if excluded["tgws_builtin"] {
		t.Fatalf("expected synthetic tgws_builtin purged from excluded: %v", excluded)
	}
	if excluded["expired_node"] {
		t.Fatalf("expected expired_node evicted from excluded: %v", excluded)
	}
	if !excluded["fresh_node"] || !excluded["legacy_no_ts"] {
		t.Fatalf("expected fresh_node and migrated legacy_no_ts kept in excluded: %v", excluded)
	}
	if sticky != "" {
		t.Fatalf("expected sticky suppressed when blocked, got %q", sticky)
	}

	// Ensure Load persisted the migration timestamp for legacy_no_ts so it cannot ride LastTestedTime forever.
	rec, _ := reloaded.Lookup("ttl.example")
	if !strings.Contains(rec.OptimalParams["blocked_node_times"], "legacy_no_ts=") {
		t.Fatalf("expected legacy_no_ts stamped in blocked_node_times, got %q", rec.OptimalParams["blocked_node_times"])
	}
	if strings.Contains(rec.OptimalParams["blocked_nodes"], "tgws_builtin") {
		t.Fatalf("expected tgws_builtin removed from persisted blocked_nodes, got %q", rec.OptimalParams["blocked_nodes"])
	}

	// MarkNodeRejectedForDomain must ignore synthetic tgws_builtin.
	reloaded.MarkNodeRejectedForDomain("ttl.example", "tgws_builtin")
	_, excluded2 := reloaded.GetPreferredNodeForDomain("ttl.example")
	if excluded2["tgws_builtin"] {
		t.Fatalf("expected MarkNodeRejectedForDomain to ignore tgws_builtin, got %v", excluded2)
	}
}
