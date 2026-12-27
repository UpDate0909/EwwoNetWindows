package kb

import (
	"path/filepath"
	"strings"
	"testing"
)

var chromeGeminiAndVariationsHosts = []string{
	"optimizationguide-pa.googleapis.com",
	"geller-pa.googleapis.com",
	"chromegemini-pa.googleapis.com",
	"proactivebackend-pa.googleapis.com",
	"clientservices.googleapis.com",
}

func TestRealKBContainsChromeGeminiAndVariationsHosts(t *testing.T) {
	realKB := NewKnowledgeBase()
	if err := realKB.Load(filepath.Join("..", "..", "data", "knowledge_base.json")); err != nil {
		t.Fatalf("Load real knowledge_base.json: %v", err)
	}

	seen := make(map[string]string)
	var geminiDomains []string
	for _, rec := range realKB.GetAllRecords() {
		if rec.ID == "google-gemini" {
			geminiDomains = append([]string(nil), rec.Domains...)
		}
		for _, d := range rec.Domains {
			norm := strings.ToLower(strings.TrimSpace(d))
			if prev, dup := seen[norm]; dup {
				t.Fatalf("duplicate domain %q in %q and %q", d, prev, rec.ID)
			}
			seen[norm] = rec.ID
		}
	}

	if len(geminiDomains) == 0 {
		t.Fatal("expected google-gemini record in data/knowledge_base.json")
	}

	for _, host := range chromeGeminiAndVariationsHosts {
		rec, ok := realKB.Lookup(host)
		if !ok || rec.ID != "google-gemini" || rec.RoutingPolicy != "overseas" || !rec.IsLocked {
			t.Fatalf("expected %s mapped to locked google-gemini overseas in real KB, got ok=%v rec=%+v", host, ok, rec)
		}
	}

	// Ensure YouTube media/beacon policies remain untouched.
	for _, yt := range []string{"googlevideo.com", "youtubei.googleapis.com", "jnn-pa.googleapis.com"} {
		rec, ok := realKB.Lookup(yt)
		if !ok || rec.RoutingPolicy != "desync" || !rec.IsLocked {
			t.Fatalf("expected YouTube host %s to stay locked desync, got ok=%v rec=%+v", yt, ok, rec)
		}
	}
}

func TestReconcileLegacyKBAppendsChromeGeminiHostsOrderAndIdempotency(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "knowledge_base.json")

	legacy := NewKnowledgeBase()
	if err := legacy.Load(path); err != nil {
		t.Fatalf("Load missing KB: %v", err)
	}
	legacy.mu.Lock()
	legacy.records = []KBRecord{
		{
			ID:               "google-gemini",
			Name:             "Google Gemini AI (Web & Desktop)",
			Category:         "ai",
			Domains:          []string{"gemini.google.com", "aistudio.google.com"},
			RoutingPolicy:    "overseas",
			ConnectionMethod: "Overseas-Tunnel",
			IsLocked:         true,
		},
		{
			ID:            "site-optimizationguide-pa-googleapis-com",
			Name:          "optimizationguide-pa.googleapis.com",
			Category:      "auto_learned",
			RoutingPolicy: "direct",
			Domains:       []string{"optimizationguide-pa.googleapis.com"},
		},
		{
			ID:            "site-clientservices-googleapis-com",
			Name:          "clientservices.googleapis.com",
			Category:      "smartdns",
			RoutingPolicy: "smartdns",
			Domains:       []string{"clientservices.googleapis.com"},
		},
		{
			ID:            "site-geller-pa-overseas",
			Name:          "geller-pa.googleapis.com",
			Category:      "auto_learned",
			RoutingPolicy: "overseas_tunnel",
			Domains:       []string{"geller-pa.googleapis.com"},
		},
	}
	legacy.mu.Unlock()
	if err := legacy.Save(); err != nil {
		t.Fatalf("Save legacy KB: %v", err)
	}

	reloaded := NewKnowledgeBase()
	if err := reloaded.Load(path); err != nil {
		t.Fatalf("Load legacy KB: %v", err)
	}

	// Verify stale duplicate site-* entries were stripped.
	for _, r := range reloaded.GetAllRecords() {
		if strings.HasPrefix(r.ID, "site-") {
			t.Fatalf("expected stale duplicate record %q stripped on Load", r.ID)
		}
	}

	var firstDomains []string
	for _, r := range reloaded.GetAllRecords() {
		if r.ID == "google-gemini" {
			firstDomains = append([]string(nil), r.Domains...)
			break
		}
	}
	if len(firstDomains) < 2+len(chromeGeminiAndVariationsHosts) {
		t.Fatalf("unexpected google-gemini domain count after reconciliation: %v", firstDomains)
	}
	if firstDomains[0] != "gemini.google.com" || firstDomains[1] != "aistudio.google.com" {
		t.Fatalf("expected original domain prefix order preserved, got %v", firstDomains[:2])
	}

	// Verify the 5 Chrome Gemini & Variations hosts were appended in exact order at the tail.
	tail := firstDomains[len(firstDomains)-len(chromeGeminiAndVariationsHosts):]
	for i, want := range chromeGeminiAndVariationsHosts {
		if tail[i] != want {
			t.Fatalf("expected appended domain[%d] = %q, got %q (all=%v)", i, want, tail[i], firstDomains)
		}
		rec, ok := reloaded.Lookup(want)
		if !ok || rec.ID != "google-gemini" || rec.RoutingPolicy != "overseas" || !rec.IsLocked {
			t.Fatalf("expected %s reconciled into locked google-gemini overseas, got ok=%v rec=%+v", want, ok, rec)
		}
	}

	// Idempotency: Save and Load again must produce the exact same slice without duplicates or reordering.
	if err := reloaded.Save(); err != nil {
		t.Fatalf("Save reconciled KB: %v", err)
	}
	reloadedAgain := NewKnowledgeBase()
	if err := reloadedAgain.Load(path); err != nil {
		t.Fatalf("Reload reconciled KB: %v", err)
	}

	var secondDomains []string
	for _, r := range reloadedAgain.GetAllRecords() {
		if r.ID == "google-gemini" {
			secondDomains = append([]string(nil), r.Domains...)
			break
		}
	}
	if len(secondDomains) != len(firstDomains) {
		t.Fatalf("expected idempotent domain count %d, got %d (%v)", len(firstDomains), len(secondDomains), secondDomains)
	}
	for i := range firstDomains {
		if secondDomains[i] != firstDomains[i] {
			t.Fatalf("expected idempotent domain order at index %d: want %q, got %q", i, firstDomains[i], secondDomains[i])
		}
	}
}
