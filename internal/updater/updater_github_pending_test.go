package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestIsAllowedUpdateURLGitHubReleasesPolicy(t *testing.T) {
	origin, _ := url.Parse("https://ewwonet.ewwo.workers.dev/api/latest")
	cases := []struct {
		raw  string
		want bool
	}{
		{"https://ewwonet.ewwo.workers.dev/downloads/EwwoNet_v2.10.265_Setup.exe", true},
		{"https://github.com/UpDate0909/EwwoNetWindows/releases/download/v2.10.265/EwwoNet_v2.10.265_Setup.exe", true},
		{"https://github.com/UpDate0909/EwwoNetAndroid/releases/download/v2.10.265/EwwoNet_v2.10.265.apk", true},
		{"https://objects.githubusercontent.com/github-production-release-asset-2e65be/12345", true},
		{"https://release-assets.githubusercontent.com/github-production-release-asset/12345", true},
		{"https://github.com/evil/EwwoNetWindows/releases/download/v9.9.9/malware.exe", false},
		{"http://github.com/UpDate0909/EwwoNetWindows/releases/download/v2.10.265/EwwoNet_v2.10.265_Setup.exe", false},
		{"https://evil.example.com/EwwoNet_v2.10.265_Setup.exe", false},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.raw, err)
		}
		if got := isAllowedUpdateURL(u, origin, false); got != tc.want {
			t.Errorf("isAllowedUpdateURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestPendingUpdatePersistsAndRestoresAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	updatesDir := filepath.Join(dir, "updates")
	if err := os.MkdirAll(updatesDir, 0o755); err != nil {
		t.Fatalf("mkdir updates: %v", err)
	}
	payload := []byte("MZ-fake-pe-installer-body-for-unit-test")
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])
	fileName := "EwwoNet_v99.0.1_Setup.exe"
	dest := filepath.Join(updatesDir, fileName)
	if err := os.WriteFile(dest, payload, 0o600); err != nil {
		t.Fatalf("write installer: %v", err)
	}

	m1 := NewManager(Config{
		Platform:       PlatformWindows,
		CurrentVersion: "2.10.265",
		WorkDir:        dir,
		Disabled:       true,
	})
	m1.markReadyState("99.0.1", "Test release", fileName, dest, shaHex, int64(len(payload)))

	// New Manager simulates next app launch.
	m2 := NewManager(Config{
		Platform:       PlatformWindows,
		CurrentVersion: "2.10.265",
		WorkDir:        dir,
		Disabled:       true,
	})
	st := m2.StatusSnapshot()
	if !st.Ready || st.Version != "99.0.1" || st.FileName != fileName {
		t.Fatalf("expected restored ready state v99.0.1, got %+v", st)
	}
	if _, err := m2.VerifiedFilePath(); err != nil {
		t.Fatalf("VerifiedFilePath failed on restored update: %v", err)
	}

	// Outdated pending meta must clear automatically after upgrade.
	m3 := NewManager(Config{
		Platform:       PlatformWindows,
		CurrentVersion: "99.0.1",
		WorkDir:        dir,
		Disabled:       true,
	})
	if m3.StatusSnapshot().Ready {
		t.Fatalf("expected outdated pending update to be cleared after upgrade")
	}
}
