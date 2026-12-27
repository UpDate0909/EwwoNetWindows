package updater

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// PlatformWindows selects the desktop Windows installer manifest and PE validation.
	PlatformWindows = "windows"
	// PlatformAndroid selects the Android APK manifest and ZIP/AndroidManifest validation.
	PlatformAndroid = "android"
)

type androidReleaseRecord struct {
	Available   bool   `json:"available"`
	Version     string `json:"version"`
	URL         string `json:"url"`
	FileName    string `json:"fileName"`
	SHA256      string `json:"sha256"`
	Signature   string `json:"signature"`
	SizeBytes   int64  `json:"sizeBytes"`
	PublishedAt string `json:"publishedAt"`
	Notes       string `json:"notes"`
}

func normalizePlatform(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), PlatformAndroid) {
		return PlatformAndroid
	}
	return PlatformWindows
}

func extractPlatformRelease(manifest latestManifestResponse, platform string) (*windowsReleaseRecord, bool) {
	if normalizePlatform(platform) == PlatformAndroid {
		if manifest.Android == nil || !manifest.Android.Available {
			return nil, false
		}
		a := manifest.Android
		return &windowsReleaseRecord{
			Version:     a.Version,
			URL:         a.URL,
			FileName:    a.FileName,
			SHA256:      a.SHA256,
			Signature:   a.Signature,
			SizeBytes:   a.SizeBytes,
			PublishedAt: a.PublishedAt,
			Notes:       a.Notes,
		}, true
	}
	if manifest.Windows == nil {
		return nil, false
	}
	return manifest.Windows, true
}

func defaultPackageFileName(platform, ver string) string {
	if normalizePlatform(platform) == PlatformAndroid {
		return fmt.Sprintf("EwwoNet_v%s.apk", ver)
	}
	return fmt.Sprintf("EwwoNet_v%s_Setup.exe", ver)
}

func requiredPackageExtension(platform string) string {
	if normalizePlatform(platform) == PlatformAndroid {
		return ".apk"
	}
	return ".exe"
}

func sanitizePackageFileName(platform, rawName, ver, urlPath string) (string, error) {
	candidate := strings.TrimSpace(rawName)
	if candidate == "" {
		candidate = strings.TrimSpace(filepath.Base(urlPath))
	}
	candidate = strings.ReplaceAll(candidate, `\`, "/")
	if strings.Contains(candidate, "/") || strings.Contains(candidate, "..") {
		return "", fmt.Errorf("unsafe package filename %q", rawName)
	}
	base := filepath.Base(candidate)
	if base == "" || base == "." || base == ".." {
		base = defaultPackageFileName(platform, ver)
	}
	reqExt := requiredPackageExtension(platform)
	if !strings.HasSuffix(strings.ToLower(base), reqExt) {
		return "", fmt.Errorf("package filename %q must end with %s", base, reqExt)
	}
	for i := 0; i < len(base); i++ {
		c := base[i]
		valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
		if !valid {
			return "", fmt.Errorf("package filename %q contains invalid characters", base)
		}
	}
	return base, nil
}

func hasAPKSignature(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 22 {
		return false
	}

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	if !bytes.Equal(magic[:], []byte{'P', 'K', 0x03, 0x04}) {
		return false
	}

	zr, err := zip.NewReader(f, info.Size())
	if err != nil || len(zr.File) == 0 {
		return false
	}
	for _, entry := range zr.File {
		if entry != nil && entry.Name == "AndroidManifest.xml" {
			return true
		}
	}
	return false
}

func verifyPackageSignature(platform, path string) error {
	if normalizePlatform(platform) == PlatformAndroid {
		if !hasAPKSignature(path) {
			return errors.New("downloaded APK lacks valid ZIP/AndroidManifest structure")
		}
		return nil
	}
	if !hasPESignature(path) {
		return errors.New("downloaded installer lacks valid Windows PE MZ header")
	}
	return nil
}

func verifyPackageOnDisk(platform, path, expectedSHA string, expectedSize int64) (bool, int64) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 {
		return false, 0
	}
	if expectedSize > 0 && info.Size() != expectedSize {
		return false, 0
	}
	if err := verifyPackageSignature(platform, path); err != nil {
		return false, 0
	}
	f, err := os.Open(path)
	if err != nil {
		return false, 0
	}
	defer f.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return false, 0
	}
	got := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(got, expectedSHA) {
		return false, 0
	}
	return true, info.Size()
}

func unsupportedAndroidLaunch(_ string) error {
	return errors.New("android APK installation must be launched via Android Activity")
}

// VerifiedFilePath re-verifies the downloaded package integrity (size, ZIP/PE signature, and SHA-256)
// on disk and returns its absolute local file path if ready.
func (m *Manager) VerifiedFilePath() (string, error) {
	if m == nil {
		return "", ErrUpdateNotReady
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.status.Ready || m.status.FilePath == "" || !isValidSHA256Hex(m.status.SHA256) {
		return "", ErrUpdateNotReady
	}
	destPath := m.status.FilePath
	if ok, _ := verifyPackageOnDisk(m.platform, destPath, m.status.SHA256, m.status.FileSize); !ok {
		m.status.Ready = false
		m.status.FilePath = ""
		m.status.Error = "verified package missing or altered on disk"
		return "", ErrUpdateNotReady
	}
	return destPath, nil
}
