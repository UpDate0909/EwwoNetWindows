package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultSiteBaseURL is the official EwwoNet distribution host.
	DefaultSiteBaseURL = "https://ewwonet.ewwo.workers.dev"
	// DefaultLatestAPIURL is the official JSON release manifest endpoint.
	DefaultLatestAPIURL = "https://ewwonet.ewwo.workers.dev/api/latest"

	defaultCheckInterval        = 30 * time.Minute
	defaultInitialDelay         = 15 * time.Second
	defaultRequestTimeout       = 20 * time.Second
	defaultHeaderTimeout        = 10 * time.Second
	defaultDirectRequestTimeout = 10 * time.Second
	defaultDirectStallTimeout   = 10 * time.Second
	defaultDirectAttemptTimeout = 45 * time.Second
	defaultProxyStallTimeout    = 15 * time.Second
	defaultDownloadTimeout      = 4 * time.Minute
	defaultRetryIntervalOnError = 2 * time.Minute
	maxBackupAttempts           = 2
	defaultMaxDownloadBytes     = 256 << 20 // 256 MiB
	defaultMaxManifestBytes     = 1 << 20   // 1 MiB
	maxAllowedRedirects         = 5
)

var (
	// ErrUpdateNotReady is returned by TriggerInstall when no verified installer is ready on disk.
	ErrUpdateNotReady = errors.New("updater: verified update package is not ready")
	// ErrUpdateInstalling is returned when installation has already been started.
	ErrUpdateInstalling = errors.New("updater: update installation already in progress")
)

// Status describes the real, verified state of background update detection and download.
// Ready is strictly true ONLY after the downloaded installer file has passed SHA-256 and PE verification.
type Status struct {
	Available   bool   `json:"update_available"`
	Ready       bool   `json:"update_ready"`
	Checking    bool   `json:"update_checking"`
	Downloading bool   `json:"update_downloading"`
	Installing  bool   `json:"update_installing"`
	Version     string `json:"update_version"`
	Notes       string `json:"update_notes"`
	FileName    string `json:"update_file_name"`
	FileSize    int64  `json:"update_size_bytes"`
	LastChecked string `json:"update_last_checked,omitempty"`
	Error       string `json:"update_error,omitempty"`
	FilePath    string `json:"-"`
	SHA256      string `json:"-"`
}

// Config configures the background auto-update manager.
type Config struct {
	Platform             string
	CurrentVersion       string
	WorkDir              string
	LatestURL            string
	CheckInterval        time.Duration
	InitialDelay         time.Duration
	RetryIntervalOnError time.Duration
	Disabled             bool
	AllowInsecureHTTP    bool
	DialContext          func(ctx context.Context, network, addr string) (net.Conn, error)
	FallbackDialContext  func(ctx context.Context, network, addr string) (net.Conn, error)
	OnBackupFailureFn    func(err error)
	PreferFallbackFn     func() bool
	LogFn                func(format string, args ...any)
	LaunchInstallerFn    func(installerPath string) error
	TriggerShutdownFn    func()
}

type latestManifestResponse struct {
	OK      bool                  `json:"ok"`
	Windows *windowsReleaseRecord `json:"windows"`
	Android *androidReleaseRecord `json:"android"`
}

type windowsReleaseRecord struct {
	Version     string `json:"version"`
	URL         string `json:"url"`
	FileName    string `json:"fileName"`
	SHA256      string `json:"sha256"`
	Signature   string `json:"signature"`
	SizeBytes   int64  `json:"sizeBytes"`
	PublishedAt string `json:"publishedAt"`
	Notes       string `json:"notes"`
}

// Manager periodically checks for new releases, downloads installers in the background,
// verifies cryptographic SHA-256 integrity, and triggers silent upgrade installation on user request.
type Manager struct {
	cfg           Config
	platform      string
	latestParsed  *url.URL
	updatesDir    string
	primaryClient *http.Client
	backupClient  *http.Client

	requestTimeout       time.Duration
	directRequestTimeout time.Duration
	directStallTimeout   time.Duration
	directAttemptTimeout time.Duration
	proxyStallTimeout    time.Duration
	proxyAttemptTimeout  time.Duration
	retryIntervalOnError time.Duration

	mu          sync.RWMutex
	checkMu     sync.Mutex
	status      Status
	wakeCheckCh chan struct{}

	bgMu     sync.Mutex
	bgCtx    context.Context
	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup
}

// NewManager creates an auto-update Manager configured with cfg.
func NewManager(cfg Config) *Manager {
	if strings.TrimSpace(cfg.LatestURL) == "" {
		cfg.LatestURL = DefaultLatestAPIURL
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = defaultCheckInterval
	}
	if cfg.InitialDelay < 0 {
		cfg.InitialDelay = 0
	}
	if strings.TrimSpace(cfg.WorkDir) == "" {
		cfg.WorkDir = "."
	}
	platform := normalizePlatform(cfg.Platform)
	if cfg.LaunchInstallerFn == nil {
		if platform == PlatformAndroid {
			cfg.LaunchInstallerFn = unsupportedAndroidLaunch
		} else {
			cfg.LaunchInstallerFn = launchInstallerDetached
		}
	}

	parsed, err := url.Parse(strings.TrimSpace(cfg.LatestURL))
	if err != nil {
		parsed = nil
	}

	retryInterval := cfg.RetryIntervalOnError
	if retryInterval <= 0 {
		retryInterval = defaultRetryIntervalOnError
		if cfg.CheckInterval < retryInterval {
			retryInterval = cfg.CheckInterval
		}
	}

	m := &Manager{
		cfg:                  cfg,
		platform:             platform,
		latestParsed:         parsed,
		updatesDir:           filepath.Join(cfg.WorkDir, "updates"),
		primaryClient:        buildUpdateHTTPClient(cfg.DialContext, parsed, cfg.AllowInsecureHTTP),
		requestTimeout:       defaultRequestTimeout,
		directRequestTimeout: defaultDirectRequestTimeout,
		directStallTimeout:   defaultDirectStallTimeout,
		directAttemptTimeout: defaultDirectAttemptTimeout,
		proxyStallTimeout:    defaultProxyStallTimeout,
		proxyAttemptTimeout:  defaultDownloadTimeout,
		retryIntervalOnError: retryInterval,
		wakeCheckCh:          make(chan struct{}, 1),
	}
	if cfg.FallbackDialContext != nil {
		m.backupClient = buildUpdateHTTPClient(cfg.FallbackDialContext, parsed, cfg.AllowInsecureHTTP)
	}
	m.restorePendingUpdateFromDisk()
	return m
}

const (
	pendingUpdateFileName = "pending_update.json"
	maxPendingAutoTries   = 2
)

type pendingUpdateMeta struct {
	Platform  string `json:"platform"`
	Version   string `json:"version"`
	FileName  string `json:"file_name"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	Notes     string `json:"notes,omitempty"`
	Attempts  int    `json:"attempts"`
}

func (m *Manager) pendingMetaPath() string {
	return filepath.Join(m.updatesDir, pendingUpdateFileName)
}

func (m *Manager) savePendingMeta(meta pendingUpdateMeta) {
	if m == nil || m.updatesDir == "" {
		return
	}
	_ = os.MkdirAll(m.updatesDir, 0o755)
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return
	}
	tmp := m.pendingMetaPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Remove(m.pendingMetaPath())
	_ = os.Rename(tmp, m.pendingMetaPath())
}

func (m *Manager) loadPendingMeta() (pendingUpdateMeta, bool) {
	var meta pendingUpdateMeta
	if m == nil || m.updatesDir == "" {
		return meta, false
	}
	raw, err := os.ReadFile(m.pendingMetaPath())
	if err != nil {
		return meta, false
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return meta, false
	}
	return meta, true
}

func (m *Manager) restorePendingUpdateFromDisk() {
	meta, ok := m.loadPendingMeta()
	if !ok {
		return
	}
	ver := strings.TrimSpace(strings.TrimPrefix(meta.Version, "v"))
	sha := strings.ToLower(strings.TrimSpace(meta.SHA256))
	if ver == "" || !isValidSHA256Hex(sha) {
		_ = os.Remove(m.pendingMetaPath())
		return
	}
	if cmp, err := CompareVersions(ver, m.cfg.CurrentVersion); err != nil || cmp <= 0 {
		_ = os.Remove(m.pendingMetaPath())
		m.cleanupUpdatesDirExcept("")
		return
	}
	safeName, err := sanitizePackageFileName(m.platform, meta.FileName, ver, meta.FileName)
	if err != nil {
		_ = os.Remove(m.pendingMetaPath())
		return
	}
	destPath, err := m.resolveSafeDestPath(safeName)
	if err != nil {
		_ = os.Remove(m.pendingMetaPath())
		return
	}
	valid, actualSize := verifyPackageOnDisk(m.platform, destPath, sha, meta.SizeBytes)
	if !valid {
		_ = os.Remove(m.pendingMetaPath())
		return
	}
	m.mu.Lock()
	m.status.Available = true
	m.status.Ready = true
	m.status.Downloading = false
	m.status.Version = ver
	m.status.Notes = strings.TrimSpace(meta.Notes)
	m.status.FileName = safeName
	m.status.FilePath = destPath
	m.status.FileSize = actualSize
	m.status.SHA256 = sha
	m.status.Error = ""
	m.mu.Unlock()
	m.logf("Restored verified pending update from disk: v%s (%d bytes)", ver, actualSize)
}

// Start begins periodic background update checks & pre-downloads unless Disabled is true.
func (m *Manager) Start(ctx context.Context) {
	if m == nil || m.cfg.Disabled {
		return
	}
	m.bgMu.Lock()
	defer m.bgMu.Unlock()
	if m.bgCancel != nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.bgCtx = runCtx
	m.bgCancel = cancel
	m.bgWG.Add(1)
	go func() {
		defer m.bgWG.Done()
		delay := m.cfg.InitialDelay
		if delay == 0 {
			delay = defaultInitialDelay
		}
		initTimer := time.NewTimer(delay)
		select {
		case <-runCtx.Done():
			initTimer.Stop()
			return
		case <-initTimer.C:
		case <-m.wakeCheckCh:
			initTimer.Stop()
		}
		if runCtx.Err() != nil {
			return
		}
		m.CheckNow(runCtx)

		for {
			timer := time.NewTimer(m.nextCheckInterval())
			select {
			case <-runCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
				m.CheckNow(runCtx)
			case <-m.wakeCheckCh:
				timer.Stop()
				st := m.StatusSnapshot()
				if !st.Ready && (st.Available || st.Error != "" || st.LastChecked == "") {
					m.CheckNow(runCtx)
				}
			}
		}
	}()
}

// Stop cancels background update checks and waits cleanly for the worker goroutine to exit.
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	m.bgMu.Lock()
	cancel := m.bgCancel
	m.bgCancel = nil
	m.bgCtx = nil
	m.bgMu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.bgWG.Wait()
	if m.primaryClient != nil {
		m.primaryClient.CloseIdleConnections()
	}
	if m.backupClient != nil {
		m.backupClient.CloseIdleConnections()
	}
}

// StatusSnapshot returns the current thread-safe updater status.
func (m *Manager) StatusSnapshot() Status {
	if m == nil {
		return Status{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status
}

// CheckNow queries the site manifest and, when a strictly newer valid Windows release exists,
// downloads and cryptographically verifies it in the background before setting Ready=true.
func (m *Manager) CheckNow(ctx context.Context) (ret Status) {
	if m == nil {
		return Status{}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.checkMu.Lock()
	defer m.checkMu.Unlock()

	if m.cfg.Disabled && strings.TrimSpace(m.cfg.LatestURL) == "" {
		return m.StatusSnapshot()
	}
	if m.latestParsed == nil || !isAllowedUpdateURL(m.latestParsed, m.latestParsed, m.cfg.AllowInsecureHTTP) {
		err := errors.New("invalid or insecure update manifest URL")
		m.setErrorState(err)
		m.logf("Update check skipped: %v", err)
		return m.StatusSnapshot()
	}

	m.mu.Lock()
	if m.status.Installing {
		snap := m.status
		m.mu.Unlock()
		return snap
	}
	wasReady := m.status.Ready
	prevVersion := m.status.Version
	m.status.Checking = true
	m.status.Error = ""
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.status.Checking = false
		m.status.Downloading = false
		m.status.LastChecked = time.Now().UTC().Format(time.RFC3339)
		ret = m.status
		m.mu.Unlock()
	}()

	body, err := m.fetchBytesWithFallback(ctx, m.latestParsed.String(), defaultMaxManifestBytes)
	if err != nil {
		wrapped := fmt.Errorf("manifest fetch failed: %w", err)
		m.setErrorState(wrapped)
		m.logf("Update check failed: %v", wrapped)
		return m.StatusSnapshot()
	}

	var manifest latestManifestResponse
	if err := json.Unmarshal(body, &manifest); err != nil {
		wrapped := fmt.Errorf("invalid manifest JSON: %w", err)
		m.setErrorState(wrapped)
		m.logf("Update check failed: %v", wrapped)
		return m.StatusSnapshot()
	}
	if !manifest.OK {
		m.clearAvailableState("")
		return m.StatusSnapshot()
	}

	rel, ok := extractPlatformRelease(manifest, m.platform)
	if !ok {
		m.clearAvailableState("")
		return m.StatusSnapshot()
	}
	remoteVer := strings.TrimSpace(strings.TrimPrefix(rel.Version, "v"))
	if remoteVer == "" {
		m.clearAvailableState("")
		return m.StatusSnapshot()
	}

	cmp, cmpErr := CompareVersions(remoteVer, m.cfg.CurrentVersion)
	if cmpErr != nil {
		wrapped := fmt.Errorf("invalid remote version %q: %w", rel.Version, cmpErr)
		m.setErrorState(wrapped)
		m.logf("Update check failed: %v", wrapped)
		return m.StatusSnapshot()
	}
	if cmp <= 0 {
		// Current version is up to date or newer; clean old downloaded files if present.
		m.clearAvailableState("")
		m.cleanupUpdatesDirExcept("")
		m.logf("Update check OK: local v%s is up to date (remote v%s)", m.cfg.CurrentVersion, remoteVer)
		return m.StatusSnapshot()
	}

	expectedSHA := strings.ToLower(strings.TrimSpace(rel.SHA256))
	if !isValidSHA256Hex(expectedSHA) {
		msg := "release manifest missing valid sha256 checksum"
		m.setPendingErrorState(remoteVer, rel.Notes, msg)
		m.logf("Update v%s rejected: %s", remoteVer, msg)
		return m.StatusSnapshot()
	}

	dlURL, err := resolveAndValidateDownloadURL(m.latestParsed, rel.URL, m.cfg.AllowInsecureHTTP)
	if err != nil {
		m.setPendingErrorState(remoteVer, rel.Notes, err.Error())
		m.logf("Update v%s rejected: %v", remoteVer, err)
		return m.StatusSnapshot()
	}

	safeName, err := sanitizePackageFileName(m.platform, rel.FileName, remoteVer, dlURL.Path)
	if err != nil {
		m.setPendingErrorState(remoteVer, rel.Notes, err.Error())
		m.logf("Update v%s rejected: %v", remoteVer, err)
		return m.StatusSnapshot()
	}

	destPath, err := m.resolveSafeDestPath(safeName)
	if err != nil {
		m.setPendingErrorState(remoteVer, rel.Notes, err.Error())
		m.logf("Update v%s rejected: %v", remoteVer, err)
		return m.StatusSnapshot()
	}

	// Fast reuse when already downloaded and verified identically on disk.
	if ok, actualSize := verifyPackageOnDisk(m.platform, destPath, expectedSHA, rel.SizeBytes); ok {
		m.cleanupUpdatesDirExcept(safeName)
		m.markReadyState(remoteVer, rel.Notes, safeName, destPath, expectedSHA, actualSize)
		if !wasReady || prevVersion != remoteVer {
			m.logf("Update verified ready: v%s (%d bytes)", remoteVer, actualSize)
		}
		return m.StatusSnapshot()
	}

	if err := os.MkdirAll(m.updatesDir, 0o755); err != nil {
		msg := fmt.Sprintf("mkdir updates: %v", err)
		m.setPendingErrorState(remoteVer, rel.Notes, msg)
		m.logf("Update v%s failed: %s", remoteVer, msg)
		return m.StatusSnapshot()
	}

	m.mu.Lock()
	m.status.Available = true
	m.status.Ready = false
	m.status.Downloading = true
	m.status.Version = remoteVer
	m.status.Notes = strings.TrimSpace(rel.Notes)
	m.status.FileName = safeName
	m.status.FileSize = rel.SizeBytes
	m.status.FilePath = ""
	m.status.SHA256 = ""
	m.status.Error = ""
	m.mu.Unlock()

	actualSize, err := m.downloadAndVerifyFile(ctx, dlURL.String(), destPath, expectedSHA, rel.SizeBytes)
	if err != nil {
		msg := fmt.Sprintf("download verification failed: %v", err)
		m.setPendingErrorState(remoteVer, rel.Notes, msg)
		m.logf("Update v%s failed: %s", remoteVer, msg)
		return m.StatusSnapshot()
	}

	m.cleanupUpdatesDirExcept(safeName)
	m.markReadyState(remoteVer, rel.Notes, safeName, destPath, expectedSHA, actualSize)
	m.logf("Update verified ready: v%s (%d bytes)", remoteVer, actualSize)
	return m.StatusSnapshot()
}

// TriggerInstall verifies the downloaded installer integrity on disk once more, spawns
// the silent interactive upgrade installer detached, and schedules core shutdown.
func (m *Manager) TriggerInstall() error {
	if m == nil {
		return ErrUpdateNotReady
	}
	m.mu.Lock()
	if m.status.Installing {
		m.mu.Unlock()
		return ErrUpdateInstalling
	}
	if !m.status.Ready || m.status.FilePath == "" || !isValidSHA256Hex(m.status.SHA256) {
		m.mu.Unlock()
		return ErrUpdateNotReady
	}
	destPath := m.status.FilePath
	expectedSHA := m.status.SHA256
	expectedSize := m.status.FileSize
	targetVer := m.status.Version
	if ok, _ := verifyPackageOnDisk(m.platform, destPath, expectedSHA, expectedSize); !ok {
		m.status.Ready = false
		m.status.FilePath = ""
		m.status.Error = "verified installer missing or altered on disk"
		m.mu.Unlock()
		m.logf("Install rejected for v%s: verified installer missing or altered on disk (%s)", targetVer, destPath)
		return ErrUpdateNotReady
	}
	m.status.Installing = true
	m.status.Error = ""
	m.mu.Unlock()

	if meta, ok := m.loadPendingMeta(); ok {
		meta.Attempts++
		m.savePendingMeta(meta)
	}

	if err := m.cfg.LaunchInstallerFn(destPath); err != nil {
		m.mu.Lock()
		m.status.Installing = false
		m.status.Error = fmt.Sprintf("failed launching installer: %v", err)
		m.mu.Unlock()
		m.logf("Install launch failed for v%s (%s): %v", targetVer, destPath, err)
		return err
	}

	m.logf("Install launched for v%s (%s)", targetVer, filepath.Base(destPath))
	if m.cfg.TriggerShutdownFn != nil {
		fn := m.cfg.TriggerShutdownFn
		time.AfterFunc(250*time.Millisecond, fn)
	}
	return nil
}

func (m *Manager) clearAvailableState(errMsg string) {
	m.mu.Lock()
	m.status.Available = false
	m.status.Ready = false
	m.status.Downloading = false
	m.status.Version = ""
	m.status.Notes = ""
	m.status.FileName = ""
	m.status.FileSize = 0
	m.status.FilePath = ""
	m.status.SHA256 = ""
	m.status.Error = errMsg
	m.mu.Unlock()
	_ = os.Remove(m.pendingMetaPath())
}

func (m *Manager) setErrorState(err error) {
	if err == nil {
		return
	}
	m.mu.Lock()
	m.status.Error = err.Error()
	m.mu.Unlock()
}

func (m *Manager) setPendingErrorState(ver, notes, errMsg string) {
	m.mu.Lock()
	m.status.Available = true
	m.status.Ready = false
	m.status.Downloading = false
	m.status.Version = ver
	m.status.Notes = strings.TrimSpace(notes)
	m.status.FilePath = ""
	m.status.SHA256 = ""
	m.status.Error = errMsg
	m.mu.Unlock()
}

func (m *Manager) markReadyState(ver, notes, safeName, destPath, sha string, size int64) {
	m.mu.Lock()
	m.status.Available = true
	m.status.Ready = true
	m.status.Downloading = false
	m.status.Version = ver
	m.status.Notes = strings.TrimSpace(notes)
	m.status.FileName = safeName
	m.status.FilePath = destPath
	m.status.FileSize = size
	m.status.SHA256 = sha
	m.status.Error = ""
	m.mu.Unlock()

	attempts := 0
	if prev, ok := m.loadPendingMeta(); ok && prev.Version == ver && strings.EqualFold(prev.SHA256, sha) {
		attempts = prev.Attempts
	}
	m.savePendingMeta(pendingUpdateMeta{
		Platform:  m.platform,
		Version:   ver,
		FileName:  safeName,
		SHA256:    sha,
		SizeBytes: size,
		Notes:     strings.TrimSpace(notes),
		Attempts:  attempts,
	})
}

func doGetBytes(
	parentCtx context.Context,
	client *http.Client,
	rawURL string,
	limit int64,
	attemptTimeout time.Duration,
	stallTimeout time.Duration,
) ([]byte, error) {
	if client == nil {
		return nil, &nonTransientError{err: errors.New("nil http client")}
	}
	attemptCtx := parentCtx
	var attemptCancel context.CancelFunc
	if attemptTimeout > 0 {
		attemptCtx, attemptCancel = context.WithTimeout(parentCtx, attemptTimeout)
	} else {
		attemptCtx, attemptCancel = context.WithCancel(parentCtx)
	}
	defer attemptCancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, &nonTransientError{err: err}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "EwwoNet-Updater")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	trackedBody := newStallCancelReader(resp.Body, stallTimeout, attemptCancel)
	defer trackedBody.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{statusCode: resp.StatusCode, target: rawURL}
	}
	body, err := io.ReadAll(io.LimitReader(trackedBody, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, &nonTransientError{err: fmt.Errorf("response exceeded %d bytes", limit)}
	}
	return body, nil
}

func downloadToTempAndVerify(
	parentCtx context.Context,
	client *http.Client,
	platform string,
	rawURL, destPath, expectedSHA string,
	expectedSize int64,
	attemptTimeout time.Duration,
	stallTimeout time.Duration,
) (int64, error) {
	if client == nil {
		return 0, &nonTransientError{err: errors.New("nil http client")}
	}
	attemptCtx := parentCtx
	var attemptCancel context.CancelFunc
	if attemptTimeout > 0 {
		attemptCtx, attemptCancel = context.WithTimeout(parentCtx, attemptTimeout)
	} else {
		attemptCtx, attemptCancel = context.WithCancel(parentCtx)
	}
	defer attemptCancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, &nonTransientError{err: err}
	}
	req.Header.Set("User-Agent", "EwwoNet-Updater")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	trackedBody := newStallCancelReader(resp.Body, stallTimeout, attemptCancel)
	defer trackedBody.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, &httpStatusError{statusCode: resp.StatusCode, target: rawURL, isDownload: true}
	}
	if expectedSize > 0 && expectedSize > defaultMaxDownloadBytes {
		return 0, &nonTransientError{err: fmt.Errorf("declared installer size %d exceeds limit", expectedSize)}
	}

	tmpPath := destPath + ".tmp"
	_ = os.Remove(tmpPath)
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, &nonTransientError{err: err}
	}
	cleanupTmp := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}

	hasher := sha256.New()
	limited := io.LimitReader(trackedBody, defaultMaxDownloadBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(f, hasher), limited)
	if copyErr != nil {
		cleanupTmp()
		return 0, copyErr
	}
	if written > defaultMaxDownloadBytes {
		cleanupTmp()
		return 0, &nonTransientError{err: fmt.Errorf("installer exceeded max allowed size %d", defaultMaxDownloadBytes)}
	}
	if written < 2 {
		cleanupTmp()
		return 0, errors.New("downloaded installer file is empty or truncated")
	}
	if expectedSize > 0 && written != expectedSize {
		cleanupTmp()
		sizeErr := fmt.Errorf("size mismatch: got %d bytes, want %d", written, expectedSize)
		if written > expectedSize {
			return 0, &nonTransientError{err: sizeErr}
		}
		return 0, sizeErr
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(gotSHA, expectedSHA) {
		cleanupTmp()
		return 0, &nonTransientError{err: fmt.Errorf("sha256 mismatch: got %s, want %s", gotSHA, expectedSHA)}
	}
	if err := f.Sync(); err != nil {
		cleanupTmp()
		return 0, &nonTransientError{err: err}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, &nonTransientError{err: err}
	}

	if sigErr := verifyPackageSignature(platform, tmpPath); sigErr != nil {
		_ = os.Remove(tmpPath)
		return 0, &nonTransientError{err: sigErr}
	}

	_ = os.Remove(destPath)
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, &nonTransientError{err: err}
	}
	return written, nil
}

func hasPESignature(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	return bytes.Equal(magic[:], []byte{'M', 'Z'})
}

func (m *Manager) cleanupUpdatesDirExcept(keepName string) {
	entries, err := os.ReadDir(m.updatesDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if keepName != "" && (strings.EqualFold(e.Name(), keepName) || strings.EqualFold(e.Name(), pendingUpdateFileName)) {
			continue
		}
		_ = os.Remove(filepath.Join(m.updatesDir, e.Name()))
	}
}

func (m *Manager) resolveSafeDestPath(safeName string) (string, error) {
	baseAbs, err := filepath.Abs(m.updatesDir)
	if err != nil {
		return "", err
	}
	destAbs, err := filepath.Abs(filepath.Join(baseAbs, safeName))
	if err != nil {
		return "", err
	}
	prefix := baseAbs + string(filepath.Separator)
	if !strings.HasPrefix(strings.ToLower(destAbs), strings.ToLower(prefix)) {
		return "", errors.New("installer destination escapes updates directory")
	}
	return destAbs, nil
}

// CompareVersions compares two numeric dotted version strings (e.g. "2.10.210" vs "2.10.209").
func CompareVersions(a, b string) (int, error) {
	pa, err := parseDottedVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseDottedVersion(b)
	if err != nil {
		return 0, err
	}
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va > vb {
			return 1, nil
		}
		if va < vb {
			return -1, nil
		}
	}
	return 0, nil
}

func parseDottedVersion(raw string) ([]int, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return nil, errors.New("empty version")
	}
	parts := strings.Split(s, ".")
	if len(parts) > 6 {
		return nil, errors.New("too many version components")
	}
	nums := make([]int, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("empty component in %q", raw)
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return nil, fmt.Errorf("non-numeric component in %q", raw)
			}
		}
		val, err := strconv.Atoi(part)
		if err != nil || val < 0 {
			return nil, fmt.Errorf("invalid version number %q", raw)
		}
		nums[i] = val
	}
	return nums, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

var trustedGitHubRepoPrefixes = []string{
	"/update0909/ewwonetwindows/releases/download/",
	"/update0909/ewwonetandroid/releases/download/",
}

func isAllowedUpdateURL(target, origin *url.URL, allowHTTP bool) bool {
	if target == nil || origin == nil {
		return false
	}
	scheme := strings.ToLower(strings.TrimSpace(target.Scheme))
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(target.Hostname()))
	originHost := strings.ToLower(strings.TrimSpace(origin.Hostname()))
	if host == originHost {
		if target.Port() != "" && origin.Port() != "" && target.Port() != origin.Port() {
			return false
		}
		return true
	}
	// Allow official HTTPS GitHub Release assets (and GitHub CDN redirect hosts) for EwwoNet repositories.
	if scheme != "https" || (target.Port() != "" && target.Port() != "443") {
		return false
	}
	if host == "github.com" {
		p := strings.ToLower(target.EscapedPath())
		for _, prefix := range trustedGitHubRepoPrefixes {
			if strings.HasPrefix(p, prefix) {
				return true
			}
		}
		return false
	}
	if host == "objects.githubusercontent.com" || host == "release-assets.githubusercontent.com" {
		return true
	}
	return false
}

func resolveAndValidateDownloadURL(origin *url.URL, rawURL string, allowHTTP bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("release manifest has empty download URL")
	}
	rel, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid release URL %q: %w", rawURL, err)
	}
	resolved := origin.ResolveReference(rel)
	if !isAllowedUpdateURL(resolved, origin, allowHTTP) {
		return nil, fmt.Errorf("download URL %q does not match trusted release host %q", resolved.String(), origin.Host)
	}
	return resolved, nil
}
