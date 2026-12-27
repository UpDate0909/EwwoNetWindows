package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"2.10.211", "2.10.210", 1, true},
		{"v2.10.211", "2.10.211", 0, true},
		{"2.10.209", "2.10.210", -1, true},
		{"2.11.0", "2.10.999", 1, true},
		{"2.10.211.1", "2.10.211", 1, true},
		{"bad", "2.10.210", 0, false},
		{"", "2.10.210", 0, false},
	}
	for _, tc := range cases {
		got, err := CompareVersions(tc.a, tc.b)
		if tc.ok && err != nil {
			t.Fatalf("CompareVersions(%q,%q) unexpected err: %v", tc.a, tc.b, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("CompareVersions(%q,%q) expected error", tc.a, tc.b)
		}
		if tc.ok && got != tc.want {
			t.Fatalf("CompareVersions(%q,%q)=%d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestUpdaterBackgroundDownloadVerifyAndTriggerInstall(t *testing.T) {
	payload := append([]byte{'M', 'Z', 0x90, 0x00}, []byte("ewwonet-real-pe-test-payload-2.10.211")...)
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	var dlHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"windows": map[string]any{
					"version":   "2.10.211",
					"url":       "/downloads/EwwoNet_v2.10.211_Setup.exe",
					"fileName":  "EwwoNet_v2.10.211_Setup.exe",
					"sha256":    sumHex,
					"sizeBytes": len(payload),
					"notes":     "Hardening update",
				},
			})
		case "/downloads/EwwoNet_v2.10.211_Setup.exe":
			dlHits.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	workDir := t.TempDir()
	// Plant stale old installer file to ensure cleanup removes superseded files.
	updatesDir := filepath.Join(workDir, "updates")
	if err := os.MkdirAll(updatesDir, 0o755); err != nil {
		t.Fatalf("mkdir updates: %v", err)
	}
	staleFile := filepath.Join(updatesDir, "EwwoNet_v2.10.209_Setup.exe")
	if err := os.WriteFile(staleFile, []byte("MZold"), 0o600); err != nil {
		t.Fatalf("write stale: %v", err)
	}

	var launchedPath string
	var shutdownCalled atomic.Bool
	mgr := NewManager(Config{
		CurrentVersion:    "2.10.210",
		WorkDir:           workDir,
		LatestURL:         srv.URL + "/api/latest",
		AllowInsecureHTTP: true,
		LaunchInstallerFn: func(p string) error {
			launchedPath = p
			return nil
		},
		TriggerShutdownFn: func() {
			shutdownCalled.Store(true)
		},
	})

	// TriggerInstall before background download MUST fail cleanly.
	if err := mgr.TriggerInstall(); !errors.Is(err, ErrUpdateNotReady) {
		t.Fatalf("expected ErrUpdateNotReady before download, got %v", err)
	}

	st := mgr.CheckNow(context.Background())
	if !st.Available || !st.Ready || st.Version != "2.10.211" || st.FileName != "EwwoNet_v2.10.211_Setup.exe" || st.FileSize != int64(len(payload)) {
		t.Fatalf("unexpected ready status after CheckNow: %+v", st)
	}
	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale installer removed, stat err=%v", err)
	}

	// Second CheckNow reuses verified cached installer without re-downloading.
	st2 := mgr.CheckNow(context.Background())
	if !st2.Ready || dlHits.Load() != 1 {
		t.Fatalf("expected second check to reuse verified installer (dlHits=%d), got ready=%v", dlHits.Load(), st2.Ready)
	}

	// Tamper detection inside TriggerInstall: alter file bytes on disk -> must reject & reset Ready=false.
	destPath := filepath.Join(updatesDir, "EwwoNet_v2.10.211_Setup.exe")
	origData, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatalf("read downloaded installer: %v", err)
	}
	tampered := append([]byte(nil), origData...)
	tampered[len(tampered)-1] ^= 0xFF
	if err := os.WriteFile(destPath, tampered, 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}
	if err := mgr.TriggerInstall(); !errors.Is(err, ErrUpdateNotReady) {
		t.Fatalf("expected ErrUpdateNotReady after disk tampering, got %v", err)
	}
	if afterTamper := mgr.StatusSnapshot(); afterTamper.Ready {
		t.Fatal("expected Ready=false after tampered file check")
	}

	// Re-download clean file & install cleanly.
	st3 := mgr.CheckNow(context.Background())
	if !st3.Ready || dlHits.Load() != 2 {
		t.Fatalf("expected re-download after tamper (dlHits=%d), ready=%v err=%q", dlHits.Load(), st3.Ready, st3.Error)
	}
	if err := mgr.TriggerInstall(); err != nil {
		t.Fatalf("TriggerInstall failed: %v", err)
	}
	if launchedPath != destPath {
		t.Fatalf("expected launched path %q, got %q", destPath, launchedPath)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !shutdownCalled.Load() {
		time.Sleep(25 * time.Millisecond)
	}
	if !shutdownCalled.Load() {
		t.Fatal("expected TriggerShutdownFn to fire cleanly after installer launch")
	}
}

func TestUpdaterRejectsBadHashMissingHashTraversalAndSameVersion(t *testing.T) {
	t.Run("sha256_mismatch_never_marks_ready", func(t *testing.T) {
		payload := []byte("MZbadhash")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/latest" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true,
					"windows": map[string]any{
						"version":   "2.10.211",
						"url":       "/downloads/EwwoNet_v2.10.211_Setup.exe",
						"fileName":  "EwwoNet_v2.10.211_Setup.exe",
						"sha256":    "0000000000000000000000000000000000000000000000000000000000000000",
						"sizeBytes": len(payload),
					},
				})
				return
			}
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		mgr := NewManager(Config{
			CurrentVersion:    "2.10.210",
			WorkDir:           t.TempDir(),
			LatestURL:         srv.URL + "/api/latest",
			AllowInsecureHTTP: true,
		})
		st := mgr.CheckNow(context.Background())
		if st.Ready {
			t.Fatal("expected Ready=false on SHA-256 mismatch")
		}
		if st.Error == "" {
			t.Fatal("expected non-empty error on SHA-256 mismatch")
		}
	})

	t.Run("path_traversal_and_downgrade_rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"windows": map[string]any{
					"version":   "2.10.211",
					"url":       "/downloads/EwwoNet_v2.10.211_Setup.exe",
					"fileName":  "..\\evil.exe",
					"sha256":    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					"sizeBytes": 100,
				},
			})
		}))
		defer srv.Close()

		mgr := NewManager(Config{
			CurrentVersion:    "2.10.210",
			WorkDir:           t.TempDir(),
			LatestURL:         srv.URL + "/api/latest",
			AllowInsecureHTTP: true,
		})
		st := mgr.CheckNow(context.Background())
		if st.Ready || st.Error == "" {
			t.Fatalf("expected path traversal rejection, got %+v", st)
		}

		// Same or older version clears available & ready cleanly.
		mgrSame := NewManager(Config{
			CurrentVersion:    "2.10.211",
			WorkDir:           t.TempDir(),
			LatestURL:         srv.URL + "/api/latest",
			AllowInsecureHTTP: true,
		})
		stSame := mgrSame.CheckNow(context.Background())
		if stSame.Available || stSame.Ready {
			t.Fatalf("expected Available=false & Ready=false for equal version, got %+v", stSame)
		}
	})
}

func makeUpdaterTestPayload(size int) ([]byte, string) {
	payload := bytes.Repeat([]byte("EWWONET-UPDATER-PAYLOAD-"), (size/24)+2)[:size]
	copy(payload[:4], []byte{'M', 'Z', 0x90, 0x00})
	sum := sha256.Sum256(payload)
	return payload, hex.EncodeToString(sum[:])
}

func writeManifestJSON(w http.ResponseWriter, ver, dlURL, fileName, sha string, size int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": true,
		"windows": map[string]any{
			"version":   ver,
			"url":       dlURL,
			"fileName":  fileName,
			"sha256":    sha,
			"sizeBytes": size,
			"notes":     "Reliability update",
		},
	})
}

func TestUpdaterDirectStallTriggersFallbackAndCompletes(t *testing.T) {
	payload, sumHex := makeUpdaterTestPayload(32 * 1024)
	const partialStallBytes = 22991

	stopStall := make(chan struct{})
	defer close(stopStall)

	var directDlHits atomic.Int32
	stallSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			writeManifestJSON(w, "2.10.211", "/downloads/EwwoNet_v2.10.211_Setup.exe", "EwwoNet_v2.10.211_Setup.exe", sumHex, len(payload))
		case "/downloads/EwwoNet_v2.10.211_Setup.exe":
			directDlHits.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload[:partialStallBytes])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
			case <-stopStall:
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer stallSrv.Close()

	var backupDlHits atomic.Int32
	var gotAcceptEncoding atomic.Value
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			writeManifestJSON(w, "2.10.211", "/downloads/EwwoNet_v2.10.211_Setup.exe", "EwwoNet_v2.10.211_Setup.exe", sumHex, len(payload))
		case "/downloads/EwwoNet_v2.10.211_Setup.exe":
			backupDlHits.Add(1)
			gotAcceptEncoding.Store(r.Header.Get("Accept-Encoding"))
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer goodSrv.Close()

	stallAddr := stallSrv.Listener.Addr().String()
	goodAddr := goodSrv.Listener.Addr().String()
	dialer := &net.Dialer{Timeout: 2 * time.Second}

	var logMu sync.Mutex
	var logs []string
	mgr := NewManager(Config{
		CurrentVersion:    "2.10.210",
		WorkDir:           t.TempDir(),
		LatestURL:         stallSrv.URL + "/api/latest",
		AllowInsecureHTTP: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, stallAddr)
		},
		FallbackDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, goodAddr)
		},
		LogFn: func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		},
	})
	mgr.directRequestTimeout = 300 * time.Millisecond
	mgr.directStallTimeout = 120 * time.Millisecond
	mgr.directAttemptTimeout = 800 * time.Millisecond
	mgr.proxyStallTimeout = 1 * time.Second
	mgr.proxyAttemptTimeout = 2 * time.Second

	start := time.Now()
	st := mgr.CheckNow(context.Background())
	elapsed := time.Since(start)

	if elapsed >= 2*time.Second {
		t.Fatalf("expected fast stall recovery < 2s, took %v", elapsed)
	}
	if !st.Ready || st.Error != "" || st.Version != "2.10.211" || st.FileSize != int64(len(payload)) || st.Checking || st.Downloading || st.LastChecked == "" {
		t.Fatalf("expected verified ready & completed final status after fallback, got %+v", st)
	}
	if directDlHits.Load() != 1 || backupDlHits.Load() != 1 {
		t.Fatalf("expected directDlHits=1 and backupDlHits=1, got direct=%d backup=%d", directDlHits.Load(), backupDlHits.Load())
	}
	if ae, _ := gotAcceptEncoding.Load().(string); ae != "identity" {
		t.Fatalf("expected Accept-Encoding=identity on download request, got %q", ae)
	}
	logMu.Lock()
	joinedLogs := strings.Join(logs, "\n")
	logMu.Unlock()
	if !strings.Contains(joinedLogs, "switching to overseas fallback") {
		t.Fatalf("expected fallback activation log, got:\n%s", joinedLogs)
	}
}

func TestUpdaterPreferFallbackFirstAndAdaptiveRetryRecovery(t *testing.T) {
	payload, sumHex := makeUpdaterTestPayload(16 * 1024)

	t.Run("prefer_fallback_first_and_fallback_to_direct", func(t *testing.T) {
		var directHits atomic.Int32
		var backupHits atomic.Int32
		var backupFail atomic.Bool
		var backupDialAttempts atomic.Int32

		directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			directHits.Add(1)
			switch r.URL.Path {
			case "/api/latest":
				writeManifestJSON(w, "2.10.211", "/downloads/EwwoNet_v2.10.211_Setup.exe", "EwwoNet_v2.10.211_Setup.exe", sumHex, len(payload))
			case "/downloads/EwwoNet_v2.10.211_Setup.exe":
				_, _ = w.Write(payload)
			default:
				http.NotFound(w, r)
			}
		}))
		defer directSrv.Close()

		backupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			backupHits.Add(1)
			switch r.URL.Path {
			case "/api/latest":
				writeManifestJSON(w, "2.10.211", "/downloads/EwwoNet_v2.10.211_Setup.exe", "EwwoNet_v2.10.211_Setup.exe", sumHex, len(payload))
			case "/downloads/EwwoNet_v2.10.211_Setup.exe":
				_, _ = w.Write(payload)
			default:
				http.NotFound(w, r)
			}
		}))
		defer backupSrv.Close()

		directAddr := directSrv.Listener.Addr().String()
		backupAddr := backupSrv.Listener.Addr().String()
		dialer := &net.Dialer{Timeout: 2 * time.Second}

		mgr := NewManager(Config{
			CurrentVersion:    "2.10.210",
			WorkDir:           t.TempDir(),
			LatestURL:         directSrv.URL + "/api/latest",
			AllowInsecureHTTP: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, directAddr)
			},
			FallbackDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				backupDialAttempts.Add(1)
				if backupFail.Load() {
					return nil, errors.New("proxy pool unavailable")
				}
				return dialer.DialContext(ctx, network, backupAddr)
			},
			PreferFallbackFn: func() bool { return true },
		})

		st := mgr.CheckNow(context.Background())
		if !st.Ready || st.Error != "" {
			t.Fatalf("expected Ready=true via preferred backup, got %+v", st)
		}
		if backupHits.Load() != 2 || directHits.Load() != 0 {
			t.Fatalf("expected backupHits=2 and directHits=0 when PreferFallbackFn=true, got backup=%d direct=%d", backupHits.Load(), directHits.Load())
		}

		// Now force backup proxy dial failure and verify clean fallback to direct.
		backupFail.Store(true)
		backupDialAttempts.Store(0)
		directHits.Store(0)
		mgr2 := NewManager(Config{
			CurrentVersion:    "2.10.210",
			WorkDir:           t.TempDir(),
			LatestURL:         directSrv.URL + "/api/latest",
			AllowInsecureHTTP: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, directAddr)
			},
			FallbackDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				backupDialAttempts.Add(1)
				if backupFail.Load() {
					return nil, errors.New("proxy pool unavailable")
				}
				return dialer.DialContext(ctx, network, backupAddr)
			},
			PreferFallbackFn: func() bool { return true },
		})
		st2 := mgr2.CheckNow(context.Background())
		if !st2.Ready || st2.Error != "" {
			t.Fatalf("expected direct fallback to succeed when preferred proxy fails, got %+v", st2)
		}
		if backupDialAttempts.Load() != 4 || directHits.Load() != 2 {
			t.Fatalf("expected 4 backup dial attempts (2 manifest + 2 download) then 2 direct fallback hits, got backupDialAttempts=%d directHits=%d", backupDialAttempts.Load(), directHits.Load())
		}
	})

	t.Run("adaptive_retry_interval_recovers_after_initial_error", func(t *testing.T) {
		var manifestHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/latest":
				if manifestHits.Add(1) <= 2 {
					http.Error(w, "upstream busy", http.StatusServiceUnavailable)
					return
				}
				writeManifestJSON(w, "2.10.211", "/downloads/EwwoNet_v2.10.211_Setup.exe", "EwwoNet_v2.10.211_Setup.exe", sumHex, len(payload))
			case "/downloads/EwwoNet_v2.10.211_Setup.exe":
				_, _ = w.Write(payload)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		mgr := NewManager(Config{
			CurrentVersion:       "2.10.210",
			WorkDir:              t.TempDir(),
			LatestURL:            srv.URL + "/api/latest",
			AllowInsecureHTTP:    true,
			InitialDelay:         5 * time.Millisecond,
			CheckInterval:        10 * time.Second,
			RetryIntervalOnError: 40 * time.Millisecond,
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		mgr.Start(ctx)
		defer mgr.Stop()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			st := mgr.StatusSnapshot()
			if st.Ready && st.Error == "" {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("expected adaptive retry recovery within 2s, final status=%+v", mgr.StatusSnapshot())
	})

	t.Run("trigger_async_check_if_pending_wakes_immediately", func(t *testing.T) {
		var healthy atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !healthy.Load() {
				http.Error(w, "not ready yet", http.StatusServiceUnavailable)
				return
			}
			switch r.URL.Path {
			case "/api/latest":
				writeManifestJSON(w, "2.10.211", "/downloads/EwwoNet_v2.10.211_Setup.exe", "EwwoNet_v2.10.211_Setup.exe", sumHex, len(payload))
			case "/downloads/EwwoNet_v2.10.211_Setup.exe":
				_, _ = w.Write(payload)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		mgr := NewManager(Config{
			CurrentVersion:       "2.10.210",
			WorkDir:              t.TempDir(),
			LatestURL:            srv.URL + "/api/latest",
			AllowInsecureHTTP:    true,
			InitialDelay:         5 * time.Millisecond,
			CheckInterval:        10 * time.Second,
			RetryIntervalOnError: 10 * time.Second,
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		mgr.Start(ctx)
		defer mgr.Stop()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			st := mgr.StatusSnapshot()
			if !st.Checking && st.Error != "" && st.LastChecked != "" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if st := mgr.StatusSnapshot(); st.Error == "" || st.Ready {
			t.Fatalf("expected initial check to record non-ready error state, got %+v", st)
		}

		healthy.Store(true)
		mgr.TriggerAsyncCheckIfPending(ctx)

		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			st := mgr.StatusSnapshot()
			if st.Ready && st.Error == "" {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("expected TriggerAsyncCheckIfPending wakeup to recover within 2s, final status=%+v", mgr.StatusSnapshot())
	})
}

func TestUpdaterBackupRetriesTransientDrop(t *testing.T) {
	payload, sumHex := makeUpdaterTestPayload(32 * 1024)

	var backupDlHits atomic.Int32
	backupSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			writeManifestJSON(w, "2.10.211", "/downloads/EwwoNet_v2.10.211_Setup.exe", "EwwoNet_v2.10.211_Setup.exe", sumHex, len(payload))
		case "/downloads/EwwoNet_v2.10.211_Setup.exe":
			hit := backupDlHits.Add(1)
			if hit == 1 {
				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "hijack unsupported", http.StatusInternalServerError)
					return
				}
				conn, rw, err := hj.Hijack()
				if err != nil {
					return
				}
				_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(payload))
				_, _ = rw.Write(payload[:2048])
				_ = rw.Flush()
				_ = conn.Close()
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer backupSrv.Close()

	backupAddr := backupSrv.Listener.Addr().String()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	var backupDialCount atomic.Int32

	mgr := NewManager(Config{
		CurrentVersion:    "2.10.210",
		WorkDir:           t.TempDir(),
		LatestURL:         backupSrv.URL + "/api/latest",
		AllowInsecureHTTP: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("direct connection blocked")
		},
		FallbackDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			backupDialCount.Add(1)
			return dialer.DialContext(ctx, network, backupAddr)
		},
	})

	st := mgr.CheckNow(context.Background())
	if !st.Ready || st.Error != "" || st.FileSize != int64(len(payload)) {
		t.Fatalf("expected backup retry to succeed after mid-stream drop, got %+v", st)
	}
	if backupDlHits.Load() != 2 {
		t.Fatalf("expected exactly 2 backup download hits (drop + retry), got %d", backupDlHits.Load())
	}
	if backupDialCount.Load() < 2 {
		t.Fatalf("expected backup dial count >= 2 for node rotation retry, got %d", backupDialCount.Load())
	}
}

func makeAndroidAPKTestPayload(t *testing.T) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	wManifest, err := zw.Create("AndroidManifest.xml")
	if err != nil {
		t.Fatalf("create zip manifest: %v", err)
	}
	if _, err := wManifest.Write([]byte("binary-android-manifest-test")); err != nil {
		t.Fatalf("write zip manifest: %v", err)
	}
	wDex, err := zw.Create("classes.dex")
	if err != nil {
		t.Fatalf("create classes.dex: %v", err)
	}
	if _, err := wDex.Write(bytes.Repeat([]byte("DEX"), 512)); err != nil {
		t.Fatalf("write classes.dex: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestUpdaterAndroidPlatformDownloadsVerifiesAPKAndRejectsCorrupt(t *testing.T) {
	apkBytes, apkSHA := makeAndroidAPKTestPayload(t)
	badBytes := append([]byte{'M', 'Z', 0x90, 0x00}, []byte("not-an-apk")...)
	badSum := sha256.Sum256(badBytes)
	badSHA := hex.EncodeToString(badSum[:])

	var mode atomic.Int32 // 0=valid, 1=unavailable, 2=non-apk payload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			w.Header().Set("Content-Type", "application/json")
			switch mode.Load() {
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true,
					"android": map[string]any{
						"available": false,
						"version":   nil,
						"url":       nil,
					},
				})
			case 2:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true,
					"android": map[string]any{
						"available": true,
						"version":   "2.10.230",
						"url":       "/downloads/EwwoNet_v2.10.230_bad.apk",
						"fileName":  "EwwoNet_v2.10.230_bad.apk",
						"sha256":    badSHA,
						"sizeBytes": len(badBytes),
					},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true,
					"android": map[string]any{
						"available": true,
						"version":   "2.10.230",
						"url":       "/downloads/EwwoNet_v2.10.230_debug.apk",
						"fileName":  "EwwoNet_v2.10.230_debug.apk",
						"sha256":    apkSHA,
						"sizeBytes": len(apkBytes),
						"notes":     "Android auto-update test",
					},
				})
			}
		case "/downloads/EwwoNet_v2.10.230_debug.apk":
			w.Header().Set("Content-Type", "application/vnd.android.package-archive")
			_, _ = w.Write(apkBytes)
		case "/downloads/EwwoNet_v2.10.230_bad.apk":
			w.Header().Set("Content-Type", "application/vnd.android.package-archive")
			_, _ = w.Write(badBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	workDir := t.TempDir()
	mgr := NewManager(Config{
		Platform:          PlatformAndroid,
		CurrentVersion:    "2.10.228",
		WorkDir:           workDir,
		LatestURL:         srv.URL + "/api/latest",
		AllowInsecureHTTP: true,
	})

	mode.Store(1)
	stUnavail := mgr.CheckNow(context.Background())
	if stUnavail.Available || stUnavail.Ready {
		t.Fatalf("expected unavailable android release to stay Available=false Ready=false, got %+v", stUnavail)
	}

	mode.Store(2)
	stCorrupt := mgr.CheckNow(context.Background())
	if stCorrupt.Ready || !strings.Contains(stCorrupt.Error, "AndroidManifest") {
		t.Fatalf("expected corrupt non-ZIP APK to be rejected, got %+v", stCorrupt)
	}

	mode.Store(0)
	stOK := mgr.CheckNow(context.Background())
	if !stOK.Available || !stOK.Ready || stOK.Version != "2.10.230" || stOK.FileSize != int64(len(apkBytes)) {
		t.Fatalf("expected valid APK download to become Ready=true, got %+v", stOK)
	}
	if stOK.Error != "" {
		t.Fatalf("unexpected error on Ready APK: %s", stOK.Error)
	}

	apkPath, err := mgr.VerifiedFilePath()
	if err != nil {
		t.Fatalf("VerifiedFilePath failed: %v", err)
	}
	if !strings.HasSuffix(apkPath, "EwwoNet_v2.10.230_debug.apk") {
		t.Fatalf("unexpected APK path: %s", apkPath)
	}

	if err := os.WriteFile(apkPath, []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper APK: %v", err)
	}
	if _, err := mgr.VerifiedFilePath(); !errors.Is(err, ErrUpdateNotReady) {
		t.Fatalf("expected tampered APK to fail VerifiedFilePath with ErrUpdateNotReady, got %v", err)
	}
}

func TestUpdaterOnBackupFailureRotatesAfterMidStreamStall(t *testing.T) {
	apkBytes, apkSHA := makeAndroidAPKTestPayload(t)

	var srv1DlHits, srv2DlHits atomic.Int32
	srvStall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"android": map[string]any{
					"available": true,
					"version":   "2.10.230",
					"url":       "/downloads/EwwoNet_v2.10.230_debug.apk",
					"fileName":  "EwwoNet_v2.10.230_debug.apk",
					"sha256":    apkSHA,
					"sizeBytes": len(apkBytes),
				},
			})
		case "/downloads/EwwoNet_v2.10.230_debug.apk":
			srv1DlHits.Add(1)
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.android.package-archive\r\nContent-Length: %d\r\n\r\n", len(apkBytes))
			_, _ = rw.Write(apkBytes[:16])
			_ = rw.Flush()
			// Simulate stalled CDN relay holding TCP socket open without sending remaining bytes.
			time.Sleep(800 * time.Millisecond)
			_ = conn.Close()
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvStall.Close()

	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/downloads/EwwoNet_v2.10.230_debug.apk":
			srv2DlHits.Add(1)
			w.Header().Set("Content-Type", "application/vnd.android.package-archive")
			w.Header().Set("Content-Length", strconv.Itoa(len(apkBytes)))
			_, _ = w.Write(apkBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvOK.Close()

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	var rotated atomic.Bool
	var failureCallbacks atomic.Int32

	mgr := NewManager(Config{
		Platform:          PlatformAndroid,
		CurrentVersion:    "2.10.228",
		WorkDir:           t.TempDir(),
		LatestURL:         srvStall.URL + "/api/latest",
		AllowInsecureHTTP: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("direct blocked")
		},
		FallbackDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			target := srvStall.Listener.Addr().String()
			if rotated.Load() {
				target = srvOK.Listener.Addr().String()
			}
			return dialer.DialContext(ctx, network, target)
		},
		OnBackupFailureFn: func(err error) {
			failureCallbacks.Add(1)
			rotated.Store(true)
		},
		PreferFallbackFn: func() bool { return true },
	})
	mgr.proxyStallTimeout = 150 * time.Millisecond

	st := mgr.CheckNow(context.Background())
	if !st.Ready || st.Error != "" || st.Version != "2.10.230" {
		t.Fatalf("expected backup rotation via OnBackupFailureFn to finish APK download, got %+v", st)
	}
	if failureCallbacks.Load() < 1 || srv1DlHits.Load() != 1 || srv2DlHits.Load() != 1 {
		t.Fatalf("expected clean rotation after 1 stall (callbacks=%d s1=%d s2=%d)", failureCallbacks.Load(), srv1DlHits.Load(), srv2DlHits.Load())
	}
}
