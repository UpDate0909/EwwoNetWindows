package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ewwonet/internal/updater"
)

func TestWebUpdaterEndpointsAndStatusContract(t *testing.T) {
	payload := append([]byte{'M', 'Z', 0x90, 0x00}, []byte("ewwonet-web-updater-test-2.10.211")...)
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	var dlHits atomic.Int32
	siteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
					"notes":     "Web test build",
				},
			})
		case "/downloads/EwwoNet_v2.10.211_Setup.exe":
			dlHits.Add(1)
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer siteSrv.Close()

	var launched atomic.Bool
	var shutdowns atomic.Int32
	updMgr := updater.NewManager(updater.Config{
		CurrentVersion:    "2.10.210",
		WorkDir:           t.TempDir(),
		LatestURL:         siteSrv.URL + "/api/latest",
		AllowInsecureHTTP: true,
		LaunchInstallerFn: func(p string) error {
			launched.Store(true)
			return nil
		},
		TriggerShutdownFn: func() {
			shutdowns.Add(1)
		},
	})

	srv := NewServer(nil, nil, nil, nil, nil)
	srv.SetUpdater(updMgr)
	h := srv.Handler()

	// 1. Before background download, update_ready MUST be false and POST /api/update/install MUST return 409.
	reqSt1 := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	recSt1 := httptest.NewRecorder()
	h.ServeHTTP(recSt1, reqSt1)
	if recSt1.Code != http.StatusOK {
		t.Fatalf("GET /api/status failed: %d", recSt1.Code)
	}
	var st1 map[string]any
	if err := json.Unmarshal(recSt1.Body.Bytes(), &st1); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if ready, _ := st1["update_ready"].(bool); ready {
		t.Fatalf("expected update_ready=false before download, got %+v", st1)
	}

	reqInstBefore := httptest.NewRequest(http.MethodPost, "/api/update/install", bytes.NewReader([]byte(`{}`)))
	reqInstBefore.Header.Set("Content-Type", "application/json")
	recInstBefore := httptest.NewRecorder()
	h.ServeHTTP(recInstBefore, reqInstBefore)
	if recInstBefore.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict before download ready, got %d (%s)", recInstBefore.Code, recInstBefore.Body.String())
	}

	// 2. CSRF protection rejects cross-site Sec-Fetch-Site.
	reqCSRF := httptest.NewRequest(http.MethodPost, "/api/update/install", bytes.NewReader([]byte(`{}`)))
	reqCSRF.Header.Set("Content-Type", "application/json")
	reqCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
	recCSRF := httptest.NewRecorder()
	h.ServeHTTP(recCSRF, reqCSRF)
	if recCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-site rejection, got %d", recCSRF.Code)
	}

	// 3. Background check downloads & verifies installer -> update_ready=true in /api/status -> install succeeds.
	reqChk := httptest.NewRequest(http.MethodPost, "/api/update/check", bytes.NewReader([]byte(`{}`)))
	reqChk.Header.Set("Content-Type", "application/json")
	recChk := httptest.NewRecorder()
	h.ServeHTTP(recChk, reqChk)
	if recChk.Code != http.StatusOK {
		t.Fatalf("POST /api/update/check failed: %d (%s)", recChk.Code, recChk.Body.String())
	}

	reqSt2 := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	recSt2 := httptest.NewRecorder()
	h.ServeHTTP(recSt2, reqSt2)
	var st2 map[string]any
	if err := json.Unmarshal(recSt2.Body.Bytes(), &st2); err != nil {
		t.Fatalf("decode status2: %v", err)
	}
	if ready, _ := st2["update_ready"].(bool); !ready {
		t.Fatalf("expected update_ready=true after verified check, got %+v", st2)
	}
	if ver, _ := st2["update_version"].(string); ver != "2.10.211" {
		t.Fatalf("expected update_version=2.10.211, got %v", st2["update_version"])
	}

	reqInstOK := httptest.NewRequest(http.MethodPost, "/api/update/install", bytes.NewReader([]byte(`{}`)))
	reqInstOK.Header.Set("Content-Type", "application/json")
	recInstOK := httptest.NewRecorder()
	h.ServeHTTP(recInstOK, reqInstOK)
	if recInstOK.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/update/install, got %d (%s)", recInstOK.Code, recInstOK.Body.String())
	}
	if !launched.Load() {
		t.Fatal("expected LaunchInstallerFn invoked")
	}
	_ = context.Background()
}

func TestWebUpdaterCheckDetachedContextAndAsyncMode(t *testing.T) {
	payload := append([]byte{'M', 'Z', 0x90, 0x00}, []byte("ewwonet-web-detached-async-test-2.10.211")...)
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	t.Run("canceled_http_request_context_does_not_cancel_check", func(t *testing.T) {
		dlStarted := make(chan struct{})
		var startedOnce sync.Once
		allowFinish := make(chan struct{})
		var finishOnce sync.Once
		defer finishOnce.Do(func() { close(allowFinish) })

		siteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
					},
				})
			case "/downloads/EwwoNet_v2.10.211_Setup.exe":
				startedOnce.Do(func() { close(dlStarted) })
				select {
				case <-allowFinish:
				case <-r.Context().Done():
					return
				}
				_, _ = w.Write(payload)
			default:
				http.NotFound(w, r)
			}
		}))
		defer siteSrv.Close()

		updMgr := updater.NewManager(updater.Config{
			CurrentVersion:    "2.10.210",
			WorkDir:           t.TempDir(),
			LatestURL:         siteSrv.URL + "/api/latest",
			AllowInsecureHTTP: true,
		})
		srv := NewServer(nil, nil, nil, nil, nil)
		srv.SetUpdater(updMgr)
		defer func() { _ = srv.Stop(context.Background()) }()
		h := srv.Handler()

		reqCtx, reqCancel := context.WithCancel(context.Background())
		req := httptest.NewRequest(http.MethodPost, "/api/update/check", bytes.NewReader([]byte(`{}`))).WithContext(reqCtx)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()

		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeHTTP(rec, req)
		}()

		select {
		case <-dlStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for download start")
		}

		// Cancel caller HTTP request context mid-download; CheckNow MUST finish unaffected.
		reqCancel()
		time.Sleep(30 * time.Millisecond)
		finishOnce.Do(func() { close(allowFinish) })

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for handleUpdateCheck completion")
		}

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d (%s)", rec.Code, rec.Body.String())
		}
		st := updMgr.StatusSnapshot()
		if !st.Ready || st.Error != "" || st.Version != "2.10.211" {
			t.Fatalf("expected CheckNow to complete cleanly despite canceled request ctx, got %+v", st)
		}
	})

	t.Run("async_query_returns_200_immediately_and_completes_background", func(t *testing.T) {
		dlStarted := make(chan struct{})
		var startedOnce sync.Once
		allowFinish := make(chan struct{})
		var finishOnce sync.Once
		defer finishOnce.Do(func() { close(allowFinish) })

		siteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
					},
				})
			case "/downloads/EwwoNet_v2.10.211_Setup.exe":
				startedOnce.Do(func() { close(dlStarted) })
				select {
				case <-allowFinish:
				case <-r.Context().Done():
					return
				}
				_, _ = w.Write(payload)
			default:
				http.NotFound(w, r)
			}
		}))
		defer siteSrv.Close()

		updMgr := updater.NewManager(updater.Config{
			CurrentVersion:    "2.10.210",
			WorkDir:           t.TempDir(),
			LatestURL:         siteSrv.URL + "/api/latest",
			AllowInsecureHTTP: true,
		})
		srv := NewServer(nil, nil, nil, nil, nil)
		srv.SetUpdater(updMgr)
		h := srv.Handler()

		start := time.Now()
		req := httptest.NewRequest(http.MethodPost, "/api/update/check?async=1", bytes.NewReader([]byte(`{}`)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		elapsed := time.Since(start)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK from async update check, got %d (%s)", rec.Code, rec.Body.String())
		}
		if elapsed >= 250*time.Millisecond {
			t.Fatalf("expected immediate async response < 250ms, took %v", elapsed)
		}

		select {
		case <-dlStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for async background download start")
		}
		finishOnce.Do(func() { close(allowFinish) })

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			reqSt := httptest.NewRequest(http.MethodGet, "/api/status", nil)
			recSt := httptest.NewRecorder()
			h.ServeHTTP(recSt, reqSt)
			var st map[string]any
			if err := json.Unmarshal(recSt.Body.Bytes(), &st); err == nil {
				if ready, _ := st["update_ready"].(bool); ready {
					if err := srv.Stop(context.Background()); err != nil {
						t.Fatalf("srv.Stop error: %v", err)
					}
					return
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		_ = srv.Stop(context.Background())
		t.Fatalf("expected background async check to reach update_ready=true, status=%+v", updMgr.StatusSnapshot())
	})
}
