package mobilecore

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"ewwonet/internal/config"
	"ewwonet/internal/updater"
)

func TestInitStatusCustomProxyAndStopCoreLifecycle(t *testing.T) {
	origWD, _ := os.Getwd()
	tmpDir := t.TempDir()
	t.Cleanup(func() {
		if origWD != "" {
			_ = os.Chdir(origWD)
		}
		_ = StopCore()
	})
	if err := initCoreInternal(tmpDir, false); err != nil {
		t.Fatalf("initCoreInternal failed: %v", err)
	}
	if IsVPNRunning() {
		t.Fatal("expected IsVPNRunning=false before StartVPNWithFD")
	}

	statusRaw, err := GetStatusJSON()
	if err != nil {
		t.Fatalf("GetStatusJSON failed: %v", err)
	}
	var st map[string]any
	if err := json.Unmarshal([]byte(statusRaw), &st); err != nil {
		t.Fatalf("unmarshal status JSON: %v (raw=%s)", err, statusRaw)
	}
	if ver, _ := st["version"].(string); ver != config.Version {
		t.Fatalf("status version = %q, want %q", ver, config.Version)
	}
	if master, _ := st["master_enabled"].(bool); master {
		t.Fatalf("expected master_enabled=false before VPN starts")
	}

	addResp, err := AddCustomProxies("socks5://127.0.0.1:1080#TestNode")
	if err != nil {
		t.Fatalf("AddCustomProxies failed: %v", err)
	}
	var added map[string]any
	if err := json.Unmarshal([]byte(addResp), &added); err != nil {
		t.Fatalf("unmarshal addResp: %v", err)
	}
	if cnt, _ := added["added"].(float64); int(cnt) != 1 {
		t.Fatalf("added = %v, want 1", added["added"])
	}

	listResp, err := GetCustomProxiesJSON()
	if err != nil {
		t.Fatalf("GetCustomProxiesJSON failed: %v", err)
	}
	var listed map[string]any
	if err := json.Unmarshal([]byte(listResp), &listed); err != nil {
		t.Fatalf("unmarshal listResp: %v", err)
	}
	if cnt, _ := listed["count"].(float64); int(cnt) != 1 {
		t.Fatalf("listed count = %v, want 1", listed["count"])
	}

	if err := StartVPNWithFD(-1, 1500, nil); err == nil {
		t.Fatal("expected StartVPNWithFD(-1) to return error")
	}
	if config.Get().MasterEnabled {
		t.Fatal("failed StartVPNWithFD must not leave MasterEnabled=true")
	}

	// Verify Android UI contract endpoints: settings toggles, /api/top-countries array, /api/logs array.
	for _, svc := range []string{"overseas", "youtube", "ai", "autodetect", "autosmartdns"} {
		if _, err := SetSetting(svc, false); err != nil {
			t.Fatalf("SetSetting(%q, false) failed: %v", svc, err)
		}
		if _, err := SetSetting(svc, true); err != nil {
			t.Fatalf("SetSetting(%q, true) failed: %v", svc, err)
		}
	}
	topRaw, err := InvokeAPI("GET", "/api/top-countries", "")
	if err != nil {
		t.Fatalf("GET /api/top-countries failed: %v", err)
	}
	var topArr []map[string]any
	if err := json.Unmarshal([]byte(topRaw), &topArr); err != nil {
		t.Fatalf("/api/top-countries must return JSON array, got: %s (%v)", topRaw, err)
	}
	logsRaw, err := GetLogsJSON()
	if err != nil {
		t.Fatalf("GetLogsJSON failed: %v", err)
	}
	var logsArr []string
	if err := json.Unmarshal([]byte(logsRaw), &logsArr); err != nil {
		t.Fatalf("/api/logs must return JSON array, got: %s (%v)", logsRaw, err)
	}

	if _, err := VerifiedUpdateFilePath(); err == nil {
		t.Fatal("expected VerifiedUpdateFilePath to return error before any download is ready")
	}

	if err := StopCore(); err != nil {
		t.Fatalf("StopCore failed: %v", err)
	}
}

func TestMobilecoreAndroidUpdaterBridge(t *testing.T) {
	origWD, _ := os.Getwd()
	tmpDir := t.TempDir()
	t.Cleanup(func() {
		if origWD != "" {
			_ = os.Chdir(origWD)
		}
		_ = StopCore()
	})
	if err := initCoreInternal(tmpDir, false); err != nil {
		t.Fatalf("initCoreInternal failed: %v", err)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	mf, err := zw.Create("AndroidManifest.xml")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := mf.Write([]byte("manifest-bytes")); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	apkBytes := buf.Bytes()
	sum := sha256.Sum256(apkBytes)
	sumHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"android": map[string]any{
					"available": true,
					"version":   "99.0.1",
					"url":       "/downloads/EwwoNet_v99.0.1_debug.apk",
					"fileName":  "EwwoNet_v99.0.1_debug.apk",
					"sha256":    sumHex,
					"sizeBytes": len(apkBytes),
					"notes":     "Mobilecore test update",
				},
			})
		case "/downloads/EwwoNet_v99.0.1_debug.apk":
			_, _ = w.Write(apkBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	inst := core.Load()
	if inst == nil {
		t.Fatal("expected active androidCore")
	}
	testUpd := updater.NewManager(updater.Config{
		Platform:          updater.PlatformAndroid,
		CurrentVersion:    config.Version,
		WorkDir:           tmpDir,
		LatestURL:         srv.URL + "/api/latest",
		AllowInsecureHTTP: true,
	})
	inst.opMu.Lock()
	inst.updMgr = testUpd
	inst.webSrv.SetUpdater(testUpd)
	inst.opMu.Unlock()

	raw, err := TriggerUpdateCheck(false)
	if err != nil {
		t.Fatalf("TriggerUpdateCheck(false) failed: %v", err)
	}
	var updSt map[string]any
	if err := json.Unmarshal([]byte(raw), &updSt); err != nil {
		t.Fatalf("decode updater response: %v", err)
	}
	if ready, _ := updSt["update_ready"].(bool); !ready {
		t.Fatalf("expected update_ready=true, got %+v", updSt)
	}

	apkPath, err := VerifiedUpdateFilePath()
	if err != nil {
		t.Fatalf("VerifiedUpdateFilePath failed: %v", err)
	}
	if filepath.Base(apkPath) != "EwwoNet_v99.0.1_debug.apk" {
		t.Fatalf("unexpected APK path: %s", apkPath)
	}

	statusRaw, err := GetStatusJSON()
	if err != nil {
		t.Fatalf("GetStatusJSON failed: %v", err)
	}
	var st map[string]any
	if err := json.Unmarshal([]byte(statusRaw), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if ready, _ := st["update_ready"].(bool); !ready {
		t.Fatalf("expected status update_ready=true, got %+v", st)
	}
	if ver, _ := st["update_version"].(string); ver != "99.0.1" {
		t.Fatalf("expected update_version=99.0.1, got %q", ver)
	}
}
