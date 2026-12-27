//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"

	"ewwonet/internal/sysproxy"
)

func TestRunFullExitCleanupOrchestrationAndErrorResilience(t *testing.T) {
	var steps []string
	var seenPort int

	env := cleanupEnv{
		fullTimeout:     10 * time.Second,
		gracefulTimeout: 10 * time.Second,
		stopWinDivert: func() error {
			steps = append(steps, "stop_windivert")
			return nil
		},
		disableSystemProxy: func() error {
			steps = append(steps, "disable_sysproxy")
			return nil
		},
		cleanupBackupSubkeys: func() {
			steps = append(steps, "cleanup_backup_subkeys")
		},
		cleanPortLoopbackEnv: func(port int) error {
			seenPort = port
			steps = append(steps, "clean_port_env")
			return nil
		},
		cleanupOwnedAGLSProxy: func() (bool, error) {
			steps = append(steps, "cleanup_ag_ls_proxy")
			return true, nil
		},
		cleanupDeadConflicts: func() error {
			steps = append(steps, "cleanup_dead_conflicts")
			return nil
		},
		removeQUICPolicies: func() error {
			steps = append(steps, "remove_quic_policies")
			return errors.New("simulated non-admin HKLM warning")
		},
		restoreAutonomousDNS: func() error {
			steps = append(steps, "restore_nrpt")
			return nil
		},
		cleanupEwwoAGNRPT: func() error {
			steps = append(steps, "cleanup_ag_nrpt")
			return nil
		},
		recoverStaleDNS: func() (bool, error) {
			steps = append(steps, "recover_stale_dns")
			return true, nil
		},
		clearDNSDirty: func() error {
			steps = append(steps, "clear_dns_dirty")
			return nil
		},
		cleanupOrphanedTun: func() error {
			steps = append(steps, "cleanup_orphaned_tun")
			return nil
		},
		cleanupStaleRoutes: func(ctx context.Context) error {
			if ctx == nil {
				t.Fatal("expected non-nil watchdog context")
			}
			steps = append(steps, "cleanup_stale_routes")
			return nil
		},
		flushDNSCache: func() error {
			steps = append(steps, "flush_dns")
			return nil
		},
	}

	err := runFullExitCleanupWithEnv(env, 9195)
	if err == nil || !strings.Contains(err.Error(), "RemoveBrowserQUICPolicies") {
		t.Fatalf("expected recorded RemoveBrowserQUICPolicies error, got %v", err)
	}
	if seenPort != 9195 {
		t.Fatalf("expected proxyPort 9195 passed to cleanPortLoopbackEnv, got %d", seenPort)
	}

	wantSteps := []string{
		"stop_windivert",
		"disable_sysproxy",
		"cleanup_backup_subkeys",
		"clean_port_env",
		"cleanup_ag_ls_proxy",
		"cleanup_dead_conflicts",
		"remove_quic_policies",
		"restore_nrpt",
		"cleanup_ag_nrpt",
		"recover_stale_dns",
		"clear_dns_dirty",
		"cleanup_orphaned_tun",
		"cleanup_stale_routes",
		"flush_dns",
	}
	if !reflect.DeepEqual(steps, wantSteps) {
		t.Fatalf("full cleanup steps = %v, want %v", steps, wantSteps)
	}
}

func TestRunFullExitCleanupWatchdogTimeout(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)

	env := cleanupEnv{
		fullTimeout: 40 * time.Millisecond,
		disableSystemProxy: func() error {
			<-unblock
			return nil
		},
	}

	start := time.Now()
	err := runFullExitCleanupWithEnv(env, 9090)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected watchdog timeout error, got %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("watchdog took too long (%s), expected ~40ms", elapsed)
	}
}

func TestRunGracefulExitCleanupOrchestration(t *testing.T) {
	var steps []string
	env := cleanupEnv{
		gracefulTimeout: 10 * time.Second,
		stopWinDivert: func() error {
			steps = append(steps, "stop_windivert")
			return nil
		},
		removeQUICPolicies: func() error {
			steps = append(steps, "remove_quic_policies")
			return nil
		},
		cleanupOwnedAGLSProxy: func() (bool, error) {
			steps = append(steps, "cleanup_ag_ls_proxy")
			return false, nil
		},
		disableSystemProxy: func() error {
			steps = append(steps, "disable_sysproxy")
			return nil
		},
		cleanupBackupSubkeys: func() {
			steps = append(steps, "cleanup_backup_subkeys")
		},
		restoreAutonomousDNS: func() error {
			steps = append(steps, "restore_nrpt")
			return nil
		},
		cleanupEwwoAGNRPT: func() error {
			steps = append(steps, "cleanup_ag_nrpt")
			return nil
		},
		clearDNSDirty: func() error {
			steps = append(steps, "clear_dns_dirty")
			return nil
		},
		flushDNSCache: func() error {
			steps = append(steps, "flush_dns")
			return nil
		},
	}

	if err := runGracefulExitCleanupWithEnv(env); err != nil {
		t.Fatalf("runGracefulExitCleanupWithEnv failed: %v", err)
	}

	wantSteps := []string{
		"restore_nrpt",
		"cleanup_ag_nrpt",
		"stop_windivert",
		"remove_quic_policies",
		"cleanup_ag_ls_proxy",
		"disable_sysproxy",
		"cleanup_backup_subkeys",
		"clear_dns_dirty",
		"flush_dns",
	}
	if !reflect.DeepEqual(steps, wantSteps) {
		t.Fatalf("graceful cleanup steps = %v, want %v", steps, wantSteps)
	}
}

func TestCleanLoopbackProxyEnvInIsolatedKey(t *testing.T) {
	subKey := fmt.Sprintf(`Software\EwwoNet_CleanupTest_%d_%d`, os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, subKey)
	})

	k, _, err := registry.CreateKey(registry.CURRENT_USER, subKey, registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	_ = k.SetStringValue("HTTP_PROXY", "socks5://127.0.0.1:9090")
	_ = k.SetStringValue("HTTPS_PROXY", "http://localhost:9090")
	_ = k.SetStringValue("ALL_PROXY", "socks5://[::1]:9090")
	_ = k.SetStringValue("AG_LS_PROXY", "http://127.0.0.1:9090")
	_ = k.SetStringValue("NO_PROXY", sysproxy.DefaultNoProxy)
	_ = k.SetStringValue("KEEP_VAR", "preserved")
	_ = k.Close()

	if err := cleanLoopbackProxyEnvInKey(registry.CURRENT_USER, subKey, 9090, false); err != nil {
		t.Fatalf("cleanLoopbackProxyEnvInKey failed: %v", err)
	}

	rk, err := registry.OpenKey(registry.CURRENT_USER, subKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("OpenKey: %v", err)
	}
	defer rk.Close()

	for _, removed := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "AG_LS_PROXY", "NO_PROXY"} {
		if v, _, gErr := rk.GetStringValue(removed); gErr == nil {
			t.Fatalf("expected %s to be deleted, still got %q", removed, v)
		}
	}
	if keep, _, gErr := rk.GetStringValue("KEEP_VAR"); gErr != nil || keep != "preserved" {
		t.Fatalf("KEEP_VAR = (%q, %v), want preserved", keep, gErr)
	}

	// Corporate non-loopback proxy must NEVER be deleted.
	wk, _ := registry.OpenKey(registry.CURRENT_USER, subKey, registry.SET_VALUE)
	_ = wk.SetStringValue("HTTP_PROXY", "http://corp.internal:8080")
	_ = wk.Close()
	if err := cleanLoopbackProxyEnvInKey(registry.CURRENT_USER, subKey, 9090, false); err != nil {
		t.Fatalf("cleanLoopbackProxyEnvInKey corp failed: %v", err)
	}
	if got, _, gErr := rk.GetStringValue("HTTP_PROXY"); gErr != nil || got != "http://corp.internal:8080" {
		t.Fatalf("corporate HTTP_PROXY must be preserved, got (%q, %v)", got, gErr)
	}
}

func TestEwwoStaleRouteDetectionAndDeleteArgs(t *testing.T) {
	staleCases := []struct {
		dest, mask, nh string
		wantArgs       []string
	}{
		{"0.0.0.0", "128.0.0.0", "198.18.0.1", []string{"delete", "0.0.0.0", "mask", "128.0.0.0", "198.18.0.1"}},
		{"128.0.0.0", "128.0.0.0", "198.18.0.1", []string{"delete", "128.0.0.0", "mask", "128.0.0.0", "198.18.0.1"}},
		{"198.18.0.0", "255.255.255.0", "0.0.0.0", []string{"delete", "198.18.0.0", "mask", "255.255.255.0"}},
		{"127.65.71.0", "255.255.255.0", "0.0.0.0", []string{"delete", "127.65.71.0", "mask", "255.255.255.0"}},
		{"127.65.71.1", "255.255.255.255", "127.0.0.1", []string{"delete", "127.65.71.1", "mask", "255.255.255.255", "127.0.0.1"}},
		{"127.65.0.53", "255.255.255.255", "0.0.0.0", []string{"delete", "127.65.0.53", "mask", "255.255.255.255"}},
		{"127.0.0.53", "255.255.255.255", "0.0.0.0", []string{"delete", "127.0.0.53", "mask", "255.255.255.255"}},
	}
	for _, tc := range staleCases {
		d, m, nh := net.ParseIP(tc.dest), net.ParseIP(tc.mask), net.ParseIP(tc.nh)
		if !isEwwoStaleRoute(d, m, nh) {
			t.Fatalf("expected isEwwoStaleRoute(%s, %s, %s) == true", tc.dest, tc.mask, tc.nh)
		}
		gotArgs := buildRouteDeleteArgs(d, m, nh)
		if !reflect.DeepEqual(gotArgs, tc.wantArgs) {
			t.Fatalf("buildRouteDeleteArgs(%s) = %v, want %v", tc.dest, gotArgs, tc.wantArgs)
		}
	}

	safeCases := []struct{ dest, mask, nh string }{
		{"0.0.0.0", "0.0.0.0", "192.168.1.1"},
		{"10.0.0.0", "255.0.0.0", "10.0.0.1"},
		{"172.16.0.0", "255.240.0.0", "172.16.0.1"},
		{"127.0.0.1", "255.255.255.255", "0.0.0.0"},
		{"192.168.1.0", "255.255.255.0", "0.0.0.0"},
	}
	for _, tc := range safeCases {
		if isEwwoStaleRoute(net.ParseIP(tc.dest), net.ParseIP(tc.mask), net.ParseIP(tc.nh)) {
			t.Fatalf("non-EwwoNet route (%s, %s, %s) must NOT match isEwwoStaleRoute", tc.dest, tc.mask, tc.nh)
		}
	}

	gw := net.ParseIP("192.168.2.1")
	if !isEwwoStaleBypassRow(net.ParseIP("8.6.112.0"), net.ParseIP("255.255.255.255"), gw, 3, 1, 0) {
		t.Fatal("expected /32 public NetMgmt metric-1 bypass route to match isEwwoStaleBypassRow")
	}
	if !isEwwoStaleBypassRow(net.ParseIP("8.6.112.0"), net.ParseIP("255.255.255.255"), gw, 3, 36, 35) {
		t.Fatal("expected /32 public NetMgmt effective metric 1+35 bypass route to match isEwwoStaleBypassRow")
	}
	if isEwwoStaleBypassRow(net.ParseIP("142.250.74.0"), net.ParseIP("255.255.255.0"), gw, 3, 36, 35) {
		t.Fatal("/24 subnet must NOT match isEwwoStaleBypassRow")
	}
	if isEwwoStaleBypassRow(net.ParseIP("8.6.112.0"), net.ParseIP("255.255.255.255"), gw, 3, 256, 35) {
		t.Fatal("metric != 1 route must NOT match isEwwoStaleBypassRow")
	}
}

func TestResolveCleanupProxyPortReadOnly(t *testing.T) {
	dir := t.TempDir()
	missingCfg := filepath.Join(dir, "ewwonet_config.json")

	// 1. Missing config file returns default 9090 without creating the file on disk.
	if got := resolveCleanupProxyPort(missingCfg, dir, 0); got != 9090 {
		t.Fatalf("missing config proxyPort = %d, want 9090", got)
	}
	if _, err := os.Stat(missingCfg); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resolveCleanupProxyPort must not create missing config file, stat err=%v", err)
	}

	// 2. Existing config file returns persisted proxy_port.
	if err := os.WriteFile(missingCfg, []byte(`{"proxy_port": 9444}`), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if got := resolveCleanupProxyPort(missingCfg, dir, 0); got != 9444 {
		t.Fatalf("config proxyPort = %d, want 9444", got)
	}

	// 3. Explicit --proxy-port override takes precedence.
	if got := resolveCleanupProxyPort(missingCfg, dir, 9555); got != 9555 {
		t.Fatalf("flag override proxyPort = %d, want 9555", got)
	}
}
