//go:build windows

package main

import (
	"errors"
	"testing"

	"ewwonet/internal/config"
	"ewwonet/internal/sysproxy"
)

func TestReconcileConflictTakeoverWithEnv(t *testing.T) {
	t.Run("disabled master skips detection and cleanup", func(t *testing.T) {
		var detected, activeCleaned, deadCleaned bool
		env := conflictTakeoverEnv{
			detectConflicts: func() sysproxy.ConflictStatus {
				detected = true
				return sysproxy.ConflictStatus{ActiveTools: []string{"ag_dns"}, DeadTailsPresent: true}
			},
			cleanupActive: func(bool) (sysproxy.ConflictStatus, error) {
				activeCleaned = true
				return sysproxy.ConflictStatus{}, nil
			},
			cleanupDeadTails: func() (sysproxy.ConflictStatus, error) {
				deadCleaned = true
				return sysproxy.ConflictStatus{}, nil
			},
		}
		cfg := config.AppConfig{MasterEnabled: false, AutoTakeoverConflicts: true}
		if got := reconcileConflictTakeoverWithEnv(env, cfg, "Startup pre-engine"); got {
			t.Fatal("expected false when MasterEnabled is false")
		}
		if detected || activeCleaned || deadCleaned {
			t.Fatalf("expected no conflict hooks called when disabled (detected=%v active=%v dead=%v)", detected, activeCleaned, deadCleaned)
		}
	})

	t.Run("auto-takeover with active tools calls force cleanup before dead tails", func(t *testing.T) {
		var forceArg bool
		var activeCalls, deadCalls int
		env := conflictTakeoverEnv{
			detectConflicts: func() sysproxy.ConflictStatus {
				return sysproxy.ConflictStatus{
					ActiveTools:      []string{"ag_dns.exe", "127.0.0.53:53"},
					DeadTailsPresent: true,
				}
			},
			cleanupActive: func(force bool) (sysproxy.ConflictStatus, error) {
				activeCalls++
				forceArg = force
				return sysproxy.ConflictStatus{LastCleanupSummary: "stopped ag_dns"}, nil
			},
			cleanupDeadTails: func() (sysproxy.ConflictStatus, error) {
				deadCalls++
				return sysproxy.ConflictStatus{}, nil
			},
		}
		cfg := config.AppConfig{MasterEnabled: true, AutoTakeoverConflicts: true}
		if got := reconcileConflictTakeoverWithEnv(env, cfg, "Startup pre-engine"); !got {
			t.Fatal("expected true when active tools cleaned up")
		}
		if activeCalls != 1 || !forceArg || deadCalls != 0 {
			t.Fatalf("calls active=%d (force=%v) dead=%d, want 1 (true) and 0", activeCalls, forceArg, deadCalls)
		}
	})

	t.Run("auto-takeover disabled with active tools only cleans dead tails if present", func(t *testing.T) {
		var activeCalls, deadCalls int
		env := conflictTakeoverEnv{
			detectConflicts: func() sysproxy.ConflictStatus {
				return sysproxy.ConflictStatus{
					ActiveTools:      []string{"ag_dns.exe"},
					DeadTailsPresent: true,
				}
			},
			cleanupActive: func(bool) (sysproxy.ConflictStatus, error) {
				activeCalls++
				return sysproxy.ConflictStatus{}, nil
			},
			cleanupDeadTails: func() (sysproxy.ConflictStatus, error) {
				deadCalls++
				return sysproxy.ConflictStatus{LastCleanupSummary: "cleared stale AG NRPT"}, nil
			},
		}
		cfg := config.AppConfig{MasterEnabled: true, AutoTakeoverConflicts: false}
		if got := reconcileConflictTakeoverWithEnv(env, cfg, "Runtime apply"); !got {
			t.Fatal("expected true when dead tails summary is non-empty")
		}
		if activeCalls != 0 || deadCalls != 1 {
			t.Fatalf("calls active=%d dead=%d, want 0 and 1", activeCalls, deadCalls)
		}
	})

	t.Run("dead tail error without summary returns false safely", func(t *testing.T) {
		var deadCalls int
		env := conflictTakeoverEnv{
			detectConflicts: func() sysproxy.ConflictStatus {
				return sysproxy.ConflictStatus{DeadTailsPresent: true}
			},
			cleanupDeadTails: func() (sysproxy.ConflictStatus, error) {
				deadCalls++
				return sysproxy.ConflictStatus{}, errors.New("simulated cleanup warning")
			},
		}
		cfg := config.AppConfig{MasterEnabled: true, AutoTakeoverConflicts: true}
		if got := reconcileConflictTakeoverWithEnv(env, cfg, ""); got {
			t.Fatal("expected false when dead tail cleanup returns empty summary")
		}
		if deadCalls != 1 {
			t.Fatalf("deadCalls = %d, want 1", deadCalls)
		}
	})

	t.Run("clean state performs no cleanup", func(t *testing.T) {
		var activeCalls, deadCalls int
		env := conflictTakeoverEnv{
			detectConflicts: func() sysproxy.ConflictStatus {
				return sysproxy.ConflictStatus{}
			},
			cleanupActive: func(bool) (sysproxy.ConflictStatus, error) {
				activeCalls++
				return sysproxy.ConflictStatus{}, nil
			},
			cleanupDeadTails: func() (sysproxy.ConflictStatus, error) {
				deadCalls++
				return sysproxy.ConflictStatus{}, nil
			},
		}
		cfg := config.AppConfig{MasterEnabled: true, AutoTakeoverConflicts: true}
		if got := reconcileConflictTakeoverWithEnv(env, cfg, "Auto-takeover"); got {
			t.Fatal("expected false when no conflicts or dead tails present")
		}
		if activeCalls != 0 || deadCalls != 0 {
			t.Fatalf("expected 0 cleanup calls on clean state, got active=%d dead=%d", activeCalls, deadCalls)
		}
	})
}

func TestSingleInstanceMutexName_GlobalAcrossSessions(t *testing.T) {
	if got := singleInstanceMutexName(false); got != `Global\EwwoNet_Core_Mutex_v1` {
		t.Fatalf("singleInstanceMutexName(false) = %q, want Global\\EwwoNet_Core_Mutex_v1", got)
	}
	if got := singleInstanceMutexName(true); got != "" {
		t.Fatalf("singleInstanceMutexName(true) = %q, want empty in isolated mode", got)
	}
	if sa := globalMutexSecurityAttributes(); sa == nil || sa.SecurityDescriptor == nil || sa.Length == 0 {
		t.Fatalf("expected valid non-nil globalMutexSecurityAttributes, got %+v", sa)
	}
}
