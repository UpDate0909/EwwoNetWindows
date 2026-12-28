//go:build !windows

package mobilecore

import (
	"errors"

	"golang.org/x/sys/unix"

	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/tun"
)

func startVPNWithFDPlatform(tunFD int32, mtu int32, protector SocketProtector) error {
	if tunFD < 0 {
		return errors.New("invalid TUN file descriptor")
	}
	// Go takes sole ownership of tunFD once StartVPNWithFD is entered; close on every pre-StartWithFD failure.
	fdOwnedHere := true
	defer func() {
		if fdOwnedHere {
			_ = unix.Close(int(tunFD))
		}
	}()

	inst := core.Load()
	if inst == nil {
		return errors.New("core not initialized; call InitCore first")
	}

	inst.vpnMu.Lock()
	defer inst.vpnMu.Unlock()
	startStopGen := inst.stopGen.Load()

	if core.Load() != inst {
		return errors.New("core was stopped")
	}
	inst.opMu.Lock()
	initialized := inst.initialized
	ctx := inst.rootCtx
	tunMgr := inst.tunMgr
	rtr := inst.rtr
	pm := inst.pm
	enableWarmup := inst.enableWarmup
	inst.opMu.Unlock()

	if !initialized || ctx == nil || ctx.Err() != nil {
		return errors.New("core not initialized; call InitCore first")
	}
	if inst.stopGen.Load() != startStopGen {
		return errors.New("vpn start canceled by stop")
	}

	if protector != nil {
		tun.SetSocketProtectFunc(func(fd int) bool {
			return protector.Protect(int32(fd))
		})
	} else {
		tun.SetSocketProtectFunc(nil)
	}

	_ = config.Update(func(cfg *config.AppConfig) {
		cfg.MasterEnabled = true
		cfg.OverseasEnabled = true
		cfg.TunMode = true
	})

	fdOwnedHere = false
	if err := tunMgr.StartWithFD(ctx, int(tunFD), int(mtu)); err != nil {
		tun.SetSocketProtectFunc(nil)
		_ = config.Update(func(cfg *config.AppConfig) {
			cfg.MasterEnabled = false
		})
		return err
	}
	if inst.stopGen.Load() != startStopGen {
		_ = tunMgr.Stop()
		tun.SetSocketProtectFunc(nil)
		_ = config.Update(func(cfg *config.AppConfig) {
			cfg.MasterEnabled = false
		})
		return errors.New("vpn start canceled by stop")
	}
	inst.vpnActive.Store(true)

	if enableWarmup && rtr != nil {
		browserCnt := 0
		if pm != nil {
			browserCnt, _ = pm.ReadinessCounts()
		}
		if scanning, done, _, _ := rtr.GetWarmupState(); !scanning && (!done || browserCnt == 0) {
			if done && browserCnt == 0 {
				diag.Log("CORE", "Re-triggering WarmupNodes on VPN start because pool has 0 working nodes")
			}
			inst.opMu.Lock()
			if inst.initialized && inst.rootCtx != nil && inst.rootCtx.Err() == nil {
				warmCtx := inst.rootCtx
				inst.bgWG.Add(1)
				go func() {
					defer inst.bgWG.Done()
					rtr.WarmupNodes(warmCtx)
				}()
			}
			inst.opMu.Unlock()
		}
	}
	return nil
}

func clearSocketProtectPlatform() {
	tun.SetSocketProtectFunc(nil)
}
