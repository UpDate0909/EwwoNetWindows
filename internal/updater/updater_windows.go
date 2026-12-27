//go:build windows

package updater

import (
	"fmt"
	"os/exec"
	"syscall"
)

func launchInstallerDetached(installerPath string) error {
	if installerPath == "" {
		return fmt.Errorf("empty installer path")
	}
	cmd := exec.Command(installerPath, "/silent", "/install", "/launch")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | 0x00000008, // DETACHED_PROCESS
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}
