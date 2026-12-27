//go:build !windows

package updater

import (
	"fmt"
	"os/exec"
	"runtime"
)

func launchInstallerDetached(installerPath string) error {
	if runtime.GOOS == "android" {
		return unsupportedAndroidLaunch(installerPath)
	}
	if installerPath == "" {
		return fmt.Errorf("empty installer path")
	}
	cmd := exec.Command(installerPath, "/silent", "/install", "/launch")
	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}
