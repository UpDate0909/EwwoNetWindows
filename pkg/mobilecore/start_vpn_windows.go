//go:build windows

package mobilecore

import "errors"

func startVPNWithFDPlatform(_ int32, _ int32, _ SocketProtector) error {
	return errors.New("Android VpnService FD attachment is only supported on Android/Unix")
}

func clearSocketProtectPlatform() {}
