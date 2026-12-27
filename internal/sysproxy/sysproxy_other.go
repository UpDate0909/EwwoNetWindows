//go:build !windows

package sysproxy

import "ewwonet/internal/config"

const (
	// DefaultProxyBypass matches EwwoNet's local, LAN, and Russian domestic bypass list (unbracketed "::1" omitted for WinHTTP compatibility).
	DefaultProxyBypass = "<local>;localhost;*.localhost;127.0.0.1;127.*;[::1];0.0.0.0;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;*.local;*.ru;*.su;*.xn--p1ai;*.gosuslugi.ru;*.sberbank.ru;*.tbank.ru;ya.ru;*.ya.ru;vk.com;*.vk.com;mail.ru;*.mail.ru;dzen.ru;*.dzen.ru"

	// DefaultNoProxy matches DefaultProxyBypass in comma-separated NO_PROXY format.
	DefaultNoProxy = "localhost,.localhost,*.localhost,127.0.0.1,127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1,[::1],0.0.0.0,.local,.ru,.su,.xn--p1ai,.gosuslugi.ru,.sberbank.ru,.tbank.ru,ya.ru,.ya.ru,vk.com,.vk.com,mail.ru,.mail.ru,dzen.ru,.dzen.ru"
)

// ConfigureAutonomousDNS is a no-op on non-Windows platforms (Android VpnService sets TUN DNS natively).
func ConfigureAutonomousDNS(_ string) error {
	return nil
}

// RestoreAutonomousDNS is a no-op on non-Windows platforms.
func RestoreAutonomousDNS() error {
	return nil
}

// FlushDNSResolverCache is a no-op on non-Windows platforms.
func FlushDNSResolverCache() error {
	return nil
}

// ApplyProxyState is a no-op on non-Windows platforms (Android uses VpnService TUN routing).
func ApplyProxyState(_ config.AppConfig) error {
	return nil
}

// DisableSystemProxy is a no-op on non-Windows platforms.
func DisableSystemProxy() error {
	return nil
}
