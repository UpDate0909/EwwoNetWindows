//go:build android

package mobilecore

import (
	"os"
	"strings"
)

// Android 14+ (API 34+) moves updatable root CA certificates from
// /system/etc/security/cacerts into /apex/com.android.conscrypt/cacerts.
// Go 1.27 crypto/x509 does not scan the Conscrypt APEX directory by default,
// so configure SSL_CERT_DIR before the first TLS handshake loads system roots.
func init() {
	if strings.TrimSpace(os.Getenv("SSL_CERT_DIR")) != "" {
		return
	}
	const apexCACerts = "/apex/com.android.conscrypt/cacerts"
	if info, err := os.Stat(apexCACerts); err == nil && info.IsDir() {
		_ = os.Setenv("SSL_CERT_DIR", "/system/etc/security/cacerts:/data/misc/keychain/certs-added:"+apexCACerts)
	}
}
