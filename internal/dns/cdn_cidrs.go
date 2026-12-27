package dns

import (
	"net"
	"strings"
)

var sharedCDNNetList = func() []*net.IPNet {
	cidrs := []string{
		// Cloudflare IPv4 ranges
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		// Cloudflare public DNS / WARP / API CDN anycast IPs
		"1.1.1.1/32",
		"1.0.0.1/32",
		"8.47.69.0/24",
		"8.6.112.0/24",
		// Fastly anycast ranges
		"151.101.0.0/16",
		// Quad9 / Google DoH public DNS anycast IPs (never add as OS-wide bypass holes)
		"8.8.8.8/32",
		"8.8.4.4/32",
		"9.9.9.9/32",
		"9.9.9.10/32",
		"149.112.112.10/32",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		if _, n, err := net.ParseCIDR(raw); err == nil && n != nil {
			out = append(out, n)
		}
	}
	return out
}()

// IsSharedCDNIP reports whether ip belongs to a shared multi-tenant CDN or public DNS anycast prefix
// that must never receive OS-level /32 bypass routes or WinDivert global proxy exclusions.
func IsSharedCDNIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	for _, n := range sharedCDNNetList {
		if n.Contains(v4) {
			return true
		}
	}
	return false
}

// IsSharedCDNIPStr parses hostOrIP (host or host:port) and checks IsSharedCDNIP.
func IsSharedCDNIPStr(hostOrIP string) bool {
	h := strings.TrimSpace(hostOrIP)
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.Trim(h, "[]")
	return IsSharedCDNIP(net.ParseIP(h))
}
