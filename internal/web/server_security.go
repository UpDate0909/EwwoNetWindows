package web

import (
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

func (s *Server) withSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedPort := s.expectedPort(r)
		// Prevent DNS rebinding against live HTTP listeners (allow direct httptest.NewRequest calls before Start).
		if s.started.Load() {
			if !isAllowedLoopbackHost(r.Host, expectedPort) {
				writeJSONError(w, http.StatusForbidden, "forbidden host header")
				return
			}
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
				if strings.EqualFold(sfs, "cross-site") {
					writeJSONError(w, http.StatusForbidden, "cross-site request rejected")
					return
				}
			}

			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				if !isAllowedLoopbackURL(origin, expectedPort) {
					writeJSONError(w, http.StatusForbidden, "forbidden origin")
					return
				}
			}

			if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
				if !isAllowedLoopbackURL(ref, expectedPort) {
					writeJSONError(w, http.StatusForbidden, "forbidden referer")
					return
				}
			}

			ct := strings.TrimSpace(r.Header.Get("Content-Type"))
			if ct != "" {
				mediaType, _, err := mime.ParseMediaType(ct)
				if err != nil || !strings.EqualFold(mediaType, "application/json") {
					writeJSONError(w, http.StatusUnsupportedMediaType, "application/json Content-Type required")
					return
				}
			} else if r.ContentLength != 0 {
				writeJSONError(w, http.StatusUnsupportedMediaType, "application/json Content-Type required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) expectedPort(r *http.Request) string {
	if s.started.Load() {
		if addr := strings.TrimSpace(s.Addr()); addr != "" {
			if _, p, err := net.SplitHostPort(addr); err == nil && p != "" && p != "0" {
				return p
			}
		}
	}
	if r != nil && r.Host != "" {
		if _, p, err := net.SplitHostPort(r.Host); err == nil && p != "" {
			return p
		}
	}
	if addr := strings.TrimSpace(s.Addr()); addr != "" {
		if _, p, err := net.SplitHostPort(addr); err == nil && p != "" && p != "0" {
			return p
		}
	}
	return ""
}

func isAllowedLoopbackURL(raw, expectedPort string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	isLoopback := host == "localhost"
	if !isLoopback {
		if addr, err := netip.ParseAddr(host); err == nil {
			isLoopback = addr.Unmap().IsLoopback()
		}
	}
	if !isLoopback {
		return false
	}
	if expectedPort != "" {
		port := u.Port()
		if port == "" {
			if u.Scheme == "http" {
				port = "80"
			} else if u.Scheme == "https" {
				port = "443"
			}
		}
		if port != expectedPort {
			return false
		}
	}
	return true
}

func isAllowedLoopbackHost(rawHost, expectedPort string) bool {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return false
	}
	host := trimmed
	port := ""
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		host = h
		port = p
	} else if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	isLoopback := host == "localhost"
	if !isLoopback {
		if addr, err := netip.ParseAddr(host); err == nil {
			isLoopback = addr.Unmap().IsLoopback()
		}
	}
	if !isLoopback {
		return false
	}
	if expectedPort != "" {
		if port == "" {
			port = "80"
		}
		if port != expectedPort {
			return false
		}
	}
	return true
}

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	benchNetPrefix = netip.MustParsePrefix("198.18.0.0/15")
	nat64Prefix    = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPref = netip.MustParsePrefix("64:ff9b:1::/48")
)

func validatePublicRemoteURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (only http/https allowed)", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("URL host is required")
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" ||
		strings.HasSuffix(lowerHost, ".localhost") ||
		strings.HasSuffix(lowerHost, ".local") ||
		strings.HasSuffix(lowerHost, ".internal") ||
		strings.HasSuffix(lowerHost, ".lan") ||
		strings.HasSuffix(lowerHost, ".home") {
		return fmt.Errorf("local/internal host %q is not allowed", host)
	}
	if isNumericEncodedHost(lowerHost) {
		return fmt.Errorf("numeric/obfuscated IP host %q is not allowed", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isForbiddenRemoteAddr(addr) {
			return fmt.Errorf("loopback/private/link-local IP %q is not allowed", host)
		}
		return nil
	}
	// Reject single-label internal hostnames such as "metadata" or "intranet".
	if !strings.Contains(lowerHost, ".") {
		return fmt.Errorf("single-label host %q is not allowed", host)
	}
	return nil
}

func isForbiddenRemoteAddr(addr netip.Addr) bool {
	if isRestrictedIP(addr) {
		return true
	}
	unmapped := addr.Unmap()
	if isRestrictedIP(unmapped) {
		return true
	}
	// Deprecated IPv4-compatible IPv6 (e.g. ::127.0.0.1) and NAT64 prefixes embedding an IPv4 address.
	if unmapped.Is6() {
		b := unmapped.As16()
		isV4Compat := true
		for i := 0; i < 12; i++ {
			if b[i] != 0 {
				isV4Compat = false
				break
			}
		}
		if isV4Compat || nat64Prefix.Contains(unmapped) || nat64LocalPref.Contains(unmapped) {
			embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if isRestrictedIP(embedded) {
				return true
			}
		}
	}
	return false
}

func isRestrictedIP(addr netip.Addr) bool {
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() ||
		cgnatPrefix.Contains(addr) ||
		benchNetPrefix.Contains(addr)
}

func isNumericEncodedHost(host string) bool {
	if host == "" {
		return false
	}
	if !strings.Contains(host, ".") && !strings.Contains(host, ":") {
		if strings.HasPrefix(host, "0x") {
			return true
		}
		if _, err := strconv.ParseUint(host, 10, 64); err == nil {
			return true
		}
	}
	if strings.Contains(host, ".") && !strings.Contains(host, ":") {
		parts := strings.Split(host, ".")
		allNum := true
		hasLeadingZeroOrHex := false
		for _, p := range parts {
			if p == "" {
				allNum = false
				break
			}
			if strings.HasPrefix(p, "0x") {
				hasLeadingZeroOrHex = true
				continue
			}
			if len(p) > 1 && strings.HasPrefix(p, "0") {
				hasLeadingZeroOrHex = true
			}
			if _, err := strconv.ParseUint(p, 10, 64); err != nil {
				allNum = false
				break
			}
		}
		if allNum && (len(parts) != 4 || hasLeadingZeroOrHex) {
			return true
		}
	}
	return false
}
