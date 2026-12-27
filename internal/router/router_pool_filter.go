package router

import (
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/vless"
	"strings"
)

func isRealScrapedSource(sourceURL string) bool {
	src := strings.TrimSpace(sourceURL)
	return src != "" && !strings.EqualFold(src, "custom")
}

func isDialableSS2022Method(method string) bool {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return true
	default:
		return false
	}
}

func isDialableShadowsocksMethod(method string) bool {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305":
		return true
	default:
		return isDialableSS2022Method(method)
	}
}

func isValidProxyUUID(raw string) bool {
	clean := strings.ReplaceAll(strings.TrimSpace(raw), "-", "")
	if len(clean) != 32 {
		return false
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isDialableNode(n harvester.ProxyNode) bool {
	p := strings.ToLower(strings.TrimSpace(n.Protocol))
	t := strings.ToLower(strings.TrimSpace(n.Transport))
	realScraped := isRealScrapedSource(n.SourceURL)

	if p == "http" && !strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom") {
		return false
	}
	switch p {
	case "hysteria2", "hy2", "tuic":
		if t != "" && t != "udp" && t != "quic" {
			return false
		}
	case "amneziawg", "awg", "wireguard", "wg":
		if t != "" && t != "udp" && t != "awg" && t != "wireguard" {
			return false
		}
		if strings.TrimSpace(n.PublicKey) == "" || (strings.TrimSpace(n.PrivateKey) == "" && strings.TrimSpace(n.UUID) == "") {
			return false
		}
	case "anytls":
		if t != "" && t != "tcp" && t != "tls" {
			return false
		}
	case "vless":
		switch t {
		case "", "tcp", "ws", "raw", "xhttp", "splithttp", "httpupgrade", "grpc":
		default:
			return false
		}
	default:
		if t != "" && t != "tcp" && t != "ws" && t != "raw" {
			return false
		}
	}

	if p == "vless" || p == "vmess" {
		trimmedUUID := strings.TrimSpace(n.UUID)
		if trimmedUUID != "" && (len(trimmedUUID) >= 5 || realScraped || strings.ContainsAny(trimmedUUID, "_ ")) {
			if !isValidProxyUUID(trimmedUUID) {
				return false
			}
		}
	}

	if p == "vless" && (strings.EqualFold(strings.TrimSpace(n.Security), "reality") || strings.TrimSpace(n.PublicKey) != "") {
		pubKey := strings.TrimSpace(n.PublicKey)
		if pubKey != "" || realScraped {
			if _, err := vless.ParsePublicKey(pubKey); err != nil {
				return false
			}
		}
	}

	if p == "shadowsocks" || p == "ss" {
		mLow := strings.ToLower(strings.TrimSpace(n.Method))
		if mLow == "" {
			if realScraped {
				return false
			}
		} else if !isDialableShadowsocksMethod(mLow) {
			return false
		}
	}

	if realScraped && (p == "shadowsocks" || p == "ss" || p == "trojan") {
		if strings.TrimSpace(n.Password) == "" && strings.TrimSpace(n.UUID) == "" {
			return false
		}
	}

	return true
}

func filterDialableNodes(nodes []harvester.ProxyNode) []harvester.ProxyNode {
	if len(nodes) == 0 {
		return nil
	}
	out := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		if isDialableNode(n) {
			out = append(out, n)
		}
	}
	return out
}
