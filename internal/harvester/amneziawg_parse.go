package harvester

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
)

const maxAWGCPSParamLen = 2048

func isAWGCPSKey(lk string) bool {
	switch lk {
	case "i1", "i2", "i3", "i4", "i5":
		return true
	default:
		return false
	}
}

func sanitizeAWGCPSValue(key, raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("invalid %s parameter: multiline or NUL byte not allowed", key)
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x20 || b == 0x7f {
			return "", fmt.Errorf("invalid %s parameter: control byte 0x%02x not allowed", key, b)
		}
	}
	trimmed := strings.Trim(raw, " ")
	if len(trimmed) > maxAWGCPSParamLen {
		return "", fmt.Errorf("out-of-range %s parameter length %d (max %d)", key, len(trimmed), maxAWGCPSParamLen)
	}
	return trimmed, nil
}

func parseAWGCPSParam(params map[string]string, key string) (string, error) {
	raw, ok := params[key]
	if !ok {
		return "", nil
	}
	return sanitizeAWGCPSValue(key, raw)
}

func parseAWGIntParam(params map[string]string, key string, maxVal int64) (int, error) {
	raw, ok := params[key]
	if !ok {
		return 0, nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s parameter %q: %w", key, raw, err)
	}
	if v < 0 || v > maxVal {
		return 0, fmt.Errorf("out-of-range %s parameter %d", key, v)
	}
	return int(v), nil
}

func firstNonEmptyParam(params map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(params[strings.ToLower(k)]); v != "" {
			return v
		}
	}
	return ""
}

func parseAWGQueryParams(rawQuery string) (map[string]string, error) {
	params := make(map[string]string)
	if strings.TrimSpace(rawQuery) == "" {
		return params, nil
	}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		kRaw, vRaw, _ := strings.Cut(pair, "=")
		kDec, err := url.PathUnescape(kRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid query key %q: %w", kRaw, err)
		}
		lk := strings.ToLower(strings.TrimSpace(kDec))
		if lk == "" {
			continue
		}
		if isAWGCPSKey(lk) {
			// CPS tags (i1..i5) can be query-escaped with '+' for spaces; validate before trimming
			// whitespace so trailing/embedded CR, LF, NUL, or overlong values are always rejected.
			vDec, qErr := url.QueryUnescape(vRaw)
			if qErr != nil {
				return nil, fmt.Errorf("invalid query value for %q: %w", kDec, qErr)
			}
			sanitized, sErr := sanitizeAWGCPSValue(lk, vDec)
			if sErr != nil {
				return nil, sErr
			}
			if _, exists := params[lk]; !exists || params[lk] == "" {
				params[lk] = sanitized
			}
			continue
		}
		// Use PathUnescape rather than QueryUnescape so literal '+' characters inside
		// raw base64 WireGuard keys are preserved instead of turning into spaces.
		vDec, err := url.PathUnescape(vRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid query value for %q: %w", kDec, err)
		}
		if _, exists := params[lk]; !exists || strings.TrimSpace(params[lk]) == "" {
			params[lk] = strings.TrimSpace(vDec)
		}
	}
	return params, nil
}

// ParseAmneziaWGURL parses amneziawg://, awg://, wireguard://, and wg:// URIs into a ProxyNode.
func ParseAmneziaWGURL(raw string) (*ProxyNode, error) {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)

	var (
		proto string
		rest  string
	)
	switch {
	case strings.HasPrefix(lower, "amneziawg://"):
		proto = "amneziawg"
		rest = raw[len("amneziawg://"):]
	case strings.HasPrefix(lower, "awg://"):
		proto = "amneziawg"
		rest = raw[len("awg://"):]
	case strings.HasPrefix(lower, "wireguard://"):
		proto = "wireguard"
		rest = raw[len("wireguard://"):]
	case strings.HasPrefix(lower, "wg://"):
		proto = "wireguard"
		rest = raw[len("wg://"):]
	default:
		return nil, errors.New("not an amneziawg://, awg://, wireguard://, or wg:// URL")
	}

	remark := ""
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		remark = decodeFragment(rest[idx+1:])
		rest = rest[:idx]
	}

	rawQuery := ""
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		rawQuery = rest[idx+1:]
		rest = rest[:idx]
	}

	var userInfo, hostPort string
	if atIdx := strings.LastIndexByte(rest, '@'); atIdx >= 0 {
		userInfo = rest[:atIdx]
		hostPort = rest[atIdx+1:]
		if decUser, err := url.PathUnescape(userInfo); err == nil {
			userInfo = decUser
		}
		userInfo = strings.TrimSpace(userInfo)
	} else {
		hostPort = rest
	}

	if slashIdx := strings.IndexByte(hostPort, '/'); slashIdx >= 0 {
		hostPort = hostPort[:slashIdx]
	}

	host, port, err := parseHostPortParts(hostPort, 51820)
	if err != nil {
		return nil, err
	}

	params, err := parseAWGQueryParams(rawQuery)
	if err != nil {
		return nil, err
	}

	privKey := userInfo
	if privKey == "" {
		privKey = firstNonEmptyParam(params, "private_key", "privatekey", "privkey", "sk")
	}
	pubKey := firstNonEmptyParam(params, "publickey", "public_key", "pbk", "pk")

	if privKey == "" {
		return nil, fmt.Errorf("%s URL missing private key", proto)
	}
	if pubKey == "" {
		return nil, fmt.Errorf("%s URL missing peer public key", proto)
	}

	jc, err := parseAWGIntParam(params, "jc", 128)
	if err != nil {
		return nil, err
	}
	jmin, err := parseAWGIntParam(params, "jmin", 65535)
	if err != nil {
		return nil, err
	}
	jmax, err := parseAWGIntParam(params, "jmax", 65535)
	if err != nil {
		return nil, err
	}
	if jmax > 0 && jmin > jmax {
		return nil, fmt.Errorf("invalid amneziawg jmin (%d) > jmax (%d)", jmin, jmax)
	}

	h1, err := parseAWGIntParam(params, "h1", math.MaxUint32)
	if err != nil {
		return nil, err
	}
	h2, err := parseAWGIntParam(params, "h2", math.MaxUint32)
	if err != nil {
		return nil, err
	}
	h3, err := parseAWGIntParam(params, "h3", math.MaxUint32)
	if err != nil {
		return nil, err
	}
	h4, err := parseAWGIntParam(params, "h4", math.MaxUint32)
	if err != nil {
		return nil, err
	}

	s1, err := parseAWGIntParam(params, "s1", math.MaxUint16)
	if err != nil {
		return nil, err
	}
	s2, err := parseAWGIntParam(params, "s2", math.MaxUint16)
	if err != nil {
		return nil, err
	}
	s3, err := parseAWGIntParam(params, "s3", math.MaxUint16)
	if err != nil {
		return nil, err
	}
	s4, err := parseAWGIntParam(params, "s4", math.MaxUint16)
	if err != nil {
		return nil, err
	}

	i1, err := parseAWGCPSParam(params, "i1")
	if err != nil {
		return nil, err
	}
	i2, err := parseAWGCPSParam(params, "i2")
	if err != nil {
		return nil, err
	}
	i3, err := parseAWGCPSParam(params, "i3")
	if err != nil {
		return nil, err
	}
	i4, err := parseAWGCPSParam(params, "i4")
	if err != nil {
		return nil, err
	}
	i5, err := parseAWGCPSParam(params, "i5")
	if err != nil {
		return nil, err
	}

	node := &ProxyNode{
		Protocol:   proto,
		Host:       host,
		Port:       port,
		UUID:       privKey,
		PrivateKey: privKey,
		PublicKey:  pubKey,
		Transport:  "udp",
		Security:   "noise",
		AWGJc:      jc,
		AWGJmin:    jmin,
		AWGJmax:    jmax,
		AWGH1:      h1,
		AWGH2:      h2,
		AWGH3:      h3,
		AWGH4:      h4,
		AWGS1:      s1,
		AWGS2:      s2,
		AWGS3:      s3,
		AWGS4:      s4,
		AWGI1:      i1,
		AWGI2:      i2,
		AWGI3:      i3,
		AWGI4:      i4,
		AWGI5:      i5,
		Remark:     remark,
		RawURL:     raw,
	}
	node.ID = makeNodeIDForNode(*node)
	populateInferredGeo(node)
	return node, nil
}
