package checker

import (
	"sort"
	"strings"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
)

// SelectBestNode picks the highest-ranked alive, non-blacklisted node from nodes,
// strictly prioritizing E2EVerified nodes over unverified TCP-only nodes while
// honoring priority countries and zero-whitelist fallback.
func SelectBestNode(nodes []harvester.ProxyNode, selectedCountry string) *harvester.ProxyNode {
	sel := strings.ToUpper(strings.TrimSpace(selectedCountry))
	if sel == "" || sel == "AUTO" || config.IsCountryBanned(sel) {
		sel = "AUTO"
	}

	candidates := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		if !n.IsAlive || strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if n.CountryCode == "" {
			c, name, flag := InferCountry(n.Remark, n.Host, n.RawURL)
			n.CountryCode = c
			n.CountryName = name
			n.Flag = flag
		}
		if IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		candidates = append(candidates, n)
	}
	if len(candidates) == 0 {
		return nil
	}

	if sel != "AUTO" {
		matched := make([]harvester.ProxyNode, 0, len(candidates))
		for _, c := range candidates {
			if strings.EqualFold(c.CountryCode, sel) {
				matched = append(matched, c)
			}
		}
		if len(matched) > 0 {
			candidates = matched
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		return compareNodesRank(candidates[i], candidates[j])
	})

	best := candidates[0]
	return &best
}

func checkerLatencyTier(pingMs int) int {
	switch {
	case pingMs > 0 && pingMs <= config.TargetMaxPingMs:
		return 0
	case pingMs > config.TargetMaxPingMs && pingMs <= 600:
		return 1
	case pingMs > 600 && pingMs <= config.SoftMaxFallbackPingMs:
		return 2
	default:
		return 3
	}
}

func isMeasuredSlowTurtle(n harvester.ProxyNode) bool {
	return (n.SpeedMbps > 0 && n.SpeedMbps < config.EmergencyMinSpeedMbps) ||
		(n.UploadMbps > 0 && n.UploadMbps < config.EmergencyMinSpeedMbps)
}

func isBidirectionalTier0Node(n harvester.ProxyNode) bool {
	return n.SpeedMbps >= config.TargetMinSpeedMbps &&
		n.UploadMbps >= config.TargetMinUploadMbps &&
		n.PingMs > 0 &&
		n.PingMs <= config.Tier0MaxPingMs
}

func checkerBidirectionalSpeedTier(n harvester.ProxyNode) int {
	if isMeasuredSlowTurtle(n) {
		return 5
	}
	if isBidirectionalTier0Node(n) {
		return 0
	}
	if n.SpeedMbps <= 0 {
		return 4
	}
	eff := n.SpeedMbps
	if n.UploadMbps > 0 && n.UploadMbps < eff {
		eff = n.UploadMbps
	}
	if n.SpeedMbps >= config.TargetMinSpeedMbps &&
		(n.UploadMbps <= 0 || n.UploadMbps >= config.TargetMinUploadMbps) &&
		n.PingMs >= 0 && n.PingMs <= config.SoftMaxFallbackPingMs {
		return 1
	}
	switch {
	case eff >= 5.0:
		return 2
	case eff >= config.EmergencyMinSpeedMbps:
		return 3
	default:
		return 5
	}
}

func hasUsableMeasuredSpeed(n harvester.ProxyNode) bool {
	return n.SpeedMbps >= config.EmergencyMinSpeedMbps &&
		(n.UploadMbps <= 0 || n.UploadMbps >= config.EmergencyMinSpeedMbps) &&
		n.PingMs >= 0 &&
		n.PingMs <= config.SoftMaxFallbackPingMs
}

func compareNodesRank(a, b harvester.ProxyNode) bool {
	if a.E2EVerified != b.E2EVerified {
		return a.E2EVerified
	}
	if a.BrowserVerified != b.BrowserVerified {
		return a.BrowserVerified
	}
	flaggedA := (a.CFClean != nil && !*a.CFClean) || (a.GoogleClean != nil && !*a.GoogleClean)
	flaggedB := (b.CFClean != nil && !*b.CFClean) || (b.GoogleClean != nil && !*b.GoogleClean)
	if flaggedA != flaggedB {
		return !flaggedA
	}
	if slowA, slowB := isMeasuredSlowTurtle(a), isMeasuredSlowTurtle(b); slowA != slowB {
		return !slowA
	}
	if t0A, t0B := isBidirectionalTier0Node(a), isBidirectionalTier0Node(b); t0A != t0B {
		return t0A
	}
	msA := hasUsableMeasuredSpeed(a)
	msB := hasUsableMeasuredSpeed(b)
	if msA != msB {
		return msA
	}
	ti := checkerLatencyTier(a.PingMs)
	tj := checkerLatencyTier(b.PingMs)
	if ti != tj {
		return ti < tj
	}
	ri := config.GetCountryPriorityRank(a.CountryCode)
	rj := config.GetCountryPriorityRank(b.CountryCode)
	if ri != rj {
		return ri < rj
	}
	si := checkerBidirectionalSpeedTier(a)
	sj := checkerBidirectionalSpeedTier(b)
	if si != sj {
		return si < sj
	}
	if a.PingMs != b.PingMs {
		if a.PingMs <= 0 {
			return false
		}
		if b.PingMs <= 0 {
			return true
		}
		return a.PingMs < b.PingMs
	}
	if a.SpeedMbps != b.SpeedMbps {
		return a.SpeedMbps > b.SpeedMbps
	}
	if a.UploadMbps != b.UploadMbps {
		return a.UploadMbps > b.UploadMbps
	}
	return a.ID < b.ID
}

// BestNodeSummary mirrors CONTRACTS.md /api/top-countries best_node JSON object.
type BestNodeSummary struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

// CountrySummary mirrors CONTRACTS.md /api/top-countries element JSON schema.
type CountrySummary struct {
	CountryCode string          `json:"country_code"`
	Code        string          `json:"code"`
	CountryName string          `json:"country_name"`
	Name        string          `json:"name"`
	Flag        string          `json:"flag"`
	BestPingMs  int             `json:"best_ping_ms"`
	NodeCount   int             `json:"node_count"`
	SpeedMbps   float64         `json:"speed_mbps"`
	UploadMbps  float64         `json:"upload_mbps,omitempty"`
	BestNode    BestNodeSummary `json:"best_node"`
}

// SelectTopCountries aggregates alive non-banned nodes by country, ranking verified
// countries and PriorityCountries first while keeping all other non-blacklisted countries worldwide as fallback.
func SelectTopCountries(nodes []harvester.ProxyNode) []CountrySummary {
	type bucket struct {
		code        string
		count       int
		bestNode    harvester.ProxyNode
		hasBest     bool
		hasVerified bool
		bestSpeed   float64
		bestUpload  float64
	}

	buckets := make(map[string]*bucket)
	for _, n := range nodes {
		if !n.IsAlive || IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		code := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if code == "" {
			code, _, _ = InferCountry(n.Remark, n.Host, n.RawURL)
		}
		if code == "" || !IsCountryAllowed(code) {
			continue
		}

		b, ok := buckets[code]
		if !ok {
			b = &bucket{code: code}
			buckets[code] = b
		}
		b.count++
		if n.E2EVerified {
			b.hasVerified = true
		}
		if n.SpeedMbps > b.bestSpeed {
			b.bestSpeed = n.SpeedMbps
		}
		if n.UploadMbps > b.bestUpload {
			b.bestUpload = n.UploadMbps
		}
		if !b.hasBest || isBetterCountryBestNode(n, b.bestNode) {
			b.bestNode = n
			b.hasBest = true
		}
	}

	type rankedSummary struct {
		summary     CountrySummary
		hasVerified bool
	}

	ranked := make([]rankedSummary, 0, len(buckets))
	for _, b := range buckets {
		if !b.hasBest {
			continue
		}
		cName := GetCountryName(b.code)
		flag := CountryCodeToFlag(b.code)
		ranked = append(ranked, rankedSummary{
			hasVerified: b.hasVerified,
			summary: CountrySummary{
				CountryCode: b.code,
				Code:        b.code,
				CountryName: cName,
				Name:        cName,
				Flag:        flag,
				BestPingMs:  b.bestNode.PingMs,
				NodeCount:   b.count,
				SpeedMbps:   b.bestSpeed,
				UploadMbps:  b.bestUpload,
				BestNode: BestNodeSummary{
					Host:     b.bestNode.Host,
					Port:     b.bestNode.Port,
					Protocol: b.bestNode.Protocol,
				},
			},
		})
	}

	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].hasVerified != ranked[j].hasVerified {
			return ranked[i].hasVerified
		}
		ri := config.GetCountryPriorityRank(ranked[i].summary.CountryCode)
		rj := config.GetCountryPriorityRank(ranked[j].summary.CountryCode)
		if ri != rj {
			return ri < rj
		}
		if ranked[i].summary.BestPingMs != ranked[j].summary.BestPingMs {
			if ranked[i].summary.BestPingMs <= 0 {
				return false
			}
			if ranked[j].summary.BestPingMs <= 0 {
				return true
			}
			return ranked[i].summary.BestPingMs < ranked[j].summary.BestPingMs
		}
		return ranked[i].summary.CountryCode < ranked[j].summary.CountryCode
	})

	out := make([]CountrySummary, len(ranked))
	for i, r := range ranked {
		out[i] = r.summary
	}
	return out
}

func isBetterCountryBestNode(candidate, current harvester.ProxyNode) bool {
	if candidate.E2EVerified != current.E2EVerified {
		return candidate.E2EVerified
	}
	if candidate.BrowserVerified != current.BrowserVerified {
		return candidate.BrowserVerified
	}
	return candidate.PingMs > 0 && (current.PingMs <= 0 || candidate.PingMs < current.PingMs)
}
