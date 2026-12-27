package router

import (
	"fmt"
	"sort"
	"strings"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
)

func effectiveFastLatencyTarget() int {
	if config.TargetFastLatencyNodes > 0 {
		return config.TargetFastLatencyNodes
	}
	return 8
}

func routerLatencyTier(pingMs int, proto string) int {
	switch {
	case pingMs > 0 && pingMs <= config.TargetMaxPingMs:
		return 0
	case pingMs > config.TargetMaxPingMs && pingMs <= 600:
		return 1
	case pingMs <= 0 && isUDPFirstProto(proto):
		// QUIC/UDP protocols (Hysteria2, TUIC, AmneziaWG/WireGuard) leave TCP PingMs at 0
		// until E2E probes measure RTT; keep them in Tier 1 ahead of proven slow (>600ms) TCP nodes.
		return 1
	case pingMs > 600 && pingMs <= config.SoftMaxFallbackPingMs:
		return 2
	default:
		return 3
	}
}

func countFastLatencyNodes(nodes []harvester.ProxyNode, maxPingMs int) int {
	if maxPingMs <= 0 {
		maxPingMs = config.TargetMaxPingMs
	}
	cnt := 0
	for _, n := range nodes {
		if !n.IsAlive || !n.E2EVerified || config.IsCountryBanned(n.CountryCode) {
			continue
		}
		if n.PingMs > 0 && n.PingMs <= maxPingMs {
			cnt++
		}
	}
	return cnt
}

const maxBrowserBackupTier12Nodes = 48

// selectLatencyFilteredPool enforces EwwoNet's <=300ms speed priority (sorted first) while
// preserving missing priority backups, up to 48 BrowserVerified/E2EVerified Tier 1/2 (301..1200ms)
// backup nodes, plus 1 best Tier 3 (>1200..3000ms E2EVerified) fallback for any rare country
// absent from Tiers 0..2 so far-away countries are not dropped up to maxVerifiedPoolSave (160).
func selectLatencyFilteredPool(nodes []harvester.ProxyNode) []harvester.ProxyNode {
	if len(nodes) == 0 {
		return nodes
	}
	var tier0, tier1, tier2, tier3Rare, custom []harvester.ProxyNode
	tier0CC := make(map[string]struct{})
	for _, n := range nodes {
		if strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom") {
			custom = append(custom, n)
			continue
		}
		switch {
		case isRouterBidirectionalTier0Node(n):
			tier0 = append(tier0, n)
			cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
			if cc != "" {
				tier0CC[cc] = struct{}{}
			}
		case isRouterSlowTurtle(n):
			if n.PingMs > 0 && n.PingMs <= config.SoftMaxFallbackPingMs {
				tier2 = append(tier2, n)
			}
		case n.PingMs > 0 && n.PingMs <= config.TargetMaxPingMs:
			tier0 = append(tier0, n)
			cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
			if cc != "" {
				tier0CC[cc] = struct{}{}
			}
		case n.E2EVerified && n.SpeedMbps >= config.TargetMinSpeedMbps && n.PingMs > 0 && n.PingMs <= 1600:
			tier1 = append(tier1, n)
		case n.PingMs > config.TargetMaxPingMs && n.PingMs <= 600:
			tier1 = append(tier1, n)
		case n.PingMs > 600 && n.PingMs <= config.SoftMaxFallbackPingMs:
			tier2 = append(tier2, n)
		case n.E2EVerified && n.PingMs > config.SoftMaxFallbackPingMs && n.PingMs <= maxTier3FallbackPingMs:
			tier3Rare = append(tier3Rare, n)
		}
	}

	sortByTierAndPing := func(list []harvester.ProxyNode) {
		sort.SliceStable(list, func(i, j int) bool {
			ti := verifiedSpeedPriorityTier(list[i])
			tj := verifiedSpeedPriorityTier(list[j])
			if ti != tj {
				return ti < tj
			}
			ci := manager.IsComfortNode(list[i])
			cj := manager.IsComfortNode(list[j])
			if ci != cj {
				return ci
			}
			ei := effectiveBidirectionalMbps(list[i])
			ej := effectiveBidirectionalMbps(list[j])
			if (ei >= 1.5 || ej >= 1.5) && (ei-ej >= 2.0 || ej-ei >= 2.0) {
				return ei > ej
			}
			if list[i].E2EVerified != list[j].E2EVerified {
				return list[i].E2EVerified
			}
			if list[i].BrowserVerified != list[j].BrowserVerified {
				return list[i].BrowserVerified
			}
			if list[i].PingMs != list[j].PingMs {
				return list[i].PingMs < list[j].PingMs
			}
			return manager.NodeKey(list[i]) < manager.NodeKey(list[j])
		})
	}
	sortByTierAndPing(tier0)
	sortByTierAndPing(tier1)
	sortByTierAndPing(tier2)
	sortByTierAndPing(tier3Rare)

	appendRareUncovered := func(selected []harvester.ProxyNode, maxTotal int) []harvester.ProxyNode {
		if len(tier3Rare) == 0 || (maxTotal > 0 && len(selected) >= maxTotal) {
			return selected
		}
		coveredCC := make(map[string]struct{}, len(selected))
		seenKey := make(map[string]struct{}, len(selected))
		for _, n := range selected {
			seenKey[manager.NodeKey(n)] = struct{}{}
			if cc := strings.ToUpper(strings.TrimSpace(n.CountryCode)); cc != "" {
				coveredCC[cc] = struct{}{}
			}
		}
		for _, n := range tier3Rare {
			if maxTotal > 0 && len(selected) >= maxTotal {
				break
			}
			if n.PingMs > 1600 || isRouterSlowTurtle(n) {
				continue
			}
			cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
			if cc == "" || config.IsCountryBanned(cc) {
				continue
			}
			if _, ok := coveredCC[cc]; ok {
				continue
			}
			k := manager.NodeKey(n)
			if _, dup := seenKey[k]; dup {
				continue
			}
			coveredCC[cc] = struct{}{}
			seenKey[k] = struct{}{}
			selected = append(selected, n)
		}
		return selected
	}

	appendUnique := func(base, extra []harvester.ProxyNode, maxTotal int) []harvester.ProxyNode {
		seen := make(map[string]struct{}, len(base)+len(extra))
		out := make([]harvester.ProxyNode, 0, len(base)+len(extra))
		for _, n := range base {
			if maxTotal > 0 && len(out) >= maxTotal {
				break
			}
			k := manager.NodeKey(n)
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				out = append(out, n)
			}
		}
		for _, n := range extra {
			if maxTotal > 0 && len(out) >= maxTotal {
				break
			}
			k := manager.NodeKey(n)
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				out = append(out, n)
			}
		}
		return out
	}

	collectBackups := func(includeUnverifiedTier1 bool, capBackups int) []harvester.ProxyNode {
		backups := make([]harvester.ProxyNode, 0, capBackups)
		seenB := make(map[string]struct{}, capBackups)
		addB := func(n harvester.ProxyNode) bool {
			if len(backups) >= capBackups {
				return false
			}
			k := manager.NodeKey(n)
			if _, dup := seenB[k]; dup {
				return true
			}
			seenB[k] = struct{}{}
			backups = append(backups, n)
			return true
		}

		prioMap := make(map[string]struct{})
		for _, p := range effectivePriorityCountries(config.Get()) {
			prioMap[strings.ToUpper(strings.TrimSpace(p))] = struct{}{}
		}
		addedPrio := make(map[string]struct{})
		for _, n := range tier1 {
			if !(n.E2EVerified || n.BrowserVerified || includeUnverifiedTier1) {
				continue
			}
			cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
			if _, isPrio := prioMap[cc]; !isPrio {
				continue
			}
			if _, hasT0 := tier0CC[cc]; hasT0 {
				continue
			}
			if _, already := addedPrio[cc]; already {
				continue
			}
			addedPrio[cc] = struct{}{}
			if !addB(n) {
				return backups
			}
		}

		if includeUnverifiedTier1 {
			for _, n := range tier1 {
				if !addB(n) {
					return backups
				}
			}
		}

		for _, n := range tier1 {
			if !n.E2EVerified && !n.BrowserVerified {
				continue
			}
			if !addB(n) {
				return backups
			}
		}
		for _, n := range tier2 {
			if !n.E2EVerified && !n.BrowserVerified {
				continue
			}
			if !addB(n) {
				return backups
			}
		}
		return backups
	}

	nonCustomCap := maxVerifiedPoolSave - len(custom)
	if nonCustomCap <= 0 {
		if len(custom) > maxVerifiedPoolSave {
			return custom[:maxVerifiedPoolSave]
		}
		return custom
	}

	fastTarget := effectiveFastLatencyTarget()
	if len(tier0) >= fastTarget {
		backups := collectBackups(false, maxBrowserBackupTier12Nodes)
		out := appendUnique(tier0, backups, nonCustomCap)
		out = appendRareUncovered(out, nonCustomCap)
		return appendUnique(out, custom, maxVerifiedPoolSave)
	}

	if len(tier0)+len(tier1) >= 6 {
		backups := collectBackups(true, maxBrowserBackupTier12Nodes)
		out := appendUnique(tier0, backups, nonCustomCap)
		out = appendRareUncovered(out, nonCustomCap)
		return appendUnique(out, custom, maxVerifiedPoolSave)
	}
	if len(tier0)+len(tier1)+len(tier2) >= 3 {
		combined := make([]harvester.ProxyNode, 0, len(tier0)+len(tier1)+len(tier2))
		combined = append(combined, tier0...)
		combined = append(combined, tier1...)
		combined = append(combined, tier2...)
		out := appendUnique(combined, nil, nonCustomCap)
		out = appendRareUncovered(out, nonCustomCap)
		return appendUnique(out, custom, maxVerifiedPoolSave)
	}
	return nodes
}

func preferMaxPingNodes(nodes []harvester.ProxyNode, maxPingMs int) []harvester.ProxyNode {
	if len(nodes) == 0 || maxPingMs <= 0 {
		return nodes
	}
	fast := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		if n.PingMs <= 0 || n.PingMs <= maxPingMs {
			fast = append(fast, n)
		}
	}
	if len(fast) >= 10 {
		return fast
	}
	return nodes
}

func mergeDiscoveryResults(dst, src harvester.DiscoveryResult) harvester.DiscoveryResult {
	if dst.CountriesByURL == nil {
		dst.CountriesByURL = make(map[string][]string)
	}
	if dst.CountsByURL == nil {
		dst.CountsByURL = make(map[string]int)
	}
	seenURL := make(map[string]struct{}, len(dst.URLs))
	for _, u := range dst.URLs {
		seenURL[u] = struct{}{}
	}
	for _, u := range src.URLs {
		if _, ok := seenURL[u]; !ok {
			seenURL[u] = struct{}{}
			dst.URLs = append(dst.URLs, u)
		}
	}
	for u, ccs := range src.CountriesByURL {
		dst.CountriesByURL[u] = ccs
	}
	for u, cnt := range src.CountsByURL {
		dst.CountsByURL[u] = cnt
	}
	dst.Nodes = mergeUniqueNodes(dst.Nodes, src.Nodes)
	return dst
}

func effectivePriorityCountries(cfg config.AppConfig) []string {
	if len(cfg.PriorityCountries) > 0 {
		return cfg.PriorityCountries
	}
	return config.DefaultPriorityCountries
}

func isTwoLetterASCII(s string) bool {
	if len(s) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}

func summarizeCountryCoverage(verified []harvester.ProxyNode) (distinctCount int, missingPriority []string) {
	counts := make(map[string]int)
	for _, n := range verified {
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if len(cc) != 2 || config.IsCountryBanned(cc) {
			continue
		}
		counts[cc]++
	}
	for _, prio := range effectivePriorityCountries(config.Get()) {
		code := strings.ToUpper(strings.TrimSpace(prio))
		if code != "" && counts[code] == 0 {
			missingPriority = append(missingPriority, code)
		}
	}
	return len(counts), missingPriority
}

func formatMissingCountryHint(missing []string) string {
	if len(missing) == 0 {
		return "доп. страны"
	}
	if len(missing) > 4 {
		return fmt.Sprintf("%d приор. стран", len(missing))
	}
	names := make([]string, 0, len(missing))
	for _, cc := range missing {
		names = append(names, checker.GetCountryName(cc))
	}
	return strings.Join(names, ", ")
}

func excludeNodeKeys(candidates []harvester.ProxyNode, excluded map[string]struct{}) []harvester.ProxyNode {
	if len(candidates) == 0 || len(excluded) == 0 {
		return candidates
	}
	out := make([]harvester.ProxyNode, 0, len(candidates))
	for _, n := range candidates {
		if _, skip := excluded[manager.NodeKey(n)]; skip {
			continue
		}
		out = append(out, n)
	}
	return out
}

// selectMissingCountryCandidates orders candidates to close missing priority countries (DE, NL, FR, SE,
// US, GB, AT, PL, JP, FI) and reach >=20 distinct countries first, including untagged nodes whose true
// GeoIP will be determined during E2E probing.
func selectMissingCountryCandidates(candidates []harvester.ProxyNode, verified []harvester.ProxyNode, limit int) []harvester.ProxyNode {
	if len(candidates) == 0 {
		return nil
	}
	if limit <= 0 || limit > len(candidates) {
		limit = len(candidates)
	}

	verifiedCnt := make(map[string]int)
	for _, n := range verified {
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if len(cc) == 2 && !config.IsCountryBanned(cc) {
			verifiedCnt[cc]++
		}
	}

	prioCount := len(effectivePriorityCountries(config.Get()))
	missingPrioBuckets := make(map[string][]harvester.ProxyNode)
	unseenGlobalBuckets := make(map[string][]harvester.ProxyNode)
	var unknownNodes []harvester.ProxyNode
	underrepBuckets := make(map[string][]harvester.ProxyNode)
	var restNodes []harvester.ProxyNode

	for _, n := range candidates {
		if strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if cc == "" {
			cc, _, _ = checker.InferCountry(n.Remark, n.Host, n.RawURL)
			if cc != "" {
				n.CountryCode = cc
				n.CountryName = checker.GetCountryName(cc)
				n.Flag = checker.CountryCodeToFlag(cc)
			}
		}
		if cc != "" && (config.IsCountryBanned(cc) || checker.IsBannedNode(cc, n.Host, n.Remark)) {
			continue
		}
		if cc == "" {
			unknownNodes = append(unknownNodes, n)
			continue
		}
		rank := config.GetCountryPriorityRank(cc)
		cnt := verifiedCnt[cc]
		if cnt == 0 && rank >= 0 && rank < prioCount {
			missingPrioBuckets[cc] = append(missingPrioBuckets[cc], n)
		} else if cnt == 0 {
			unseenGlobalBuckets[cc] = append(unseenGlobalBuckets[cc], n)
		} else if cnt < 8 {
			underrepBuckets[cc] = append(underrepBuckets[cc], n)
		} else {
			restNodes = append(restNodes, n)
		}
	}

	sortBucket := func(grp []harvester.ProxyNode) {
		sort.SliceStable(grp, func(i, j int) bool {
			oi := isOpenProxyProto(grp[i].Protocol)
			oj := isOpenProxyProto(grp[j].Protocol)
			if oi != oj {
				return !oi
			}
			li := routerLatencyTier(grp[i].PingMs, grp[i].Protocol)
			lj := routerLatencyTier(grp[j].PingMs, grp[j].Protocol)
			if li != lj {
				return li < lj
			}
			ri := protocolReliabilityRank(grp[i])
			rj := protocolReliabilityRank(grp[j])
			if ri != rj {
				return ri < rj
			}
			ci := isLikelyCloudflareEdgeHost(grp[i].Host) || checker.IsAICDNFrontedOrWorkerNode(grp[i])
			cj := isLikelyCloudflareEdgeHost(grp[j].Host) || checker.IsAICDNFrontedOrWorkerNode(grp[j])
			if ci != cj {
				return !ci
			}
			pi, pj := grp[i].PingMs, grp[j].PingMs
			if pi != pj {
				if pi <= 0 {
					return false
				}
				if pj <= 0 {
					return true
				}
				return pi < pj
			}
			return grp[i].ID < grp[j].ID
		})
	}

	out := make([]harvester.ProxyNode, 0, limit)
	seenKey := make(map[string]struct{}, limit)
	appendRoundRobin := func(buckets map[string][]harvester.ProxyNode, maxPerCountry int) {
		keys := make([]string, 0, len(buckets))
		for cc, grp := range buckets {
			sortBucket(grp)
			buckets[cc] = grp
			keys = append(keys, cc)
		}
		sort.Slice(keys, func(i, j int) bool {
			ri := config.GetCountryPriorityRank(keys[i])
			rj := config.GetCountryPriorityRank(keys[j])
			if ri != rj {
				return ri < rj
			}
			return keys[i] < keys[j]
		})
		for depth := 0; depth < maxPerCountry && len(out) < limit; depth++ {
			added := false
			for _, cc := range keys {
				grp := buckets[cc]
				if depth < len(grp) {
					k := manager.NodeKey(grp[depth])
					if _, ok := seenKey[k]; !ok {
						seenKey[k] = struct{}{}
						out = append(out, grp[depth])
					}
					added = true
					if len(out) >= limit {
						return
					}
				}
			}
			if !added {
				return
			}
		}
	}

	// Tier 1: missing Priority Countries (DE, NL, FR, SE, US, GB, AT, PL, JP, FI)
	appendRoundRobin(missingPrioBuckets, 8)
	// Tier 2: unseen global countries (reaching >= 20 total distinct countries)
	appendRoundRobin(unseenGlobalBuckets, 3)
	// Tier 3: untagged nodes capped at 1/6 budget (<=24) when known-country candidates exist,
	// preserving sorted encrypted-first / non-CDN order rather than random protocol map iteration.
	unknownAdded := 0
	if len(unknownNodes) > 0 && len(out) < limit {
		unknownCap := limit / 6
		if unknownCap > 24 {
			unknownCap = 24
		}
		if unknownCap < 1 {
			unknownCap = 1
		}
		if rem := limit - len(out); unknownCap > rem {
			unknownCap = rem
		}
		sortBucket(unknownNodes)
		for _, n := range unknownNodes {
			if unknownAdded >= unknownCap || len(out) >= limit {
				break
			}
			k := manager.NodeKey(n)
			if _, ok := seenKey[k]; !ok {
				seenKey[k] = struct{}{}
				out = append(out, n)
				unknownAdded++
			}
		}
	}
	// Tier 3.5: boost proven fast <=300ms candidates across known countries before slow underrepresented/rest tiers.
	if len(out) < limit {
		fastBuckets := make(map[string][]harvester.ProxyNode)
		for _, n := range candidates {
			if n.PingMs <= 0 || n.PingMs > config.TargetMaxPingMs {
				continue
			}
			cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
			if cc == "" || config.IsCountryBanned(cc) || checker.IsBannedNode(cc, n.Host, n.Remark) {
				continue
			}
			fastBuckets[cc] = append(fastBuckets[cc], n)
		}
		appendRoundRobin(fastBuckets, 6)
	}
	// Tier 4: underrepresented verified countries
	appendRoundRobin(underrepBuckets, 6)
	// Tier 5: remaining known-country candidates (including overflow from Tiers 1, 2, and 4 beyond per-country caps)
	if len(out) < limit {
		tier5Known := make([]harvester.ProxyNode, 0, len(restNodes)+len(candidates))
		for _, grp := range missingPrioBuckets {
			for _, n := range grp {
				if _, ok := seenKey[manager.NodeKey(n)]; !ok {
					tier5Known = append(tier5Known, n)
				}
			}
		}
		for _, grp := range unseenGlobalBuckets {
			for _, n := range grp {
				if _, ok := seenKey[manager.NodeKey(n)]; !ok {
					tier5Known = append(tier5Known, n)
				}
			}
		}
		for _, grp := range underrepBuckets {
			for _, n := range grp {
				if _, ok := seenKey[manager.NodeKey(n)]; !ok {
					tier5Known = append(tier5Known, n)
				}
			}
		}
		tier5Known = append(tier5Known, restNodes...)
		for _, n := range prioritizeE2ECandidates(tier5Known, limit-len(out)) {
			if len(out) >= limit {
				break
			}
			k := manager.NodeKey(n)
			if _, ok := seenKey[k]; !ok {
				seenKey[k] = struct{}{}
				out = append(out, n)
			}
		}
	}
	// Tier 6: top up any unfilled batch slots from remaining encrypted-first unknownNodes
	// instead of leaving E2E capacity idle when known-country candidates are exhausted.
	if len(out) < limit && len(unknownNodes) > 0 {
		for _, n := range unknownNodes {
			if len(out) >= limit {
				break
			}
			k := manager.NodeKey(n)
			if _, ok := seenKey[k]; !ok {
				seenKey[k] = struct{}{}
				out = append(out, n)
			}
		}
	}
	return out
}
