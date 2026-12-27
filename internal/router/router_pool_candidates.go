package router

import (
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols/manager"
	"fmt"
	"net"
	"sort"
	"strings"
)

func isRouterSlowTurtle(n harvester.ProxyNode) bool {
	minEmergency := config.EmergencyMinSpeedMbps
	if minEmergency <= 0 {
		minEmergency = 1.5
	}
	return (n.SpeedMbps > 0 && n.SpeedMbps < minEmergency) ||
		(n.UploadMbps > 0 && n.UploadMbps < minEmergency)
}

func isRouterBidirectionalTier0Node(n harvester.ProxyNode) bool {
	minDown := config.TargetMinSpeedMbps
	if minDown <= 0 {
		minDown = 15.0
	}
	minUp := config.TargetMinUploadMbps
	if minUp <= 0 {
		minUp = 15.0
	}
	maxPing := config.Tier0MaxPingMs
	if maxPing <= 0 {
		maxPing = 500
	}
	return n.SpeedMbps >= minDown && n.UploadMbps >= minUp && n.PingMs > 0 && n.PingMs <= maxPing
}

func effectiveBidirectionalMbps(n harvester.ProxyNode) float64 {
	if n.SpeedMbps > 0 && n.UploadMbps > 0 {
		if n.UploadMbps < n.SpeedMbps {
			return n.UploadMbps
		}
		return n.SpeedMbps
	}
	if n.SpeedMbps > 0 {
		return n.SpeedMbps
	}
	if n.UploadMbps > 0 {
		return n.UploadMbps
	}
	return 0
}

func needsBidirectionalSpeedProbe(n harvester.ProxyNode) bool {
	return n.SpeedMbps <= 0 || (!isRouterSlowTurtle(n) && n.UploadMbps <= 0)
}

func verifiedSpeedPriorityTier(n harvester.ProxyNode) int {
	if isRouterBidirectionalTier0Node(n) {
		return 0
	}
	if isRouterSlowTurtle(n) {
		return 6
	}
	minDown := config.TargetMinSpeedMbps
	if minDown <= 0 {
		minDown = 15.0
	}
	minUp := config.TargetMinUploadMbps
	if minUp <= 0 {
		minUp = 15.0
	}
	minEmergency := config.EmergencyMinSpeedMbps
	if minEmergency <= 0 {
		minEmergency = 1.5
	}
	eff := effectiveBidirectionalMbps(n)
	switch {
	case n.SpeedMbps >= minDown && n.UploadMbps <= 0:
		return 1
	case n.SpeedMbps >= minDown && n.UploadMbps >= minUp:
		return 2
	case n.SpeedMbps > 0 && eff >= 5.0:
		return 3
	case n.SpeedMbps > 0 && eff >= minEmergency:
		return 4
	default:
		return 5
	}
}

func sortVerifiedBySpeedFirst(nodes []harvester.ProxyNode) []harvester.ProxyNode {
	if len(nodes) <= 1 {
		return nodes
	}
	hasMeasured := false
	for _, n := range nodes {
		if n.SpeedMbps > 0 || n.UploadMbps > 0 {
			hasMeasured = true
			break
		}
	}
	if !hasMeasured {
		return nodes
	}
	out := append([]harvester.ProxyNode(nil), nodes...)
	sort.SliceStable(out, func(i, j int) bool {
		ti := verifiedSpeedPriorityTier(out[i])
		tj := verifiedSpeedPriorityTier(out[j])
		if ti != tj {
			return ti < tj
		}
		ci := manager.IsComfortNode(out[i])
		cj := manager.IsComfortNode(out[j])
		if ci != cj {
			return ci
		}
		ei := effectiveBidirectionalMbps(out[i])
		ej := effectiveBidirectionalMbps(out[j])
		if ei != ej {
			return ei > ej
		}
		return false
	})
	return out
}

func hasFast300Tier0(nodes []harvester.ProxyNode) bool {
	maxPing := config.TargetMaxPingMs
	if maxPing <= 0 {
		maxPing = 300
	}
	for _, n := range nodes {
		if n.IsAlive && n.E2EVerified && isRouterBidirectionalTier0Node(n) && n.PingMs > 0 && n.PingMs <= maxPing {
			return true
		}
	}
	return false
}

// selectDiverseVerifiedPool keeps up to limit verified nodes using country round-robin diversity
// and egress-IP deduplication so 20+ countries stay in the saved pool without single-NAT flooding,
// prioritizing fast SpeedMbps > 0 nodes inside primary slots without dropping scarce countries.
func selectDiverseVerifiedPool(nodes []harvester.ProxyNode, limit int) []harvester.ProxyNode {
	ordered := sortVerifiedBySpeedFirst(nodes)
	diversified := diversifyByEgressIP(ordered, maxNodesPerEgressIP)
	if len(diversified) <= limit || limit <= 0 {
		return diversified
	}
	return prioritizeE2ECandidates(diversified, limit)
}

func excludeVerifiedNodes(candidates, verified []harvester.ProxyNode) []harvester.ProxyNode {
	if len(candidates) == 0 || len(verified) == 0 {
		return candidates
	}
	known := make(map[string]struct{}, len(verified))
	for _, n := range verified {
		known[manager.NodeKey(n)] = struct{}{}
	}
	out := make([]harvester.ProxyNode, 0, len(candidates))
	for _, n := range candidates {
		if _, ok := known[manager.NodeKey(n)]; ok {
			continue
		}
		out = append(out, n)
	}
	return out
}

// sampleSubscriptionCandidates selects up to limit dialable non-blacklisted nodes
// interleaved round-robin across sourceURLs, allocating ~75% to priority countries
// and ~25% to non-blacklisted global fallback countries (strictly Zero-Whitelist).
func sampleSubscriptionCandidates(nodes []harvester.ProxyNode, sourceURLs []string, limit int) []harvester.ProxyNode {
	if len(nodes) == 0 {
		return nil
	}
	if limit <= 0 || limit > len(nodes) {
		limit = len(nodes)
	}

	prioCount := len(effectivePriorityCountries(config.Get()))
	prioBySrc := make(map[string][]harvester.ProxyNode)
	globalBySrc := make(map[string][]harvester.ProxyNode)
	unknownBySrc := make(map[string][]harvester.ProxyNode)
	var extraSrcs []string
	knownSrc := make(map[string]struct{}, len(sourceURLs))
	for _, u := range sourceURLs {
		knownSrc[u] = struct{}{}
	}

	sortEncryptedFirst := func(list []harvester.ProxyNode) {
		sort.SliceStable(list, func(i, j int) bool {
			oi := isOpenProxyProto(list[i].Protocol)
			oj := isOpenProxyProto(list[j].Protocol)
			if oi != oj {
				return !oi
			}
			ci := isLikelyCloudflareEdgeHost(list[i].Host)
			cj := isLikelyCloudflareEdgeHost(list[j].Host)
			if ci != cj {
				return !ci
			}
			return protocolReliabilityRank(list[i]) < protocolReliabilityRank(list[j])
		})
	}

	for _, n := range nodes {
		if strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if n.CountryCode == "" {
			c, name, flag := checker.InferCountry(n.Remark, n.Host, n.RawURL)
			n.CountryCode = c
			n.CountryName = name
			n.Flag = flag
		}
		if config.IsCountryBanned(n.CountryCode) ||
			config.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		src := n.SourceURL
		if _, ok := knownSrc[src]; !ok {
			knownSrc[src] = struct{}{}
			extraSrcs = append(extraSrcs, src)
		}
		rank := config.GetCountryPriorityRank(n.CountryCode)
		if rank >= 0 && rank < prioCount {
			prioBySrc[src] = append(prioBySrc[src], n)
		} else if strings.TrimSpace(n.CountryCode) != "" {
			globalBySrc[src] = append(globalBySrc[src], n)
		} else {
			unknownBySrc[src] = append(unknownBySrc[src], n)
		}
	}

	orderedSrcs := make([]string, 0, len(sourceURLs)+len(extraSrcs))
	orderedSrcs = append(orderedSrcs, sourceURLs...)
	orderedSrcs = append(orderedSrcs, extraSrcs...)

	// Diversify priority nodes inside each source round-robin across DE, NL, FR, SE, US, GB, AT, PL, JP, FI
	// while keeping encrypted tunnel protocols ahead of open-proxy entries within each country.
	for src, grp := range prioBySrc {
		sortEncryptedFirst(grp)
		if len(grp) <= 1 {
			prioBySrc[src] = grp
			continue
		}
		byCC := make(map[string][]harvester.ProxyNode)
		var ccKeys []string
		for _, n := range grp {
			cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
			if _, ok := byCC[cc]; !ok {
				ccKeys = append(ccKeys, cc)
			}
			byCC[cc] = append(byCC[cc], n)
		}
		sort.Slice(ccKeys, func(i, j int) bool {
			return config.GetCountryPriorityRank(ccKeys[i]) < config.GetCountryPriorityRank(ccKeys[j])
		})
		diversified := make([]harvester.ProxyNode, 0, len(grp))
		for depth := 0; len(diversified) < len(grp); depth++ {
			added := false
			for _, cc := range ccKeys {
				if depth < len(byCC[cc]) {
					diversified = append(diversified, byCC[cc][depth])
					added = true
				}
			}
			if !added {
				break
			}
		}
		prioBySrc[src] = diversified
	}
	for src, grp := range globalBySrc {
		sortEncryptedFirst(grp)
		globalBySrc[src] = grp
	}
	for src, grp := range unknownBySrc {
		sortEncryptedFirst(grp)
		unknownBySrc[src] = grp
	}

	maxOpenProxies := (limit * openProxySampleRatioNumerator) / openProxySampleRatioDenom
	if maxOpenProxies < 1 && limit > 0 {
		maxOpenProxies = 1
	}
	openPicked := 0

	interleaveFrom := func(buckets map[string][]harvester.ProxyNode, capCount int, seen map[string]struct{}, allowOpenOverflow bool) []harvester.ProxyNode {
		var picked []harvester.ProxyNode
		for depth := 0; len(picked) < capCount; depth++ {
			added := false
			for _, src := range orderedSrcs {
				grp := buckets[src]
				if depth < len(grp) {
					added = true
					cand := grp[depth]
					k := manager.NodeKey(cand)
					if _, dup := seen[k]; dup {
						continue
					}
					if isOpenProxyProto(cand.Protocol) && !allowOpenOverflow && openPicked >= maxOpenProxies {
						continue
					}
					seen[k] = struct{}{}
					if isOpenProxyProto(cand.Protocol) {
						openPicked++
					}
					picked = append(picked, cand)
					if len(picked) >= capCount {
						break
					}
				}
			}
			if !added {
				break
			}
		}
		return picked
	}

	seen := make(map[string]struct{}, limit)
	prioQuota := limit / 2
	if prioQuota < 1 {
		prioQuota = limit
	}
	out := interleaveFrom(prioBySrc, prioQuota, seen, false)

	globalQuota := limit / 4
	if globalQuota > 0 && len(out) < limit {
		if globalQuota > limit-len(out) {
			globalQuota = limit - len(out)
		}
		out = append(out, interleaveFrom(globalBySrc, globalQuota, seen, false)...)
	}

	unknownQuota := limit / 4
	if limit > 64 {
		unknownQuota = limit / 8
	}
	if unknownQuota > 0 && len(out) < limit {
		if unknownQuota > limit-len(out) {
			unknownQuota = limit - len(out)
		}
		out = append(out, interleaveFrom(unknownBySrc, unknownQuota, seen, false)...)
	}

	for _, b := range []map[string][]harvester.ProxyNode{prioBySrc, globalBySrc, unknownBySrc} {
		if len(out) >= limit {
			break
		}
		out = append(out, interleaveFrom(b, limit-len(out), seen, false)...)
	}
	// If encrypted tunnel nodes didn't fill the full sample budget, top up cleanly with remaining open proxies.
	for _, b := range []map[string][]harvester.ProxyNode{prioBySrc, globalBySrc, unknownBySrc} {
		if len(out) >= limit {
			break
		}
		out = append(out, interleaveFrom(b, limit-len(out), seen, true)...)
	}
	return out
}

func hasAllCountriesInNodes(nodes []harvester.ProxyNode, required []string) bool {
	if len(required) == 0 {
		return true
	}
	present := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
		if cc != "" {
			present[cc] = struct{}{}
		}
	}
	for _, req := range required {
		cc := strings.ToUpper(strings.TrimSpace(req))
		if cc == "" {
			continue
		}
		if _, ok := present[cc]; !ok {
			return false
		}
	}
	return true
}

func parseCustomProxyNodes(rawList []string) []harvester.ProxyNode {
	if len(rawList) == 0 {
		return nil
	}
	out := make([]harvester.ProxyNode, 0, len(rawList))
	for _, raw := range rawList {
		node, err := harvester.ParseProxyLine(raw)
		if err != nil || node == nil {
			continue
		}
		if config.IsCountryBanned(node.CountryCode) || checker.IsBannedNode(node.CountryCode, node.Host, node.Remark) {
			continue
		}
		node.SourceURL = "custom"
		out = append(out, *node)
	}
	return out
}

func isUDPFirstProto(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "hysteria2", "hy2", "tuic", "amneziawg", "awg", "wireguard", "wg":
		return true
	default:
		return false
	}
}

func protocolReliabilityRank(n harvester.ProxyNode) int {
	if strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom") {
		return 0
	}
	p := strings.ToLower(strings.TrimSpace(n.Protocol))
	t := strings.ToLower(strings.TrimSpace(n.Transport))
	switch p {
	case "amneziawg", "awg", "hysteria2", "hy2", "tuic":
		return 1
	case "anytls":
		return 2
	case "vless":
		switch t {
		case "", "tcp", "raw", "xhttp", "splithttp", "grpc", "httpupgrade":
			return 2
		case "ws":
			return 4
		default:
			return 3
		}
	case "vmess", "trojan", "shadowsocks", "ss":
		if (p == "shadowsocks" || p == "ss") && isDialableSS2022Method(n.Method) {
			return 2
		}
		if t == "ws" {
			return 4
		}
		return 3
	case "wireguard", "wg":
		return 3
	case "socks5", "socks":
		return 4
	case "https":
		return 5
	default:
		return 6
	}
}

func isLikelyCloudflareEdgeHost(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// Public V2Ray feeds frequently publish stale Cloudflare CDN worker IP stubs in these ranges.
	if ip4[0] == 104 && ip4[1] >= 16 && ip4[1] <= 31 {
		return true
	}
	if ip4[0] == 172 && ip4[1] >= 64 && ip4[1] <= 67 {
		return true
	}
	if ip4[0] == 162 && ip4[1] == 159 {
		return true
	}
	if ip4[0] == 188 && ip4[1] == 114 && (ip4[2] == 96 || ip4[2] == 97 || ip4[2] == 98 || ip4[2] == 99) {
		return true
	}
	if ip4[0] == 198 && ip4[1] == 41 && ip4[2] >= 128 {
		return true
	}
	return false
}

func mergeUniqueNodes(groups ...[]harvester.ProxyNode) []harvester.ProxyNode {
	seenIdx := make(map[string]int)
	var out []harvester.ProxyNode
	for _, grp := range groups {
		for _, n := range grp {
			id := strings.TrimSpace(n.ID)
			if id == "" {
				id = fmt.Sprintf("%s_%s_%d", strings.ToLower(n.Protocol), strings.ToLower(n.Host), n.Port)
			}
			if idx, ok := seenIdx[id]; ok {
				snapIP := strings.TrimSpace(out[idx].EgressIP)
				candIP := strings.TrimSpace(n.EgressIP)
				if snapIP == "" || candIP == "" || snapIP == candIP {
					if out[idx].SpeedMbps <= 0 && n.SpeedMbps > 0 {
						out[idx].SpeedMbps = n.SpeedMbps
					}
					if out[idx].UploadMbps <= 0 && n.UploadMbps > 0 {
						out[idx].UploadMbps = n.UploadMbps
					}
				}
				continue
			}
			seenIdx[id] = len(out)
			out = append(out, n)
		}
	}
	return out
}

func filterMatchingIDs(pool, subset []harvester.ProxyNode) []harvester.ProxyNode {
	want := make(map[string]struct{}, len(subset))
	for _, n := range subset {
		want[fmt.Sprintf("%s:%d", strings.ToLower(n.Host), n.Port)] = struct{}{}
	}
	var out []harvester.ProxyNode
	for _, n := range pool {
		if _, ok := want[fmt.Sprintf("%s:%d", strings.ToLower(n.Host), n.Port)]; ok {
			n.SourceURL = "custom"
			out = append(out, n)
		}
	}
	return out
}

func filterNodesByPredicate(nodes []harvester.ProxyNode, keep func(harvester.ProxyNode) bool) []harvester.ProxyNode {
	if len(nodes) == 0 {
		return nil
	}
	out := make([]harvester.ProxyNode, 0, len(nodes))
	for _, n := range nodes {
		if !n.IsAlive || !keep(n) {
			continue
		}
		if config.IsCountryBanned(n.CountryCode) ||
			config.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		if checker.Tombstones.IsTombstoned(n.Host) || checker.Tombstones.IsTombstoned(manager.NodeKey(n)) {
			continue
		}
		out = append(out, n)
	}
	return out
}

func filterE2EVerifiedNodes(nodes []harvester.ProxyNode) []harvester.ProxyNode {
	return filterNodesByPredicate(nodes, func(n harvester.ProxyNode) bool {
		return n.E2EVerified
	})
}

func filterBrowserOnlyNodes(nodes []harvester.ProxyNode) []harvester.ProxyNode {
	return filterNodesByPredicate(nodes, func(n harvester.ProxyNode) bool {
		return n.BrowserVerified && !n.E2EVerified
	})
}

func filterBrowserOrE2ENodes(nodes []harvester.ProxyNode) []harvester.ProxyNode {
	return filterNodesByPredicate(nodes, func(n harvester.ProxyNode) bool {
		return n.E2EVerified || n.BrowserVerified || strings.EqualFold(strings.TrimSpace(n.SourceURL), "custom")
	})
}

func prioritizeE2ECandidates(nodes []harvester.ProxyNode, limit int) []harvester.ProxyNode {
	if len(nodes) == 0 {
		return nil
	}
	if limit <= 0 || limit > len(nodes) {
		limit = len(nodes)
	}

	byCountry := make(map[string][]harvester.ProxyNode)
	for _, n := range nodes {
		if strings.TrimSpace(n.Host) == "" || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if n.CountryCode == "" {
			c, name, flag := checker.InferCountry(n.Remark, n.Host, n.RawURL)
			n.CountryCode = c
			n.CountryName = name
			n.Flag = flag
		}
		if config.IsCountryBanned(n.CountryCode) ||
			config.IsCountryBanned(n.EntryCountry) ||
			checker.IsNodeWithEntryBanned(n.CountryCode, n.EntryCountry, n.Host, n.Remark) {
			continue
		}
		byCountry[n.CountryCode] = append(byCountry[n.CountryCode], n)
	}
	if len(byCountry) == 0 {
		return nil
	}

	type bucket struct {
		cc    string
		rank  int
		nodes []harvester.ProxyNode
	}
	buckets := make([]bucket, 0, len(byCountry))
	for cc, grp := range byCountry {
		sort.SliceStable(grp, func(i, j int) bool {
			if grp[i].E2EVerified != grp[j].E2EVerified {
				return grp[i].E2EVerified
			}
			si := verifiedSpeedPriorityTier(grp[i])
			sj := verifiedSpeedPriorityTier(grp[j])
			if si != sj {
				return si < sj
			}
			ei := effectiveBidirectionalMbps(grp[i])
			ej := effectiveBidirectionalMbps(grp[j])
			if si < 5 && ei != ej {
				return ei > ej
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
		buckets = append(buckets, bucket{
			cc:    cc,
			rank:  config.GetCountryPriorityRank(cc),
			nodes: grp,
		})
	}

	sort.SliceStable(buckets, func(i, j int) bool {
		if buckets[i].nodes[0].E2EVerified != buckets[j].nodes[0].E2EVerified {
			return buckets[i].nodes[0].E2EVerified
		}
		ti := isRouterBidirectionalTier0Node(buckets[i].nodes[0])
		tj := isRouterBidirectionalTier0Node(buckets[j].nodes[0])
		if ti != tj {
			return ti
		}
		if buckets[i].rank != buckets[j].rank {
			return buckets[i].rank < buckets[j].rank
		}
		pi, pj := buckets[i].nodes[0].PingMs, buckets[j].nodes[0].PingMs
		if pi != pj {
			if pi <= 0 {
				return false
			}
			if pj <= 0 {
				return true
			}
			return pi < pj
		}
		return buckets[i].cc < buckets[j].cc
	})

	out := make([]harvester.ProxyNode, 0, limit)
	var quicOverflow []harvester.ProxyNode
	quicHostCounts := make(map[string]int, limit)
	for depth := 0; len(out) < limit; depth++ {
		added := false
		for _, b := range buckets {
			if depth < len(b.nodes) {
				cand := b.nodes[depth]
				if isUDPFirstProto(cand.Protocol) {
					hk := strings.ToLower(strings.TrimSpace(cand.Host))
					if hk != "" && quicHostCounts[hk] >= 2 {
						quicOverflow = append(quicOverflow, cand)
						added = true
						continue
					}
					if hk != "" {
						quicHostCounts[hk]++
					}
				}
				out = append(out, cand)
				added = true
				if len(out) >= limit {
					break
				}
			}
		}
		if !added {
			break
		}
	}
	for i := 0; i < len(quicOverflow) && len(out) < limit; i++ {
		out = append(out, quicOverflow[i])
	}
	return out
}
