package manager

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"ewwonet/internal/checker"
	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/kb"
	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/amneziawg"
	"ewwonet/internal/protocols/anytls"
	"ewwonet/internal/protocols/hysteria2"
	"ewwonet/internal/protocols/shadowsocks"
	"ewwonet/internal/protocols/socks5"
	"ewwonet/internal/protocols/trojan"
	"ewwonet/internal/protocols/tuic"
	"ewwonet/internal/protocols/vless"
	"ewwonet/internal/protocols/vmess"
)

// DialNodePacket opens a UDP PacketConn to targetAddr through the specified proxy node after
// enforcing endpoint validation, country blacklist, tombstone, and protocol UDP support policies.
func (m *ProtocolManager) DialNodePacket(ctx context.Context, node harvester.ProxyNode, targetAddr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(node.Host) == "" || node.Port <= 0 || node.Port > 65535 {
		return nil, fmt.Errorf("manager: invalid node endpoint %s:%d", node.Host, node.Port)
	}

	norm := normalizeNode(node)
	m.hydrateNodeCapabilities(&norm)
	cfg := config.Get()
	if isNodePolicyBanned(norm, cfg) {
		return nil, fmt.Errorf("manager: node %s (%s) rejected by country blacklist or broken-host policy", norm.Host, norm.CountryCode)
	}

	id := nodeID(norm)
	if checker.Tombstones.IsTombstoned(norm.Host) || checker.Tombstones.IsTombstoned(id) {
		return nil, fmt.Errorf("manager: node %s is tombstoned", norm.Host)
	}

	ep := m.ToEndpoint(norm)
	if ep.Protocol == "http" || ep.Protocol == "https" {
		return nil, protocols.ErrUDPNotSupported
	}

	dialer := m.GetBaseDialer()
	listenPacket := m.GetPacketListener()

	var (
		pktConn net.PacketConn
		err     error
	)

	switch ep.Protocol {
	case "vless":
		pktConn, err = vless.DialPacketWithDialer(ctx, dialer, ep, targetAddr)
	case "vmess":
		pktConn, err = vmess.DialPacketWithDialer(ctx, dialer, ep, targetAddr)
	case "trojan":
		pktConn, err = trojan.DialPacketWithDialer(ctx, dialer, ep, targetAddr)
	case "shadowsocks", "ss":
		pktConn, err = shadowsocks.DialPacketWithDialerAndListener(ctx, dialer, listenPacket, ep, targetAddr)
	case "socks5", "socks":
		pktConn, err = socks5.DialPacketWithDialer(ctx, dialer, listenPacket, ep, targetAddr)
	case "hysteria2", "hy2":
		pktConn, err = hysteria2.DialPacketWithDialerAndListener(ctx, dialer, listenPacket, ep, targetAddr)
	case "tuic":
		pktConn, err = tuic.DialPacketWithDialerAndListener(ctx, dialer, listenPacket, ep, targetAddr)
	case "anytls":
		pktConn, err = anytls.DialPacketWithDialer(ctx, dialer, ep, targetAddr)
	case "amneziawg", "awg", "wireguard", "wg":
		tHost, tPort, dTimeout, pErr := parseTargetHostPortAndTimeout(ctx, targetAddr, defaultDialAttemptTimeout)
		if pErr != nil {
			return nil, pErr
		}
		type awgPktRes struct {
			pc  net.PacketConn
			err error
		}
		awgCh := make(chan awgPktRes, 1)
		go func() {
			pc, dErr := amneziawg.DialPacketConfig(buildAwgNodeConfig(ep), tHost, tPort, dTimeout)
			awgCh <- awgPktRes{pc: pc, err: dErr}
		}()
		select {
		case r := <-awgCh:
			pktConn, err = r.pc, r.err
		case <-ctx.Done():
			go func() {
				if r := <-awgCh; r.pc != nil {
					_ = r.pc.Close()
				}
			}()
			return nil, ctx.Err()
		}
	default:
		return nil, fmt.Errorf("manager: unsupported protocol %q", ep.Protocol)
	}

	if err != nil {
		return nil, err
	}
	m.recordSuccessNode(id, norm)
	return pktConn, nil
}

// SetNodeUDPSupported updates the cached UDPSupported flag for node id across activeNode, Antigravity pool, and pool.
func (m *ProtocolManager) SetNodeUDPSupported(id string, supported bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.activeNode != nil && (nodeID(*m.activeNode) == id || nodeID(normalizeNode(*m.activeNode)) == id) {
		v := supported
		m.activeNode.UDPSupported = &v
	}
	if m.antigravityActive != nil && (nodeID(*m.antigravityActive) == id || nodeID(normalizeNode(*m.antigravityActive)) == id) {
		v := supported
		m.antigravityActive.UDPSupported = &v
	}
	for _, sp := range m.antigravitySpares {
		if sp != nil && (nodeID(*sp) == id || nodeID(normalizeNode(*sp)) == id) {
			v := supported
			sp.UDPSupported = &v
		}
	}
	for i := range m.nodes {
		if nodeID(m.nodes[i]) == id || nodeID(normalizeNode(m.nodes[i])) == id {
			v := supported
			m.nodes[i].UDPSupported = &v
		}
	}
}

// VerifiedUDPCount returns the count of alive, non-blacklisted nodes verified to support UDP.
func (m *ProtocolManager) VerifiedUDPCount() int {
	cfg := config.Get()
	m.mu.RLock()
	defer m.mu.RUnlock()

	count := 0
	for _, raw := range m.nodes {
		n := normalizeNode(raw)
		if !n.IsAlive {
			continue
		}
		if isNodePolicyBanned(n, cfg) {
			continue
		}
		if n.UDPSupported != nil && *n.UDPSupported {
			count++
		}
	}
	return count
}

// HasEligibleOverseasUDP reports whether activeNode or nodes contains at least one
// alive, non-banned, non-cooldown, non-tombstoned, non-HTTP/HTTPS node with verified UDP support.
func (m *ProtocolManager) HasEligibleOverseasUDP() bool {
	if m == nil {
		return false
	}
	cfg := config.Get()
	now := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()

	isEligibleUDP := func(raw harvester.ProxyNode) bool {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok {
			return false
		}
		if isHTTPProxyProtocol(n.Protocol) {
			return false
		}
		return n.UDPSupported != nil && *n.UDPSupported
	}

	if m.activeNode != nil && isEligibleUDP(*m.activeNode) {
		return true
	}
	for _, raw := range m.nodes {
		if isEligibleUDP(raw) {
			return true
		}
	}
	return false
}

func udpProbePriority(proto string) (tier int, subRank int) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "hysteria2", "hy2", "tuic":
		return 0, 0
	case "amneziawg", "awg", "wireguard", "wg":
		return 0, 1
	case "socks5", "socks":
		return 0, 2
	case "anytls", "vless", "trojan", "shadowsocks", "ss", "vmess":
		return 1, 0
	default:
		return 2, 0
	}
}

// ProbePoolUDP probes up to maxNodes UDP-capable candidates with real DNS 1.1.1.1:53 queries,
// prioritizing hysteria2/hy2/socks5 first and then fastest vless/trojan/shadowsocks/vmess.
// HTTP/HTTPS nodes are explicitly marked false without dialing. Updates candidates and pool state.
func (m *ProtocolManager) ProbePoolUDP(ctx context.Context, candidates []harvester.ProxyNode, maxNodes, concurrency int) int {
	if len(candidates) == 0 {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if maxNodes <= 0 || maxNodes > len(candidates) {
		maxNodes = len(candidates)
	}
	if concurrency <= 0 {
		concurrency = 8
	}

	cfg := config.Get()
	type probeJob struct {
		origIdx int
		node    harvester.ProxyNode
		tier    int
		subRank int
	}
	var jobs []probeJob

	for i := range candidates {
		norm := normalizeNode(candidates[i])
		id := nodeID(norm)
		if norm.Protocol == "http" || norm.Protocol == "https" {
			v := false
			candidates[i].UDPSupported = &v
			m.SetNodeUDPSupported(id, false)
			continue
		}
		if !norm.IsAlive || strings.TrimSpace(norm.Host) == "" || norm.Port <= 0 || norm.Port > 65535 {
			continue
		}
		if isNodePolicyBanned(norm, cfg) {
			continue
		}
		if checker.Tombstones.IsTombstoned(norm.Host) || checker.Tombstones.IsTombstoned(id) {
			continue
		}
		if candidates[i].UDPSupported != nil {
			m.SetNodeUDPSupported(id, *candidates[i].UDPSupported)
			continue
		}
		tier, subRank := udpProbePriority(norm.Protocol)
		jobs = append(jobs, probeJob{
			origIdx: i,
			node:    norm,
			tier:    tier,
			subRank: subRank,
		})
	}

	if len(jobs) > 0 && ctx.Err() == nil {
		sort.SliceStable(jobs, func(i, j int) bool {
			if jobs[i].tier != jobs[j].tier {
				return jobs[i].tier < jobs[j].tier
			}
			if jobs[i].subRank != jobs[j].subRank {
				return jobs[i].subRank < jobs[j].subRank
			}
			if jobs[i].node.E2EVerified != jobs[j].node.E2EVerified {
				return jobs[i].node.E2EVerified
			}
			return compareNodesByLatency(jobs[i].node, jobs[j].node)
		})
		if len(jobs) > maxNodes {
			jobs = jobs[:maxNodes]
		}
		if concurrency > len(jobs) {
			concurrency = len(jobs)
		}

		var (
			resMu   sync.Mutex
			wg      sync.WaitGroup
			results = make([]bool, len(jobs))
			probed  = make([]bool, len(jobs))
		)
		sem := make(chan struct{}, concurrency)
		for idx, job := range jobs {
			wg.Add(1)
			go func(jIdx int, n harvester.ProxyNode) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				if ctx.Err() != nil {
					return
				}
				cp := n
				err := m.probeNodeUDP(ctx, &cp, false)
				if err != nil && ctx.Err() != nil && !errors.Is(err, protocols.ErrUDPNotSupported) {
					return
				}
				resMu.Lock()
				probed[jIdx] = true
				results[jIdx] = (err == nil && cp.UDPSupported != nil && *cp.UDPSupported)
				resMu.Unlock()
			}(idx, job.node)
		}
		waitGroupWithContext(ctx, &wg, 2*time.Second)

		resMu.Lock()
		probedSnap := append([]bool(nil), probed...)
		resultsSnap := append([]bool(nil), results...)
		resMu.Unlock()

		for jIdx, job := range jobs {
			if !probedSnap[jIdx] {
				continue
			}
			ok := resultsSnap[jIdx]
			v := ok
			candidates[job.origIdx].UDPSupported = &v
			m.SetNodeUDPSupported(nodeID(job.node), ok)
		}
	}

	verifiedCount := 0
	for i := range candidates {
		if candidates[i].UDPSupported != nil && *candidates[i].UDPSupported {
			verifiedCount++
		}
	}
	return verifiedCount
}

// ProbeNodeUDP performs a real DNS A query for one.one.one.one to 1.1.1.1:53 over node's
// UDP relay and updates node.UDPSupported and the manager's pool state accordingly.
func (m *ProtocolManager) ProbeNodeUDP(ctx context.Context, node *harvester.ProxyNode) error {
	return m.probeNodeUDP(ctx, node, true)
}

func (m *ProtocolManager) probeNodeUDP(ctx context.Context, node *harvester.ProxyNode, updateMgr bool) error {
	if node == nil {
		return errors.New("manager: nil proxy node for UDP probe")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := withAttemptTimeout(ctx, defaultUDPProbeTimeout)
	defer cancel()

	norm := normalizeNode(*node)
	id := nodeID(norm)

	markResult := func(ok bool) {
		v := ok
		node.UDPSupported = &v
		if updateMgr {
			m.SetNodeUDPSupported(id, ok)
		}
	}

	pc, err := m.DialNodePacket(probeCtx, norm, "1.1.1.1:53")
	if err != nil {
		markResult(false)
		return err
	}
	defer pc.Close()

	if dl, ok := probeCtx.Deadline(); ok {
		_ = pc.SetDeadline(dl)
	}

	var idBuf [2]byte
	if _, rErr := rand.Read(idBuf[:]); rErr != nil {
		idBuf = [2]byte{0x4E, 0x57}
	}
	txid := binary.BigEndian.Uint16(idBuf[:])
	query := dns.BuildDNSQuery(txid, "one.one.one.one", dns.TypeA)

	if _, err := pc.WriteTo(query, protocols.TargetAddr("1.1.1.1:53")); err != nil {
		markResult(false)
		return fmt.Errorf("manager: UDP probe write failed: %w", err)
	}

	buf := make([]byte, 2048)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			markResult(false)
			return fmt.Errorf("manager: UDP probe read failed: %w", err)
		}
		if n < 12 {
			continue
		}
		if binary.BigEndian.Uint16(buf[:2]) != txid {
			continue
		}
		if buf[2]&0x80 == 0 {
			continue
		}
		markResult(true)
		return nil
	}
}

// DialOverseasUDP dials a UDP PacketConn to targetAddr via eligible overseas proxy nodes,
// prioritizing verified UDP nodes, active node match, country priority, and lowest ping.
type udpVerifyOnFirstRoundtripConn struct {
	net.PacketConn
	mgr       *ProtocolManager
	nodeID    string
	wroteOnce atomic.Bool
	verified  atomic.Bool
}

func (u *udpVerifyOnFirstRoundtripConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := u.PacketConn.WriteTo(p, addr)
	if err == nil && n > 0 {
		u.wroteOnce.Store(true)
	}
	return n, err
}

func (u *udpVerifyOnFirstRoundtripConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := u.PacketConn.ReadFrom(p)
	if err == nil && n > 0 && u.wroteOnce.Load() && u.verified.CompareAndSwap(false, true) {
		u.mgr.SetNodeUDPSupported(u.nodeID, true)
	}
	return n, addr, err
}

func (m *ProtocolManager) DialOverseasUDP(ctx context.Context, targetAddr string) (net.PacketConn, *harvester.ProxyNode, error) {
	return m.DialOverseasUDPForTarget(ctx, targetAddr, "", false)
}

// DialOverseasUDPForTarget dials a UDP PacketConn to targetAddr via eligible overseas proxy nodes.
// When antigravityOnly is true (or domainHint matches an Antigravity domain), strictly enforces
// isAntigravityCountryAllowed and skips unapproved countries. Skips UDPSupported==false in O(1),
// prefers verified UDP nodes first, and caps speculative unverified :443 QUIC dials to 2 @ 1500ms.
func (m *ProtocolManager) DialOverseasUDPForTarget(ctx context.Context, targetAddr, domainHint string, antigravityOnly bool) (net.PacketConn, *harvester.ProxyNode, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	agOnly := antigravityOnly || isAntigravityDomain(domainHint)
	cfg := config.Get()
	sel := strings.ToUpper(strings.TrimSpace(cfg.SelectedCountry))
	if sel == "UK" {
		sel = "GB"
	}
	if sel == "" || sel == "AUTO" || cfg.IsCountryBanned(sel) || (agOnly && !isAntigravityCountryAllowed(sel)) {
		sel = "AUTO"
	}

	var stickyID string
	var excluded map[string]bool
	if strings.TrimSpace(domainHint) != "" {
		stickyID, excluded = kb.GetPreferredNodeForDomain(domainHint)
	}
	if agOnly && sel == "AUTO" && len(excluded) == 0 && m.hasAntigravityPool() {
		if pktConn, poolNode, poolErr := m.DialAntigravityPoolPacket(ctx, targetAddr); poolErr == nil && pktConn != nil {
			return pktConn, poolNode, nil
		}
	}

	now := time.Now()
	m.mu.Lock()
	activeID := ""
	if m.activeNode != nil {
		if !agOnly || (isAntigravityCountryAllowed(m.activeNode.CountryCode) && !(m.activeNode.BrowserVerified && !m.activeNode.E2EVerified)) {
			activeID = nodeID(*m.activeNode)
		}
	}

	seen := make(map[string]struct{}, len(m.nodes)+1)
	candidates := make([]harvester.ProxyNode, 0, len(m.nodes)+1)
	addCandidate := func(raw harvester.ProxyNode) {
		n, ok := m.isEligibleGenericNodeLocked(raw, cfg, now)
		if !ok {
			return
		}
		if n.Protocol == "http" || n.Protocol == "https" {
			return
		}
		if n.UDPSupported != nil && !*n.UDPSupported {
			return
		}
		if agOnly {
			if (n.BrowserVerified && !n.E2EVerified) || !isAntigravityCountryAllowed(n.CountryCode) || isAIGeoBlockedNode(n) {
				return
			}
			if !n.E2EVerified && n.UDPSupported == nil && !m.isCustomNodeLocked(n, cfg) {
				return
			}
		}
		id := nodeID(n)
		if excluded[id] {
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		candidates = append(candidates, n)
	}

	for _, raw := range m.nodes {
		addCandidate(raw)
	}
	if m.activeNode != nil {
		addCandidate(*m.activeNode)
	}
	m.mu.Unlock()

	if len(candidates) == 0 {
		if agOnly {
			return nil, nil, fmt.Errorf("%w: no Antigravity-allowed overseas UDP proxy nodes available", ErrServiceCountryRestricted)
		}
		return nil, nil, errors.New("manager: no eligible overseas UDP proxy nodes available")
	}

	if agOnly {
		hasEnc := false
		for _, c := range candidates {
			if isEncryptedProxyProtocol(c.Protocol) {
				hasEnc = true
				break
			}
		}
		if hasEnc {
			encOnly := make([]harvester.ProxyNode, 0, len(candidates))
			for _, c := range candidates {
				if isEncryptedProxyProtocol(c.Protocol) {
					encOnly = append(encOnly, c)
				}
			}
			candidates = encOnly
		}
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

	if agOnly {
		candidates = filterNonCDNWhenAvailable(candidates)
	}

	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		udpA := a.UDPSupported != nil && *a.UDPSupported
		udpB := b.UDPSupported != nil && *b.UDPSupported
		if udpA != udpB {
			return udpA
		}
		if agOnly {
			if flA, flB := isFlaggedCleanNode(a), isFlaggedCleanNode(b); flA != flB {
				return !flA
			}
			if cdnA, cdnB := checker.IsAICDNFrontedOrWorkerNode(a), checker.IsAICDNFrontedOrWorkerNode(b); cdnA != cdnB {
				return !cdnA
			}
			if ta, tb := antigravityCountryTierWithConfig(a.CountryCode, cfg), antigravityCountryTierWithConfig(b.CountryCode, cfg); ta != tb {
				return ta < tb
			}
			if aiA, aiB := isAICleanNode(a), isAICleanNode(b); aiA != aiB {
				return aiA
			}
			if a.AIVerified != b.AIVerified {
				return a.AIVerified
			}
			if cfA, cfB := cfCleanTier(a), cfCleanTier(b); cfA != cfB {
				return cfA < cfB
			}
		}
		if va, vb := nodeVerificationTier(a), nodeVerificationTier(b); va != vb {
			return va < vb
		}
		if stickyID != "" {
			stA := nodeID(a) == stickyID
			stB := nodeID(b) == stickyID
			if stA != stB {
				return stA
			}
		}
		actA := activeID != "" && nodeID(a) == activeID
		actB := activeID != "" && nodeID(b) == activeID
		if actA != actB {
			return actA
		}

		ri := cfg.GetCountryPriorityRank(a.CountryCode)
		rj := cfg.GetCountryPriorityRank(b.CountryCode)
		if ri != rj {
			return ri < rj
		}

		return compareNodesByLatency(a, b)
	})

	_, targetPort, _ := net.SplitHostPort(strings.TrimSpace(targetAddr))
	isQUIC443 := targetPort == "443"
	const speculativeQUIC443Timeout = 1500 * time.Millisecond
	const maxSpeculativeQUIC443Attempts = 2

	var lastErr error
	maxAttempts := maxDialOverseasRotations + 1
	if len(candidates) < maxAttempts {
		maxAttempts = len(candidates)
	}

	speculative443Count := 0
	for i := 0; i < maxAttempts; i++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, nil, fmt.Errorf("%w (last UDP dial error: %v)", err, lastErr)
			}
			return nil, nil, err
		}

		candidate := candidates[i]
		id := nodeID(candidate)
		if m.isNodeInCooldown(candidate, time.Now()) {
			continue
		}
		isVerifiedUDP := candidate.UDPSupported != nil && *candidate.UDPSupported
		attemptTimeout := attemptTimeoutForNode(candidate)
		if isQUIC443 && !isVerifiedUDP {
			if speculative443Count >= maxSpeculativeQUIC443Attempts {
				break
			}
			speculative443Count++
			attemptTimeout = speculativeQUIC443Timeout
		}

		attemptCtx, cancel := withAttemptTimeout(ctx, attemptTimeout)
		pktConn, err := m.DialNodePacket(attemptCtx, candidate, targetAddr)
		cancel()

		if err == nil {
			cp := candidate
			if isVerifiedUDP {
				return pktConn, &cp, nil
			}
			wrapped := &udpVerifyOnFirstRoundtripConn{
				PacketConn: pktConn,
				mgr:        m,
				nodeID:     id,
			}
			return wrapped, &cp, nil
		}

		lastErr = err
		if errors.Is(err, protocols.ErrUDPNotSupported) {
			m.SetNodeUDPSupported(id, false)
		} else {
			nowFail := time.Now()
			m.mu.Lock()
			_, clearedActive := m.recordCooldownFailureLocked(id, endpointCooldownKey(candidate), nowFail)
			m.mu.Unlock()
			if clearedActive {
				m.ResetEgressCache()
				m.SelectBestNode(config.Get().SelectedCountry)
			}
		}
		diag.Log("PROTO", "dial overseas UDP attempt %d via %s failed: %v", i+1, id, err)
	}

	if lastErr == nil {
		lastErr = errors.New("manager: no candidate overseas UDP proxy nodes succeeded")
	}
	return nil, nil, lastErr
}
