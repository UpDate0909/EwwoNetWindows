package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"
)

// PacketListenFunc opens a UDP PacketConn (typically bound to the physical NIC on Windows
// so LAN multicast/unicast queries never loop into the TUN interface).
type PacketListenFunc func(ctx context.Context, network string) (net.PacketConn, error)

// LocalUpstreamFunc returns physical router DNS server addresses (host:port), the local
// physical IPv4 address, and the physical IPv4 subnet broadcast address.
type LocalUpstreamFunc func() (dnsServers []string, localIP net.IP, broadcastIP net.IP)

type lanCacheEntry struct {
	response  []byte
	expiresAt time.Time
}

type lanResolveTargets struct {
	llmnrAddr string
	mdnsAddr  string
	nbnsPort  int
}

func defaultLANResolveTargets() lanResolveTargets {
	return lanResolveTargets{
		llmnrAddr: "224.0.0.252:5355",
		mdnsAddr:  "224.0.0.251:5353",
		nbnsPort:  137,
	}
}

const (
	lanPositiveCacheTTL = 10 * time.Second
	lanResolveTimeout   = 1200 * time.Millisecond
	maxLANCacheEntries  = 512
)

func isLocalLANHostname(name string) bool {
	h := cleanHost(name)
	if h == "" {
		return false
	}
	if net.ParseIP(h) != nil {
		return false
	}
	return IsLocalOrLAN(h) || strings.HasSuffix(h, ".localdomain")
}

// SetLocalLANResolver configures local network DNS, LLMNR, mDNS, and NetBIOS fallback
// for single-label hosts and local DNS suffixes (such as "\\DVA" or "*.local").
func (c *DoHClient) SetLocalLANResolver(listen PacketListenFunc, upstreams LocalUpstreamFunc) {
	c.mu.Lock()
	c.lanListen = listen
	c.lanUpstreams = upstreams
	if c.lanCache == nil {
		c.lanCache = make(map[cacheKey]lanCacheEntry)
	}
	c.mu.Unlock()
}

func (c *DoHClient) setLANResolveTargetsForTest(targets lanResolveTargets) {
	c.mu.Lock()
	c.lanTargets = targets
	c.mu.Unlock()
}

func (c *DoHClient) getLANConfig() (PacketListenFunc, LocalUpstreamFunc, lanResolveTargets) {
	c.mu.RLock()
	listen := c.lanListen
	upstreams := c.lanUpstreams
	targets := c.lanTargets
	c.mu.RUnlock()
	if targets.llmnrAddr == "" && targets.mdnsAddr == "" && targets.nbnsPort == 0 {
		targets = defaultLANResolveTargets()
	}
	return listen, upstreams, targets
}

func (c *DoHClient) getCachedLAN(q DNSQuestion) ([]byte, bool) {
	key := cacheKey{name: q.Name, qtype: q.QType, qclass: q.QClass}
	now := time.Now()
	c.mu.RLock()
	entry, ok := c.lanCache[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if now.After(entry.expiresAt) {
		c.mu.Lock()
		if e2, exists := c.lanCache[key]; exists && now.After(e2.expiresAt) {
			delete(c.lanCache, key)
		}
		c.mu.Unlock()
		return nil, false
	}
	return RewriteQueryID(entry.response, q.ID), true
}

func (c *DoHClient) putCachedLAN(q DNSQuestion, resp []byte) {
	if q.QType != TypeA {
		return
	}
	if ExtractRCode(resp) != RCodeNoError {
		return
	}
	ips, minTTL := ExtractAnswerIPs(resp)
	if len(ips) == 0 {
		return
	}
	ttl := lanPositiveCacheTTL
	if minTTL > 0 {
		clamped := time.Duration(clampLANTTL(minTTL)) * time.Second
		if clamped < ttl {
			ttl = clamped
		}
	} else {
		ttl = 5 * time.Second
	}

	cp := make([]byte, len(resp))
	copy(cp, resp)
	now := time.Now()
	c.mu.Lock()
	if c.lanCache == nil {
		c.lanCache = make(map[cacheKey]lanCacheEntry)
	}
	if len(c.lanCache) >= maxLANCacheEntries {
		for k, e := range c.lanCache {
			if now.After(e.expiresAt) {
				delete(c.lanCache, k)
			}
		}
		if len(c.lanCache) >= maxLANCacheEntries {
			for k := range c.lanCache {
				delete(c.lanCache, k)
				if len(c.lanCache) < maxLANCacheEntries {
					break
				}
			}
		}
	}
	c.lanCache[cacheKey{name: q.Name, qtype: q.QType, qclass: q.QClass}] = lanCacheEntry{
		response:  cp,
		expiresAt: now.Add(ttl),
	}
	c.mu.Unlock()
}

func (c *DoHClient) exchangeLAN(ctx context.Context, wireQuery []byte, q DNSQuestion) ([]byte, error) {
	h := cleanHost(q.Name)

	// Fast-path localhost so it never leaves the machine.
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		if q.QType == TypeA {
			return BuildDNSResponseA(wireQuery, net.IPv4(127, 0, 0, 1), 60)
		}
		return BuildEmptyDNSResponse(wireQuery)
	}

	// Suppress AAAA lookups for LAN/single-label names to avoid stalling on IPv6 SMB probes.
	if q.QType == TypeAAAA {
		return BuildEmptyDNSResponse(wireQuery)
	}

	// Only resolve A, PTR (.arpa / .local), and SRV queries on LAN; never leak LAN queries to public DoH.
	if q.QType != TypeA && q.QType != TypePTR && q.QType != TypeSRV {
		return BuildEmptyDNSResponse(wireQuery)
	}

	if cached, ok := c.getCachedLAN(q); ok {
		return cached, nil
	}

	listen, upstreams, targets := c.getLANConfig()
	resp, err := resolveLANPacket(ctx, wireQuery, q, h, listen, upstreams, targets)
	if err == nil && len(resp) >= 12 {
		c.putCachedLAN(q, resp)
		return resp, nil
	}

	// Return NXDOMAIN for unfound LAN hosts and never negative-cache so hosts booting later resolve immediately.
	return BuildNXDomainDNSResponse(wireQuery)
}

func filterPhysicalDNSServers(servers []string) []string {
	if len(servers) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(servers))
	out := make([]string, 0, len(servers))
	for _, raw := range servers {
		addr := normalizeDNSAddr(raw)
		if addr == "" {
			continue
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil {
			continue
		}
		ip4 := ip.To4()
		if ip.IsLoopback() || ip.IsUnspecified() || (ip4 != nil && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)) {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}

func (c *DoHClient) exchangePhysicalDirect(ctx context.Context, wireQuery []byte, q DNSQuestion) ([]byte, bool) {
	listen, upstreams, _ := c.getLANConfig()
	if upstreams == nil {
		return nil, false
	}
	dnsServers, _, _ := upstreams()
	addrs := filterPhysicalDNSServers(dnsServers)
	if len(addrs) == 0 {
		return nil, false
	}

	physCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	resCh := make(chan []byte, len(addrs))
	doneCh := make(chan struct{}, len(addrs))
	for _, addr := range addrs {
		srvAddr := addr
		go func() {
			defer func() { doneCh <- struct{}{} }()
			if resp, ok := queryPhysicalUnicastDNS(physCtx, srvAddr, wireQuery, q, listen); ok && len(resp) >= 12 {
				select {
				case resCh <- resp:
				default:
				}
			}
		}()
	}

	finished := 0
	for finished < len(addrs) {
		select {
		case resp := <-resCh:
			cancel()
			return resp, true
		case <-doneCh:
			finished++
		case <-physCtx.Done():
			return nil, false
		}
	}
	return nil, false
}

func extractShortLANHost(cleanName string) (string, bool) {
	for _, suffix := range []string{".lan", ".home", ".internal", ".localdomain", ".corp"} {
		if strings.HasSuffix(cleanName, suffix) {
			short := strings.TrimSuffix(cleanName, suffix)
			if short != "" && !strings.Contains(short, ".") {
				return short, true
			}
			return "", false
		}
	}
	return "", false
}

func resolveLANPacket(
	ctx context.Context,
	wireQuery []byte,
	q DNSQuestion,
	cleanName string,
	listen PacketListenFunc,
	upstreams LocalUpstreamFunc,
	targets lanResolveTargets,
) ([]byte, error) {
	if cleanName == "" {
		return nil, errors.New("empty LAN name")
	}

	lanCtx, cancel := context.WithTimeout(ctx, lanResolveTimeout)
	defer cancel()

	var (
		dnsServers []string
		localIP    net.IP
		bcastIP    net.IP
	)
	if upstreams != nil {
		dnsServers, localIP, bcastIP = upstreams()
	}

	type probeTask func(pCtx context.Context) ([]byte, bool)
	var probes []probeTask

	for _, srv := range dnsServers {
		addr := normalizeDNSAddr(srv)
		if addr == "" {
			continue
		}
		probes = append(probes, func(pCtx context.Context) ([]byte, bool) {
			return queryPhysicalUnicastDNS(pCtx, addr, wireQuery, q, listen)
		})
	}

	isSingleLabel := !strings.Contains(cleanName, ".")
	shortLANHost, isTwoLabelLAN := extractShortLANHost(cleanName)

	if q.QType == TypeA && (isSingleLabel || isTwoLabelLAN) {
		targetShort := cleanName
		if isTwoLabelLAN {
			targetShort = shortLANHost
		}
		if targets.llmnrAddr != "" {
			llmnrAddr := targets.llmnrAddr
			probes = append(probes, func(pCtx context.Context) ([]byte, bool) {
				return queryLLMNR(pCtx, llmnrAddr, targetShort, wireQuery, listen)
			})
		}
		if targets.mdnsAddr != "" {
			mdnsAddr := targets.mdnsAddr
			mdnsName := targetShort + ".local"
			probes = append(probes, func(pCtx context.Context) ([]byte, bool) {
				return queryMDNS(pCtx, mdnsAddr, mdnsName, wireQuery, q, localIP, listen)
			})
		}
		if targets.nbnsPort > 0 && len(targetShort) <= 15 {
			nbnsAddrs := buildNBNSBroadcastAddrs(bcastIP, targets.nbnsPort)
			if len(nbnsAddrs) > 0 {
				probes = append(probes, func(pCtx context.Context) ([]byte, bool) {
					return queryNBNS(pCtx, nbnsAddrs, targetShort, wireQuery, listen)
				})
			}
		}
	} else if strings.HasSuffix(cleanName, ".local") && (q.QType == TypeA || q.QType == TypePTR || q.QType == TypeSRV) {
		if targets.mdnsAddr != "" {
			mdnsAddr := targets.mdnsAddr
			probes = append(probes, func(pCtx context.Context) ([]byte, bool) {
				return queryMDNS(pCtx, mdnsAddr, cleanName, wireQuery, q, localIP, listen)
			})
		}
	}

	if len(probes) == 0 {
		return nil, errors.New("no LAN resolution probes configured")
	}

	resCh := make(chan []byte, len(probes))
	doneCh := make(chan struct{}, len(probes))
	for _, fn := range probes {
		probeFn := fn
		go func() {
			defer func() { doneCh <- struct{}{} }()
			if resp, ok := probeFn(lanCtx); ok && len(resp) >= 12 {
				select {
				case resCh <- resp:
				default:
				}
			}
		}()
	}

	finished := 0
	for finished < len(probes) {
		select {
		case resp := <-resCh:
			cancel()
			return resp, nil
		case <-doneCh:
			finished++
		case <-lanCtx.Done():
			return nil, lanCtx.Err()
		}
	}
	return nil, errors.New("LAN host not found")
}

func normalizeDNSAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	ip := net.ParseIP(strings.Trim(s, "[]"))
	if ip == nil {
		return ""
	}
	return net.JoinHostPort(ip.String(), "53")
}

func openLANPacketConn(ctx context.Context, listen PacketListenFunc) (net.PacketConn, error) {
	if listen != nil {
		// Never silently fall back to unbound :0 if the physical-NIC listener rejects/errors while TUN is active.
		return listen(ctx, "udp4")
	}
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp4", ":0")
}

func applyContextDeadline(ctx context.Context, pc net.PacketConn) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = pc.SetDeadline(deadline)
	} else {
		_ = pc.SetDeadline(time.Now().Add(lanResolveTimeout))
	}
}

func isValidDNSResponseHeader(resp []byte, expectedID uint16, checkID bool) bool {
	if len(resp) < 12 {
		return false
	}
	if checkID && binary.BigEndian.Uint16(resp[0:2]) != expectedID {
		return false
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 {
		return false // QR must be 1 (response)
	}
	return flags&0x000F == RCodeNoError
}

func matchAnswerIPv4ForName(resp []byte, expectedName string) (net.IP, uint32, bool) {
	records, err := ExtractAnswerRecords(resp)
	if err != nil || len(records) == 0 {
		return nil, 0, false
	}
	target := cleanHost(expectedName)
	aliases := map[string]struct{}{target: {}}
	// Follow up to 4 CNAME hops so aliased LAN names resolve accurately.
	for pass := 0; pass < 4; pass++ {
		added := false
		for _, rec := range records {
			if rec.Type == TypeCNAME && rec.CNAME != "" {
				if _, ok := aliases[rec.Name]; ok {
					if _, seen := aliases[rec.CNAME]; !seen {
						aliases[rec.CNAME] = struct{}{}
						added = true
					}
				}
			}
		}
		if !added {
			break
		}
	}

	for _, rec := range records {
		if rec.Type != TypeA || rec.IP == nil {
			continue
		}
		ip4 := rec.IP.To4()
		if ip4 == nil || ip4.IsUnspecified() {
			continue
		}
		if _, match := aliases[rec.Name]; match {
			return ip4, rec.TTL, true
		}
	}
	return nil, 0, false
}

func matchNonIPAnswerForName(resp []byte, expectedName string, qtype uint16) bool {
	records, err := ExtractAnswerRecords(resp)
	if err != nil || len(records) == 0 {
		return false
	}
	target := cleanHost(expectedName)
	for _, rec := range records {
		if rec.Type == qtype && rec.Name == target {
			return true
		}
	}
	return false
}

func queryPhysicalUnicastDNS(ctx context.Context, addr string, wireQuery []byte, q DNSQuestion, listen PacketListenFunc) ([]byte, bool) {
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, false
	}
	pc, err := openLANPacketConn(ctx, listen)
	if err != nil {
		return nil, false
	}
	defer pc.Close()
	applyContextDeadline(ctx, pc)

	if _, err := pc.WriteTo(wireQuery, udpAddr); err != nil {
		return nil, false
	}

	buf := make([]byte, 4096)
	for ctx.Err() == nil {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, false
		}
		if n < 12 {
			continue
		}
		resp := buf[:n]
		if !isValidDNSResponseHeader(resp, q.ID, true) {
			continue
		}
		if q.QType == TypeA {
			ips, _ := ExtractAnswerIPs(resp)
			if firstIPv4(ips) == nil {
				return nil, false
			}
		} else if binary.BigEndian.Uint16(resp[6:8]) == 0 {
			return nil, false
		}
		return RewriteQueryID(resp, q.ID), true
	}
	return nil, false
}

func queryLLMNR(ctx context.Context, targetAddr, name string, origQuery []byte, listen PacketListenFunc) ([]byte, bool) {
	udpAddr, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		return nil, false
	}
	pc, err := openLANPacketConn(ctx, listen)
	if err != nil {
		return nil, false
	}
	defer pc.Close()
	applyContextDeadline(ctx, pc)

	txID := randomUint16()
	pkt := buildWireNameQuery(txID, 0x0000, name, TypeA, ClassIN)
	if _, err := pc.WriteTo(pkt, udpAddr); err != nil {
		return nil, false
	}

	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, false
		}
		if n < 12 {
			continue
		}
		resp := buf[:n]
		if !isValidDNSResponseHeader(resp, txID, true) {
			continue
		}
		if ip4, ttl, ok := matchAnswerIPv4ForName(resp, name); ok {
			out, bErr := BuildDNSResponseA(origQuery, ip4, clampLANTTL(ttl))
			if bErr == nil {
				return out, true
			}
		}
	}
	return nil, false
}

func interfaceByLocalIPv4(localIP net.IP) *net.Interface {
	ip4 := localIP.To4()
	if ip4 == nil || ip4.IsUnspecified() {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil && ipNet.IP.To4().Equal(ip4) {
				ifaceCopy := ifaces[i]
				return &ifaceCopy
			}
		}
	}
	return nil
}

func queryMDNS(ctx context.Context, targetAddr, fqdn string, origQuery []byte, q DNSQuestion, localIP net.IP, listen PacketListenFunc) ([]byte, bool) {
	udpAddr, err := net.ResolveUDPAddr("udp4", targetAddr)
	if err != nil {
		return nil, false
	}
	pc, err := openLANPacketConn(ctx, listen)
	if err != nil {
		return nil, false
	}
	defer pc.Close()
	applyContextDeadline(ctx, pc)

	var mc *net.UDPConn
	if runtime.GOOS != "android" && udpAddr.IP != nil && udpAddr.IP.IsMulticast() {
		if iface := interfaceByLocalIPv4(localIP); iface != nil {
			if mConn, mErr := net.ListenMulticastUDP("udp4", iface, udpAddr); mErr == nil {
				mc = mConn
				defer mc.Close()
				applyContextDeadline(ctx, mc)
			}
		}
	}

	// QCLASS 0x8001 requests a unicast mDNS response directly back to our ephemeral UDP socket,
	// while mc concurrently receives standard 224.0.0.251:5353 multicast responses.
	qType := q.QType
	if qType == 0 {
		qType = TypeA
	}
	pkt := buildWireNameQuery(0, 0x0000, fqdn, qType, 0x8001)
	if _, err := pc.WriteTo(pkt, udpAddr); err != nil {
		return nil, false
	}

	matchMDNS := func(resp []byte) ([]byte, bool) {
		if !isValidDNSResponseHeader(resp, 0, false) {
			return nil, false
		}
		if qType == TypeA {
			if ip4, ttl, ok := matchAnswerIPv4ForName(resp, fqdn); ok {
				out, bErr := BuildDNSResponseA(origQuery, ip4, clampLANTTL(ttl))
				if bErr == nil {
					return out, true
				}
			}
			return nil, false
		}
		if matchNonIPAnswerForName(resp, fqdn, qType) {
			return RewriteQueryID(resp, q.ID), true
		}
		return nil, false
	}

	if mc == nil {
		buf := make([]byte, 2048)
		for ctx.Err() == nil {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return nil, false
			}
			if out, ok := matchMDNS(buf[:n]); ok {
				return out, true
			}
		}
		return nil, false
	}

	mCtx, mCancel := context.WithCancel(ctx)
	defer mCancel()
	stopWatch := context.AfterFunc(mCtx, func() {
		_ = pc.Close()
		_ = mc.Close()
	})
	defer stopWatch()

	resCh := make(chan []byte, 2)
	var wg sync.WaitGroup
	readLoop := func(conn net.PacketConn) {
		defer wg.Done()
		buf := make([]byte, 2048)
		for mCtx.Err() == nil {
			n, _, rErr := conn.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if out, ok := matchMDNS(buf[:n]); ok {
				select {
				case resCh <- out:
				default:
				}
				mCancel()
				return
			}
		}
	}
	wg.Add(2)
	go readLoop(pc)
	go readLoop(mc)

	go func() {
		wg.Wait()
		close(resCh)
	}()

	for out := range resCh {
		if len(out) >= 12 {
			mCancel()
			wg.Wait()
			return out, true
		}
	}
	wg.Wait()
	return nil, false
}

func buildNBNSBroadcastAddrs(bcastIP net.IP, port int) []*net.UDPAddr {
	var out []*net.UDPAddr
	if ip4 := bcastIP.To4(); ip4 != nil && !ip4.IsUnspecified() {
		out = append(out, &net.UDPAddr{IP: ip4, Port: port})
	}
	// Avoid duplicating 255.255.255.255 if bcastIP already is limited broadcast or loopback test target.
	if bcastIP == nil || !bcastIP.IsLoopback() {
		globalBcast := net.IPv4(255, 255, 255, 255)
		if bcastIP == nil || !bcastIP.Equal(globalBcast) {
			out = append(out, &net.UDPAddr{IP: globalBcast, Port: port})
		}
	}
	return out
}

func queryNBNS(ctx context.Context, addrs []*net.UDPAddr, host string, origQuery []byte, listen PacketListenFunc) ([]byte, bool) {
	pc, err := openLANPacketConn(ctx, listen)
	if err != nil {
		return nil, false
	}
	defer pc.Close()
	applyContextDeadline(ctx, pc)

	txID00 := randomUint16()
	txID20 := randomUint16()
	if txID20 == txID00 {
		txID20 = txID00 + 1
		if txID20 == 0 {
			txID20 = 1
		}
	}
	// Query both <0x00> (Workstation) and <0x20> (SMB File Server Service e.g. \\DVA\tdata).
	pkt00 := buildNBNSQueryPacketWithSuffix(txID00, host, 0x00)
	pkt20 := buildNBNSQueryPacketWithSuffix(txID20, host, 0x20)
	sentAny := false
	for _, dst := range addrs {
		if _, err := pc.WriteTo(pkt00, dst); err == nil {
			sentAny = true
		}
		if _, err := pc.WriteTo(pkt20, dst); err == nil {
			sentAny = true
		}
	}
	if !sentAny {
		return nil, false
	}

	buf := make([]byte, 1024)
	for ctx.Err() == nil {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return nil, false
		}
		if ip4 := parseNBNSResponseA(txID00, buf[:n]); ip4 != nil {
			out, bErr := BuildDNSResponseA(origQuery, ip4, 30)
			if bErr == nil {
				return out, true
			}
		}
		if ip4 := parseNBNSResponseA(txID20, buf[:n]); ip4 != nil {
			out, bErr := BuildDNSResponseA(origQuery, ip4, 30)
			if bErr == nil {
				return out, true
			}
		}
	}
	return nil, false
}

func buildWireNameQuery(id, flags uint16, name string, qtype, qclass uint16) []byte {
	trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], flags)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	if trimmed != "" {
		for _, label := range strings.Split(trimmed, ".") {
			if len(label) == 0 || len(label) > 63 {
				continue
			}
			buf = append(buf, byte(len(label)))
			buf = append(buf, []byte(label)...)
		}
	}
	buf = append(buf, 0)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], qclass)
	return append(buf, tail...)
}

// buildNBNSQueryPacket encodes an RFC 1002 NetBIOS Name Query packet (50 bytes) with suffix 0x00.
func buildNBNSQueryPacket(txID uint16, name string) []byte {
	return buildNBNSQueryPacketWithSuffix(txID, name, 0x00)
}

func buildNBNSQueryPacketWithSuffix(txID uint16, name string, suffix byte) []byte {
	pkt := make([]byte, 12, 50)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0110) // RD=1, B=1 (broadcast)
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1

	pkt = append(pkt, 32) // 32 encoded ASCII nibbles
	upper := strings.ToUpper(strings.TrimSpace(name))
	var padded [16]byte
	for i := 0; i < 15; i++ {
		if i < len(upper) {
			padded[i] = upper[i]
		} else {
			padded[i] = ' '
		}
	}
	padded[15] = suffix

	for _, b := range padded {
		pkt = append(pkt, 'A'+(b>>4), 'A'+(b&0x0F))
	}
	pkt = append(pkt, 0x00)       // root terminator
	pkt = append(pkt, 0x00, 0x20) // QTYPE = NB (0x0020)
	pkt = append(pkt, 0x00, 0x01) // QCLASS = IN (0x0001)
	return pkt
}

// parseNBNSResponseA extracts the first IPv4 address from an RFC 1002 NBNS positive response.
func parseNBNSResponseA(expectedID uint16, pkt []byte) net.IP {
	if len(pkt) < 12 {
		return nil
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != expectedID {
		return nil
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 || flags&0x000F != 0 {
		return nil
	}
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if anCount == 0 {
		return nil
	}
	off := 12
	_, nextOff, err := decodeDNSName(pkt, off)
	if err != nil {
		return nil
	}
	// RR header: TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes.
	if nextOff+10 > len(pkt) {
		return nil
	}
	rrType := binary.BigEndian.Uint16(pkt[nextOff : nextOff+2])
	rdLen := int(binary.BigEndian.Uint16(pkt[nextOff+8 : nextOff+10]))
	rdataOff := nextOff + 10
	if rrType != 0x0020 || rdLen < 6 || rdataOff+rdLen > len(pkt) {
		return nil
	}
	// RDATA layout per RFC 1002: NB_FLAGS(2) + NB_ADDRESS(4)
	ip := make(net.IP, 4)
	copy(ip, pkt[rdataOff+2:rdataOff+6])
	if ip.IsUnspecified() {
		return nil
	}
	return ip
}

func firstIPv4(ips []net.IP) net.IP {
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil && !ip4.IsUnspecified() {
			return ip4
		}
	}
	return nil
}

func clampLANTTL(ttl uint32) uint32 {
	if ttl < 5 {
		return 5
	}
	if ttl > 120 {
		return 120
	}
	return ttl
}

func randomUint16() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	v := binary.BigEndian.Uint16(b[:])
	if v == 0 {
		return 1
	}
	return v
}
