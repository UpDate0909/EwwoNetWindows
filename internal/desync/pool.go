package desync

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/perf"
)

const (
	defaultPoolAuditInterval = 3 * time.Minute
	poolBenchConcurrency     = 3
	poolBenchTimeout         = 4500 * time.Millisecond
	failedStrategyCooldown   = 10 * time.Minute
	maxObservedVideoTargets  = 4
)

type benchTarget struct {
	addr string
	sni  string
	port int
}

type videoFailState struct {
	strikes int
	lastAt  time.Time
}

var defaultPoolBenchTargets = []benchTarget{
	{addr: "www.youtube.com", sni: "www.youtube.com", port: 443},
	{addr: "i.ytimg.com", sni: "i.ytimg.com", port: 443},
}

var defaultVideoBenchTargets = []benchTarget{
	{addr: "rr2---sn-aj5go5-53.c.youtube.com", sni: "rr2---sn-aj5go5-53.c.youtube.com", port: 443},
	{addr: "manifest.googlevideo.com", sni: "manifest.googlevideo.com", port: 443},
	{addr: "rr2---sn-aj5go5-53.googlevideo.com", sni: "rr2---sn-aj5go5-53.googlevideo.com", port: 443},
	{addr: "r1---sn-4g5e6nzz.googlevideo.com", sni: "r1---sn-4g5e6nzz.googlevideo.com", port: 443},
	{addr: "rr5---sn-q4fl6nd6.googlevideo.com", sni: "rr5---sn-q4fl6nd6.googlevideo.com", port: 443},
}

// StrategyBenchFunc probes a single strategy against host:port and returns real handshake latency in ms.
type StrategyBenchFunc func(ctx context.Context, host string, port int, strat Strategy) (int64, error)

// StrategyPoolManager maintains a live, ranked pool of config.TargetDesyncPoolSize (31) verified
// TLS/TCP desync strategies (1 fastest active + 30 hot standbys) with atomic disk persistence,
// zero-latency hot-path reads/rotations, and isolated per-socket background auditing and evolution.
type StrategyPoolManager struct {
	mu     sync.RWMutex
	workMu sync.Mutex
	lifeMu sync.Mutex
	saveMu sync.Mutex

	poolPath   string
	activePath string
	targetSize int
	dialer     DialFunc
	benchFn    StrategyBenchFunc
	resolveFn  func(ctx context.Context, host string) ([]net.IP, error)
	rootCAs    *x509.CertPool

	pool             []Strategy
	active           Strategy
	recentlyFailed   map[string]time.Time
	videoFailStrikes map[string]videoFailState
	observedVideo    []benchTarget

	kernelEnabled         atomic.Bool
	lastAuditSkippedNoDNS atomic.Bool

	auditInterval            time.Duration
	replenishCh              chan struct{}
	shouldRunBackgroundProbe func() bool
	onActiveChanged          func(Strategy)

	running bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewStrategyPoolManager creates a StrategyPoolManager backed by poolPath (working_desync_strategies.json)
// and activePath (working_desync_strategy.json), loading any existing verified strategies from disk.
func NewStrategyPoolManager(poolPath, activePath string, dial DialFunc) *StrategyPoolManager {
	m := &StrategyPoolManager{
		poolPath:       strings.TrimSpace(poolPath),
		activePath:     strings.TrimSpace(activePath),
		targetSize:     config.TargetDesyncPoolSize,
		dialer:         dial,
		recentlyFailed: make(map[string]time.Time),
		auditInterval:  defaultPoolAuditInterval,
		replenishCh:    make(chan struct{}, 1),
		active:         DefaultStrategies()[0],
	}
	if m.targetSize <= 0 {
		m.targetSize = 31
	}
	m.loadFromDisk()
	return m
}

func isDisallowedSavedSocketStrategyForOS(goos string, s Strategy) bool {
	if goos != "android" {
		return false
	}
	if s.IsKernelStrategy() {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(s.Engine), "socket") && s.Disorder && s.FakeTTL == 1
}

func (m *StrategyPoolManager) loadFromDisk() {
	var loadedPool []Strategy
	if m.poolPath != "" {
		if data, err := os.ReadFile(m.poolPath); err == nil {
			var parsed []Strategy
			if json.Unmarshal(data, &parsed) == nil && len(parsed) > 0 {
				seen := make(map[string]struct{}, len(parsed))
				for _, s := range parsed {
					if strings.TrimSpace(s.Name) == "" {
						continue
					}
					if isDisallowedSavedSocketStrategyForOS(runtime.GOOS, s) {
						continue
					}
					if _, dup := seen[s.Name]; dup {
						continue
					}
					seen[s.Name] = struct{}{}
					loadedPool = append(loadedPool, s)
				}
			}
		}
	}

	var loadedActive *Strategy
	if m.activePath != "" {
		if data, err := os.ReadFile(m.activePath); err == nil {
			var s Strategy
			if json.Unmarshal(data, &s) == nil && (s.Name != "" || s.SplitPos != 0 || s.TLSRecPos != 0) && !isDisallowedSavedSocketStrategyForOS(runtime.GOOS, s) {
				loadedActive = &s
			}
		}
	}

	sortStrategiesByRank(loadedPool)
	if len(loadedPool) > m.targetSize {
		loadedPool = loadedPool[:m.targetSize]
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pool = loadedPool
	if len(m.pool) > 0 {
		m.active = m.pool[0]
		if loadedActive != nil && loadedActive.Name != "" {
			for _, s := range m.pool {
				if s.Name == loadedActive.Name && s.FailCount == 0 {
					// Keep activePath choice unless pool[0] has higher verification tier or strictly lower rank latency.
					if compareStrategies(s, m.pool[0]) || m.pool[0].LastMeasuredMs <= 0 || (s.HTTPVerified == m.pool[0].HTTPVerified && s.VideoVerified == m.pool[0].VideoVerified && effectiveRankLatencyMs(s) > 0 && effectiveRankLatencyMs(s) <= effectiveRankLatencyMs(m.pool[0])) {
						m.active = s
					}
					break
				}
			}
		}
	} else if loadedActive != nil {
		m.active = *loadedActive
	} else {
		m.active = DefaultStrategies()[0]
	}
}

func (m *StrategyPoolManager) saveSnapshot() {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()

	m.mu.RLock()
	poolCopy := append([]Strategy(nil), m.pool...)
	activeCopy := m.active
	poolPath := m.poolPath
	activePath := m.activePath
	m.mu.RUnlock()

	if poolPath != "" && len(poolCopy) > 0 {
		_ = SaveStrategies(poolPath, poolCopy)
	}
	if activePath != "" && activeCopy.Name != "" {
		_ = SaveActiveStrategy(activePath, activeCopy)
	}
}

// SetOnActiveChanged registers an optional callback invoked whenever background auditing,
// replenishment, or failure rotation updates the pool's active strategy.
func (m *StrategyPoolManager) SetOnActiveChanged(fn func(Strategy)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onActiveChanged = fn
	m.mu.Unlock()
}

func (m *StrategyPoolManager) notifyActiveChanged(s Strategy) {
	if m == nil || s.Name == "" {
		return
	}
	m.mu.RLock()
	fn := m.onActiveChanged
	m.mu.RUnlock()
	if fn != nil {
		fn(s)
	}
}

// SetDialer updates the physical-interface dialer used for real strategy benchmarking.
func (m *StrategyPoolManager) SetDialer(dial DialFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialer = dial
}

// SetKernelEnabled toggles WinDivert kernel packet strategy prioritization and syncs the active strategy.
func (m *StrategyPoolManager) SetKernelEnabled(enabled bool) {
	if m == nil {
		return
	}
	m.kernelEnabled.Store(enabled)
	m.mu.Lock()
	if enabled {
		m.syncActiveToKernelLocked()
	}
	m.mu.Unlock()
	if enabled {
		select {
		case m.replenishCh <- struct{}{}:
		default:
		}
	}
}

// KernelEnabled reports whether WinDivert kernel mode is currently active for strategy selection.
func (m *StrategyPoolManager) KernelEnabled() bool {
	return m != nil && m.kernelEnabled.Load()
}

func (m *StrategyPoolManager) syncActiveToKernelLocked() {
	if !m.kernelEnabled.Load() {
		return
	}
	target := m.active
	if !target.IsKernelStrategy() {
		for _, s := range m.pool {
			if s.IsKernelStrategy() && s.FailCount == 0 {
				target = s
				break
			}
		}
	}
	if !target.IsKernelStrategy() {
		ks := KernelStrategies()
		if len(ks) > 0 {
			target = ks[0]
		}
	}
	if target.Name != "" {
		GlobalKernelEngine().SetActiveStrategy(target)
	}
}

func (m *StrategyPoolManager) hasKernelVerifiedLocked() bool {
	for _, s := range m.pool {
		if s.IsKernelStrategy() && s.VideoVerified && s.FailCount == 0 {
			return true
		}
	}
	return false
}

// SetBenchFuncForTest overrides the benchmark probe function for deterministic unit tests.
func (m *StrategyPoolManager) SetBenchFuncForTest(fn func(ctx context.Context, host string, port int, strat Strategy) (int64, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.benchFn = fn
}

// SetRootCAsForTest sets custom RootCAs for real HTTPS video benchmarking against test TLS servers.
func (m *StrategyPoolManager) SetRootCAsForTest(pool *x509.CertPool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rootCAs = pool
}

// SetIntervalsForTest overrides the periodic audit interval for deterministic unit testing.
func (m *StrategyPoolManager) SetIntervalsForTest(auditInterval time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if auditInterval > 0 {
		m.auditInterval = auditInterval
	}
}

// Active returns the current fastest active strategy in O(1) without blocking.
func (m *StrategyPoolManager) Active() Strategy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.active
}

// Count returns the current number of live strategies in the pool.
func (m *StrategyPoolManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.pool)
}

// TargetCount returns the configured target pool capacity (31 = 1 active + 30 standbys).
func (m *StrategyPoolManager) TargetCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.targetSize
}

// List returns a thread-safe snapshot of all strategies currently in the pool.
func (m *StrategyPoolManager) List() []Strategy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.pool) == 0 {
		return []Strategy{}
	}
	out := make([]Strategy, len(m.pool))
	copy(out, m.pool)
	return out
}

// RotateNext cycles to the next live standby strategy on the hot path without blocking I/O.
func (m *StrategyPoolManager) RotateNext() (Strategy, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pool) == 0 {
		return m.active, false
	}
	if len(m.pool) == 1 {
		m.active = m.pool[0]
		return m.active, false
	}
	idx := -1
	for i, s := range m.pool {
		if s.Name == m.active.Name {
			idx = i
			break
		}
	}
	nextIdx := (idx + 1) % len(m.pool)
	m.active = m.pool[nextIdx]
	return m.active, true
}

// ReportSuccess records a real observed handshake latency for name and updates ranking.
func (m *StrategyPoolManager) ReportSuccess(name string, ms int64) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.pool {
		if m.pool[i].Name == trimmed {
			m.pool[i].FailCount = 0
			if ms > 0 {
				m.pool[i].LastMeasuredMs = ms
			}
			if m.active.Name == trimmed {
				m.active = m.pool[i]
			}
			sortStrategiesByRank(m.pool)
			return
		}
	}
	if m.active.Name == trimmed {
		m.active.FailCount = 0
		if ms > 0 {
			m.active.LastMeasuredMs = ms
		}
	}
}

// ObserveVideoTarget records a live googlevideo.com or Shorts c.youtube.com destination/SNI endpoint observed in traffic
// so strategy pool auditing and replenishment verify against active media CDNs as well as web hosts.
func (m *StrategyPoolManager) ObserveVideoTarget(addrOrHost, sni string) {
	if m == nil {
		return
	}
	cleanSNI := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), ".")
	if cleanSNI == "" || (!strings.HasSuffix(cleanSNI, "googlevideo.com") && !strings.HasSuffix(cleanSNI, "c.youtube.com")) {
		return
	}
	host := strings.TrimSpace(addrOrHost)
	port := 443
	if h, pStr, err := net.SplitHostPort(host); err == nil {
		host = h
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
			port = p
		}
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		host = cleanSNI
	}

	tgt := benchTarget{addr: host, sni: cleanSNI, port: port}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, cur := range m.observedVideo {
		if cur.addr == tgt.addr && cur.sni == tgt.sni && cur.port == tgt.port {
			if i > 0 {
				copy(m.observedVideo[1:i+1], m.observedVideo[0:i])
				m.observedVideo[0] = tgt
			}
			return
		}
	}
	updated := make([]benchTarget, 0, maxObservedVideoTargets)
	updated = append(updated, tgt)
	for i := 0; i < len(m.observedVideo) && len(updated) < maxObservedVideoTargets; i++ {
		updated = append(updated, m.observedVideo[i])
	}
	m.observedVideo = updated
}

// hasVideoVerifiedLocked reports whether at least one healthy pool entry is verified against googlevideo.com.
func (m *StrategyPoolManager) hasVideoVerifiedLocked() bool {
	for _, s := range m.pool {
		if s.VideoVerified && s.FailCount == 0 {
			return true
		}
	}
	return false
}

// hasHTTPVerifiedLocked reports whether at least one healthy pool entry passed real TLS+HTTP video verification.
func (m *StrategyPoolManager) hasHTTPVerifiedLocked() bool {
	for _, s := range m.pool {
		if s.HTTPVerified && s.VideoVerified && s.FailCount == 0 {
			return true
		}
	}
	return false
}

// ReportVideoSuccess marks name as verified on live googlevideo.com streaming CDNs,
// updates its measured video latency, promotes it to active, and persists the updated pool.
func (m *StrategyPoolManager) ReportVideoSuccess(name string, ms int64) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || m == nil {
		return
	}
	m.mu.Lock()
	found := false
	for i := range m.pool {
		if m.pool[i].Name == trimmed {
			m.pool[i].FailCount = 0
			m.pool[i].VideoVerified = true
			if ms > 0 {
				m.pool[i].VideoMeasuredMs = ms
				if m.pool[i].LastMeasuredMs <= 0 {
					m.pool[i].LastMeasuredMs = ms
				}
			}
			m.active = m.pool[i]
			found = true
			break
		}
	}
	if !found {
		for _, cand := range GenerateCandidateStrategies() {
			if cand.Name == trimmed {
				cand.FailCount = 0
				cand.VideoVerified = true
				if ms > 0 {
					cand.VideoMeasuredMs = ms
					cand.LastMeasuredMs = ms
				}
				m.pool = append(m.pool, cand)
				m.active = cand
				found = true
				break
			}
		}
	}
	if found {
		sortStrategiesByRank(m.pool)
		if len(m.pool) > m.targetSize {
			m.pool = m.pool[:m.targetSize]
		}
		if len(m.pool) > 0 && m.pool[0].VideoVerified {
			m.active = m.pool[0]
		}
	} else if m.active.Name == trimmed {
		m.active.FailCount = 0
		m.active.VideoVerified = true
		if ms > 0 {
			m.active.VideoMeasuredMs = ms
		}
	}
	m.syncActiveToKernelLocked()
	m.mu.Unlock()
	if found {
		m.saveSnapshot()
	}
}

// PromoteWinner updates latency and makes a verified standby strategy active immediately.
func (m *StrategyPoolManager) PromoteWinner(name string, ms int64) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || m == nil {
		return
	}
	m.mu.Lock()
	for i := range m.pool {
		if m.pool[i].Name == trimmed {
			m.pool[i].FailCount = 0
			if ms > 0 {
				m.pool[i].LastMeasuredMs = ms
			}
			m.active = m.pool[i]
			sortStrategiesByRank(m.pool)
			m.syncActiveToKernelLocked()
			m.mu.Unlock()
			return
		}
	}
	m.active.FailCount = 0
	if ms > 0 && m.active.Name == trimmed {
		m.active.LastMeasuredMs = ms
	}
	m.syncActiveToKernelLocked()
	m.mu.Unlock()
}

// SelectDiverseStandby picks up to limit standby strategies distinct from failed (prioritizing
// VideoVerified and distinct TLSRecPos strategies so failover never gets stuck in clone loops).
func (m *StrategyPoolManager) SelectDiverseStandby(failed Strategy, limit int) []Strategy {
	if m == nil || limit <= 0 {
		return nil
	}
	m.mu.RLock()
	snapshot := append([]Strategy(nil), m.pool...)
	m.mu.RUnlock()

	sortStrategiesByRank(snapshot)
	used := map[string]struct{}{
		failed.Name: {},
	}
	out := make([]Strategy, 0, limit)

	// Pass 0: when a WinDivert kernel strategy fails (e.g. ISP GGC shard rejecting FakeTTL/MultiSplit),
	// prioritize one unprivileged ByeDPI socket Disorder strategy (Engine: "socket") that splits TLS records
	// in userspace before IP_TTL disorder, rescuing video CDN shards that reject layer-3 packet chopping.
	if failed.IsKernelStrategy() {
		for _, s := range snapshot {
			if len(out) >= limit {
				return out
			}
			if _, seen := used[s.Name]; seen {
				continue
			}
			if !s.IsKernelStrategy() && strings.EqualFold(strings.TrimSpace(s.Engine), "socket") && s.Disorder && s.FakeTTL > 0 {
				used[s.Name] = struct{}{}
				out = append(out, s)
				break
			}
		}
	}

	// Pass 1: prefer VideoVerified strategies with a genuinely distinct desync mechanism
	// (engine, TTL/OOB/MultiDisorder/FakeTLS/BadSum/SeqOffset, or TLSRecPos).
	for _, s := range snapshot {
		if len(out) >= limit {
			return out
		}
		if _, seen := used[s.Name]; seen {
			continue
		}
		if s.VideoVerified && isDistinctDesyncMechanism(s, failed) {
			used[s.Name] = struct{}{}
			out = append(out, s)
		}
	}
	// Pass 2: prefer any distinct desync mechanism (e.g. TTL Disorder, WinDivert, or distinct TLSRecPos).
	for _, s := range snapshot {
		if len(out) >= limit {
			return out
		}
		if _, seen := used[s.Name]; seen {
			continue
		}
		if isDistinctDesyncMechanism(s, failed) {
			used[s.Name] = struct{}{}
			out = append(out, s)
		}
	}
	// Pass 3: fill remaining slots from top-ranked standbys.
	for _, s := range snapshot {
		if len(out) >= limit {
			return out
		}
		if _, seen := used[s.Name]; seen {
			continue
		}
		used[s.Name] = struct{}{}
		out = append(out, s)
	}
	return out
}

func isDistinctDesyncMechanism(a, b Strategy) bool {
	if strings.ToLower(strings.TrimSpace(a.Engine)) != strings.ToLower(strings.TrimSpace(b.Engine)) {
		return true
	}
	if a.Disorder != b.Disorder || a.OOB != b.OOB || a.MultiDisorder != b.MultiDisorder {
		return true
	}
	if (a.FakeTTL > 0) != (b.FakeTTL > 0) || a.FakeTLS != b.FakeTLS || a.BadSum != b.BadSum || (a.FakeSeqOffset != 0) != (b.FakeSeqOffset != 0) {
		return true
	}
	return a.TLSRecPos != b.TLSRecPos
}

// ReportFailure removes/marks a failing strategy, promotes the fastest standby immediately
// for the hot path, and signals the background worker to replenish dead slots back to 31.
func (m *StrategyPoolManager) ReportFailure(name string) (next Strategy, promoted bool) {
	var trimmedName string
	trimmedName = strings.TrimSpace(name)

	m.mu.Lock()
	if trimmedName != "" {
		m.recentlyFailed[trimmedName] = time.Now()
		filtered := make([]Strategy, 0, len(m.pool))
		for _, s := range m.pool {
			if s.Name == trimmedName {
				continue
			}
			filtered = append(filtered, s)
		}
		m.pool = filtered
	}
	sortStrategiesByRank(m.pool)
	if len(m.pool) > 0 {
		m.active = m.pool[0]
		next = m.active
		promoted = true
	} else {
		// No live standbys left; fall back to a deterministic candidate until replenish finishes.
		defaults := DefaultStrategies()
		if m.kernelEnabled.Load() {
			defaults = append(KernelStrategies(), defaults...)
		}
		fallback := defaults[0]
		if fallback.Name == trimmedName && len(defaults) > 1 {
			fallback = defaults[1]
		}
		m.active = fallback
		next = m.active
		promoted = false
	}
	m.syncActiveToKernelLocked()
	activePath := m.activePath
	m.mu.Unlock()

	m.notifyActiveChanged(next)
	if promoted && activePath != "" && next.Name != "" {
		m.saveMu.Lock()
		_ = SaveActiveStrategy(activePath, next)
		m.saveMu.Unlock()
	}
	select {
	case m.replenishCh <- struct{}{}:
	default:
	}
	return next, promoted
}

// ReportVideoFailure tracks mid-stream TSPU video stalls (e.g. TLS passes, media chunks hang)
// for strategy name and automatically rotates away after >=2 stalls within 4 minutes while
// waking background self-adaptation against observed video CDN targets.
func (m *StrategyPoolManager) ReportVideoFailure(name string) (next Strategy, rotated bool) {
	if m == nil {
		return Strategy{}, false
	}
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" {
		return Strategy{}, false
	}

	now := time.Now()
	m.mu.Lock()
	if m.videoFailStrikes == nil {
		m.videoFailStrikes = make(map[string]videoFailState)
	}
	st := m.videoFailStrikes[trimmedName]
	if now.Sub(st.lastAt) > 4*time.Minute {
		st.strikes = 0
	}
	st.strikes++
	st.lastAt = now
	m.videoFailStrikes[trimmedName] = st

	if st.strikes < 2 {
		cur := m.active
		m.mu.Unlock()
		return cur, false
	}

	delete(m.videoFailStrikes, trimmedName)
	failedStrat := m.active
	for i := range m.pool {
		if m.pool[i].Name == trimmedName {
			failedStrat = m.pool[i]
			m.pool[i].FailCount++
			m.pool[i].VideoVerified = false
			break
		}
	}
	sortStrategiesByRank(m.pool)

	candIdx := -1
	for i, s := range m.pool {
		if s.Name != trimmedName && isDistinctDesyncMechanism(s, failedStrat) {
			candIdx = i
			break
		}
	}
	if candIdx < 0 {
		for i, s := range m.pool {
			if s.Name != trimmedName {
				candIdx = i
				break
			}
		}
	}
	if candIdx >= 0 {
		m.active = m.pool[candIdx]
		next = m.active
		rotated = true
	} else {
		next = m.active
	}
	m.syncActiveToKernelLocked()
	activePath := m.activePath
	m.mu.Unlock()

	if rotated {
		m.notifyActiveChanged(next)
		if activePath != "" && next.Name != "" {
			m.saveMu.Lock()
			_ = SaveActiveStrategy(activePath, next)
			m.saveMu.Unlock()
		}
	}
	select {
	case m.replenishCh <- struct{}{}:
	default:
	}
	return next, rotated
}

// SetShouldRunBackgroundProbe registers an optional gate controlling whether
// automatic startup and periodic background direct probing should run.
func (m *StrategyPoolManager) SetShouldRunBackgroundProbe(fn func() bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.shouldRunBackgroundProbe = fn
	m.mu.Unlock()
}

func (m *StrategyPoolManager) isBackgroundProbeAllowed() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	fn := m.shouldRunBackgroundProbe
	m.mu.RUnlock()
	if fn == nil {
		return true
	}
	return fn()
}

func (m *StrategyPoolManager) needStartupUpgrade(interval time.Duration) bool {
	return interval == defaultPoolAuditInterval && m.Count() > 0 &&
		(!m.hasVideoVerifiedSnapshot() || !m.hasHTTPVerifiedSnapshot() ||
			(m.kernelEnabled.Load() && GlobalKernelEngine().IsActive() && !m.hasKernelVerifiedSnapshot()))
}

// Start launches the bounded periodic audit and immediate replenishment worker under ctx + WaitGroup.
func (m *StrategyPoolManager) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}

	m.lifeMu.Lock()
	if m.running {
		m.lifeMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.running = true
	m.wg.Add(1)
	m.lifeMu.Unlock()

	m.mu.RLock()
	interval := m.auditInterval
	m.mu.RUnlock()
	if interval <= 0 {
		interval = defaultPoolAuditInterval
	}

	go func() {
		defer m.wg.Done()

		var (
			startupRetry       *time.Timer
			startupRetryC      <-chan time.Time
			startupRetriesLeft = 12
		)
		defer func() {
			if startupRetry != nil {
				startupRetry.Stop()
			}
		}()
		armStartupRetry := func() {
			if !m.lastAuditSkippedNoDNS.Load() || startupRetriesLeft <= 0 {
				startupRetryC = nil
				return
			}
			startupRetriesLeft--
			if startupRetry == nil {
				startupRetry = time.NewTimer(5 * time.Second)
			} else {
				startupRetry.Reset(5 * time.Second)
			}
			startupRetryC = startupRetry.C
		}

		if m.isBackgroundProbeAllowed() {
			needUpgrade := m.needStartupUpgrade(interval)
			if needUpgrade {
				m.auditPool(runCtx)
			}
			if m.lastAuditSkippedNoDNS.Load() {
				armStartupRetry()
			} else if m.Count() < m.TargetCount() || needUpgrade {
				m.ReplenishNow(runCtx)
			}
		}

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-startupRetryC:
				startupRetryC = nil
				if m.isBackgroundProbeAllowed() && m.needStartupUpgrade(interval) {
					m.auditPool(runCtx)
					if m.lastAuditSkippedNoDNS.Load() {
						armStartupRetry()
					} else if m.Count() < m.TargetCount() || m.needStartupUpgrade(interval) {
						m.ReplenishNow(runCtx)
					}
				}
			case <-m.replenishCh:
				if m.isBackgroundProbeAllowed() {
					m.ReplenishNow(runCtx)
				}
			case <-ticker.C:
				if m.isBackgroundProbeAllowed() {
					m.auditPool(runCtx)
					if !m.lastAuditSkippedNoDNS.Load() {
						m.ReplenishNow(runCtx)
						_ = m.EvolveNow(runCtx, 10)
					}
				}
			}
		}
	}()
}

// Stop cancels the background audit/replenishment worker and waits for clean exit.
func (m *StrategyPoolManager) Stop() {
	m.lifeMu.Lock()
	if !m.running {
		m.lifeMu.Unlock()
		return
	}
	cancel := m.cancel
	m.cancel = nil
	m.running = false
	m.lifeMu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
}

func (m *StrategyPoolManager) hasVideoVerifiedSnapshot() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hasVideoVerifiedLocked()
}

func (m *StrategyPoolManager) hasHTTPVerifiedSnapshot() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hasHTTPVerifiedLocked()
}

func (m *StrategyPoolManager) hasKernelVerifiedSnapshot() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hasKernelVerifiedLocked()
}

// ReplenishNow synchronously benchmarks fresh candidate strategies until the pool reaches TargetCount
// or upgrades a legacy unverified pool with VideoVerified (googlevideo.com) strategies, then saves atomically.
func (m *StrategyPoolManager) snapshotPoolContextLocked() (winners []Strategy, existingNames, failedSnapshot map[string]struct{}, needed int, upgradeVideo, kernelOn bool) {
	now := time.Now()
	for name, failedAt := range m.recentlyFailed {
		if now.Sub(failedAt) >= failedStrategyCooldown {
			delete(m.recentlyFailed, name)
		}
	}
	existingNames = make(map[string]struct{}, len(m.pool))
	for _, s := range m.pool {
		existingNames[s.Name] = struct{}{}
	}
	failedSnapshot = make(map[string]struct{}, len(m.recentlyFailed))
	for name := range m.recentlyFailed {
		failedSnapshot[name] = struct{}{}
	}
	winners = append([]Strategy(nil), m.pool...)
	sortStrategiesByRank(winners)
	if len(winners) > 3 {
		winners = winners[:3]
	}
	needed = m.targetSize - len(m.pool)
	kernelOn = m.kernelEnabled.Load()
	upgradeVideo = (!m.hasVideoVerifiedLocked() || !m.hasHTTPVerifiedLocked() || (kernelOn && !m.hasKernelVerifiedLocked())) && m.benchFn == nil
	return winners, existingNames, failedSnapshot, needed, upgradeVideo, kernelOn
}

// ReplenishNow tests candidate and dynamically mutated strategies in parallel isolated sockets
// until the ranked strategy pool holds up to TargetCount() (31 = 1 active + 30 hot backups) strategies.
func (m *StrategyPoolManager) ReplenishNow(ctx context.Context) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return 0
	}

	m.workMu.Lock()
	defer m.workMu.Unlock()

	m.mu.Lock()
	winners, existingNames, failedSnapshot, needed, upgradeVideo, kernelOn := m.snapshotPoolContextLocked()
	hasBenchFn := m.benchFn != nil
	m.mu.Unlock()

	const upgradeTargetCount = 6
	targetVerified := needed
	if needed <= 0 {
		if !upgradeVideo {
			return 0
		}
		targetVerified = upgradeTargetCount
	}

	catalog := GenerateCandidateStrategies()
	observedHops := GlobalKernelEngine().ObservedHops("")
	dynamicMuts := GenerateDynamicMutations(existingNames, failedSnapshot, observedHops, kernelOn)
	evolvedMuts := GenerateEvolvedMutations(winners, existingNames, failedSnapshot, observedHops, kernelOn)

	candidates := make([]Strategy, 0, len(catalog)+len(dynamicMuts)+len(evolvedMuts))
	seenCand := make(map[string]struct{}, len(catalog)+len(dynamicMuts)+len(evolvedMuts))
	addCand := func(cand Strategy) {
		if cand.Name == "" {
			return
		}
		if _, dup := seenCand[cand.Name]; dup {
			return
		}
		if _, inPool := existingNames[cand.Name]; inPool {
			return
		}
		if _, isFailed := failedSnapshot[cand.Name]; isFailed {
			return
		}
		if cand.IsKernelStrategy() && !kernelOn && !hasBenchFn {
			return
		}
		seenCand[cand.Name] = struct{}{}
		candidates = append(candidates, cand)
	}

	for _, cand := range catalog {
		if needed <= 0 && !cand.IsKernelStrategy() && cand.TLSRecPos > -200 {
			continue
		}
		addCand(cand)
	}
	for _, mut := range dynamicMuts {
		addCand(mut)
	}
	for _, ev := range evolvedMuts {
		addCand(ev)
	}
	return m.probeAndMergeCandidates(ctx, candidates, targetVerified, needed <= 0)
}

// EvolveNow continuously synthesizes and benchmarks new parameter mutations around current
// top-performing winners (on isolated per-socket WinDivert ports) and swaps in strictly better
// strategies so the 30 standby backups continuously self-improve without disturbing active traffic.
func (m *StrategyPoolManager) EvolveNow(ctx context.Context, maxCandidates int) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return 0
	}
	if maxCandidates <= 0 {
		maxCandidates = 10
	}

	m.workMu.Lock()
	defer m.workMu.Unlock()

	m.mu.Lock()
	winners, existingNames, failedSnapshot, needed, _, kernelOn := m.snapshotPoolContextLocked()
	hasBenchFn := m.benchFn != nil
	m.mu.Unlock()

	observedHops := GlobalKernelEngine().ObservedHops("")
	evolved := GenerateEvolvedMutations(winners, existingNames, failedSnapshot, observedHops, kernelOn)
	dynamic := GenerateDynamicMutations(existingNames, failedSnapshot, observedHops, kernelOn)

	candidates := make([]Strategy, 0, maxCandidates)
	seen := make(map[string]struct{}, maxCandidates)
	for _, list := range [][]Strategy{evolved, dynamic} {
		for _, c := range list {
			if len(candidates) >= maxCandidates {
				break
			}
			if c.Name == "" {
				continue
			}
			if _, dup := seen[c.Name]; dup {
				continue
			}
			if c.IsKernelStrategy() && !kernelOn && !hasBenchFn {
				continue
			}
			seen[c.Name] = struct{}{}
			candidates = append(candidates, c)
		}
		if len(candidates) >= maxCandidates {
			break
		}
	}
	target := len(candidates)
	if needed > target {
		target = needed
	}
	return m.probeAndMergeCandidates(ctx, candidates, target, needed <= 0)
}

func (m *StrategyPoolManager) probeAndMergeCandidates(ctx context.Context, candidates []Strategy, targetVerified int, upgrading bool) int {
	if len(candidates) == 0 || targetVerified <= 0 || ctx.Err() != nil {
		return 0
	}

	m.mu.RLock()
	obsVideo := append([]benchTarget(nil), m.observedVideo...)
	m.mu.RUnlock()
	resolvedCtx := m.withResolvedBenchHosts(ctx, obsVideo)
	if GlobalKernelEngine().IsActive() && m.benchFn == nil && !benchPrimaryResolved(resolvedCtx) {
		return 0
	}

	batchCtx, batchCancel := context.WithCancel(resolvedCtx)
	defer batchCancel()

	jobs := make(chan Strategy)
	var (
		resMu    sync.Mutex
		verified []Strategy
		wg       sync.WaitGroup
	)

	workers := perf.Global().DesyncBenchConcurrency()
	if workers < poolBenchConcurrency {
		workers = poolBenchConcurrency
	}
	if len(candidates) < workers {
		workers = len(candidates)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-batchCtx.Done():
					return
				case s, ok := <-jobs:
					if !ok {
						return
					}
					probed, ok := m.benchmarkCandidateDual(batchCtx, s)
					if !ok {
						continue
					}
					if upgrading && m.benchFn == nil && (!probed.VideoVerified || !probed.HTTPVerified) {
						continue
					}
					resMu.Lock()
					verified = append(verified, probed)
					done := len(verified) >= targetVerified
					resMu.Unlock()
					if done {
						batchCancel()
						return
					}
				}
			}
		}()
	}

feedLoop:
	for _, cand := range candidates {
		select {
		case <-batchCtx.Done():
			break feedLoop
		case jobs <- cand:
		}
	}
	close(jobs)
	wg.Wait()

	if len(verified) == 0 {
		return 0
	}
	sortStrategiesByRank(verified)

	m.mu.Lock()
	inPool := make(map[string]struct{}, len(m.pool))
	for _, s := range m.pool {
		inPool[s.Name] = struct{}{}
	}
	added := 0
	for _, s := range verified {
		if _, dup := inPool[s.Name]; dup {
			continue
		}
		if len(m.pool) >= m.targetSize {
			sortStrategiesByRank(m.pool)
			last := len(m.pool) - 1
			if last < 0 || !compareStrategies(s, m.pool[last]) {
				break
			}
			delete(inPool, m.pool[last].Name)
			m.pool = m.pool[:last]
		}
		inPool[s.Name] = struct{}{}
		m.pool = append(m.pool, s)
		added++
	}
	sortStrategiesByRank(m.pool)
	if len(m.pool) > m.targetSize {
		m.pool = m.pool[:m.targetSize]
	}
	var syncedActive Strategy
	if len(m.pool) > 0 {
		m.active = m.pool[0]
		syncedActive = m.active
	}
	m.syncActiveToKernelLocked()
	m.mu.Unlock()

	m.notifyActiveChanged(syncedActive)
	if added > 0 {
		m.saveSnapshot()
	}
	return added
}

type benchResolvedHostsKey struct{}

func benchPrimaryResolved(ctx context.Context) bool {
	if ctx == nil || len(defaultPoolBenchTargets) == 0 {
		return false
	}
	resolved, _ := ctx.Value(benchResolvedHostsKey{}).(map[string]string)
	return resolved != nil && resolved[defaultPoolBenchTargets[0].addr] != ""
}

// SetDNSResolver injects a DoH/protected host resolver used during background strategy audits
// so Android never falls back to net.DefaultResolver or missing /etc/resolv.conf.
func (m *StrategyPoolManager) SetDNSResolver(fn func(ctx context.Context, host string) ([]net.IP, error)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.resolveFn = fn
	m.mu.Unlock()
}

func resolveBenchHostListPass(ctx context.Context, hosts []string, resolveFn func(ctx context.Context, host string) ([]net.IP, error)) map[string]string {
	resCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	var (
		mu       sync.Mutex
		resolved = make(map[string]string, len(hosts))
		wg       sync.WaitGroup
	)
	for _, h := range hosts {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			if resolveFn != nil {
				ips, err := resolveFn(resCtx, host)
				if err == nil {
					for _, ip := range ips {
						if v4 := ip.To4(); v4 != nil {
							mu.Lock()
							resolved[host] = v4.String()
							mu.Unlock()
							return
						}
					}
				}
				return
			}
			if runtime.GOOS == "android" {
				return
			}
			ips, err := net.DefaultResolver.LookupIPAddr(resCtx, host)
			if err != nil {
				return
			}
			for _, ip := range ips {
				if v4 := ip.IP.To4(); v4 != nil {
					mu.Lock()
					resolved[host] = v4.String()
					mu.Unlock()
					return
				}
			}
		}(h)
	}
	wg.Wait()
	return resolved
}

func (m *StrategyPoolManager) withResolvedBenchHosts(ctx context.Context, obsVideo []benchTarget) context.Context {
	if m == nil || m.benchFn != nil {
		return ctx
	}
	hosts := make([]string, 0, len(defaultPoolBenchTargets)+len(defaultVideoBenchTargets)+len(obsVideo))
	seen := make(map[string]struct{}, 12)
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || net.ParseIP(h) != nil {
			return
		}
		if _, dup := seen[h]; dup {
			return
		}
		seen[h] = struct{}{}
		hosts = append(hosts, h)
	}
	for _, t := range defaultPoolBenchTargets {
		addHost(t.addr)
	}
	for _, t := range obsVideo {
		addHost(t.addr)
	}
	for _, t := range defaultVideoBenchTargets {
		addHost(t.addr)
	}
	if len(hosts) == 0 {
		return ctx
	}
	m.mu.RLock()
	resolveFn := m.resolveFn
	m.mu.RUnlock()
	resolved := resolveBenchHostListPass(ctx, hosts, resolveFn)
	primaryHost := ""
	if len(defaultPoolBenchTargets) > 0 {
		primaryHost = defaultPoolBenchTargets[0].addr
	}
	if GlobalKernelEngine().IsActive() && primaryHost != "" && resolved[primaryHost] == "" {
		waitTimer := time.NewTimer(800 * time.Millisecond)
		defer waitTimer.Stop()
		for attempt := 0; attempt < 7 && ctx.Err() == nil && resolved[primaryHost] == ""; attempt++ {
			select {
			case <-ctx.Done():
				return ctx
			case <-waitTimer.C:
			}
			resolved = resolveBenchHostListPass(ctx, hosts, resolveFn)
			if resolved[primaryHost] == "" && attempt < 6 {
				waitTimer.Reset(800 * time.Millisecond)
			}
		}
	}
	if len(resolved) == 0 {
		return ctx
	}
	return context.WithValue(ctx, benchResolvedHostsKey{}, resolved)
}

func (m *StrategyPoolManager) auditPool(ctx context.Context) {
	if ctx == nil || ctx.Err() != nil {
		return
	}
	m.workMu.Lock()
	defer m.workMu.Unlock()

	m.mu.RLock()
	snapshot := append([]Strategy(nil), m.pool...)
	obsVideo := append([]benchTarget(nil), m.observedVideo...)
	m.mu.RUnlock()
	if len(snapshot) == 0 {
		return
	}
	m.lastAuditSkippedNoDNS.Store(false)
	auditCtx := m.withResolvedBenchHosts(ctx, obsVideo)

	kernelActive := GlobalKernelEngine().IsActive()
	if (kernelActive || runtime.GOOS == "android") && m.benchFn == nil && !benchPrimaryResolved(auditCtx) {
		m.lastAuditSkippedNoDNS.Store(true)
		return
	}
	results := make([]Strategy, len(snapshot))
	alive := make([]bool, len(snapshot))
	upgradedAny := atomic.Bool{}
	auditWorkers := perf.Global().DesyncBenchConcurrency()
	if auditWorkers < poolBenchConcurrency {
		auditWorkers = poolBenchConcurrency
	}
	if len(snapshot) < auditWorkers {
		auditWorkers = len(snapshot)
	}
	sem := make(chan struct{}, auditWorkers)
	var wg sync.WaitGroup

	for i, strat := range snapshot {
		wg.Add(1)
		go func(idx int, s Strategy) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				results[idx] = s
				alive[idx] = true // Keep untouched on cancellation.
				return
			}
			defer func() { <-sem }()

			if s.IsKernelStrategy() && !kernelActive && m.benchFn == nil {
				// Keep verified WinDivert kernel strategies intact when kernel engine is inactive
				// (e.g., non-elevated or -isolated diagnostics) instead of falsely evicting them.
				results[idx] = s
				alive[idx] = true
				return
			}
			probed, ok := m.benchmarkCandidateDual(auditCtx, s)
			if !ok {
				if !kernelActive && runtime.GOOS != "android" && m.benchFn == nil {
					// Without WinDivert active, retain standby fallback entries cleanly in the pool
					// rather than shrinking the seeded 31-strategy catalog down to 16/31 on disk.
					results[idx] = s
					alive[idx] = true
					return
				}
				s.FailCount++
				results[idx] = s
				alive[idx] = false
				return
			}
			if probed.VideoVerified || probed.HTTPVerified || probed.LastMeasuredMs > 0 {
				upgradedAny.Store(true)
			}
			results[idx] = probed
			alive[idx] = true
		}(i, strat)
	}
	wg.Wait()

	if ctx.Err() != nil {
		return
	}

	survivors := make([]Strategy, 0, len(results))
	failedNames := make([]string, 0)
	for i, s := range results {
		if alive[i] {
			survivors = append(survivors, s)
		} else {
			failedNames = append(failedNames, s.Name)
		}
	}
	perf.Global().RecordBatch(len(snapshot), len(survivors), true)
	// Do not purge the entire pool if every single strategy failed transiently (e.g. local network drop).
	if len(survivors) == 0 {
		return
	}

	sortStrategiesByRank(survivors)
	m.mu.Lock()
	now := time.Now()
	for _, fn := range failedNames {
		m.recentlyFailed[fn] = now
	}
	m.pool = survivors
	var syncedActive Strategy
	if len(m.pool) > 0 {
		m.active = m.pool[0]
		syncedActive = m.active
	}
	m.syncActiveToKernelLocked()
	m.mu.Unlock()

	m.notifyActiveChanged(syncedActive)
	if kernelActive || m.benchFn != nil || upgradedAny.Load() {
		m.saveSnapshot()
	}
}

func (m *StrategyPoolManager) benchmarkCandidateDual(ctx context.Context, s Strategy) (Strategy, bool) {
	m.mu.RLock()
	fn := m.benchFn
	dial := m.dialer
	rootCAs := m.rootCAs
	obsVideo := append([]benchTarget(nil), m.observedVideo...)
	m.mu.RUnlock()

	bCtx, cancel := context.WithTimeout(ctx, poolBenchTimeout)
	defer cancel()

	if fn != nil {
		ms, err := fn(bCtx, defaultPoolBenchTargets[0].addr, defaultPoolBenchTargets[0].port, s)
		if err != nil || ms <= 0 {
			return s, false
		}
		s.LastMeasuredMs = ms
		s.FailCount = 0
		return s, true
	}

	dialStrat := s
	if s.IsKernelStrategy() {
		ke := GlobalKernelEngine()
		if !ke.IsActive() {
			return s, false
		}
		// Keep full Strategy on dialStrat so ApplyStrategyIsolated isolates strictly by local srcPort
		// without locking kernelBenchMu or flipping GlobalKernelEngine().SetActiveStrategy().
		dialStrat = s
	}

	const (
		probeTLS13 = iota
		probeTLS12
		probeVideoHTTPS
	)
	resolvedHosts, _ := bCtx.Value(benchResolvedHostsKey{}).(map[string]string)
	probeList := func(targets []benchTarget, limit, mode int) (int64, error) {
		var lastErr error
		tried := 0
		for _, tgt := range targets {
			if tried >= limit || bCtx.Err() != nil {
				break
			}
			tried++
			dialHost := tgt.addr
			if resolvedHosts != nil {
				if ipStr, ok := resolvedHosts[tgt.addr]; ok && ipStr != "" {
					dialHost = ipStr
				}
			}
			if s.IsKernelStrategy() {
				GlobalKernelEngine().AllowTargetDomain(dialHost)
				if tgt.sni != "" {
					GlobalKernelEngine().AllowTargetDomain(tgt.sni)
				}
			}
			perTargetTimeout := 1500 * time.Millisecond
			if runtime.GOOS == "android" {
				perTargetTimeout = 2500 * time.Millisecond
			}
			tCtx, tCancel := context.WithTimeout(bCtx, perTargetTimeout)
			var (
				ms  int64
				err error
			)
			switch mode {
			case probeVideoHTTPS:
				if rootCAs != nil {
					tCtx = WithBenchmarkRootCAs(tCtx, rootCAs)
				}
				ms, err = BenchmarkVideoHTTPSWithDialer(tCtx, dialHost, tgt.port, tgt.sni, dialStrat, dial)
			case probeTLS12:
				ms, err = BenchmarkStrategyTLS12WithSNIDialer(tCtx, dialHost, tgt.port, tgt.sni, dialStrat, dial)
			default:
				ms, err = BenchmarkStrategyWithSNIDialer(tCtx, dialHost, tgt.port, tgt.sni, dialStrat, dial)
			}
			tCancel()
			if err == nil && ms > 0 {
				// Penalize fallback targets so strategies passing primary Shorts/GGC targets rank higher.
				if tried > 1 {
					ms += int64(tried-1) * 150
				}
				return ms, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errors.New("strategy benchmark failed")
		}
		return 0, lastErr
	}

	videoTargets := make([]benchTarget, 0, len(obsVideo)+len(defaultVideoBenchTargets))
	videoTargets = append(videoTargets, obsVideo...)
	videoTargets = append(videoTargets, defaultVideoBenchTargets...)

	var (
		webMs, tls12Ms, videoMs   int64
		webErr, tls12Err, videoErr error
		wg                         sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		webMs, webErr = probeList(defaultPoolBenchTargets, 2, probeTLS13)
	}()
	go func() {
		defer wg.Done()
		tls12Ms, tls12Err = probeList(defaultPoolBenchTargets, 2, probeTLS12)
	}()
	go func() {
		defer wg.Done()
		videoMs, videoErr = probeList(videoTargets, 3, probeVideoHTTPS)
	}()
	wg.Wait()

	if webErr != nil && videoErr != nil && tls12Err != nil {
		return s, false
	}
	s.TLS12Verified = tls12Err == nil
	if tls12Err == nil {
		if webMs <= 0 || tls12Ms > webMs {
			webMs = tls12Ms
		}
	}
	s.FailCount = 0
	if videoErr == nil && videoMs > 0 {
		s.VideoVerified = true
		s.HTTPVerified = true
		s.VideoMeasuredMs = videoMs
		if webMs > 0 {
			s.LastMeasuredMs = webMs
		} else {
			s.LastMeasuredMs = videoMs
		}
		return s, true
	}
	s.VideoVerified = false
	s.HTTPVerified = false
	s.VideoMeasuredMs = 0
	s.LastMeasuredMs = webMs
	return s, true
}

func sortStrategiesByRank(list []Strategy) {
	sort.SliceStable(list, func(i, j int) bool {
		return compareStrategies(list[i], list[j])
	})
}

func isExplicitSmallSplit(s Strategy) bool {
	return s.SplitPos > 0 && s.SplitPos <= 4
}

func effectiveLatencyMs(s Strategy) int64 {
	if s.VideoVerified && s.VideoMeasuredMs > 0 {
		if s.LastMeasuredMs > 0 && s.LastMeasuredMs < s.VideoMeasuredMs {
			return s.LastMeasuredMs
		}
		return s.VideoMeasuredMs
	}
	return s.LastMeasuredMs
}

func effectiveRankLatencyMs(s Strategy) int64 {
	lat := effectiveLatencyMs(s)
	if lat <= 0 {
		return 0
	}
	if s.VideoVerified {
		if !s.IsKernelStrategy() {
			if s.SplitPos <= 0 {
				lat += 55
			} else if s.SplitPos > 4 {
				lat += 25
			}
			// Zero-delay writes coalesce into 1 TCP segment on Windows; penalize d0ms by 41ms so
			// d1ms/d2ms socket strategies rank ahead within 40ms. Kernel and ByeDPI TTL/OOB socket
			// strategies separate segments on the wire natively.
			if s.SplitDelayMs <= 0 && !(s.Disorder && s.FakeTTL > 0) && !s.OOB {
				lat += 41
			}
		}
	}
	return lat
}

func compareStrategies(a, b Strategy) bool {
	if a.FailCount != b.FailCount {
		return a.FailCount < b.FailCount
	}
	if a.HTTPVerified != b.HTTPVerified {
		return a.HTTPVerified
	}
	if a.VideoVerified != b.VideoVerified {
		return a.VideoVerified
	}
	if a.TLS12Verified != b.TLS12Verified {
		return a.TLS12Verified
	}
	aLat := effectiveRankLatencyMs(a)
	bLat := effectiveRankLatencyMs(b)
	aMeas := aLat > 0
	bMeas := bLat > 0
	if aMeas != bMeas {
		return aMeas
	}
	if aMeas && aLat != bLat {
		return aLat < bLat
	}
	if a.VideoVerified {
		if (a.SplitDelayMs >= 1) != (b.SplitDelayMs >= 1) {
			return a.SplitDelayMs >= 1
		}
		if isExplicitSmallSplit(a) != isExplicitSmallSplit(b) {
			return isExplicitSmallSplit(a)
		}
	}
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	return a.Name < b.Name
}
