package router

import (
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"ewwonet/internal/dns"
	"ewwonet/internal/protocols/masque"
)

// ChannelClass identifies an autonomous traffic class with independent transport
// quality tracking and policy boundaries.
type ChannelClass string

const (
	ChannelTelegram ChannelClass = "telegram"
	ChannelYouTube  ChannelClass = "youtube"
	ChannelDiscord  ChannelClass = "discord"
	ChannelAIStrict ChannelClass = "ai_strict"
	ChannelGeneral  ChannelClass = "general"
)

// TransportTool identifies a candidate egress mechanism managed by EwwoNet.
type TransportTool string

const (
	ToolDirect         TransportTool = "direct"
	ToolDesync         TransportTool = "desync"
	ToolTGWS           TransportTool = "tgws"
	ToolTier0Proxy     TransportTool = "tier0_proxy"
	ToolEmergencyProxy TransportTool = "emergency_proxy"
	ToolMASQUE         TransportTool = "masque"
)

const (
	toolBaseCooldown = 15 * time.Second
	toolMaxCooldown  = 120 * time.Second
	toolEWMAlpha     = 0.35
)

var canonicalTools = []TransportTool{
	ToolDesync,
	ToolTGWS,
	ToolTier0Proxy,
	ToolMASQUE,
	ToolEmergencyProxy,
	ToolDirect,
}

var canonicalChannels = []ChannelClass{
	ChannelTelegram,
	ChannelYouTube,
	ChannelDiscord,
	ChannelAIStrict,
	ChannelGeneral,
}

// ToolAvailability describes which transport backends are currently online/usable.
type ToolAvailability struct {
	HasDirect         bool
	HasDesync         bool
	HasTGWS           bool
	HasTier0Proxy     bool
	HasEmergencyProxy bool
	HasMASQUE         bool
}

// IsAvailable reports whether a given transport tool is currently enabled and ready.
func (a ToolAvailability) IsAvailable(tool TransportTool) bool {
	switch tool {
	case ToolDirect:
		return a.HasDirect
	case ToolDesync:
		return a.HasDesync
	case ToolTGWS:
		return a.HasTGWS
	case ToolTier0Proxy:
		return a.HasTier0Proxy
	case ToolEmergencyProxy:
		return a.HasEmergencyProxy
	case ToolMASQUE:
		return a.HasMASQUE
	default:
		return false
	}
}

// ChannelToolStats holds real measured latency, bidirectional throughput, reliability,
// and cooldown state for one (ChannelClass, TransportTool) pair.
type ChannelToolStats struct {
	Tool                TransportTool `json:"tool"`
	PingMs              int           `json:"ping_ms"`
	DownMbps            float64       `json:"down_mbps"`
	UpMbps              float64       `json:"up_mbps"`
	Successes           int64         `json:"successes"`
	Failures            int64         `json:"failures"`
	ConsecutiveFailures int           `json:"consecutive_failures"`
	InCooldown          bool          `json:"in_cooldown"`
	CooldownUntil       time.Time     `json:"cooldown_until,omitempty"`
	LastSuccess         time.Time     `json:"last_success,omitempty"`
	LastFailure         time.Time     `json:"last_failure,omitempty"`
	LastError           string        `json:"last_error,omitempty"`
	Score               float64       `json:"score"`
}

// ChannelToolSnapshot reports the active election and ranked candidates for one channel.
type ChannelToolSnapshot struct {
	Channel     ChannelClass       `json:"channel"`
	ActiveTool  TransportTool      `json:"active_tool"`
	RankedTools []ChannelToolStats `json:"ranked_tools"`
}

// ChannelToolSelector autonomously ranks and selects the fastest healthy transport
// tool per traffic channel while enforcing strict AI and Cloudflare WARP isolation.
type ChannelToolSelector struct {
	mu    sync.RWMutex
	stats map[ChannelClass]map[TransportTool]*ChannelToolStats
	nowFn func() time.Time
}

// NewChannelToolSelector creates a ChannelToolSelector with initialized channel tables.
func NewChannelToolSelector() *ChannelToolSelector {
	return &ChannelToolSelector{
		stats: make(map[ChannelClass]map[TransportTool]*ChannelToolStats),
		nowFn: time.Now,
	}
}

// SetNowFuncForTest overrides the clock for deterministic cooldown/recovery tests.
func (s *ChannelToolSelector) SetNowFuncForTest(fn func() time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.nowFn = time.Now
		return
	}
	s.nowFn = fn
}

// ResolveChannelClass maps a destination host and process name to its autonomous channel class.
func ResolveChannelClass(host, appName string) ChannelClass {
	if isStrictAIChannelTarget(host, appName) {
		return ChannelAIStrict
	}
	if dns.IsTelegramTarget(host, appName) {
		return ChannelTelegram
	}
	appLower := strings.ToLower(strings.TrimSpace(appName))
	if dns.IsYouTubeDomain(host) || dns.IsGoogleVideoDomain(host) || strings.Contains(appLower, "youtube") {
		return ChannelYouTube
	}
	if dns.IsDiscordDomain(host) || strings.Contains(appLower, "discord") {
		return ChannelDiscord
	}
	return ChannelGeneral
}

func isStrictAIChannelTarget(host, appName string) bool {
	if strings.Contains(strings.ToLower(strings.TrimSpace(host)), "antigravity") ||
		dns.IsAntigravityHost(host) ||
		dns.IsAntigravityApp(appName) ||
		dns.IsGoogleAIHost(host) ||
		dns.IsGoogleAuthHost(host) ||
		dns.IsAIRegionRestrictedHost(host) ||
		dns.IsAIDomain(host) ||
		dns.IsStrictOverseasApp(appName) {
		return true
	}
	return false
}

// IsToolAllowed enforces hard security/compliance boundaries independent of speed scores:
// - ChannelAIStrict allows ONLY Tier 0 or Emergency overseas proxies (never MASQUE/WARP, TGWS, desync, or direct).
// - MASQUE/WARP is strictly forbidden for any host/app matched by masque.IsIsolatedFromWARP or AI/Google rules.
// - TGWS is scoped exclusively to Telegram channels.
func IsToolAllowed(ch ChannelClass, tool TransportTool, host, appName string) bool {
	if ch == ChannelAIStrict || isStrictAIChannelTarget(host, appName) {
		return tool == ToolTier0Proxy || tool == ToolEmergencyProxy
	}
	if tool == ToolMASQUE {
		if masque.IsIsolatedFromWARP(host, appName) || (host != "" && dns.IsGoogleSearchOrWorkspaceHost(host)) {
			return false
		}
	}
	if tool == ToolTGWS && ch != ChannelTelegram {
		return false
	}
	return true
}

func baseChannelPriority(ch ChannelClass, tool TransportTool) float64 {
	switch ch {
	case ChannelTelegram:
		switch tool {
		case ToolTGWS:
			return 950
		case ToolTier0Proxy:
			return 860
		case ToolMASQUE:
			return 760
		case ToolDesync:
			return 640
		case ToolEmergencyProxy:
			return 400
		case ToolDirect:
			return 120
		}
	case ChannelYouTube:
		switch tool {
		case ToolDesync:
			return 920
		case ToolTier0Proxy:
			return 880
		case ToolMASQUE:
			return 760
		case ToolEmergencyProxy:
			return 400
		case ToolDirect:
			return 100
		}
	case ChannelDiscord:
		switch tool {
		case ToolDesync:
			return 920
		case ToolTier0Proxy:
			return 880
		case ToolMASQUE:
			return 780
		case ToolEmergencyProxy:
			return 400
		case ToolDirect:
			return 100
		}
	case ChannelAIStrict:
		switch tool {
		case ToolTier0Proxy:
			return 950
		case ToolEmergencyProxy:
			return 400
		}
	case ChannelGeneral:
		fallthrough
	default:
		switch tool {
		case ToolTier0Proxy:
			return 940
		case ToolDesync:
			return 820
		case ToolMASQUE:
			return 740
		case ToolEmergencyProxy:
			return 400
		case ToolDirect:
			return 200
		}
	}
	return -1000
}

// scoreTool computes a deterministic utility score balancing channel preference,
// measured bidirectional throughput (download & upload Mbps), and latency.
func scoreTool(ch ChannelClass, tool TransportTool, st *ChannelToolStats) float64 {
	score := baseChannelPriority(ch, tool)
	if st == nil {
		return score
	}
	if st.PingMs > 0 {
		pingCap := st.PingMs
		if pingCap > 2000 {
			pingCap = 2000
		}
		score -= float64(pingCap) * 0.25
	}

	down := st.DownMbps
	up := st.UpMbps
	if down > 0 && up > 0 {
		minSpeed := math.Min(down, up)
		avgSpeed := (down + up) * 0.5
		if minSpeed > 150 {
			minSpeed = 150
		}
		if avgSpeed > 150 {
			avgSpeed = 150
		}
		score += minSpeed*4.0 + avgSpeed*2.0
	} else if down > 0 || up > 0 {
		single := math.Max(down, up)
		if single > 150 {
			single = 150
		}
		score += single * 2.4
	}
	return math.Round(score*100) / 100
}

func (s *ChannelToolSelector) ensureStatsLocked(ch ChannelClass, tool TransportTool) *ChannelToolStats {
	m, ok := s.stats[ch]
	if !ok {
		m = make(map[TransportTool]*ChannelToolStats)
		s.stats[ch] = m
	}
	st, ok := m[tool]
	if !ok {
		st = &ChannelToolStats{Tool: tool}
		m[tool] = st
	}
	return st
}

// RecordSuccess updates EWMA latency and bidirectional throughput for (ch, tool)
// and clears any failure streak or cooldown. Pass <=0 for downMbps/upMbps when only
// connection handshake latency was observed so existing speed metrics are preserved.
func (s *ChannelToolSelector) RecordSuccess(ch ChannelClass, tool TransportTool, pingMs int, downMbps, upMbps float64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn()
	st := s.ensureStatsLocked(ch, tool)
	st.Successes++
	st.ConsecutiveFailures = 0
	st.CooldownUntil = time.Time{}
	st.LastSuccess = now
	st.LastError = ""

	if pingMs > 0 {
		if st.PingMs <= 0 {
			st.PingMs = pingMs
		} else {
			st.PingMs = int(math.Round((1.0-toolEWMAlpha)*float64(st.PingMs) + toolEWMAlpha*float64(pingMs)))
			if st.PingMs < 1 {
				st.PingMs = 1
			}
		}
	}
	if downMbps > 0 {
		if st.DownMbps <= 0 {
			st.DownMbps = downMbps
		} else {
			st.DownMbps = (1.0-toolEWMAlpha)*st.DownMbps + toolEWMAlpha*downMbps
		}
	}
	if upMbps > 0 {
		if st.UpMbps <= 0 {
			st.UpMbps = upMbps
		} else {
			st.UpMbps = (1.0-toolEWMAlpha)*st.UpMbps + toolEWMAlpha*upMbps
		}
	}
}

// RecordFailure records a failed attempt on (ch, tool) and applies deterministic
// exponential backoff cooldown (15s -> 30s -> 60s -> 120s).
func (s *ChannelToolSelector) RecordFailure(ch ChannelClass, tool TransportTool, err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFn()
	st := s.ensureStatsLocked(ch, tool)
	st.Failures++
	st.ConsecutiveFailures++
	st.LastFailure = now
	if err != nil {
		st.LastError = err.Error()
	}
	// Dampen stale speed/latency estimates so unhealthy tools yield cleanly.
	if st.DownMbps > 0 {
		st.DownMbps *= 0.5
	}
	if st.UpMbps > 0 {
		st.UpMbps *= 0.5
	}
	if st.PingMs < 400 {
		st.PingMs = 400
	} else if st.PingMs < 2000 {
		st.PingMs *= 2
		if st.PingMs > 2000 {
			st.PingMs = 2000
		}
	}

	shift := st.ConsecutiveFailures - 1
	if shift > 3 {
		shift = 3
	}
	cd := toolBaseCooldown << uint(shift)
	if cd > toolMaxCooldown {
		cd = toolMaxCooldown
	}
	st.CooldownUntil = now.Add(cd)
}

// IsToolInCooldown reports whether (ch, tool) is currently in an active failure cooldown.
func (s *ChannelToolSelector) IsToolInCooldown(ch ChannelClass, tool TransportTool) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	chStats := s.stats[ch]
	if chStats == nil {
		return false
	}
	st := chStats[tool]
	return st != nil && !st.CooldownUntil.IsZero() && s.nowFn().Before(st.CooldownUntil)
}

// BestTool selects the highest-scoring available, allowed, non-cooled-down tool
// for the given channel, target host, and app name. If all eligible tools are in
// cooldown, it selects the tool whose cooldown expires soonest.
func (s *ChannelToolSelector) BestTool(ch ChannelClass, host, appName string, avail ToolAvailability) TransportTool {
	ranked := s.RankedTools(ch, host, appName, avail)
	if len(ranked) == 0 {
		return ""
	}
	return ranked[0]
}

// RankedTools returns all available and policy-allowed tools for (ch, host, appName)
// ordered from best candidate first (healthy tools ranked by score, followed by
// cooled-down tools sorted by earliest expiry then score).
func (s *ChannelToolSelector) RankedTools(ch ChannelClass, host, appName string, avail ToolAvailability) []TransportTool {
	type cand struct {
		tool       TransportTool
		inCooldown bool
		cdUntil    time.Time
		score      float64
	}

	now := time.Now()
	var cands []cand

	if s != nil {
		s.mu.RLock()
		now = s.nowFn()
		chStats := s.stats[ch]
		for _, tool := range canonicalTools {
			if !avail.IsAvailable(tool) || !IsToolAllowed(ch, tool, host, appName) {
				continue
			}
			var st *ChannelToolStats
			if chStats != nil {
				st = chStats[tool]
			}
			inCD := st != nil && !st.CooldownUntil.IsZero() && now.Before(st.CooldownUntil)
			var cdUntil time.Time
			if st != nil {
				cdUntil = st.CooldownUntil
			}
			cands = append(cands, cand{
				tool:       tool,
				inCooldown: inCD,
				cdUntil:    cdUntil,
				score:      scoreTool(ch, tool, st),
			})
		}
		s.mu.RUnlock()
	} else {
		for _, tool := range canonicalTools {
			if !avail.IsAvailable(tool) || !IsToolAllowed(ch, tool, host, appName) {
				continue
			}
			cands = append(cands, cand{
				tool:  tool,
				score: scoreTool(ch, tool, nil),
			})
		}
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].inCooldown != cands[j].inCooldown {
			return !cands[i].inCooldown
		}
		if cands[i].inCooldown && !cands[i].cdUntil.Equal(cands[j].cdUntil) {
			return cands[i].cdUntil.Before(cands[j].cdUntil)
		}
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return string(cands[i].tool) < string(cands[j].tool)
	})

	out := make([]TransportTool, len(cands))
	for i, c := range cands {
		out[i] = c.tool
	}
	return out
}

// Snapshot returns the current active election and per-tool telemetry across all channels.
func (s *ChannelToolSelector) Snapshot(avail ToolAvailability) []ChannelToolSnapshot {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.nowFn()
	snapshots := make([]ChannelToolSnapshot, 0, len(canonicalChannels))
	for _, ch := range canonicalChannels {
		chStats := s.stats[ch]
		var ranked []ChannelToolStats
		for _, tool := range canonicalTools {
			if !avail.IsAvailable(tool) || !IsToolAllowed(ch, tool, "", "") {
				continue
			}
			var copySt ChannelToolStats
			if chStats != nil && chStats[tool] != nil {
				copySt = *chStats[tool]
			} else {
				copySt = ChannelToolStats{Tool: tool}
			}
			copySt.Tool = tool
			copySt.InCooldown = !copySt.CooldownUntil.IsZero() && now.Before(copySt.CooldownUntil)
			copySt.Score = scoreTool(ch, tool, &copySt)
			ranked = append(ranked, copySt)
		}

		sort.SliceStable(ranked, func(i, j int) bool {
			if ranked[i].InCooldown != ranked[j].InCooldown {
				return !ranked[i].InCooldown
			}
			if ranked[i].InCooldown && !ranked[i].CooldownUntil.Equal(ranked[j].CooldownUntil) {
				return ranked[i].CooldownUntil.Before(ranked[j].CooldownUntil)
			}
			if ranked[i].Score != ranked[j].Score {
				return ranked[i].Score > ranked[j].Score
			}
			return string(ranked[i].Tool) < string(ranked[j].Tool)
		})

		var active TransportTool
		if len(ranked) > 0 {
			active = ranked[0].Tool
		}
		snapshots = append(snapshots, ChannelToolSnapshot{
			Channel:     ch,
			ActiveTool:  active,
			RankedTools: ranked,
		})
	}
	return snapshots
}
