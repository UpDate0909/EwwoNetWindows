package desync

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Strategy defines TLS record splitting, TCP segmentation, and WinDivert kernel packet
// manipulation parameters for DPI desynchronization.
type Strategy struct {
	ID              int    `json:"id"`
	Name            string `json:"name"`
	Type            int    `json:"type"`
	Engine          string `json:"engine,omitempty"`
	SplitPos        int    `json:"split_pos"`
	SplitDelayMs    int    `json:"split_delay_ms"`
	FakeTTL         int    `json:"fake_ttl"`
	AutoTTL         bool   `json:"auto_ttl,omitempty"`
	BadSum          bool   `json:"badsum,omitempty"`
	FakeSeqOffset   int    `json:"fake_seq_offset,omitempty"`
	WindowSize      int    `json:"window_size,omitempty"`
	MultiSplit      int    `json:"multi_split,omitempty"`
	MultiDisorder   bool   `json:"multi_disorder,omitempty"`
	FakeTLS         bool   `json:"fake_tls,omitempty"`
	TLSRecPos       int    `json:"tls_rec_pos"`
	Disorder        bool   `json:"disorder"`
	OOB             bool   `json:"oob,omitempty"`
	Score           int    `json:"score"`
	LastMeasuredMs  int64  `json:"last_measured_ms,omitempty"`
	VideoVerified   bool   `json:"video_verified,omitempty"`
	HTTPVerified    bool   `json:"http_verified,omitempty"`
	VideoMeasuredMs int64  `json:"video_measured_ms,omitempty"`
	FailCount       int    `json:"fail_count,omitempty"`
	TLS12Verified   bool   `json:"tls12_verified,omitempty"`
}

// KernelStrategies returns WinDivert 2.2 kernel packet-desync strategies supporting
// autottl, fake TTL, badsum, TCP seq/ack shift, multisplit, multidisorder, fake TLS, and window scaling.
func KernelStrategies() []Strategy {
	return []Strategy{
		{
			ID:            722,
			Name:          "WD-TTL2-FakeTLS-Seq10K-MD-S2",
			Type:          7,
			Engine:        "windivert",
			FakeTTL:       2,
			FakeSeqOffset: -10000,
			FakeTLS:       true,
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      2,
			SplitDelayMs:  0,
			TLSRecPos:     -201,
			Score:         99,
		},
		{
			ID:            720,
			Name:          "WD-TTL2-FakeTLS-Seq64K-MD-S2",
			Type:          7,
			Engine:        "windivert",
			FakeTTL:       2,
			FakeSeqOffset: -65536,
			FakeTLS:       true,
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      2,
			SplitDelayMs:  0,
			TLSRecPos:     -201,
			Score:         98,
		},
		{
			ID:            721,
			Name:          "WD-TTL1-FakeTLS-Seq64K-MD-S2",
			Type:          7,
			Engine:        "windivert",
			FakeTTL:       1,
			FakeSeqOffset: -65536,
			FakeTLS:       true,
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      2,
			SplitDelayMs:  0,
			TLSRecPos:     -201,
			Score:         97,
		},
		{
			ID:            702,
			Name:          "WD-AutoTTL-FakeTLS-SeqOffset-MultiDisorder",
			Type:          7,
			Engine:        "windivert",
			AutoTTL:       true,
			FakeTTL:       4,
			FakeSeqOffset: -65536,
			FakeTLS:       true,
			MultiSplit:    3,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      2,
			TLSRecPos:     -201,
			Score:         96,
		},
		{
			ID:            723,
			Name:          "WD-TTL2-FakeTLS-Seq64K-Win256-MD-S2",
			Type:          7,
			Engine:        "windivert",
			FakeTTL:       2,
			FakeSeqOffset: -65536,
			FakeTLS:       true,
			WindowSize:    256,
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      2,
			SplitDelayMs:  0,
			TLSRecPos:     -201,
			Score:         95,
		},
		{
			ID:            700,
			Name:          "WD-NoFake-MultiDisorder-S2",
			Type:          7,
			Engine:        "windivert",
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      2,
			SplitDelayMs:  0,
			TLSRecPos:     -201,
			Score:         94,
		},
		{
			ID:            717,
			Name:          "WD-NoFake-MultiDisorder-S1",
			Type:          7,
			Engine:        "windivert",
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      1,
			SplitDelayMs:  0,
			TLSRecPos:     -104,
			Score:         93,
		},
		{
			ID:            718,
			Name:          "WD-NoFake-Win256-MultiDisorder",
			Type:          7,
			Engine:        "windivert",
			WindowSize:    256,
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      2,
			SplitDelayMs:  0,
			TLSRecPos:     -201,
			Score:         92,
		},
		{
			ID:            701,
			Name:          "WD-AutoTTL-FakeTLS-BadSum-MultiSplit2",
			Type:          7,
			Engine:        "windivert",
			AutoTTL:       true,
			FakeTTL:       4,
			BadSum:        true,
			FakeTLS:       true,
			MultiSplit:    3,
			SplitPos:      2,
			SplitDelayMs:  0,
			TLSRecPos:     -201,
			Score:         91,
		},
		{
			ID:            703,
			Name:          "WD-BadSum-FakeTLS-MultiDisorder-Split1",
			Type:          7,
			Engine:        "windivert",
			AutoTTL:       true,
			BadSum:        true,
			FakeTLS:       true,
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      1,
			TLSRecPos:     -104,
			Score:         93,
		},
		{
			ID:            704,
			Name:          "WD-TTL4-FakeTLS-SeqAck-MultiSplit",
			Type:          7,
			Engine:        "windivert",
			FakeTTL:       4,
			FakeSeqOffset: -10000,
			FakeTLS:       true,
			MultiSplit:    3,
			SplitPos:      2,
			TLSRecPos:     -104,
			Score:         92,
		},
		{
			ID:            705,
			Name:          "WD-WinSize-AutoTTL-FakeTLS-BadSum",
			Type:          7,
			Engine:        "windivert",
			AutoTTL:       true,
			FakeTTL:       5,
			BadSum:        true,
			FakeTLS:       true,
			WindowSize:    256,
			MultiSplit:    3,
			SplitPos:      2,
			TLSRecPos:     -201,
			Score:         91,
		},
		{
			ID:            706,
			Name:          "WD-TTL6-BadSum-FakeTLS-SeqOffset",
			Type:          7,
			Engine:        "windivert",
			FakeTTL:       6,
			BadSum:        true,
			FakeSeqOffset: -65536,
			FakeTLS:       true,
			MultiSplit:    3,
			SplitPos:      1,
			TLSRecPos:     -202,
			Score:         90,
		},
		{
			ID:            707,
			Name:          "WD-TTL3-FakeTLS-MultiDisorder-SNIMid",
			Type:          7,
			Engine:        "windivert",
			FakeTTL:       3,
			FakeTLS:       true,
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      -1,
			TLSRecPos:     -104,
			Score:         89,
		},
		{
			ID:            708,
			Name:          "WD-WinSize40-MultiDisorder-SNI2B",
			Type:          7,
			Engine:        "windivert",
			AutoTTL:       true,
			FakeTLS:       true,
			BadSum:        true,
			WindowSize:    40,
			MultiSplit:    4,
			MultiDisorder: true,
			Disorder:      true,
			SplitPos:      2,
			TLSRecPos:     -202,
			Score:         88,
		},
	}
}

// IsKernelStrategy reports whether s configures WinDivert kernel packet techniques
// that require the Windows WinDivert driver (as opposed to unprivileged Engine: "socket"
// ByeDPI TTL disorder / MSG_OOB / TLS-record desync).
func (s Strategy) IsKernelStrategy() bool {
	engine := strings.ToLower(strings.TrimSpace(s.Engine))
	if engine == "windivert" {
		return true
	}
	if engine == "socket" {
		return false
	}
	return s.AutoTTL || s.FakeTTL > 0 || s.BadSum || s.FakeSeqOffset != 0 ||
		s.WindowSize > 0 || s.MultiSplit > 0 || s.MultiDisorder || s.FakeTLS
}

// DefaultStrategies returns built-in proven TLS record + TCP segment desync strategies,
// including WinDivert 2.2 kernel packet techniques and pure-Go socket multi-record fallbacks.
func DefaultStrategies() []Strategy {
	return []Strategy{
		{
			ID:           201,
			Name:         "TLSRec-SNI1B+Split-2-d1ms",
			Type:         6,
			SplitPos:     2,
			SplitDelayMs: 1,
			FakeTTL:      0,
			TLSRecPos:    -201,
			Disorder:     false,
			Score:        68,
		},
		{
			ID:           205,
			Name:         "TLSRec-SNI1B+Split-2-d2ms",
			Type:         6,
			SplitPos:     2,
			SplitDelayMs: 2,
			FakeTTL:      0,
			TLSRecPos:    -201,
			Disorder:     false,
			Score:        67,
		},
		{
			ID:           203,
			Name:         "TLSRec-SNI1B+Split-1-d1ms",
			Type:         6,
			SplitPos:     1,
			SplitDelayMs: 1,
			FakeTTL:      0,
			TLSRecPos:    -201,
			Disorder:     false,
			Score:        66,
		},
		{
			ID:           208,
			Name:         "TLSRec-SNI1B+Split-1-d2ms",
			Type:         6,
			SplitPos:     1,
			SplitDelayMs: 2,
			FakeTTL:      0,
			TLSRecPos:    -201,
			Disorder:     false,
			Score:        65,
		},
		{
			ID:           212,
			Name:         "TLSRec-SNI4B+Split-1-d1ms",
			Type:         6,
			SplitPos:     1,
			SplitDelayMs: 1,
			FakeTTL:      0,
			TLSRecPos:    -204,
			Disorder:     false,
			Score:        62,
		},
		{
			ID:           206,
			Name:         "TLSRec-SNI2B+Split-1-d1ms",
			Type:         6,
			SplitPos:     1,
			SplitDelayMs: 1,
			FakeTTL:      0,
			TLSRecPos:    -202,
			Disorder:     false,
			Score:        61,
		},
		{
			ID:           207,
			Name:         "TLSRec-SNI2B+Split-2-d1ms",
			Type:         6,
			SplitPos:     2,
			SplitDelayMs: 1,
			FakeTTL:      0,
			TLSRecPos:    -202,
			Disorder:     false,
			Score:        60,
		},
		{
			ID:           25,
			Name:         "TLSRec-SNIMid+Split-2-d1ms",
			Type:         6,
			SplitPos:     2,
			SplitDelayMs: 1,
			FakeTTL:      0,
			TLSRecPos:    -104,
			Disorder:     false,
			Score:        50,
		},
		{
			ID:           29,
			Name:         "TLSRec-SNIMid+Split-3-d2ms",
			Type:         6,
			SplitPos:     3,
			SplitDelayMs: 2,
			FakeTTL:      0,
			TLSRecPos:    -104,
			Disorder:     false,
			Score:        49,
		},
		{
			ID:           31,
			Name:         "TLSRec-SNIMid+Split-5-d1ms",
			Type:         6,
			SplitPos:     5,
			SplitDelayMs: 1,
			FakeTTL:      0,
			TLSRecPos:    -104,
			Disorder:     false,
			Score:        48,
		},
	}
}

// PresetToStrategy maps a human-readable desync preset name to a Strategy configuration.
func PresetToStrategy(preset string) Strategy {
	p := strings.ToLower(strings.TrimSpace(preset))
	defaults := DefaultStrategies()
	for _, s := range defaults {
		if strings.EqualFold(s.Name, p) {
			return s
		}
	}
	byName := func(target string) Strategy {
		for _, s := range defaults {
			if s.Name == target {
				return s
			}
		}
		return defaults[0]
	}
	switch p {
	case "split-3-d2ms":
		return byName("TLSRec-SNIMid+Split-3-d2ms")
	case "split-5-d1ms":
		return byName("TLSRec-SNIMid+Split-5-d1ms")
	case "split-fake-oob", "split-2-d1ms", "split-1-d1ms", "":
		return defaults[0]
	default:
		return defaults[0]
	}
}

// LoadStrategies reads a JSON array of strategies from path (e.g. data/working_desync_strategies.json).
func LoadStrategies(path string) ([]Strategy, error) {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "working_desync_strategies.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultStrategies(), nil
		}
		return nil, fmt.Errorf("read strategies %s: %w", path, err)
	}
	var list []Strategy
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("parse strategies %s: %w", path, err)
	}
	if len(list) == 0 {
		return DefaultStrategies(), nil
	}
	return list, nil
}

// LoadActiveStrategy reads a single active Strategy JSON object from path.
func LoadActiveStrategy(path string) (Strategy, error) {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "working_desync_strategy.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultStrategies()[0], nil
		}
		return Strategy{}, fmt.Errorf("read active strategy %s: %w", path, err)
	}
	var s Strategy
	if err := json.Unmarshal(data, &s); err != nil {
		return Strategy{}, fmt.Errorf("parse active strategy %s: %w", path, err)
	}
	if s.Name == "" && s.SplitPos == 0 && s.TLSRecPos == 0 {
		return DefaultStrategies()[0], nil
	}
	return s, nil
}

// SaveActiveStrategy atomically saves the selected Strategy to path.
func SaveActiveStrategy(path string, s Strategy) error {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "working_desync_strategy.json")
	}
	payload, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal strategy: %w", err)
	}
	payload = append(payload, '\n')
	return writeFileAtomic(path, payload, ".strategy_*.tmp")
}

// SaveStrategies atomically saves the strategy pool slice to path.
func SaveStrategies(path string, list []Strategy) error {
	if strings.TrimSpace(path) == "" {
		path = filepath.Join("data", "working_desync_strategies.json")
	}
	if list == nil {
		list = []Strategy{}
	}
	payload, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal strategies: %w", err)
	}
	payload = append(payload, '\n')
	return writeFileAtomic(path, payload, ".strategies_*.tmp")
}

func writeFileAtomic(path string, payload []byte, tempPattern string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create strategy dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return fmt.Errorf("create temp strategy: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// GenerateCandidateStrategies returns a deterministic catalog of 120+ valid WinDivert 2.2
// kernel packet strategies and TLS/TCP socket desync strategies.
func GenerateCandidateStrategies() []Strategy {
	type stratKey struct {
		engine        string
		autoTTL       bool
		fakeTTL       int
		badSum        bool
		fakeSeqOffset int
		windowSize    int
		multiSplit    int
		multiDisorder bool
		fakeTLS       bool
		tlsRecPos     int
		splitPos      int
		splitDelayMs  int
		disorder      bool
		oob           bool
	}

	defaults := DefaultStrategies()
	out := make([]Strategy, 0, 512)
	seen := make(map[stratKey]struct{}, 512)

	addUnique := func(s Strategy) {
		k := stratKey{
			engine:        strings.ToLower(strings.TrimSpace(s.Engine)),
			autoTTL:       s.AutoTTL,
			fakeTTL:       s.FakeTTL,
			badSum:        s.BadSum,
			fakeSeqOffset: s.FakeSeqOffset,
			windowSize:    s.WindowSize,
			multiSplit:    s.MultiSplit,
			multiDisorder: s.MultiDisorder,
			fakeTLS:       s.FakeTLS,
			tlsRecPos:     s.TLSRecPos,
			splitPos:      s.SplitPos,
			splitDelayMs:  s.SplitDelayMs,
			disorder:      s.Disorder,
			oob:           s.OOB,
		}
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		out = append(out, s)
	}

	for _, ks := range KernelStrategies() {
		addUnique(ks)
	}
	for _, d := range defaults {
		addUnique(d)
	}

	// Unprivileged ByeDPI-class socket strategies (Engine: "socket") using IP_TTL/IPV6_UNICAST_HOPS
	// Disorder and (on Unix/Android) MSG_OOB + TLS record / split segmentation, requiring zero root.
	// On Android over Wi-Fi/carrier NAT, Hop 1 is the local router (192.168.x.1), so FakeTTL=1 expires
	// before reaching ISP DPI; enforce FakeTTL >= 2 on Android.
	sockID := 4200
	sockTTLs := []int{2, 3, 1, 4}
	if runtime.GOOS == "android" {
		sockTTLs = []int{2, 3, 4}
	}
	for _, ttl := range sockTTLs {
		for _, recPos := range []int{-201, -104, 0} {
			for _, sp := range []int{2, 1, -1} {
				score := 64
				if ttl == 2 || ttl == 3 {
					score++
				}
				if recPos == -201 {
					score++
				}
				recName := fmt.Sprintf("R%d", recPos)
				if recPos == 0 {
					recName = "NoRec"
				}
				addUnique(Strategy{
					ID:           sockID,
					Name:         fmt.Sprintf("Sock-TTL%d-Dis+%s-S%d-d1ms", ttl, recName, sp),
					Type:         6,
					Engine:       "socket",
					FakeTTL:      ttl,
					Disorder:     true,
					TLSRecPos:    recPos,
					SplitPos:     sp,
					SplitDelayMs: 1,
					Score:        score,
				})
				sockID++
			}
		}
	}
	if supportsSocketOOB() {
		for _, recPos := range []int{-201, -104, 0} {
			for _, sp := range []int{1, 2, -1} {
				recName := fmt.Sprintf("R%d", recPos)
				if recPos == 0 {
					recName = "NoRec"
				}
				addUnique(Strategy{
					ID:           sockID,
					Name:         fmt.Sprintf("Sock-OOB+%s-S%d-d1ms", recName, sp),
					Type:         6,
					Engine:       "socket",
					OOB:          true,
					TLSRecPos:    recPos,
					SplitPos:     sp,
					SplitDelayMs: 1,
					Score:        64,
				})
				sockID++
			}
		}
		sockOOBTTLs := []int{2, 3, 1}
		if runtime.GOOS == "android" {
			sockOOBTTLs = []int{2, 3}
		}
		for _, ttl := range sockOOBTTLs {
			for _, recPos := range []int{-201, -104} {
				for _, sp := range []int{1, 2} {
					addUnique(Strategy{
						ID:           sockID,
						Name:         fmt.Sprintf("Sock-TTL%d-DisOOB+R%d-S%d-d1ms", ttl, recPos, sp),
						Type:         6,
						Engine:       "socket",
						FakeTTL:      ttl,
						Disorder:     true,
						OOB:          true,
						TLSRecPos:    recPos,
						SplitPos:     sp,
						SplitDelayMs: 1,
						Score:        63,
					})
					sockID++
				}
			}
		}
	}

	// Expand kernel WinDivert 2.2 strategies across TTL/AutoTTL, BadSum, SeqOffset, MultiSplit/MultiDisorder, WindowSize.
	kernelID := 800
	ttls := []int{0, 3, 4, 5, 6, 7}
	seqOffsets := []int{0, -10000, -65536}
	winSizes := []int{0, 40, 256}
	for _, ttl := range ttls {
		for _, badSum := range []bool{true, false} {
			for _, seqOff := range seqOffsets {
				if ttl == 0 && !badSum && seqOff == 0 {
					continue
				}
				for _, mDisorder := range []bool{false, true} {
					for _, splitPos := range []int{1, 2, -1} {
						for _, ws := range winSizes {
							if ws > 0 && (seqOff != 0 || splitPos == -1) {
								continue
							}
							auto := ttl == 0
							effTTL := ttl
							if auto {
								effTTL = 4
							}
							name := fmt.Sprintf("WD-%s", map[bool]string{true: "AutoTTL", false: fmt.Sprintf("TTL%d", ttl)}[auto])
							if badSum {
								name += "-BadSum"
							}
							if seqOff != 0 {
								name += fmt.Sprintf("-Seq%d", seqOff)
							}
							if ws > 0 {
								name += fmt.Sprintf("-Win%d", ws)
							}
							if mDisorder {
								name += fmt.Sprintf("-MultiDis-S%d", splitPos)
							} else {
								name += fmt.Sprintf("-MultiSplit-S%d", splitPos)
							}
							score := 86
							if auto {
								score += 3
							}
							if badSum {
								score += 2
							}
							if seqOff != 0 {
								score += 1
							}
							if mDisorder {
								score += 1
							}
							addUnique(Strategy{
								ID:            kernelID,
								Name:          name,
								Type:          7,
								Engine:        "windivert",
								AutoTTL:       auto,
								FakeTTL:       effTTL,
								BadSum:        badSum,
								FakeSeqOffset: seqOff,
								WindowSize:    ws,
								MultiSplit:    3,
								MultiDisorder: mDisorder,
								Disorder:      mDisorder,
								FakeTLS:       true,
								SplitPos:      splitPos,
								TLSRecPos:     -201,
								Score:         score,
							})
							kernelID++
						}
					}
				}
			}
		}
	}

	tlsRecPositions := []int{-104, -80, -40, 0, 5, 24}
	splitPositions := []int{1, 2, 3, 5, 8, 12, 16, -1}
	splitDelays := []int{0, 1, 2, 4}
	modes := []struct {
		disorder bool
		oob      bool
		tag      string
		bonus    int
	}{
		{false, false, "", 4},
		{true, false, "+Dis", 3},
		{false, true, "+OOB", 2},
		{true, true, "+DisOOB", 1},
	}

	formatName := func(recPos, splitPos, delayMs int, modeTag string) string {
		recLabel := fmt.Sprintf("TLSRec%d", recPos)
		switch recPos {
		case -201:
			recLabel = "TLSRec-SNI1B"
		case -202:
			recLabel = "TLSRec-SNI2B"
		case -204:
			recLabel = "TLSRec-SNI4B"
		case -104:
			recLabel = "TLSRec-SNIMid"
		case 0:
			recLabel = "NoTLSRec"
		}
		splitLabel := fmt.Sprintf("Split-%d", splitPos)
		if splitPos <= 0 {
			splitLabel = "Split-SNIMid"
		}
		return fmt.Sprintf("%s+%s-d%dms%s", recLabel, splitLabel, delayMs, modeTag)
	}

	nextID := 500
	// Seed clean non-disorder SNI chunked multi-record strategies first (Split-2 achieves 4/4 on live GGC
	// including rr2---sn-aj5go5-53, followed closely by Split-1; +Disorder is deprioritized).
	for _, m := range modes[:2] {
		for _, recPos := range []int{-201, -202, -204} {
			for _, splitPos := range []int{2, 1, -1, 3, 5} {
				for _, delayMs := range splitDelays {
					score := 56 + m.bonus
					if recPos == -201 {
						score += 4
					} else if recPos == -202 {
						score += 2
					}
					switch splitPos {
					case 2:
						score += 4
					case 1:
						score += 2
					case 3:
						score += 1
					case -1:
						score -= 4
					}
					if delayMs >= 1 && delayMs <= 2 {
						score += 1
					} else if delayMs == 0 {
						score -= 1
					}
					if m.disorder {
						score -= 6
					}
					s := Strategy{
						ID:           nextID,
						Name:         formatName(recPos, splitPos, delayMs, m.tag),
						Type:         6,
						SplitPos:     splitPos,
						SplitDelayMs: delayMs,
						FakeTTL:      0,
						TLSRecPos:    recPos,
						Disorder:     m.disorder,
						OOB:          m.oob,
						Score:        score,
					}
					before := len(out)
					addUnique(s)
					if len(out) > before {
						nextID++
					}
				}
			}
		}
	}

	nextID = 100
	// Seed core SNI-midpoint variants across all SplitDelayMs values.
	for _, splitPos := range []int{1, 2, 3, 5, -1} {
		for _, delayMs := range splitDelays {
			for _, m := range modes[:2] {
				s := Strategy{
					ID:           nextID,
					Name:         formatName(-104, splitPos, delayMs, m.tag),
					Type:         6,
					SplitPos:     splitPos,
					SplitDelayMs: delayMs,
					FakeTTL:      0,
					TLSRecPos:    -104,
					Disorder:     m.disorder,
					OOB:          m.oob,
					Score:        45 + m.bonus,
				}
				before := len(out)
				addUnique(s)
				if len(out) > before {
					nextID++
				}
			}
		}
	}

	for rIdx, recPos := range tlsRecPositions {
		for sIdx, splitPos := range splitPositions {
			for mIdx, m := range modes {
				delayMs := splitDelays[(rIdx+sIdx+mIdx)%len(splitDelays)]
				score := 40 + m.bonus
				if recPos == -104 {
					score += 4
				} else if recPos < 0 {
					score += 2
				}
				if splitPos > 0 && splitPos <= 5 {
					score += 2
				}
				s := Strategy{
					ID:           nextID,
					Name:         formatName(recPos, splitPos, delayMs, m.tag),
					Type:         6,
					SplitPos:     splitPos,
					SplitDelayMs: delayMs,
					FakeTTL:      0,
					TLSRecPos:    recPos,
					Disorder:     m.disorder,
					OOB:          m.oob,
					Score:        score,
				}
				before := len(out)
				addUnique(s)
				if len(out) > before {
					nextID++
				}
			}
		}
	}

	return out
}

// GenerateDynamicMutations synthesizes fresh, previously untested WinDivert kernel and
// ByeDPI socket (IP_TTL disorder, optional MSG_OOB, TLS record split) strategies adapted to
// the observed hop count (observedHops <= 0 falls back cleanly).
func GenerateDynamicMutations(existing, failed map[string]struct{}, observedHops int, kernelActive bool) []Strategy {
	return GenerateDynamicMutationsForPlatform(existing, failed, observedHops, kernelActive, supportsSocketOOB())
}

// GenerateDynamicMutationsForPlatform synthesizes fresh strategies with explicit kernel and OOB capability flags.
func GenerateDynamicMutationsForPlatform(existing, failed map[string]struct{}, observedHops int, kernelActive, allowOOB bool) []Strategy {
	out := make([]Strategy, 0, 64)
	seen := make(map[string]struct{}, 64)
	addMut := func(s Strategy) {
		if existing != nil {
			if _, ok := existing[s.Name]; ok {
				return
			}
		}
		if failed != nil {
			if _, ok := failed[s.Name]; ok {
				return
			}
		}
		if _, ok := seen[s.Name]; ok {
			return
		}
		seen[s.Name] = struct{}{}
		out = append(out, s)
	}

	nextID := 1200
	if kernelActive {
		// Prioritize low-TTL neutral-decoy FakeTLS + negative SeqOffset + MultiDisorder (BadSum=false),
		// which passes both TLS 1.3 and compact Windows Schannel TLS 1.2 against stateful TSPU.
		for _, ttl := range []int{2, 1, 3} {
			for _, seqOff := range []int{-10000, -32768, -65536} {
				for _, rp := range []int{-201, -104, -202} {
					for _, sp := range []int{2, 1} {
						addMut(Strategy{
							ID:            nextID,
							Name:          fmt.Sprintf("WD-Mut-TTL%d-Seq%d-MD-R%d-S%d", ttl, seqOff, rp, sp),
							Type:          7,
							Engine:        "windivert",
							FakeTTL:       ttl,
							FakeSeqOffset: seqOff,
							FakeTLS:       true,
							MultiSplit:    4,
							MultiDisorder: true,
							Disorder:      true,
							TLSRecPos:     rp,
							SplitPos:      sp,
							Score:         97,
						})
						nextID++
					}
				}
			}
			if len(out) >= 18 {
				break
			}
		}

		// Secondary NoFake MultiDisorder variants (zero fake packets).
		for _, ws := range []int{0, 256, 128, 40} {
			for _, ms := range []int{4, 3, 5} {
				for _, rp := range []int{-201, -104, -202, 0} {
					for _, sp := range []int{2, 1, -1} {
						name := fmt.Sprintf("WD-Mut-NoFake-MD-MS%d", ms)
						if ws > 0 {
							name += fmt.Sprintf("-W%d", ws)
						}
						name += fmt.Sprintf("-R%d-S%d", rp, sp)
						addMut(Strategy{
							ID:            nextID,
							Name:          name,
							Type:          7,
							Engine:        "windivert",
							WindowSize:    ws,
							MultiSplit:    ms,
							MultiDisorder: true,
							Disorder:      true,
							TLSRecPos:     rp,
							SplitPos:      sp,
							Score:         92,
						})
						nextID++
					}
				}
			}
			if len(out) >= 30 {
				break
			}
		}

		baseTTLs := []int{2, 1, 3, 4, 5, 6, 7, 8}
		if observedHops >= 3 && observedHops <= 12 {
			ttlA := observedHops - 1
			ttlB := observedHops - 2
			ttlC := observedHops - 3
			baseTTLs = []int{2, 1, ttlA, ttlB, ttlC, 4, 5, 6, 7, 8}
		}
		seqShifts := []int{-10000, -32768, -65536, -131072, 65536, 0}
		winSizes := []int{0, 40, 128, 256, 1024}
		recModes := []int{-201, -202, -104, 0}
		splitPositions := []int{1, 2, 3, -1}
		for _, ttl := range baseTTLs {
			if ttl < 1 || ttl > 12 {
				continue
			}
			for _, badSum := range []bool{false, true} {
				for _, seqOff := range seqShifts {
					for _, disorder := range []bool{true, false} {
						for _, sp := range splitPositions {
							for _, rp := range recModes {
								ws := winSizes[nextID%len(winSizes)]
								if !badSum && seqOff == 0 && !disorder {
									continue
								}
								name := fmt.Sprintf("WD-Mut-TTL%d", ttl)
								if badSum {
									name += "-BadSum"
								}
								if seqOff != 0 {
									name += fmt.Sprintf("-Seq%d", seqOff)
								}
								if ws > 0 {
									name += fmt.Sprintf("-W%d", ws)
								}
								if disorder {
									name += "-Dis"
								}
								name += fmt.Sprintf("-R%d-S%d", rp, sp)
								addMut(Strategy{
									ID:            nextID,
									Name:          name,
									Type:          7,
									Engine:        "windivert",
									AutoTTL:       observedHops > 0,
									FakeTTL:       ttl,
									BadSum:        badSum,
									FakeSeqOffset: seqOff,
									WindowSize:    ws,
									MultiSplit:    4,
									MultiDisorder: disorder,
									Disorder:      disorder,
									FakeTLS:       true,
									TLSRecPos:     rp,
									SplitPos:      sp,
									Score:         87,
								})
								nextID++
								if len(out) >= 64 {
									return out
								}
							}
						}
					}
				}
			}
		}
	}

	// Unprivileged ByeDPI-class socket mutations (IP_TTL disorder, optional MSG_OOB, TLSRec+Split)
	// take primary priority whenever WinDivert kernel engine is inactive (e.g., Android no-root).
	if !kernelActive {
		ttlCandidates := []int{2, 3, 1, 4, 5}
		if runtime.GOOS == "android" {
			ttlCandidates = []int{2, 3, 4, 5}
		}
		if observedHops >= 2 && observedHops <= 9 && (runtime.GOOS != "android" || observedHops >= 3) {
			ttlCandidates = append([]int{observedHops - 1}, ttlCandidates...)
		}
		for _, ttl := range ttlCandidates {
			if ttl < 1 || ttl > 8 {
				continue
			}
			for _, rp := range []int{-201, -202, -204, -104, 0} {
				for _, sp := range []int{2, 1, 3, -1} {
					for _, dms := range []int{1, 2} {
						recLabel := fmt.Sprintf("R%d", rp)
						if rp == 0 {
							recLabel = "NoRec"
						}
						addMut(Strategy{
							ID:           nextID,
							Name:         fmt.Sprintf("Sock-Mut-TTL%d-Dis-%s-S%d-d%dms", ttl, recLabel, sp, dms),
							Type:         6,
							Engine:       "socket",
							FakeTTL:      ttl,
							Disorder:     true,
							TLSRecPos:    rp,
							SplitPos:     sp,
							SplitDelayMs: dms,
							Score:        64,
						})
						nextID++
						if allowOOB {
							addMut(Strategy{
								ID:           nextID,
								Name:         fmt.Sprintf("Sock-Mut-TTL%d-DisOOB-%s-S%d-d%dms", ttl, recLabel, sp, dms),
								Type:         6,
								Engine:       "socket",
								FakeTTL:      ttl,
								Disorder:     true,
								OOB:          true,
								TLSRecPos:    rp,
								SplitPos:     sp,
								SplitDelayMs: dms,
								Score:        63,
							})
							nextID++
						}
						if len(out) >= 48 {
							goto legacySocketMut
						}
					}
				}
			}
		}
	legacySocketMut:
		if allowOOB {
			for _, rp := range []int{-201, -202, -104, 0} {
				for _, sp := range []int{1, 2, 3, -1} {
					recLabel := fmt.Sprintf("R%d", rp)
					if rp == 0 {
						recLabel = "NoRec"
					}
					addMut(Strategy{
						ID:           nextID,
						Name:         fmt.Sprintf("Sock-Mut-OOB-%s-S%d-d1ms", recLabel, sp),
						Type:         6,
						Engine:       "socket",
						OOB:          true,
						TLSRecPos:    rp,
						SplitPos:     sp,
						SplitDelayMs: 1,
						Score:        63,
					})
					nextID++
				}
			}
		}
	}

	// Userspace multi-record + delay combinations for non-kernel fallback testing.
	for _, rp := range []int{-201, -202, -204, -208, -104} {
		for _, sp := range []int{1, 2, 3, 4, -1} {
			for _, dms := range []int{1, 2, 3, 4} {
				for _, dis := range []bool{false, true} {
					name := fmt.Sprintf("Mut-R%d-S%d-d%dms", rp, sp, dms)
					if dis {
						name += "-Dis"
					}
					addMut(Strategy{
						ID:           nextID,
						Name:         name,
						Type:         6,
						SplitPos:     sp,
						SplitDelayMs: dms,
						TLSRecPos:    rp,
						Disorder:     dis,
						OOB:          dis,
						Score:        58,
					})
					nextID++
					if len(out) >= 112 {
						return out
					}
				}
			}
		}
	}
	return out
}

// GenerateEvolvedMutations deterministically synthesizes neighboring parameter variants
// around current top-performing verified strategies in the pool so the autonomous pool
// continuously creates stronger strategies and maintains 30 healthy backup candidates.
func GenerateEvolvedMutations(winners []Strategy, existing, failed map[string]struct{}, observedHops int, kernelActive bool) []Strategy {
	return GenerateEvolvedMutationsForPlatform(winners, existing, failed, observedHops, kernelActive, supportsSocketOOB())
}

// GenerateEvolvedMutationsForPlatform evolves neighboring strategies with explicit kernel and OOB support flags.
func GenerateEvolvedMutationsForPlatform(winners []Strategy, existing, failed map[string]struct{}, observedHops int, kernelActive, allowOOB bool) []Strategy {
	out := make([]Strategy, 0, 64)
	seen := make(map[string]struct{}, 64)
	nextID := 9500

	addEvolved := func(s Strategy) {
		if strings.TrimSpace(s.Name) == "" {
			return
		}
		if _, exists := existing[s.Name]; exists {
			return
		}
		if _, isFailed := failed[s.Name]; isFailed {
			return
		}
		if _, dup := seen[s.Name]; dup {
			return
		}
		seen[s.Name] = struct{}{}
		out = append(out, s)
	}

	limit := len(winners)
	if limit > 3 {
		limit = 3
	}
	for wi := 0; wi < limit; wi++ {
		base := winners[wi]
		if base.Name == "" {
			continue
		}
		if kernelActive && base.IsKernelStrategy() {
			// If winner uses zero-fake MultiDisorder, evolve neighboring MultiDisorder variants first
			// so FakeTTL=4 is never forced onto fake-free winners.
			if !base.FakeTLS && !base.AutoTTL && base.FakeTTL == 0 && !base.BadSum && base.FakeSeqOffset == 0 {
				for _, ws := range []int{base.WindowSize, 0, 256, 128, 40} {
					for _, ms := range []int{max(3, base.MultiSplit), 4, 5} {
						for _, sp := range []int{base.SplitPos, 2, 1, -1} {
							for _, rp := range []int{base.TLSRecPos, -201, -104, -202} {
								cand := base
								cand.ID = nextID
								cand.Engine = "windivert"
								cand.Type = 7
								cand.WindowSize = ws
								cand.MultiSplit = ms
								cand.MultiDisorder = true
								cand.Disorder = true
								cand.SplitPos = sp
								cand.TLSRecPos = rp
								cand.LastMeasuredMs = 0
								cand.VideoMeasuredMs = 0
								cand.HTTPVerified = false
								cand.VideoVerified = false
								cand.FailCount = 0
								cand.Score = max(90, base.Score)
								cand.Name = fmt.Sprintf("Evolve-WD-NoFake-W%d-MS%d-R%d-S%d", ws, ms, rp, sp)
								addEvolved(cand)
								nextID++
								if len(out) >= 16 {
									break
								}
							}
							if len(out) >= 16 {
								break
							}
						}
						if len(out) >= 16 {
							break
						}
					}
					if len(out) >= 16 {
						break
					}
				}
			}

			ttlOpts := []int{base.FakeTTL, 3, 4, 5, 6, 7}
			if observedHops > 2 && observedHops < 64 {
				ttlOpts = append([]int{observedHops - 1, observedHops - 2}, ttlOpts...)
			}
			for _, ttl := range ttlOpts {
				if ttl <= 0 {
					ttl = 4
				}
				for _, seqOff := range []int{base.FakeSeqOffset, 0, -10000, -32768, -65536} {
					for _, sp := range []int{base.SplitPos, 1, 2, -1} {
						for _, rp := range []int{base.TLSRecPos, -201, -202, -204, -104} {
							if rp == 0 {
								rp = -201
							}
							cand := base
							cand.ID = nextID
							cand.Engine = "windivert"
							cand.Type = 7
							cand.FakeTTL = ttl
							cand.FakeSeqOffset = seqOff
							cand.SplitPos = sp
							cand.TLSRecPos = rp
							cand.LastMeasuredMs = 0
							cand.VideoMeasuredMs = 0
							cand.HTTPVerified = false
							cand.VideoVerified = false
							cand.FailCount = 0
							cand.Score = max(80, base.Score)
							cand.Name = fmt.Sprintf("Evolve-WD-T%d-Seq%d-R%d-S%d-MS%d", ttl, seqOff, rp, sp, cand.MultiSplit)
							addEvolved(cand)
							nextID++
							if len(out) >= 32 {
								break
							}
						}
						if len(out) >= 32 {
							break
						}
					}
					if len(out) >= 32 {
						break
					}
				}
				if len(out) >= 32 {
					break
				}
			}
		}

		// Evolve ByeDPI socket neighbors (IP_TTL disorder, optional MSG_OOB, TLSRec + split)
		// around proven winners whenever kernel engine is inactive or winner uses socket desync.
		if !kernelActive || !base.IsKernelStrategy() {
			ttlOpts := []int{base.FakeTTL, 1, 2, 3, 4, 5}
			minTTL := 1
			if runtime.GOOS == "android" {
				ttlOpts = []int{base.FakeTTL, 2, 3, 4, 5}
				minTTL = 2
			}
			if observedHops >= 2 && observedHops <= 9 && (runtime.GOOS != "android" || observedHops >= 3) {
				ttlOpts = append([]int{observedHops - 1}, ttlOpts...)
			}
			for _, ttl := range ttlOpts {
				if ttl < minTTL || ttl > 8 {
					continue
				}
				for _, rp := range []int{base.TLSRecPos, -201, -202, -104, 0} {
					for _, sp := range []int{base.SplitPos, 1, 2, -1} {
						if sp == 0 {
							sp = 2
						}
						oobOpts := []bool{false}
						if allowOOB {
							oobOpts = []bool{false, true}
						}
						for _, useOOB := range oobOpts {
							cand := Strategy{
								ID:           nextID,
								Type:         6,
								Engine:       "socket",
								FakeTTL:      ttl,
								Disorder:     true,
								OOB:          useOOB,
								TLSRecPos:    rp,
								SplitPos:     sp,
								SplitDelayMs: 1,
								Score:        max(63, base.Score),
							}
							tag := "Dis"
							if useOOB {
								tag = "DisOOB"
							}
							cand.Name = fmt.Sprintf("Evolve-Sock-T%d-%s-R%d-S%d", ttl, tag, rp, sp)
							addEvolved(cand)
							nextID++
							if len(out) >= 32 {
								goto evolveSocketSplits
							}
						}
					}
				}
			}
		}
	evolveSocketSplits:
		// Evolve socket fallback neighbors around proven winner split/record parameters.
		for _, rp := range []int{base.TLSRecPos, -201, -202, -204, -208, -104} {
			if rp == 0 {
				rp = -201
			}
			for _, sp := range []int{base.SplitPos, 1, 2, 3, -1} {
				if sp == 0 {
					sp = 2
				}
				for _, dms := range []int{1, 2, 3} {
					for _, dis := range []bool{false, true} {
						cand := Strategy{
							ID:           nextID,
							Type:         6,
							TLSRecPos:    rp,
							SplitPos:     sp,
							SplitDelayMs: dms,
							Disorder:     dis,
							OOB:          dis,
							Score:        62,
						}
						tag := ""
						if dis {
							tag = "-Dis"
						}
						cand.Name = fmt.Sprintf("Evolve-R%d-S%d-d%dms%s", rp, sp, dms, tag)
						addEvolved(cand)
						nextID++
						if len(out) >= 64 {
							return out
						}
					}
				}
			}
		}
	}
	return out
}
