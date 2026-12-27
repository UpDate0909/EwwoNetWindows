package amneziawg

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const maxCachedNodeManagers = 4

// AwgNodeConfig describes node-specific AmneziaWG / WireGuard tunnel parameters.
type AwgNodeConfig struct {
	Endpoint      string
	PrivateKey    string
	PeerPublicKey string
	Jc            int
	Jmin          int
	Jmax          int
	H1            int
	H2            int
	H3            int
	H4            int
	S1            int
	S2            int
	S3            int
	S4            int
	I1            string
	I2            string
	I3            string
	I4            string
	I5            string
}

var (
	nodeManagersMu sync.Mutex
	nodeManagers   = make(map[string]*AwgManager)
)

func makeNodeKey(c AwgNodeConfig) string {
	h := sha256.New()
	writeStr := func(s string) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	writeInt := func(v int) {
		var intBuf [8]byte
		binary.BigEndian.PutUint64(intBuf[:], uint64(int64(v)))
		_, _ = h.Write(intBuf[:])
	}

	writeStr(c.Endpoint)
	writeStr(c.PrivateKey)
	writeStr(c.PeerPublicKey)
	for _, v := range []int{c.Jc, c.Jmin, c.Jmax, c.H1, c.H2, c.H3, c.H4, c.S1, c.S2, c.S3, c.S4} {
		writeInt(v)
	}
	for _, spec := range []string{c.I1, c.I2, c.I3, c.I4, c.I5} {
		writeStr(strings.Trim(spec, " \t"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c AwgNodeConfig) cacheKey() string {
	return makeNodeKey(c)
}

func (m *AwgManager) hasActiveTunnel() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	active := m.isRunning && m.tnet != nil
	m.mu.RUnlock()
	return active
}

func evictExcessNodeManagersLocked(limit int) []*AwgManager {
	var evicted []*AwgManager
	for len(nodeManagers) >= limit {
		for k, old := range nodeManagers {
			delete(nodeManagers, k)
			if old != nil {
				evicted = append(evicted, old)
			}
			break
		}
	}
	return evicted
}

func retireFailingNodeManager(key string, mgr *AwgManager) {
	if mgr == nil {
		return
	}
	nodeManagersMu.Lock()
	if cur, exists := nodeManagers[key]; exists && cur == mgr {
		delete(nodeManagers, key)
	}
	nodeManagersMu.Unlock()
	mgr.Stop()
}

func getOrCreateNodeManager(cfg AwgNodeConfig) (*AwgManager, string, error) {
	key := cfg.cacheKey()

	nodeManagersMu.Lock()
	if mgr, ok := nodeManagers[key]; ok {
		nodeManagersMu.Unlock()
		return mgr, key, nil
	}
	nodeManagersMu.Unlock()

	mgr := &AwgManager{port: 0, stopChan: make(chan struct{})}
	if err := mgr.StartEmbedded(
		cfg.PrivateKey, cfg.PeerPublicKey, cfg.Endpoint,
		cfg.Jc, cfg.Jmin, cfg.Jmax, cfg.H1, cfg.H2, cfg.H3, cfg.H4,
		cfg.S1, cfg.S2, cfg.S3, cfg.S4,
		cfg.I1, cfg.I2, cfg.I3, cfg.I4, cfg.I5,
	); err != nil {
		mgr.Stop()
		return nil, "", err
	}

	nodeManagersMu.Lock()
	if existing, ok := nodeManagers[key]; ok {
		nodeManagersMu.Unlock()
		mgr.Stop()
		return existing, key, nil
	}
	evicted := evictExcessNodeManagersLocked(maxCachedNodeManagers)
	nodeManagers[key] = mgr
	nodeManagersMu.Unlock()

	for _, old := range evicted {
		old.Stop()
	}
	return mgr, key, nil
}

// DialNodeConfig dials targetHost:targetPort over TCP using node-specific AmneziaWG keys,
// caching the underlying userspace netstack tunnel.
func DialNodeConfig(cfg AwgNodeConfig, targetHost string, targetPort int, timeout time.Duration) (net.Conn, error) {
	if cfg.PrivateKey == "" || cfg.PeerPublicKey == "" || cfg.Endpoint == "" {
		if inst := getGlobalInstance(); inst != nil {
			return inst.dialTCPWithTimeout(targetHost, targetPort, timeout)
		}
		return nil, fmt.Errorf("amneziawg node keys missing and global instance not initialized")
	}

	mgr, key, err := getOrCreateNodeManager(cfg)
	if err != nil {
		return nil, err
	}
	conn, err := mgr.dialTCPWithTimeout(targetHost, targetPort, timeout)
	if err != nil && (mgr.cooldownUntil.Load() > 0 || !mgr.hasActiveTunnel()) {
		retireFailingNodeManager(key, mgr)
	}
	return conn, err
}

// StopNodeManagers shuts down all cached per-node AmneziaWG managers (chained Gool hops first).
func StopNodeManagers() {
	nodeManagersMu.Lock()
	var chainedMgrs, directMgrs []*AwgManager
	for k, mgr := range nodeManagers {
		if len(k) >= 6 && k[:6] == "gool>>" {
			chainedMgrs = append(chainedMgrs, mgr)
		} else {
			directMgrs = append(directMgrs, mgr)
		}
		delete(nodeManagers, k)
	}
	nodeManagersMu.Unlock()
	for _, mgr := range chainedMgrs {
		mgr.Stop()
	}
	for _, mgr := range directMgrs {
		mgr.Stop()
	}
}
