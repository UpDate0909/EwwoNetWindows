package checker

import (
	"net"
	"strings"
	"sync"
	"time"
)

// TombstoneEntry tracks a temporarily or permanently quarantined broken proxy host.
type TombstoneEntry struct {
	Key       string    `json:"key"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Permanent bool      `json:"permanent"`
}

// TombstoneManager maintains broken host tombstones in a thread-safe map.
type TombstoneManager struct {
	mu      sync.RWMutex
	entries map[string]TombstoneEntry
}

// Tombstones is the default global TombstoneManager pre-seeded with known broken endpoints.
var Tombstones = NewTombstoneManager()

// NewTombstoneManager creates a TombstoneManager pre-seeded with permanently broken hosts.
func NewTombstoneManager() *TombstoneManager {
	m := &TombstoneManager{
		entries: make(map[string]TombstoneEntry),
	}
	now := time.Now()
	m.entries["app.streamru9.net"] = TombstoneEntry{
		Key:       "app.streamru9.net",
		Reason:    "pre-tombstoned broken endpoint",
		CreatedAt: now,
		Permanent: true,
	}
	m.entries["4.144.146.21"] = TombstoneEntry{
		Key:       "4.144.146.21",
		Reason:    "pre-tombstoned broken endpoint",
		CreatedAt: now,
		Permanent: true,
	}
	return m
}

func normalizeTombstoneKey(hostOrKey string) string {
	k := strings.ToLower(strings.TrimSpace(hostOrKey))
	if h, _, err := net.SplitHostPort(k); err == nil {
		k = h
	}
	return k
}

// Add marks hostOrKey as tombstoned for ttl (if ttl <= 0, permanent).
func (tm *TombstoneManager) Add(hostOrKey, reason string, ttl time.Duration) {
	k := normalizeTombstoneKey(hostOrKey)
	if k == "" {
		return
	}
	now := time.Now()
	entry := TombstoneEntry{
		Key:       k,
		Reason:    reason,
		CreatedAt: now,
		Permanent: ttl <= 0,
	}
	if ttl > 0 {
		entry.ExpiresAt = now.Add(ttl)
	}
	tm.mu.Lock()
	if existing, exists := tm.entries[k]; exists && existing.Permanent {
		tm.mu.Unlock()
		return
	}
	tm.entries[k] = entry
	tm.mu.Unlock()
}

// IsTombstoned returns true if hostOrKey (or its host portion) is actively tombstoned.
func (tm *TombstoneManager) IsTombstoned(hostOrKey string) bool {
	k := normalizeTombstoneKey(hostOrKey)
	if k == "" {
		return false
	}
	now := time.Now()
	tm.mu.RLock()
	entry, ok := tm.entries[k]
	tm.mu.RUnlock()
	if !ok {
		return false
	}
	if !entry.Permanent && now.After(entry.ExpiresAt) {
		tm.mu.Lock()
		if e2, exists := tm.entries[k]; exists && !e2.Permanent && now.After(e2.ExpiresAt) {
			delete(tm.entries, k)
		}
		tm.mu.Unlock()
		return false
	}
	return true
}

// Remove deletes a non-permanent or manual tombstone entry.
func (tm *TombstoneManager) Remove(hostOrKey string) {
	k := normalizeTombstoneKey(hostOrKey)
	tm.mu.Lock()
	delete(tm.entries, k)
	tm.mu.Unlock()
}

// CleanupExpired purges expired non-permanent tombstones.
func (tm *TombstoneManager) CleanupExpired() {
	now := time.Now()
	tm.mu.Lock()
	for k, e := range tm.entries {
		if !e.Permanent && now.After(e.ExpiresAt) {
			delete(tm.entries, k)
		}
	}
	tm.mu.Unlock()
}

// List returns a snapshot of all active tombstones.
func (tm *TombstoneManager) List() []TombstoneEntry {
	now := time.Now()
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	out := make([]TombstoneEntry, 0, len(tm.entries))
	for _, e := range tm.entries {
		if e.Permanent || !now.After(e.ExpiresAt) {
			out = append(out, e)
		}
	}
	return out
}
