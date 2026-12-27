package telemetry

import (
	"sync"
	"sync/atomic"
	"time"
)

const DefaultRingCapacity = 500

// Event represents a single real connection or self-healing lifecycle event.
type Event struct {
	ID        uint64 `json:"id"`
	Timestamp string `json:"timestamp"`
	Type      string `json:"type"`
	App       string `json:"app,omitempty"`
	Target    string `json:"target,omitempty"`
	Lane      string `json:"lane,omitempty"`
	Success   bool   `json:"success"`
	LatencyMs int64  `json:"latency_ms,omitempty"`
	BytesUp   int64  `json:"bytes_up,omitempty"`
	BytesDown int64  `json:"bytes_down,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Stats holds real aggregated telemetry metrics. Unmeasured fields remain 0.
type Stats struct {
	TotalConnections    int64   `json:"total_connections"`
	ActiveConnections   int64   `json:"active_connections"`
	CompletedCount      int64   `json:"completed_count"`
	SuccessCount        int64   `json:"success_count"`
	FailureCount        int64   `json:"failure_count"`
	AutoHealCount       int64   `json:"auto_heal_count"`
	AvgLatencyMs        float64 `json:"avg_latency_ms"`
	AvgDialLatencyMs    float64 `json:"avg_dial_latency_ms"`
	AvgStreamDurationMs float64 `json:"avg_stream_duration_ms"`
	TotalBytesUp        int64   `json:"total_bytes_up"`
	TotalBytesDown      int64   `json:"total_bytes_down"`
	UptimeSeconds       int64   `json:"uptime_seconds"`
}

// RingBuffer stores bounded real telemetry events and aggregated counters.
type RingBuffer struct {
	mu       sync.RWMutex
	capacity int
	events   []Event
	head     int
	count    int

	nextID             atomic.Uint64
	startTime          time.Time
	totalConn          atomic.Int64
	activeConn         atomic.Int64
	completedCount     atomic.Int64
	successCount       atomic.Int64
	failureCount       atomic.Int64
	autoHealCount      atomic.Int64
	latencySumMs       atomic.Int64
	latencySamples     atomic.Int64
	dialLatencySumMs   atomic.Int64
	dialLatencySamples atomic.Int64
	totalBytesUp       atomic.Int64
	totalBytesDown     atomic.Int64
}

var defaultBuffer = NewRingBuffer(DefaultRingCapacity)

// NewRingBuffer creates a new RingBuffer with the given capacity (defaults to 500).
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = DefaultRingCapacity
	}
	return &RingBuffer{
		capacity:  capacity,
		events:    make([]Event, capacity),
		startTime: time.Now(),
	}
}

// GetBuffer returns the singleton global telemetry RingBuffer.
func GetBuffer() *RingBuffer {
	return defaultBuffer
}

func (rb *RingBuffer) push(ev Event) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.count < rb.capacity {
		idx := (rb.head + rb.count) % rb.capacity
		rb.events[idx] = ev
		rb.count++
		return
	}
	rb.events[rb.head] = ev
	rb.head = (rb.head + 1) % rb.capacity
}

// RecordStart records the start of a real connection flow and returns its sequential event ID.
func (rb *RingBuffer) RecordStart(app, target, lane string) uint64 {
	id := rb.nextID.Add(1)
	rb.totalConn.Add(1)
	rb.activeConn.Add(1)
	rb.push(Event{
		ID:        id,
		Timestamp: time.Now().Format(time.RFC3339Nano),
		Type:      "start",
		App:       app,
		Target:    target,
		Lane:      lane,
		Success:   true,
	})
	return id
}

// RecordCompletion records completion of a connection flow with real measured latency and byte counts.
func (rb *RingBuffer) RecordCompletion(app, target, lane string, success bool, latencyMs, bytesUp, bytesDown int64) uint64 {
	id := rb.nextID.Add(1)
	rb.completedCount.Add(1)

	for {
		cur := rb.activeConn.Load()
		if cur <= 0 {
			break
		}
		if rb.activeConn.CompareAndSwap(cur, cur-1) {
			break
		}
	}

	if success {
		rb.successCount.Add(1)
	} else {
		rb.failureCount.Add(1)
	}
	if latencyMs > 0 {
		rb.latencySumMs.Add(latencyMs)
		rb.latencySamples.Add(1)
	}
	if bytesUp > 0 {
		rb.totalBytesUp.Add(bytesUp)
	}
	if bytesDown > 0 {
		rb.totalBytesDown.Add(bytesDown)
	}

	rb.push(Event{
		ID:        id,
		Timestamp: time.Now().Format(time.RFC3339Nano),
		Type:      "complete",
		App:       app,
		Target:    target,
		Lane:      lane,
		Success:   success,
		LatencyMs: latencyMs,
		BytesUp:   bytesUp,
		BytesDown: bytesDown,
	})
	return id
}

// RecordDialLatency records real outbound connect/handshake latency separately from stream duration.
func (rb *RingBuffer) RecordDialLatency(app, target, lane string, dialMs int64) uint64 {
	id := rb.nextID.Add(1)
	if dialMs > 0 {
		rb.dialLatencySumMs.Add(dialMs)
		rb.dialLatencySamples.Add(1)
	}
	rb.push(Event{
		ID:        id,
		Timestamp: time.Now().Format(time.RFC3339Nano),
		Type:      "dial_latency",
		App:       app,
		Target:    target,
		Lane:      lane,
		Success:   true,
		LatencyMs: dialMs,
	})
	return id
}

// RecordAutoHeal records an automated recovery action triggered by health monitoring.
func (rb *RingBuffer) RecordAutoHeal(target, action, detail string) uint64 {
	id := rb.nextID.Add(1)
	rb.autoHealCount.Add(1)
	rb.push(Event{
		ID:        id,
		Timestamp: time.Now().Format(time.RFC3339Nano),
		Type:      "auto_heal",
		Target:    target,
		Lane:      action,
		Success:   true,
		Detail:    detail,
	})
	return id
}

// GetRecentEvents returns up to limit recent events ordered newest-first.
// If limit <= 0, all buffered events are returned.
func (rb *RingBuffer) GetRecentEvents(limit int) []Event {
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	if rb.count == 0 {
		return []Event{}
	}
	n := rb.count
	if limit > 0 && limit < n {
		n = limit
	}

	out := make([]Event, 0, n)
	for i := 0; i < n; i++ {
		idx := (rb.head + rb.count - 1 - i) % rb.capacity
		out = append(out, rb.events[idx])
	}
	return out
}

// GetStats returns real aggregated metrics; unmeasured averages remain 0.
func (rb *RingBuffer) GetStats() Stats {
	samples := rb.latencySamples.Load()
	var avgDuration float64
	if samples > 0 {
		avgDuration = float64(rb.latencySumMs.Load()) / float64(samples)
	}
	dialSamples := rb.dialLatencySamples.Load()
	var avgDial float64
	if dialSamples > 0 {
		avgDial = float64(rb.dialLatencySumMs.Load()) / float64(dialSamples)
	}
	avgLatency := avgDuration
	if dialSamples > 0 {
		avgLatency = avgDial
	}
	uptime := int64(time.Since(rb.startTime).Seconds())
	if uptime < 0 {
		uptime = 0
	}

	return Stats{
		TotalConnections:    rb.totalConn.Load(),
		ActiveConnections:   rb.activeConn.Load(),
		CompletedCount:      rb.completedCount.Load(),
		SuccessCount:        rb.successCount.Load(),
		FailureCount:        rb.failureCount.Load(),
		AutoHealCount:       rb.autoHealCount.Load(),
		AvgLatencyMs:        avgLatency,
		AvgDialLatencyMs:    avgDial,
		AvgStreamDurationMs: avgDuration,
		TotalBytesUp:        rb.totalBytesUp.Load(),
		TotalBytesDown:      rb.totalBytesDown.Load(),
		UptimeSeconds:       uptime,
	}
}

// Package-level helpers operating on the global RingBuffer.

func RecordStart(app, target, lane string) uint64 {
	return defaultBuffer.RecordStart(app, target, lane)
}

func RecordDialLatency(app, target, lane string, dialMs int64) uint64 {
	return defaultBuffer.RecordDialLatency(app, target, lane, dialMs)
}

func RecordCompletion(app, target, lane string, success bool, latencyMs, bytesUp, bytesDown int64) uint64 {
	return defaultBuffer.RecordCompletion(app, target, lane, success, latencyMs, bytesUp, bytesDown)
}

func RecordAutoHeal(target, action, detail string) uint64 {
	return defaultBuffer.RecordAutoHeal(target, action, detail)
}

func GetRecentEvents(limit int) []Event {
	return defaultBuffer.GetRecentEvents(limit)
}

func GetStats() Stats {
	return defaultBuffer.GetStats()
}
