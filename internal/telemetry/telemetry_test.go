package telemetry

import (
	"sync"
	"testing"
)

func TestTelemetryRingAndZeroMockDefaults(t *testing.T) {
	if GetBuffer() == nil {
		t.Fatal("GetBuffer returned nil")
	}

	rb := NewRingBuffer(3)
	stats := rb.GetStats()
	if stats.TotalConnections != 0 || stats.AvgLatencyMs != 0 || stats.TotalBytesDown != 0 {
		t.Fatalf("expected all unmeasured stats to be 0, got %+v", stats)
	}

	rb.RecordStart("chrome.exe", "youtube.com:443", "desync")
	rb.RecordCompletion("chrome.exe", "youtube.com:443", "desync", true, 40, 1200, 84000)
	rb.RecordStart("cursor.exe", "api.openai.com:443", "overseas")
	rb.RecordCompletion("cursor.exe", "api.openai.com:443", "overseas", false, 80, 500, 0)
	rb.RecordAutoHeal("DE", "rotate_node", "timeout > 5s")

	stats = rb.GetStats()
	if stats.TotalConnections != 2 || stats.ActiveConnections != 0 || stats.CompletedCount != 2 {
		t.Fatalf("unexpected connection counts: %+v", stats)
	}
	if stats.SuccessCount != 1 || stats.FailureCount != 1 || stats.AutoHealCount != 1 {
		t.Fatalf("unexpected outcome counts: %+v", stats)
	}
	if stats.AvgLatencyMs != 60 {
		t.Fatalf("expected real average latency 60ms, got %v", stats.AvgLatencyMs)
	}
	if stats.TotalBytesUp != 1700 || stats.TotalBytesDown != 84000 {
		t.Fatalf("unexpected byte counters: up=%d down=%d", stats.TotalBytesUp, stats.TotalBytesDown)
	}

	events := rb.GetRecentEvents(10)
	if len(events) != 3 {
		t.Fatalf("expected ring capacity 3 events, got %d", len(events))
	}
	if events[0].Type != "auto_heal" || events[1].Type != "complete" || events[2].Type != "start" {
		t.Fatalf("unexpected event order: %+v", events)
	}

	// Concurrency safety check
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rb.RecordStart("app.exe", "example.com:443", "direct")
			rb.RecordCompletion("app.exe", "example.com:443", "direct", true, 10, 100, 200)
			_ = rb.GetRecentEvents(5)
			_ = rb.GetStats()
		}()
	}
	wg.Wait()
}

func TestRecordDialLatencySeparatesFromLongStreams(t *testing.T) {
	rb := NewRingBuffer(16)
	rb.RecordStart("chrome.exe", "youtube.com:443", "desync")
	rb.RecordDialLatency("chrome.exe", "youtube.com:443", "desync", 42)
	// 10-minute video stream completion should not inflate AvgDialLatencyMs or AvgLatencyMs.
	rb.RecordCompletion("chrome.exe", "youtube.com:443", "desync", true, 600000, 1024, 10485760)

	stats := rb.GetStats()
	if stats.AvgDialLatencyMs != 42 {
		t.Fatalf("AvgDialLatencyMs = %v, want 42", stats.AvgDialLatencyMs)
	}
	if stats.AvgLatencyMs != 42 {
		t.Fatalf("AvgLatencyMs = %v, want 42", stats.AvgLatencyMs)
	}
	if stats.AvgStreamDurationMs != 600000 {
		t.Fatalf("AvgStreamDurationMs = %v, want 600000", stats.AvgStreamDurationMs)
	}
}
