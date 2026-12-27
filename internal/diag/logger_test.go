package diag

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func resetLoggerForTest(t *testing.T) {
	t.Helper()
	_ = Close()
	Clear()
	t.Cleanup(func() {
		_ = Close()
		Clear()
	})
}

func TestLogRingCapacityAndWrapAround(t *testing.T) {
	defaultRing := NewLogRing(0)
	if defaultRing.capacity != DefaultRingCapacity {
		t.Fatalf("NewLogRing(0) capacity = %d, want %d", defaultRing.capacity, DefaultRingCapacity)
	}
	negRing := NewLogRing(-5)
	if negRing.capacity != DefaultRingCapacity {
		t.Fatalf("NewLogRing(-5) capacity = %d, want %d", negRing.capacity, DefaultRingCapacity)
	}

	r := NewLogRing(3)
	if got := r.Lines(); got == nil || len(got) != 0 {
		t.Fatalf("empty Lines() = %#v, want non-nil empty slice", got)
	}

	for i := 1; i <= 5; i++ {
		r.Add(fmt.Sprintf("line-%d", i))
	}

	got := r.Lines()
	want := []string{"line-3", "line-4", "line-5"}
	if len(got) != len(want) {
		t.Fatalf("Lines() len = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Lines()[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	// Lines() must return an independent snapshot copy.
	got[0] = "mutated"
	if again := r.Lines(); again[0] != "line-3" {
		t.Fatalf("Lines() did not return a copy: got %q", again[0])
	}

	r.Clear()
	if cleared := r.Lines(); cleared == nil || len(cleared) != 0 {
		t.Fatalf("after Clear(), Lines() = %#v, want non-nil empty slice", cleared)
	}
}

func TestLoggerUninitializedAndCloseSafety(t *testing.T) {
	resetLoggerForTest(t)

	// Close on uninitialized logger must be a safe no-op.
	if err := Close(); err != nil {
		t.Fatalf("Close() before Init failed: %v", err)
	}
	if err := Close(); err != nil {
		t.Fatalf("second Close() failed: %v", err)
	}

	// Logging before Init still records to in-memory ring without panicking.
	Log("", "uninitialized message\r\n")
	LogRoute("", "", "")

	lines := GetLines()
	if len(lines) != 2 {
		t.Fatalf("GetLines() len = %d, want 2 (%v)", len(lines), lines)
	}
	if !strings.Contains(lines[0], "[CORE] uninitialized message") {
		t.Fatalf("unexpected default tag/trim line: %q", lines[0])
	}
	if strings.HasSuffix(lines[0], "\r") || strings.HasSuffix(lines[0], "\n") {
		t.Fatalf("line still has trailing CR/LF: %q", lines[0])
	}
	if !strings.Contains(lines[1], "[ROUTE] app=system target=- lane=unknown") {
		t.Fatalf("unexpected default LogRoute line: %q", lines[1])
	}

	Clear()
	if len(GetLines()) != 0 {
		t.Fatalf("Clear() did not empty ring")
	}
}

func TestInitLogRouteClearCloseAndReinit(t *testing.T) {
	resetLoggerForTest(t)

	base := t.TempDir()
	dir1 := filepath.Join(base, "nested", "logs1")
	if err := Init(dir1); err != nil {
		t.Fatalf("Init(%s): %v", dir1, err)
	}

	Log("net", "connected to %s\r\n", "1.1.1.1:443")
	LogRoute("  browser.exe ", " example.com:443 ", " proxy-de ")

	lines := GetLines()
	if len(lines) != 2 {
		t.Fatalf("GetLines() len = %d, want 2", len(lines))
	}
	if !strings.Contains(lines[0], "[NET] connected to 1.1.1.1:443") {
		t.Fatalf("line[0] mismatch: %q", lines[0])
	}
	if !strings.Contains(lines[1], "[ROUTE] app=browser.exe target=example.com:443 lane=proxy-de") {
		t.Fatalf("line[1] mismatch: %q", lines[1])
	}

	logPath1 := filepath.Join(dir1, LogFileName)
	data1, err := os.ReadFile(logPath1)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", logPath1, err)
	}
	fileLines := strings.Split(strings.TrimSuffix(string(data1), "\n"), "\n")
	if len(fileLines) != 2 || fileLines[0] != lines[0] || fileLines[1] != lines[1] {
		t.Fatalf("disk log mismatch: got %q, want %q", fileLines, lines)
	}

	// Clear only resets the in-memory ring, preserving disk logs.
	Clear()
	if len(GetLines()) != 0 {
		t.Fatalf("GetLines() after Clear = %d, want 0", len(GetLines()))
	}
	if _, err := os.Stat(logPath1); err != nil {
		t.Fatalf("disk log disappeared after Clear: %v", err)
	}

	// Re-initializing in another directory must close the previous file handle cleanly.
	dir2 := filepath.Join(base, "logs2")
	if err := Init(dir2); err != nil {
		t.Fatalf("Init(%s): %v", dir2, err)
	}
	if err := os.Remove(logPath1); err != nil {
		t.Fatalf("previous log file remained locked after re-Init: %v", err)
	}

	Log("core", "second-dir-entry")
	if err := Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}

	// Logging after Close must still succeed in memory without writing to closed handle.
	Log("core", "after-close-memory-only")
	data2, err := os.ReadFile(filepath.Join(dir2, LogFileName))
	if err != nil {
		t.Fatalf("ReadFile dir2: %v", err)
	}
	if !strings.Contains(string(data2), "second-dir-entry") || strings.Contains(string(data2), "after-close-memory-only") {
		t.Fatalf("unexpected file contents after Close: %q", string(data2))
	}
}

func TestInitEmptyDirAndErrorPath(t *testing.T) {
	resetLoggerForTest(t)

	// Empty / whitespace dir defaults to "." (isolated via t.Chdir).
	tmp := t.TempDir()
	t.Chdir(tmp)
	if err := Init("   "); err != nil {
		t.Fatalf("Init(whitespace): %v", err)
	}
	Log("CORE", "cwd-log-check")
	if err := Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	data, err := os.ReadFile(filepath.Join(tmp, LogFileName))
	if err != nil {
		t.Fatalf("expected log file in cwd: %v", err)
	}
	if !strings.Contains(string(data), "cwd-log-check") {
		t.Fatalf("cwd log missing entry: %q", string(data))
	}

	// Init targeting an existing regular file must fail without panicking.
	blockingFile := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := Init(blockingFile); err == nil {
		t.Fatal("expected error when Init dir is an existing file")
	}
	if err := Close(); err != nil {
		t.Fatalf("Close after failed Init: %v", err)
	}
}

func TestLogRotationOnSizeLimit(t *testing.T) {
	resetLoggerForTest(t)

	dir := t.TempDir()
	mainPath := filepath.Join(dir, LogFileName)
	backupPath := mainPath + ".1"

	// Pre-seed main log near MaxLogFileBytes so the next Log triggers rotation.
	seedSize := MaxLogFileBytes - 10
	seed1 := make([]byte, seedSize)
	for i := range seed1 {
		seed1[i] = 'A'
	}
	if err := os.WriteFile(mainPath, seed1, 0o644); err != nil {
		t.Fatalf("WriteFile seed1: %v", err)
	}

	if err := Init(dir); err != nil {
		t.Fatalf("Init: %v", err)
	}
	Log("ROTATE", "first-rotation-entry")

	backupInfo, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("expected backup log %s after rotation: %v", backupPath, err)
	}
	if backupInfo.Size() != int64(seedSize) {
		t.Fatalf("backup size = %d, want %d", backupInfo.Size(), seedSize)
	}

	mainData, err := os.ReadFile(mainPath)
	if err != nil {
		t.Fatalf("ReadFile mainPath: %v", err)
	}
	if !strings.Contains(string(mainData), "[ROTATE] first-rotation-entry") {
		t.Fatalf("rotated main log missing new entry: %q", string(mainData))
	}
	if len(mainData) >= seedSize {
		t.Fatalf("main log was not reset on rotation: len=%d", len(mainData))
	}

	// Verify second rotation replaces .1 cleanly.
	if err := Close(); err != nil {
		t.Fatalf("Close before second seed: %v", err)
	}
	seed2 := make([]byte, MaxLogFileBytes)
	for i := range seed2 {
		seed2[i] = 'B'
	}
	if err := os.WriteFile(mainPath, seed2, 0o644); err != nil {
		t.Fatalf("WriteFile seed2: %v", err)
	}
	if err := Init(dir); err != nil {
		t.Fatalf("re-Init: %v", err)
	}
	Log("ROTATE", "second-rotation-entry")
	if err := Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	backupData2, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("ReadFile backupPath 2: %v", err)
	}
	if len(backupData2) != MaxLogFileBytes || backupData2[0] != 'B' || backupData2[len(backupData2)-1] != 'B' {
		t.Fatalf("second rotation did not replace backup cleanly (len=%d)", len(backupData2))
	}
	mainData2, err := os.ReadFile(mainPath)
	if err != nil {
		t.Fatalf("ReadFile mainPath 2: %v", err)
	}
	if !strings.Contains(string(mainData2), "[ROTATE] second-rotation-entry") {
		t.Fatalf("second main log missing new entry: %q", string(mainData2))
	}
}

func TestLoggerConcurrentStress(t *testing.T) {
	resetLoggerForTest(t)

	dir := t.TempDir()
	if err := Init(dir); err != nil {
		t.Fatalf("Init: %v", err)
	}

	const workers = 32
	const iters = 60
	var wg sync.WaitGroup
	wg.Add(workers)

	for id := 0; id < workers; id++ {
		go func(workerID int) {
			defer wg.Done()
			for j := 0; j < iters; j++ {
				switch (workerID + j) % 4 {
				case 0:
					Log("STRESS", "worker=%d iter=%d", workerID, j)
				case 1:
					LogRoute(fmt.Sprintf("app-%d", workerID), "1.1.1.1:443", "lane-a")
				case 2:
					lines := GetLines()
					if len(lines) > DefaultRingCapacity {
						t.Errorf("GetLines exceeded capacity: %d > %d", len(lines), DefaultRingCapacity)
						return
					}
					for _, l := range lines {
						if strings.TrimSpace(l) == "" {
							t.Errorf("observed blank line in GetLines snapshot")
							return
						}
					}
				case 3:
					if j%10 == 0 {
						Clear()
					} else {
						Log("STRESS", "extra worker=%d iter=%d", workerID, j)
					}
				}
			}
		}(id)
	}

	wg.Wait()

	// Final deterministic log entry after all workers complete.
	Log("DONE", "stress-complete")
	lines := GetLines()
	if len(lines) == 0 || len(lines) > DefaultRingCapacity {
		t.Fatalf("final ring len = %d, want 1..%d", len(lines), DefaultRingCapacity)
	}
	if !strings.Contains(lines[len(lines)-1], "[DONE] stress-complete") {
		t.Fatalf("last line mismatch: %q", lines[len(lines)-1])
	}

	if err := Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	diskData, err := os.ReadFile(filepath.Join(dir, LogFileName))
	if err != nil {
		t.Fatalf("ReadFile after stress: %v", err)
	}
	if !strings.Contains(string(diskData), "[DONE] stress-complete") {
		t.Fatalf("disk log missing final entry")
	}
}

func TestOpenStderrCrashFile_RotationAndPanicLog(t *testing.T) {
	resetLoggerForTest(t)

	dir := filepath.Join(t.TempDir(), "nested-crash")
	crashPath := filepath.Join(dir, CrashLogFileName)
	backupPath := crashPath + ".1"

	// 1. Fresh open creates directory and appends cleanly while <= MaxCrashLogBytes.
	f1, err := OpenStderrCrashFile(dir)
	if err != nil {
		t.Fatalf("OpenStderrCrashFile(initial): %v", err)
	}
	if _, err := f1.WriteString("initial-line\n"); err != nil {
		_ = f1.Close()
		t.Fatalf("WriteString initial: %v", err)
	}
	if err := f1.Close(); err != nil {
		t.Fatalf("Close f1: %v", err)
	}

	f1Append, err := OpenStderrCrashFile(dir)
	if err != nil {
		t.Fatalf("OpenStderrCrashFile(append): %v", err)
	}
	if _, err := f1Append.WriteString("second-line\n"); err != nil {
		_ = f1Append.Close()
		t.Fatalf("WriteString append: %v", err)
	}
	if err := f1Append.Close(); err != nil {
		t.Fatalf("Close f1Append: %v", err)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("did not expect backup file before exceeding MaxCrashLogBytes, stat err=%v", err)
	}

	// 2. Exceed MaxCrashLogBytes -> next OpenStderrCrashFile rotates existing log to .1.
	oversized := make([]byte, MaxCrashLogBytes+128)
	for i := range oversized {
		oversized[i] = 'X'
	}
	if err := os.WriteFile(crashPath, oversized, 0o644); err != nil {
		t.Fatalf("WriteFile oversized: %v", err)
	}

	f2, err := OpenStderrCrashFile(dir)
	if err != nil {
		t.Fatalf("OpenStderrCrashFile(rotated): %v", err)
	}
	if _, err := f2.WriteString("post-rotation-panic\n"); err != nil {
		_ = f2.Close()
		t.Fatalf("WriteString post-rotation: %v", err)
	}
	if err := f2.Close(); err != nil {
		t.Fatalf("Close f2: %v", err)
	}

	backupInfo, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("expected backup file %s after rotation: %v", backupPath, err)
	}
	if backupInfo.Size() != int64(len(oversized)) {
		t.Fatalf("backup size = %d, want %d", backupInfo.Size(), len(oversized))
	}
	rotatedData, err := os.ReadFile(crashPath)
	if err != nil {
		t.Fatalf("ReadFile rotated crashPath: %v", err)
	}
	if string(rotatedData) != "post-rotation-panic\n" {
		t.Fatalf("rotated crash log contents = %q, want %q", string(rotatedData), "post-rotation-panic\n")
	}

	// 3. LogPanic ignores nil and logs stack trace + tag [PANIC] to memory ring and disk log.
	if err := Init(dir); err != nil {
		t.Fatalf("diag.Init: %v", err)
	}
	LogPanic("noop", nil)
	if len(GetLines()) != 0 {
		t.Fatalf("LogPanic(nil) should be a no-op, got %v", GetLines())
	}

	LogPanic("watch-worker", "simulated crash")
	lines := GetLines()
	if len(lines) != 1 {
		t.Fatalf("GetLines() len after LogPanic = %d, want 1 (%v)", len(lines), lines)
	}
	if !strings.Contains(lines[0], "[PANIC] watch-worker panic: simulated crash") {
		t.Fatalf("panic log header mismatch: %q", lines[0])
	}
	if !strings.Contains(lines[0], "TestOpenStderrCrashFile_RotationAndPanicLog") {
		t.Fatalf("panic log missing stack trace frame: %q", lines[0])
	}
	if err := Close(); err != nil {
		t.Fatalf("diag.Close: %v", err)
	}
	diagData, err := os.ReadFile(filepath.Join(dir, LogFileName))
	if err != nil {
		t.Fatalf("ReadFile diag log: %v", err)
	}
	if !strings.Contains(string(diagData), "[PANIC] watch-worker panic: simulated crash") ||
		!strings.Contains(string(diagData), "TestOpenStderrCrashFile_RotationAndPanicLog") {
		t.Fatalf("disk diagnostic log missing panic/stack: %q", string(diagData))
	}
}
