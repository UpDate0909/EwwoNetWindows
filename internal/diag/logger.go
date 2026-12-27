package diag

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRingCapacity is the maximum number of log lines retained in memory.
	DefaultRingCapacity = 500
	// MaxLogFileBytes is the 2MB rotation threshold for ewwonet_diagnostic.log.
	MaxLogFileBytes = 2 * 1024 * 1024
	// LogFileName is the diagnostic log filename.
	LogFileName = "ewwonet_diagnostic.log"
	// CrashLogFileName is the bounded stderr/panic capture filename for ewwonet_core.
	CrashLogFileName = "ewwonet_core_stderr.log"
	// MaxCrashLogBytes is the 512KB rotation threshold for ewwonet_core_stderr.log.
	MaxCrashLogBytes = 512 * 1024
)

// LogRing is a thread-safe bounded circular buffer of formatted log lines.
type LogRing struct {
	mu       sync.RWMutex
	capacity int
	lines    []string
	head     int
	count    int
}

// NewLogRing creates a LogRing with the specified capacity (defaults to 500 if <= 0).
func NewLogRing(capacity int) *LogRing {
	if capacity <= 0 {
		capacity = DefaultRingCapacity
	}
	return &LogRing{
		capacity: capacity,
		lines:    make([]string, capacity),
	}
}

// Add appends a line to the ring buffer, overwriting the oldest entry when full.
func (r *LogRing) Add(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count < r.capacity {
		idx := (r.head + r.count) % r.capacity
		r.lines[idx] = line
		r.count++
		return
	}
	r.lines[r.head] = line
	r.head = (r.head + 1) % r.capacity
}

// Lines returns a chronological snapshot copy of all lines currently in the ring.
func (r *LogRing) Lines() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.count == 0 {
		return []string{}
	}
	out := make([]string, r.count)
	for i := 0; i < r.count; i++ {
		out[i] = r.lines[(r.head+i)%r.capacity]
	}
	return out
}

// Clear resets the ring buffer.
func (r *LogRing) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.lines {
		r.lines[i] = ""
	}
	r.head = 0
	r.count = 0
}

var (
	ring = NewLogRing(DefaultRingCapacity)

	fileMu   sync.Mutex
	logDir   string
	logFile  *os.File
	fileSize int64
)

// Init initializes the rotating diagnostic file logger in logDir.
// If logDir is empty, it defaults to the current working directory.
func Init(dir string) error {
	fileMu.Lock()
	defer fileMu.Unlock()

	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
		fileSize = 0
	}

	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create log dir %s: %w", dir, err)
	}
	logDir = dir

	return openLogFileLocked()
}

func openLogFileLocked() error {
	path := filepath.Join(logDir, LogFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", path, err)
	}
	info, err := f.Stat()
	if err == nil {
		fileSize = info.Size()
	} else {
		fileSize = 0
	}
	logFile = f
	return nil
}

func rotateIfNeededLocked(incomingBytes int64) {
	if logFile == nil || logDir == "" {
		return
	}
	if fileSize+incomingBytes <= MaxLogFileBytes {
		return
	}
	_ = logFile.Close()
	logFile = nil
	fileSize = 0

	mainPath := filepath.Join(logDir, LogFileName)
	backupPath := filepath.Join(logDir, LogFileName+".1")
	_ = os.Remove(backupPath)
	_ = os.Rename(mainPath, backupPath)
	_ = openLogFileLocked()
}

// Log writes a timestamped, tagged message to the in-memory LogRing and diagnostic file.
func Log(tag, format string, args ...any) {
	tag = strings.ToUpper(strings.TrimSpace(tag))
	if tag == "" {
		tag = "CORE"
	}
	msg := fmt.Sprintf(format, args...)
	msg = strings.TrimRight(msg, "\r\n")
	line := fmt.Sprintf("%s [%s] %s", time.Now().Format("2006-01-02 15:04:05.000"), tag, msg)

	ring.Add(line)

	fileMu.Lock()
	defer fileMu.Unlock()
	if logFile != nil {
		raw := line + "\n"
		rotateIfNeededLocked(int64(len(raw)))
		if logFile != nil {
			if n, err := logFile.WriteString(raw); err == nil {
				fileSize += int64(n)
			}
		}
	}
}

// LogRoute logs a routing decision for a given application, target host/address, and lane.
func LogRoute(app, target, lane string) {
	app = strings.TrimSpace(app)
	if app == "" {
		app = "system"
	}
	target = strings.TrimSpace(target)
	if target == "" {
		target = "-"
	}
	lane = strings.TrimSpace(lane)
	if lane == "" {
		lane = "unknown"
	}
	Log("ROUTE", "app=%s target=%s lane=%s", app, target, lane)
}

// GetLines returns up to 500 recent diagnostic log lines from the in-memory ring.
func GetLines() []string {
	return ring.Lines()
}

// Clear empties the in-memory log ring buffer.
func Clear() {
	ring.Clear()
}

// OpenStderrCrashFile ensures dir exists, rotates ewwonet_core_stderr.log to .1
// if it exceeds MaxCrashLogBytes, and opens it for appending.
func OpenStderrCrashFile(dir string) (*os.File, error) {
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create crash log dir %s: %w", dir, err)
	}

	path := filepath.Join(dir, CrashLogFileName)
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if info, err := os.Stat(path); err == nil && info.Size() > MaxCrashLogBytes {
		backupPath := path + ".1"
		_ = os.Remove(backupPath)
		if renameErr := os.Rename(path, backupPath); renameErr != nil {
			flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		}
	}

	f, err := os.OpenFile(path, flags, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open crash log file %s: %w", path, err)
	}
	return f, nil
}

// LogPanic captures the current goroutine stack trace and logs a recovered panic cleanly.
func LogPanic(component string, recovered any) {
	if recovered == nil {
		return
	}
	component = strings.TrimSpace(component)
	if component == "" {
		component = "core"
	}
	stack := strings.TrimRight(string(debug.Stack()), "\r\n")
	Log("PANIC", "%s panic: %v\n%s", component, recovered, stack)
}

// Close flushes and closes the diagnostic log file handle if open.
func Close() error {
	fileMu.Lock()
	defer fileMu.Unlock()
	if logFile == nil {
		return nil
	}
	err := logFile.Close()
	logFile = nil
	fileSize = 0
	return err
}
