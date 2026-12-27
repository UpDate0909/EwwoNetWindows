package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type streamStallError struct {
	timeout time.Duration
	err     error
}

func (e *streamStallError) Error() string {
	return fmt.Sprintf("stream stalled after %s without data: %v", e.timeout, e.err)
}

func (e *streamStallError) Unwrap() error {
	return e.err
}

type httpStatusError struct {
	statusCode int
	target     string
	isDownload bool
}

func (e *httpStatusError) Error() string {
	if e.isDownload {
		return fmt.Sprintf("installer download HTTP %d", e.statusCode)
	}
	return fmt.Sprintf("HTTP %d from %s", e.statusCode, e.target)
}

type nonTransientError struct {
	err error
}

func (e *nonTransientError) Error() string {
	return e.err.Error()
}

func (e *nonTransientError) Unwrap() error {
	return e.err
}

// stallCancelReader wraps resp.Body with an inactivity timer that cancels the
// attempt context if Read yields no bytes within timeout.
type stallCancelReader struct {
	rc      io.ReadCloser
	timeout time.Duration
	cancel  context.CancelFunc

	mu      sync.Mutex
	timer   *time.Timer
	stalled bool
	closed  bool
}

func newStallCancelReader(rc io.ReadCloser, timeout time.Duration, cancel context.CancelFunc) *stallCancelReader {
	r := &stallCancelReader{
		rc:      rc,
		timeout: timeout,
		cancel:  cancel,
	}
	if timeout > 0 && cancel != nil {
		r.timer = time.AfterFunc(timeout, r.onStall)
	}
	return r
}

func (r *stallCancelReader) onStall() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.stalled = true
	cancel := r.cancel
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (r *stallCancelReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if n > 0 {
		r.mu.Lock()
		if !r.closed && !r.stalled && r.timer != nil {
			if err == io.EOF {
				r.timer.Stop()
			} else {
				r.timer.Reset(r.timeout)
			}
		}
		r.mu.Unlock()
	}
	if err != nil {
		r.mu.Lock()
		stalled := r.stalled
		r.mu.Unlock()
		if stalled {
			return n, &streamStallError{timeout: r.timeout, err: err}
		}
	}
	return n, err
}

func (r *stallCancelReader) Close() error {
	r.mu.Lock()
	r.closed = true
	t := r.timer
	r.timer = nil
	r.mu.Unlock()
	if t != nil {
		t.Stop()
	}
	return r.rc.Close()
}

func buildUpdateHTTPClient(
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	allowedOrigin *url.URL,
	allowHTTP bool,
) *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: defaultHeaderTimeout,
	}
	if dialFn != nil {
		tr.DialContext = dialFn
	} else {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		tr.DialContext = d.DialContext
	}
	return &http.Client{
		Transport: tr,
		Timeout:   0,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxAllowedRedirects {
				return &nonTransientError{err: errors.New("too many redirects")}
			}
			if !isAllowedUpdateURL(req.URL, allowedOrigin, allowHTTP) {
				return &nonTransientError{err: fmt.Errorf("redirect target %q rejected by update origin policy", req.URL.String())}
			}
			return nil
		},
	}
}

func isTransientTransportError(parentCtx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if parentCtx != nil && parentCtx.Err() != nil {
		return false
	}
	var nt *nonTransientError
	if errors.As(err, &nt) {
		return false
	}
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.statusCode >= 500 ||
			statusErr.statusCode == http.StatusTooManyRequests ||
			statusErr.statusCode == http.StatusRequestTimeout
	}
	var stallErr *streamStallError
	if errors.As(err, &stallErr) {
		return true
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unexpected eof") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "size mismatch") ||
		strings.Contains(msg, "empty or truncated")
}

type attemptSpec struct {
	client         *http.Client
	label          string
	isBackup       bool
	maxAttempts    int
	attemptTimeout time.Duration
	stallTimeout   time.Duration
}

func runWithFallback[T any](
	m *Manager,
	parentCtx context.Context,
	opName string,
	primaryAttemptTimeout time.Duration,
	backupAttemptTimeout time.Duration,
	fn func(client *http.Client, attemptTimeout, stallTimeout time.Duration) (T, error),
) (T, error) {
	var zero T
	hasBackup := m.backupClient != nil
	if !hasBackup {
		return fn(m.primaryClient, backupAttemptTimeout, m.proxyStallTimeout)
	}

	primarySpec := attemptSpec{
		client:         m.primaryClient,
		label:          "direct",
		isBackup:       false,
		maxAttempts:    1,
		attemptTimeout: primaryAttemptTimeout,
		stallTimeout:   m.directStallTimeout,
	}
	backupSpec := attemptSpec{
		client:         m.backupClient,
		label:          "overseas fallback",
		isBackup:       true,
		maxAttempts:    maxBackupAttempts,
		attemptTimeout: backupAttemptTimeout,
		stallTimeout:   m.proxyStallTimeout,
	}

	first, second := primarySpec, backupSpec
	if m.cfg.PreferFallbackFn != nil && m.cfg.PreferFallbackFn() {
		first, second = backupSpec, primarySpec
	}

	runTier := func(spec attemptSpec) (T, error) {
		var lastErr error
		for attempt := 1; attempt <= spec.maxAttempts; attempt++ {
			if parentCtx.Err() != nil {
				if lastErr != nil {
					return zero, lastErr
				}
				return zero, parentCtx.Err()
			}
			res, err := fn(spec.client, spec.attemptTimeout, spec.stallTimeout)
			if err == nil {
				return res, nil
			}
			if tr, ok := spec.client.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
			if spec.isBackup && m.cfg.OnBackupFailureFn != nil {
				m.cfg.OnBackupFailureFn(err)
			}
			lastErr = err
			if attempt < spec.maxAttempts && isTransientTransportError(parentCtx, err) {
				m.logf("%s %s attempt %d/%d failed (%v); retrying", spec.label, opName, attempt, spec.maxAttempts, err)
				continue
			}
			break
		}
		return zero, lastErr
	}

	res, firstErr := runTier(first)
	if firstErr == nil {
		return res, nil
	}
	if parentCtx.Err() != nil {
		return zero, firstErr
	}

	m.logf("%s %s failed (%v); switching to %s", first.label, opName, firstErr, second.label)
	res2, secondErr := runTier(second)
	if secondErr == nil {
		return res2, nil
	}
	if first.isBackup {
		return zero, fmt.Errorf("%v (direct fallback: %v)", firstErr, secondErr)
	}
	return zero, fmt.Errorf("%v (fallback: %v)", firstErr, secondErr)
}

func (m *Manager) fetchBytesWithFallback(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	return runWithFallback(
		m,
		ctx,
		"manifest fetch",
		m.directRequestTimeout,
		m.requestTimeout,
		func(client *http.Client, attemptTimeout, stallTimeout time.Duration) ([]byte, error) {
			return doGetBytes(ctx, client, rawURL, limit, attemptTimeout, stallTimeout)
		},
	)
}

func (m *Manager) downloadAndVerifyFile(ctx context.Context, rawURL, destPath, expectedSHA string, expectedSize int64) (int64, error) {
	return runWithFallback(
		m,
		ctx,
		"installer download",
		m.directAttemptTimeout,
		m.proxyAttemptTimeout,
		func(client *http.Client, attemptTimeout, stallTimeout time.Duration) (int64, error) {
			return downloadToTempAndVerify(ctx, client, m.platform, rawURL, destPath, expectedSHA, expectedSize, attemptTimeout, stallTimeout)
		},
	)
}

func (m *Manager) nextCheckInterval() time.Duration {
	st := m.StatusSnapshot()
	if !st.Ready && (st.Available || st.Error != "") && m.retryIntervalOnError > 0 {
		return m.retryIntervalOnError
	}
	if m.cfg.CheckInterval > 0 {
		return m.cfg.CheckInterval
	}
	return defaultCheckInterval
}

// TriggerAsyncCheckIfPending wakes the background update loop immediately when no
// verified installer is ready and either an update failed, is pending, or has never been checked.
func (m *Manager) TriggerAsyncCheckIfPending(ctx context.Context) {
	if m == nil || m.cfg.Disabled {
		return
	}
	if ctx != nil && ctx.Err() != nil {
		return
	}
	st := m.StatusSnapshot()
	if !st.Ready && (st.Available || st.Error != "" || st.LastChecked == "") {
		select {
		case m.wakeCheckCh <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) logf(format string, args ...any) {
	if m == nil || m.cfg.LogFn == nil {
		return
	}
	m.cfg.LogFn(format, args...)
}
