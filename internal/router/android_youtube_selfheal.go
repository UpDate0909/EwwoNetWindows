package router

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"ewwonet/internal/config"
	"ewwonet/internal/diag"
	"ewwonet/internal/telemetry"
)

const (
	androidYTProbeHost        = "www.youtube.com"
	androidYTProbeAddr        = "www.youtube.com:443"
	androidYTProbeMinInterval = 90 * time.Second
	androidYTProbeTimeout     = 2500 * time.Millisecond
)

func (r *Router) isAndroidYouTubeOverseasActive(cfg config.AppConfig, kernelActive bool) bool {
	if r == nil || kernelActive || !cfg.MasterEnabled || !cfg.OverseasEnabled || !cfg.YouTubeDesync {
		return false
	}
	until := r.androidYouTubeOverseasUntil.Load()
	return until > 0 && time.Now().UnixNano() < until
}

func (r *Router) activateAndroidYouTubeOverseas() {
	if r == nil {
		return
	}
	cfg := config.Get()
	if !cfg.MasterEnabled || !cfg.OverseasEnabled || !cfg.YouTubeDesync {
		return
	}
	r.androidYouTubeOverseasUntil.Store(time.Now().Add(androidYouTubeOverseasTTL).UnixNano())
}

// ClearAndroidYouTubeOverseas resets the non-kernel YouTube overseas fallback shield
// so the next check or background probe re-tests direct ByeDPI socket desync on the
// current network/ISP (e.g. after switching Wi-Fi or tapping manual rescan).
func (r *Router) ClearAndroidYouTubeOverseas() {
	if r == nil {
		return
	}
	r.androidYouTubeOverseasUntil.Store(0)
	r.androidYTProbeLastUnix.Store(0)
}

// TriggerAndroidYouTubeProbe is intentionally a no-op as of the v2.10.271 stabilization fix:
// running proactive YouTube probes at VPN start and calling RecordDialFailure/RotateNode
// against the global proxy pool caused working nodes to thrash and drop all TV apps.
// The passive 30-minute androidYouTubeOverseasUntil shield activates strictly on real
// YouTube desync failures without mutating the global proxy pool.
func (r *Router) TriggerAndroidYouTubeProbe(_ context.Context) {}

// runAndroidYouTubeSelfHealProbe executes a read-only YouTube direct-desync probe and,
// on failure, switches ALL YouTube hosts straight to the active overseas proxy for 30 minutes
// WITHOUT rotating or penalizing nodes in the global pool (Zero-Disruption guarantee).
func (r *Router) runAndroidYouTubeSelfHealProbe(
	ctx context.Context,
	goos string,
	kernelActive bool,
	directProbeFn func(context.Context) error,
) bool {
	if r == nil || goos != "android" || kernelActive || directProbeFn == nil {
		return false
	}
	cfg := config.Get()
	if !cfg.MasterEnabled || !cfg.OverseasEnabled || !cfg.YouTubeDesync {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pCtx, cancel := context.WithTimeout(ctx, androidYTProbeTimeout*2)
	defer cancel()

	err := directProbeFn(pCtx)
	if err == nil {
		diag.Log("ANDROID-YT", "Direct socket desync reached YouTube /generate_204 OK; keeping fast direct desync lane")
		return false
	}

	r.activateAndroidYouTubeOverseas()
	telemetry.RecordAutoHeal(androidYTProbeHost, "android_youtube_overseas", fmt.Sprintf("probe failed: %v", err))
	diag.Log("ANDROID-YT", "Direct socket desync failed (%v); switched all YouTube hosts to overseas tunnel for %s (pool untouched)", err, androidYouTubeOverseasTTL)
	return true
}

func (r *Router) probeYouTubeGenerate204Desync(ctx context.Context) error {
	dCtx, cancel := context.WithTimeout(ctx, androidYTProbeTimeout)
	defer cancel()
	rawConn, err := r.desyncProbeDial(dCtx, "tcp", androidYTProbeAddr)
	if err != nil {
		return err
	}
	defer rawConn.Close()
	return probeYouTubeGenerate204OverConn(dCtx, rawConn, androidYTProbeHost)
}

func probeYouTubeGenerate204OverConn(ctx context.Context, rawConn net.Conn, serverName string) error {
	if rawConn == nil {
		return errors.New("nil connection")
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(androidYTProbeTimeout))
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	})
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return err
	}
	req := fmt.Sprintf("GET /generate_204 HTTP/1.1\r\nHost: %s\r\nUser-Agent: EwwoNet-HealthProbe\r\nConnection: close\r\n\r\n", serverName)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusFound {
		return nil
	}
	return fmt.Errorf("unexpected YouTube probe status %s", strings.TrimSpace(resp.Status))
}
