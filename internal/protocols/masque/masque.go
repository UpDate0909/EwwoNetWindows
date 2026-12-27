package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ewwonet/internal/diag"
	"ewwonet/internal/dns"
	"ewwonet/internal/harvester"
	"ewwonet/internal/protocols"
	"ewwonet/internal/protocols/amneziawg"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	"golang.org/x/crypto/curve25519"
)

const (
	// DefaultMASQUEEndpoint1 is the primary Cloudflare consumer MASQUE IPv4 endpoint.
	DefaultMASQUEEndpoint1 = "162.159.198.1:443"
	// DefaultMASQUEEndpoint2 is the secondary Cloudflare consumer MASQUE IPv4 endpoint.
	DefaultMASQUEEndpoint2 = "162.159.198.2:443"
	// DefaultMASQUESNI is the TLS SNI expected by Cloudflare consumer MASQUE.
	DefaultMASQUESNI = "consumer-masque.cloudflareclient.com"
	// DefaultRegistrationURL is the Cloudflare WARP client registration API endpoint.
	DefaultRegistrationURL = "https://api.cloudflareclient.com/v0a4471/reg"
	// DefaultConnectUDPProbe is a neutral public non-isolated destination used by Manager.Probe.
	DefaultConnectUDPProbe = "1.1.1.1:443"

	// ModeIdle indicates no active probed MASQUE/WARP+ session.
	ModeIdle = "idle"
	// ModeUsqueH3 indicates an active HTTP/3 MASQUE CONNECT-UDP tunnel mode.
	ModeUsqueH3 = "usque-h3"
	// ModeUsqueH3ConnectIP indicates an active HTTP/3 MASQUE CONNECT-IP (RFC 9484 / cf-connect-ip) tunnel mode.
	ModeUsqueH3ConnectIP = "usque-h3-connect-ip"
	// ModeUsqueH2ConnectIP indicates an active HTTP/2 over TLS/TCP MASQUE CONNECT-IP tunnel mode.
	ModeUsqueH2ConnectIP = "usque-h2-connect-ip"
	// ModeWarpPlus indicates an AmneziaWG-wrapped WARP+ configuration mode.
	ModeWarpPlus = "warp-plus"
	// ModeWarpInWarp indicates chained dual-hop WARP-in-WARP (Gool) tunnel mode.
	ModeWarpInWarp = "warp-in-warp"

	masqueRecvQueueSize      = 256
	defaultRegTimeout        = 10 * time.Second
	defaultHandshakeTimeout  = 3 * time.Second
	defaultIdleTimeout       = 30 * time.Second
	defaultWARPEndpointPort  = 2408
	rfc9298UDPContextID      = uint64(0)
	maxRegistrationRespBytes = 1 << 20
)

// ErrWARPIsolatedDomain is returned when a destination host or application is isolated from Cloudflare WARP/MASQUE.
var ErrWARPIsolatedDomain = errors.New("destination is isolated from Cloudflare WARP/MASQUE")

var claudeAndOpenAIDomains = []string{
	"claude.ai",
	"claude.com",
	"claude.usercontent.com",
	"anthropic.com",
	"chatgpt.com",
	"openai.com",
	"oaistatic.com",
	"oaiusercontent.com",
}

var isolatedAppKeywords = []string{
	"language_server",
	"claude",
	"anthropic",
	"chatgpt",
	"openai",
	"codex",
}

func cleanHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h
}

func matchesHostList(host string, domains []string) bool {
	h := cleanHost(host)
	if h == "" {
		return false
	}
	for _, d := range domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// IsIsolatedFromWARP returns true if the destination host or application must NEVER be routed
// through Cloudflare WARP/MASQUE (Antigravity, Google AI/Search/Workspace/Auth, Claude/Anthropic,
// OpenAI/ChatGPT/Codex, Russian domains, local/LAN targets, direct game domains, or connectivity checks).
func IsIsolatedFromWARP(host, appName string) bool {
	lowerApp := strings.ToLower(strings.TrimSpace(appName))
	if dns.IsAntigravityApp(appName) {
		return true
	}
	for _, kw := range isolatedAppKeywords {
		if strings.Contains(lowerApp, kw) {
			return true
		}
	}

	h := cleanHost(host)
	if h == "" {
		return false
	}
	if strings.Contains(h, "antigravity") ||
		dns.IsAntigravityHost(h) ||
		dns.IsGoogleAIHost(h) ||
		dns.IsGoogleSearchOrWorkspaceHost(h) ||
		dns.IsGoogleAuthHost(h) ||
		matchesHostList(h, claudeAndOpenAIDomains) ||
		dns.IsRussianDomain(h) ||
		dns.IsLocalOrLAN(h) ||
		dns.IsDirectGameDomain(h) ||
		dns.IsConnectivityCheckDomain(h) {
		return true
	}
	return false
}

func checkIsolationForTarget(targetHost, appName, targetHostPort string) error {
	portHost := extractHostFromHostPort(targetHostPort)
	checkHost := strings.TrimSpace(targetHost)
	if checkHost == "" {
		checkHost = portHost
	}
	if IsIsolatedFromWARP(checkHost, appName) {
		return ErrWARPIsolatedDomain
	}
	if portHost != "" && IsIsolatedFromWARP(portHost, appName) {
		return ErrWARPIsolatedDomain
	}
	return nil
}

func extractHostFromHostPort(hostPort string) string {
	trimmed := strings.TrimSpace(hostPort)
	if trimmed == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return cleanHost(h)
	}
	return cleanHost(trimmed)
}

// Credentials stores a Cloudflare WARP/MASQUE identity (ECDSA P-256 + X25519) and peer configuration.
type Credentials struct {
	DeviceID            string `json:"device_id"`
	LicenseKey          string `json:"license_key,omitempty"`
	Token               string `json:"token,omitempty"`
	PrivateKeyPEM       string `json:"private_key_pem"`
	PublicKey           string `json:"public_key"`
	WGPrivateKey        string `json:"wg_private_key,omitempty"`
	WGPublicKey         string `json:"wg_public_key,omitempty"`
	PeerPublicKey       string `json:"peer_public_key"`
	MASQUEPeerPublicKey string `json:"masque_peer_public_key,omitempty"`
	MASQUEEndpointV4    string `json:"masque_endpoint_v4,omitempty"`
	MASQUEEnrolled      bool   `json:"masque_enrolled,omitempty"`
	EndpointV4          string `json:"endpoint_v4"`
	EndpointPort        int    `json:"endpoint_port"`
	ClientIPv4          string `json:"client_ipv4"`
	ClientIPv6          string `json:"client_ipv6,omitempty"`
	CreatedAt           string `json:"created_at"`
}

type cfRegRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id"`
	FCMToken  string `json:"fcm_token"`
	ToS       string `json:"tos"`
	Model     string `json:"model"`
	Type      string `json:"type"`
	KeyType   string `json:"key_type,omitempty"`
	TunType   string `json:"tunnel_type,omitempty"`
	Locale    string `json:"locale"`
}

type cfRegResponse struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	License string `json:"license"`
	Account struct {
		ID      string `json:"id"`
		License string `json:"license"`
	} `json:"account"`
	Config struct {
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4    string `json:"v4"`
				V6    string `json:"v6"`
				Host  string `json:"host"`
				Port  int    `json:"port"`
				Ports []int  `json:"ports"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// RegisterIdentity generates a fresh ECDSA P-256 identity and X25519 WireGuard keypair,
// registers the device with Cloudflare WARP (or a custom apiURL), and returns parsed Credentials.
func RegisterIdentity(ctx context.Context, httpClient *http.Client, apiURL string) (Credentials, error) {
	return registerWARPIdentity(ctx, httpClient, apiURL, true)
}

func registerWARPIdentity(ctx context.Context, httpClient *http.Client, apiURL string, enrollMASQUE bool) (Credentials, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	targetURL := strings.TrimSpace(apiURL)
	if targetURL == "" {
		targetURL = DefaultRegistrationURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultRegTimeout}
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Credentials{}, fmt.Errorf("masque: generate ECDSA P-256 key: %w", err)
	}
	ecDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return Credentials{}, fmt.Errorf("masque: marshal ECDSA private key: %w", err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: ecDER,
	}))
	spkiDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return Credentials{}, fmt.Errorf("masque: marshal ECDSA SPKI public key: %w", err)
	}
	spkiB64 := base64.StdEncoding.EncodeToString(spkiDER)

	var wgPriv [32]byte
	if _, err := io.ReadFull(rand.Reader, wgPriv[:]); err != nil {
		return Credentials{}, fmt.Errorf("masque: generate X25519 key: %w", err)
	}
	wgPriv[0] &= 248
	wgPriv[31] = (wgPriv[31] & 127) | 64
	wgPub, err := curve25519.X25519(wgPriv[:], curve25519.Basepoint)
	if err != nil {
		return Credentials{}, fmt.Errorf("masque: derive X25519 public key: %w", err)
	}
	wgPrivB64 := base64.StdEncoding.EncodeToString(wgPriv[:])
	wgPubB64 := base64.StdEncoding.EncodeToString(wgPub)

	isCloudflareReg := strings.Contains(strings.ToLower(targetURL), "cloudflareclient.com")

	now := time.Now().UTC()
	payload := cfRegRequest{
		Key:       spkiB64,
		InstallID: "",
		FCMToken:  "",
		ToS:       now.Format("2006-01-02T15:04:05.000Z"),
		Model:     "PC",
		Type:      "Android",
		Locale:    "en_US",
	}
	if isCloudflareReg {
		// Step 1 on real Cloudflare API registers Curve25519 WireGuard keys, then Step 2 PATCH
		// upgrades the device into secp256r1/masque mode so both WARP+ WG and MASQUE peer info populate.
		payload.Key = wgPubB64
		payload.KeyType = "curve25519"
		payload.TunType = "wireguard"
	} else {
		payload.Model = "Windows"
		payload.Type = "Windows"
	}
	reqBody, err := json.Marshal(payload)
	if err != nil {
		return Credentials{}, fmt.Errorf("masque: marshal registration request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(reqBody))
	if err != nil {
		return Credentials{}, fmt.Errorf("masque: build registration request: %w", err)
	}
	if isCloudflareReg {
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "WARP for Android")
		req.Header.Set("CF-Client-Version", "a-6.35-4471")
	} else {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "okhttp/3.12.1")
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return Credentials{}, fmt.Errorf("masque: registration request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistrationRespBytes))
	if err != nil {
		return Credentials{}, fmt.Errorf("masque: read registration response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Credentials{}, fmt.Errorf("masque: registration HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var parsed cfRegResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return Credentials{}, fmt.Errorf("masque: decode registration response: %w", err)
	}

	if strings.TrimSpace(parsed.ID) == "" {
		return Credentials{}, errors.New("masque: registration response missing device id")
	}
	if len(parsed.Config.Peers) == 0 {
		return Credentials{}, errors.New("masque: registration response missing peers")
	}

	peer := parsed.Config.Peers[0]
	peerPub := strings.TrimSpace(peer.PublicKey)
	if peerPub == "" {
		return Credentials{}, errors.New("masque: registration response missing peer public_key")
	}

	epHost, epPort, err := parseRegistrationEndpoint(peer.Endpoint.V4, peer.Endpoint.Port, peer.Endpoint.Ports)
	if err != nil {
		return Credentials{}, err
	}

	licenseKey := strings.TrimSpace(parsed.Account.License)
	if licenseKey == "" {
		licenseKey = strings.TrimSpace(parsed.License)
	}

	creds := Credentials{
		DeviceID:       strings.TrimSpace(parsed.ID),
		LicenseKey:     licenseKey,
		Token:          strings.TrimSpace(parsed.Token),
		PrivateKeyPEM:  privPEM,
		PublicKey:      spkiB64,
		WGPrivateKey:   wgPrivB64,
		WGPublicKey:    wgPubB64,
		PeerPublicKey:  peerPub,
		MASQUEEnrolled: !isCloudflareReg,
		EndpointV4:     epHost,
		EndpointPort:   epPort,
		ClientIPv4:     strings.TrimSpace(parsed.Config.Interface.Addresses.V4),
		ClientIPv6:     strings.TrimSpace(parsed.Config.Interface.Addresses.V6),
		CreatedAt:      now.Format(time.RFC3339),
	}

	if isCloudflareReg && enrollMASQUE {
		patched, patchErr := patchMASQUEEnrollment(ctx, httpClient, targetURL, creds)
		if patchErr != nil {
			return Credentials{}, patchErr
		}
		creds = patched
	}
	if err := validateCredentials(creds); err != nil {
		return Credentials{}, err
	}
	return creds, nil
}

func patchMASQUEEnrollment(ctx context.Context, httpClient *http.Client, baseRegURL string, creds Credentials) (Credentials, error) {
	if strings.TrimSpace(creds.DeviceID) == "" || strings.TrimSpace(creds.Token) == "" || strings.TrimSpace(creds.PublicKey) == "" {
		return creds, errors.New("masque: incomplete credentials for secp256r1 PATCH enrollment")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultRegTimeout}
	}
	patchURL := strings.TrimRight(strings.TrimSpace(baseRegURL), "/") + "/" + creds.DeviceID
	patchBody, err := json.Marshal(map[string]any{
		"key":          creds.PublicKey,
		"key_type":     "secp256r1",
		"tunnel_type":  "masque",
		"warp_enabled": true,
	})
	if err != nil {
		return creds, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, patchURL, bytes.NewReader(patchBody))
	if err != nil {
		return creds, fmt.Errorf("masque: build enrollment PATCH request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+creds.Token)
	req.Header.Set("User-Agent", "WARP for Android")
	req.Header.Set("CF-Client-Version", "a-6.35-4471")

	resp, err := httpClient.Do(req)
	if err != nil {
		return creds, fmt.Errorf("masque: enrollment PATCH failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistrationRespBytes))
	if err != nil {
		return creds, fmt.Errorf("masque: read enrollment PATCH response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return creds, fmt.Errorf("masque: enrollment PATCH HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var parsed cfRegResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return creds, fmt.Errorf("masque: decode enrollment PATCH response: %w", err)
	}
	if len(parsed.Config.Peers) > 0 {
		if pub := strings.TrimSpace(parsed.Config.Peers[0].PublicKey); pub != "" {
			creds.MASQUEPeerPublicKey = pub
		}
		if mHost, _, epErr := parseRegistrationEndpoint(parsed.Config.Peers[0].Endpoint.V4, 443, parsed.Config.Peers[0].Endpoint.Ports); epErr == nil && mHost != "" {
			creds.MASQUEEndpointV4 = mHost
		}
	}
	if v4 := strings.TrimSpace(parsed.Config.Interface.Addresses.V4); v4 != "" {
		creds.ClientIPv4 = v4
	}
	if v6 := strings.TrimSpace(parsed.Config.Interface.Addresses.V6); v6 != "" {
		creds.ClientIPv6 = v6
	}
	creds.MASQUEEnrolled = true
	return creds, nil
}

func parseRegistrationEndpoint(rawV4 string, explicitPort int, ports []int) (string, int, error) {
	v4 := strings.TrimSpace(rawV4)
	if v4 == "" {
		return "", 0, errors.New("masque: registration response missing endpoint.v4")
	}

	host := ""
	port := 0
	if h, pStr, err := net.SplitHostPort(v4); err == nil {
		host = strings.Trim(strings.TrimSpace(h), "[]")
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
			port = p
		}
	} else {
		host = strings.Trim(v4, "[]")
	}

	if port == 0 && explicitPort > 0 && explicitPort <= 65535 {
		port = explicitPort
	}
	if port == 0 && len(ports) > 0 {
		for _, candidate := range ports {
			if candidate == defaultWARPEndpointPort {
				port = candidate
				break
			}
		}
		if port == 0 {
			for _, candidate := range ports {
				if candidate > 0 && candidate <= 65535 {
					port = candidate
					break
				}
			}
		}
	}
	if port == 0 {
		port = defaultWARPEndpointPort
	}

	if host == "" {
		return "", 0, errors.New("masque: registration response resolved empty endpoint host")
	}
	return host, port, nil
}

func validateCredentials(c Credentials) error {
	if strings.TrimSpace(c.DeviceID) == "" {
		return errors.New("masque: credentials missing device_id")
	}
	if strings.TrimSpace(c.PrivateKeyPEM) == "" {
		return errors.New("masque: credentials missing private_key_pem")
	}
	block, _ := pem.Decode([]byte(c.PrivateKeyPEM))
	if block == nil {
		return errors.New("masque: credentials contain invalid private_key_pem")
	}
	if _, err := parseECDSAPrivateKeyDER(block.Bytes); err != nil {
		return fmt.Errorf("masque: invalid private_key_pem: %w", err)
	}
	if strings.TrimSpace(c.PublicKey) == "" {
		return errors.New("masque: credentials missing public_key")
	}
	spkiBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.PublicKey))
	if err != nil {
		return fmt.Errorf("masque: invalid public_key base64: %w", err)
	}
	pubAny, err := x509.ParsePKIXPublicKey(spkiBytes)
	if err != nil {
		return fmt.Errorf("masque: invalid public_key SPKI: %w", err)
	}
	if _, ok := pubAny.(*ecdsa.PublicKey); !ok {
		return errors.New("masque: public_key is not ECDSA")
	}
	if strings.TrimSpace(c.PeerPublicKey) == "" {
		return errors.New("masque: credentials missing peer_public_key")
	}
	if strings.TrimSpace(c.EndpointV4) == "" {
		return errors.New("masque: credentials missing endpoint_v4")
	}
	if c.EndpointPort <= 0 || c.EndpointPort > 65535 {
		return fmt.Errorf("masque: invalid endpoint_port %d", c.EndpointPort)
	}
	return nil
}

func parseECDSAPrivateKeyDER(der []byte) (*ecdsa.PrivateKey, error) {
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	ecKey, ok := anyKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("pkcs8 key is not ECDSA")
	}
	return ecKey, nil
}

// SaveCredentials atomically writes creds as formatted JSON to path (e.g. warp_credentials.json).
func SaveCredentials(path string, creds Credentials) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return errors.New("masque: empty credentials path")
	}
	if err := validateCredentials(creds); err != nil {
		return err
	}

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("masque: create credentials dir: %w", err)
	}

	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("masque: encode credentials JSON: %w", err)
	}
	data = append(data, '\n')

	tmpFile, err := os.CreateTemp(dir, ".warp_credentials_*.tmp")
	if err != nil {
		return fmt.Errorf("masque: create temp credentials file: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("masque: write temp credentials file: %w", err)
	}
	_ = tmpFile.Chmod(0o600)
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("masque: sync temp credentials file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("masque: close temp credentials file: %w", err)
	}

	if err := os.Rename(tmpName, cleanPath); err != nil {
		return fmt.Errorf("masque: commit credentials file: %w", err)
	}
	cleanupTmp = false
	return nil
}

// LoadCredentials reads and validates Credentials from path.
func LoadCredentials(path string) (Credentials, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return Credentials{}, errors.New("masque: empty credentials path")
	}
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return Credentials{}, fmt.Errorf("masque: read credentials file: %w", err)
	}
	var creds Credentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return Credentials{}, fmt.Errorf("masque: parse credentials JSON: %w", err)
	}
	if err := validateCredentials(creds); err != nil {
		return Credentials{}, err
	}
	return creds, nil
}

type targetRemoteAddr string

func (a targetRemoteAddr) Network() string { return "udp" }
func (a targetRemoteAddr) String() string  { return string(a) }

// MASQUEUDPConn wraps an RFC 9298 HTTP/3 CONNECT-UDP tunnel stream as a net.Conn and net.PacketConn.
type MASQUEUDPConn struct {
	str     *http3.RequestStream
	qConn   *quic.Conn
	qTr     *quic.Transport
	udpConn net.PacketConn
	ownsUDP bool

	local  net.Addr
	remote net.Addr

	closeCtx    context.Context
	closeCancel context.CancelFunc
	recvCh      chan []byte
	done        chan struct{}
	wg          sync.WaitGroup

	errMu   sync.Mutex
	recvErr error

	deadlineMu     sync.Mutex
	readDeadline   time.Time
	writeDeadline  time.Time
	deadlineNotify chan struct{}

	closed    atomic.Bool
	closeOnce sync.Once
	onClose   func()
}

var (
	_ net.Conn       = (*MASQUEUDPConn)(nil)
	_ net.PacketConn = (*MASQUEUDPConn)(nil)
)

func newMASQUEUDPConn(
	str *http3.RequestStream,
	qConn *quic.Conn,
	qTr *quic.Transport,
	udpConn net.PacketConn,
	ownsUDP bool,
	targetHostPort string,
) *MASQUEUDPConn {
	closeCtx, closeCancel := context.WithCancel(context.Background())
	c := &MASQUEUDPConn{
		str:            str,
		qConn:          qConn,
		qTr:            qTr,
		udpConn:        udpConn,
		ownsUDP:        ownsUDP,
		local:          qConn.LocalAddr(),
		remote:         targetRemoteAddr(targetHostPort),
		closeCtx:       closeCtx,
		closeCancel:    closeCancel,
		recvCh:         make(chan []byte, masqueRecvQueueSize),
		done:           make(chan struct{}),
		deadlineNotify: make(chan struct{}),
	}
	c.wg.Add(2)
	go c.receiveLoop()
	go c.streamDrainLoop()
	return c
}

func (c *MASQUEUDPConn) streamDrainLoop() {
	defer c.wg.Done()
	var buf [1024]byte
	for {
		_, err := c.str.Read(buf[:])
		if err != nil {
			c.errMu.Lock()
			if !c.closed.Load() && c.recvErr == nil {
				c.recvErr = err
			}
			c.errMu.Unlock()
			c.closeCancel()
			return
		}
	}
}

func (c *MASQUEUDPConn) receiveLoop() {
	defer c.wg.Done()
	defer close(c.done)

	stopStreamWatch := context.AfterFunc(c.str.Context(), c.closeCancel)
	defer stopStreamWatch()

	for {
		dg, err := c.str.ReceiveDatagram(c.closeCtx)
		if err != nil {
			c.errMu.Lock()
			if !c.closed.Load() && c.recvErr == nil {
				c.recvErr = err
			}
			c.errMu.Unlock()
			return
		}
		if len(dg) == 0 {
			continue
		}
		ctxID, n, parseErr := quicvarint.Parse(dg)
		if parseErr != nil || ctxID != rfc9298UDPContextID {
			continue
		}
		payload := append([]byte(nil), dg[n:]...)
		select {
		case c.recvCh <- payload:
		default:
			// Drop oldest queued packet or incoming overflow to keep QUIC reader unblocked.
		}
	}
}

func (c *MASQUEUDPConn) closedReadErr() error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	c.errMu.Lock()
	err := c.recvErr
	c.errMu.Unlock()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return net.ErrClosed
		}
		return err
	}
	return io.EOF
}

// Read receives a UDP datagram payload from the MASQUE HTTP/3 tunnel.
func (c *MASQUEUDPConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

// ReadFrom receives a UDP datagram payload and returns the tunneled remote address.
func (c *MASQUEUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		if c.closed.Load() {
			return 0, nil, net.ErrClosed
		}

		c.deadlineMu.Lock()
		dl := c.readDeadline
		notify := c.deadlineNotify
		c.deadlineMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case payload := <-c.recvCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, payload)
			if len(payload) > len(p) {
				return n, c.remote, io.ErrShortBuffer
			}
			return n, c.remote, nil
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			select {
			case payload := <-c.recvCh:
				n := copy(p, payload)
				if len(payload) > len(p) {
					return n, c.remote, io.ErrShortBuffer
				}
				return n, c.remote, nil
			default:
				return 0, nil, c.closedReadErr()
			}
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

// Write sends a UDP datagram payload framed with RFC 9298 Context ID 0x00 over HTTP/3 datagrams.
func (c *MASQUEUDPConn) Write(p []byte) (int, error) {
	return c.WriteTo(p, c.remote)
}

// WriteTo sends a UDP datagram payload framed with RFC 9298 Context ID 0x00 over HTTP/3 datagrams.
func (c *MASQUEUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}

	c.deadlineMu.Lock()
	wd := c.writeDeadline
	c.deadlineMu.Unlock()
	if !wd.IsZero() && !time.Now().Before(wd) {
		return 0, os.ErrDeadlineExceeded
	}

	frame := make([]byte, 1+len(p))
	frame[0] = 0x00
	copy(frame[1:], p)

	if err := c.str.SendDatagram(frame); err != nil {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, err
	}
	return len(p), nil
}

// Close closes the HTTP/3 CONNECT-UDP stream, QUIC connection, and underlying owned transport resources.
func (c *MASQUEUDPConn) Close() error {
	if c == nil {
		return nil
	}
	var closeErr error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.closeCancel()

		if c.str != nil {
			c.str.CancelRead(0)
			if err := c.str.Close(); err != nil {
				closeErr = err
			}
		}
		if c.qConn != nil {
			if err := c.qConn.CloseWithError(0, "closed"); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if c.qTr != nil {
			if err := c.qTr.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if c.ownsUDP && c.udpConn != nil {
			if err := c.udpConn.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		<-c.done
		c.wg.Wait()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return closeErr
}

// LocalAddr returns the local QUIC socket address.
func (c *MASQUEUDPConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return &net.UDPAddr{}
}

// RemoteAddr returns the tunneled target UDP address.
func (c *MASQUEUDPConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return &net.UDPAddr{}
}

// SetDeadline sets both read and write deadlines.
func (c *MASQUEUDPConn) SetDeadline(t time.Time) error {
	errR := c.SetReadDeadline(t)
	errW := c.SetWriteDeadline(t)
	if errR != nil {
		return errR
	}
	return errW
}

// SetReadDeadline sets the deadline for future Read and ReadFrom calls.
func (c *MASQUEUDPConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.deadlineNotify)
	c.deadlineNotify = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

// SetWriteDeadline sets the deadline for future Write and WriteTo calls.
func (c *MASQUEUDPConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

func validateTargetHostPort(targetHostPort string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(targetHostPort))
	if err != nil {
		return "", 0, fmt.Errorf("masque: invalid target host:port %q: %w", targetHostPort, err)
	}
	cleanTarget := strings.Trim(strings.TrimSpace(host), "[]")
	if cleanTarget == "" {
		return "", 0, fmt.Errorf("masque: empty target host in %q", targetHostPort)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("masque: invalid target port %q", portStr)
	}
	return cleanTarget, port, nil
}

func cleanupDialResources(str *http3.RequestStream, qConn *quic.Conn, qTr *quic.Transport, pktConn net.PacketConn, ownsUDP bool) {
	if str != nil {
		str.CancelRead(0)
		_ = str.Close()
	}
	if qConn != nil {
		_ = qConn.CloseWithError(0, "closed")
	}
	if qTr != nil {
		_ = qTr.Close()
	}
	if ownsUDP && pktConn != nil {
		_ = pktConn.Close()
	}
}

// DialMASQUEConnectUDP opens an HTTP/3 Extended CONNECT (connect-udp, RFC 9298) session
// against endpointAddr and returns a datagram-framed MASQUEUDPConn and handshake RTT in milliseconds.
func DialMASQUEConnectUDP(
	ctx context.Context,
	endpointAddr, serverName, targetHostPort string,
	tlsCfg *tls.Config,
	localUDP net.PacketConn,
) (*MASQUEUDPConn, int, error) {
	return dialMASQUEConnectUDPWithBinder(ctx, endpointAddr, serverName, targetHostPort, tlsCfg, localUDP, nil)
}

func dialMASQUEConnectUDPWithBinder(
	ctx context.Context,
	endpointAddr, serverName, targetHostPort string,
	tlsCfg *tls.Config,
	localUDP net.PacketConn,
	udpBinder UDPBinder,
) (*MASQUEUDPConn, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	targetHost, targetPort, err := validateTargetHostPort(targetHostPort)
	if err != nil {
		if isolatedErr := checkIsolationForTarget("", "", targetHostPort); isolatedErr != nil {
			return nil, 0, isolatedErr
		}
		return nil, 0, err
	}
	if IsIsolatedFromWARP(targetHost, "") {
		return nil, 0, ErrWARPIsolatedDomain
	}

	epAddr := strings.TrimSpace(endpointAddr)
	if epAddr == "" {
		epAddr = DefaultMASQUEEndpoint1
	}
	udpAddr, err := net.ResolveUDPAddr("udp", epAddr)
	if err != nil {
		return nil, 0, fmt.Errorf("masque: resolve endpoint %q: %w", epAddr, err)
	}

	var baseTLS *tls.Config
	if tlsCfg != nil {
		baseTLS = tlsCfg.Clone()
	} else {
		baseTLS = &tls.Config{}
	}
	sni := strings.TrimSpace(serverName)
	if sni != "" {
		baseTLS.ServerName = sni
	} else if strings.TrimSpace(baseTLS.ServerName) == "" {
		baseTLS.ServerName = DefaultMASQUESNI
	}
	h3TLS := http3.ConfigureTLSConfig(baseTLS)

	qCfg := &quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: defaultHandshakeTimeout,
		MaxIdleTimeout:       defaultIdleTimeout,
		KeepAlivePeriod:      10 * time.Second,
	}

	pktConn := localUDP
	ownsUDP := false
	if pktConn == nil {
		network := "udp"
		if udpAddr.IP != nil && udpAddr.IP.To4() != nil {
			network = "udp4"
		}
		if udpBinder != nil && (udpAddr.IP == nil || !udpAddr.IP.IsLoopback()) {
			sock, bErr := udpBinder(ctx, network)
			if bErr != nil {
				return nil, 0, fmt.Errorf("masque: bind physical local udp: %w", bErr)
			}
			pktConn = sock
			ownsUDP = true
		} else {
			sock, lErr := net.ListenUDP(network, nil)
			if lErr != nil {
				return nil, 0, fmt.Errorf("masque: listen local udp: %w", lErr)
			}
			pktConn = sock
			ownsUDP = true
		}
	}

	qTr := &quic.Transport{Conn: pktConn}
	start := time.Now()
	qConn, err := qTr.Dial(ctx, udpAddr, h3TLS, qCfg)
	if err != nil {
		cleanupDialResources(nil, nil, qTr, pktConn, ownsUDP)
		return nil, 0, fmt.Errorf("masque: quic dial %s: %w", epAddr, err)
	}

	h3Tr := &http3.Transport{
		TLSClientConfig: h3TLS,
		QUICConfig:      qCfg,
		EnableDatagrams: true,
	}
	h3Conn := h3Tr.NewClientConn(qConn)

	select {
	case <-h3Conn.ReceivedSettings():
	case <-h3Conn.Context().Done():
		cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, fmt.Errorf("masque: connection closed awaiting HTTP/3 SETTINGS: %w", context.Cause(h3Conn.Context()))
	case <-ctx.Done():
		cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, ctx.Err()
	}

	peerSettings := h3Conn.Settings()
	if peerSettings == nil || !peerSettings.EnableDatagrams {
		cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, errors.New("masque: server did not advertise HTTP/3 datagram support")
	}

	str, err := h3Conn.OpenRequestStream(ctx)
	if err != nil {
		cleanupDialResources(nil, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, fmt.Errorf("masque: open HTTP/3 request stream: %w", err)
	}

	authority := baseTLS.ServerName
	if authority == "" {
		authority = epAddr
	}
	reqURL := &url.URL{
		Scheme:  "https",
		Host:    authority,
		Path:    fmt.Sprintf("/.well-known/masque/udp/%s/%d/", targetHost, targetPort),
		RawPath: fmt.Sprintf("/.well-known/masque/udp/%s/%d/", url.PathEscape(targetHost), targetPort),
	}
	req := (&http.Request{
		Method: http.MethodConnect,
		Proto:  "connect-udp",
		URL:    reqURL,
		Host:   authority,
		Header: make(http.Header),
	}).WithContext(ctx)
	req.Header.Set("Capsule-Protocol", "?1")

	if err := str.SendRequestHeader(req); err != nil {
		cleanupDialResources(str, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, fmt.Errorf("masque: send CONNECT-UDP headers: %w", err)
	}

	resp, err := readHTTP3ResponseWithContext(ctx, str, qConn)
	if err != nil {
		cleanupDialResources(str, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, fmt.Errorf("masque: read CONNECT-UDP response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		cleanupDialResources(str, qConn, qTr, pktConn, ownsUDP)
		return nil, 0, fmt.Errorf("masque: CONNECT-UDP rejected with HTTP %d", resp.StatusCode)
	}

	rttMs := int(time.Since(start).Milliseconds())
	if rttMs < 1 {
		rttMs = 1
	}

	canonicalTarget := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	return newMASQUEUDPConn(str, qConn, qTr, pktConn, ownsUDP, canonicalTarget), rttMs, nil
}

// DialProxyConnectUDP enforces IsIsolatedFromWARP for targetHost/appName before calling DialMASQUEConnectUDP.
func DialProxyConnectUDP(
	ctx context.Context,
	endpointAddr, serverName, targetHost, appName, targetHostPort string,
	tlsCfg *tls.Config,
	localUDP net.PacketConn,
) (*MASQUEUDPConn, int, error) {
	return dialProxyConnectUDPWithBinder(ctx, endpointAddr, serverName, targetHost, appName, targetHostPort, tlsCfg, localUDP, nil)
}

func dialProxyConnectUDPWithBinder(
	ctx context.Context,
	endpointAddr, serverName, targetHost, appName, targetHostPort string,
	tlsCfg *tls.Config,
	localUDP net.PacketConn,
	udpBinder UDPBinder,
) (*MASQUEUDPConn, int, error) {
	if err := checkIsolationForTarget(targetHost, appName, targetHostPort); err != nil {
		return nil, 0, err
	}
	return dialMASQUEConnectUDPWithBinder(ctx, endpointAddr, serverName, targetHostPort, tlsCfg, localUDP, udpBinder)
}

// DialUDP enforces IsIsolatedFromWARP for targetHost/appName and returns an established MASQUE UDP net.Conn.
func DialUDP(
	ctx context.Context,
	endpointAddr, serverName, targetHost, appName, targetHostPort string,
	tlsCfg *tls.Config,
	localUDP net.PacketConn,
) (net.Conn, error) {
	conn, _, err := DialProxyConnectUDP(ctx, endpointAddr, serverName, targetHost, appName, targetHostPort, tlsCfg, localUDP)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func decodeCurve25519KeyB64(b64, label string) ([]byte, error) {
	clean := strings.TrimSpace(b64)
	if clean == "" {
		return nil, fmt.Errorf("masque: empty %s", label)
	}
	raw, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("masque: invalid %s base64: %w", label, err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("masque: invalid %s length %d (want 32)", label, len(raw))
	}
	var zero [32]byte
	if bytes.Equal(raw, zero[:]) {
		return nil, fmt.Errorf("masque: all-zero %s is invalid", label)
	}
	return raw, nil
}

// BuildWarpPlusAwgConfig validates Credentials and returns an AmneziaWG node config for Cloudflare WARP+.
func BuildWarpPlusAwgConfig(creds Credentials) (amneziawg.AwgNodeConfig, error) {
	host := strings.Trim(strings.TrimSpace(creds.EndpointV4), "[]")
	port := creds.EndpointPort
	if h, pStr, err := net.SplitHostPort(host); err == nil {
		host = strings.Trim(strings.TrimSpace(h), "[]")
		if port == 0 {
			if p, pErr := strconv.Atoi(pStr); pErr == nil {
				port = p
			}
		}
	}
	if host == "" {
		return amneziawg.AwgNodeConfig{}, errors.New("masque: warp-plus missing endpoint host")
	}
	if port <= 0 || port > 65535 {
		return amneziawg.AwgNodeConfig{}, fmt.Errorf("masque: warp-plus invalid endpoint port %d", port)
	}

	if _, err := decodeCurve25519KeyB64(creds.WGPrivateKey, "wg_private_key"); err != nil {
		return amneziawg.AwgNodeConfig{}, err
	}
	if _, err := decodeCurve25519KeyB64(creds.PeerPublicKey, "peer_public_key"); err != nil {
		return amneziawg.AwgNodeConfig{}, err
	}

	return amneziawg.AwgNodeConfig{
		Endpoint:      net.JoinHostPort(host, strconv.Itoa(port)),
		PrivateKey:    strings.TrimSpace(creds.WGPrivateKey),
		PeerPublicKey: strings.TrimSpace(creds.PeerPublicKey),
		Jc:            4,
		Jmin:          40,
		Jmax:          70,
		H1:            1,
		H2:            2,
		H3:            3,
		H4:            4,
		S1:            0,
		S2:            0,
	}, nil
}

// BuildWarpPlusNode validates Credentials and constructs a harvester.ProxyNode configured for
// AmneziaWG-obfuscated Cloudflare WARP+ (compatible with amneziawg.AwgManager).
func BuildWarpPlusNode(creds Credentials, countryCode string) (harvester.ProxyNode, error) {
	awgCfg, err := BuildWarpPlusAwgConfig(creds)
	if err != nil {
		return harvester.ProxyNode{}, err
	}
	host, portStr, err := net.SplitHostPort(awgCfg.Endpoint)
	if err != nil {
		return harvester.ProxyNode{}, err
	}
	port, _ := strconv.Atoi(portStr)
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	remark := "Cloudflare WARP+ (AmneziaWG)"
	if cc != "" {
		remark = fmt.Sprintf("Cloudflare WARP+ %s (AmneziaWG)", cc)
	}
	udpSupported := true

	return harvester.ProxyNode{
		ID:           fmt.Sprintf("warp_plus_%s_%d", host, port),
		Protocol:     "amneziawg",
		Host:         host,
		Port:         port,
		PublicKey:    awgCfg.PeerPublicKey,
		PrivateKey:   awgCfg.PrivateKey,
		Remark:       remark,
		CountryCode:  cc,
		IsAlive:      true,
		UDPSupported: &udpSupported,
		AWGJc:        awgCfg.Jc,
		AWGJmin:      awgCfg.Jmin,
		AWGJmax:      awgCfg.Jmax,
		AWGH1:        awgCfg.H1,
		AWGH2:        awgCfg.H2,
		AWGH3:        awgCfg.H3,
		AWGH4:        awgCfg.H4,
		AWGS1:        awgCfg.S1,
		AWGS2:        awgCfg.S2,
	}, nil
}

// Status reports the live state and metrics of a MASQUE/WARP+ Manager.
type Status struct {
	Ready       bool   `json:"ready"`
	Mode        string `json:"mode"` // "usque-h3", "warp-plus", or "idle"
	Endpoint    string `json:"endpoint"`
	PingMs      int    `json:"ping_ms"`
	ActiveConns int64  `json:"active_conns"`
	LastError   string `json:"last_error,omitempty"`
}

// Manager coordinates Cloudflare MASQUE (usque-h3) and WARP+ (AmneziaWG) credentials, probing, and dials.
type Manager struct {
	mu                sync.RWMutex
	credPath          string
	creds             Credentials
	hasCreds          bool
	credsHop2         Credentials
	hasCredsHop2      bool
	wgCreds           Credentials
	hasWGCreds        bool
	wgCredsHop2       Credentials
	hasWGCredsHop2    bool
	masqueEndpoints   []string
	regURL            string
	serverName        string
	probeTarget       string
	rootCAs           *x509.CertPool
	httpClient        *http.Client
	dialPhysicalTCP   protocols.DialFunc
	listenPhysicalUDP UDPBinder
	dnsResolve        func(ctx context.Context, host string) ([]net.IP, error)
	fallbackProxyDial protocols.DialFunc
	extraPinnedSPKIs  map[string]struct{}
	regRetryTimeout   time.Duration
	livenessTarget    string
	livenessCAs       *x509.CertPool

	ipMu      sync.Mutex
	ipSession *ConnectIPSession
	preferH2  atomic.Bool

	ready       bool
	mode        string
	endpoint    string
	pingMs      int
	lastError   string
	activeConns atomic.Int64
}

// NewManager creates a Manager backed by credPath for persisting warp_credentials.json.
func NewManager(credPath string) *Manager {
	m := &Manager{
		credPath:        strings.TrimSpace(credPath),
		masqueEndpoints: []string{DefaultMASQUEEndpoint1, DefaultMASQUEEndpoint2},
		regURL:          DefaultRegistrationURL,
		serverName:      DefaultMASQUESNI,
		probeTarget:     DefaultConnectUDPProbe,
		httpClient:      &http.Client{Timeout: defaultRegTimeout},
		mode:            ModeIdle,
	}
	if m.credPath != "" {
		if creds, err := LoadCredentials(m.credPath); err == nil {
			m.creds = creds
			m.hasCreds = true
		}
	}
	return m
}

// SetEndpointsForTest overrides MASQUE/registration endpoints, TLS SNI, and root CAs for unit/integration tests.
func (m *Manager) SetEndpointsForTest(masqueAddr, regURL, serverName string, rootCAs *x509.CertPool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if trimmed := strings.TrimSpace(masqueAddr); trimmed != "" {
		m.masqueEndpoints = []string{trimmed}
	}
	m.regURL = strings.TrimSpace(regURL)
	if trimmedSNI := strings.TrimSpace(serverName); trimmedSNI != "" {
		m.serverName = trimmedSNI
	}
	m.rootCAs = rootCAs
	if rootCAs != nil {
		m.httpClient = &http.Client{
			Timeout: defaultRegTimeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: rootCAs},
			},
		}
	}
}

// SetProbeTargetForTest overrides the destination target host:port used by Manager.Probe.
func (m *Manager) SetProbeTargetForTest(targetHostPort string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.probeTarget = strings.TrimSpace(targetHostPort)
	m.mu.Unlock()
}

// SetHTTPClient sets the HTTP client used for WARP API registration requests.
func (m *Manager) SetHTTPClient(client *http.Client) {
	if m == nil || client == nil {
		return
	}
	m.mu.Lock()
	m.httpClient = client
	m.mu.Unlock()
}

// SetPinnedSPKIsForTest registers additional lowercase hex SHA-256 SubjectPublicKeyInfo
// pins for cryptographic server certificate pinning in tests.
func (m *Manager) SetPinnedSPKIsForTest(sha256HexPins []string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(sha256HexPins) == 0 {
		m.extraPinnedSPKIs = nil
		return
	}
	pins := make(map[string]struct{}, len(sha256HexPins))
	for _, p := range sha256HexPins {
		clean := strings.ToLower(strings.TrimSpace(p))
		if len(clean) == 64 {
			pins[clean] = struct{}{}
		}
	}
	m.extraPinnedSPKIs = pins
}

// SetPhysicalBinders configures physical-NIC-bound dialers and optional anti-poisoning DNS
// + overseas fallback for WARP API registration and MASQUE HTTP/3 UDP traffic so packets
// never loop back through ewwo-tun.
func (m *Manager) SetPhysicalBinders(
	tcpDial protocols.DialFunc,
	udpBinder UDPBinder,
	dnsResolve func(ctx context.Context, host string) ([]net.IP, error),
	proxyFallback protocols.DialFunc,
) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.dialPhysicalTCP = tcpDial
	m.listenPhysicalUDP = udpBinder
	m.dnsResolve = dnsResolve
	m.fallbackProxyDial = proxyFallback
	hasCustomRoot := m.rootCAs != nil
	if !hasCustomRoot {
		m.httpClient = &http.Client{
			Timeout: defaultRegTimeout,
			Transport: &http.Transport{
				DialContext: m.dialWARPAPIConnection,
			},
		}
	}
	m.mu.Unlock()
}

func (m *Manager) dialWARPAPIConnection(ctx context.Context, network, addr string) (net.Conn, error) {
	return m.dialWARPAPI(ctx, network, addr, true)
}

func (m *Manager) dialWARPAPI(ctx context.Context, network, addr string, allowProxyFallback bool) (net.Conn, error) {
	host, port, splitErr := net.SplitHostPort(strings.TrimSpace(addr))
	if splitErr != nil {
		return (&net.Dialer{Timeout: defaultHandshakeTimeout}).DialContext(ctx, network, addr)
	}
	cleanH := strings.Trim(strings.TrimSpace(host), "[]")
	if cleanH == "localhost" || (net.ParseIP(cleanH) != nil && net.ParseIP(cleanH).IsLoopback()) {
		return (&net.Dialer{Timeout: defaultHandshakeTimeout}).DialContext(ctx, network, addr)
	}

	m.mu.RLock()
	tcpDial := m.dialPhysicalTCP
	dnsResolve := m.dnsResolve
	proxyFallback := m.fallbackProxyDial
	m.mu.RUnlock()

	if tcpDial == nil {
		tcpDial = (&net.Dialer{Timeout: defaultHandshakeTimeout}).DialContext
	}

	var candidateAddrs []string
	if net.ParseIP(cleanH) == nil && dnsResolve != nil {
		resCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, resErr := dnsResolve(resCtx, cleanH)
		cancel()
		if resErr == nil {
			for _, ip := range ips {
				if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
					candidateAddrs = append(candidateAddrs, net.JoinHostPort(ip.String(), port))
				}
			}
		}
	}
	candidateAddrs = append(candidateAddrs, addr)
	if len(candidateAddrs) > 2 {
		candidateAddrs = candidateAddrs[:2]
	}

	var lastErr error
	for _, target := range candidateAddrs {
		attCtx, attCancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		conn, err := tcpDial(attCtx, network, target)
		attCancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}

	if allowProxyFallback && proxyFallback != nil {
		attCtx, attCancel := context.WithTimeout(ctx, 6*time.Second)
		conn, err := proxyFallback(attCtx, network, addr)
		attCancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("masque: failed to dial WARP API %s", addr)
	}
	return nil, lastErr
}

var defaultCloudflareMASQUESPKIPins = map[string]struct{}{
	// Observed live leaf SPKI SHA-256 for Cloudflare consumer-masque edge (162.159.198.1:443).
	"eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555": {},
}

func appendSPKIKeyPin(out map[string]struct{}, rawPub string) {
	trimmed := strings.TrimSpace(rawPub)
	if trimmed == "" {
		return
	}
	if strings.Contains(trimmed, "-----BEGIN") {
		if blk, _ := pem.Decode([]byte(trimmed)); blk != nil && len(blk.Bytes) > 0 {
			sum := sha256.Sum256(blk.Bytes)
			out[hex.EncodeToString(sum[:])] = struct{}{}
		}
		return
	}
	// If SHA-256 hex digest was provided directly, add it cleanly.
	if len(trimmed) == 64 {
		if _, err := hex.DecodeString(trimmed); err == nil {
			out[strings.ToLower(trimmed)] = struct{}{}
		}
	}
	// If base64 SPKI DER was provided, hash RawSubjectPublicKeyInfo to match cert leaf SPKI.
	if der, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(der) > 0 {
		sum := sha256.Sum256(der)
		out[hex.EncodeToString(sum[:])] = struct{}{}
	}
}

func normalizePeerPinSet(enrolledPeerPub string, extraPins map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{}, len(defaultCloudflareMASQUESPKIPins)+len(extraPins)+4)
	for k := range defaultCloudflareMASQUESPKIPins {
		out[k] = struct{}{}
	}
	for k := range extraPins {
		out[k] = struct{}{}
	}
	for _, candidate := range strings.Split(enrolledPeerPub, "\x00") {
		appendSPKIKeyPin(out, candidate)
	}
	return out
}

// verifyCloudflareMASQUEPeerCert enforces strict cryptographic trust on MASQUE handshakes:
// EITHER valid X.509 chain verification against system trusted roots OR exact SHA-256
// SubjectPublicKeyInfo (SPKI) pin match paired with valid certificate dates and SAN
// (plus signature chain validation if intermediate certificates are supplied; TLS 1.3 /
// QUIC CertificateVerify already cryptographically proves server possession of leaf's
// private key even when a private CA root such as Cloudflare's "2024-02-27 Self-Signed
// Root" is omitted from rawCerts[1:]).
func verifyCloudflareMASQUEPeerCert(serverName string, rawCerts [][]byte, enrolledPeerPub string, extraPins map[string]struct{}) error {
	if len(rawCerts) == 0 {
		return errors.New("masque: server presented no peer certificates")
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("masque: parse peer certificate: %w", err)
		}
		certs = append(certs, c)
	}
	leaf := certs[0]
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return errors.New("masque: server certificate expired or not yet valid")
	}

	hostMatch := false
	for _, hostCand := range []string{serverName, "masque.cloudflareclient.com"} {
		if strings.TrimSpace(hostCand) != "" && leaf.VerifyHostname(hostCand) == nil {
			hostMatch = true
			break
		}
	}
	if !hostMatch {
		return fmt.Errorf("masque: peer certificate hostname mismatch for %q (SANs=%v)", serverName, leaf.DNSNames)
	}

	// 1. Standard system WebPKI chain check.
	interPool := x509.NewCertPool()
	for _, ic := range certs[1:] {
		interPool.AddCert(ic)
	}
	verifyName := serverName
	if strings.TrimSpace(verifyName) == "" {
		verifyName = "masque.cloudflareclient.com"
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       verifyName,
		Intermediates: interPool,
		CurrentTime:   now,
	}); err == nil {
		return nil
	}

	// 2. If unverified intermediates were included alongside the leaf, ensure at least one
	// supplied certificate cryptographically signed the leaf rather than accepting unrelated baggage.
	if len(certs) > 1 {
		chainSigValid := false
		for _, issuer := range certs[1:] {
			if leaf.CheckSignatureFrom(issuer) == nil {
				chainSigValid = true
				break
			}
		}
		if !chainSigValid {
			return errors.New("masque: peer certificate chain failed signature verification")
		}
	}

	// 3. Mandatory SPKI public-key pin match (for private-CA single-leaf Cloudflare MASQUE certs).
	spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	spkiHex := hex.EncodeToString(spkiSum[:])
	pins := normalizePeerPinSet(enrolledPeerPub, extraPins)
	if _, pinned := pins[spkiHex]; pinned {
		return nil
	}
	return fmt.Errorf("masque: peer certificate SPKI pin mismatch (%s, possible MITM)", spkiHex)
}

func (m *Manager) buildClientMTLSCertLocked() (tls.Certificate, bool) {
	if !m.hasCreds || strings.TrimSpace(m.creds.PrivateKeyPEM) == "" {
		return tls.Certificate{}, false
	}
	block, _ := pem.Decode([]byte(m.creds.PrivateKeyPEM))
	if block == nil {
		return tls.Certificate{}, false
	}
	privKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return tls.Certificate{}, false
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		return tls.Certificate{}, false
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privKey,
	}, true
}

func (m *Manager) buildMASQUETLSConfig(serverName string, rootCAs *x509.CertPool) *tls.Config {
	sni := strings.TrimSpace(serverName)
	if sni == "" {
		sni = DefaultMASQUESNI
	}

	m.mu.RLock()
	clientCert, hasClientCert := m.buildClientMTLSCertLocked()
	enrolledPeerPub := m.creds.PeerPublicKey
	if strings.TrimSpace(m.creds.MASQUEPeerPublicKey) != "" {
		enrolledPeerPub = m.creds.MASQUEPeerPublicKey + "\x00" + m.creds.PeerPublicKey
	}
	var extraPins map[string]struct{}
	if len(m.extraPinnedSPKIs) > 0 {
		extraPins = make(map[string]struct{}, len(m.extraPinnedSPKIs))
		for k := range m.extraPinnedSPKIs {
			extraPins[k] = struct{}{}
		}
	}
	m.mu.RUnlock()

	if rootCAs != nil {
		cfg := &tls.Config{
			ServerName: sni,
			RootCAs:    rootCAs,
		}
		if hasClientCert {
			cfg.Certificates = []tls.Certificate{clientCert}
		}
		return cfg
	}

	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyCloudflareMASQUEPeerCert(sni, rawCerts, enrolledPeerPub, extraPins)
		},
	}
	if hasClientCert {
		cfg.Certificates = []tls.Certificate{clientCert}
	}
	return cfg
}

func (m *Manager) snapshotConfig() (endpoints []string, serverName, probeTarget, regURL, credPath string, rootCAs *x509.CertPool, httpClient *http.Client, tcpDial protocols.DialFunc, udpBinder UDPBinder, dnsResolve func(context.Context, string) ([]net.IP, error)) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	endpoints = append([]string(nil), m.masqueEndpoints...)
	serverName = m.serverName
	probeTarget = m.probeTarget
	regURL = m.regURL
	credPath = m.credPath
	rootCAs = m.rootCAs
	httpClient = m.httpClient
	tcpDial = m.dialPhysicalTCP
	udpBinder = m.listenPhysicalUDP
	dnsResolve = m.dnsResolve
	return
}

func (m *Manager) orderedConnectIPEndpoints(baseEndpoints []string) []string {
	m.mu.RLock()
	creds := m.creds
	hasCreds := m.hasCreds
	m.mu.RUnlock()

	seen := make(map[string]struct{}, len(baseEndpoints)+4)
	out := make([]string, 0, len(baseEndpoints)+4)
	add := func(ep string) {
		trimmed := strings.TrimSpace(ep)
		if trimmed == "" {
			return
		}
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	if hasCreds && creds.MASQUEEndpointV4 != "" {
		host := strings.Trim(strings.TrimSpace(creds.MASQUEEndpointV4), "[]")
		if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
			add(net.JoinHostPort(host, "443"))
			add(net.JoinHostPort(host, "8443"))
		}
	}
	for _, ep := range baseEndpoints {
		add(ep)
	}
	return out
}

func testConnectIPLiveness(ctx context.Context, sess *ConnectIPSession) error {
	return testConnectIPLivenessWithTarget(ctx, sess, "1.1.1.1:443", "1.1.1.1", nil)
}

func testConnectIPLivenessWithTarget(ctx context.Context, sess *ConnectIPSession, targetAddr, tlsServerName string, rootCAs *x509.CertPool) error {
	if sess == nil {
		return errors.New("masque: nil CONNECT-IP session")
	}
	addr := strings.TrimSpace(targetAddr)
	if addr == "" {
		addr = "1.1.1.1:443"
	}
	sni := strings.TrimSpace(tlsServerName)
	if sni == "" {
		if h, _, err := net.SplitHostPort(addr); err == nil {
			sni = strings.Trim(h, "[]")
		} else {
			sni = "1.1.1.1"
		}
	}

	probeHTTPSOnce := func(round int) error {
		pCtx, cancel := context.WithTimeout(ctx, 2800*time.Millisecond)
		defer cancel()
		c, err := sess.DialContext(pCtx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("https round %d dial: %w", round, err)
		}
		defer c.Close()

		tc := tls.Client(c, &tls.Config{
			ServerName: sni,
			RootCAs:    rootCAs,
			NextProtos: []string{"http/1.1"},
		})
		_ = tc.SetDeadline(time.Now().Add(2600 * time.Millisecond))
		if err := tc.HandshakeContext(pCtx); err != nil {
			return fmt.Errorf("https round %d tls handshake: %w", round, err)
		}
		req := fmt.Sprintf("GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nUser-Agent: EwwoNet/1.0\r\nConnection: close\r\n\r\n", sni)
		if _, err := io.WriteString(tc, req); err != nil {
			return fmt.Errorf("https round %d write: %w", round, err)
		}
		buf := make([]byte, 512)
		var total []byte
		for len(total) < 64 {
			n, rErr := tc.Read(buf)
			if n > 0 {
				total = append(total, buf[:n]...)
			}
			if rErr != nil {
				if errors.Is(rErr, io.EOF) && len(total) > 0 {
					break
				}
				if len(total) == 0 {
					return fmt.Errorf("https round %d read: %w", round, rErr)
				}
				break
			}
		}
		text := string(total)
		if len(total) < 32 || !strings.Contains(text, "HTTP/1.") {
			return fmt.Errorf("https round %d invalid payload (len=%d)", round, len(total))
		}
		return nil
	}

	// Verify BOTH initial TLS+HTTP transfer AND second connection reuse on the same ConnectIPSession.
	if err := probeHTTPSOnce(1); err != nil {
		return err
	}
	if err := probeHTTPSOnce(2); err != nil {
		return err
	}
	return nil
}

func (m *Manager) setProbeOutcome(ready bool, mode, endpoint string, pingMs int, lastErr string) {
	m.mu.Lock()
	m.ready = ready
	m.mode = mode
	if endpoint != "" {
		m.endpoint = endpoint
	}
	m.pingMs = pingMs
	m.lastError = lastErr
	m.mu.Unlock()
}

// Probe enrolls WARP credentials if needed and tests connectivity to the configured
// MASQUE endpoints (preferring HTTP/3 CONNECT-IP, falling back cleanly to HTTP/2 over
// TLS/TCP when TSPU blocks UDP/QUIC data, and finally RFC 9298 CONNECT-UDP).
func (m *Manager) Probe(ctx context.Context) (int, error) {
	if m == nil {
		return 0, errors.New("masque: manager is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	endpoints, serverName, probeTarget, regURL, _, rootCAs, _, tcpDial, udpBinder, dnsResolve := m.snapshotConfig()
	if probeTarget == "" {
		probeTarget = DefaultConnectUDPProbe
	}
	if err := checkIsolationForTarget("", "", probeTarget); err != nil {
		m.setProbeOutcome(false, ModeIdle, "", 0, err.Error())
		return 0, err
	}
	if len(endpoints) == 0 {
		err := errors.New("masque: no MASQUE endpoints configured")
		m.setProbeOutcome(false, ModeIdle, "", 0, err.Error())
		return 0, err
	}

	var assignedIP string
	tryConnectIP := false
	if creds, ok := m.Credentials(); ok && (creds.MASQUEEnrolled || !strings.Contains(strings.ToLower(regURL), "cloudflareclient.com")) {
		assignedIP = creds.ClientIPv4
		tryConnectIP = true
		diag.Log("MASQUE", "Probe start (cached creds ep=%s ip=%s preferH2=%v)", creds.MASQUEEndpointV4, assignedIP, m.preferH2.Load())
	} else if regURL != "" {
		regStart := time.Now()
		creds, regErr := m.EnsureCredentials(ctx)
		if regErr != nil {
			diag.Log("MASQUE", "Probe EnsureCredentials failed in %dms: %v", time.Since(regStart).Milliseconds(), regErr)
			m.setProbeOutcome(false, ModeIdle, "", 0, regErr.Error())
			return 0, regErr
		}
		diag.Log("MASQUE", "Probe EnsureCredentials OK in %dms (enrolled=%v ep=%s ip=%s)", time.Since(regStart).Milliseconds(), creds.MASQUEEnrolled, creds.MASQUEEndpointV4, creds.ClientIPv4)
		assignedIP = creds.ClientIPv4
		tryConnectIP = true
	}

	tlsCfg := m.buildMASQUETLSConfig(serverName, rootCAs)
	orderedEps := m.orderedConnectIPEndpoints(endpoints)
	isCloudflareEdge := rootCAs == nil && strings.HasSuffix(strings.ToLower(serverName), ".cloudflareclient.com")

	m.mu.RLock()
	liveTarget := m.livenessTarget
	liveCAs := m.livenessCAs
	m.mu.RUnlock()

	var (
		lastErr              error
		dataBlockedErr       error
		connectIPDataBlocked bool
	)
	if tryConnectIP {
		checkSessionLiveness := func(ep string, sess *ConnectIPSession) error {
			if liveTarget != "" {
				return testConnectIPLivenessWithTarget(ctx, sess, liveTarget, "127.0.0.1", liveCAs)
			}
			if isCloudflareEdge && !isLoopbackEndpoint(ep) {
				return testConnectIPLiveness(ctx, sess)
			}
			return nil
		}

		tryH3 := func() (int, bool) {
			h3Eps := orderedEps
			if isCloudflareEdge && len(h3Eps) > 1 {
				h3Eps = h3Eps[:1]
			}
			for _, ep := range h3Eps {
				if ctx.Err() != nil {
					lastErr = ctx.Err()
					return 0, false
				}
				attTimeout := 2500 * time.Millisecond
				if isCloudflareEdge && !isLoopbackEndpoint(ep) {
					attTimeout = 1800 * time.Millisecond
				}
				h3Start := time.Now()
				attCtx, attCancel := context.WithTimeout(ctx, attTimeout)
				sess, ipRTT, ipErr := DialMASQUEConnectIP(attCtx, ep, serverName, assignedIP, tlsCfg, nil, udpBinder, dnsResolve)
				attCancel()
				if ipErr == nil {
					liveErr := checkSessionLiveness(ep, sess)
					_ = sess.Close()
					if liveErr == nil {
						diag.Log("MASQUE", "Probe H3 CONNECT-IP OK on %s in %dms (rtt=%dms)", ep, time.Since(h3Start).Milliseconds(), ipRTT)
						m.preferH2.Store(false)
						m.setProbeOutcome(true, ModeUsqueH3ConnectIP, ep, ipRTT, "")
						return ipRTT, true
					}
					diag.Log("MASQUE", "Probe H3 CONNECT-IP %s liveness failed in %dms: %v", ep, time.Since(h3Start).Milliseconds(), liveErr)
					connectIPDataBlocked = true
					dataBlockedErr = fmt.Errorf("masque: H3 CONNECT-IP handshake succeeded on %s but HTTPS data blocked (%v)", ep, liveErr)
					lastErr = dataBlockedErr
					continue
				}
				diag.Log("MASQUE", "Probe H3 CONNECT-IP %s dial failed in %dms: %v", ep, time.Since(h3Start).Milliseconds(), ipErr)
				lastErr = ipErr
				if errors.Is(ipErr, ErrConnectIPUnsupported) {
					return 0, false
				}
			}
			return 0, false
		}
		tryH2 := func() (int, bool) {
			h2Eps := orderedEps
			if isCloudflareEdge {
				filtered := make([]string, 0, len(orderedEps))
				for _, ep := range orderedEps {
					if _, portStr, sErr := net.SplitHostPort(ep); sErr == nil && portStr == "8443" {
						continue
					}
					filtered = append(filtered, ep)
				}
				if len(filtered) > 0 {
					h2Eps = filtered
				}
			}
			for _, ep := range h2Eps {
				if ctx.Err() != nil {
					lastErr = ctx.Err()
					return 0, false
				}
				h2Start := time.Now()
				attCtx, attCancel := context.WithTimeout(ctx, 3*time.Second)
				sess, h2RTT, h2Err := DialMASQUEConnectIPH2(attCtx, ep, serverName, assignedIP, tlsCfg, tcpDial, dnsResolve)
				attCancel()
				if h2Err == nil {
					liveErr := checkSessionLiveness(ep, sess)
					_ = sess.Close()
					if liveErr == nil {
						diag.Log("MASQUE", "Probe H2 CONNECT-IP OK on %s in %dms (rtt=%dms)", ep, time.Since(h2Start).Milliseconds(), h2RTT)
						m.preferH2.Store(true)
						m.setProbeOutcome(true, ModeUsqueH2ConnectIP, ep, h2RTT, "")
						return h2RTT, true
					}
					diag.Log("MASQUE", "Probe H2 CONNECT-IP %s liveness failed in %dms: %v", ep, time.Since(h2Start).Milliseconds(), liveErr)
					connectIPDataBlocked = true
					dataBlockedErr = fmt.Errorf("masque: H2 CONNECT-IP handshake succeeded on %s but HTTPS data blocked (%v)", ep, liveErr)
					lastErr = dataBlockedErr
					continue
				}
				diag.Log("MASQUE", "Probe H2 CONNECT-IP %s dial failed in %dms: %v", ep, time.Since(h2Start).Milliseconds(), h2Err)
				lastErr = h2Err
			}
			return 0, false
		}

		if m.preferH2.Load() {
			if rtt, ok := tryH2(); ok {
				return rtt, nil
			}
			if rtt, ok := tryH3(); ok {
				return rtt, nil
			}
		} else {
			if rtt, ok := tryH3(); ok {
				return rtt, nil
			}
			if rtt, ok := tryH2(); ok {
				return rtt, nil
			}
		}
	}

	// 3. CONNECT-UDP (RFC 9298) fallback when endpoint serves connect-udp only (skip on CF CONNECT-IP data-plane block).
	if !connectIPDataBlocked && (!isCloudflareEdge || !tryConnectIP) {
		for _, ep := range endpoints {
			if ctx.Err() != nil {
				if lastErr == nil {
					lastErr = ctx.Err()
				}
				break
			}
			udpCtx, udpCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			conn, udpRTT, udpErr := dialMASQUEConnectUDPWithBinder(udpCtx, ep, serverName, probeTarget, tlsCfg, nil, udpBinder)
			udpCancel()
			if udpErr == nil {
				_ = conn.Close()
				diag.Log("MASQUE", "Probe CONNECT-UDP OK on %s (rtt=%dms)", ep, udpRTT)
				m.setProbeOutcome(true, ModeUsqueH3, ep, udpRTT, "")
				return udpRTT, nil
			}
			diag.Log("MASQUE", "Probe CONNECT-UDP %s failed: %v", ep, udpErr)
			if lastErr == nil || !errors.Is(udpErr, context.DeadlineExceeded) {
				lastErr = udpErr
			}
		}
	}

	if dataBlockedErr != nil {
		lastErr = dataBlockedErr
	} else if lastErr == nil {
		lastErr = errors.New("masque: probe failed")
	}
	m.setProbeOutcome(false, ModeIdle, "", 0, lastErr.Error())
	return 0, lastErr
}

func isLoopbackEndpoint(ep string) bool {
	h, _, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil {
		h = strings.TrimSpace(ep)
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// DialConnectUDP opens an HTTP/3 MASQUE CONNECT-UDP tunnel to targetHostPort after enforcing strict AI/Google/local isolation.
func (m *Manager) DialConnectUDP(ctx context.Context, targetHost, appName, targetHostPort string) (net.Conn, error) {
	if m == nil {
		return nil, errors.New("masque: manager is nil")
	}
	if err := checkIsolationForTarget(targetHost, appName, targetHostPort); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	endpoints, serverName, _, _, _, rootCAs, _, _, udpBinder, _ := m.snapshotConfig()
	if len(endpoints) == 0 {
		err := errors.New("masque: no MASQUE endpoints configured")
		m.setProbeOutcome(false, ModeIdle, "", 0, err.Error())
		return nil, err
	}

	tlsCfg := m.buildMASQUETLSConfig(serverName, rootCAs)

	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		conn, rttMs, err := dialProxyConnectUDPWithBinder(ctx, ep, serverName, targetHost, appName, targetHostPort, tlsCfg, nil, udpBinder)
		if err != nil {
			if errors.Is(err, ErrWARPIsolatedDomain) {
				return nil, err
			}
			lastErr = err
			continue
		}
		m.activeConns.Add(1)
		conn.onClose = func() {
			m.activeConns.Add(-1)
		}
		m.setProbeOutcome(true, ModeUsqueH3, ep, rttMs, "")
		return conn, nil
	}

	if lastErr == nil {
		lastErr = errors.New("masque: dial failed")
	}
	m.setProbeOutcome(false, ModeIdle, "", 0, lastErr.Error())
	return nil, lastErr
}

func (m *Manager) ensureConnectIPSession(ctx context.Context) (*ConnectIPSession, error) {
	m.ipMu.Lock()
	if m.ipSession != nil && !m.ipSession.closed.Load() {
		s := m.ipSession
		m.ipMu.Unlock()
		return s, nil
	}
	m.ipMu.Unlock()

	endpoints, serverName, _, regURL, _, rootCAs, _, tcpDial, udpBinder, dnsResolve := m.snapshotConfig()
	if len(endpoints) == 0 {
		return nil, errors.New("masque: no MASQUE endpoints configured")
	}
	var assignedIP string
	if creds, ok := m.Credentials(); ok && (creds.MASQUEEnrolled || !strings.Contains(strings.ToLower(regURL), "cloudflareclient.com")) {
		assignedIP = creds.ClientIPv4
	} else if regURL != "" {
		if creds, err := m.EnsureCredentials(ctx); err == nil {
			assignedIP = creds.ClientIPv4
		}
	}
	tlsCfg := m.buildMASQUETLSConfig(serverName, rootCAs)
	orderedEps := m.orderedConnectIPEndpoints(endpoints)

	dialModes := []bool{false, true}
	if m.preferH2.Load() {
		dialModes = []bool{true, false}
	}

	var lastErr error
	for _, useH2 := range dialModes {
		for _, ep := range orderedEps {
			if ctx.Err() != nil {
				lastErr = ctx.Err()
				break
			}
			var (
				sess  *ConnectIPSession
				rttMs int
				err   error
				mode  string
			)
			if useH2 {
				sess, rttMs, err = DialMASQUEConnectIPH2(ctx, ep, serverName, assignedIP, tlsCfg, tcpDial, dnsResolve)
				mode = ModeUsqueH2ConnectIP
			} else {
				sess, rttMs, err = DialMASQUEConnectIP(ctx, ep, serverName, assignedIP, tlsCfg, nil, udpBinder, dnsResolve)
				mode = ModeUsqueH3ConnectIP
			}
			if err != nil {
				lastErr = err
				continue
			}
			m.ipMu.Lock()
			if old := m.ipSession; old != nil && !old.closed.Load() {
				m.ipMu.Unlock()
				_ = sess.Close()
				return old, nil
			}
			m.ipSession = sess
			m.ipMu.Unlock()
			m.preferH2.Store(useH2)
			m.setProbeOutcome(true, mode, ep, rttMs, "")
			return sess, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("masque: CONNECT-IP session setup failed")
	}
	return nil, lastErr
}

// Close terminates any active cached HTTP/3 CONNECT-IP session and bound sockets.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.ipMu.Lock()
	sess := m.ipSession
	m.ipSession = nil
	m.ipMu.Unlock()
	if sess != nil {
		return sess.Close()
	}
	return nil
}

// Dial opens an isolated TCP connection through HTTP/3 MASQUE CONNECT-IP, falling
// back cleanly to dual-hop WARP-in-WARP (Gool) / single-hop WARP+ AmneziaWG.
func (m *Manager) Dial(ctx context.Context, targetHost, appName, targetHostPort string) (net.Conn, error) {
	if m == nil {
		return nil, errors.New("masque: manager is nil")
	}
	if err := checkIsolationForTarget(targetHost, appName, targetHostPort); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	sess, sessErr := m.ensureConnectIPSession(ctx)
	if sessErr == nil && sess != nil {
		c, dialErr := sess.DialContext(ctx, "tcp", targetHostPort)
		if dialErr == nil {
			return c, nil
		}
		_ = m.Close()
		if !m.preferH2.Load() && !errors.Is(ctx.Err(), context.Canceled) {
			m.preferH2.Store(true)
			if h2Sess, h2Err := m.ensureConnectIPSession(ctx); h2Err == nil && h2Sess != nil {
				if h2Conn, h2DialErr := h2Sess.DialContext(ctx, "tcp", targetHostPort); h2DialErr == nil {
					return h2Conn, nil
				}
				_ = m.Close()
			}
		}
	}

	c, goolErr := m.DialWarpInWarpTCP(ctx, targetHost, appName, targetHostPort)
	if goolErr == nil {
		return c, nil
	}
	if sessErr != nil {
		return nil, fmt.Errorf("masque: CONNECT-IP (%v) and WARP-in-WARP (%v) failed", sessErr, goolErr)
	}
	return nil, goolErr
}

// Status returns a snapshot of the manager's current state and active connection count.
func (m *Manager) Status() Status {
	if m == nil {
		return Status{Mode: ModeIdle}
	}
	m.mu.RLock()
	st := Status{
		Ready:       m.ready,
		Mode:        m.mode,
		Endpoint:    m.endpoint,
		PingMs:      m.pingMs,
		ActiveConns: m.activeConns.Load(),
		LastError:   m.lastError,
	}
	m.mu.RUnlock()
	if st.Mode == "" {
		st.Mode = ModeIdle
	}
	return st
}

// Credentials returns the manager's cached credentials if available.
func (m *Manager) Credentials() (Credentials, bool) {
	if m == nil {
		return Credentials{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.creds, m.hasCreds
}

// EnsureCredentials loads credentials from disk if present, or registers a new WARP identity and saves it.
func (m *Manager) EnsureCredentials(ctx context.Context) (Credentials, error) {
	if m == nil {
		return Credentials{}, errors.New("masque: manager is nil")
	}
	m.mu.RLock()
	if m.hasCreds && (m.creds.MASQUEEnrolled || !strings.Contains(strings.ToLower(m.regURL), "cloudflareclient.com")) {
		c := m.creds
		m.mu.RUnlock()
		return c, nil
	}
	credPath := m.credPath
	regURL := m.regURL
	httpClient := m.httpClient
	m.mu.RUnlock()

	if credPath != "" {
		if creds, err := LoadCredentials(credPath); err == nil {
			if creds.MASQUEEnrolled || !strings.Contains(strings.ToLower(regURL), "cloudflareclient.com") {
				m.mu.Lock()
				m.creds = creds
				m.hasCreds = true
				m.mu.Unlock()
				return creds, nil
			}
			// Auto-upgrade legacy on-disk WARP credentials that lacked secp256r1/masque enrollment.
			if upgraded, upErr := m.upgradeMASQUECredentialsWithFallback(ctx, httpClient, regURL, creds); upErr == nil {
				if credPath != "" {
					_ = SaveCredentials(credPath, upgraded)
				}
				m.mu.Lock()
				m.creds = upgraded
				m.hasCreds = true
				m.mu.Unlock()
				return upgraded, nil
			}
		}
	}

	if regURL == "" {
		return Credentials{}, errors.New("masque: registration URL is empty")
	}

	creds, err := m.registerIdentityWithProxyFallback(ctx, httpClient, regURL)
	if err != nil {
		return Credentials{}, err
	}
	if credPath != "" {
		if saveErr := SaveCredentials(credPath, creds); saveErr != nil {
			return Credentials{}, saveErr
		}
	}

	m.mu.Lock()
	m.creds = creds
	m.hasCreds = true
	m.mu.Unlock()
	return creds, nil
}

func (m *Manager) upgradeMASQUECredentialsWithFallback(ctx context.Context, primaryClient *http.Client, regURL string, creds Credentials) (Credentials, error) {
	return m.runWithProxyFallback(ctx, primaryClient, func(c context.Context, cl *http.Client) (Credentials, error) {
		return patchMASQUEEnrollment(c, cl, regURL, creds)
	})
}

func (m *Manager) registerIdentityWithProxyFallback(ctx context.Context, primaryClient *http.Client, regURL string) (Credentials, error) {
	return m.runWithProxyFallback(ctx, primaryClient, func(c context.Context, cl *http.Client) (Credentials, error) {
		return RegisterIdentity(c, cl, regURL)
	})
}

func (m *Manager) runWithProxyFallback(
	ctx context.Context,
	primaryClient *http.Client,
	op func(context.Context, *http.Client) (Credentials, error),
) (Credentials, error) {
	m.mu.RLock()
	proxyFallback := m.fallbackProxyDial
	rootCAs := m.rootCAs
	tcpDial := m.dialPhysicalTCP
	attemptTimeout := m.regRetryTimeout
	m.mu.RUnlock()

	if attemptTimeout <= 0 {
		attemptTimeout = 8 * time.Second
	}
	if proxyFallback == nil || rootCAs != nil {
		return op(ctx, primaryClient)
	}

	directClient := primaryClient
	if tcpDial != nil {
		directClient = &http.Client{
			Timeout: defaultRegTimeout,
			Transport: &http.Transport{
				DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
					return m.dialWARPAPI(c, network, addr, false)
				},
			},
		}
	}

	primaryTimeout := 2000 * time.Millisecond
	if attemptTimeout < primaryTimeout {
		primaryTimeout = attemptTimeout
	}
	primaryCtx, pCancel := context.WithTimeout(ctx, primaryTimeout)
	creds, err := op(primaryCtx, directClient)
	pCancel()
	if err == nil || ctx.Err() != nil {
		return creds, err
	}

	// Hedge across up to 4 staggered overseas fallback workers so a stalled deferred-connect
	// proxy never blocks registration for sequential 6-8s timeouts.
	const maxFallbackAttempts = 4
	stagger := 650 * time.Millisecond
	if attemptTimeout < 2*time.Second {
		stagger = 25 * time.Millisecond
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type attemptRes struct {
		creds Credentials
		err   error
	}
	resCh := make(chan attemptRes, maxFallbackAttempts)
	var wg sync.WaitGroup

	launchWorker := func() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			attCtx, attCancel := context.WithTimeout(raceCtx, attemptTimeout)
			defer attCancel()
			tr := &http.Transport{
				DialContext: proxyFallback,
			}
			defer tr.CloseIdleConnections()
			proxyClient := &http.Client{
				Timeout:   attemptTimeout,
				Transport: tr,
			}
			c, pErr := op(attCtx, proxyClient)
			resCh <- attemptRes{creds: c, err: pErr}
		}()
	}

	launched := 0
	launchWorker()
	launched++

	lastErr := err
	completed := 0
	staggerTicker := time.NewTicker(stagger)
	defer staggerTicker.Stop()

	for completed < maxFallbackAttempts {
		select {
		case res := <-resCh:
			completed++
			if res.err == nil {
				raceCancel()
				wg.Wait()
				return res.creds, nil
			}
			lastErr = res.err
			if launched < maxFallbackAttempts && raceCtx.Err() == nil {
				launchWorker()
				launched++
			} else if completed >= launched {
				wg.Wait()
				return Credentials{}, lastErr
			}
		case <-staggerTicker.C:
			if launched < maxFallbackAttempts && raceCtx.Err() == nil {
				launchWorker()
				launched++
			}
		case <-ctx.Done():
			raceCancel()
			wg.Wait()
			return Credentials{}, ctx.Err()
		}
	}
	wg.Wait()
	return Credentials{}, lastErr
}

func suffixCredentialPath(primaryPath, suffix string) string {
	trimmed := strings.TrimSpace(primaryPath)
	if trimmed == "" {
		return ""
	}
	ext := filepath.Ext(trimmed)
	if ext == "" {
		return trimmed + suffix + ".json"
	}
	return strings.TrimSuffix(trimmed, ext) + suffix + ext
}

func isPureWireGuardCredential(creds Credentials) bool {
	return strings.TrimSpace(creds.WGPrivateKey) != "" &&
		strings.TrimSpace(creds.MASQUEPeerPublicKey) == ""
}

// EnsureWireGuardCredentials loads or registers an un-patched pure WireGuard (curve25519)
// WARP identity so AmneziaWG / WARP+ never uses keys deactivated by MASQUE secp256r1 PATCH.
func (m *Manager) EnsureWireGuardCredentials(ctx context.Context) (Credentials, error) {
	if m == nil {
		return Credentials{}, errors.New("masque: manager is nil")
	}
	m.mu.RLock()
	if m.hasWGCreds {
		c := m.wgCreds
		m.mu.RUnlock()
		return c, nil
	}
	if m.hasCreds && isPureWireGuardCredential(m.creds) {
		c := m.creds
		m.mu.RUnlock()
		return c, nil
	}
	credPath := m.credPath
	wgPath := suffixCredentialPath(credPath, "_wg")
	regURL := m.regURL
	httpClient := m.httpClient
	m.mu.RUnlock()

	if wgPath != "" {
		if creds, err := LoadCredentials(wgPath); err == nil && isPureWireGuardCredential(creds) {
			m.mu.Lock()
			m.wgCreds = creds
			m.hasWGCreds = true
			m.mu.Unlock()
			return creds, nil
		}
	}
	if credPath != "" {
		if creds, err := LoadCredentials(credPath); err == nil && isPureWireGuardCredential(creds) {
			m.mu.Lock()
			m.wgCreds = creds
			m.hasWGCreds = true
			m.mu.Unlock()
			return creds, nil
		}
	}
	if regURL == "" {
		return Credentials{}, errors.New("masque: WireGuard registration URL is empty")
	}
	creds, err := m.runWithProxyFallback(ctx, httpClient, func(c context.Context, cl *http.Client) (Credentials, error) {
		return registerWARPIdentity(c, cl, regURL, false)
	})
	if err != nil {
		return Credentials{}, err
	}
	if wgPath != "" {
		if saveErr := SaveCredentials(wgPath, creds); saveErr != nil {
			return Credentials{}, saveErr
		}
	}
	m.mu.Lock()
	m.wgCreds = creds
	m.hasWGCreds = true
	m.mu.Unlock()
	return creds, nil
}

// BuildWarpPlusNode ensures pure WireGuard WARP credentials exist and builds an AmneziaWG ProxyNode for countryCode.
func (m *Manager) BuildWarpPlusNode(ctx context.Context, countryCode string) (harvester.ProxyNode, error) {
	creds, err := m.EnsureWireGuardCredentials(ctx)
	if err != nil {
		return harvester.ProxyNode{}, err
	}
	return BuildWarpPlusNode(creds, countryCode)
}

func hop2CredentialPath(primaryPath string) string {
	return suffixCredentialPath(primaryPath, "_hop2")
}

// EnsureCredentialsHop2 loads or registers a secondary pure WireGuard WARP identity used as Hop-2
// inside nested WARP-in-WARP (Gool) tunnels.
func (m *Manager) EnsureCredentialsHop2(ctx context.Context) (Credentials, error) {
	if m == nil {
		return Credentials{}, errors.New("masque: manager is nil")
	}
	m.mu.RLock()
	if m.hasCredsHop2 {
		c := m.credsHop2
		m.mu.RUnlock()
		return c, nil
	}
	credPath2 := suffixCredentialPath(m.credPath, "_wg_hop2")
	regURL := m.regURL
	httpClient := m.httpClient
	m.mu.RUnlock()

	if credPath2 != "" {
		if creds, err := LoadCredentials(credPath2); err == nil {
			m.mu.Lock()
			m.credsHop2 = creds
			m.hasCredsHop2 = true
			m.mu.Unlock()
			return creds, nil
		}
	}

	if regURL == "" {
		return Credentials{}, errors.New("masque: hop-2 registration URL is empty")
	}
	creds, err := m.runWithProxyFallback(ctx, httpClient, func(c context.Context, cl *http.Client) (Credentials, error) {
		return registerWARPIdentity(c, cl, regURL, false)
	})
	if err != nil {
		return Credentials{}, err
	}
	if credPath2 != "" {
		if saveErr := SaveCredentials(credPath2, creds); saveErr != nil {
			return Credentials{}, saveErr
		}
	}
	m.mu.Lock()
	m.credsHop2 = creds
	m.hasCredsHop2 = true
	m.mu.Unlock()
	return creds, nil
}

// BuildWarpInWarpNodes ensures dual pure WireGuard WARP identities exist and returns Hop-1 and Hop-2
// AmneziaWG configs for nested WARP-in-WARP (Gool) chaining.
func (m *Manager) BuildWarpInWarpNodes(ctx context.Context, countryCode string) (hop1, hop2 harvester.ProxyNode, err error) {
	c1, err := m.EnsureWireGuardCredentials(ctx)
	if err != nil {
		return harvester.ProxyNode{}, harvester.ProxyNode{}, err
	}
	c2, err := m.EnsureCredentialsHop2(ctx)
	if err != nil {
		return harvester.ProxyNode{}, harvester.ProxyNode{}, err
	}
	hop1, err = BuildWarpPlusNode(c1, countryCode)
	if err != nil {
		return harvester.ProxyNode{}, harvester.ProxyNode{}, err
	}
	hop2, err = BuildWarpPlusNode(c2, countryCode)
	if err != nil {
		return harvester.ProxyNode{}, harvester.ProxyNode{}, err
	}
	return hop1, hop2, nil
}

// DialWarpInWarpTCP opens a TCP connection through dual-hop WARP-in-WARP (Gool mode)
// AmneziaWG-over-AmneziaWG using dedicated un-patched WireGuard keys, falling back gracefully
// to single-hop WARP+ if Hop-2 cannot enroll separately. Always enforces IsIsolatedFromWARP first.
func (m *Manager) DialWarpInWarpTCP(ctx context.Context, targetHost, appName, targetHostPort string) (net.Conn, error) {
	if m == nil {
		return nil, errors.New("masque: manager is nil")
	}
	if err := checkIsolationForTarget(targetHost, appName, targetHostPort); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	host, portStr, err := net.SplitHostPort(strings.TrimSpace(targetHostPort))
	if err != nil {
		return nil, fmt.Errorf("masque: invalid target %q: %w", targetHostPort, err)
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("masque: invalid target port %q", portStr)
	}

	c1, err := m.EnsureWireGuardCredentials(ctx)
	if err != nil {
		return nil, err
	}
	awg1, err := BuildWarpPlusAwgConfig(c1)
	if err != nil {
		return nil, err
	}

	dialHost := host
	if net.ParseIP(host) == nil {
		m.mu.RLock()
		dnsResolve := m.dnsResolve
		m.mu.RUnlock()
		if dnsResolve != nil {
			resCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			ips, resErr := dnsResolve(resCtx, host)
			cancel()
			if resErr == nil {
				for _, ip := range ips {
					if ip != nil && ip.To4() != nil {
						dialHost = ip.String()
						break
					}
				}
			}
		}
	}

	if c2, err2 := m.EnsureCredentialsHop2(ctx); err2 == nil {
		if awg2, awgErr := BuildWarpPlusAwgConfig(c2); awgErr == nil {
			conn, gErr := amneziawg.DialChainedNodeConfigs(awg1, awg2, dialHost, port, 5*time.Second)
			if gErr == nil {
				return conn, nil
			}
		}
	}

	conn, err := amneziawg.DialNodeConfig(awg1, dialHost, port, 5*time.Second)
	if err != nil {
		return nil, err
	}
	return conn, nil
}
