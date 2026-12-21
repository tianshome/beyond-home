package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"beyond-home-ssh-agent/internal/linking"
	"beyond-home-ssh-agent/internal/qr"

	"golang.org/x/crypto/ssh"
)

const (
	DefaultListenAddr        = ":2222"
	DefaultUpstreamAddr      = "127.0.0.1:22"
	DefaultIdpBaseURL        = "https://auth.example.org"
	DefaultAllowedUsers      = "root,ubuntu"
	DefaultPrincipalsDir     = "/etc/ssh/auth_principals"
	DefaultHostKeyPaths      = "/etc/ssh/ssh_host_ed25519_key,/etc/ssh/ssh_host_ecdsa_key,/etc/ssh/ssh_host_rsa_key"
	DefaultMaxConcurrentAuth = 32
	DefaultMaxConnections    = 256
	DefaultPerPrefixPerMin   = 8
	DefaultMaxPendingPrefix  = 3
	DefaultPollWaitMs        = 20000
	maxBufferedSetupReqs     = 64
	maxBufferedSetupBytes    = 64 * 1024
	maxWindowChangeBytes     = 256
	maxDeferredChannels      = 16
	preAuthDeadline          = 15 * time.Second
	keepaliveInterval        = 10 * time.Second
)

type Config struct {
	ListenAddr        string
	UpstreamAddr      string
	IdpBaseURL        string
	RouterName        string
	AgentToken        string
	AllowedUsers      []string
	HostKeyPaths      []string
	CAPubKeyPath      string
	PrincipalsDir     string
	AgentID           string
	MaxConcurrentAuth int
	MaxConnections    int
	PerPrefixPerMin   int
	MaxPendingPrefix  int
	PollWaitMs        int
	HTTPClient        *http.Client
	Logger            *log.Logger
}

type Gateway struct {
	cfg           Config
	allowedUsers  map[string]struct{}
	allowAllUsers bool
	hostSigners   []ssh.Signer
	hostPubBlobs  [][]byte
	caPubKey      ssh.PublicKey
	httpClient    *http.Client
	logger        *log.Logger
	authSem       chan struct{}
	connSem       chan struct{}
	limiter       *prefixLimiter
}

var validUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)

type prefixBucket struct {
	count   int
	resetAt time.Time
	pending int
}

type prefixLimiter struct {
	mu          sync.Mutex
	perMin      int
	maxPending  int
	buckets     map[string]*prefixBucket
	lastCleanup time.Time
}

func newPrefixLimiter(perMin, maxPending int) *prefixLimiter {
	return &prefixLimiter{
		perMin:      perMin,
		maxPending:  maxPending,
		buckets:     make(map[string]*prefixBucket),
		lastCleanup: time.Now(),
	}
}

func addrPrefixKey(addr net.Addr) string {
	host := ""
	if addr != nil {
		if h, _, err := net.SplitHostPort(addr.String()); err == nil {
			host = h
		} else {
			host = addr.String()
		}
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	parsed = parsed.Unmap()
	if parsed.Is4() {
		return netip.PrefixFrom(parsed, 32).Masked().String()
	}
	return netip.PrefixFrom(parsed, 64).Masked().String()
}

func (l *prefixLimiter) acquire(key string) (bool, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.lastCleanup) > 2*time.Minute {
		for k, b := range l.buckets {
			if b.pending == 0 && !now.Before(b.resetAt) {
				delete(l.buckets, k)
			}
		}
		l.lastCleanup = now
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &prefixBucket{resetAt: now.Add(time.Minute)}
		l.buckets[key] = b
	}
	if !now.Before(b.resetAt) {
		b.count = 0
		b.resetAt = now.Add(time.Minute)
	}
	if b.pending >= l.maxPending {
		return false, "Too many pending SSH login approvals from your IP."
	}
	if b.count >= l.perMin {
		return false, "Rate limit exceeded for SSH login requests. Please retry shortly."
	}
	b.count++
	b.pending++
	return true, ""
}

func (l *prefixLimiter) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.buckets[key]; ok && b.pending > 0 {
		b.pending--
	}
}

func New(cfg Config) (*Gateway, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.UpstreamAddr == "" {
		cfg.UpstreamAddr = DefaultUpstreamAddr
	}
	if cfg.IdpBaseURL == "" {
		cfg.IdpBaseURL = DefaultIdpBaseURL
	}
	validatedIdpURL, err := linking.ValidateIdpBaseURL(cfg.IdpBaseURL)
	if err != nil {
		return nil, err
	}
	cfg.IdpBaseURL = validatedIdpURL
	if cfg.RouterName == "" {
		hn, err := os.Hostname()
		if err != nil || hn == "" {
			return nil, errors.New("router name is required")
		}
		cfg.RouterName = hn
	}
	if cfg.AgentToken == "" {
		return nil, errors.New("agent token is required")
	}
	if len(cfg.AllowedUsers) == 0 {
		cfg.AllowedUsers = strings.Split(DefaultAllowedUsers, ",")
	}
	if len(cfg.HostKeyPaths) == 0 {
		cfg.HostKeyPaths = strings.Split(DefaultHostKeyPaths, ",")
	}
	if strings.TrimSpace(cfg.PrincipalsDir) == "" {
		cfg.PrincipalsDir = DefaultPrincipalsDir
	}
	if cfg.MaxConcurrentAuth <= 0 {
		cfg.MaxConcurrentAuth = DefaultMaxConcurrentAuth
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = DefaultMaxConnections
	}
	if cfg.PerPrefixPerMin <= 0 {
		cfg.PerPrefixPerMin = DefaultPerPrefixPerMin
	}
	if cfg.MaxPendingPrefix <= 0 {
		cfg.MaxPendingPrefix = DefaultMaxPendingPrefix
	}
	if cfg.PollWaitMs <= 0 {
		cfg.PollWaitMs = DefaultPollWaitMs
	}

	logger := cfg.Logger
	if logger == nil {
		logger = log.New(os.Stdout, "beyond-home-ssh-agent: ", log.LstdFlags)
	}

	allowed := make(map[string]struct{}, len(cfg.AllowedUsers))
	allowAllUsers := false
	for _, u := range cfg.AllowedUsers {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if u == "*" {
			allowAllUsers = true
			continue
		}
		allowed[u] = struct{}{}
	}
	if !allowAllUsers && len(allowed) == 0 {
		return nil, errors.New("allowed users list must not be empty")
	}

	var signers []ssh.Signer
	var pubBlobs [][]byte
	for _, p := range cfg.HostKeyPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "ssh_host_dsa_key") {
			logger.Printf("skipping deprecated DSA host key path %s", p)
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			logger.Printf("warning: cannot read host key %s: %v", p, err)
			continue
		}
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			logger.Printf("warning: cannot parse host key %s: %v", p, err)
			continue
		}
		signers = append(signers, signer)
		pubBlobs = append(pubBlobs, signer.PublicKey().Marshal())
	}
	if len(signers) == 0 {
		return nil, errors.New("failed to load any SSH host keys")
	}

	var caPubKey ssh.PublicKey
	if caPath := strings.TrimSpace(cfg.CAPubKeyPath); caPath != "" {
		rawCA, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA public key %s: %w", caPath, err)
		}
		parsedCA, _, _, _, err := ssh.ParseAuthorizedKey(rawCA)
		if err != nil {
			return nil, fmt.Errorf("failed to parse CA public key %s: %w", caPath, err)
		}
		caPubKey = parsedCA
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = linking.NewHardenedHTTPClient(30*time.Second, 32, 16)
	}

	return &Gateway{
		cfg:           cfg,
		allowedUsers:  allowed,
		allowAllUsers: allowAllUsers,
		hostSigners:   signers,
		hostPubBlobs:  pubBlobs,
		caPubKey:      caPubKey,
		httpClient:    httpClient,
		logger:       logger,
		authSem:      make(chan struct{}, cfg.MaxConcurrentAuth),
		connSem:      make(chan struct{}, cfg.MaxConnections),
		limiter:      newPrefixLimiter(cfg.PerPrefixPerMin, cfg.MaxPendingPrefix),
	}, nil
}

func (g *Gateway) upstreamHostKeyCallback(_ string, _ net.Addr, key ssh.PublicKey) error {
	presented := key.Marshal()
	for _, expected := range g.hostPubBlobs {
		if bytes.Equal(presented, expected) {
			return nil
		}
	}
	return fmt.Errorf("upstream SSH host key mismatch for %s", g.cfg.UpstreamAddr)
}

func (g *Gateway) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	backoff := 5 * time.Millisecond
	const maxBackoff = time.Second

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			g.logger.Printf("accept error (retrying in %v): %v", backoff, err)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		backoff = 5 * time.Millisecond

		select {
		case g.connSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-g.connSem }()
			g.handleConn(ctx, c)
		}(conn)
	}
}

type sessionCreateReq struct {
	RouterName    string `json:"routerName"`
	TargetUser    string `json:"targetUser"`
	ClientIP      string `json:"clientIp"`
	ClientVersion string `json:"clientVersion"`
	PublicKey     string `json:"publicKey"`
}

type sessionCreateResp struct {
	Code      string `json:"code"`
	URL       string `json:"url"`
	PollToken string `json:"pollToken"`
	ExpiresIn int    `json:"expiresIn"`
	Error     string `json:"error"`
}

type sessionWaitReq struct {
	Code      string `json:"code"`
	PollToken string `json:"pollToken"`
	WaitMs    int    `json:"waitMs"`
}

type sessionWaitResp struct {
	Status      string   `json:"status"`
	Certificate string   `json:"certificate"`
	Serial      uint64   `json:"serial"`
	Email       string   `json:"email"`
	Principals  []string `json:"principals"`
	Error       string   `json:"error"`
}

func (g *Gateway) postJSON(ctx context.Context, path string, reqBody any, respBody any, timeout time.Duration) (int, error) {
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return 0, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, g.cfg.IdpBaseURL+path, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+g.cfg.AgentToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if respBody != nil && len(body) > 0 {
		if err := json.Unmarshal(body, respBody); err != nil {
			return resp.StatusCode, fmt.Errorf("invalid JSON response (status %d): %w", resp.StatusCode, err)
		}
	}
	return resp.StatusCode, nil
}

func extractClientIP(addr net.Addr) string {
	if addr == nil {
		return "0.0.0.0"
	}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil && host != "" {
		return host
	}
	return addr.String()
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (g *Gateway) idpDisplayName() string {
	raw := strings.TrimSpace(g.cfg.IdpBaseURL)
	if raw == "" {
		return "IdP"
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return linking.SanitizeTerminalText(u.Host)
	}
	return linking.SanitizeTerminalText(raw)
}

func (g *Gateway) isUserAllowed(targetUser string) bool {
	if targetUser == "" || !validUsernameRe.MatchString(targetUser) {
		return false
	}
	if g.allowAllUsers {
		return true
	}
	_, ok := g.allowedUsers[targetUser]
	return ok
}

func (g *Gateway) checkAllowedUser(conn ssh.ConnMetadata) (*ssh.Permissions, error) {
	targetUser := conn.User()
	if !g.isUserAllowed(targetUser) {
		return nil, &ssh.BannerError{
			Message: fmt.Sprintf("Account %q is not permitted via %s SSH gateway.\n", targetUser, g.idpDisplayName()),
			Err:     fmt.Errorf("disallowed user %q", targetUser),
		}
	}
	return &ssh.Permissions{}, nil
}

type authState struct {
	mu     sync.Mutex
	upConn ssh.Conn
}

type ptyReqMsg struct {
	Term     string
	Columns  uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
	Modes    string
}

type bufferedReq struct {
	typ     string
	payload []byte
}

func clonePayload(p []byte) []byte {
	if len(p) == 0 {
		return nil
	}
	out := make([]byte, len(p))
	copy(out, p)
	return out
}

func sendExitStatus(ch ssh.Channel, status uint32) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
}

type ptyGateState struct {
	mu              sync.Mutex
	handedOff       bool
	downClosed      bool
	upCh            ssh.Channel
	latestWinChange *bufferedReq
	tailFlushed     chan struct{}
}

type certExchangeReq struct {
	RouterName        string `json:"routerName"`
	TargetUser        string `json:"targetUser"`
	ClientIP          string `json:"clientIp"`
	ClientVersion     string `json:"clientVersion"`
	ClientCertificate string `json:"clientCertificate"`
	PublicKey         string `json:"publicKey"`
}

type certExchangeResp struct {
	Certificate  string   `json:"certificate"`
	Serial       uint64   `json:"serial"`
	ParentSerial uint64   `json:"parentSerial"`
	KeyID        string   `json:"keyId"`
	Principals   []string `json:"principals"`
	Error        string   `json:"error"`
}

type certExchangeResult struct {
	certSigner     ssh.Signer
	priv           ed25519.PrivateKey
	parentSerial   uint64
	upstreamSerial uint64
	keyID          string
}

func (g *Gateway) loadAuthorizedPrincipals(targetUser string) []string {
	if !validUsernameRe.MatchString(targetUser) {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	if g.cfg.PrincipalsDir != "" {
		f, err := os.Open(filepath.Join(g.cfg.PrincipalsDir, targetUser))
		if err == nil {
			scanner := bufio.NewScanner(f)
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				add(line)
			}
			_ = f.Close()
		}
	}
	if g.cfg.AgentID != "" {
		if scoped, err := linking.FormatScopedPrincipal(g.cfg.AgentID, targetUser); err == nil {
			add(scoped)
		}
	}
	return out
}

func (g *Gateway) isLinkedAgent() bool {
	return strings.TrimSpace(g.cfg.AgentID) != "" || strings.HasPrefix(g.cfg.AgentToken, "bha_")
}

func (g *Gateway) verifyClientCertPreAuth(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	if _, err := g.checkAllowedUser(conn); err != nil {
		return nil, err
	}
	cert, ok := key.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return nil, errors.New("ssh user certificate required")
	}
	if len(cert.ValidPrincipals) == 0 {
		return nil, errors.New("certificate missing valid principals")
	}
	for optKey := range cert.CriticalOptions {
		if optKey != "source-address" {
			return nil, fmt.Errorf("unsupported critical option %q", optKey)
		}
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), g.caPubKey.Marshal())
		},
	}
	if g.isLinkedAgent() {
		// Linked agents isolate local sshd with bh-agent.<id>.<user> principals,
		// which clients never carry directly. Verify CA signature, validity, and
		// critical options locally, then let cert-exchange enforce ownership/group
		// policy and mint the isolated localhost upstream certificate.
		if err := checker.CheckCert(cert.ValidPrincipals[0], cert); err != nil {
			return nil, err
		}
		return &ssh.Permissions{
			CriticalOptions: cert.CriticalOptions,
			Extensions: map[string]string{
				"auth_mode":   "cert",
				"cert_serial": fmt.Sprintf("%d", cert.Serial),
				"cert_key_id": cert.KeyId,
			},
		}, nil
	}
	allowedPrincipals := g.loadAuthorizedPrincipals(conn.User())
	if len(allowedPrincipals) == 0 {
		return nil, fmt.Errorf("no authorized principals for %q", conn.User())
	}
	allowedSet := make(map[string]struct{}, len(allowedPrincipals))
	for _, p := range allowedPrincipals {
		allowedSet[p] = struct{}{}
	}
	matchedPrincipal := ""
	for _, p := range cert.ValidPrincipals {
		if _, ok := allowedSet[p]; ok {
			matchedPrincipal = p
			break
		}
	}
	if matchedPrincipal == "" {
		return nil, fmt.Errorf("certificate principals not authorized for %q", conn.User())
	}
	if err := checker.CheckCert(matchedPrincipal, cert); err != nil {
		return nil, err
	}
	return &ssh.Permissions{
		CriticalOptions: cert.CriticalOptions,
		Extensions: map[string]string{
			"auth_mode":   "cert",
			"cert_serial": fmt.Sprintf("%d", cert.Serial),
			"cert_key_id": cert.KeyId,
		},
	}, nil
}

func (g *Gateway) exchangeClientCert(parentCtx context.Context, conn ssh.ConnMetadata, cert *ssh.Certificate) (*certExchangeResult, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("internal error preparing upstream certificate")
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		zeroBytes(priv)
		return nil, errors.New("internal error preparing upstream public key")
	}
	ephemeralSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		zeroBytes(priv)
		return nil, errors.New("internal error initializing ephemeral signer")
	}
	pubKeyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	clientCertLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	clientIP := extractClientIP(conn.RemoteAddr())
	clientVersion := strings.TrimSpace(string(conn.ClientVersion()))

	var resp certExchangeResp
	status, err := g.postJSON(parentCtx, "/api/ssh/agent/cert-exchange", certExchangeReq{
		RouterName:        g.cfg.RouterName,
		TargetUser:        conn.User(),
		ClientIP:          clientIP,
		ClientVersion:     clientVersion,
		ClientCertificate: clientCertLine,
		PublicKey:         pubKeyLine,
	}, &resp, 10*time.Second)
	if err != nil || status != http.StatusOK || resp.Certificate == "" {
		zeroBytes(priv)
		g.logger.Printf("cert exchange rejected router=%s user=%s ip=%s parent_serial=%d status=%d err=%v msg=%q",
			g.cfg.RouterName, conn.User(), clientIP, cert.Serial, status, err, linking.SanitizeTerminalText(resp.Error))
		return nil, errors.New("certificate exchange rejected")
	}

	upCertPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(resp.Certificate))
	if err != nil {
		zeroBytes(priv)
		return nil, errors.New("invalid upstream certificate from IdP")
	}
	upCert, ok := upCertPub.(*ssh.Certificate)
	if !ok {
		zeroBytes(priv)
		return nil, errors.New("IdP response did not contain an SSH certificate")
	}
	certSigner, err := ssh.NewCertSigner(upCert, ephemeralSigner)
	if err != nil {
		zeroBytes(priv)
		return nil, errors.New("failed to initialize upstream certificate signer")
	}
	parentSerial := resp.ParentSerial
	if parentSerial == 0 {
		parentSerial = cert.Serial
	}
	return &certExchangeResult{
		certSigner:     certSigner,
		priv:           priv,
		parentSerial:   parentSerial,
		upstreamSerial: resp.Serial,
		keyID:          resp.KeyID,
	}, nil
}

func (g *Gateway) handleConn(parentCtx context.Context, rawConn net.Conn) {
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(preAuthDeadline))

	var certRes *certExchangeResult
	defer func() {
		if certRes != nil {
			zeroBytes(certRes.priv)
		}
	}()

	var serverCfg *ssh.ServerConfig
	if g.caPubKey != nil {
		// Dual-mode: valid CA-signed user certificates authenticate silently via
		// IdP cert-exchange, while uncertified clients fall through immediately
		// to the captive QR/URL gatekeeper (zero Challenge() prompts).
		serverCfg = &ssh.ServerConfig{
			NoClientAuth: false,
			MaxAuthTries: 32,
			PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				return g.verifyClientCertPreAuth(conn, key)
			},
			VerifiedPublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey, perms *ssh.Permissions, _ string) (*ssh.Permissions, error) {
				cert, ok := key.(*ssh.Certificate)
				if !ok {
					return nil, errors.New("ssh user certificate required")
				}
				ex, err := g.exchangeClientCert(parentCtx, conn, cert)
				if err != nil {
					return nil, err
				}
				certRes = ex
				return perms, nil
			},
			PasswordCallback: func(conn ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
				if _, err := g.checkAllowedUser(conn); err != nil {
					return nil, err
				}
				return &ssh.Permissions{Extensions: map[string]string{"auth_mode": "captive"}}, nil
			},
			KeyboardInteractiveCallback: func(conn ssh.ConnMetadata, _ ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				if _, err := g.checkAllowedUser(conn); err != nil {
					return nil, err
				}
				return &ssh.Permissions{Extensions: map[string]string{"auth_mode": "captive"}}, nil
			},
		}
	} else {
		// Outer ssh-userauth only verifies the target account name so GUI clients
		// (such as Termius) open their monospace terminal immediately. Zero router
		// access is granted until the captive gatekeeper obtains a valid IdP cert
		// and successfully authenticates to local sshd.
		serverCfg = &ssh.ServerConfig{
			NoClientAuth:         true,
			NoClientAuthCallback: g.checkAllowedUser,
			PasswordCallback: func(conn ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
				return g.checkAllowedUser(conn)
			},
			PublicKeyCallback: func(conn ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
				return g.checkAllowedUser(conn)
			},
			KeyboardInteractiveCallback: func(conn ssh.ConnMetadata, _ ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				return g.checkAllowedUser(conn)
			},
			MaxAuthTries: 6,
		}
	}
	for _, signer := range g.hostSigners {
		serverCfg.AddHostKey(signer)
	}

	downConn, downChans, downReqs, err := ssh.NewServerConn(rawConn, serverCfg)
	if err != nil {
		return
	}
	defer downConn.Close()

	if downConn.Permissions != nil && downConn.Permissions.Extensions["auth_mode"] == "cert" && certRes != nil {
		g.handleCertifiedSession(rawConn, downConn, downChans, downReqs, certRes)
		return
	}

	downDone := make(chan struct{})
	go func() {
		_ = downConn.Wait()
		close(downDone)
	}()

	state := &authState{}
	gateReady := make(chan struct{})
	gateDone := make(chan struct{})
	var closeGateDone sync.Once
	finishGate := func() {
		closeGateDone.Do(func() { close(gateDone) })
	}
	defer finishGate()

	go g.handleDownGlobalRequests(downReqs, gateReady, gateDone, state)

	var deferredCount atomic.Int32
	var primaryNC ssh.NewChannel
	for primaryNC == nil {
		newCh, ok := <-downChans
		if !ok {
			return
		}
		if newCh.ChannelType() == "session" {
			primaryNC = newCh
			break
		}
		if deferredCount.Add(1) > maxDeferredChannels {
			_ = newCh.Reject(ssh.Prohibited, "authentication required")
			continue
		}
		go g.handleDeferredDownChannel(newCh, gateReady, gateDone, state)
	}

	// Defer any additional channels (including secondary sessions or forwards)
	// until the primary captive session authenticates to local sshd.
	go func() {
		for newCh := range downChans {
			if deferredCount.Add(1) > maxDeferredChannels {
				_ = newCh.Reject(ssh.Prohibited, "authentication required")
				continue
			}
			go g.handleDeferredDownChannel(newCh, gateReady, gateDone, state)
		}
	}()

	g.handleCaptiveSession(parentCtx, rawConn, downConn, downDone, primaryNC, gateReady, finishGate, state)
}

func (g *Gateway) handleCertifiedSession(
	rawConn net.Conn,
	downConn ssh.Conn,
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	certRes *certExchangeResult,
) {
	defer zeroBytes(certRes.priv)
	targetUser := downConn.User()
	clientIP := extractClientIP(downConn.RemoteAddr())

	upRaw, err := net.DialTimeout("tcp", g.cfg.UpstreamAddr, 10*time.Second)
	if err != nil {
		g.logger.Printf("cert session upstream dial failed router=%s user=%s err=%v", g.cfg.RouterName, targetUser, err)
		return
	}
	if upTCP, ok := upRaw.(*net.TCPConn); ok {
		_ = upTCP.SetKeepAlive(true)
		_ = upTCP.SetKeepAlivePeriod(30 * time.Second)
	}

	upCfg := &ssh.ClientConfig{
		User:            targetUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certRes.certSigner)},
		HostKeyCallback: g.upstreamHostKeyCallback,
		ClientVersion:   "SSH-2.0-beyond-home-ssh-agent",
		Timeout:         10 * time.Second,
	}
	upConn, upChans, upReqs, err := ssh.NewClientConn(upRaw, g.cfg.UpstreamAddr, upCfg)
	zeroBytes(certRes.priv)
	if err != nil {
		_ = upRaw.Close()
		g.logger.Printf("cert session upstream auth failed router=%s user=%s ip=%s parent_serial=%d upstream_serial=%d err=%v",
			g.cfg.RouterName, targetUser, clientIP, certRes.parentSerial, certRes.upstreamSerial, err)
		return
	}
	defer upConn.Close()

	_ = rawConn.SetDeadline(time.Time{})
	if downTCP, ok := rawConn.(*net.TCPConn); ok {
		_ = downTCP.SetKeepAlive(true)
		_ = downTCP.SetKeepAlivePeriod(30 * time.Second)
	}

	g.logger.Printf("authenticated_via_cert router=%s user=%s ip=%s parent_serial=%d upstream_serial=%d key_id=%q",
		g.cfg.RouterName, targetUser, clientIP, certRes.parentSerial, certRes.upstreamSerial, linking.SanitizeTerminalText(certRes.keyID))

	// Transparent bridge: zero banner/notice bytes written to stdout or stderr.
	go func() {
		for req := range downReqs {
			if req.Type == "keepalive@openssh.com" {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				continue
			}
			ok, payload, sendErr := upConn.SendRequest(req.Type, req.WantReply, req.Payload)
			if req.WantReply {
				if sendErr != nil {
					_ = req.Reply(false, nil)
				} else {
					_ = req.Reply(ok, payload)
				}
			}
		}
	}()
	go forwardGlobalRequests(upReqs, downConn, true)
	go forwardChannels(downChans, upConn)
	go forwardChannels(upChans, downConn)

	downDone := make(chan struct{})
	go func() {
		_ = downConn.Wait()
		close(downDone)
	}()
	upDone := make(chan struct{})
	go func() {
		_ = upConn.Wait()
		close(upDone)
	}()

	select {
	case <-downDone:
	case <-upDone:
	}
	_ = downConn.Close()
	_ = upConn.Close()
}

func (g *Gateway) handleDownGlobalRequests(reqs <-chan *ssh.Request, gateReady, gateDone <-chan struct{}, state *authState) {
	for req := range reqs {
		if req.Type == "keepalive@openssh.com" {
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			continue
		}
		select {
		case <-gateReady:
			state.mu.Lock()
			upConn := state.upConn
			state.mu.Unlock()
			if upConn == nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			ok, payload, err := upConn.SendRequest(req.Type, req.WantReply, req.Payload)
			if req.WantReply {
				if err != nil {
					_ = req.Reply(false, nil)
				} else {
					_ = req.Reply(ok, payload)
				}
			}
		case <-gateDone:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (g *Gateway) handleDeferredDownChannel(nc ssh.NewChannel, gateReady, gateDone <-chan struct{}, state *authState) {
	select {
	case <-gateReady:
		state.mu.Lock()
		upConn := state.upConn
		state.mu.Unlock()
		if upConn == nil {
			_ = nc.Reject(ssh.Prohibited, "authentication failed")
			return
		}
		dstCh, dstReqs, err := upConn.OpenChannel(nc.ChannelType(), nc.ExtraData())
		if err != nil {
			var openErr *ssh.OpenChannelError
			if errors.As(err, &openErr) {
				_ = nc.Reject(openErr.Reason, openErr.Message)
			} else {
				_ = nc.Reject(ssh.ConnectionFailed, err.Error())
			}
			return
		}
		srcCh, srcReqs, err := nc.Accept()
		if err != nil {
			_ = dstCh.Close()
			return
		}
		bridgeChannel(srcCh, srcReqs, dstCh, dstReqs)
	case <-gateDone:
		_ = nc.Reject(ssh.Prohibited, "authentication required")
	}
}

func (g *Gateway) handleCaptiveSession(
	parentCtx context.Context,
	rawConn net.Conn,
	downConn ssh.Conn,
	downDone <-chan struct{},
	primaryNC ssh.NewChannel,
	gateReady chan struct{},
	finishGate func(),
	state *authState,
) {
	targetUser := downConn.User()
	clientIP := extractClientIP(downConn.RemoteAddr())
	clientVersion := strings.TrimSpace(string(downConn.ClientVersion()))

	downCh, downChReqs, err := primaryNC.Accept()
	if err != nil {
		return
	}
	chClosed := false
	defer func() {
		if !chClosed {
			_ = downCh.Close()
		}
	}()

	var (
		hasPty             bool
		termName           string
		setupReqs          []bufferedReq
		bufferedSetupBytes int
		latestWinChange    *bufferedReq
		triggerReq         *ssh.Request
	)

	for req := range downChReqs {
		switch req.Type {
		case "shell", "exec", "subsystem":
			triggerReq = req
		case "pty-req":
			hasPty = true
			var msg ptyReqMsg
			if err := ssh.Unmarshal(req.Payload, &msg); err == nil {
				termName = msg.Term
			}
			if len(setupReqs) < maxBufferedSetupReqs && bufferedSetupBytes+len(req.Payload) <= maxBufferedSetupBytes {
				setupReqs = append(setupReqs, bufferedReq{typ: req.Type, payload: clonePayload(req.Payload)})
				bufferedSetupBytes += len(req.Payload)
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "window-change":
			if len(req.Payload) <= maxWindowChangeBytes {
				latestWinChange = &bufferedReq{typ: req.Type, payload: clonePayload(req.Payload)}
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "env", "auth-agent-req@openssh.com", "x11-req":
			if len(setupReqs) < maxBufferedSetupReqs && bufferedSetupBytes+len(req.Payload) <= maxBufferedSetupBytes {
				setupReqs = append(setupReqs, bufferedReq{typ: req.Type, payload: clonePayload(req.Payload)})
				bufferedSetupBytes += len(req.Payload)
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
		if triggerReq != nil {
			break
		}
	}
	if triggerReq == nil {
		return
	}

	lineEnd := "\n"
	ansiColor := true
	if hasPty {
		lineEnd = "\r\n"
		if strings.EqualFold(strings.TrimSpace(termName), "dumb") {
			ansiColor = false
		}
	}

	writeNotice := func(msg string) {
		if hasPty {
			msg = strings.ReplaceAll(msg, "\r\n", "\n")
			msg = strings.ReplaceAll(msg, "\n", "\r\n")
			_, _ = io.WriteString(downCh, msg)
		} else {
			_, _ = io.WriteString(downCh.Stderr(), msg)
		}
	}

	// For interactive PTY clients (Termius, Blink, ssh -t), reply immediately so
	// the client opens its monospace terminal viewport and displays the QR + URL.
	// For non-PTY clients (ssh cmd, scp, sftp, pipes), leave triggerReq unanswered
	// and write strictly to stderr so stdin/stdout stay 100% binary-clean.
	if hasPty && triggerReq.WantReply {
		_ = triggerReq.Reply(true, nil)
	}

	failAndClose := func(status uint32, msg string) {
		if msg != "" {
			writeNotice(msg)
		}
		sendExitStatus(downCh, status)
		_ = downCh.CloseWrite()
		_ = downCh.Close()
		chClosed = true
	}

	var releaseOnce sync.Once
	var prefixKey string
	hasSem := false
	hasLimit := false
	releaseAuth := func() {
		releaseOnce.Do(func() {
			if hasLimit {
				g.limiter.release(prefixKey)
			}
			if hasSem {
				<-g.authSem
			}
		})
	}
	defer releaseAuth()

	select {
	case g.authSem <- struct{}{}:
		hasSem = true
	default:
		failAndClose(1, "SSH gateway is busy. Please try again in a moment.\n")
		return
	}

	prefixKey = addrPrefixKey(downConn.RemoteAddr())
	if ok, reason := g.limiter.acquire(prefixKey); !ok {
		failAndClose(1, reason+"\n")
		return
	}
	hasLimit = true

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		failAndClose(1, "Internal error preparing SSH login.\n")
		return
	}
	defer zeroBytes(priv)

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		failAndClose(1, "Internal error preparing SSH login.\n")
		return
	}
	ephemeralSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		failAndClose(1, "Internal error preparing SSH login.\n")
		return
	}
	pubKeyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	waitCtx, cancelWait := context.WithCancel(parentCtx)
	defer cancelWait()
	go func() {
		select {
		case <-downDone:
			cancelWait()
		case <-waitCtx.Done():
		}
	}()

	var created sessionCreateResp
	status, err := g.postJSON(waitCtx, "/api/ssh/agent/session", sessionCreateReq{
		RouterName:    g.cfg.RouterName,
		TargetUser:    targetUser,
		ClientIP:      clientIP,
		ClientVersion: clientVersion,
		PublicKey:     pubKeyLine,
	}, &created, 10*time.Second)
	if err != nil || status != http.StatusCreated || created.Code == "" || created.URL == "" || created.PollToken == "" {
		g.logger.Printf("session create failed router=%s user=%s ip=%s status=%d err=%v",
			g.cfg.RouterName, targetUser, clientIP, status, err)
		if err == nil && (status == http.StatusForbidden || status == http.StatusUnauthorized || status == http.StatusBadRequest) && strings.TrimSpace(created.Error) != "" {
			failAndClose(1, fmt.Sprintf("SSH login rejected by %s: %s\n", g.idpDisplayName(), linking.SanitizeTerminalText(strings.TrimSpace(created.Error))))
			return
		}
		failAndClose(1, fmt.Sprintf("Unable to contact %s to start SSH approval.\n", g.idpDisplayName()))
		return
	}

	expiresIn := created.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 300
	}
	_ = rawConn.SetDeadline(time.Now().Add(time.Duration(expiresIn+15) * time.Second))

	safeCode := linking.SanitizeTerminalText(created.Code)
	safeURL := linking.SanitizeTerminalText(created.URL)
	safeRouter := linking.SanitizeTerminalText(g.cfg.RouterName)
	safeUser := linking.SanitizeTerminalText(targetUser)

	g.logger.Printf("session started router=%s user=%s ip=%s code=%s pty=%t client=%q",
		safeRouter, safeUser, clientIP, safeCode, hasPty, linking.SanitizeTerminalText(clientVersion))

	var prompt strings.Builder
	fmt.Fprintf(&prompt, "\nAuthenticate this SSH session (%s@%s):\n\n", safeUser, safeRouter)
	if qrBlock, qrErr := qr.RenderANSI(safeURL, "  ", lineEnd, ansiColor); qrErr == nil {
		if hasPty {
			_, _ = io.WriteString(downCh, strings.ReplaceAll(prompt.String(), "\n", "\r\n"))
			_, _ = io.WriteString(downCh, qrBlock)
		} else {
			_, _ = io.WriteString(downCh.Stderr(), prompt.String())
			_, _ = io.WriteString(downCh.Stderr(), qrBlock)
		}
		prompt.Reset()
	} else {
		g.logger.Printf("warning: failed to render ANSI QR router=%s code=%s err=%v", safeRouter, safeCode, qrErr)
	}
	waitHint := "Waiting for browser approval...\n"
	if hasPty {
		waitHint = "Waiting for browser approval... (Ctrl+C to cancel)\n"
	}
	fmt.Fprintf(&prompt, "\n  %s\n\nCode: %s (expires in %ds)\n%s", safeURL, safeCode, expiresIn, waitHint)
	writeNotice(prompt.String())

	keepaliveStop := make(chan struct{})
	var stopKeepaliveOnce sync.Once
	stopKeepalive := func() {
		stopKeepaliveOnce.Do(func() { close(keepaliveStop) })
	}
	defer stopKeepalive()
	go func() {
		ticker := time.NewTicker(keepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-keepaliveStop:
				return
			case <-downDone:
				return
			case <-ticker.C:
				_, _, _ = downConn.SendRequest("keepalive@openssh.com", false, nil)
			}
		}
	}()

	var (
		ptyState     *ptyGateState
		downDataDone chan struct{}
		downReqsDone chan struct{}
	)
	if hasPty {
		ptyState = &ptyGateState{
			latestWinChange: latestWinChange,
			tailFlushed:     make(chan struct{}),
		}
		downDataDone = make(chan struct{})
		downReqsDone = make(chan struct{})

		// Single stdin reader goroutine: cancels waitCtx on Ctrl+C/Ctrl+D/EOF before
		// handoff, and seamlessly switches to forwarding stdin to upCh after handoff.
		go func() {
			defer close(downDataDone)
			buf := make([]byte, 4096)
			for {
				n, readErr := downCh.Read(buf)
				if n > 0 {
					ptyState.mu.Lock()
					handedOff := ptyState.handedOff
					upCh := ptyState.upCh
					ptyState.mu.Unlock()
					if handedOff && upCh != nil {
						if _, writeErr := upCh.Write(buf[:n]); writeErr != nil {
							return
						}
					} else if bytes.IndexByte(buf[:n], 0x03) >= 0 || bytes.IndexByte(buf[:n], 0x04) >= 0 {
						cancelWait()
					}
				}
				if readErr != nil {
					ptyState.mu.Lock()
					handedOff := ptyState.handedOff
					upCh := ptyState.upCh
					if !handedOff {
						ptyState.downClosed = true
					}
					ptyState.mu.Unlock()
					if handedOff && upCh != nil {
						_ = upCh.CloseWrite()
					} else {
						cancelWait()
					}
					return
				}
			}
		}()

		// Single channel-request reader goroutine: buffers the latest window-change
		// while waiting for approval, then forwards subsequent requests to upCh.
		go func() {
			defer close(downReqsDone)
			for req := range downChReqs {
				ptyState.mu.Lock()
				handedOff := ptyState.handedOff
				upCh := ptyState.upCh
				if !handedOff {
					if req.Type == "window-change" {
						if len(req.Payload) <= maxWindowChangeBytes {
							ptyState.latestWinChange = &bufferedReq{typ: req.Type, payload: clonePayload(req.Payload)}
						}
						ptyState.mu.Unlock()
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					} else {
						ptyState.mu.Unlock()
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
					}
					continue
				}
				ptyState.mu.Unlock()

				<-ptyState.tailFlushed
				if upCh == nil {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					continue
				}
				ok, sendErr := upCh.SendRequest(req.Type, req.WantReply, req.Payload)
				if req.WantReply {
					if sendErr != nil {
						_ = req.Reply(false, nil)
					} else {
						_ = req.Reply(ok, nil)
					}
				}
			}
		}()
	}

	var approved sessionWaitResp
	endReason := ""
	exitCode := uint32(1)
	deadline := time.Now().Add(time.Duration(expiresIn) * time.Second)
	for {
		if waitCtx.Err() != nil {
			endReason = "canceled"
			exitCode = 130
			break
		}
		if time.Now().After(deadline) {
			endReason = "timeout"
			break
		}
		var wr sessionWaitResp
		wStatus, wErr := g.postJSON(waitCtx, "/api/ssh/agent/wait", sessionWaitReq{
			Code:      created.Code,
			PollToken: created.PollToken,
			WaitMs:    g.cfg.PollWaitMs,
		}, &wr, 25*time.Second)
		if wErr != nil {
			if waitCtx.Err() != nil {
				endReason = "canceled"
				exitCode = 130
				break
			}
			g.logger.Printf("wait error router=%s code=%s err=%v", g.cfg.RouterName, created.Code, wErr)
			endReason = "wait_error"
			break
		}
		if wStatus != http.StatusOK {
			g.logger.Printf("wait bad status router=%s code=%s status=%d err=%s", safeRouter, safeCode, wStatus, linking.SanitizeTerminalText(wr.Error))
			endReason = "invalid_session"
			break
		}
		switch wr.Status {
		case "pending":
			continue
		case "approved":
			approved = wr
		case "denied":
			endReason = "denied"
		case "expired":
			endReason = "expired"
		default:
			endReason = "unexpected_status"
		}
		break
	}
	stopKeepalive()

	if endReason != "" {
		g.logger.Printf("session ended without auth router=%s user=%s ip=%s code=%s reason=%s",
			g.cfg.RouterName, targetUser, clientIP, created.Code, endReason)
		var msg string
		switch endReason {
		case "canceled":
			msg = "\nSSH approval canceled.\n"
		case "denied":
			msg = "\nSSH login denied.\n"
		case "expired":
			msg = "\nSSH approval code expired.\n"
		case "timeout":
			msg = "\nSSH approval timed out.\n"
		case "invalid_session":
			msg = "\nSSH approval session is no longer valid.\n"
		default:
			msg = "\nUnable to complete SSH approval.\n"
		}
		failAndClose(exitCode, msg)
		return
	}

	certPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(approved.Certificate))
	if err != nil {
		g.logger.Printf("parse cert failed router=%s code=%s err=%v", g.cfg.RouterName, created.Code, err)
		failAndClose(1, fmt.Sprintf("\nReceived an invalid SSH certificate from %s.\n", g.idpDisplayName()))
		return
	}
	cert, ok := certPub.(*ssh.Certificate)
	if !ok {
		failAndClose(1, "\nIdP response did not contain an SSH certificate.\n")
		return
	}
	certSigner, err := ssh.NewCertSigner(cert, ephemeralSigner)
	if err != nil {
		failAndClose(1, "\nFailed to initialize certificate signer.\n")
		return
	}

	upRaw, err := net.DialTimeout("tcp", g.cfg.UpstreamAddr, 10*time.Second)
	if err != nil {
		failAndClose(1, "\nFailed to connect to local sshd.\n")
		return
	}
	if upTCP, ok := upRaw.(*net.TCPConn); ok {
		_ = upTCP.SetKeepAlive(true)
		_ = upTCP.SetKeepAlivePeriod(30 * time.Second)
	}

	upCfg := &ssh.ClientConfig{
		User:            targetUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: g.upstreamHostKeyCallback,
		ClientVersion:   "SSH-2.0-beyond-home-ssh-agent",
		Timeout:         10 * time.Second,
	}
	upConn, upChans, upReqs, err := ssh.NewClientConn(upRaw, g.cfg.UpstreamAddr, upCfg)
	zeroBytes(priv)
	if err != nil {
		_ = upRaw.Close()
		g.logger.Printf("upstream ssh auth failed router=%s user=%s email=%s serial=%d err=%v",
			g.cfg.RouterName, targetUser, approved.Email, approved.Serial, err)
		failAndClose(1, "\nLocal sshd rejected the issued certificate.\n")
		return
	}
	defer upConn.Close()

	releaseAuth()
	g.logger.Printf("authenticated router=%s user=%s ip=%s email=%s serial=%d pty=%t",
		g.cfg.RouterName, targetUser, clientIP, approved.Email, approved.Serial, hasPty)

	_ = rawConn.SetDeadline(time.Time{})
	if downTCP, ok := rawConn.(*net.TCPConn); ok {
		_ = downTCP.SetKeepAlive(true)
		_ = downTCP.SetKeepAlivePeriod(30 * time.Second)
	}

	upCh, upChReqs, err := upConn.OpenChannel("session", nil)
	if err != nil {
		g.logger.Printf("upstream open session failed router=%s user=%s err=%v", g.cfg.RouterName, targetUser, err)
		failAndClose(1, "\nFailed to open upstream SSH session.\n")
		return
	}

	// Replay buffered pre-trigger channel setup requests in order.
	for _, sreq := range setupReqs {
		if ok, sendErr := upCh.SendRequest(sreq.typ, true, sreq.payload); sendErr != nil || !ok {
			g.logger.Printf("warning: upstream rejected %s router=%s user=%s ok=%t err=%v",
				sreq.typ, g.cfg.RouterName, targetUser, ok, sendErr)
		}
	}

	// Replay latest window-change observed prior to triggerReq or during approval.
	var winSnap *bufferedReq
	if ptyState != nil {
		ptyState.mu.Lock()
		winSnap = ptyState.latestWinChange
		ptyState.latestWinChange = nil
		ptyState.mu.Unlock()
	} else {
		winSnap = latestWinChange
	}
	if winSnap != nil {
		_, _ = upCh.SendRequest(winSnap.typ, false, winSnap.payload)
	}

	// Forward the trigger request (shell, exec, or subsystem).
	trigOK, trigErr := upCh.SendRequest(triggerReq.Type, triggerReq.WantReply, triggerReq.Payload)
	if !hasPty && triggerReq.WantReply {
		if trigErr != nil {
			_ = triggerReq.Reply(false, nil)
		} else {
			_ = triggerReq.Reply(trigOK, nil)
		}
	}
	if trigErr != nil || (triggerReq.WantReply && !trigOK) {
		_ = upCh.Close()
		failAndClose(1, "\nLocal sshd rejected the requested session.\n")
		return
	}

	safeEmail := linking.SanitizeTerminalText(approved.Email)
	writeNotice(fmt.Sprintf("  Authenticated as %s (cert #%d)\n", safeEmail, approved.Serial))

	state.mu.Lock()
	state.upConn = upConn
	state.mu.Unlock()
	close(gateReady)

	go forwardGlobalRequests(upReqs, downConn, true)
	go forwardChannels(upChans, downConn)

	chClosed = true
	if hasPty {
		ptyState.mu.Lock()
		ptyState.upCh = upCh
		ptyState.handedOff = true
		tailWin := ptyState.latestWinChange
		ptyState.latestWinChange = nil
		downAlreadyClosed := ptyState.downClosed
		ptyState.mu.Unlock()

		go pipeChannelOneWay(upCh, upChReqs, downCh)
		if tailWin != nil {
			_, _ = upCh.SendRequest(tailWin.typ, false, tailWin.payload)
		}
		close(ptyState.tailFlushed)
		if downAlreadyClosed {
			_ = upCh.CloseWrite()
		}

		go func() {
			<-downDataDone
			_ = upCh.CloseWrite()
			<-downReqsDone
			_ = upCh.Close()
		}()
	} else {
		go bridgeChannel(downCh, downChReqs, upCh, upChReqs)
	}

	upDone := make(chan struct{})
	go func() {
		_ = upConn.Wait()
		close(upDone)
	}()

	select {
	case <-downDone:
	case <-upDone:
	}
	_ = downConn.Close()
	_ = upConn.Close()
	finishGate()
}

func forwardGlobalRequests(reqs <-chan *ssh.Request, dst ssh.Conn, filterHostKeys bool) {
	for req := range reqs {
		if filterHostKeys && (req.Type == "hostkeys-00@openssh.com" || req.Type == "hostkeys-prove-00@openssh.com") {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		ok, payload, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
		if req.WantReply {
			if err != nil {
				_ = req.Reply(false, nil)
			} else {
				_ = req.Reply(ok, payload)
			}
		}
	}
}

func forwardChannels(chans <-chan ssh.NewChannel, dst ssh.Conn) {
	for newCh := range chans {
		go func(nc ssh.NewChannel) {
			dstCh, dstReqs, err := dst.OpenChannel(nc.ChannelType(), nc.ExtraData())
			if err != nil {
				var openErr *ssh.OpenChannelError
				if errors.As(err, &openErr) {
					_ = nc.Reject(openErr.Reason, openErr.Message)
				} else {
					_ = nc.Reject(ssh.ConnectionFailed, err.Error())
				}
				return
			}
			srcCh, srcReqs, err := nc.Accept()
			if err != nil {
				_ = dstCh.Close()
				return
			}
			bridgeChannel(srcCh, srcReqs, dstCh, dstReqs)
		}(newCh)
	}
}

func bridgeChannel(a ssh.Channel, aReqs <-chan *ssh.Request, b ssh.Channel, bReqs <-chan *ssh.Request) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pipeChannelOneWay(a, aReqs, b)
	}()
	go func() {
		defer wg.Done()
		pipeChannelOneWay(b, bReqs, a)
	}()
	wg.Wait()
}

func pipeChannelOneWay(src ssh.Channel, srcReqs <-chan *ssh.Request, dst ssh.Channel) {
	var dataWG sync.WaitGroup
	dataWG.Add(2)
	go func() {
		defer dataWG.Done()
		_, _ = io.Copy(dst, src)
	}()
	go func() {
		defer dataWG.Done()
		_, _ = io.Copy(dst.Stderr(), src.Stderr())
	}()

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		for req := range srcReqs {
			ok, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
			if req.WantReply {
				if err != nil {
					_ = req.Reply(false, nil)
				} else {
					_ = req.Reply(ok, nil)
				}
			}
		}
	}()

	dataWG.Wait()
	_ = dst.CloseWrite()
	<-reqDone
	_ = dst.Close()
}
