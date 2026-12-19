// Package linking implements interactive RFC-8628-style SSH agent registration
// against the beyond-home IdP, plus atomic 0600 agent.env persistence.
package linking

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"beyond-home-ssh-agent/internal/qr"
)

const DefaultPollWaitMs = 20000

var (
	agentIDRe  = regexp.MustCompile(`^[a-z2-9]{8,32}$`)
	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)
	ansiCSIRe  = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	ansiOSCRe  = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
)

// ValidateIdpBaseURL enforces HTTPS for IdP endpoints (allowing plain HTTP only
// for localhost / loopback IPs used in local testing) and rejects userinfo, query,
// and fragment components.
func ValidateIdpBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("IdP base URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid IdP base URL: %w", err)
	}
	if u.Host == "" {
		return "", errors.New("IdP base URL must include a host")
	}
	if u.User != nil {
		return "", errors.New("IdP base URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("IdP base URL must not contain query or fragment components")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return trimmed, nil
	}
	if scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host == "localhost" {
			return trimmed, nil
		}
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil && addr.IsLoopback() {
			return trimmed, nil
		}
		return "", fmt.Errorf("IdP base URL must use https:// (got http:// for non-loopback host %q)", host)
	}
	return "", fmt.Errorf("IdP base URL must use https:// (got scheme %q)", u.Scheme)
}

// NewHardenedHTTPClient creates an HTTP client enforcing TLS 1.2+ and refusing redirects.
func NewHardenedHTTPClient(timeout time.Duration, maxIdle, maxIdlePerHost int) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("HTTP redirects are disabled for IdP requests")
		},
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			MaxIdleConns:        maxIdle,
			MaxIdleConnsPerHost: maxIdlePerHost,
			IdleConnTimeout:     60 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

// SanitizeTerminalText strips ANSI CSI/OSC escape sequences and C0/DEL/C1 control
// characters so untrusted server strings cannot inject terminal escapes.
func SanitizeTerminalText(s string) string {
	cleaned := ansiOSCRe.ReplaceAllString(s, "")
	cleaned = ansiCSIRe.ReplaceAllString(cleaned, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// FormatScopedPrincipal formats an OpenSSH host-scoped principal for a linked agent.
func FormatScopedPrincipal(agentID, username string) (string, error) {
	id := strings.TrimSpace(agentID)
	user := strings.TrimSpace(username)
	if !agentIDRe.MatchString(id) {
		return "", fmt.Errorf("invalid agent id %q", agentID)
	}
	if !usernameRe.MatchString(user) {
		return "", fmt.Errorf("invalid username %q", username)
	}
	return "bh-agent." + id + "." + user, nil
}

// LinkConfig configures RunLink.
type LinkConfig struct {
	IdpBaseURL   string
	RouterName   string
	AllowedUsers []string
	PollWaitMs   int
	HTTPClient   *http.Client
	Output       io.Writer
	AnsiColor    bool
}

// LinkResult is returned when the user approves agent linking in the browser.
type LinkResult struct {
	AgentID          string   `json:"agentId"`
	Token            string   `json:"token"`
	Name             string   `json:"name"`
	Hostname         string   `json:"hostname"`
	AllowedUsers     []string `json:"allowedUsers"`
	OwnerEmail       string   `json:"ownerEmail"`
	AllowedGroupID   string   `json:"allowedGroupId"`
	AllowedGroupName string   `json:"allowedGroupName"`
}

type linkStartReq struct {
	RouterName   string   `json:"routerName"`
	AllowedUsers []string `json:"allowedUsers"`
}

type linkStartResp struct {
	Code      string `json:"code"`
	URL       string `json:"url"`
	PollToken string `json:"pollToken"`
	ExpiresIn int    `json:"expiresIn"`
	Error     string `json:"error"`
}

type linkWaitReq struct {
	Code      string `json:"code"`
	PollToken string `json:"pollToken"`
	WaitMs    int    `json:"waitMs"`
}

type linkWaitResp struct {
	Status           string   `json:"status"`
	AgentID          string   `json:"agentId"`
	Token            string   `json:"token"`
	Name             string   `json:"name"`
	Hostname         string   `json:"hostname"`
	AllowedUsers     []string `json:"allowedUsers"`
	OwnerEmail       string   `json:"ownerEmail"`
	AllowedGroupID   string   `json:"allowedGroupId"`
	AllowedGroupName string   `json:"allowedGroupName"`
	Error            string   `json:"error"`
}

func postJSON(ctx context.Context, client *http.Client, url string, reqBody any, respBody any, timeout time.Duration) (int, error) {
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return 0, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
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

// RunLink initiates an interactive link session, prints a QR code + URL to cfg.Output,
// and long-polls until the browser approves, denies, or expires the request.
func RunLink(ctx context.Context, cfg LinkConfig) (*LinkResult, error) {
	baseURL, err := ValidateIdpBaseURL(cfg.IdpBaseURL)
	if err != nil {
		return nil, err
	}
	routerName := strings.TrimSpace(cfg.RouterName)
	if routerName == "" {
		hn, err := os.Hostname()
		if err != nil || strings.TrimSpace(hn) == "" {
			return nil, errors.New("router name is required")
		}
		routerName = strings.TrimSpace(hn)
	}
	allowed := make([]string, 0, len(cfg.AllowedUsers))
	for _, u := range cfg.AllowedUsers {
		u = strings.TrimSpace(u)
		if u != "" {
			allowed = append(allowed, u)
		}
	}
	if len(allowed) == 0 {
		allowed = []string{"root", "ubuntu"}
	}
	pollWaitMs := cfg.PollWaitMs
	if pollWaitMs <= 0 {
		pollWaitMs = DefaultPollWaitMs
	}
	client := cfg.HTTPClient
	if client == nil {
		client = NewHardenedHTTPClient(30*time.Second, 4, 2)
	}
	out := cfg.Output
	if out == nil {
		out = os.Stderr
	}

	var created linkStartResp
	status, err := postJSON(ctx, client, baseURL+"/api/ssh/agent/link/start", linkStartReq{
		RouterName:   routerName,
		AllowedUsers: allowed,
	}, &created, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("start link session: %w", err)
	}
	if status != http.StatusCreated || created.Code == "" || created.URL == "" || created.PollToken == "" {
		if created.Error != "" {
			return nil, fmt.Errorf("start link session failed (HTTP %d): %s", status, SanitizeTerminalText(created.Error))
		}
		return nil, fmt.Errorf("start link session failed (HTTP %d)", status)
	}

	expiresIn := created.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 300
	}

	safeURL := SanitizeTerminalText(created.URL)
	safeCode := SanitizeTerminalText(created.Code)
	safeRouter := SanitizeTerminalText(routerName)
	fmt.Fprintf(out, "\nLink this SSH agent (%s) in your browser:\n\n", safeRouter)
	if qrText, qrErr := qr.RenderANSI(safeURL, "  ", "\n", cfg.AnsiColor); qrErr == nil {
		fmt.Fprintf(out, "%s\n", qrText)
	}
	fmt.Fprintf(out, "  %s\n\nCode: %s (expires in %ds)\nWaiting for browser approval...\n",
		safeURL, safeCode, expiresIn)

	deadline := time.Now().Add(time.Duration(expiresIn) * time.Second)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, errors.New("SSH agent link session timed out")
		}

		var wr linkWaitResp
		wStatus, wErr := postJSON(ctx, client, baseURL+"/api/ssh/agent/link/wait", linkWaitReq{
			Code:      created.Code,
			PollToken: created.PollToken,
			WaitMs:    pollWaitMs,
		}, &wr, 25*time.Second)
		if wErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("poll link session: %w", wErr)
		}
		if wStatus != http.StatusOK {
			if wr.Error != "" {
				return nil, fmt.Errorf("link session invalid (HTTP %d): %s", wStatus, SanitizeTerminalText(wr.Error))
			}
			return nil, fmt.Errorf("link session invalid (HTTP %d)", wStatus)
		}

		switch wr.Status {
		case "pending":
			continue
		case "approved":
			if !agentIDRe.MatchString(wr.AgentID) {
				return nil, fmt.Errorf("IdP returned invalid agentId %q", SanitizeTerminalText(wr.AgentID))
			}
			if strings.TrimSpace(wr.Token) == "" {
				return nil, errors.New("IdP returned an empty agent token")
			}
			return &LinkResult{
				AgentID:          wr.AgentID,
				Token:            strings.TrimSpace(wr.Token),
				Name:             SanitizeTerminalText(wr.Name),
				Hostname:         SanitizeTerminalText(wr.Hostname),
				AllowedUsers:     wr.AllowedUsers,
				OwnerEmail:       SanitizeTerminalText(wr.OwnerEmail),
				AllowedGroupID:   SanitizeTerminalText(wr.AllowedGroupID),
				AllowedGroupName: SanitizeTerminalText(wr.AllowedGroupName),
			}, nil
		case "denied":
			return nil, errors.New("SSH agent link request was denied")
		case "expired":
			return nil, errors.New("SSH agent link code expired")
		default:
			return nil, fmt.Errorf("unexpected link status %q", wr.Status)
		}
	}
}

// WriteEnvFile atomically writes SSH_AGENT_ID, SSH_AGENT_IDP_URL, SSH_AGENT_TOKEN,
// and optional SSH_AGENT_ALLOWED_USERS to path with mode 0600 inside a mode-0700 parent directory.
func WriteEnvFile(path, agentID, idpURL, token string, allowedUsers ...string) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return errors.New("env file path is required")
	}
	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create env dir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)

	tmp, err := os.CreateTemp(dir, ".agent.env.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp env file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp env file: %w", err)
	}

	var b strings.Builder
	if strings.TrimSpace(agentID) != "" {
		b.WriteString("SSH_AGENT_ID=")
		b.WriteString(strings.TrimSpace(agentID))
		b.WriteByte('\n')
	}
	b.WriteString("SSH_AGENT_IDP_URL=")
	b.WriteString(strings.TrimRight(strings.TrimSpace(idpURL), "/"))
	b.WriteByte('\n')
	b.WriteString("SSH_AGENT_TOKEN=")
	b.WriteString(strings.TrimSpace(token))
	b.WriteByte('\n')

	if len(allowedUsers) > 0 {
		seen := make(map[string]struct{}, len(allowedUsers))
		filtered := make([]string, 0, len(allowedUsers))
		for _, raw := range allowedUsers {
			u := strings.TrimSpace(raw)
			if u == "" || !usernameRe.MatchString(u) {
				continue
			}
			if _, ok := seen[u]; ok {
				continue
			}
			seen[u] = struct{}{}
			filtered = append(filtered, u)
		}
		if len(filtered) > 0 {
			b.WriteString("SSH_AGENT_ALLOWED_USERS=")
			b.WriteString(strings.Join(filtered, ","))
			b.WriteByte('\n')
		}
	}

	if _, err := tmp.WriteString(b.String()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp env file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp env file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp env file: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("chmod temp env file: %w", err)
	}
	if err := os.Rename(tmpName, cleanPath); err != nil {
		return fmt.Errorf("rename temp env file: %w", err)
	}
	cleanup = false
	return nil
}

// ParseTokenFile extracts SSH_AGENT_TOKEN from a KEY=VALUE env file, or falls
// back to returning the trimmed raw contents for plain token files.
func ParseTokenFile(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "SSH_AGENT_TOKEN=") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "SSH_AGENT_TOKEN="))
		}
	}
	return strings.TrimSpace(raw)
}
