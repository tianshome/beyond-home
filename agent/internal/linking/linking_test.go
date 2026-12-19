package linking

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRunLinkAndWriteEnvFile(t *testing.T) {
	var waitCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/ssh/agent/link/start":
			var req linkStartResp
			_ = req
			var body linkStartReq
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode start body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body.RouterName != "demo-box" {
				t.Errorf("unexpected routerName: %q", body.RouterName)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(linkStartResp{
				Code:      "BCDF-GHJK",
				URL:       "https://auth.example.org/ssh/link/BCDF-GHJK",
				PollToken: "poll-secret-123",
				ExpiresIn: 300,
			})
		case "/api/ssh/agent/link/wait":
			var body linkWaitReq
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode wait body: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body.Code != "BCDF-GHJK" || body.PollToken != "poll-secret-123" {
				t.Errorf("unexpected wait payload: %+v", body)
			}
			if waitCalls.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(linkWaitResp{Status: "pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(linkWaitResp{
				Status:           "approved",
				AgentID:          "abcdefgh23456789",
				Token:            "bha_test_token_value",
				Name:             "Demo Box",
				Hostname:         "demo-box",
				AllowedUsers:     []string{"root", "ubuntu"},
				OwnerEmail:       "owner@example.org",
				AllowedGroupID:   "grp-1",
				AllowedGroupName: "ops",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var buf bytes.Buffer
	res, err := RunLink(context.Background(), LinkConfig{
		IdpBaseURL:   srv.URL,
		RouterName:   "demo-box",
		AllowedUsers: []string{"root", "ubuntu"},
		PollWaitMs:   500,
		HTTPClient:   srv.Client(),
		Output:       &buf,
		AnsiColor:    false,
	})
	if err != nil {
		t.Fatalf("RunLink failed: %v", err)
	}
	if res.AgentID != "abcdefgh23456789" || res.Token != "bha_test_token_value" || res.AllowedGroupName != "ops" {
		t.Fatalf("unexpected link result: %+v", res)
	}
	output := buf.String()
	if !strings.Contains(output, "https://auth.example.org/ssh/link/BCDF-GHJK") {
		t.Fatalf("expected URL in output, got:\n%s", output)
	}
	if !strings.ContainsAny(output, "█▀▄") {
		t.Fatalf("expected ANSI QR glyphs in output, got:\n%s", output)
	}

	dir := filepath.Join(t.TempDir(), "etc-agent")
	envPath := filepath.Join(dir, "agent.env")
	if err := WriteEnvFile(envPath, res.AgentID, srv.URL, res.Token, append(res.AllowedUsers, "jacob", "jacob", "bad user!")...); err != nil {
		t.Fatalf("WriteEnvFile failed: %v", err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat env dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("env dir perm = %o, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf("stat env file: %v", err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("env file perm = %o, want 0600", fileInfo.Mode().Perm())
	}
	raw, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read env file: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "SSH_AGENT_ID=abcdefgh23456789\n") ||
		!strings.Contains(text, "SSH_AGENT_IDP_URL="+srv.URL+"\n") ||
		!strings.Contains(text, "SSH_AGENT_TOKEN=bha_test_token_value\n") ||
		!strings.Contains(text, "SSH_AGENT_ALLOWED_USERS=root,ubuntu,jacob\n") {
		t.Fatalf("unexpected env file contents:\n%s", text)
	}
	if got := ParseTokenFile(text); got != "bha_test_token_value" {
		t.Fatalf("ParseTokenFile(env) = %q, want bha_test_token_value", got)
	}
}

func TestRunLinkDeniedAndExpired(t *testing.T) {
	for _, tc := range []struct {
		status string
		want   string
	}{
		{"denied", "denied"},
		{"expired", "expired"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/api/ssh/agent/link/start" {
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(linkStartResp{
						Code:      "BCDF-GHJK",
						URL:       "https://auth.example.org/ssh/link/BCDF-GHJK",
						PollToken: "tok",
						ExpiresIn: 300,
					})
					return
				}
				_ = json.NewEncoder(w).Encode(linkWaitResp{Status: tc.status})
			}))
			defer srv.Close()

			var buf bytes.Buffer
			_, err := RunLink(context.Background(), LinkConfig{
				IdpBaseURL: srv.URL,
				RouterName: "demo",
				HTTPClient: srv.Client(),
				Output:     &buf,
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestParseTokenFile(t *testing.T) {
	if got := ParseTokenFile("  raw-secret-token \n"); got != "raw-secret-token" {
		t.Fatalf("raw token parse failed: %q", got)
	}
	envContent := "# comment\nSSH_AGENT_ID=abcdefgh23456789\nSSH_AGENT_TOKEN=bha_env_tok\n"
	if got := ParseTokenFile(envContent); got != "bha_env_tok" {
		t.Fatalf("env token parse failed: %q", got)
	}
}

func TestFormatScopedPrincipal(t *testing.T) {
	got, err := FormatScopedPrincipal("rv6w2c94pps5xdz3", "jacob")
	if err != nil {
		t.Fatalf("FormatScopedPrincipal unexpected error: %v", err)
	}
	if got != "bh-agent.rv6w2c94pps5xdz3.jacob" {
		t.Fatalf("got %q, want bh-agent.rv6w2c94pps5xdz3.jacob", got)
	}
	for _, tc := range []struct {
		id   string
		user string
	}{
		{"", "jacob"},
		{"bad!", "jacob"},
		{"rv6w2c94pps5xdz3", ""},
		{"rv6w2c94pps5xdz3", "../etc/passwd"},
		{"rv6w2c94pps5xdz3", "bad user"},
	} {
		if _, err := FormatScopedPrincipal(tc.id, tc.user); err == nil {
			t.Fatalf("expected error for id=%q user=%q", tc.id, tc.user)
		}
	}
}

func TestValidateIdpBaseURLAndSanitizeAndRedirects(t *testing.T) {
	for _, okURL := range []string{
		"https://auth.example.org",
		"https://auth.example.org/",
		"http://127.0.0.1:8787",
		"http://localhost:8787",
		"http://[::1]:8787",
	} {
		if _, err := ValidateIdpBaseURL(okURL); err != nil {
			t.Fatalf("ValidateIdpBaseURL(%q) unexpected error: %v", okURL, err)
		}
	}
	for _, badURL := range []string{
		"",
		"http://auth.example.org",
		"https://user:pass@auth.example.org",
		"https://auth.example.org?foo=bar",
		"https://auth.example.org#frag",
		"ftp://auth.example.org",
	} {
		if _, err := ValidateIdpBaseURL(badURL); err == nil {
			t.Fatalf("ValidateIdpBaseURL(%q) expected error, got nil", badURL)
		}
	}

	raw := "https://auth.example.org/\x1b]0;pwned\x07\x1b[31mABC\x1b[0m\r\n\x00\x7f"
	got := SanitizeTerminalText(raw)
	if strings.ContainsAny(got, "\x1b\x07\x00\x7f\r\n") {
		t.Fatalf("SanitizeTerminalText left control chars: %q", got)
	}
	if strings.Contains(got, "pwned") {
		t.Fatalf("SanitizeTerminalText left OSC payload: %q", got)
	}
	if !strings.Contains(got, "https://auth.example.org/ABC") {
		t.Fatalf("SanitizeTerminalText mangled normal text: %q", got)
	}

	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
	}))
	defer redirector.Close()
	hc := NewHardenedHTTPClient(0, 2, 2)
	if _, err := hc.Get(redirector.URL); err == nil {
		t.Fatalf("NewHardenedHTTPClient must refuse HTTP redirects")
	}
}
