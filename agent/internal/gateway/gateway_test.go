package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func writeTempEd25519Key(t *testing.T, dir, name string) (string, ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return path, priv, signer
}

type ptyObservation struct {
	gotPtyReq    bool
	gotWinChange bool
	winCols      uint32
	winRows      uint32
	gotShell     bool
}

func startMockSSHD(t *testing.T, hostSigner ssh.Signer, caPub ssh.PublicKey) (string, <-chan ptyObservation) {
	t.Helper()
	return startMockSSHDWithPrincipalFn(t, hostSigner, caPub, func(user string) string { return user })
}

func startMockSSHDWithPrincipalFn(
	t *testing.T,
	hostSigner ssh.Signer,
	caPub ssh.PublicKey,
	principalFn func(user string) string,
) (string, <-chan ptyObservation) {
	t.Helper()
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), caPub.Marshal())
		},
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			cert, ok := key.(*ssh.Certificate)
			if !ok {
				return nil, fmt.Errorf("expected certificate")
			}
			expectedPrincipal := conn.User()
			if principalFn != nil {
				expectedPrincipal = principalFn(conn.User())
			}
			if err := checker.CheckCert(expectedPrincipal, cert); err != nil {
				return nil, err
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock sshd listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	ptyObsCh := make(chan ptyObservation, 10)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						var obs ptyObservation
						for req := range chReqs {
							switch req.Type {
							case "pty-req":
								obs.gotPtyReq = true
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "window-change":
								var wc struct {
									Cols     uint32
									Rows     uint32
									WidthPx  uint32
									HeightPx uint32
								}
								if err := ssh.Unmarshal(req.Payload, &wc); err == nil {
									obs.gotWinChange = true
									obs.winCols = wc.Cols
									obs.winRows = wc.Rows
								}
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "shell":
								obs.gotShell = true
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								ptyObsCh <- obs
								_, _ = io.WriteString(ch, "SHELL_READY\r\n")
								buf := make([]byte, 1024)
								for {
									n, err := ch.Read(buf)
									if n > 0 {
										msg := string(buf[:n])
										_, _ = io.WriteString(ch, "ECHO:"+msg)
										if strings.Contains(msg, "exit") {
											_ = ch.CloseWrite()
											_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
											return
										}
									}
									if err != nil {
										_ = ch.CloseWrite()
										_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
										return
									}
								}
							case "exec":
								var payload struct{ Cmd string }
								if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
									if req.WantReply {
										_ = req.Reply(false, nil)
									}
									continue
								}
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								switch payload.Cmd {
								case "out-err-exit-test":
									_, _ = io.WriteString(ch, "hello-stdout\n")
									_, _ = io.WriteString(ch.Stderr(), "hello-stderr\n")
									_ = ch.CloseWrite()
									_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{23}))
									return
								case "echo-stdin":
									data, _ := io.ReadAll(ch)
									_, _ = ch.Write(data)
									_ = ch.CloseWrite()
									_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
									return
								default:
									_, _ = io.WriteString(ch, "ok:"+payload.Cmd+"\n")
									_ = ch.CloseWrite()
									_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
									return
								}
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}()
				}
				_ = sConn.Wait()
			}(c)
		}
	}()
	return ln.Addr().String(), ptyObsCh
}

type mockIdP struct {
	srv            *httptest.Server
	seenURLs       chan string
	createCount    atomic.Int64
	holdWait       bool
	waitHoldDur    time.Duration
	approveCh      chan struct{}
	waitStartedCh  chan struct{}
	waitCanceledCh chan struct{}
	rejectUser     string
	rejectStatus   int
	rejectError    string
}

func startMockIdP(t *testing.T, caSigner ssh.Signer, token string, opts ...func(*mockIdP)) *mockIdP {
	t.Helper()
	type pending struct {
		pubKey string
		user   string
		router string
		poll   string
	}
	var mu sync.Mutex
	sessions := map[string]pending{}

	m := &mockIdP{
		seenURLs:       make(chan string, 10),
		waitHoldDur:    100 * time.Millisecond,
		waitStartedCh:  make(chan struct{}, 10),
		waitCanceledCh: make(chan struct{}, 10),
	}
	for _, opt := range opts {
		opt(m)
	}

	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/ssh/agent/session":
			m.createCount.Add(1)
			var req sessionCreateReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
				return
			}
			if m.rejectUser != "" && req.TargetUser == m.rejectUser {
				status := m.rejectStatus
				if status == 0 {
					status = http.StatusForbidden
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(sessionCreateResp{Error: m.rejectError})
				return
			}
			code := fmt.Sprintf("TST%d-ABCD", time.Now().UnixNano()%10)
			poll := fmt.Sprintf("poll-%d", time.Now().UnixNano())
			mu.Lock()
			sessions[code] = pending{pubKey: req.PublicKey, user: req.TargetUser, router: req.RouterName, poll: poll}
			mu.Unlock()
			url := "https://auth.example.org/ssh/" + code
			m.seenURLs <- url
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(sessionCreateResp{
				Code:      code,
				URL:       url,
				PollToken: poll,
				ExpiresIn: 300,
			})
		case "/api/ssh/agent/wait":
			var req sessionWaitReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
				return
			}
			mu.Lock()
			s, ok := sessions[req.Code]
			delete(sessions, req.Code)
			mu.Unlock()
			if !ok || s.poll != req.PollToken {
				http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
				return
			}
			select {
			case m.waitStartedCh <- struct{}{}:
			default:
			}
			if m.approveCh != nil {
				select {
				case <-m.approveCh:
				case <-r.Context().Done():
					m.waitCanceledCh <- struct{}{}
					return
				}
			} else {
				select {
				case <-time.After(m.waitHoldDur):
				case <-r.Context().Done():
					m.waitCanceledCh <- struct{}{}
					return
				}
			}
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.pubKey))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			now := time.Now()
			cert := &ssh.Certificate{
				Key:             pub,
				Serial:          77,
				CertType:        ssh.UserCert,
				KeyId:           "email=admin@j7n.moe,host=" + s.router,
				ValidPrincipals: []string{s.user},
				ValidAfter:      uint64(now.Add(-60 * time.Second).Unix()),
				ValidBefore:     uint64(now.Add(120 * time.Second).Unix()),
				Permissions: ssh.Permissions{
					Extensions: map[string]string{
						"permit-pty":     "",
						"permit-user-rc": "",
					},
				},
			}
			if err := cert.SignCert(rand.Reader, caSigner); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(sessionWaitResp{
				Status:      "approved",
				Certificate: string(ssh.MarshalAuthorizedKey(cert)),
				Serial:      77,
				Email:       "admin@j7n.moe",
				Principals:  []string{s.user},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func startTestGateway(t *testing.T, opts ...func(*mockIdP)) (string, *mockIdP, <-chan ptyObservation) {
	t.Helper()
	tmpDir := t.TempDir()
	hostKeyPath, _, hostSigner := writeTempEd25519Key(t, tmpDir, "ssh_host_ed25519_key")
	_, _, caSigner := writeTempEd25519Key(t, tmpDir, "ca_ed25519")

	upstreamAddr, ptyObsCh := startMockSSHD(t, hostSigner, caSigner.PublicKey())
	const testToken = "test-agent-bearer-token-1234567890"
	idp := startMockIdP(t, caSigner, testToken, opts...)

	gw, err := New(Config{
		ListenAddr:      "127.0.0.1:0",
		UpstreamAddr:    upstreamAddr,
		IdpBaseURL:      idp.srv.URL,
		RouterName:      "test-router",
		AgentToken:      testToken,
		AllowedUsers:    []string{"root", "ubuntu"},
		HostKeyPaths:    []string{hostKeyPath},
		PerPrefixPerMin: 20,
		PollWaitMs:      2000,
		Logger:          log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("gateway listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	go func() { _ = gw.Serve(ctx, ln) }()
	return ln.Addr().String(), idp, ptyObsCh
}

func startDummySSHAgent(t *testing.T, dir string, count int) string {
	t.Helper()
	sockPath := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("agent unix listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	keyring := agent.NewKeyring()
	for i := 0; i < count; i++ {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("gen dummy key: %v", err)
		}
		if err := keyring.Add(agent.AddedKey{PrivateKey: priv, Comment: fmt.Sprintf("dummy-%d", i)}); err != nil {
			t.Fatalf("add dummy key: %v", err)
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_ = agent.ServeAgent(keyring, nc)
			}(c)
		}
	}()
	return sockPath
}

func TestGatewayRealOpenSSH(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh binary not found")
	}

	tmpDir := t.TempDir()
	addr, idp, _ := startTestGateway(t)
	_, port, _ := net.SplitHostPort(addr)

	t.Run("stdout_stderr_exit_and_url_prompt", func(t *testing.T) {
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-p", port,
			"root@127.0.0.1",
			"out-err-exit-test",
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		cmd.Stdin = strings.NewReader("")

		err := cmd.Run()
		if err == nil {
			t.Fatalf("expected exit code 23, got nil (stdout=%q stderr=%q)", stdout.String(), stderr.String())
		}
		exitErr, ok := err.(*exec.ExitError)
		if !ok || exitErr.ExitCode() != 23 {
			t.Fatalf("expected exit code 23, got %v (stdout=%q stderr=%q)", err, stdout.String(), stderr.String())
		}
		if stdout.String() != "hello-stdout\n" {
			t.Fatalf("unexpected stdout: %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "hello-stderr\n") {
			t.Fatalf("missing remote stderr in %q", stderr.String())
		}
		wantURL := <-idp.seenURLs
		if !strings.Contains(stderr.String(), wantURL) {
			t.Fatalf("expected URL %q in stderr %q", wantURL, stderr.String())
		}
		if !strings.ContainsAny(stderr.String(), "▀▄█") {
			t.Fatalf("expected UTF-8 QR half-blocks in stderr %q", stderr.String())
		}
		if !strings.Contains(stderr.String(), "\x1b[30;107m") {
			t.Fatalf("expected ANSI contrast sequence in stderr %q", stderr.String())
		}
	})

	t.Run("binary_256kb_stdin_stdout_roundtrip", func(t *testing.T) {
		input := make([]byte, 256*1024)
		if _, err := rand.Read(input); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		wantHash := sha256.Sum256(input)

		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "LogLevel=ERROR",
			"-p", port,
			"root@127.0.0.1",
			"echo-stdin",
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdin = bytes.NewReader(input)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		if err := cmd.Run(); err != nil {
			t.Fatalf("echo-stdin failed: %v (stderr=%q)", err, stderr.String())
		}
		gotHash := sha256.Sum256(stdout.Bytes())
		if gotHash != wantHash {
			t.Fatalf("binary round-trip SHA-256 mismatch (got %d bytes, want %d)", stdout.Len(), len(input))
		}
	})

	t.Run("agent_with_8_dummy_keys_succeeds", func(t *testing.T) {
		agentSock := startDummySSHAgent(t, tmpDir, 8)
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "LogLevel=ERROR",
			"-p", port,
			"ubuntu@127.0.0.1",
			"agent-ok",
		)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentSock)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		cmd.Stdin = strings.NewReader("")

		if err := cmd.Run(); err != nil {
			t.Fatalf("ssh with 8 dummy keys failed: %v (stderr=%q)", err, stderr.String())
		}
		if stdout.String() != "ok:agent-ok\n" {
			t.Fatalf("unexpected stdout: %q", stdout.String())
		}
	})
}

func TestGatewayTermiusPTYFlow(t *testing.T) {
	approveCh := make(chan struct{})
	addr, idp, ptyObsCh := startTestGateway(t, func(m *mockIdP) {
		m.approveCh = approveCh
	})

	clientCfg := &ssh.ClientConfig{
		User: "root",
		Auth: []ssh.AuthMethod{
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				return make([]string, len(questions)), nil
			}),
			ssh.Password("unused-saved-password"),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}

	dialStart := time.Now()
	client, err := ssh.Dial("tcp", addr, clientCfg)
	dialElapsed := time.Since(dialStart)
	if err != nil {
		t.Fatalf("ssh.Dial failed: %v", err)
	}
	defer client.Close()
	if dialElapsed > 200*time.Millisecond {
		t.Fatalf("ssh.Dial took %v, expected <200ms (must not block on approval)", dialElapsed)
	}

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell must succeed immediately for PTY clients: %v", err)
	}

	// Read pre-auth ANSI QR + URL before closing approveCh.
	var outBuf bytes.Buffer
	outCh := make(chan string, 32)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		for {
			n, rerr := stdout.Read(buf)
			if n > 0 {
				outCh <- string(buf[:n])
			}
			if rerr != nil {
				close(outCh)
				return
			}
		}
	}()

	wantURL := <-idp.seenURLs
	deadline := time.After(2 * time.Second)
	for !strings.Contains(outBuf.String(), "Waiting for browser approval") {
		select {
		case chunk, ok := <-outCh:
			if !ok {
				t.Fatalf("stdout closed before prompt finished: %q", outBuf.String())
			}
			outBuf.WriteString(chunk)
		case <-deadline:
			t.Fatalf("timed out waiting for pre-auth PTY prompt, got: %q", outBuf.String())
		}
	}
	prompt := outBuf.String()
	if !strings.Contains(prompt, "\r\n") {
		t.Fatalf("expected CRLF line endings in PTY prompt: %q", prompt)
	}
	if !strings.Contains(prompt, wantURL) {
		t.Fatalf("expected URL %q in PTY prompt: %q", wantURL, prompt)
	}
	if !strings.ContainsAny(prompt, "▀▄█") || !strings.Contains(prompt, "\x1b[30;107m") {
		t.Fatalf("expected ANSI QR block in PTY prompt: %q", prompt)
	}

	// Trigger resize during pending wait, then approve.
	if err := sess.WindowChange(50, 120); err != nil {
		t.Fatalf("WindowChange: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	close(approveCh)

	deadline = time.After(3 * time.Second)
	for !strings.Contains(outBuf.String(), "SHELL_READY") {
		select {
		case chunk, ok := <-outCh:
			if !ok {
				t.Fatalf("stdout closed before SHELL_READY: %q", outBuf.String())
			}
			outBuf.WriteString(chunk)
		case <-deadline:
			t.Fatalf("timed out waiting for SHELL_READY, got: %q", outBuf.String())
		}
	}

	obs := <-ptyObsCh
	if !obs.gotPtyReq || !obs.gotShell {
		t.Fatalf("upstream missing pty/shell: %+v", obs)
	}
	if !obs.gotWinChange || obs.winRows != 50 || obs.winCols != 120 {
		t.Fatalf("upstream did not receive buffered window-change(50,120): %+v", obs)
	}

	// Verify bidirectional stdin/stdout after handoff.
	if _, err := io.WriteString(stdin, "ping-exit\n"); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	deadline = time.After(3 * time.Second)
	for !strings.Contains(outBuf.String(), "ECHO:ping-exit") {
		select {
		case chunk, ok := <-outCh:
			if !ok {
				t.Fatalf("stdout closed before echo: %q", outBuf.String())
			}
			outBuf.WriteString(chunk)
		case <-deadline:
			t.Fatalf("timed out waiting for echo, got: %q", outBuf.String())
		}
	}
	if err := sess.Wait(); err != nil {
		t.Fatalf("sess.Wait failed: %v", err)
	}
	<-readDone
}

func TestGatewayPTYCtrlCCancelsWait(t *testing.T) {
	approveCh := make(chan struct{})
	defer close(approveCh)
	addr, idp, _ := startTestGateway(t, func(m *mockIdP) {
		m.approveCh = approveCh
	})

	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("unused")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial failed: %v", err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer sess.Close()
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}

	<-idp.seenURLs
	// Read prompt until waiting line arrives.
	var buf bytes.Buffer
	tmp := make([]byte, 4096)
	for !strings.Contains(buf.String(), "Ctrl+C to cancel") {
		n, rerr := stdout.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if rerr != nil {
			t.Fatalf("stdout closed before waiting line: %q", buf.String())
		}
	}

	select {
	case <-idp.waitStartedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for /wait request to start")
	}

	if _, err := stdin.Write([]byte{0x03}); err != nil {
		t.Fatalf("write Ctrl+C: %v", err)
	}

	select {
	case <-idp.waitCanceledCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected /wait request to be canceled promptly after Ctrl+C")
	}

	err = sess.Wait()
	exitErr, ok := err.(*ssh.ExitError)
	if !ok || exitErr.ExitStatus() != 130 {
		t.Fatalf("expected exit status 130 after Ctrl+C, got %v", err)
	}
}

func TestGatewayRejectsDisallowedUserAtHandshake(t *testing.T) {
	addr, idp, _ := startTestGateway(t)
	idpURL, err := url.Parse(idp.srv.URL)
	if err != nil {
		t.Fatalf("parse idp URL: %v", err)
	}

	var banner string
	_, err = ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "postgres",
		Auth:            []ssh.AuthMethod{ssh.Password("secret")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		BannerCallback: func(msg string) error {
			banner = msg
			return nil
		},
		Timeout: 3 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected disallowed user postgres to be rejected at handshake")
	}
	if !strings.Contains(banner, idpURL.Host) {
		t.Fatalf("expected rejection banner to contain IdP host %q, got %q", idpURL.Host, banner)
	}
	if strings.Contains(banner, "auth.example.org") {
		t.Fatalf("rejection banner must not hardcode auth.example.org, got %q", banner)
	}
	if got := idp.createCount.Load(); got != 0 {
		t.Fatalf("expected 0 /api/ssh/agent/session calls for disallowed user, got %d", got)
	}
}

func TestGatewayWildcardAllowedUsersAndIdpForbiddenMessage(t *testing.T) {
	tmpDir := t.TempDir()
	hostKeyPath, _, hostSigner := writeTempEd25519Key(t, tmpDir, "ssh_host_ed25519_key")
	_, _, caSigner := writeTempEd25519Key(t, tmpDir, "ca_ed25519")

	upstreamAddr, _ := startMockSSHD(t, hostSigner, caSigner.PublicKey())
	const testToken = "test-wildcard-bearer-token-1234567890"
	const forbiddenMsg = `Account "postgres" is not allowed on this linked SSH agent.`
	idp := startMockIdP(t, caSigner, testToken, func(m *mockIdP) {
		m.rejectUser = "postgres"
		m.rejectStatus = http.StatusForbidden
		m.rejectError = forbiddenMsg
	})
	idpURL, err := url.Parse(idp.srv.URL)
	if err != nil {
		t.Fatalf("parse idp URL: %v", err)
	}

	gw, err := New(Config{
		ListenAddr:      "127.0.0.1:0",
		UpstreamAddr:    upstreamAddr,
		IdpBaseURL:      idp.srv.URL,
		RouterName:      "test-router",
		AgentToken:      testToken,
		AllowedUsers:    []string{"*"},
		HostKeyPaths:    []string{hostKeyPath},
		PerPrefixPerMin: 20,
		PollWaitMs:      2000,
		Logger:          log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	go func() {
		_ = gw.Serve(ctx, ln)
	}()
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)

	t.Run("alternative_user_allowed", func(t *testing.T) {
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "LogLevel=ERROR",
			"-p", port,
			"jacob@127.0.0.1",
			"alt-user-ok",
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		cmd.Stdin = strings.NewReader("")

		if err := cmd.Run(); err != nil {
			t.Fatalf("expected jacob login to succeed, got %v (stderr=%q)", err, stderr.String())
		}
		if stdout.String() != "ok:alt-user-ok\n" {
			t.Fatalf("unexpected stdout: %q", stdout.String())
		}
		<-idp.seenURLs
	})

	t.Run("invalid_username_rejected_at_handshake", func(t *testing.T) {
		before := idp.createCount.Load()
		var banner string
		_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User:            "bad user!",
			Auth:            []ssh.AuthMethod{ssh.Password("secret")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			BannerCallback: func(msg string) error {
				banner = msg
				return nil
			},
			Timeout: 3 * time.Second,
		})
		if err == nil {
			t.Fatalf("expected invalid username to be rejected at handshake")
		}
		if !strings.Contains(banner, idpURL.Host) || strings.Contains(banner, "auth.example.org") {
			t.Fatalf("unexpected banner %q (want host %q without auth.example.org)", banner, idpURL.Host)
		}
		if got := idp.createCount.Load(); got != before {
			t.Fatalf("expected 0 extra /api/ssh/agent/session calls, got %d", got-before)
		}
	})

	t.Run("idp_403_surfaces_error", func(t *testing.T) {
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "LogLevel=ERROR",
			"-p", port,
			"postgres@127.0.0.1",
			"should-fail",
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		cmd.Stdin = strings.NewReader("")

		err := cmd.Run()
		exitErr, ok := err.(*exec.ExitError)
		if !ok || exitErr.ExitCode() != 1 {
			t.Fatalf("expected exit code 1, got %v (stderr=%q)", err, stderr.String())
		}
		want := fmt.Sprintf("SSH login rejected by %s: %s", idpURL.Host, forbiddenMsg)
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("expected stderr to contain %q, got %q", want, stderr.String())
		}
		if strings.Contains(stderr.String(), "auth.example.org") {
			t.Fatalf("stderr must not hardcode auth.example.org: %q", stderr.String())
		}
	})
}

type flakyListener struct {
	net.Listener
	errsRemaining atomic.Int32
	acceptCalls   atomic.Int32
}

func (f *flakyListener) Accept() (net.Conn, error) {
	f.acceptCalls.Add(1)
	if f.errsRemaining.Add(-1) >= 0 {
		return nil, errors.New("too many open files")
	}
	return f.Listener.Accept()
}

func TestGatewayAcceptBackoffAndMaxConnections(t *testing.T) {
	tmpDir := t.TempDir()
	hostKeyPath, _, _ := writeTempEd25519Key(t, tmpDir, "ssh_host_ed25519_key")
	gw, err := New(Config{
		ListenAddr:     "127.0.0.1:0",
		UpstreamAddr:   "127.0.0.1:22",
		IdpBaseURL:     "https://auth.example.org",
		RouterName:     "test-router",
		AgentToken:     "tok",
		HostKeyPaths:   []string{hostKeyPath},
		MaxConnections: 1,
		Logger:         log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	fl := &flakyListener{Listener: baseLn}
	fl.errsRemaining.Store(3)

	ctx, cancel := context.WithCancel(context.Background())
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- gw.Serve(ctx, fl)
	}()

	// Hold the single allowed connection slot open; second connection must be closed immediately.
	c1, err := net.DialTimeout("tcp", baseLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial c1 failed after transient Accept errors: %v", err)
	}
	defer c1.Close()

	c2, err := net.DialTimeout("tcp", baseLn.Addr().String(), 2*time.Second)
	if err == nil {
		_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 32)
		n, rErr := c2.Read(buf)
		_ = c2.Close()
		if n > 0 || rErr == nil {
			t.Fatalf("expected second connection above MaxConnections=1 to be closed, got %d bytes err=%v", n, rErr)
		}
	}

	_ = c1.Close()
	cancel()
	select {
	case sErr := <-serveErrCh:
		if sErr != nil {
			t.Fatalf("Serve returned unexpected error: %v", sErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Serve did not exit after cancel")
	}
}

func TestGatewayDualModeCertExchangeAndCaptiveFallback(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh binary not found")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen binary not found")
	}

	tmpDir := t.TempDir()
	hostKeyPath, _, hostSigner := writeTempEd25519Key(t, tmpDir, "ssh_host_ed25519_key")
	_, _, caSigner := writeTempEd25519Key(t, tmpDir, "ca_ed25519")
	caPubPath := filepath.Join(tmpDir, "ca.pub")
	if err := os.WriteFile(caPubPath, ssh.MarshalAuthorizedKey(caSigner.PublicKey()), 0o644); err != nil {
		t.Fatalf("write ca.pub: %v", err)
	}
	principalsDir := filepath.Join(tmpDir, "auth_principals")
	if err := os.MkdirAll(principalsDir, 0o755); err != nil {
		t.Fatalf("mkdir principals: %v", err)
	}
	if err := os.WriteFile(filepath.Join(principalsDir, "root"), []byte("j7n-ssh-root\nj7n-ssh-ansible-routers\n"), 0o644); err != nil {
		t.Fatalf("write root principals: %v", err)
	}

	upstreamAddr, _ := startMockSSHD(t, hostSigner, caSigner.PublicKey())
	const testToken = "test-dual-mode-agent-token-1234567890"
	var exchangeCount atomic.Int64
	var rejectExchange atomic.Bool
	var captiveCount atomic.Int64

	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/ssh/agent/cert-exchange":
			exchangeCount.Add(1)
			if rejectExchange.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(certExchangeResp{Error: "Certificate has been revoked."})
				return
			}
			var req certExchangeReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
				return
			}
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
			if err != nil {
				http.Error(w, `{"error":"bad pubkey"}`, http.StatusBadRequest)
				return
			}
			now := time.Now()
			upCert := &ssh.Certificate{
				Key:             pub,
				Serial:          202,
				CertType:        ssh.UserCert,
				KeyId:           "via=agent-cert-exchange,host=" + req.RouterName,
				ValidPrincipals: []string{req.TargetUser},
				ValidAfter:      uint64(now.Add(-60 * time.Second).Unix()),
				ValidBefore:     uint64(now.Add(120 * time.Second).Unix()),
				Permissions: ssh.Permissions{
					CriticalOptions: map[string]string{"source-address": "127.0.0.1/32,::1/128"},
				},
			}
			if err := upCert.SignCert(rand.Reader, caSigner); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(certExchangeResp{
				Certificate:  string(ssh.MarshalAuthorizedKey(upCert)),
				Serial:       202,
				ParentSerial: 101,
				KeyID:        upCert.KeyId,
				Principals:   upCert.ValidPrincipals,
			})
		case "/api/ssh/agent/session":
			captiveCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(sessionCreateResp{
				Code:      "FALL-BACK",
				URL:       "https://auth.example.org/ssh/FALL-BACK",
				PollToken: "poll-fallback",
				ExpiresIn: 120,
			})
		case "/api/ssh/agent/wait":
			var req sessionWaitReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(sessionWaitResp{Status: "denied"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idpSrv.Close)

	gw, err := New(Config{
		ListenAddr:      "127.0.0.1:0",
		UpstreamAddr:    upstreamAddr,
		IdpBaseURL:      idpSrv.URL,
		RouterName:      "router-dual",
		AgentToken:      testToken,
		AllowedUsers:    []string{"root", "ubuntu"},
		HostKeyPaths:    []string{hostKeyPath},
		CAPubKeyPath:    caPubPath,
		PrincipalsDir:   principalsDir,
		PerPrefixPerMin: 20,
		PollWaitMs:      2000,
		Logger:          log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	go func() { _ = gw.Serve(ctx, ln) }()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// Create client Ed25519 key + CA-signed cert via ssh-keygen-compatible format.
	clientKeyPath := filepath.Join(tmpDir, "client_ed25519")
	if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", clientKeyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen client: %v (%s)", err, out)
	}
	rawClientPub, err := os.ReadFile(clientKeyPath + ".pub")
	if err != nil {
		t.Fatalf("read client pub: %v", err)
	}
	clientPub, _, _, _, err := ssh.ParseAuthorizedKey(rawClientPub)
	if err != nil {
		t.Fatalf("parse client pub: %v", err)
	}
	now := time.Now()
	clientCert := &ssh.Certificate{
		Key:             clientPub,
		Serial:          101,
		CertType:        ssh.UserCert,
		KeyId:           "svc=test-ansible",
		ValidPrincipals: []string{"j7n-ssh-ansible-routers"},
		ValidAfter:      uint64(now.Add(-60 * time.Second).Unix()),
		ValidBefore:     uint64(now.Add(600 * time.Second).Unix()),
	}
	if err := clientCert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("sign client cert: %v", err)
	}
	clientCertPath := clientKeyPath + "-cert.pub"
	if err := os.WriteFile(clientCertPath, ssh.MarshalAuthorizedKey(clientCert), 0o644); err != nil {
		t.Fatalf("write client cert: %v", err)
	}

	t.Run("valid_cert_authenticates_cleanly_with_controlmaster", func(t *testing.T) {
		sockDir, err := os.MkdirTemp("/tmp", "bh-cm-")
		if err != nil {
			t.Fatalf("mkdtemp sockDir: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		ctrlSock := filepath.Join(sockDir, "cm-%C")
		for i, cmdName := range []string{"first-cmd", "second-cmd"} {
			cmd := exec.Command("ssh",
				"-F", "/dev/null",
				"-o", "StrictHostKeyChecking=no",
				"-o", "UserKnownHostsFile=/dev/null",
				"-o", "IdentitiesOnly=yes",
				"-o", "PreferredAuthentications=publickey",
				"-o", "BatchMode=yes",
				"-o", "ControlMaster=auto",
				"-o", "ControlPersist=30s",
				"-o", "ControlPath="+ctrlSock,
				"-o", "IdentityFile="+clientKeyPath,
				"-o", "CertificateFile="+clientCertPath,
				"-p", port,
				"root@127.0.0.1",
				cmdName,
			)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("cmd %d failed: %v (stderr=%q)", i, err, stderr.String())
			}
			if stdout.String() != "ok:"+cmdName+"\n" {
				t.Fatalf("unexpected stdout: %q", stdout.String())
			}
			if strings.Contains(stderr.String(), "Authenticate this SSH session") || strings.ContainsAny(stderr.String(), "▀▄█") {
				t.Fatalf("cert login must not emit QR/notice on stderr: %q", stderr.String())
			}
		}
		if got := exchangeCount.Load(); got != 1 {
			t.Fatalf("expected ControlMaster to reuse 1 cert-exchange call, got %d", got)
		}
		if got := captiveCount.Load(); got != 0 {
			t.Fatalf("expected 0 captive sessions, got %d", got)
		}
	})

	t.Run("plain_static_key_rejected_in_batch_mode", func(t *testing.T) {
		staticKeyPath := filepath.Join(tmpDir, "static_only_ed25519")
		if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", staticKeyPath).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen static: %v (%s)", err, out)
		}
		beforeEx := exchangeCount.Load()
		beforeCap := captiveCount.Load()
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes",
			"-o", "PreferredAuthentications=publickey",
			"-o", "BatchMode=yes",
			"-o", "IdentityFile="+staticKeyPath,
			"-p", port,
			"root@127.0.0.1",
			"should-fail",
		)
		if err := cmd.Run(); err == nil {
			t.Fatalf("expected plain static key to be rejected")
		}
		if exchangeCount.Load() != beforeEx || captiveCount.Load() != beforeCap {
			t.Fatalf("static key must not call cert-exchange or create captive session")
		}
	})

	t.Run("revoked_cert_rejected_in_batch_mode", func(t *testing.T) {
		rejectExchange.Store(true)
		t.Cleanup(func() { rejectExchange.Store(false) })
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes",
			"-o", "PreferredAuthentications=publickey",
			"-o", "BatchMode=yes",
			"-o", "IdentityFile="+clientKeyPath,
			"-o", "CertificateFile="+clientCertPath,
			"-p", port,
			"root@127.0.0.1",
			"should-fail-revoked",
		)
		if err := cmd.Run(); err == nil {
			t.Fatalf("expected revoked cert to be rejected")
		}
	})

	t.Run("uncertified_client_with_8_dummy_keys_falls_back_to_captive_qr", func(t *testing.T) {
		agentSock := startDummySSHAgent(t, tmpDir, 8)
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-p", port,
			"root@127.0.0.1",
			"interactive-fallback",
		)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentSock)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		cmd.Stdin = strings.NewReader("")
		_ = cmd.Run() // mock IdP returns denied, which still proves QR was emitted
		if !strings.Contains(stderr.String(), "https://auth.example.org/ssh/FALL-BACK") {
			t.Fatalf("expected captive QR URL fallback, got stderr=%q", stderr.String())
		}
	})
}

func TestGatewayLinkedAgentCertExchange(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh binary not found")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen binary not found")
	}

	const agentID = "abcdefgh23456789"
	const linkedToken = "bha_test_linked_token_1234567890"

	tmpDir := t.TempDir()
	hostKeyPath, _, hostSigner := writeTempEd25519Key(t, tmpDir, "ssh_host_ed25519_key")
	_, _, caSigner := writeTempEd25519Key(t, tmpDir, "ca_ed25519")
	caPubPath := filepath.Join(tmpDir, "ca.pub")
	if err := os.WriteFile(caPubPath, ssh.MarshalAuthorizedKey(caSigner.PublicKey()), 0o644); err != nil {
		t.Fatalf("write ca.pub: %v", err)
	}
	principalsDir := filepath.Join(tmpDir, "auth_principals")
	if err := os.MkdirAll(principalsDir, 0o755); err != nil {
		t.Fatalf("mkdir principals: %v", err)
	}
	// Only write the isolated linked-agent principal for root (and intentionally omit jacob).
	if err := os.WriteFile(filepath.Join(principalsDir, "root"), []byte("bh-agent."+agentID+".root\n"), 0o644); err != nil {
		t.Fatalf("write root principals: %v", err)
	}

	upstreamAddr, _ := startMockSSHDWithPrincipalFn(t, hostSigner, caSigner.PublicKey(), func(user string) string {
		return "bh-agent." + agentID + "." + user
	})

	var exchangeCount atomic.Int64
	var rejectExchange atomic.Bool
	var captiveCount atomic.Int64

	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+linkedToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/ssh/agent/cert-exchange":
			exchangeCount.Add(1)
			if rejectExchange.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(certExchangeResp{Error: "Forbidden by linked agent policy."})
				return
			}
			var req certExchangeReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
				return
			}
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
			if err != nil {
				http.Error(w, `{"error":"bad pubkey"}`, http.StatusBadRequest)
				return
			}
			now := time.Now()
			upCert := &ssh.Certificate{
				Key:             pub,
				Serial:          303,
				CertType:        ssh.UserCert,
				KeyId:           "via=agent-cert-exchange,agent=" + agentID + ",host=" + req.RouterName,
				ValidPrincipals: []string{"bh-agent." + agentID + "." + req.TargetUser},
				ValidAfter:      uint64(now.Add(-60 * time.Second).Unix()),
				ValidBefore:     uint64(now.Add(120 * time.Second).Unix()),
				Permissions: ssh.Permissions{
					CriticalOptions: map[string]string{"source-address": "127.0.0.1/32,::1/128"},
				},
			}
			if err := upCert.SignCert(rand.Reader, caSigner); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(certExchangeResp{
				Certificate:  string(ssh.MarshalAuthorizedKey(upCert)),
				Serial:       303,
				ParentSerial: 101,
				KeyID:        upCert.KeyId,
				Principals:   upCert.ValidPrincipals,
			})
		case "/api/ssh/agent/session":
			captiveCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(sessionCreateResp{
				Code:      "LINK-QR01",
				URL:       "https://auth.example.org/ssh/LINK-QR01",
				PollToken: "poll-linked",
				ExpiresIn: 120,
			})
		case "/api/ssh/agent/wait":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(sessionWaitResp{Status: "denied"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(idpSrv.Close)

	gw, err := New(Config{
		ListenAddr:      "127.0.0.1:0",
		UpstreamAddr:    upstreamAddr,
		IdpBaseURL:      idpSrv.URL,
		RouterName:      "linked-host",
		AgentToken:      linkedToken,
		AgentID:         agentID,
		AllowedUsers:    []string{"*"},
		HostKeyPaths:    []string{hostKeyPath},
		CAPubKeyPath:    caPubPath,
		PrincipalsDir:   principalsDir,
		PerPrefixPerMin: 20,
		PollWaitMs:      2000,
		Logger:          log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	go func() { _ = gw.Serve(ctx, ln) }()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	makeClientCert := func(name string, principals []string) (string, string) {
		keyPath := filepath.Join(tmpDir, name+"_ed25519")
		if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", keyPath).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %s: %v (%s)", name, err, out)
		}
		rawPub, err := os.ReadFile(keyPath + ".pub")
		if err != nil {
			t.Fatalf("read %s pub: %v", name, err)
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(rawPub)
		if err != nil {
			t.Fatalf("parse %s pub: %v", name, err)
		}
		now := time.Now()
		cert := &ssh.Certificate{
			Key:             pub,
			Serial:          101,
			CertType:        ssh.UserCert,
			KeyId:           "svc=" + name,
			ValidPrincipals: principals,
			ValidAfter:      uint64(now.Add(-60 * time.Second).Unix()),
			ValidBefore:     uint64(now.Add(600 * time.Second).Unix()),
		}
		if err := cert.SignCert(rand.Reader, caSigner); err != nil {
			t.Fatalf("sign %s cert: %v", name, err)
		}
		certPath := keyPath + "-cert.pub"
		if err := os.WriteFile(certPath, ssh.MarshalAuthorizedKey(cert), 0o644); err != nil {
			t.Fatalf("write %s cert: %v", name, err)
		}
		return keyPath, certPath
	}

	rootKeyPath, rootCertPath := makeClientCert("ansible_root", []string{"j7n-ssh-ansible-routers"})
	jacobKeyPath, jacobCertPath := makeClientCert("admin_jacob", []string{"j7n-ssh-admins"})

	t.Run("root_cert_authenticates_against_isolated_bh_agent_principal", func(t *testing.T) {
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes",
			"-o", "PreferredAuthentications=publickey",
			"-o", "BatchMode=yes",
			"-o", "IdentityFile="+rootKeyPath,
			"-o", "CertificateFile="+rootCertPath,
			"-p", port,
			"root@127.0.0.1",
			"linked-root-cmd",
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("linked root auth failed: %v (stderr=%q)", err, stderr.String())
		}
		if stdout.String() != "ok:linked-root-cmd\n" {
			t.Fatalf("unexpected stdout: %q", stdout.String())
		}
	})

	t.Run("dynamic_user_without_local_principals_file_authenticates", func(t *testing.T) {
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes",
			"-o", "PreferredAuthentications=publickey",
			"-o", "BatchMode=yes",
			"-o", "IdentityFile="+jacobKeyPath,
			"-o", "CertificateFile="+jacobCertPath,
			"-p", port,
			"jacob@127.0.0.1",
			"linked-jacob-cmd",
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("linked jacob auth failed: %v (stderr=%q)", err, stderr.String())
		}
		if stdout.String() != "ok:linked-jacob-cmd\n" {
			t.Fatalf("unexpected stdout: %q", stdout.String())
		}
	})

	t.Run("plain_static_key_rejected_without_calling_idp", func(t *testing.T) {
		staticKeyPath := filepath.Join(tmpDir, "static_linked_ed25519")
		if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", staticKeyPath).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen static: %v (%s)", err, out)
		}
		beforeEx := exchangeCount.Load()
		beforeCap := captiveCount.Load()
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes",
			"-o", "PreferredAuthentications=publickey",
			"-o", "BatchMode=yes",
			"-o", "IdentityFile="+staticKeyPath,
			"-p", port,
			"root@127.0.0.1",
			"should-fail",
		)
		if err := cmd.Run(); err == nil {
			t.Fatalf("expected plain static key to be rejected")
		}
		if exchangeCount.Load() != beforeEx || captiveCount.Load() != beforeCap {
			t.Fatalf("static key must not call cert-exchange or create captive session")
		}
	})

	t.Run("idp_403_rejected_in_batch_mode", func(t *testing.T) {
		rejectExchange.Store(true)
		t.Cleanup(func() { rejectExchange.Store(false) })
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "IdentitiesOnly=yes",
			"-o", "PreferredAuthentications=publickey",
			"-o", "BatchMode=yes",
			"-o", "IdentityFile="+rootKeyPath,
			"-o", "CertificateFile="+rootCertPath,
			"-p", port,
			"root@127.0.0.1",
			"should-fail-403",
		)
		if err := cmd.Run(); err == nil {
			t.Fatalf("expected IdP 403 rejection in batch mode")
		}
	})

	t.Run("uncertified_client_falls_back_to_captive_qr", func(t *testing.T) {
		agentSock := startDummySSHAgent(t, tmpDir, 4)
		cmd := exec.Command("ssh",
			"-F", "/dev/null",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-p", port,
			"root@127.0.0.1",
			"interactive-linked-fallback",
		)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+agentSock)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		cmd.Stdin = strings.NewReader("")
		_ = cmd.Run()
		if !strings.Contains(stderr.String(), "https://auth.example.org/ssh/LINK-QR01") {
			t.Fatalf("expected captive QR URL fallback, got stderr=%q", stderr.String())
		}
	})
}
