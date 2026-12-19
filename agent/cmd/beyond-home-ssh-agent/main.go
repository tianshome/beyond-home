package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"beyond-home-ssh-agent/internal/gateway"
)

var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "Print version and exit")
	listenAddr := flag.String("listen", gateway.DefaultListenAddr, "TCP address to listen on")
	upstreamAddr := flag.String("upstream", gateway.DefaultUpstreamAddr, "Local OpenSSH sshd address")
	idpURL := flag.String("idp-url", gateway.DefaultIdpBaseURL, "Base URL of auth.example.org IdP")
	routerName := flag.String("router-name", "", "Router identifier displayed on approval page (defaults to hostname)")
	tokenFile := flag.String("token-file", "", "Path to file containing SSH_AGENT_TOKEN (fallback if env unset)")
	allowedUsers := flag.String("allowed-users", gateway.DefaultAllowedUsers, "Comma-separated list of permitted login accounts")
	hostKeys := flag.String("host-keys", gateway.DefaultHostKeyPaths, "Comma-separated list of SSH host private key paths")
	maxConcurrentAuth := flag.Int("max-concurrent-auth", gateway.DefaultMaxConcurrentAuth, "Max simultaneous pending authentications")
	perPrefixPerMin := flag.Int("rate-limit-per-min", gateway.DefaultPerPrefixPerMin, "Max auth attempts per minute per IP/prefix")
	maxPendingPrefix := flag.Int("max-pending-per-prefix", gateway.DefaultMaxPendingPrefix, "Max simultaneous pending approvals per IP/prefix")
	flag.Parse()

	if *showVersion {
		fmt.Printf("beyond-home-ssh-agent %s\n", version)
		return
	}

	logger := log.New(os.Stdout, "beyond-home-ssh-agent: ", log.LstdFlags)

	token := strings.TrimSpace(os.Getenv("SSH_AGENT_TOKEN"))
	if token == "" && *tokenFile != "" {
		raw, err := os.ReadFile(*tokenFile)
		if err != nil {
			logger.Fatalf("failed to read token file: %v", err)
		}
		token = strings.TrimSpace(string(raw))
	}
	if token == "" {
		logger.Fatal("SSH_AGENT_TOKEN env var or -token-file is required")
	}

	gw, err := gateway.New(gateway.Config{
		ListenAddr:        *listenAddr,
		UpstreamAddr:      *upstreamAddr,
		IdpBaseURL:        *idpURL,
		RouterName:        strings.TrimSpace(*routerName),
		AgentToken:        token,
		AllowedUsers:      strings.Split(*allowedUsers, ","),
		HostKeyPaths:      strings.Split(*hostKeys, ","),
		MaxConcurrentAuth: *maxConcurrentAuth,
		PerPrefixPerMin:   *perPrefixPerMin,
		MaxPendingPrefix:  *maxPendingPrefix,
		Logger:            logger,
	})
	if err != nil {
		logger.Fatalf("failed to initialize gateway: %v", err)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		logger.Fatalf("failed to listen on %s: %v", *listenAddr, err)
	}
	logger.Printf("listening on %s (upstream=%s idp=%s)", *listenAddr, *upstreamAddr, *idpURL)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- gw.Serve(ctx, ln)
	}()

	select {
	case err := <-serveDone:
		if err != nil {
			logger.Fatalf("server error: %v", err)
		}
	case <-ctx.Done():
		logger.Printf("shutdown signal received; draining connections (15s max)")
		select {
		case err := <-serveDone:
			if err != nil {
				logger.Printf("server exited with error: %v", err)
			}
		case <-time.After(15 * time.Second):
			logger.Printf("drain timeout reached; exiting")
		}
	}
}
