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
	"beyond-home-ssh-agent/internal/linking"
)

var version = "dev"

func main() {
	forceLinkSubcmd := false
	forceAuthPrincipalsSubcmd := false
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "link":
			forceLinkSubcmd = true
			os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
		case "authorized-principals":
			forceAuthPrincipalsSubcmd = true
			os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
		}
	}

	showVersion := flag.Bool("version", false, "Print version and exit")
	linkMode := flag.Bool("link", false, "Interactively link this SSH agent with the IdP in a browser")
	authPrincipalsMode := flag.Bool("authorized-principals", false, "Print OpenSSH AuthorizedPrincipalsCommand line for a linked agent and target user")
	agentID := flag.String("agent-id", "", "Linked SSH agent ID (used with -authorized-principals)")
	writeEnvPath := flag.String("write-env", "", "Write linked agent credentials to this env file (mode 0600)")
	listenAddr := flag.String("listen", gateway.DefaultListenAddr, "TCP address to listen on")
	upstreamAddr := flag.String("upstream", gateway.DefaultUpstreamAddr, "Local OpenSSH sshd address")
	idpURL := flag.String("idp-url", gateway.DefaultIdpBaseURL, "Base URL of auth.example.org IdP")
	routerName := flag.String("router-name", "", "Router identifier displayed on approval page (defaults to hostname)")
	tokenFile := flag.String("token-file", "", "Path to file containing SSH_AGENT_TOKEN (fallback if env unset)")
	allowedUsers := flag.String("allowed-users", gateway.DefaultAllowedUsers, "Comma-separated list of permitted login accounts")
	hostKeys := flag.String("host-keys", gateway.DefaultHostKeyPaths, "Comma-separated list of SSH host private key paths")
	caPubKeyFile := flag.String("ca-pubkey-file", "", "Optional OpenSSH User CA public key path to enable certificate authentication")
	principalsDir := flag.String("principals-dir", gateway.DefaultPrincipalsDir, "Directory containing per-user authorized principal files")
	maxConcurrentAuth := flag.Int("max-concurrent-auth", gateway.DefaultMaxConcurrentAuth, "Max simultaneous pending authentications")
	maxConnections := flag.Int("max-connections", gateway.DefaultMaxConnections, "Max simultaneous TCP connections")
	perPrefixPerMin := flag.Int("rate-limit-per-min", gateway.DefaultPerPrefixPerMin, "Max auth attempts per minute per IP/prefix")
	maxPendingPrefix := flag.Int("max-pending-per-prefix", gateway.DefaultMaxPendingPrefix, "Max simultaneous pending approvals per IP/prefix")
	flag.Parse()

	if *showVersion {
		fmt.Printf("beyond-home-ssh-agent %s\n", version)
		return
	}

	if forceAuthPrincipalsSubcmd || *authPrincipalsMode {
		if principal, err := linking.FormatScopedPrincipal(*agentID, flag.Arg(0)); err == nil {
			fmt.Println(principal)
		}
		return
	}

	logger := log.New(os.Stdout, "beyond-home-ssh-agent: ", log.LstdFlags)

	if forceLinkSubcmd || *linkMode {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		ansiColor := os.Getenv("TERM") != "dumb" && os.Getenv("NO_COLOR") == ""
		res, err := linking.RunLink(ctx, linking.LinkConfig{
			IdpBaseURL:   *idpURL,
			RouterName:   strings.TrimSpace(*routerName),
			AllowedUsers: strings.Split(*allowedUsers, ","),
			Output:       os.Stderr,
			AnsiColor:    ansiColor,
		})
		if err != nil {
			logger.Fatalf("agent linking failed: %v", err)
		}
		if envTarget := strings.TrimSpace(*writeEnvPath); envTarget != "" {
			if err := linking.WriteEnvFile(envTarget, res.AgentID, *idpURL, res.Token, res.AllowedUsers...); err != nil {
				logger.Fatalf("failed to write env file: %v", err)
			}
			logger.Printf("wrote linked credentials to %s (mode 0600)", envTarget)
		}
		scope := "owner only"
		if res.AllowedGroupName != "" {
			scope = "group " + res.AllowedGroupName
		}
		logger.Printf("linked agent id=%s name=%q owner=%s access=%s", res.AgentID, res.Name, res.OwnerEmail, scope)
		return
	}

	token := strings.TrimSpace(os.Getenv("SSH_AGENT_TOKEN"))
	if token == "" && *tokenFile != "" {
		raw, err := os.ReadFile(*tokenFile)
		if err != nil {
			logger.Fatalf("failed to read token file: %v", err)
		}
		token = linking.ParseTokenFile(string(raw))
	}
	if token == "" {
		logger.Fatal("SSH_AGENT_TOKEN env var or -token-file is required (or run 'beyond-home-ssh-agent link')")
	}

	effectiveAgentID := strings.TrimSpace(*agentID)
	if effectiveAgentID == "" {
		effectiveAgentID = strings.TrimSpace(os.Getenv("SSH_AGENT_ID"))
	}

	gw, err := gateway.New(gateway.Config{
		ListenAddr:        *listenAddr,
		UpstreamAddr:      *upstreamAddr,
		IdpBaseURL:        *idpURL,
		RouterName:        strings.TrimSpace(*routerName),
		AgentToken:        token,
		AllowedUsers:      strings.Split(*allowedUsers, ","),
		HostKeyPaths:      strings.Split(*hostKeys, ","),
		CAPubKeyPath:      strings.TrimSpace(*caPubKeyFile),
		PrincipalsDir:     strings.TrimSpace(*principalsDir),
		AgentID:           effectiveAgentID,
		MaxConcurrentAuth: *maxConcurrentAuth,
		MaxConnections:    *maxConnections,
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
