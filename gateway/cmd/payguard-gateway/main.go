package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/server"
	pgwebauthn "github.com/payguard/gateway/internal/webauthn"
	"github.com/payguard/gateway/internal/worker"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return fallback
}

func envSeconds(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return fallback
}

func defaultListenAddr() string {
	if v := strings.TrimSpace(os.Getenv("PAYGUARD_LISTEN_ADDR")); v != "" {
		return v
	}
	return envOrDefault("PAYGUARD_GATEWAY_ADDR", "127.0.0.1:8080")
}

func defaultWorkerBin(workspaceRoot string) string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, name := range []string{"payguard.exe", "payguard"} {
			sibling := filepath.Join(dir, name)
			if st, err := os.Stat(sibling); err == nil && !st.IsDir() {
				return sibling
			}
		}
	}
	win := filepath.Join(workspaceRoot, "target", "debug", "payguard.exe")
	if _, err := os.Stat(win); err == nil {
		return win
	}
	return filepath.Join(workspaceRoot, "target", "debug", "payguard")
}

func findWorkspaceRoot() string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if st, err := os.Stat(filepath.Join(dir, "python", "payguard_ap2")); err == nil && st.IsDir() {
			return dir
		}
		if st, err := os.Stat(filepath.Join(dir, "fixtures", "ap2")); err == nil && st.IsDir() {
			return dir
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		dir := cwd
		for {
			if st, err := os.Stat(filepath.Join(dir, "fixtures", "ap2")); err == nil && st.IsDir() {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "."
}

func isLoopbackBind(listenAddr string) (host string, loopback bool, err error) {
	host, _, err = net.SplitHostPort(listenAddr)
	if err != nil {
		return "", false, err
	}
	if host == "" {
		return host, false, nil
	}
	if strings.EqualFold(host, "localhost") {
		return host, true, nil
	}
	ip := net.ParseIP(host)
	return host, ip != nil && ip.IsLoopback(), nil
}

func persistKeyMetadata(ctx context.Context, backend auth.Backend, km *crypto.KeyManager, logger *log.Logger) {
	now := time.Now().UTC()
	rings := []*crypto.KeyRing{
		km.AgentAuthKeys,
		km.ApprovalSignKeys,
		km.PermitSignKeys,
		km.DataEncryptionKey,
	}
	for _, ring := range rings {
		if ring == nil {
			continue
		}
		active := ring.Active()
		alg := "HMAC-SHA256"
		if ring.Purpose() == crypto.PurposeDataEncryption {
			alg = "AES-256-GCM"
		}
		for _, k := range ring.AllKeys() {
			status := "RETIRED"
			var activatedAt *time.Time
			if k.KeyID == active.KeyID && k.KeyVersion == active.KeyVersion {
				status = "ACTIVE"
				activatedAt = &now
			}
			err := backend.UpsertKeyMetadata(ctx, auth.KeyMetadataRecord{
				KeyID:                   k.KeyID,
				Purpose:                 string(ring.Purpose()),
				KeyVersion:              k.KeyVersion,
				Algorithm:               alg,
				PublicFingerprintSHA256: k.FingerprintSHA256(),
				Status:                  status,
				ActivatedAt:             activatedAt,
			})
			if err != nil {
				logger.Printf("warning: failed to upsert key metadata for %s: %v", k.KeyID, err)
			}
		}
	}
}

func main() {
	logger := log.New(os.Stderr, "[payguard-gateway] ", log.LstdFlags|log.LUTC)
	if err := run(logger); err != nil {
		logger.Printf("fatal: %v", err)
		os.Exit(1)
	}
}

func run(logger *log.Logger) error {
	defaultRoot := envOrDefault("PAYGUARD_WORKSPACE_ROOT", findWorkspaceRoot())
	addr := flag.String("listen", defaultListenAddr(), "HTTP listen address (default 127.0.0.1:8080)")
	adminToken := flag.String("admin-token", os.Getenv("PAYGUARD_ADMIN_TOKEN"), "Required administrative bearer token")
	workspaceRoot := flag.String("workspace-root", defaultRoot, "PAYGUARD root path for locating Python AP2 adapter / fixtures")
	workerBin := flag.String("worker-bin", envOrDefault("PAYGUARD_WORKER_BIN", defaultWorkerBin(defaultRoot)), "Path to compiled payguard CLI binary")
	pythonBin := flag.String("python-bin", strings.TrimSpace(os.Getenv("PAYGUARD_PYTHON_BIN")), "Optional Python executable for AP2 verification")
	providerMode := flag.String("provider-mode", envOrDefault("PAYGUARD_PROVIDER_MODE", "approve"), "Simulated provider mode: approve, decline, timeout")
	allowExternal := flag.Bool("allow-external-bind", envBool("PAYGUARD_ALLOW_EXTERNAL_BIND", false), "Explicitly allow binding to a non-loopback address (NOT recommended)")
	shutdownTimeout := flag.Duration("shutdown-timeout", envDuration("PAYGUARD_SHUTDOWN_TIMEOUT", 5*time.Second), "Bounded graceful shutdown timeout")
	flag.Parse()

	if strings.TrimSpace(*adminToken) == "" {
		return errors.New("PAYGUARD_ADMIN_TOKEN (or --admin-token) is required and must be non-empty")
	}

	host, loopback, err := isLoopbackBind(*addr)
	if err != nil {
		return fmt.Errorf("invalid listen address '%s': %w", *addr, err)
	}
	if !loopback {
		logger.Printf("WARNING: '%s' (host='%s') is NOT a loopback interface; this prototype serves unencrypted HTTP and has no distributed auth boundary", *addr, host)
		if !*allowExternal {
			return errors.New("refusing external bind; bind to 127.0.0.1 or pass --allow-external-bind / PAYGUARD_ALLOW_EXTERNAL_BIND=true explicitly")
		}
	}

	km, err := crypto.LoadKeyManagerFromEnv()
	if err != nil {
		return fmt.Errorf("failed to initialize cryptographic key manager: %w", err)
	}
	dbCfg, err := db.ConfigFromEnv(km.Mode)
	if err != nil {
		return fmt.Errorf("failed to load database configuration: %w", err)
	}
	waCfg, err := pgwebauthn.ConfigFromEnv(km.Mode)
	if err != nil {
		return fmt.Errorf("failed to load WebAuthn configuration: %w", err)
	}
	agentSigMaxSkew := envSeconds("PAYGUARD_AGENT_SIG_MAX_SKEW_SECS", 60*time.Second)

	var backend auth.Backend
	var storageLabel string
	if dbCfg.AppURL != "" {
		initCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		pgRepo, err := db.NewPostgresRepository(initCtx, dbCfg.AppURL, *adminToken)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to initialize PostgreSQL repository: %w", err)
		}
		defer pgRepo.Close()
		backend = pgRepo
		storageLabel = "postgresql"
		logger.Printf("connected to PostgreSQL: %s", db.RedactDSN(dbCfg.AppURL))
	} else {
		store, err := auth.NewStore(*adminToken)
		if err != nil {
			return fmt.Errorf("failed to initialize auth store: %w", err)
		}
		backend = store
		storageLabel = "in-memory (dev fallback)"
		logger.Printf("PAYGUARD_DATABASE_URL unset in %s mode; using in-memory dev fallback store", km.Mode)
	}

	metaCtx, metaCancel := context.WithTimeout(context.Background(), 5*time.Second)
	persistKeyMetadata(metaCtx, backend, km, logger)
	metaCancel()

	waSvc, err := pgwebauthn.NewService(waCfg, backend, km)
	if err != nil {
		return fmt.Errorf("failed to initialize WebAuthn service: %w", err)
	}

	// Bind the TCP listener BEFORE spawning the persistent Rust worker so an occupied port
	// fails fast without launching an unnecessary child process.
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("bind listen address '%s': %w", *addr, err)
	}
	defer func() { _ = ln.Close() }()

	workerClient, err := worker.Start(worker.Config{
		WorkerBin:       *workerBin,
		WorkspaceRoot:   *workspaceRoot,
		ProviderMode:    *providerMode,
		PythonBin:       *pythonBin,
		EnvOverrides:    km.WorkerEnvOverrides(),
		CallTimeout:     30 * time.Second,
		ShutdownTimeout: *shutdownTimeout,
		Stderr:          os.Stderr,
	})
	if err != nil {
		return fmt.Errorf("failed to start persistent rust worker: %w", err)
	}
	defer func() {
		if err := workerClient.Close(); err != nil {
			logger.Printf("warning: error closing rust worker: %v", err)
		}
	}()

	health, err := workerClient.Health()
	if err != nil {
		return fmt.Errorf("rust worker failed initial health check: %w", err)
	}
	logger.Printf("persistent rust worker ready: pid=%d instance=%s provider_mode=%s mode=%s", health.PID, health.WorkerInstanceID, *providerMode, km.Mode)

	srv, err := server.NewWithOptions(backend, workerClient, logger, server.Options{
		KeyManager:      km,
		WebAuthn:        waSvc,
		AgentSigMaxSkew: agentSigMaxSkew,
	})
	if err != nil {
		return fmt.Errorf("failed to construct HTTP server: %w", err)
	}
	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	localStopCh, shutdownEventName, cleanupLocalShutdown, err := listenLocalShutdown()
	if err != nil {
		return fmt.Errorf("failed to initialize local shutdown channel: %w", err)
	}
	defer cleanupLocalShutdown()
	if shutdownEventName != "" {
		logger.Printf("local graceful shutdown event ready: %s", shutdownEventName)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		select {
		case sig := <-sigCh:
			logger.Printf("received signal %s; draining HTTP requests (timeout=%s) and stopping rust worker", sig, *shutdownTimeout)
		case <-localStopCh:
			logger.Printf("received local graceful shutdown event; draining HTTP requests (timeout=%s) and stopping rust worker", *shutdownTimeout)
		}
		ctx, cancel := context.WithTimeout(context.Background(), *shutdownTimeout)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			logger.Printf("graceful HTTP shutdown exceeded deadline (%v); forcing HTTP close", err)
			_ = httpServer.Close()
		}
	}()

	logger.Printf("PAYGUARD gateway listening on http://%s (mode=%s storage=%s, simulated provider only)", *addr, km.Mode, storageLabel)
	if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server error: %w", err)
	}
	logger.Printf("HTTP server stopped; shutting down rust worker")
	return nil
}
