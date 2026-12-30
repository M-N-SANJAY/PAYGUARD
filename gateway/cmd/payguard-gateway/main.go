package main

import (
	"context"
	"crypto/tls"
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

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/payguard/gateway/internal/arena"
	"github.com/payguard/gateway/internal/audit"
	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/evidence"
	"github.com/payguard/gateway/internal/logging"
	"github.com/payguard/gateway/internal/provider"
	"github.com/payguard/gateway/internal/recovery"
	"github.com/payguard/gateway/internal/server"
	"github.com/payguard/gateway/internal/tazama"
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
	logger := logging.NewRedactingLogger(os.Stderr, "[payguard-gateway] ", log.LstdFlags|log.LUTC)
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
	var pgRepo *db.PostgresRepository
	var storageLabel string
	if dbCfg.AppURL != "" {
		initCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		repo, err := db.NewPostgresRepository(initCtx, dbCfg.AppURL, *adminToken)
		cancel()
		if err != nil {
			return fmt.Errorf("failed to initialize PostgreSQL repository: %w", err)
		}
		defer repo.Close()
		pgRepo = repo
		backend = repo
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

	tlsCert := strings.TrimSpace(os.Getenv("PAYGUARD_TLS_CERT_FILE"))
	tlsKey := strings.TrimSpace(os.Getenv("PAYGUARD_TLS_KEY_FILE"))
	tlsEnabled := tlsCert != "" && tlsKey != ""
	if km.Mode == crypto.ModeProduction && !loopback && !tlsEnabled && !envBool("PAYGUARD_ALLOW_INSECURE_BEHIND_TLS_PROXY", false) {
		return errors.New("production non-loopback bind requires PAYGUARD_TLS_CERT_FILE and PAYGUARD_TLS_KEY_FILE")
	}

	mockProvider := provider.NewMockProvider(*providerMode)

	var riskEval tazama.Evaluator
	tazCfg := tazama.ConfigFromEnv()
	if tazCfg.Enabled {
		if pgRepo != nil {
			tazCfg.ReplayChecker = pgRepo.HasSeenTazamaEvaluationID
		}
		tc, err := tazama.NewClient(tazCfg)
		if err != nil {
			return fmt.Errorf("failed to initialize Tazama v4.0.0 client: %w", err)
		}
		defer func() { _ = tc.Close() }()
		riskEval = tc
		logger.Printf("Tazama v4.0.0 risk evaluator enabled: tms=%s nats=%s policy=%s", tazCfg.TMSBaseURL, tazCfg.NATSURL, tazama.PolicyVersion)
	}

	var anchorSvc *audit.AnchorService
	var auditVerifier *audit.Verifier
	if pgRepo != nil {
		var verifierPool *pgxpool.Pool
		if dbCfg.AuditVerifierURL != "" {
			vCtx, vCancel := context.WithTimeout(context.Background(), 10*time.Second)
			vp, err := pgxpool.New(vCtx, dbCfg.AuditVerifierURL)
			vCancel()
			if err != nil {
				return fmt.Errorf("failed to connect audit verifier pool: %w", err)
			}
			defer vp.Close()
			verifierPool = vp
		}

		var signer *audit.CheckpointSigner
		if keySpec := strings.TrimSpace(os.Getenv("PAYGUARD_AUDIT_CHECKPOINT_KEY")); keySpec != "" {
			signer, err = audit.ParseCheckpointSigner(keySpec)
			if err != nil {
				return fmt.Errorf("invalid PAYGUARD_AUDIT_CHECKPOINT_KEY: %w", err)
			}
		} else {
			signer, err = audit.GenerateEphemeralCheckpointSigner("dev-audit-ckpt-v1")
			if err != nil {
				return err
			}
		}

		var cpStore audit.CheckpointStore
		if cpURL := strings.TrimSpace(os.Getenv("PAYGUARD_AUDIT_CHECKPOINT_URL")); cpURL != "" {
			cpStore, err = audit.NewHTTPCheckpointStore(cpURL, os.Getenv("PAYGUARD_AUDIT_CHECKPOINT_TOKEN"))
			if err != nil {
				return err
			}
		} else if cpFile := strings.TrimSpace(os.Getenv("PAYGUARD_AUDIT_CHECKPOINT_FILE")); cpFile != "" {
			cpStore, err = audit.NewLocalFileCheckpointStore(cpFile)
			if err != nil {
				return err
			}
		}

		if cpStore != nil {
			var headReader audit.HeadReader = pgRepo
			if verifierPool != nil {
				auditVerifier = audit.NewVerifier(verifierPool, cpStore, signer.PublicKey())
				headReader = auditVerifier
			}
			anchorSvc = audit.NewAnchorService(headReader, signer, cpStore, envDuration("PAYGUARD_AUDIT_CHECKPOINT_INTERVAL", 30*time.Second))
		} else if verifierPool != nil {
			auditVerifier = audit.NewVerifier(verifierPool, nil, signer.PublicKey())
		}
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

	// Restore active PostgreSQL-registered agents into the restarted Rust worker.
	if pgRepo != nil {
		syncCtx, syncCancel := context.WithTimeout(context.Background(), 10*time.Second)
		agents, err := pgRepo.ListActiveAgents(syncCtx)
		syncCancel()
		if err != nil {
			logger.Printf("warning: failed to list active agents for worker sync: %v", err)
		} else {
			for _, a := range agents {
				workerTok := km.DeriveInternalWorkerAgentToken(a.AgentID)
				if _, err := workerClient.RegisterAgent(a.AgentID, workerTok, a.AP2PublicJWK); err != nil {
					logger.Printf("warning: failed to sync agent %s into worker: %v", a.AgentID, err)
				}
			}
		}
	}

	splitCSV := func(envKey string) []string {
		raw := strings.TrimSpace(os.Getenv(envKey))
		if raw == "" {
			return nil
		}
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	rps := 100.0
	if raw := strings.TrimSpace(os.Getenv("PAYGUARD_RATE_LIMIT_RPS")); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && v > 0 {
			rps = v
		}
	}
	burst := 200
	if raw := strings.TrimSpace(os.Getenv("PAYGUARD_RATE_LIMIT_BURST")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			burst = v
		}
	}

	var evidenceSigner *evidence.EvidenceSigner
	if spec := strings.TrimSpace(os.Getenv("PAYGUARD_EVIDENCE_SIGNING_KEY")); spec != "" {
		evidenceSigner, err = evidence.ParseEvidenceSigner(spec)
		if err != nil {
			return fmt.Errorf("invalid PAYGUARD_EVIDENCE_SIGNING_KEY: %w", err)
		}
		logger.Printf("VPEB evidence signing enabled: key_id=%s algorithm=Ed25519", evidenceSigner.KeyID())
	} else {
		logger.Printf("PAYGUARD_EVIDENCE_SIGNING_KEY unset; VPEB bundles will be emitted as HASH_ONLY (unsigned)")
	}

	var evidenceJournal *evidence.FileJournalStore
	if jPath := strings.TrimSpace(os.Getenv("PAYGUARD_EVIDENCE_JOURNAL_PATH")); jPath != "" {
		evidenceJournal, err = evidence.OpenFileJournalStore(jPath)
		if err != nil {
			return fmt.Errorf("failed to open VPEB evidence journal %q: %w", jPath, err)
		}
		logger.Printf("VPEB file evidence journal ready: path=%s", evidenceJournal.Path())
	}

	// Avoid typed-nil *db.PostgresRepository inside server.EvidenceStore interface.
	var evidenceStore server.EvidenceStore
	if pgRepo != nil {
		evidenceStore = pgRepo
		checkCtx, checkCancel := context.WithTimeout(context.Background(), 5*time.Second)
		evErr := pgRepo.CheckEvidenceStoreReady(checkCtx)
		checkCancel()
		switch {
		case evErr == nil:
			logger.Printf("evidence persistence ready: postgres=connected vpeb_repository=postgresql evidence_store_status=ready")
		case errors.Is(evErr, db.ErrEvidenceSchemaMissing):
			logger.Printf("WARNING: postgres=connected vpeb_repository=postgresql evidence_store_status=schema_missing (apply migration 0006_vpeb_evidence via scripts/db-migrate.ps1 -Action up)")
		default:
			logger.Printf("WARNING: postgres=connected vpeb_repository=postgresql evidence_store_status=unavailable err=%v", evErr)
		}
	} else if evidenceJournal != nil {
		logger.Printf("evidence persistence ready: postgres=not_configured vpeb_repository=file_journal evidence_store_status=ready")
	} else {
		logger.Printf("WARNING: postgres=not_configured vpeb_repository=none evidence_store_status=unconfigured (set PAYGUARD_DATABASE_URL to a migrated PostgreSQL database to enable durable VPEB evidence export)")
	}

	corsOrigins := splitCSV("PAYGUARD_CORS_ALLOWED_ORIGINS")
	if len(corsOrigins) == 0 && km.Mode != crypto.ModeProduction {
		corsOrigins = server.DefaultDevAllowedOrigins()
		logger.Printf("PAYGUARD_CORS_ALLOWED_ORIGINS unset in %s mode; defaulting to explicit local origins: %s", km.Mode, strings.Join(corsOrigins, ", "))
	} else {
		validated := make([]string, 0, len(corsOrigins))
		for _, o := range corsOrigins {
			norm, ok := server.ValidateOrigin(strings.TrimRight(o, "/"))
			if !ok {
				return fmt.Errorf("invalid PAYGUARD_CORS_ALLOWED_ORIGINS entry %q: must be a complete http(s) origin without wildcards or paths", o)
			}
			validated = append(validated, norm)
		}
		corsOrigins = validated
	}

	srv, err := server.NewWithOptions(backend, workerClient, logger, server.Options{
		KeyManager:      km,
		WebAuthn:        waSvc,
		AgentSigMaxSkew: agentSigMaxSkew,
		Provider:        mockProvider,
		RiskEvaluator:   riskEval,
		ArenaExecutor:   &arena.ExecutorAdapter{Root: *workspaceRoot},
		AnchorService:   anchorSvc,
		AuditVerifier:   auditVerifier,
		EvidenceStore:   evidenceStore,
		EvidenceSigner:  evidenceSigner,
		EvidenceJournal: evidenceJournal,
		Security: server.SecurityConfig{
			AllowedOrigins: corsOrigins,
			AllowedHosts:   splitCSV("PAYGUARD_ALLOWED_HOSTS"),
			RateLimitRPS:   rps,
			RateLimitBurst: burst,
			TLSEnabled:     tlsEnabled,
		},
	})
	if err != nil {
		return fmt.Errorf("failed to construct HTTP server: %w", err)
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	if pgRepo != nil {
		recWorker := recovery.NewWorker(pgRepo, mockProvider, recovery.Config{
			Interval:       envDuration("PAYGUARD_RECOVERY_INTERVAL", 5*time.Second),
			StaleSentAfter: envDuration("PAYGUARD_RECOVERY_STALE_AFTER", 10*time.Second),
			Logger:         logger,
		})
		go recWorker.Start(bgCtx)
	}
	if anchorSvc != nil {
		go anchorSvc.Start(bgCtx)
	}

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if tlsEnabled {
		httpServer.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			},
		}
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

	scheme := "http"
	var serveErr error
	if tlsEnabled {
		scheme = "https"
		logger.Printf("PAYGUARD gateway listening on %s://%s (mode=%s storage=%s, simulated provider only)", scheme, *addr, km.Mode, storageLabel)
		serveErr = httpServer.ServeTLS(ln, tlsCert, tlsKey)
	} else {
		logger.Printf("PAYGUARD gateway listening on %s://%s (mode=%s storage=%s, simulated provider only)", scheme, *addr, km.Mode, storageLabel)
		serveErr = httpServer.Serve(ln)
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return fmt.Errorf("http server error: %w", serveErr)
	}
	bgCancel()
	logger.Printf("HTTP server stopped; shutting down rust worker")
	return nil
}
