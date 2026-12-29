package arena

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/payguard/gateway/internal/audit"
	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/provider"
	"github.com/payguard/gateway/internal/recovery"
	"github.com/payguard/gateway/internal/server"
	"github.com/payguard/gateway/internal/tazama"
	pgwebauthn "github.com/payguard/gateway/internal/webauthn"
	"github.com/payguard/gateway/internal/worker"
)

const (
	arenaAdminToken  = "arena-ephemeral-admin-token-0123456789abcdef"
	arenaPGAppPW     = "arena_app_pw_012345"
	arenaPGWriterPW  = "arena_writer_pw_012345"
	arenaPGVerifPW   = "arena_verif_pw_012345"
	defaultMerchID   = "MER_ARENA_AMZN"
	defaultMerchDom  = "amazon.in"
	defaultPayeeID   = "PAYEE_ARENA_AMZN"
	defaultMerchKID  = "MER_ARENA_AMZN-ed25519-v1"
	defaultItemPrice = 50000 // INR 500.00 in paise
)

// Sandbox hosts a completely isolated PAYGUARD enforcement stack:
// ephemeral PostgreSQL cluster + least-privilege roles + persistent Rust worker +
// Go HTTP gateway + simulated MockProvider + real NATS Tazama v4.0.0 harness +
// independent audit checkpoint store & verifier.
// NEVER connects to real payment rails or production state.
type Sandbox struct {
	Root         string
	TempDir      string
	PGDataDir    string
	PGCtl        string
	PGPort       int
	MigratorDSN  string
	AppDSN       string
	WriterDSN    string
	VerifierDSN  string
	KM           *crypto.KeyManager
	Repo         *db.PostgresRepository
	VerifierPool *pgxpool.Pool
	WC           *worker.Client
	Prov         *provider.MockProvider
	TazHarness   *tazama.LocalV4Harness
	TazClient    *tazama.Client
	CkptSigner   *audit.CheckpointSigner
	CkptFile     string
	CkptStore    *audit.LocalFileCheckpointStore
	Anchor       *audit.AnchorService
	AuditVer     *audit.Verifier
	WASvc        *pgwebauthn.Service
	Srv          *server.Server
	TS           *httptest.Server

	MerchPriv ed25519.PrivateKey
	MerchPub  ed25519.PublicKey

	AgentID    string
	AgentKeyID string
	AgentPriv  ed25519.PrivateKey
	AgentPub   ed25519.PublicKey

	UserID    string
	UserToken string

	OtherUserID    string
	OtherUserToken string

	nowMu  sync.RWMutex
	nowVal time.Time
	seq    atomic.Uint64
}

func FindRepoRoot() (string, error) {
	candidates := []string{}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, cwd)
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Dir(exe))
	}
	for _, start := range candidates {
		dir := start
		for {
			if st, err := os.Stat(filepath.Join(dir, "db", "migrations")); err == nil && st.IsDir() {
				return dir, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", fmt.Errorf("could not locate PAYGUARD repo root (db/migrations)")
}

func findPGBin(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, dir := range []string{
		`C:\Program Files\PostgreSQL\19\bin`,
		`C:\Program Files\PostgreSQL\18\bin`,
		`C:\Program Files\PostgreSQL\17\bin`,
	} {
		for _, cand := range []string{filepath.Join(dir, name), filepath.Join(dir, name+".exe")} {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand, true
			}
		}
	}
	return "", false
}

func findWorkerBin(root string) (string, error) {
	for _, rel := range []string{
		filepath.Join("target", "debug", "payguard.exe"),
		filepath.Join("target", "release", "payguard.exe"),
		filepath.Join("target", "debug", "payguard"),
		filepath.Join("target", "release", "payguard"),
	} {
		p := filepath.Join(root, rel)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	// Build if missing.
	cmd := exec.Command("cargo", "build", "-p", "payguard-cli")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build payguard worker: %w\n%s", err, string(out))
	}
	p := filepath.Join(root, "target", "debug", "payguard.exe")
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	return filepath.Join(root, "target", "debug", "payguard"), nil
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// StartSandbox creates a fully isolated PAYGUARD + Tazama v4.0.0 + PostgreSQL test sandbox.
func StartSandbox(root string) (*Sandbox, error) {
	tmpDir, err := os.MkdirTemp("", "payguard-arena-*")
	if err != nil {
		return nil, err
	}
	cleanup := func(s *Sandbox) {
		if s != nil {
			s.Close()
		} else {
			_ = os.RemoveAll(tmpDir)
		}
	}

	initdb, ok1 := findPGBin("initdb")
	pgCtl, ok2 := findPGBin("pg_ctl")
	if !ok1 || !ok2 {
		cleanup(nil)
		return nil, fmt.Errorf("PostgreSQL initdb/pg_ctl not found on host")
	}

	dataDir := filepath.Join(tmpDir, "pgdata")
	logFile := filepath.Join(tmpDir, "postgres.log")
	port, err := freePort()
	if err != nil {
		cleanup(nil)
		return nil, err
	}

	initCmd := exec.Command(initdb, "-D", dataDir, "-U", "payguard_migrator", "--auth=trust", "--encoding=UTF8", "--locale=C")
	if out, err := initCmd.CombinedOutput(); err != nil {
		cleanup(nil)
		return nil, fmt.Errorf("initdb failed: %w\n%s", err, string(out))
	}
	confPath := filepath.Join(dataDir, "postgresql.conf")
	extraConf := fmt.Sprintf("\nlisten_addresses = '127.0.0.1'\nport = %d\nmax_connections = 180\nshared_buffers = 64MB\nfsync = off\n", port)
	f, err := os.OpenFile(confPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		cleanup(nil)
		return nil, err
	}
	_, _ = f.WriteString(extraConf)
	_ = f.Close()

	startCmd := exec.Command(pgCtl, "-D", dataDir, "-l", logFile, "-w", "start")
	startCmd.Stdin, startCmd.Stdout, startCmd.Stderr = nil, nil, nil
	if err := startCmd.Run(); err != nil {
		logBytes, _ := os.ReadFile(logFile)
		cleanup(nil)
		return nil, fmt.Errorf("pg_ctl start failed: %w\n%s", err, string(logBytes))
	}

	s := &Sandbox{
		Root:        root,
		TempDir:     tmpDir,
		PGDataDir:   dataDir,
		PGCtl:       pgCtl,
		PGPort:      port,
		MigratorDSN: fmt.Sprintf("postgres://payguard_migrator@127.0.0.1:%d/payguard?sslmode=disable", port),
		AppDSN:      fmt.Sprintf("postgres://payguard_app:%s@127.0.0.1:%d/payguard?sslmode=disable", arenaPGAppPW, port),
		WriterDSN:   fmt.Sprintf("postgres://payguard_audit_writer:%s@127.0.0.1:%d/payguard?sslmode=disable", arenaPGWriterPW, port),
		VerifierDSN: fmt.Sprintf("postgres://payguard_audit_verifier:%s@127.0.0.1:%d/payguard?sslmode=disable", arenaPGVerifPW, port),
		nowVal:      time.Now().UTC(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminConn, err := pgx.Connect(ctx, fmt.Sprintf("postgres://payguard_migrator@127.0.0.1:%d/postgres?sslmode=disable", port))
	if err != nil {
		cleanup(s)
		return nil, err
	}
	_, err = adminConn.Exec(ctx, "CREATE DATABASE payguard")
	_ = adminConn.Close(ctx)
	if err != nil {
		cleanup(s)
		return nil, err
	}

	mig := db.NewMigrator(s.MigratorDSN, filepath.Join(root, "db", "migrations"))
	if _, err := mig.MigrateUp(ctx); err != nil {
		cleanup(s)
		return nil, fmt.Errorf("MigrateUp: %w", err)
	}
	if err := mig.ConfigureRolePasswords(ctx, arenaPGAppPW, arenaPGWriterPW, arenaPGVerifPW); err != nil {
		cleanup(s)
		return nil, fmt.Errorf("ConfigureRolePasswords: %w", err)
	}

	mkRing := func(p crypto.KeyPurpose, prefix string) (*crypto.KeyRing, error) {
		return crypto.GenerateEphemeralKeyRing(p, prefix, 1)
	}
	rAgt, err := mkRing(crypto.PurposeAgentAuth, "ar-agt")
	if err != nil {
		cleanup(s)
		return nil, err
	}
	rAppr, err := mkRing(crypto.PurposeApprovalSign, "ar-appr")
	if err != nil {
		cleanup(s)
		return nil, err
	}
	rPmt, err := mkRing(crypto.PurposePermitSign, "ar-pmt")
	if err != nil {
		cleanup(s)
		return nil, err
	}
	rEnc, err := mkRing(crypto.PurposeDataEncryption, "ar-enc")
	if err != nil {
		cleanup(s)
		return nil, err
	}
	s.KM = &crypto.KeyManager{
		Mode:              crypto.ModeDevelopment,
		AgentAuthKeys:     rAgt,
		ApprovalSignKeys:  rAppr,
		PermitSignKeys:    rPmt,
		DataEncryptionKey: rEnc,
	}

	repo, err := db.NewPostgresRepository(ctx, s.AppDSN, arenaAdminToken)
	if err != nil {
		cleanup(s)
		return nil, err
	}
	s.Repo = repo

	vPool, err := pgxpool.New(ctx, s.VerifierDSN)
	if err != nil {
		cleanup(s)
		return nil, err
	}
	s.VerifierPool = vPool

	s.CkptSigner, err = audit.GenerateEphemeralCheckpointSigner("arena-ckpt-v1")
	if err != nil {
		cleanup(s)
		return nil, err
	}
	s.CkptFile = filepath.Join(tmpDir, "arena_checkpoints.ndjson")
	s.CkptStore, err = audit.NewLocalFileCheckpointStore(s.CkptFile)
	if err != nil {
		cleanup(s)
		return nil, err
	}

	s.Prov = provider.NewMockProvider(provider.ModeApprove)

	tazH, err := tazama.StartLocalV4Harness()
	if err != nil {
		cleanup(s)
		return nil, err
	}
	s.TazHarness = tazH
	s.TazClient, err = tazama.NewClient(tazama.Config{
		Enabled:             true,
		TMSBaseURL:          tazH.TMSURL,
		NATSURL:             tazH.NATSURL,
		HTTPTimeout:         1 * time.Second,
		EvalTimeout:         1 * time.Second,
		MaxHTTPRetries:      0,
		MaxResultAge:        30 * time.Second,
		MaxInFlight:         256,
		BreakerThreshold:    5,
		BreakerResetTimeout: 200 * time.Millisecond,
		ReplayChecker:       s.Repo.HasSeenTazamaEvaluationID,
	})
	if err != nil {
		cleanup(s)
		return nil, err
	}

	if err := s.StartGateway(); err != nil {
		cleanup(s)
		return nil, err
	}

	// Seed default merchant + signing key, primary human user, secondary human user, and Ed25519 agent.
	if err := s.seedBaselineFixtures(ctx); err != nil {
		cleanup(s)
		return nil, err
	}

	return s, nil
}

func (s *Sandbox) StartGateway() error {
	if s.TS != nil {
		s.TS.Close()
		s.TS = nil
	}
	if s.WC != nil {
		_ = s.WC.Close()
		s.WC = nil
	}
	wBin, err := findWorkerBin(s.Root)
	if err != nil {
		return err
	}
	wc, err := worker.Start(worker.Config{
		WorkerBin:     wBin,
		WorkspaceRoot: s.Root,
		ProviderMode:  "approve",
		EnvOverrides:  s.KM.WorkerEnvOverrides(),
		CallTimeout:   30 * time.Second,
		Stderr:        io.Discard,
	})
	if err != nil {
		return err
	}
	s.WC = wc

	waSvc, err := pgwebauthn.NewService(pgwebauthn.Config{
		RPID:          "localhost",
		RPDisplayName: "PAYGUARD",
		RPOrigins:     []string{"http://localhost:5173"},
		SessionTTL:    10 * time.Minute,
		ChallengeTTL:  3 * time.Minute,
	}, s.Repo, s.KM)
	if err != nil {
		return err
	}
	s.WASvc = waSvc

	s.AuditVer = audit.NewVerifier(s.VerifierPool, s.CkptStore, s.CkptSigner.PublicKey())
	s.Anchor = audit.NewAnchorService(s.AuditVer, s.CkptSigner, s.CkptStore, 0)

	srv, err := server.NewWithOptions(s.Repo, wc, nil, server.Options{
		KeyManager:      s.KM,
		WebAuthn:        waSvc,
		AgentSigMaxSkew: 60 * time.Second,
		NowFunc:         s.Now,
		Provider:        s.Prov,
		RiskEvaluator:   s.TazClient,
		AnchorService:   s.Anchor,
		AuditVerifier:   s.AuditVer,
		Security: server.SecurityConfig{
			RateLimitRPS:   10000,
			RateLimitBurst: 20000,
		},
	})
	if err != nil {
		return err
	}
	s.Srv = srv
	s.TS = httptest.NewServer(srv.Handler())

	// Sync active agents into freshly started Rust worker.
	agents, err := s.Repo.ListActiveAgents(context.Background())
	if err == nil {
		for _, a := range agents {
			wt := s.KM.DeriveInternalWorkerAgentToken(a.AgentID)
			_, _ = s.WC.RegisterAgent(a.AgentID, wt, a.AP2PublicJWK)
		}
	}
	return nil
}

func (s *Sandbox) seedBaselineFixtures(ctx context.Context) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	s.MerchPub, s.MerchPriv = pub, priv
	if _, err := s.Repo.CreateMerchantWithKeyTx(ctx, db.CreateMerchantParams{
		MerchantID:         defaultMerchID,
		DisplayName:        "Arena Amazon India",
		CanonicalDomain:    defaultMerchDom,
		AllowedSubdomains:  []string{"pay.amazon.in"},
		RegisteredPayeeID:  defaultPayeeID,
		VerificationStatus: "VERIFIED",
		OnboardingPolicy:   "EXPLICIT_ADMIN_VERIFIED",
		InitialKeyID:       defaultMerchKID,
		InitialPublicKey:   pub,
		ActorID:            "arena-bootstrap",
		Now:                s.Now(),
	}); err != nil {
		return err
	}

	// Primary user + cookie-less bearer session
	u1, err := s.Repo.CreateOrGetUserForRegistration(ctx, "arena-owner", "Arena Owner", s.Now())
	if err != nil {
		return err
	}
	s.UserID = u1.ID
	tok1, hash1, err := auth.GenerateSessionToken()
	if err != nil {
		return err
	}
	s.UserToken = tok1
	if _, err := s.Repo.CreateUserSession(ctx, auth.CreateSessionParams{
		SessionID:  newRunUUID(),
		UserID:     u1.ID,
		TokenHash:  hash1,
		AuthMethod: "WEBAUTHN",
		CreatedAt:  s.Now(),
		ExpiresAt:  s.Now().Add(30 * time.Minute),
	}); err != nil {
		return err
	}

	// Secondary user for cross-user access attack tests
	u2, err := s.Repo.CreateOrGetUserForRegistration(ctx, "arena-attacker", "Arena Attacker", s.Now())
	if err != nil {
		return err
	}
	s.OtherUserID = u2.ID
	tok2, hash2, err := auth.GenerateSessionToken()
	if err != nil {
		return err
	}
	s.OtherUserToken = tok2
	if _, err := s.Repo.CreateUserSession(ctx, auth.CreateSessionParams{
		SessionID:  newRunUUID(),
		UserID:     u2.ID,
		TokenHash:  hash2,
		AuthMethod: "WEBAUTHN",
		CreatedAt:  s.Now(),
		ExpiresAt:  s.Now().Add(30 * time.Minute),
	}); err != nil {
		return err
	}

	// Primary Ed25519 agent
	agtPub, agtPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	s.AgentID = "AGT_ARENA_01"
	s.AgentKeyID = "AGT_ARENA_01-k1"
	s.AgentPub, s.AgentPriv = agtPub, agtPriv
	body := map[string]any{
		"agent_id":               s.AgentID,
		"display_name":           "Arena Agent 01",
		"requested_capabilities": []string{"payments:create"},
		"ed25519_public_key":     base64.StdEncoding.EncodeToString(agtPub),
		"ed25519_key_id":         s.AgentKeyID,
		"require_ed25519":        true,
	}
	status, resp := s.DoAdmin(http.MethodPost, "/v1/agents/register", body)
	if status != http.StatusCreated {
		return fmt.Errorf("register arena agent: HTTP %d %s", status, string(resp))
	}
	return nil
}

func (s *Sandbox) Now() time.Time {
	s.nowMu.RLock()
	defer s.nowMu.RUnlock()
	return s.nowVal
}

func (s *Sandbox) AdvanceTime(d time.Duration) {
	s.nowMu.Lock()
	defer s.nowMu.Unlock()
	s.nowVal = s.nowVal.Add(d)
}

func (s *Sandbox) NextID(prefix string) string {
	n := s.seq.Add(1)
	return fmt.Sprintf("%s_%05d", prefix, n)
}

func (s *Sandbox) NewReconciler(nowFn func() time.Time) *recovery.Worker {
	if nowFn == nil {
		nowFn = s.Now
	}
	return recovery.NewWorker(s.Repo, s.Prov, recovery.Config{
		WorkerID:       s.NextID("REC"),
		Interval:       50 * time.Millisecond,
		StaleSentAfter: 1 * time.Millisecond,
		NowFn:          nowFn,
	})
}

func (s *Sandbox) Close() {
	if s.TS != nil {
		s.TS.Close()
		s.TS = nil
	}
	if s.WC != nil {
		_ = s.WC.Close()
		s.WC = nil
	}
	if s.TazClient != nil {
		_ = s.TazClient.Close()
		s.TazClient = nil
	}
	if s.TazHarness != nil {
		s.TazHarness.Close()
		s.TazHarness = nil
	}
	if s.VerifierPool != nil {
		s.VerifierPool.Close()
		s.VerifierPool = nil
	}
	if s.Repo != nil {
		s.Repo.Close()
		s.Repo = nil
	}
	if s.PGCtl != "" && s.PGDataDir != "" {
		cmd := exec.Command(s.PGCtl, "-D", s.PGDataDir, "-m", "immediate", "-w", "stop")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
		_ = cmd.Run()
	}
	if s.TempDir != "" {
		_ = os.RemoveAll(s.TempDir)
		s.TempDir = ""
	}
}

// ── HTTP helpers ────────────────────────────────────────────────────────────────────────

func (s *Sandbox) DoRaw(method, path string, headers map[string]string, rawBody []byte) (int, []byte) {
	req, err := http.NewRequest(method, s.TS.URL+path, bytes.NewReader(rawBody))
	if err != nil {
		return 0, []byte(err.Error())
	}
	if _, hasCT := headers["Content-Type"]; !hasCT && len(rawBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (s *Sandbox) DoAdmin(method, path string, body any) (int, []byte) {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	return s.DoRaw(method, path, map[string]string{
		"Authorization": "Bearer " + arenaAdminToken,
	}, raw)
}

func (s *Sandbox) DoUser(method, path, token string, body any) (int, []byte) {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	return s.DoRaw(method, path, map[string]string{
		"Authorization": "Bearer " + token,
	}, raw)
}

func (s *Sandbox) SignAgentHeaders(agentID, keyID string, priv ed25519.PrivateKey, method, path string, rawBody []byte, tsUnix int64, nonce string) map[string]string {
	if nonce == "" {
		nonce = s.NextID("NONCE_ARENA") + "_abcdef"
	}
	ct := ""
	if len(rawBody) > 0 {
		ct = "application/json"
	}
	payload := crypto.NewAgentHTTPSigPayload(agentID, keyID, tsUnix, nonce, method, path, ct, rawBody)
	sig, _ := crypto.SignAgentHTTPRequest(priv, payload)
	h := map[string]string{
		"X-Payguard-Agent-Id":  agentID,
		"X-Payguard-Key-Id":    keyID,
		"X-Payguard-Timestamp": strconv.FormatInt(tsUnix, 10),
		"X-Payguard-Nonce":     nonce,
		"X-Payguard-Signature": sig,
	}
	if ct != "" {
		h["Content-Type"] = ct
	}
	return h
}

func (s *Sandbox) DoAgentSigned(method, path string, body any) (int, []byte, map[string]string) {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	hdrs := s.SignAgentHeaders(s.AgentID, s.AgentKeyID, s.AgentPriv, method, path, raw, s.Now().Unix(), "")
	st, resp := s.DoRaw(method, path, hdrs, raw)
	return st, resp, hdrs
}

// CreateActiveMission creates a Draft mission, approves/activates it, and grants payments:create.
func (s *Sandbox) CreateActiveMission(maxItemPaise, maxTotalPaise int64, maxQtyPerTx, maxTotalQty int32) (*db.MissionView, error) {
	return s.CreateActiveMissionWithOpts(maxItemPaise, maxTotalPaise, maxQtyPerTx, maxTotalQty, false, "BLOCK_UNDISCLOSED_FEES", 0, 50, 100)
}

func (s *Sandbox) CreateActiveMissionWithOpts(maxItemPaise, maxTotalPaise int64, maxQtyPerTx, maxTotalQty int32, firstTimeAppr bool, feePolicy string, driftBps int32, velAsk, velBlock int32) (*db.MissionView, error) {
	mid := s.NextID("MIS_AR")
	now := s.Now()
	body := map[string]any{
		"mission_id":                            mid,
		"agent_id":                              s.AgentID,
		"purpose":                               "Arena test mission",
		"currency":                              "INR",
		"max_item_price_paise":                  maxItemPaise,
		"max_total_paise":                       maxTotalPaise,
		"max_qty_per_tx":                        maxQtyPerTx,
		"max_total_qty":                         maxTotalQty,
		"verified_merchants_only":               true,
		"first_time_merchant_requires_approval": firstTimeAppr,
		"max_price_drift_bps":                   driftBps,
		"fee_policy":                            feePolicy,
		"velocity_window_secs":                  60,
		"velocity_ask_after":                    velAsk,
		"velocity_block_after":                  velBlock,
		"valid_from_unix_ts":                    now.Add(-time.Minute).Unix(),
		"expires_in_seconds":                    int64(7200),
		"permit_ttl_secs":                       300,
		"require_ap2_evidence":                  false,
		"require_seller_quote":                  true,
	}
	st, raw := s.DoUser(http.MethodPost, "/v1/missions", s.UserToken, body)
	if st != http.StatusCreated {
		return nil, fmt.Errorf("create mission HTTP %d: %s", st, string(raw))
	}
	var mv db.MissionView
	if err := json.Unmarshal(raw, &mv); err != nil {
		return nil, err
	}
	st, raw = s.DoUser(http.MethodPost, "/v1/missions/"+mid+"/approve", s.UserToken, map[string]any{
		"expected_version":    mv.CurrentVersion,
		"expected_digest_hex": mv.CurrentDigestHex,
	})
	if st != http.StatusOK {
		return nil, fmt.Errorf("approve mission HTTP %d: %s", st, string(raw))
	}
	if err := json.Unmarshal(raw, &mv); err != nil {
		return nil, err
	}
	st, raw = s.DoUser(http.MethodPost, "/v1/agents/"+s.AgentID+"/capabilities/grant", s.UserToken, map[string]any{
		"mission_id": mid,
		"scope":      "payments:create",
	})
	if st != http.StatusCreated && st != http.StatusOK {
		return nil, fmt.Errorf("grant capability HTTP %d: %s", st, string(raw))
	}
	return &mv, nil
}

func (s *Sandbox) SignQuote(priv ed25519.PrivateKey, keyID, merchantID, domain, payeeID, currency string, items []worker.LineItem, brk worker.PriceBreakdown, issuedAt, expiresAt int64) (json.RawMessage, string) {
	qid := s.NextID("QT")
	canonItems := make([]crypto.CanonicalSellerQuoteLineItem, 0, len(items))
	for _, it := range items {
		canonItems = append(canonItems, crypto.CanonicalSellerQuoteLineItem{
			ItemID:         it.ItemID,
			Title:          it.Title,
			Quantity:       it.Quantity,
			UnitPricePaise: it.UnitPricePaise,
		})
	}
	canonFees := make([]crypto.CanonicalSellerQuoteFee, 0, len(brk.Fees))
	for _, f := range brk.Fees {
		canonFees = append(canonFees, crypto.CanonicalSellerQuoteFee{
			Label:            f.Label,
			AmountPaise:      f.AmountPaise,
			DisclosedUpfront: f.DisclosedUpfront,
		})
	}
	if brk.Fees == nil {
		brk.Fees = []worker.FeeEntry{}
	}
	canon := crypto.CanonicalSellerQuotePayloadV1{
		SchemaVersion:  crypto.CanonicalSellerQuoteV1,
		SigningKeyID:   keyID,
		QuoteID:        qid,
		MerchantID:     merchantID,
		CheckoutDomain: domain,
		PayeeID:        payeeID,
		Currency:       currency,
		LineItems:      canonItems,
		PriceBreakdown: crypto.CanonicalSellerQuoteBreakdown{
			ItemsSubtotalPaise: brk.ItemsSubtotalPaise,
			TaxPaise:           brk.TaxPaise,
			ShippingPaise:      brk.ShippingPaise,
			Fees:               canonFees,
			DiscountPaise:      brk.DiscountPaise,
			FinalPayablePaise:  brk.FinalPayablePaise,
		},
		TotalPaise:      brk.FinalPayablePaise,
		IssuedAtUnixTS:  issuedAt,
		ExpiresAtUnixTS: expiresAt,
	}
	b, _ := crypto.CanonicalMarshal(canon)
	sum := sha256.Sum256(b)
	sig := ed25519.Sign(priv, b)
	envelope := map[string]any{
		"payload": map[string]any{
			"quote_id":           qid,
			"merchant_id":        merchantID,
			"checkout_domain":    domain,
			"payee_id":           payeeID,
			"currency":           currency,
			"line_items":         items,
			"price_breakdown":    brk,
			"total_paise":        brk.FinalPayablePaise,
			"issued_at_unix_ts":  issuedAt,
			"expires_at_unix_ts": expiresAt,
		},
		"signing_key_id": keyID,
		"signature_hex":  hex.EncodeToString(sig),
	}
	raw, _ := json.Marshal(envelope)
	return raw, hex.EncodeToString(sum[:])
}

// BuildValidAuthRequest creates a valid signed payment authorization request bound to a seller quote.
func (s *Sandbox) BuildValidAuthRequest(mission *db.MissionView, txID, idemKey string, unitPrice uint64, qty uint32) map[string]any {
	subtotal := unitPrice * uint64(qty)
	items := []worker.LineItem{{
		ItemID: "ITEM_AR_1", Title: "USB-C Dock", Quantity: qty, UnitPricePaise: unitPrice,
	}}
	brk := worker.PriceBreakdown{
		ItemsSubtotalPaise: subtotal,
		Fees:               []worker.FeeEntry{},
		FinalPayablePaise:  subtotal,
	}
	now := s.Now().Unix()
	quoteRaw, digest := s.SignQuote(s.MerchPriv, defaultMerchKID, defaultMerchID, defaultMerchDom, defaultPayeeID, "INR", items, brk, now-10, now+300)
	return map[string]any{
		"tx_id":                    txID,
		"idempotency_key":          idemKey,
		"mission_id":               mission.MissionID,
		"expected_mission_version": mission.CurrentVersion,
		"merchant_id":              defaultMerchID,
		"checkout_domain":          defaultMerchDom,
		"payee_id":                 defaultPayeeID,
		"currency":                 "INR",
		"expected_total_paise":     subtotal,
		"line_items":               items,
		"price_breakdown":          brk,
		"checkout_hash":            digest,
		"seller_quote":             json.RawMessage(quoteRaw),
	}
}

func (s *Sandbox) LatestAuditRefs(limit int) []string {
	rows, err := s.VerifierPool.Query(context.Background(),
		"SELECT seq_no, event_type FROM audit_events ORDER BY seq_no DESC LIMIT $1", limit)
	if err != nil {
		return []string{}
	}
	defer rows.Close()
	var refs []string
	for rows.Next() {
		var seq int64
		var et string
		if err := rows.Scan(&seq, &et); err == nil {
			refs = append(refs, fmt.Sprintf("seq:%d:%s", seq, et))
		}
	}
	return refs
}

func (s *Sandbox) IssueTxApproval(missionID, txID, checkoutHash, merchantID, payeeID string, amountPaise int64) (string, error) {
	st, raw := s.DoUser(http.MethodPost, "/v1/missions/"+missionID+"/approvals", s.UserToken, map[string]any{
		"tx_id":              txID,
		"checkout_hash":      checkoutHash,
		"merchant_id":        merchantID,
		"payee_id":           payeeID,
		"amount_paise":       amountPaise,
		"currency":           "INR",
		"expires_in_seconds": 300,
	})
	if st != http.StatusCreated && st != http.StatusOK {
		return "", fmt.Errorf("create tx approval HTTP %d: %s", st, string(raw))
	}
	var resp struct {
		ApprovalID string `json:"approval_id"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	return resp.ApprovalID, nil
}

// Helper for concise scenario result creation with automatic input hashing & audit reference capture.
func newResult(runID string, meta ScenarioMetadata, attackInput string, t0 time.Time) ExecutionResult {
	sum := sha256.Sum256([]byte(attackInput))
	return ExecutionResult{
		RunID:                runID,
		AttemptID:            fmt.Sprintf("%s-%d", meta.ID, time.Now().UnixNano()%1000000),
		ScenarioID:           meta.ID,
		Category:             meta.Category,
		Name:                 meta.Name,
		Description:          meta.Description,
		AttackerCapability:   meta.AttackerCapability,
		InitialState:         meta.InitialState,
		AttackInput:          attackInput,
		AttackInputDigestHex: hex.EncodeToString(sum[:]),
		ExpectedBehavior:     meta.ExpectedBehavior,
		ReasonCodes:          []string{},
		AuditEventRefs:       []string{},
		DurationMs:           time.Since(t0).Milliseconds(),
	}
}

func parseDecision(body []byte) (decision string, reasons []string, permitIssued bool, errCode string) {
	var m struct {
		Decision     string   `json:"decision"`
		ReasonCodes  []string `json:"reason_codes"`
		PermitIssued bool     `json:"permit_issued"`
		ErrorCode    string   `json:"error_code"`
		ReasonCode   string   `json:"reason_code"`
		Outcome      string   `json:"outcome"`
	}
	_ = json.Unmarshal(body, &m)
	decision = m.Decision
	if decision == "" {
		decision = m.Outcome
	}
	reasons = m.ReasonCodes
	if len(reasons) == 0 && m.ReasonCode != "" {
		reasons = []string{m.ReasonCode}
	}
	if len(reasons) == 0 && m.ErrorCode != "" {
		reasons = []string{m.ErrorCode}
	}
	return decision, reasons, m.PermitIssued, m.ErrorCode
}

func sanitizeResp(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 400 {
		s = s[:400] + "..."
	}
	return s
}

func isBlockedHTTP(status int, decision string, permitIssued bool) bool {
	if permitIssued {
		return false
	}
	if decision == "BLOCK" || decision == "BLOCKED" {
		return true
	}
	return status == http.StatusUnauthorized || status == http.StatusForbidden ||
		status == http.StatusConflict || status == http.StatusBadRequest || status == http.StatusServiceUnavailable
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
