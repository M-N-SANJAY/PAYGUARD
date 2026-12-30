package db_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/db"
)

const (
	testAppPW      = "pg_test_app_pw_12345"
	testWriterPW   = "pg_test_writer_pw_12345"
	testVerifierPW = "pg_test_verifier_pw_12345"
)

type testPGCluster struct {
	migratorDSN string
	appDSN      string
	writerDSN   string
	verifierDSN string
	migDir      string
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if st, err := os.Stat(filepath.Join(dir, "db", "migrations")); err == nil && st.IsDir() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate db/migrations from %s", dir)
		}
		dir = parent
	}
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
		candidate := filepath.Join(dir, name)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate, true
		}
		candidateExe := candidate + ".exe"
		if st, err := os.Stat(candidateExe); err == nil && !st.IsDir() {
			return candidateExe, true
		}
	}
	return "", false
}

func getFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func startCleanTestPostgres(t *testing.T) testPGCluster {
	t.Helper()
	root := findRepoRoot(t)
	migDir := filepath.Join(root, "db", "migrations")

	if envDSN := os.Getenv("PAYGUARD_TEST_MIGRATOR_DSN"); envDSN != "" {
		appDSN := os.Getenv("PAYGUARD_TEST_APP_DSN")
		writerDSN := os.Getenv("PAYGUARD_TEST_WRITER_DSN")
		verifierDSN := os.Getenv("PAYGUARD_TEST_VERIFIER_DSN")
		if appDSN == "" || writerDSN == "" || verifierDSN == "" {
			t.Fatalf("when PAYGUARD_TEST_MIGRATOR_DSN is set, PAYGUARD_TEST_APP_DSN, PAYGUARD_TEST_WRITER_DSN, and PAYGUARD_TEST_VERIFIER_DSN must also be set")
		}
		return testPGCluster{
			migratorDSN: envDSN,
			appDSN:      appDSN,
			writerDSN:   writerDSN,
			verifierDSN: verifierDSN,
			migDir:      migDir,
		}
	}

	initdb, ok1 := findPGBin("initdb")
	pgCtl, ok2 := findPGBin("pg_ctl")
	if !ok1 || !ok2 {
		t.Fatalf("PostgreSQL initdb/pg_ctl not found and PAYGUARD_TEST_MIGRATOR_DSN not set")
	}

	tmpDir := t.TempDir()
	dataDir := filepath.Join(tmpDir, "pgdata")
	logFile := filepath.Join(tmpDir, "postgres.log")
	port := getFreePort(t)

	initCmd := exec.Command(initdb, "-D", dataDir, "-U", "payguard_migrator", "--auth=trust", "--encoding=UTF8", "--locale=C")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	confPath := filepath.Join(dataDir, "postgresql.conf")
	extraConf := fmt.Sprintf("\nlisten_addresses = '127.0.0.1'\nport = %d\nfsync = off\n", port)
	f, err := os.OpenFile(confPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open postgresql.conf: %v", err)
	}
	if _, err := f.WriteString(extraConf); err != nil {
		_ = f.Close()
		t.Fatalf("write postgresql.conf: %v", err)
	}
	_ = f.Close()

	startCmd := exec.Command(pgCtl, "-D", dataDir, "-l", logFile, "-w", "start")
	startCmd.Stdin = nil
	startCmd.Stdout = nil
	startCmd.Stderr = nil
	if err := startCmd.Run(); err != nil {
		logBytes, _ := os.ReadFile(logFile)
		t.Fatalf("pg_ctl start failed: %v\nlog:\n%s", err, string(logBytes))
	}
	t.Cleanup(func() {
		stopCmd := exec.Command(pgCtl, "-D", dataDir, "-m", "immediate", "-w", "stop")
		stopCmd.Stdin = nil
		stopCmd.Stdout = nil
		stopCmd.Stderr = nil
		_ = stopCmd.Run()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	adminConn, err := pgx.Connect(ctx, fmt.Sprintf("postgres://payguard_migrator@127.0.0.1:%d/postgres?sslmode=disable", port))
	if err != nil {
		t.Fatalf("connect postgres db: %v", err)
	}
	if _, err := adminConn.Exec(ctx, "CREATE DATABASE payguard"); err != nil {
		_ = adminConn.Close(ctx)
		t.Fatalf("CREATE DATABASE payguard: %v", err)
	}
	_ = adminConn.Close(ctx)

	return testPGCluster{
		migratorDSN: fmt.Sprintf("postgres://payguard_migrator@127.0.0.1:%d/payguard?sslmode=disable", port),
		appDSN:      fmt.Sprintf("postgres://payguard_app:%s@127.0.0.1:%d/payguard?sslmode=disable", testAppPW, port),
		writerDSN:   fmt.Sprintf("postgres://payguard_audit_writer:%s@127.0.0.1:%d/payguard?sslmode=disable", testWriterPW, port),
		verifierDSN: fmt.Sprintf("postgres://payguard_audit_verifier:%s@127.0.0.1:%d/payguard?sslmode=disable", testVerifierPW, port),
		migDir:      migDir,
	}
}

func randomUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func hashByte(b byte) [32]byte {
	return sha256.Sum256([]byte{b})
}

func TestMigrationsUpIdempotentStatusAndDown(t *testing.T) {
	pg := startCleanTestPostgres(t)
	ctx := context.Background()
	migrator := db.NewMigrator(pg.migratorDSN, pg.migDir)

	applied, err := migrator.MigrateUp(ctx)
	if err != nil {
		t.Fatalf("first MigrateUp: %v", err)
	}
	if applied != 6 {
		t.Fatalf("expected 6 applied migrations, got %d", applied)
	}

	appliedAgain, err := migrator.MigrateUp(ctx)
	if err != nil {
		t.Fatalf("second MigrateUp: %v", err)
	}
	if appliedAgain != 0 {
		t.Fatalf("expected 0 applied on idempotent re-run, got %d", appliedAgain)
	}

	statuses, err := migrator.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(statuses) != 6 {
		t.Fatalf("expected 6 migration statuses, got %d", len(statuses))
	}
	for _, st := range statuses {
		if !st.Applied || st.Checksum == "" || st.AppliedAt == nil {
			t.Fatalf("unexpected migration status: %+v", st)
		}
	}

	if err := migrator.ConfigureRolePasswords(ctx, testAppPW, testWriterPW, testVerifierPW); err != nil {
		t.Fatalf("ConfigureRolePasswords: %v", err)
	}

	rolledBack, err := migrator.MigrateDown(ctx, 0)
	if err != nil {
		t.Fatalf("MigrateDown(0): %v", err)
	}
	if rolledBack != 6 {
		t.Fatalf("expected 6 rolled back, got %d", rolledBack)
	}

	reapplied, err := migrator.MigrateUp(ctx)
	if err != nil {
		t.Fatalf("re-apply MigrateUp: %v", err)
	}
	if reapplied != 6 {
		t.Fatalf("expected 6 re-applied, got %d", reapplied)
	}
}

func TestLeastPrivilegeRolesAndAuditImmutability(t *testing.T) {
	pg := startCleanTestPostgres(t)
	ctx := context.Background()
	migrator := db.NewMigrator(pg.migratorDSN, pg.migDir)
	if _, err := migrator.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	if err := migrator.ConfigureRolePasswords(ctx, testAppPW, testWriterPW, testVerifierPW); err != nil {
		t.Fatalf("ConfigureRolePasswords: %v", err)
	}

	appConn, err := pgx.Connect(ctx, pg.appDSN)
	if err != nil {
		t.Fatalf("connect payguard_app: %v", err)
	}
	defer appConn.Close(ctx)

	writerConn, err := pgx.Connect(ctx, pg.writerDSN)
	if err != nil {
		t.Fatalf("connect payguard_audit_writer: %v", err)
	}
	defer writerConn.Close(ctx)

	verifierConn, err := pgx.Connect(ctx, pg.verifierDSN)
	if err != nil {
		t.Fatalf("connect payguard_audit_verifier: %v", err)
	}
	defer verifierConn.Close(ctx)

	prev := hashByte(0x00)
	curr1 := hashByte(0x01)
	curr2 := hashByte(0x02)
	curr3 := hashByte(0x03)

	// payguard_app CANNOT directly INSERT, UPDATE, or DELETE audit_events.
	if _, err := appConn.Exec(ctx, `
		INSERT INTO audit_events (event_id, event_type, actor_type, canonical_event_json, prev_hash, curr_hash)
		VALUES ($1, 'DIRECT', 'AGENT', '{}'::jsonb, $2, $3)
	`, randomUUID(t), prev[:], curr1[:]); err == nil {
		t.Fatalf("payguard_app must not have direct INSERT on audit_events")
	}

	// payguard_app CAN append via SECURITY DEFINER function.
	var seq1 int64
	if err := appConn.QueryRow(ctx, `
		SELECT payguard_append_audit_event($1, 'PERMIT_ISSUED', 'AGENT', 'AGENT_001', 'MISSION_001', NULL, '{"ok":true}'::jsonb, ARRAY['OK'], $2, $3)
	`, randomUUID(t), prev[:], curr1[:]).Scan(&seq1); err != nil {
		t.Fatalf("payguard_app payguard_append_audit_event failed: %v", err)
	}
	if _, err := appConn.Exec(ctx, "UPDATE audit_events SET event_type = 'TAMPER' WHERE seq_no = $1", seq1); err == nil {
		t.Fatalf("payguard_app must not UPDATE audit_events")
	}
	if _, err := appConn.Exec(ctx, "DELETE FROM audit_events WHERE seq_no = $1", seq1); err == nil {
		t.Fatalf("payguard_app must not DELETE audit_events")
	}

	// payguard_audit_writer CAN INSERT and SELECT audit_events, CANNOT UPDATE/DELETE (trigger), CANNOT read sessions/users.
	if _, err := writerConn.Exec(ctx, `
		INSERT INTO audit_events (event_id, event_type, actor_type, canonical_event_json, prev_hash, curr_hash)
		VALUES ($1, 'WRITER_TEST', 'SYSTEM', '{}'::jsonb, $2, $3)
	`, randomUUID(t), curr1[:], curr2[:]); err != nil {
		t.Fatalf("payguard_audit_writer INSERT audit_events failed: %v", err)
	}
	var count int
	if err := writerConn.QueryRow(ctx, "SELECT COUNT(*) FROM audit_events").Scan(&count); err != nil || count != 2 {
		t.Fatalf("payguard_audit_writer SELECT audit_events failed: count=%d err=%v", count, err)
	}
	if _, err := writerConn.Exec(ctx, "UPDATE audit_events SET event_type = 'MUTATED'"); err == nil {
		t.Fatalf("audit_events immutability trigger must block UPDATE")
	}
	if _, err := writerConn.Exec(ctx, "DELETE FROM audit_events"); err == nil {
		t.Fatalf("audit_events immutability trigger must block DELETE")
	}
	if _, err := writerConn.Exec(ctx, "SELECT 1 FROM sessions"); err == nil {
		t.Fatalf("payguard_audit_writer must not read sessions")
	}
	if _, err := writerConn.Exec(ctx, "SELECT 1 FROM users"); err == nil {
		t.Fatalf("payguard_audit_writer must not read users")
	}

	// payguard_audit_verifier CAN SELECT audit_events/missions/permits, CANNOT write, CANNOT read secrets.
	if err := verifierConn.QueryRow(ctx, "SELECT COUNT(*) FROM audit_events").Scan(&count); err != nil || count != 2 {
		t.Fatalf("payguard_audit_verifier SELECT audit_events failed: count=%d err=%v", count, err)
	}
	if _, err := verifierConn.Exec(ctx, "SELECT COUNT(*) FROM missions"); err != nil {
		t.Fatalf("payguard_audit_verifier SELECT missions failed: %v", err)
	}
	if _, err := verifierConn.Exec(ctx, "SELECT COUNT(*) FROM permits"); err != nil {
		t.Fatalf("payguard_audit_verifier SELECT permits failed: %v", err)
	}
	if _, err := verifierConn.Exec(ctx, `
		INSERT INTO audit_events (event_id, event_type, actor_type, canonical_event_json, prev_hash, curr_hash)
		VALUES ($1, 'BAD', 'SYSTEM', '{}'::jsonb, $2, $3)
	`, randomUUID(t), curr2[:], curr3[:]); err == nil {
		t.Fatalf("payguard_audit_verifier must not INSERT audit_events")
	}
	if _, err := verifierConn.Exec(ctx, "SELECT 1 FROM sessions"); err == nil {
		t.Fatalf("payguard_audit_verifier must not read sessions")
	}
	if _, err := verifierConn.Exec(ctx, "SELECT 1 FROM users"); err == nil {
		t.Fatalf("payguard_audit_verifier must not read users")
	}
	if _, err := verifierConn.Exec(ctx, "SELECT 1 FROM webauthn_challenges"); err == nil {
		t.Fatalf("payguard_audit_verifier must not read webauthn_challenges")
	}
}

func TestPostgresRepositoryIdentityKeysNoncesAndAtomicHoldPermitTx(t *testing.T) {
	pg := startCleanTestPostgres(t)
	ctx := context.Background()
	migrator := db.NewMigrator(pg.migratorDSN, pg.migDir)
	if _, err := migrator.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	if err := migrator.ConfigureRolePasswords(ctx, testAppPW, testWriterPW, testVerifierPW); err != nil {
		t.Fatalf("ConfigureRolePasswords: %v", err)
	}

	repo, err := db.NewPostgresRepository(ctx, pg.appDSN, "admin-token-db-test")
	if err != nil {
		t.Fatalf("NewPostgresRepository: %v", err)
	}
	defer repo.Close()

	now := time.Now().UTC().Truncate(time.Microsecond)

	// 1. User + encrypted WebAuthn challenge single-use consumption + credential lifecycle.
	user, err := repo.CreateOrGetUserForRegistration(ctx, "owner@payguard.dev", "Owner User", now)
	if err != nil {
		t.Fatalf("CreateOrGetUserForRegistration: %v", err)
	}
	chalID := randomUUID(t)
	var nonce [12]byte
	nonce[0] = 0x42
	if err := repo.SaveWebAuthnChallenge(ctx, auth.WebAuthnChallengeRecord{
		ID:                   chalID,
		UserID:               user.ID,
		CeremonyType:         "REGISTRATION",
		ChallengeHash:        hashByte(0x10),
		EncryptedSessionData: []byte("encrypted-session-bytes"),
		SessionDataNonce:     nonce,
		EncryptionKeyID:      "enc-k1",
		EncryptionKeyVersion: 1,
		RPID:                 "localhost",
		CreatedAt:            now,
		ExpiresAt:            now.Add(3 * time.Minute),
	}); err != nil {
		t.Fatalf("SaveWebAuthnChallenge: %v", err)
	}
	if _, err := repo.ConsumeWebAuthnChallenge(ctx, chalID, "REGISTRATION", now); err != nil {
		t.Fatalf("ConsumeWebAuthnChallenge: %v", err)
	}
	if _, err := repo.ConsumeWebAuthnChallenge(ctx, chalID, "REGISTRATION", now); !errors.Is(err, auth.ErrChallengeConsumed) {
		t.Fatalf("expected ErrChallengeConsumed, got %v", err)
	}

	credID := randomUUID(t)
	if err := repo.CreateWebAuthnCredential(ctx, auth.WebAuthnCredentialRecord{
		ID:              credID,
		UserID:          user.ID,
		CredentialID:    []byte("raw-cred-id-bytes-123"),
		PublicKeyCOSE:   []byte("cose-pub-bytes"),
		AttestationType: "none",
		SignCount:       0,
		Transports:      []string{"internal"},
		UserVerified:    true,
		CreatedAt:       now,
	}); err != nil {
		t.Fatalf("CreateWebAuthnCredential: %v", err)
	}
	if err := repo.UpdateWebAuthnCredentialAfterLogin(ctx, credID, 5, false, false, true, now); err != nil {
		t.Fatalf("UpdateWebAuthnCredentialAfterLogin: %v", err)
	}
	creds, err := repo.ListActiveWebAuthnCredentials(ctx, user.ID)
	if err != nil || len(creds) != 1 || creds[0].SignCount != 5 {
		t.Fatalf("unexpected credentials: %+v err=%v", creds, err)
	}

	// 2. Sessions store hash ONLY (raw token never persisted).
	rawSessTok, sessHash, err := auth.GenerateSessionToken()
	if err != nil {
		t.Fatalf("GenerateSessionToken: %v", err)
	}
	sessID := randomUUID(t)
	if _, err := repo.CreateUserSession(ctx, auth.CreateSessionParams{
		SessionID:            sessID,
		UserID:               user.ID,
		TokenHash:            sessHash,
		AuthMethod:           "WEBAUTHN_PASSKEY",
		WebAuthnCredentialID: &credID,
		CreatedAt:            now,
		ExpiresAt:            now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	var storedHash []byte
	if err := repo.Pool().QueryRow(ctx, "SELECT token_hash FROM sessions WHERE id = $1", sessID).Scan(&storedHash); err != nil {
		t.Fatalf("select token_hash: %v", err)
	}
	if !bytes.Equal(storedHash, sessHash[:]) || bytes.Contains(storedHash, []byte(rawSessTok)) {
		t.Fatalf("sessions table must store only SHA-256 token hash")
	}
	if _, err := repo.AuthenticateUserSession(ctx, sessHash, now); err != nil {
		t.Fatalf("AuthenticateUserSession: %v", err)
	}
	_, rotHash, _ := auth.GenerateSessionToken()
	rotID := randomUUID(t)
	if _, err := repo.RotateUserSession(ctx, sessID, rotID, rotHash, now, now.Add(10*time.Minute)); err != nil {
		t.Fatalf("RotateUserSession: %v", err)
	}
	if _, err := repo.AuthenticateUserSession(ctx, sessHash, now); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("old rotated session must be revoked, got %v", err)
	}
	if err := repo.RevokeUserSession(ctx, rotID, user.ID, "logout", now); err != nil {
		t.Fatalf("RevokeUserSession: %v", err)
	}
	if _, err := repo.RevokeWebAuthnCredential(ctx, user.ID, credID, "lost", now); err != nil {
		t.Fatalf("RevokeWebAuthnCredential: %v", err)
	}
	if active, err := repo.ListActiveWebAuthnCredentials(ctx, user.ID); err != nil || len(active) != 0 {
		t.Fatalf("expected 0 active creds after revoke, got %d err=%v", len(active), err)
	}

	// 3. Agent + Ed25519 key lifecycle + persistent atomic nonce replay protection.
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	pub3, _, _ := ed25519.GenerateKey(rand.Reader)
	_, k1, err := repo.RegisterAgent(ctx, auth.RegisterAgentParams{
		AgentID:               "AGENT_DB_1",
		OwnerUserID:           &user.ID,
		DisplayName:           "DB Test Agent",
		RequestedCapabilities: []string{auth.CapabilityPaymentsCreate},
		RequireEd25519:        true,
		InitialKeyID:          "db-k1",
		InitialPublicKey:      pub1,
		RegisteredAt:          now,
	})
	if err != nil || k1.KeyVersion != 1 {
		t.Fatalf("RegisterAgent: %v k1=%+v", err, k1)
	}
	if _, err := repo.AddAgentKey(ctx, "AGENT_DB_1", "db-k2", pub2, now); err != nil {
		t.Fatalf("AddAgentKey: %v", err)
	}
	if _, err := repo.RotateAgentKey(ctx, "AGENT_DB_1", "db-k1", "db-k3", pub3, now); err != nil {
		t.Fatalf("RotateAgentKey: %v", err)
	}
	if _, oldRec, err := repo.GetAgentAndKey(ctx, "AGENT_DB_1", "db-k1"); err != nil || oldRec.Status != "REVOKED" {
		t.Fatalf("rotated key db-k1 must be REVOKED, got %+v err=%v", oldRec, err)
	}
	if _, err := repo.RevokeAgentKey(ctx, "AGENT_DB_1", "db-k2", "retired", now); err != nil {
		t.Fatalf("RevokeAgentKey: %v", err)
	}

	nonceRec := auth.NonceRecord{
		AgentID:          "AGENT_DB_1",
		KeyID:            "db-k3",
		Nonce:            "unique-nonce-0001",
		HTTPMethod:       "POST",
		RequestPath:      "/v1/payments/authorize",
		BodySHA256:       hashByte(0xaa),
		RequestTimestamp: now,
		ExpiresAt:        now.Add(10 * time.Minute),
	}
	okFirst, err := repo.ConsumeAgentNonce(ctx, nonceRec)
	if err != nil || !okFirst {
		t.Fatalf("first ConsumeAgentNonce must succeed: ok=%v err=%v", okFirst, err)
	}
	okReplay, err := repo.ConsumeAgentNonce(ctx, nonceRec)
	if err != nil || okReplay {
		t.Fatalf("replayed ConsumeAgentNonce must return false: ok=%v err=%v", okReplay, err)
	}

	// 4. Atomic Mission hold + permit + AP2 leaf consumption + audit append.
	err = repo.CreateMissionWithVersionTx(ctx,
		auth.MissionRecord{
			MissionID:                       "MISSION_DB_1",
			OwnerUserID:                     user.ID,
			AgentID:                         "AGENT_DB_1",
			Purpose:                         "concert ticket",
			CurrentVersion:                  1,
			Status:                          "ACTIVE",
			Currency:                        "INR",
			MaxItemPricePaise:               100000,
			MaxTotalPaise:                   100000,
			MaxQtyPerTx:                     2,
			MaxTotalQty:                     2,
			VerifiedMerchantsOnly:           true,
			FirstTimeMerchantRequiresApprov: true,
			MaxPriceDriftBps:                300,
			FeePolicy:                       "DISCLOSED_ONLY",
			VelocityWindowSecs:              60,
			VelocityAskAfter:                2,
			VelocityBlockAfter:              5,
			ValidFrom:                       now.Add(-1 * time.Hour),
			ExpiresAt:                       now.Add(1 * time.Hour),
			PermitTTLSecs:                   120,
			RequireAP2Evidence:              true,
		},
		auth.MissionVersionRecord{
			MissionID:             "MISSION_DB_1",
			Version:               1,
			CanonicalMissionJSON:  []byte(`{"mission_id":"MISSION_DB_1"}`),
			CanonicalDigestSHA256: hashByte(0x55),
		},
	)
	if err != nil {
		t.Fatalf("CreateMissionWithVersionTx: %v", err)
	}

	ap2Leaf := "ap2_leaf_sha256_unique_1"
	seq, err := repo.ReserveMissionHoldAndInsertPermitTx(ctx, auth.AtomicHoldAndPermitParams{
		AttemptID:                randomUUID(t),
		TxID:                     "TX_DB_1",
		AgentID:                  "AGENT_DB_1",
		IdempotencyKey:           "IDEM_DB_1",
		RequestFingerprintSHA256: hashByte(0x21),
		MissionID:                "MISSION_DB_1",
		MissionVersion:           1,
		MerchantID:               "MERCHANT_AMAZON_IN",
		PayeeID:                  "PAYEE_AMAZON_IN_001",
		CheckoutHash:             "chk_db_1",
		AmountPaise:              60000,
		Quantity:                 1,
		Currency:                 "INR",
		AP2ClosedLeafHash:        &ap2Leaf,
		PermitID:                 "PRM_DB_1",
		PermitCanonicalDigest:    hashByte(0x22),
		PermitHMACTag:            hashByte(0x23),
		PermitSigningKeyID:       "permit-v1",
		Now:                      now,
		PermitExpiresAt:          now.Add(2 * time.Minute),
		AuditEventID:             randomUUID(t),
		AuditEventType:           "PERMIT_ISSUED",
		AuditEventJSON:           []byte(`{"tx_id":"TX_DB_1"}`),
		AuditPrevHash:            hashByte(0x00),
		AuditCurrHash:            hashByte(0x91),
		ReasonCodes:              []string{"ALLOW"},
	})
	if err != nil || seq <= 0 {
		t.Fatalf("ReserveMissionHoldAndInsertPermitTx(1): seq=%d err=%v", seq, err)
	}

	// Over-budget hold rejected atomically.
	_, err = repo.ReserveMissionHoldAndInsertPermitTx(ctx, auth.AtomicHoldAndPermitParams{
		AttemptID:                randomUUID(t),
		TxID:                     "TX_DB_OVER",
		AgentID:                  "AGENT_DB_1",
		IdempotencyKey:           "IDEM_DB_OVER",
		RequestFingerprintSHA256: hashByte(0x31),
		MissionID:                "MISSION_DB_1",
		MissionVersion:           1,
		MerchantID:               "MERCHANT_AMAZON_IN",
		PayeeID:                  "PAYEE_AMAZON_IN_001",
		CheckoutHash:             "chk_db_over",
		AmountPaise:              50000,
		Quantity:                 1,
		Currency:                 "INR",
		PermitID:                 "PRM_DB_OVER",
		PermitCanonicalDigest:    hashByte(0x32),
		PermitHMACTag:            hashByte(0x33),
		PermitSigningKeyID:       "permit-v1",
		Now:                      now,
		PermitExpiresAt:          now.Add(2 * time.Minute),
		AuditEventID:             randomUUID(t),
		AuditEventType:           "PERMIT_ISSUED",
		AuditEventJSON:           []byte(`{"tx_id":"TX_DB_OVER"}`),
		AuditPrevHash:            hashByte(0x91),
		AuditCurrHash:            hashByte(0x92),
	})
	if !errors.Is(err, auth.ErrMissionHoldRejected) {
		t.Fatalf("over-budget hold must return ErrMissionHoldRejected, got %v", err)
	}

	// Duplicate AP2 leaf fails and rolls back the mission hold atomically.
	_, err = repo.ReserveMissionHoldAndInsertPermitTx(ctx, auth.AtomicHoldAndPermitParams{
		AttemptID:                randomUUID(t),
		TxID:                     "TX_DB_DUP_AP2",
		AgentID:                  "AGENT_DB_1",
		IdempotencyKey:           "IDEM_DB_DUP_AP2",
		RequestFingerprintSHA256: hashByte(0x41),
		MissionID:                "MISSION_DB_1",
		MissionVersion:           1,
		MerchantID:               "MERCHANT_AMAZON_IN",
		PayeeID:                  "PAYEE_AMAZON_IN_001",
		CheckoutHash:             "chk_db_dup",
		AmountPaise:              10000,
		Quantity:                 1,
		Currency:                 "INR",
		AP2ClosedLeafHash:        &ap2Leaf,
		PermitID:                 "PRM_DB_DUP_AP2",
		PermitCanonicalDigest:    hashByte(0x42),
		PermitHMACTag:            hashByte(0x43),
		PermitSigningKeyID:       "permit-v1",
		Now:                      now,
		PermitExpiresAt:          now.Add(2 * time.Minute),
		AuditEventID:             randomUUID(t),
		AuditEventType:           "PERMIT_ISSUED",
		AuditEventJSON:           []byte(`{"tx_id":"TX_DB_DUP_AP2"}`),
		AuditPrevHash:            hashByte(0x91),
		AuditCurrHash:            hashByte(0x93),
	})
	if err == nil {
		t.Fatalf("duplicate AP2 leaf must fail transaction")
	}

	var heldPaise int64
	if err := repo.Pool().QueryRow(ctx, "SELECT held_paise FROM missions WHERE mission_id = 'MISSION_DB_1'").Scan(&heldPaise); err != nil {
		t.Fatalf("query held_paise: %v", err)
	}
	if heldPaise != 60000 {
		t.Fatalf("rollback failed: expected held_paise=60000, got %d", heldPaise)
	}
}
