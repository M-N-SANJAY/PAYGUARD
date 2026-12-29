package server_test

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
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/payguard/gateway/internal/audit"
	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/crypto"
	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/provider"
	"github.com/payguard/gateway/internal/recovery"
	"github.com/payguard/gateway/internal/server"
	"github.com/payguard/gateway/internal/testpg"
	pgwebauthn "github.com/payguard/gateway/internal/webauthn"
	"github.com/payguard/gateway/internal/worker"
)

type durableEnv struct {
	t            *testing.T
	root         string
	pg           *testpg.Cluster
	km           *crypto.KeyManager
	repo         *db.PostgresRepository
	verifierPool *pgxpool.Pool
	wc           *worker.Client
	prov         *provider.MockProvider
	anchor       *audit.AnchorService
	auditVer     *audit.Verifier
	ckptSigner   *audit.CheckpointSigner
	ckptStore    *audit.LocalFileCheckpointStore
	waSvc        *pgwebauthn.Service
	srv          *server.Server
	ts           *httptest.Server
	nowMu        sync.RWMutex
	nowVal       time.Time
	secCfg       server.SecurityConfig
}

func makeTestKM(t *testing.T) *crypto.KeyManager {
	t.Helper()
	mk := func(p crypto.KeyPurpose, prefix string) *crypto.KeyRing {
		r, err := crypto.GenerateEphemeralKeyRing(p, prefix, 1)
		if err != nil {
			t.Fatalf("keygen: %v", err)
		}
		return r
	}
	return &crypto.KeyManager{
		Mode:              crypto.ModeDevelopment,
		AgentAuthKeys:     mk(crypto.PurposeAgentAuth, "b2-agt"),
		ApprovalSignKeys:  mk(crypto.PurposeApprovalSign, "b2-appr"),
		PermitSignKeys:    mk(crypto.PurposePermitSign, "b2-pmt"),
		DataEncryptionKey: mk(crypto.PurposeDataEncryption, "b2-enc"),
	}
}

func newDurableEnv(t *testing.T, secCfg server.SecurityConfig, withPython bool) *durableEnv {
	t.Helper()
	root := findRepoRoot(t)
	pg := testpg.Start(t)
	km := makeTestKM(t)
	ctx := context.Background()

	repo, err := db.NewPostgresRepository(ctx, pg.AppDSN, testAdminToken)
	if err != nil {
		t.Fatalf("NewPostgresRepository: %v", err)
	}
	verifierPool, err := pgxpool.New(ctx, pg.VerifierDSN)
	if err != nil {
		repo.Close()
		t.Fatalf("verifier pool: %v", err)
	}
	ckptSigner, err := audit.GenerateEphemeralCheckpointSigner("b2-ckpt-v1")
	if err != nil {
		t.Fatalf("ckpt signer: %v", err)
	}
	ckptStore, err := audit.NewLocalFileCheckpointStore(filepath.Join(t.TempDir(), "ckpt.ndjson"))
	if err != nil {
		t.Fatalf("ckpt store: %v", err)
	}
	env := &durableEnv{
		t:            t,
		root:         root,
		pg:           pg,
		km:           km,
		repo:         repo,
		verifierPool: verifierPool,
		prov:         provider.NewMockProvider(provider.ModeApprove),
		ckptSigner:   ckptSigner,
		ckptStore:    ckptStore,
		nowVal:       time.Now().UTC(),
		secCfg:       secCfg,
	}
	env.startGateway(withPython)
	t.Cleanup(func() {
		if env.ts != nil {
			env.ts.Close()
		}
		if env.wc != nil {
			_ = env.wc.Close()
		}
		env.verifierPool.Close()
		env.repo.Close()
	})
	return env
}

func (e *durableEnv) now() time.Time {
	e.nowMu.RLock()
	defer e.nowMu.RUnlock()
	return e.nowVal
}

func (e *durableEnv) advanceTime(d time.Duration) {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	e.nowVal = e.nowVal.Add(d)
}

func (e *durableEnv) startGateway(withPython bool) {
	e.t.Helper()
	wcfg := worker.Config{
		WorkerBin:     workerBinPath(e.t, e.root),
		WorkspaceRoot: e.root,
		ProviderMode:  "approve",
		EnvOverrides:  e.km.WorkerEnvOverrides(),
		CallTimeout:   30 * time.Second,
		Stderr:        io.Discard,
	}
	if withPython {
		wcfg.PythonBin = pythonBinPath(e.t, e.root)
	}
	wc, err := worker.Start(wcfg)
	if err != nil {
		e.t.Fatalf("worker.Start: %v", err)
	}
	e.wc = wc

	waSvc, err := pgwebauthn.NewService(pgwebauthn.Config{
		RPID:          "localhost",
		RPDisplayName: "PAYGUARD",
		RPOrigins:     []string{"http://localhost:5173"},
		SessionTTL:    10 * time.Minute,
		ChallengeTTL:  3 * time.Minute,
	}, e.repo, e.km)
	if err != nil {
		e.t.Fatalf("webauthn.NewService: %v", err)
	}
	e.waSvc = waSvc
	e.auditVer = audit.NewVerifier(e.verifierPool, e.ckptStore, e.ckptSigner.PublicKey())
	e.anchor = audit.NewAnchorService(e.auditVer, e.ckptSigner, e.ckptStore, time.Minute)

	srv, err := server.NewWithOptions(e.repo, e.wc, nil, server.Options{
		KeyManager:      e.km,
		WebAuthn:        waSvc,
		AgentSigMaxSkew: 60 * time.Second,
		NowFunc:         e.now,
		Provider:        e.prov,
		AnchorService:   e.anchor,
		AuditVerifier:   e.auditVer,
		Security:        e.secCfg,
	})
	if err != nil {
		e.t.Fatalf("server.NewWithOptions: %v", err)
	}
	e.srv = srv
	e.ts = httptest.NewServer(srv.Handler())
}

// restart terminates the HTTP gateway & Rust worker and launches brand-new instances against the SAME PostgreSQL DB.
func (e *durableEnv) restart(withPython bool) {
	e.t.Helper()
	if e.ts != nil {
		e.ts.Close()
		e.ts = nil
	}
	if e.wc != nil {
		_ = e.wc.Close()
		e.wc = nil
	}
	// Fresh pool simulates a brand-new OS process connecting to durable PostgreSQL.
	e.repo.Close()
	repo, err := db.NewPostgresRepository(context.Background(), e.pg.AppDSN, testAdminToken)
	if err != nil {
		e.t.Fatalf("reconnect repo: %v", err)
	}
	e.repo = repo
	e.startGateway(withPython)
}

func (e *durableEnv) doJSON(method, path, bearer string, body any) (int, map[string]any, string) {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, r)
	if err != nil {
		e.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("http %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m, string(raw)
}

func (e *durableEnv) createUserSession(username string) (userID, token string) {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.repo.CreateOrGetUserForRegistration(ctx, username, username, e.now())
	if err != nil {
		e.t.Fatalf("create user %s: %v", username, err)
	}
	var raw [24]byte
	_, _ = rand.Read(raw[:])
	tok := "pg_sess_" + base64.RawURLEncoding.EncodeToString(raw[:])
	tokHash := sha256.Sum256([]byte(tok))
	var idBytes [16]byte
	_, _ = rand.Read(idBytes[:])
	idBytes[6] = (idBytes[6] & 0x0f) | 0x40
	idBytes[8] = (idBytes[8] & 0x3f) | 0x80
	sessID := fmt.Sprintf("%x-%x-%x-%x-%x", idBytes[0:4], idBytes[4:6], idBytes[6:8], idBytes[8:10], idBytes[10:16])
	_, err = e.repo.CreateUserSession(ctx, auth.CreateSessionParams{
		SessionID:  sessID,
		UserID:     u.ID,
		TokenHash:  tokHash,
		AuthMethod: "WEBAUTHN_PASSKEY",
		CreatedAt:  e.now(),
		ExpiresAt:  e.now().Add(10 * time.Minute),
	})
	if err != nil {
		e.t.Fatalf("create session: %v", err)
	}
	return u.ID, tok
}

func (e *durableEnv) registerAgent(agentID string) string {
	e.t.Helper()
	st, body, raw := e.doJSON(http.MethodPost, "/v1/agents/register", testAdminToken, map[string]any{
		"agent_id":               agentID,
		"display_name":           agentID,
		"requested_capabilities": []string{"payments:create"},
	})
	if st != http.StatusCreated {
		e.t.Fatalf("register agent %s failed (%d): %s", agentID, st, raw)
	}
	return body["agent_credential"].(string)
}

func (e *durableEnv) onboardMerchant(merchantID, domain, payeeID, keyID string) ed25519.PrivateKey {
	e.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		e.t.Fatalf("merchant keygen: %v", err)
	}
	st, _, raw := e.doJSON(http.MethodPost, "/v1/merchants", testAdminToken, map[string]any{
		"merchant_id":         merchantID,
		"display_name":        merchantID,
		"canonical_domain":    domain,
		"allowed_subdomains":  []string{"www." + domain},
		"registered_payee_id": payeeID,
		"verification_status": "VERIFIED",
		"ed25519_key_id":      keyID,
		"ed25519_public_key":  hex.EncodeToString(pub),
	})
	if st != http.StatusCreated {
		e.t.Fatalf("onboard merchant failed (%d): %s", st, raw)
	}
	return priv
}

func (e *durableEnv) createApproveMission(userTok, missionID, agentID string, maxItem, maxTotal int64, maxQtyPerTx, maxTotalQty int32) map[string]any {
	e.t.Helper()
	st, m, raw := e.doJSON(http.MethodPost, "/v1/missions", userTok, map[string]any{
		"mission_id":           missionID,
		"agent_id":             agentID,
		"purpose":              "Batch 2 test mission",
		"currency":             "INR",
		"max_item_price_paise": maxItem,
		"max_total_paise":      maxTotal,
		"max_qty_per_tx":       maxQtyPerTx,
		"max_total_qty":        maxTotalQty,
		"require_seller_quote": true,
		"expires_in_seconds":   3600,
	})
	if st != http.StatusCreated {
		e.t.Fatalf("create mission failed (%d): %s", st, raw)
	}
	st, m, raw = e.doJSON(http.MethodPost, "/v1/missions/"+missionID+"/approve", userTok, map[string]any{
		"expected_version":    int(m["current_version"].(float64)),
		"expected_digest_hex": m["current_digest_hex"].(string),
	})
	if st != http.StatusOK {
		e.t.Fatalf("approve mission failed (%d): %s", st, raw)
	}
	return m
}

func (e *durableEnv) grantCap(agentID, missionID string, expSecs int64) {
	e.t.Helper()
	st, _, raw := e.doJSON(http.MethodPost, "/v1/agents/"+agentID+"/capabilities/grant", testAdminToken, map[string]any{
		"mission_id":         missionID,
		"scope":              "payments:create",
		"expires_in_seconds": expSecs,
	})
	if st != http.StatusCreated {
		e.t.Fatalf("grant cap failed (%d): %s", st, raw)
	}
}

func signQuote(t *testing.T, priv ed25519.PrivateKey, keyID, quoteID, merchantID, domain, payeeID string, unitPaise uint64, qty uint32, issuedAt, expiresAt int64) (map[string]any, string) {
	t.Helper()
	total := unitPaise * uint64(qty)
	payload := crypto.CanonicalSellerQuotePayloadV1{
		SchemaVersion:  crypto.CanonicalSellerQuoteV1,
		SigningKeyID:   keyID,
		QuoteID:        quoteID,
		MerchantID:     merchantID,
		CheckoutDomain: domain,
		PayeeID:        payeeID,
		Currency:       "INR",
		LineItems: []crypto.CanonicalSellerQuoteLineItem{
			{ItemID: "ITEM-1", Title: "Ticket", Quantity: qty, UnitPricePaise: unitPaise},
		},
		PriceBreakdown: crypto.CanonicalSellerQuoteBreakdown{
			ItemsSubtotalPaise: total,
			Fees:               []crypto.CanonicalSellerQuoteFee{},
			FinalPayablePaise:  total,
		},
		TotalPaise:      total,
		IssuedAtUnixTS:  issuedAt,
		ExpiresAtUnixTS: expiresAt,
	}
	canon, err := crypto.CanonicalMarshal(payload)
	if err != nil {
		t.Fatalf("CanonicalMarshal quote: %v", err)
	}
	digest := sha256.Sum256(canon)
	sig := ed25519.Sign(priv, canon)
	quote := map[string]any{
		"payload": map[string]any{
			"quote_id":        quoteID,
			"merchant_id":     merchantID,
			"checkout_domain": domain,
			"payee_id":        payeeID,
			"currency":        "INR",
			"line_items": []map[string]any{
				{"item_id": "ITEM-1", "title": "Ticket", "quantity": qty, "unit_price_paise": unitPaise},
			},
			"price_breakdown": map[string]any{
				"items_subtotal_paise": total,
				"tax_paise":            0,
				"shipping_paise":       0,
				"fees":                 []any{},
				"discount_paise":       0,
				"final_payable_paise":  total,
			},
			"total_paise":        total,
			"issued_at_unix_ts":  issuedAt,
			"expires_at_unix_ts": expiresAt,
		},
		"signing_key_id": keyID,
		"signature_hex":  hex.EncodeToString(sig),
	}
	return quote, hex.EncodeToString(digest[:])
}

func makeAuthBody(txID, idemKey, missionID string, missionVer int, merchantID, domain, payeeID string, unitPaise uint64, qty uint32, checkoutHash string, sellerQuote map[string]any) map[string]any {
	total := unitPaise * uint64(qty)
	body := map[string]any{
		"tx_id":                    txID,
		"idempotency_key":          idemKey,
		"mission_id":               missionID,
		"expected_mission_version": missionVer,
		"merchant_id":              merchantID,
		"checkout_domain":          domain,
		"payee_id":                 payeeID,
		"currency":                 "INR",
		"expected_total_paise":     total,
		"line_items": []map[string]any{
			{"item_id": "ITEM-1", "title": "Ticket", "quantity": qty, "unit_price_paise": unitPaise},
		},
		"price_breakdown": map[string]any{
			"items_subtotal_paise": total,
			"tax_paise":            0,
			"shipping_paise":       0,
			"fees":                 []any{},
			"discount_paise":       0,
			"final_payable_paise":  total,
		},
		"checkout_hash": checkoutHash,
	}
	if sellerQuote != nil {
		body["seller_quote"] = sellerQuote
	}
	return body
}

func hasReason(body map[string]any, want string) bool {
	arr, ok := body["reason_codes"].([]any)
	if !ok {
		return false
	}
	for _, x := range arr {
		if fmt.Sprint(x) == want {
			return true
		}
	}
	return false
}

// Mandatory Test #1: 100 concurrent requests against a two-purchase Mission.
func TestBatch2_01_100ConcurrentRequestsTwoPurchaseMission(t *testing.T) {
	e := newDurableEnv(t, server.SecurityConfig{}, false)
	_, userTok := e.createUserSession("alice")
	agentTok := e.registerAgent("AGT_CONC")
	mKey := e.onboardMerchant("MERCH_AMZ", "amazon.in", "PAYEE_AMZ", "mk-1")
	e.createApproveMission(userTok, "MIS_CONC", "AGT_CONC", 50000, 100000, 1, 2)
	e.grantCap("AGT_CONC", "MIS_CONC", 3600)

	const totalReqs = 100
	var allowCount, blockCount atomic.Int32
	permits := make(chan string, totalReqs)
	startCh := make(chan struct{})
	var wg sync.WaitGroup

	for i := 0; i < totalReqs; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			nowUnix := e.now().Unix()
			q, ch := signQuote(t, mKey, "mk-1", fmt.Sprintf("QT_%d", idx), "MERCH_AMZ", "https://amazon.in", "PAYEE_AMZ", 50000, 1, nowUnix-10, nowUnix+300)
			body := makeAuthBody(fmt.Sprintf("TX_CONC_%d", idx), fmt.Sprintf("ID_CONC_%d", idx), "MIS_CONC", 1, "MERCH_AMZ", "https://amazon.in", "PAYEE_AMZ", 50000, 1, ch, q)
			<-startCh
			st, resp, raw := e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, body)
			if st != http.StatusOK {
				t.Errorf("req %d unexpected HTTP %d: %s", idx, st, raw)
				return
			}
			switch fmt.Sprint(resp["decision"]) {
			case "ALLOW":
				allowCount.Add(1)
				if p, ok := resp["permit"].(map[string]any); ok {
					permits <- fmt.Sprint(p["permit_id"])
				}
			case "BLOCK":
				blockCount.Add(1)
			default:
				t.Errorf("req %d unexpected decision: %s", idx, raw)
			}
		}(i)
	}
	close(startCh)
	wg.Wait()
	close(permits)

	if allowCount.Load() != 2 || blockCount.Load() != 98 {
		t.Fatalf("expected exactly 2 ALLOW and 98 BLOCK, got allow=%d block=%d", allowCount.Load(), blockCount.Load())
	}
	seen := map[string]bool{}
	for pid := range permits {
		if seen[pid] {
			t.Fatalf("duplicate permit issued: %s", pid)
		}
		seen[pid] = true
	}
	if len(seen) != 2 {
		t.Fatalf("expected 2 unique permits, got %d", len(seen))
	}

	mv, err := e.repo.GetMission(context.Background(), "MIS_CONC")
	if err != nil {
		t.Fatalf("GetMission: %v", err)
	}
	if mv.SpentPaise+mv.HeldPaise != 100000 || mv.QtyBought+mv.QtyHeld != 2 || mv.HeldPaise < 0 || mv.QtyHeld < 0 {
		t.Fatalf("invariant violation: %+v", mv)
	}
	rep, err := e.auditVer.Verify(context.Background())
	if err != nil || !rep.Valid {
		t.Fatalf("audit chain invalid after concurrency stress: err=%v rep=%+v", err, rep)
	}
}

// Mandatory Tests #2 - #12: duplicate tx_id, mission modification, old permit, revocation, cap expiry/revocation, quote tampering, payee substitution, expired quote, revoked/rotated merchant key, duplicate dispatch.
func TestBatch2_02to12_CoreIntegrityAndQuoteEnforcement(t *testing.T) {
	e := newDurableEnv(t, server.SecurityConfig{}, false)
	_, userTok := e.createUserSession("bob")
	agentTok := e.registerAgent("AGT_INT")
	mKey1 := e.onboardMerchant("MERCH_INT", "amazon.in", "PAYEE_INT", "mk-v1")
	e.createApproveMission(userTok, "MIS_INT", "AGT_INT", 50000, 300000, 2, 10)
	e.grantCap("AGT_INT", "MIS_INT", 3600)

	nowUnix := e.now().Unix()
	qValid, chValid := signQuote(t, mKey1, "mk-v1", "QT_1", "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, nowUnix-10, nowUnix+300)

	// Authorize baseline valid tx
	st, resp, raw := e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_BASE_1", "ID_BASE_1", "MIS_INT", 1, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chValid, qValid))
	if st != 200 || resp["decision"] != "ALLOW" {
		t.Fatalf("baseline authorize failed (%d): %s", st, raw)
	}

	// #2: Duplicate tx_id with a brand-new idempotency key
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_BASE_1", "ID_BASE_NEW", "MIS_INT", 1, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chValid, qValid))
	if st != 200 || resp["decision"] != "BLOCK" || !hasReason(resp, "DUPLICATE_TX_ID") {
		t.Fatalf("#2 FAIL: expected BLOCK(DUPLICATE_TX_ID), got (%d): %s", st, raw)
	}

	// #8: Modified seller quote
	qTampered, chT := signQuote(t, mKey1, "mk-v1", "QT_TAMP", "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, nowUnix-10, nowUnix+300)
	qTampered["payload"].(map[string]any)["total_paise"] = 100
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_TAMP", "ID_TAMP", "MIS_INT", 1, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chT, qTampered))
	if st != 200 || resp["decision"] != "BLOCK" || !hasReason(resp, "SELLER_QUOTE_INVALID_SIGNATURE") {
		t.Fatalf("#8 FAIL: expected SELLER_QUOTE_INVALID_SIGNATURE, got (%d): %s", st, raw)
	}

	// #9: Payee substitution
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_PAYEE_SUB", "ID_PAYEE_SUB", "MIS_INT", 1, "MERCH_INT", "https://amazon.in", "PAYEE_ATTACKER", 50000, 1, chValid, qValid))
	if st != 200 || resp["decision"] != "BLOCK" || !hasReason(resp, "PAYEE_MISMATCH") {
		t.Fatalf("#9 FAIL: expected PAYEE_MISMATCH, got (%d): %s", st, raw)
	}

	// #10: Expired seller quote
	qExp, chExp := signQuote(t, mKey1, "mk-v1", "QT_EXP", "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, nowUnix-120, nowUnix-1)
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_EXPQ", "ID_EXPQ", "MIS_INT", 1, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chExp, qExp))
	if st != 200 || resp["decision"] != "BLOCK" || !hasReason(resp, "SELLER_QUOTE_EXPIRED") {
		t.Fatalf("#10 FAIL: expected SELLER_QUOTE_EXPIRED, got (%d): %s", st, raw)
	}

	// #12: Dispatch once succeeds, duplicate dispatch blocked (1 provider call)
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_BASE_1/dispatch", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "PROVIDER_AUTHORIZED" || e.prov.AuthorizeCalls() != 1 {
		t.Fatalf("first dispatch failed (%d calls=%d): %s", st, e.prov.AuthorizeCalls(), raw)
	}
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_BASE_1/dispatch", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "BLOCKED" || e.prov.AuthorizeCalls() != 1 {
		t.Fatalf("#12 FAIL: duplicate dispatch must block with 1 call, got (%d calls=%d): %s", st, e.prov.AuthorizeCalls(), raw)
	}

	// #11: Rotate merchant key -> old retired key blocked, new active key succeeds; then revoke new key -> blocked.
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	st, _, raw = e.doJSON(http.MethodPost, "/v1/merchants/MERCH_INT/keys/rotate", testAdminToken, map[string]any{
		"old_key_id":             "mk-v1",
		"new_key_id":             "mk-v2",
		"new_ed25519_public_key": hex.EncodeToString(pub2),
	})
	if st != 200 {
		t.Fatalf("rotate merchant key failed (%d): %s", st, raw)
	}
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_OLD_KEY", "ID_OLD_KEY", "MIS_INT", 1, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chValid, qValid))
	if st != 200 || resp["decision"] != "BLOCK" || !hasReason(resp, "MERCHANT_KEY_REVOKED") {
		t.Fatalf("#11 FAIL: retired key must be rejected, got (%d): %s", st, raw)
	}
	qV2, chV2 := signQuote(t, priv2, "mk-v2", "QT_V2", "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, nowUnix-10, nowUnix+300)
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_NEW_KEY", "ID_NEW_KEY", "MIS_INT", 1, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chV2, qV2))
	if st != 200 || resp["decision"] != "ALLOW" {
		t.Fatalf("#11 FAIL: rotated active key should succeed, got (%d): %s", st, raw)
	}

	// #3 & #4: Modify Mission after approval -> v2 DRAFT, old v1 permit TX_NEW_KEY cannot dispatch (0 new provider calls).
	st, mMod, raw := e.doJSON(http.MethodPatch, "/v1/missions/MIS_INT", userTok, map[string]any{"max_total_paise": 400000})
	if st != 200 || int(mMod["current_version"].(float64)) != 2 || mMod["status"] != "DRAFT" {
		t.Fatalf("#3 FAIL: modify mission expected v2 DRAFT, got (%d): %s", st, raw)
	}
	callsBefore := e.prov.AuthorizeCalls()
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_NEW_KEY/dispatch", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "BLOCKED" || e.prov.AuthorizeCalls() != callsBefore {
		t.Fatalf("#4 FAIL: old permit must not dispatch after mission modification, got (%d calls=%d/%d): %s", st, e.prov.AuthorizeCalls(), callsBefore, raw)
	}

	// Re-approve v2, revoke merchant key -> blocked.
	st, _, raw = e.doJSON(http.MethodPost, "/v1/missions/MIS_INT/approve", userTok, map[string]any{
		"expected_version":    2,
		"expected_digest_hex": mMod["current_digest_hex"].(string),
	})
	if st != 200 {
		t.Fatalf("re-approve v2 failed (%d): %s", st, raw)
	}
	// Issue valid tx on v2 BEFORE revoking capability (#7) and BEFORE revoking mission (#5).
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_CAP_REV", "ID_CAP_REV", "MIS_INT", 2, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chV2, qV2))
	if st != 200 || resp["decision"] != "ALLOW" {
		t.Fatalf("authorize TX_CAP_REV failed (%d): %s", st, raw)
	}
	// #7: Revoke capability between authorize and dispatch.
	st, _, raw = e.doJSON(http.MethodPost, "/v1/agents/AGT_INT/capabilities/revoke", testAdminToken, map[string]any{
		"mission_id": "MIS_INT", "scope": "payments:create", "reason": "compromised",
	})
	if st != 200 {
		t.Fatalf("revoke cap failed (%d): %s", st, raw)
	}
	callsBefore = e.prov.AuthorizeCalls()
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_CAP_REV/dispatch", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "BLOCKED" || resp["reason_code"] != "CAPABILITY_REVOKED" || e.prov.AuthorizeCalls() != callsBefore {
		t.Fatalf("#7 FAIL: expected BLOCKED(CAPABILITY_REVOKED), got (%d): %s", st, raw)
	}

	// Re-grant cap with short TTL (advance clock 1s so issued_at is strictly newer than revoked row),
	// then test #5 mission revoke & #6 cap expiry.
	e.advanceTime(time.Second)
	e.grantCap("AGT_INT", "MIS_INT", 60)
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_MIS_REV", "ID_MIS_REV", "MIS_INT", 2, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chV2, qV2))
	if st != 200 || resp["decision"] != "ALLOW" {
		t.Fatalf("authorize TX_MIS_REV failed (%d): %s", st, raw)
	}
	// #5: Revoke mission between authorize and dispatch.
	st, _, raw = e.doJSON(http.MethodPost, "/v1/missions/MIS_INT/revoke", userTok, map[string]any{})
	if st != 200 {
		t.Fatalf("revoke mission failed (%d): %s", st, raw)
	}
	callsBefore = e.prov.AuthorizeCalls()
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_MIS_REV/dispatch", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "BLOCKED" || e.prov.AuthorizeCalls() != callsBefore {
		t.Fatalf("#5 FAIL: expected BLOCKED after mission revoke, got (%d): %s", st, raw)
	}

	// #11b: Revoke mk-v2 key.
	e.doJSON(http.MethodPost, "/v1/merchants/MERCH_INT/keys/mk-v2/revoke", testAdminToken, map[string]any{"reason": "leak"})
	e.createApproveMission(userTok, "MIS_REVKEY", "AGT_INT", 50000, 100000, 1, 2)
	e.grantCap("AGT_INT", "MIS_REVKEY", 60)
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_REV_K", "ID_REV_K", "MIS_REVKEY", 1, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chV2, qV2))
	if st != 200 || resp["decision"] != "BLOCK" || !hasReason(resp, "MERCHANT_KEY_REVOKED") {
		t.Fatalf("#11b FAIL: revoked key must block, got (%d): %s", st, raw)
	}

	// #6: Capability expiry.
	e.advanceTime(120 * time.Second)
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_CAP_EXP", "ID_CAP_EXP", "MIS_REVKEY", 1, "MERCH_INT", "https://amazon.in", "PAYEE_INT", 50000, 1, chV2, qV2))
	if st != 403 || resp["error_code"] != "CAPABILITY_EXPIRED" {
		t.Fatalf("#6 FAIL: expected 403 CAPABILITY_EXPIRED, got (%d): %s", st, raw)
	}
}

// Mandatory Tests #13 - #16 & #25: Timeout/UNKNOWN, restart after SENT, restart after PROVIDER_AUTHORIZED, recovery after CAPTURE_SENT, duplicate recovery workers.
func TestBatch2_13to16_25_CrashRecoveryAndDuplicateWorkers(t *testing.T) {
	e := newDurableEnv(t, server.SecurityConfig{}, false)
	_, userTok := e.createUserSession("carol")
	agentTok := e.registerAgent("AGT_REC")
	mKey := e.onboardMerchant("MERCH_REC", "amazon.in", "PAYEE_REC", "mk-rec")
	e.createApproveMission(userTok, "MIS_REC", "AGT_REC", 50000, 200000, 1, 4)
	e.grantCap("AGT_REC", "MIS_REC", 3600)

	nowUnix := e.now().Unix()
	q := func(id string) (map[string]any, string) {
		return signQuote(t, mKey, "mk-rec", id, "MERCH_REC", "https://amazon.in", "PAYEE_REC", 50000, 1, nowUnix-10, nowUnix+600)
	}

	// #13: Provider timeout -> UNKNOWN, hold retained, blind retry blocked, recovery keeps UNKNOWN while PENDING.
	q1, ch1 := q("QT_UNK")
	st, _, raw := e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_UNK", "ID_UNK", "MIS_REC", 1, "MERCH_REC", "https://amazon.in", "PAYEE_REC", 50000, 1, ch1, q1))
	if st != 200 {
		t.Fatalf("auth TX_UNK: %s", raw)
	}
	e.prov.SetMode(provider.ModeTimeout)
	st, resp, raw := e.doJSON(http.MethodPost, "/v1/payments/TX_UNK/dispatch", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "UNKNOWN" || resp["retry_prohibited"] != true {
		t.Fatalf("#13 FAIL: expected UNKNOWN retry_prohibited=true, got (%d): %s", st, raw)
	}
	mv, _ := e.repo.GetMission(context.Background(), "MIS_REC")
	if mv.HeldPaise != 50000 {
		t.Fatalf("#13 FAIL: expected hold retained (50000), got %d", mv.HeldPaise)
	}
	// Blind retry blocked.
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_UNK/dispatch", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "BLOCKED" {
		t.Fatalf("#13 FAIL: blind retry must be blocked, got (%d): %s", st, raw)
	}
	// Recovery while provider still PENDING keeps UNKNOWN.
	rw := recovery.NewWorker(e.repo, e.prov, recovery.Config{
		WorkerID:       "rw-1",
		StaleSentAfter: time.Millisecond,
		NowFn:          func() time.Time { return e.now().Add(15 * time.Second) },
	})
	if _, err := rw.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("ReconcileOnce pending: %v", err)
	}
	att, _ := e.repo.GetPaymentAttemptByTxID(context.Background(), "TX_UNK")
	if att.State != "UNKNOWN" {
		t.Fatalf("#13 FAIL: UNKNOWN must stay UNKNOWN while provider pending, got %s", att.State)
	}

	// #14: Crash/Restart after durable SENT -> recovery resolves safely to PROVIDER_AUTHORIZED.
	e.prov.SetMode(provider.ModeApprove)
	q2, ch2 := q("QT_SENT")
	e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_SENT", "ID_SENT", "MIS_REC", 1, "MERCH_REC", "https://amazon.in", "PAYEE_REC", 50000, 1, ch2, q2))
	prep, err := e.repo.PrepareDispatchTx(context.Background(), "TX_SENT", "AGT_REC", e.now(), e.wc.VerifyPermit)
	if err != nil || !prep.Allowed {
		t.Fatalf("PrepareDispatchTx TX_SENT failed: err=%v prep=%+v", err, prep)
	}
	// Simulate provider received & authorized, then process crashed BEFORE recording response.
	e.prov.SeedRecord(prep.ProviderIdempotencyKey, "SIM_REF_CRASH_SENT", "", provider.StatusAuthorized, "")
	e.restart(false)

	// After restart, duplicate dispatch MUST be blocked.
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_SENT/dispatch", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "BLOCKED" {
		t.Fatalf("#14 FAIL: restart must not allow re-dispatch of SENT tx, got (%d): %s", st, raw)
	}
	rw2 := recovery.NewWorker(e.repo, e.prov, recovery.Config{
		WorkerID:       "rw-2",
		StaleSentAfter: time.Millisecond,
		NowFn:          func() time.Time { return e.now().Add(15 * time.Second) },
	})
	if _, err := rw2.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("ReconcileOnce TX_SENT: %v", err)
	}
	att, _ = e.repo.GetPaymentAttemptByTxID(context.Background(), "TX_SENT")
	if att.State != "PROVIDER_AUTHORIZED" {
		t.Fatalf("#14 FAIL: expected reconciled PROVIDER_AUTHORIZED, got %s", att.State)
	}

	// #15: Restart after PROVIDER_AUTHORIZED -> capture succeeds, duplicate capture blocked.
	e.restart(false)
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_SENT/capture", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "CAPTURED" {
		t.Fatalf("#15 FAIL: capture after restart failed (%d): %s", st, raw)
	}
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_SENT/capture", agentTok, map[string]any{})
	if st != 200 || resp["outcome"] != "BLOCKED" || resp["reason_code"] != "PERMIT_ALREADY_CAPTURED" {
		t.Fatalf("#15 FAIL: duplicate capture must block, got (%d): %s", st, raw)
	}

	// #16: Crash during CAPTURE_SENT + #25: 5 concurrent duplicate recovery workers.
	q3, ch3 := q("QT_CAP")
	e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_CAP_CRASH", "ID_CAP_CRASH", "MIS_REC", 1, "MERCH_REC", "https://amazon.in", "PAYEE_REC", 50000, 1, ch3, q3))
	e.doJSON(http.MethodPost, "/v1/payments/TX_CAP_CRASH/dispatch", agentTok, map[string]any{})
	cPrep, err := e.repo.PrepareCaptureTx(context.Background(), "TX_CAP_CRASH", "AGT_REC", e.now(), e.wc.VerifyPermit)
	if err != nil || !cPrep.Allowed {
		t.Fatalf("PrepareCaptureTx failed: err=%v prep=%+v", err, cPrep)
	}
	e.prov.SeedRecord(cPrep.CaptureIdempotencyKey, cPrep.ProviderRef, "SIM_CAP_CRASH_REF", provider.StatusCaptured, "")
	// Also resolve TX_UNK to DECLINED to exercise concurrent release + concurrent capture conversion.
	attUnk, _ := e.repo.GetPaymentAttemptByTxID(context.Background(), "TX_UNK")
	e.prov.SeedRecord(*attUnk.ProviderIdempotencyKey, "", "", provider.StatusDeclined, "DECLINED")

	e.restart(false)

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			w := recovery.NewWorker(e.repo, e.prov, recovery.Config{
				WorkerID:       fmt.Sprintf("rw-concurrent-%d", idx),
				StaleSentAfter: time.Millisecond,
				NowFn:          func() time.Time { return e.now().Add(15 * time.Second) },
			})
			_, _ = w.ReconcileOnce(context.Background())
		}(i)
	}
	wg.Wait()

	attCap, _ := e.repo.GetPaymentAttemptByTxID(context.Background(), "TX_CAP_CRASH")
	if attCap.State != "SUCCEEDED" {
		t.Fatalf("#16 FAIL: expected SUCCEEDED after capture recovery, got %s", attCap.State)
	}
	attUnk, _ = e.repo.GetPaymentAttemptByTxID(context.Background(), "TX_UNK")
	if attUnk.State != "FAILED" {
		t.Fatalf("#25 FAIL: expected TX_UNK resolved to FAILED, got %s", attUnk.State)
	}
	mv, _ = e.repo.GetMission(context.Background(), "MIS_REC")
	// 2 captured (TX_SENT + TX_CAP_CRASH) = 100000 spent, 0 held (TX_UNK released).
	if mv.SpentPaise != 100000 || mv.HeldPaise != 0 || mv.QtyBought != 2 || mv.QtyHeld != 0 {
		t.Fatalf("#25 FAIL: double-spend or double-release detected: %+v", mv)
	}
	rep, err := e.auditVer.Verify(context.Background())
	if err != nil || !rep.Valid {
		t.Fatalf("audit chain invalid after concurrent recovery: err=%v rep=%+v", err, rep)
	}
}

// Mandatory Tests #21 & #22: DB outage during authorize and dispatch fail closed with 503.
func TestBatch2_21_22_DatabaseOutageFailClosed(t *testing.T) {
	e := newDurableEnv(t, server.SecurityConfig{}, false)
	_, userTok := e.createUserSession("dave")
	agentTok := e.registerAgent("AGT_OUT")
	mKey := e.onboardMerchant("MERCH_OUT", "amazon.in", "PAYEE_OUT", "mk-out")
	e.createApproveMission(userTok, "MIS_OUT", "AGT_OUT", 50000, 100000, 1, 2)
	e.grantCap("AGT_OUT", "MIS_OUT", 3600)

	nowUnix := e.now().Unix()
	q, ch := signQuote(t, mKey, "mk-out", "QT_OUT", "MERCH_OUT", "https://amazon.in", "PAYEE_OUT", 50000, 1, nowUnix-10, nowUnix+300)
	st, _, raw := e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_OUT_DISP", "ID_OUT_DISP", "MIS_OUT", 1, "MERCH_OUT", "https://amazon.in", "PAYEE_OUT", 50000, 1, ch, q))
	if st != 200 {
		t.Fatalf("pre-outage auth failed (%d): %s", st, raw)
	}

	// Simulate PostgreSQL outage.
	e.pg.Stop(t)

	// #21: Authorize during DB outage -> 503 fail closed.
	st, resp, raw := e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok,
		makeAuthBody("TX_OUT_AUTH", "ID_OUT_AUTH", "MIS_OUT", 1, "MERCH_OUT", "https://amazon.in", "PAYEE_OUT", 50000, 1, ch, q))
	if st != http.StatusServiceUnavailable || resp["decision"] != "BLOCK" || resp["permit_issued"] == true {
		t.Fatalf("#21 FAIL: expected 503 BLOCK permit_issued=false during DB outage, got (%d): %s", st, raw)
	}

	// #22: Dispatch during DB outage -> 503 fail closed, 0 provider calls.
	st, _, raw = e.doJSON(http.MethodPost, "/v1/payments/TX_OUT_DISP/dispatch", agentTok, map[string]any{})
	if st != http.StatusServiceUnavailable || e.prov.AuthorizeCalls() != 0 {
		t.Fatalf("#22 FAIL: expected 503 with 0 provider calls during DB outage, got (%d calls=%d): %s", st, e.prov.AuthorizeCalls(), raw)
	}
}

// Mandatory Test #23: Cross-user Mission access denied on every endpoint.
func TestBatch2_23_CrossUserMissionAccess(t *testing.T) {
	e := newDurableEnv(t, server.SecurityConfig{}, false)
	_, aliceTok := e.createUserSession("alice_own")
	_, malloryTok := e.createUserSession("mallory_other")
	e.registerAgent("AGT_OWN")
	m := e.createApproveMission(aliceTok, "MIS_OWN", "AGT_OWN", 50000, 100000, 1, 2)

	checks := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/v1/missions/MIS_OWN", nil},
		{http.MethodPatch, "/v1/missions/MIS_OWN", map[string]any{"max_total_paise": 999999}},
		{http.MethodPost, "/v1/missions/MIS_OWN/approve", map[string]any{"expected_version": 1, "expected_digest_hex": m["current_digest_hex"]}},
		{http.MethodPost, "/v1/missions/MIS_OWN/pause", map[string]any{}},
		{http.MethodPost, "/v1/missions/MIS_OWN/resume", map[string]any{}},
		{http.MethodPost, "/v1/missions/MIS_OWN/revoke", map[string]any{}},
		{http.MethodPost, "/v1/missions/MIS_OWN/approvals", map[string]any{"tx_id": "X", "checkout_hash": "h", "merchant_id": "M", "payee_id": "P", "amount_paise": 100, "currency": "INR"}},
		{http.MethodPost, "/v1/agents/AGT_OWN/capabilities/grant", map[string]any{"mission_id": "MIS_OWN", "scope": "payments:create"}},
	}
	for _, tc := range checks {
		st, _, raw := e.doJSON(tc.method, tc.path, malloryTok, tc.body)
		if st != http.StatusForbidden {
			t.Fatalf("#23 FAIL: cross-user %s %s expected 403, got (%d): %s", tc.method, tc.path, st, raw)
		}
	}
}

// Mandatory Test #24: AP2 single-use Payment Mandate replay blocked after full gateway + Rust worker restart.
func TestBatch2_24_AP2ReplayAfterProcessRestart(t *testing.T) {
	e := newDurableEnv(t, server.SecurityConfig{}, true)
	pyExe := pythonBinPath(t, e.root)
	nowUnix := e.now().Unix()

	genScript := fmt.Sprintf(`
import json
from ap2.sdk.utils import compute_sha256_b64url
from ap2.sdk.generated.types.merchant import Merchant
from payguard_ap2.fixtures import build_autonomous_ap2_bundle, default_concert_ticket_line_item, default_synthetic_keys
keys = default_synthetic_keys()
now = %d
b = build_autonomous_ap2_bundle(
    request_id="ap2-restart-1",
    tx_id="TX_AP2_R1",
    checkout_id="chk_ap2_r1",
    merchant=Merchant(id="MERCHANT_AMAZON_IN", name="Amazon India", website="https://amazon.in"),
    payee=Merchant(id="PAYEE_AMAZON_IN_001", name="Amazon India", website="https://amazon.in"),
    merchant_key=keys["merchant_amazon_in"],
    line_items=[default_concert_ticket_line_item(quantity=1, unit_price_minor=50000)],
    issued_at_unix_ts=now - 30,
    expires_at_unix_ts=now + 600,
    evaluation_unix_ts=now,
)
print(json.dumps({
    "bundle": json.loads(b.model_dump_json()),
    "checkout_hash": compute_sha256_b64url(b.artifacts.checkout_jwt),
    "agent_jwk": json.loads(keys["agent_001"].export_public()),
    "merchant_jwk": json.loads(keys["merchant_amazon_in"].export_public()),
}))
`, nowUnix)
	cmd := exec.Command(pyExe, "-c", genScript)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python AP2 fixture gen failed: %v\n%s", err, string(out))
	}
	var fx struct {
		Bundle       json.RawMessage `json:"bundle"`
		CheckoutHash string          `json:"checkout_hash"`
		AgentJWK     json.RawMessage `json:"agent_jwk"`
		MerchantJWK  json.RawMessage `json:"merchant_jwk"`
	}
	if err := json.Unmarshal(out, &fx); err != nil {
		t.Fatalf("unmarshal AP2 fixture: %v", err)
	}

	// Onboard merchant with AP2 public JWK & register AGENT_001 with AP2 public JWK.
	st, _, raw := e.doJSON(http.MethodPost, "/v1/merchants", testAdminToken, map[string]any{
		"merchant_id":         "MERCHANT_AMAZON_IN",
		"display_name":        "Amazon India",
		"canonical_domain":    "amazon.in",
		"allowed_subdomains":  []string{"www.amazon.in"},
		"registered_payee_id": "PAYEE_AMAZON_IN_001",
		"verification_status": "VERIFIED",
		"ap2_public_jwk":      fx.MerchantJWK,
	})
	if st != 201 {
		t.Fatalf("onboard AP2 merchant failed (%d): %s", st, raw)
	}
	st, regBody, raw := e.doJSON(http.MethodPost, "/v1/agents/register", testAdminToken, map[string]any{
		"agent_id":               "AGENT_001",
		"display_name":           "AP2 Agent",
		"requested_capabilities": []string{"payments:create"},
		"ap2_public_jwk":         fx.AgentJWK,
	})
	if st != 201 {
		t.Fatalf("register AP2 agent failed (%d): %s", st, raw)
	}
	agentTok := regBody["agent_credential"].(string)

	_, userTok := e.createUserSession("eve_ap2")
	e.createApproveMission(userTok, "MIS_AP2", "AGENT_001", 50000, 200000, 1, 4)
	e.grantCap("AGENT_001", "MIS_AP2", 3600)

	makeAP2Body := func(txID, idem string) map[string]any {
		var bundleMap map[string]any
		_ = json.Unmarshal(fx.Bundle, &bundleMap)
		bundleMap["tx_id"] = txID
		updatedBundle, _ := json.Marshal(bundleMap)
		return map[string]any{
			"tx_id":                    txID,
			"idempotency_key":          idem,
			"mission_id":               "MIS_AP2",
			"expected_mission_version": 1,
			"merchant_id":              "MERCHANT_AMAZON_IN",
			"checkout_domain":          "https://amazon.in",
			"payee_id":                 "PAYEE_AMAZON_IN_001",
			"currency":                 "INR",
			"expected_total_paise":     50000,
			"line_items":               []map[string]any{{"item_id": "TKT-CONCERT-STD", "title": "Concert Ticket Standard", "quantity": 1, "unit_price_paise": 50000}},
			"price_breakdown":          map[string]any{"items_subtotal_paise": 50000, "tax_paise": 0, "shipping_paise": 0, "fees": []any{}, "discount_paise": 0, "final_payable_paise": 50000},
			"checkout_hash":            fx.CheckoutHash,
			"ap2_bundle":               json.RawMessage(updatedBundle),
		}
	}

	st, resp, raw := e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, makeAP2Body("TX_AP2_R1", "ID_AP2_R1"))
	if st != 200 || resp["decision"] != "ALLOW" || resp["ap2_verified"] != true {
		t.Fatalf("#24 setup failed (%d): %s", st, raw)
	}

	// FULL restart of HTTP gateway AND Rust worker!
	e.restart(true)

	// Replay same AP2 bundle with fresh tx_id & idempotency_key -> MUST be blocked from PostgreSQL!
	st, resp, raw = e.doJSON(http.MethodPost, "/v1/payments/authorize", agentTok, makeAP2Body("TX_AP2_REPLAY", "ID_AP2_REPLAY"))
	if st != 200 || resp["decision"] != "BLOCK" || !hasReason(resp, "AP2_MANDATE_ALREADY_CONSUMED") {
		t.Fatalf("#24 FAIL: AP2 replay after restart must be blocked, got (%d): %s", st, raw)
	}
}

// API Boundary Hardening: Security headers, no cookies, CORS allowlist, Host validation, Rate limit 429, Audit HTTP endpoints.
func TestBatch2_APIBoundaryHardeningAndAuditEndpoints(t *testing.T) {
	e := newDurableEnv(t, server.SecurityConfig{
		AllowedOrigins: []string{"https://app.payguard.local"},
		AllowedHosts:   []string{"127.0.0.1", "localhost"},
		RateLimitRPS:   1,
		RateLimitBurst: 2,
	}, false)

	// 1. Security headers & cookie-less check + allowed CORS Origin.
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/healthz", nil)
	req.Header.Set("Origin", "https://app.payguard.local")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" ||
		resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("Set-Cookie") != "" ||
		resp.Header.Get("Access-Control-Allow-Origin") != "https://app.payguard.local" {
		t.Fatalf("missing security headers or unexpected cookie: %+v", resp.Header)
	}

	// 2. Disallowed CORS Origin -> 403.
	req, _ = http.NewRequest(http.MethodGet, e.ts.URL+"/v1/missions", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed Origin, got %d", resp.StatusCode)
	}

	// 3. Disallowed Host -> 403.
	req, _ = http.NewRequest(http.MethodGet, e.ts.URL+"/healthz", nil)
	req.Host = "evil.example.com"
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed Host, got %d", resp.StatusCode)
	}

	// 4. Audit checkpoint & verify endpoints + rate limit 429 on burst exhaustion.
	st, _, raw := e.doJSON(http.MethodPost, "/v1/audit/checkpoints", testAdminToken, map[string]any{})
	if st != http.StatusCreated {
		t.Fatalf("checkpoint endpoint failed (%d): %s", st, raw)
	}
	st, vResp, raw := e.doJSON(http.MethodGet, "/v1/audit/verify", testAdminToken, nil)
	if st != http.StatusOK || vResp["valid"] != true {
		t.Fatalf("verify endpoint failed (%d): %s", st, raw)
	}
	st, rResp, raw := e.doJSON(http.MethodGet, "/v1/audit/verify", testAdminToken, nil)
	if st != http.StatusTooManyRequests || rResp["error_code"] != "RATE_LIMIT_EXCEEDED" {
		t.Fatalf("expected 429 RATE_LIMIT_EXCEEDED on 3rd burst request, got (%d): %s", st, raw)
	}
	// Ensure no strings import unused.
	if !strings.Contains(raw, "RATE_LIMIT_EXCEEDED") {
		t.Fatalf("unexpected body: %s", raw)
	}
}
