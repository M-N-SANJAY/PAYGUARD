package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/payguard/gateway/internal/crypto"
)

// SignedCheckpoint represents an independently signed anchor of the database audit hash chain.
type SignedCheckpoint struct {
	CheckpointID          string `json:"checkpoint_id"`
	SeqNo                 int64  `json:"seq_no"`
	ChainHashHex          string `json:"chain_hash_hex"`
	EventCount            int64  `json:"event_count"`
	AnchoredAtUnix        int64  `json:"anchored_at_unix"`
	PrevCheckpointHashHex string `json:"prev_checkpoint_hash_hex"`
	KeyID                 string `json:"key_id"`
	SignatureHex          string `json:"signature_hex"`
}

func (c SignedCheckpoint) canonicalBody() map[string]any {
	return map[string]any{
		"schema_version":           "payguard.audit-checkpoint.v1",
		"checkpoint_id":            c.CheckpointID,
		"seq_no":                   c.SeqNo,
		"chain_hash_hex":           c.ChainHashHex,
		"event_count":              c.EventCount,
		"anchored_at_unix":         c.AnchoredAtUnix,
		"prev_checkpoint_hash_hex": c.PrevCheckpointHashHex,
		"key_id":                   c.KeyID,
	}
}

// CheckpointDigest returns SHA-256 over the canonical checkpoint body (including signature_hex).
func (c SignedCheckpoint) CheckpointDigest() ([32]byte, error) {
	return crypto.CanonicalSHA256(map[string]any{
		"body":          c.canonicalBody(),
		"signature_hex": c.SignatureHex,
	})
}

// CheckpointSigner owns the dedicated Ed25519 key used exclusively for audit checkpoint anchoring.
// It is kept separate from PostgreSQL credentials and gateway HMAC signing keys.
type CheckpointSigner struct {
	keyID string
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
}

func (s *CheckpointSigner) KeyID() string { return s.keyID }
func (s *CheckpointSigner) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.pub...)
}

// GenerateEphemeralCheckpointSigner generates a fresh OS-CSPRNG Ed25519 signer (dev/test only).
func GenerateEphemeralCheckpointSigner(keyID string) (*CheckpointSigner, error) {
	if strings.TrimSpace(keyID) == "" {
		keyID = "dev-audit-ckpt-v1"
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &CheckpointSigner{keyID: keyID, priv: priv, pub: pub}, nil
}

// ParseCheckpointSigner parses <key_id>:<64-hex-or-base64-32byte-ed25519-seed>.
func ParseCheckpointSigner(spec string) (*CheckpointSigner, error) {
	parts := strings.SplitN(strings.TrimSpace(spec), ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return nil, errors.New("PAYGUARD_AUDIT_CHECKPOINT_KEY must be <key_id>:<hex64_or_base64_32byte_seed>")
	}
	keyID := strings.TrimSpace(parts[0])
	seedRaw := strings.TrimSpace(parts[1])
	var seed []byte
	var err error
	if len(seedRaw) == 64 {
		seed, err = hex.DecodeString(seedRaw)
	} else {
		seed, err = base64.StdEncoding.DecodeString(seedRaw)
		if err != nil {
			seed, err = base64.RawURLEncoding.DecodeString(seedRaw)
		}
	}
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("checkpoint key seed must decode to exactly 32 bytes")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &CheckpointSigner{keyID: keyID, priv: priv, pub: pub}, nil
}

func (s *CheckpointSigner) Sign(seqNo int64, chainHash [32]byte, eventCount int64, prevCheckpointHash [32]byte, now time.Time) (SignedCheckpoint, error) {
	var idBytes [12]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return SignedCheckpoint{}, err
	}
	cp := SignedCheckpoint{
		CheckpointID:          "CKPT_" + hex.EncodeToString(idBytes[:]),
		SeqNo:                 seqNo,
		ChainHashHex:          hex.EncodeToString(chainHash[:]),
		EventCount:            eventCount,
		AnchoredAtUnix:        now.UTC().Unix(),
		PrevCheckpointHashHex: hex.EncodeToString(prevCheckpointHash[:]),
		KeyID:                 s.keyID,
	}
	canonical, err := crypto.CanonicalMarshal(cp.canonicalBody())
	if err != nil {
		return SignedCheckpoint{}, err
	}
	sig := ed25519.Sign(s.priv, canonical)
	cp.SignatureHex = hex.EncodeToString(sig)
	return cp, nil
}

// VerifyCheckpointSignature validates the Ed25519 signature of a checkpoint.
func VerifyCheckpointSignature(pub ed25519.PublicKey, cp SignedCheckpoint) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid checkpoint public key length")
	}
	sig, err := hex.DecodeString(cp.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid checkpoint signature encoding")
	}
	canonical, err := crypto.CanonicalMarshal(cp.canonicalBody())
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, canonical, sig) {
		return errors.New("checkpoint signature verification failed")
	}
	return nil
}

// CheckpointStore persists independently anchored audit checkpoints outside the PostgreSQL audit tables.
type CheckpointStore interface {
	Append(ctx context.Context, cp SignedCheckpoint) error
	List(ctx context.Context) ([]SignedCheckpoint, error)
}

// LocalFileCheckpointStore stores checkpoints as append-only NDJSON in a separate file path (mode 0600).
//
// SECURITY LIMITATION (explicitly documented):
// On a single development host running under the same OS user account, a compromised host
// administrator can still overwrite both PostgreSQL and this local file. In production, configure
// HTTPCheckpointStore pointing to an independently owned, write-once/append-only remote anchor
// service (or WORM object storage / external transparency log).
type LocalFileCheckpointStore struct {
	mu   sync.Mutex
	path string
}

func NewLocalFileCheckpointStore(path string) (*LocalFileCheckpointStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("checkpoint file path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return &LocalFileCheckpointStore{path: path}, nil
}

func (s *LocalFileCheckpointStore) Path() string { return s.path }

func (s *LocalFileCheckpointStore) Append(_ context.Context, cp SignedCheckpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	line, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

func (s *LocalFileCheckpointStore) List(_ context.Context) ([]SignedCheckpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []SignedCheckpoint
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var cp SignedCheckpoint
		if err := json.Unmarshal(line, &cp); err != nil {
			return nil, fmt.Errorf("corrupt checkpoint line: %w", err)
		}
		out = append(out, cp)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// HTTPCheckpointStore anchors signed checkpoints to an independent remote HTTP service
// authenticated with a separate bearer token.
type HTTPCheckpointStore struct {
	baseURL string
	token   string
	client  *http.Client
}

func NewHTTPCheckpointStore(baseURL, bearerToken string) (*HTTPCheckpointStore, error) {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if u == "" {
		return nil, errors.New("checkpoint anchor URL must not be empty")
	}
	return &HTTPCheckpointStore{
		baseURL: u,
		token:   strings.TrimSpace(bearerToken),
		client:  &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func (h *HTTPCheckpointStore) Append(ctx context.Context, cp SignedCheckpoint) error {
	body, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.baseURL+"/checkpoints", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("remote checkpoint anchor rejected request with HTTP %d", resp.StatusCode)
	}
	return nil
}

func (h *HTTPCheckpointStore) List(ctx context.Context) ([]SignedCheckpoint, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.baseURL+"/checkpoints", nil)
	if err != nil {
		return nil, err
	}
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("remote checkpoint anchor returned HTTP %d", resp.StatusCode)
	}
	var out []SignedCheckpoint
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// HeadReader reads the current audit chain head from PostgreSQL (preferring payguard_audit_verifier).
type HeadReader interface {
	GetAuditChainHead(ctx context.Context) (seqNo int64, lastHash [32]byte, err error)
}

// AnchorService signs and anchors periodic checkpoints of the PostgreSQL audit hash chain.
type AnchorService struct {
	reader   HeadReader
	signer   *CheckpointSigner
	store    CheckpointStore
	interval time.Duration
	mu       sync.Mutex
	nowFn    func() time.Time
}

func NewAnchorService(reader HeadReader, signer *CheckpointSigner, store CheckpointStore, interval time.Duration) *AnchorService {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &AnchorService{
		reader:   reader,
		signer:   signer,
		store:    store,
		interval: interval,
		nowFn:    func() time.Time { return time.Now().UTC() },
	}
}

func (a *AnchorService) SignerPublicKey() ed25519.PublicKey {
	return a.signer.PublicKey()
}

func (a *AnchorService) Store() CheckpointStore {
	return a.store
}

// AnchorNow reads the current DB head, chains onto the previous checkpoint, signs, and stores it.
func (a *AnchorService) AnchorNow(ctx context.Context) (*SignedCheckpoint, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	seqNo, lastHash, err := a.reader.GetAuditChainHead(ctx)
	if err != nil {
		return nil, err
	}
	existing, err := a.store.List(ctx)
	if err != nil {
		return nil, err
	}
	var prevDigest [32]byte
	if len(existing) > 0 {
		prev := existing[len(existing)-1]
		d, err := prev.CheckpointDigest()
		if err != nil {
			return nil, err
		}
		prevDigest = d
	}
	cp, err := a.signer.Sign(seqNo, lastHash, seqNo, prevDigest, a.nowFn())
	if err != nil {
		return nil, err
	}
	if err := a.store.Append(ctx, cp); err != nil {
		return nil, err
	}
	_ = sha256.Sum256(nil)
	return &cp, nil
}

// Start runs periodic checkpoint anchoring until ctx is cancelled.
func (a *AnchorService) Start(ctx context.Context) {
	ticker := time.NewTicker(a.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = a.AnchorNow(ctx)
		}
	}
}
