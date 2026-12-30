package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrIntegrityCorrupted = errors.New("evidence integrity verification failed")
	ErrTruncatedRecord    = errors.New("truncated evidence journal record")
	ErrUnsupportedSchema  = errors.New("unsupported VPEB schema version")
)

// EvidenceSigner wraps an optional dedicated Ed25519 key for signing VPEB payload digests.
// Private key material is never exported.
type EvidenceSigner struct {
	keyID string
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
}

// ParseEvidenceSigner parses <key_id>:<64-hex-or-base64-32byte-ed25519-seed>.
func ParseEvidenceSigner(spec string) (*EvidenceSigner, error) {
	parts := strings.SplitN(strings.TrimSpace(spec), ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return nil, errors.New("PAYGUARD_EVIDENCE_SIGNING_KEY must be <key_id>:<hex64_or_base64_32byte_seed>")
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
		return nil, errors.New("evidence signing key seed must decode to exactly 32 bytes")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &EvidenceSigner{keyID: keyID, priv: priv, pub: pub}, nil
}

func (s *EvidenceSigner) KeyID() string { return s.keyID }
func (s *EvidenceSigner) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.pub...)
}

func (s *EvidenceSigner) SignDigestHex(digestHex string, now time.Time) (*SignatureEnvelope, error) {
	digestBytes, err := hex.DecodeString(digestHex)
	if err != nil || len(digestBytes) != 32 {
		return nil, errors.New("invalid SHA-256 digest hex for signing")
	}
	sig := ed25519.Sign(s.priv, digestBytes)
	return &SignatureEnvelope{
		Algorithm:    "Ed25519",
		KeyID:        s.keyID,
		PublicKeyHex: hex.EncodeToString(s.pub),
		SignatureHex: hex.EncodeToString(sig),
		SignedAt:     now.UTC().Format(time.RFC3339),
	}, nil
}

func eventWithoutHashMap(ev LifecycleEvent) map[string]any {
	payload := ev.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	return map[string]any{
		"event_id":        ev.EventID,
		"permit_id":       ev.PermitID,
		"tx_id":           ev.TxID,
		"sequence_number": ev.SequenceNumber,
		"event_type":      ev.EventType,
		"occurred_at":     ev.OccurredAt,
		"recorded_at":     ev.RecordedAt,
		"event_source":    ev.EventSource,
		"payload":         payload,
		"prev_event_hash": ev.PrevEventHash,
	}
}

// ComputeEventHash computes RFC 8785 canonical bytes and SHA-256 hex for an event excluding event_hash.
func ComputeEventHash(ev LifecycleEvent) ([]byte, string, error) {
	canon, err := RFC8785Marshal(eventWithoutHashMap(ev))
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(canon)
	return canon, hex.EncodeToString(sum[:]), nil
}

// VerifyEventChain verifies sequence continuity, genesis/prev linkage, and RFC 8785 SHA-256 of every event.
func VerifyEventChain(events []LifecycleEvent) (string, error) {
	prevExpected := GenesisEventHashHex
	var head string
	for i, ev := range events {
		wantSeq := int64(i + 1)
		if ev.SequenceNumber != wantSeq {
			return "", fmt.Errorf("%w: event sequence mismatch at index %d (want %d, got %d)", ErrIntegrityCorrupted, i, wantSeq, ev.SequenceNumber)
		}
		if ev.PrevEventHash != prevExpected {
			return "", fmt.Errorf("%w: broken event chain at seq %d (want prev=%s, got=%s)", ErrIntegrityCorrupted, wantSeq, prevExpected, ev.PrevEventHash)
		}
		_, computed, err := ComputeEventHash(ev)
		if err != nil {
			return "", fmt.Errorf("%w: canonicalize event seq %d: %v", ErrIntegrityCorrupted, wantSeq, err)
		}
		if computed != ev.EventHash {
			return "", fmt.Errorf("%w: event hash mismatch at seq %d (want=%s, computed=%s)", ErrIntegrityCorrupted, wantSeq, ev.EventHash, computed)
		}
		prevExpected = ev.EventHash
		head = ev.EventHash
	}
	return head, nil
}

// VerifyArtifactHashes verifies every AP2 artifact's sha256_hex and sha256_b64url against original_content.
func VerifyArtifactHashes(artifacts []AP2Artifact) error {
	for i, art := range artifacts {
		sum := sha256.Sum256([]byte(art.OriginalContent))
		wantHex := hex.EncodeToString(sum[:])
		wantB64 := base64.RawURLEncoding.EncodeToString(sum[:])
		if art.SHA256Hex != wantHex || art.SHA256B64URL != wantB64 {
			return fmt.Errorf("%w: AP2 artifact[%d] (%s) SHA-256 mismatch", ErrIntegrityCorrupted, i, art.Role)
		}
	}
	return nil
}

// BuildAndSealBundle validates event chain & artifact digests, computes RFC 8785 payload_digest_sha256,
// and optionally signs the digest using an explicit EvidenceSigner.
func BuildAndSealBundle(payload EvidencePayload, bundleID string, generatedAt time.Time, signer *EvidenceSigner) (*Bundle, error) {
	if err := VerifyArtifactHashes(payload.AP2Evidence.Artifacts); err != nil {
		return nil, err
	}
	headHash, err := VerifyEventChain(payload.ProviderLifecycle.Events)
	if err != nil {
		return nil, err
	}

	genTS := generatedAt.UTC().Format(time.RFC3339)
	unsignedEnvelope := map[string]any{
		"schema_version": SchemaVersion,
		"bundle_id":      bundleID,
		"generated_at":   genTS,
		"evidence":       payload,
	}
	digestHex, err := RFC8785SHA256Hex(unsignedEnvelope)
	if err != nil {
		return nil, fmt.Errorf("compute VPEB payload digest: %w", err)
	}

	var headPtr *string
	if len(payload.ProviderLifecycle.Events) > 0 {
		h := headHash
		headPtr = &h
	}

	integrity := IntegrityEnvelope{
		Canonicalization:    "RFC8785",
		HashAlgorithm:       "SHA-256",
		PayloadDigestSHA256: digestHex,
		EventChainHeadHash:  headPtr,
		EventChainLength:    len(payload.ProviderLifecycle.Events),
		EventChainVerified:  true,
		SigningStatus:       SigningStatusHashOnly,
		Signature:           nil,
	}
	if signer != nil {
		sig, err := signer.SignDigestHex(digestHex, generatedAt)
		if err != nil {
			return nil, err
		}
		integrity.SigningStatus = SigningStatusEd25519Signed
		integrity.Signature = sig
	}

	return &Bundle{
		SchemaVersion: SchemaVersion,
		BundleID:      bundleID,
		GeneratedAt:   genTS,
		Evidence:      payload,
		Integrity:     integrity,
	}, nil
}

// VerificationReport summarizes independent verification of a serialized VPEB bundle.
type VerificationReport struct {
	Valid              bool     `json:"valid"`
	SchemaVersion      string   `json:"schema_version"`
	BundleID           string   `json:"bundle_id"`
	SigningStatus      string   `json:"signing_status"`
	CompletenessStatus string   `json:"completeness_status"`
	SignatureChecked   bool     `json:"signature_checked"`
	SignatureValid     bool     `json:"signature_valid"`
	Errors             []string `json:"errors,omitempty"`
}

// VerifyBundle independently verifies a serialized payguard.vpeb.v1 JSON document.
func VerifyBundle(raw []byte, trustedPub ed25519.PublicKey) (*VerificationReport, error) {
	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("%w: invalid JSON: %v", ErrIntegrityCorrupted, err)
	}
	rep := &VerificationReport{
		Valid:              true,
		SchemaVersion:      b.SchemaVersion,
		BundleID:           b.BundleID,
		SigningStatus:      b.Integrity.SigningStatus,
		CompletenessStatus: b.Evidence.Completeness.Status,
	}
	addErr := func(err error) {
		rep.Valid = false
		rep.Errors = append(rep.Errors, err.Error())
	}

	if b.SchemaVersion != SchemaVersion {
		addErr(fmt.Errorf("%w: got %q, want %q", ErrUnsupportedSchema, b.SchemaVersion, SchemaVersion))
	}

	// Verify payload digest over exact raw JSON document excluding "integrity".
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		addErr(err)
	} else {
		delete(rawMap, "integrity")
		unsignedBytes, err := json.Marshal(rawMap)
		if err != nil {
			addErr(err)
		} else {
			computed, err := RFC8785MarshalRaw(unsignedBytes)
			if err != nil {
				addErr(fmt.Errorf("rfc8785 canonicalization failed: %w", err))
			} else {
				sum := sha256.Sum256(computed)
				gotHex := hex.EncodeToString(sum[:])
				if gotHex != b.Integrity.PayloadDigestSHA256 {
					addErr(fmt.Errorf("%w: payload_digest_sha256 mismatch (declared=%s, computed=%s)", ErrIntegrityCorrupted, b.Integrity.PayloadDigestSHA256, gotHex))
				}
			}
		}
	}

	if err := VerifyArtifactHashes(b.Evidence.AP2Evidence.Artifacts); err != nil {
		addErr(err)
	}

	head, err := VerifyEventChain(b.Evidence.ProviderLifecycle.Events)
	if err != nil {
		addErr(err)
	} else {
		if b.Integrity.EventChainLength != len(b.Evidence.ProviderLifecycle.Events) {
			addErr(fmt.Errorf("%w: event_chain_length mismatch", ErrIntegrityCorrupted))
		}
		var wantHead *string
		if len(b.Evidence.ProviderLifecycle.Events) > 0 {
			h := head
			wantHead = &h
		}
		if (wantHead == nil) != (b.Integrity.EventChainHeadHash == nil) || (wantHead != nil && *wantHead != *b.Integrity.EventChainHeadHash) {
			addErr(fmt.Errorf("%w: event_chain_head_hash mismatch", ErrIntegrityCorrupted))
		}
	}

	// Signature verification — HASH_ONLY never sets SignatureValid=true.
	switch b.Integrity.SigningStatus {
	case SigningStatusHashOnly:
		if b.Integrity.Signature != nil {
			addErr(fmt.Errorf("%w: HASH_ONLY bundle must not contain signature envelope", ErrIntegrityCorrupted))
		}
	case SigningStatusEd25519Signed:
		rep.SignatureChecked = true
		if b.Integrity.Signature == nil {
			addErr(fmt.Errorf("%w: ED25519_SIGNED bundle missing signature envelope", ErrIntegrityCorrupted))
		} else {
			pubBytes, err1 := hex.DecodeString(b.Integrity.Signature.PublicKeyHex)
			sigBytes, err2 := hex.DecodeString(b.Integrity.Signature.SignatureHex)
			digBytes, err3 := hex.DecodeString(b.Integrity.PayloadDigestSHA256)
			if err1 != nil || err2 != nil || err3 != nil || len(pubBytes) != ed25519.PublicKeySize || len(sigBytes) != ed25519.SignatureSize {
				addErr(fmt.Errorf("%w: malformed Ed25519 signature envelope", ErrIntegrityCorrupted))
			} else if len(trustedPub) == ed25519.PublicKeySize && hex.EncodeToString(trustedPub) != b.Integrity.Signature.PublicKeyHex {
				addErr(fmt.Errorf("%w: embedded signature public key does not match trusted key", ErrIntegrityCorrupted))
			} else if !ed25519.Verify(ed25519.PublicKey(pubBytes), digBytes, sigBytes) {
				addErr(fmt.Errorf("%w: Ed25519 signature invalid", ErrIntegrityCorrupted))
			} else {
				rep.SignatureValid = true
			}
		}
	default:
		addErr(fmt.Errorf("%w: unknown signing_status %q", ErrIntegrityCorrupted, b.Integrity.SigningStatus))
	}

	return rep, nil
}
