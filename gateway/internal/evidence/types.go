package evidence

import (
	"encoding/json"
	"time"
)

const (
	SchemaVersion        = "payguard.vpeb.v1"
	PolicyRulesetVersion = "payguard.rules.v1"
	AP2SpecVersion       = "v0.2"
	AP2SpecCommit        = "e1ea56db72a6385bce3e5c1112b3a56ce60acb43"
	AP2ContractVersion   = "payguard.ap2.v1"
	GenesisEventHashHex  = "0000000000000000000000000000000000000000000000000000000000000000"

	CompletenessComplete = "COMPLETE"
	CompletenessPartial  = "PARTIAL"
	CompletenessPending  = "PENDING"

	SigningStatusHashOnly      = "HASH_ONLY"
	SigningStatusEd25519Signed = "ED25519_SIGNED"

	DefaultConsentNote = "Recorded application approval event; not cryptographic proof of non-repudiable user consent."
)

// Bundle is the top-level payguard.vpeb.v1 export document.
type Bundle struct {
	SchemaVersion string            `json:"schema_version"`
	BundleID      string            `json:"bundle_id"`
	GeneratedAt   string            `json:"generated_at"`
	Evidence      EvidencePayload   `json:"evidence"`
	Integrity     IntegrityEnvelope `json:"integrity"`
}

// EvidencePayload contains Sections A through I covered by payload_digest_sha256.
type EvidencePayload struct {
	Transaction       TransactionSection       `json:"transaction"`
	Participants      ParticipantsSection      `json:"participants"`
	Mission           MissionSection           `json:"mission"`
	AP2Evidence       AP2EvidenceSection       `json:"ap2_evidence"`
	PolicyEvaluation  PolicyEvaluationSection  `json:"policy_evaluation"`
	PriceEvidence     PriceEvidenceSection     `json:"price_evidence"`
	UserDecision      UserDecisionSection      `json:"user_decision"`
	ProviderLifecycle ProviderLifecycleSection `json:"provider_lifecycle"`
	Completeness      CompletenessSection      `json:"completeness"`
}

// TransactionSection (Section A).
type TransactionSection struct {
	BundleID                 string                `json:"bundle_id"`
	PermitID                 *string               `json:"permit_id"`
	AttemptID                *string               `json:"attempt_id"`
	TxID                     string                `json:"tx_id"`
	IdempotencyKey           string                `json:"idempotency_key"`
	RequestFingerprintSHA256 *string               `json:"request_fingerprint_sha256"`
	MissionID                string                `json:"mission_id"`
	Currency                 string                `json:"currency"`
	AmountMinor              uint64                `json:"amount_minor"`
	Quantity                 uint32                `json:"quantity"`
	Decision                 string                `json:"decision"`
	LifecycleState           string                `json:"lifecycle_state"`
	PermitState              *string               `json:"permit_state"`
	SettlementStatus         string                `json:"settlement_status"`
	CheckoutHash             string                `json:"checkout_hash"`
	Timestamps               TransactionTimestamps `json:"timestamps"`
}

type TransactionTimestamps struct {
	CreatedAt       *string `json:"created_at"`
	EvaluatedAt     *string `json:"evaluated_at"`
	PermitIssuedAt  *string `json:"permit_issued_at"`
	PermitExpiresAt *string `json:"permit_expires_at"`
	UpdatedAt       *string `json:"updated_at"`
}

// ParticipantsSection (Section B).
type ParticipantsSection struct {
	UserRef  *string             `json:"user_ref"`
	Agent    AgentParticipant    `json:"agent"`
	Merchant MerchantParticipant `json:"merchant"`
}

type AgentParticipant struct {
	RegisteredAgentID      *string             `json:"registered_agent_id"`
	ClaimedAgentID         string              `json:"claimed_agent_id"`
	AuthenticatedAgentID   *string             `json:"authenticated_agent_id"`
	RegistrationStatus     string              `json:"registration_status"`
	PaymentAuthorityActive bool                `json:"payment_authority_active"`
	CapabilityGrant        *CapabilitySnapshot `json:"capability_grant"`
	KeyReferences          []KeyReference      `json:"key_references"`
}

type CapabilitySnapshot struct {
	GrantID   *string `json:"grant_id"`
	Scope     *string `json:"scope"`
	MissionID *string `json:"mission_id"`
	Revoked   bool    `json:"revoked"`
	ExpiresAt *string `json:"expires_at"`
}

type MerchantParticipant struct {
	MerchantID         string         `json:"merchant_id"`
	DisplayName        *string        `json:"display_name"`
	CanonicalDomain    *string        `json:"canonical_domain"`
	CheckoutDomain     string         `json:"checkout_domain"`
	PayeeID            string         `json:"payee_id"`
	RegisteredPayeeID  *string        `json:"registered_payee_id"`
	VerificationStatus string         `json:"verification_status"`
	PreviouslyPaid     *bool          `json:"previously_paid"`
	KeyReferences      []KeyReference `json:"key_references"`
}

type KeyReference struct {
	Role              string  `json:"role"`
	KeyID             *string `json:"key_id,omitempty"`
	Algorithm         string  `json:"algorithm"`
	FingerprintSHA256 string  `json:"fingerprint_sha256"`
}

// MissionSection (Section C) — immutable snapshot captured at authorization time.
type MissionSection struct {
	Present                     bool                  `json:"present"`
	MissionID                   string                `json:"mission_id"`
	MissionVersion              *uint64               `json:"mission_version"`
	PolicySnapshotDigestSHA256  *string               `json:"policy_snapshot_digest_sha256"`
	Purpose                     *string               `json:"purpose"`
	StatusAtAuthorization       *string               `json:"status_at_authorization"`
	ApprovedAtAuthorization     *bool                 `json:"approved_at_authorization"`
	Currency                    *string               `json:"currency"`
	MaxItemPricePaise           *uint64               `json:"max_item_price_paise"`
	MaxTotalExpenditurePaise    *uint64               `json:"max_total_expenditure_paise"`
	SpentPaiseAtAuthorization   *uint64               `json:"spent_paise_at_authorization"`
	HeldPaiseAtAuthorization    *uint64               `json:"held_paise_at_authorization"`
	MaxQuantityPerTx            *uint32               `json:"max_quantity_per_tx"`
	MaxCumulativeQuantity       *uint32               `json:"max_cumulative_quantity"`
	QtyBoughtAtAuthorization    *uint32               `json:"qty_bought_at_authorization"`
	QtyHeldAtAuthorization      *uint32               `json:"qty_held_at_authorization"`
	VelocityPolicy              *VelocityPolicy       `json:"velocity_policy"`
	MerchantRestrictions        *MerchantRestrictions `json:"merchant_restrictions"`
	ValidFrom                   *string               `json:"valid_from"`
	ValidUntil                  *string               `json:"valid_until"`
	PermitTTLSecs               *int64                `json:"permit_ttl_secs"`
}

type VelocityPolicy struct {
	WindowSecs           int64  `json:"window_secs"`
	AskUserAfterRequests uint64 `json:"ask_user_after_requests"`
	BlockAfterRequests   uint64 `json:"block_after_requests"`
}

type MerchantRestrictions struct {
	VerifiedMerchantsOnly         bool   `json:"verified_merchants_only"`
	FirstTimeMerchantRequiresAppr bool   `json:"first_time_merchant_requires_approval"`
	MaxPriceDriftBps              uint32 `json:"max_price_drift_bps"`
	FeePolicy                     string `json:"fee_policy"`
	RequireAP2Evidence            bool   `json:"require_ap2_evidence"`
	RequireSellerQuote            bool   `json:"require_seller_quote"`
}

// AP2EvidenceSection (Section D).
type AP2EvidenceSection struct {
	Present                bool              `json:"present"`
	Protocol               string            `json:"protocol"`
	SpecVersion            string            `json:"spec_version"`
	SpecCommit             string            `json:"spec_commit"`
	AdapterContractVersion string            `json:"adapter_contract_version"`
	FlowMode               *string           `json:"flow_mode"`
	VerificationStatus     string            `json:"verification_status"`
	VerifiedAt             *string           `json:"verified_at"`
	VerificationErrorCodes []string          `json:"verification_error_codes"`
	MandateVCTs            *AP2MandateVCTs   `json:"mandate_vcts"`
	Bindings               *AP2Bindings      `json:"bindings"`
	TrustAnchors           []AP2TrustAnchor  `json:"trust_anchors"`
	Artifacts              []AP2Artifact     `json:"artifacts"`
}

type AP2MandateVCTs struct {
	OpenCheckoutMandateVCT *string `json:"open_checkout_mandate_vct"`
	CheckoutMandateVCT     *string `json:"checkout_mandate_vct"`
	OpenPaymentMandateVCT  *string `json:"open_payment_mandate_vct"`
	PaymentMandateVCT      *string `json:"payment_mandate_vct"`
}

type AP2Bindings struct {
	ComputedCheckoutHash       *string `json:"computed_checkout_hash"`
	ClosedCheckoutHash         *string `json:"closed_checkout_hash"`
	PaymentTransactionID       *string `json:"payment_transaction_id"`
	ClosedPaymentLeafHash      *string `json:"closed_payment_leaf_hash"`
	OpenCheckoutSDHash         *string `json:"open_checkout_sd_hash"`
	OpenPaymentConditionalTxID *string `json:"open_payment_conditional_tx_id"`
	BoundAgentJWKThumbprint    *string `json:"bound_agent_jwk_thumbprint"`
	ReceiptVerified            *bool   `json:"receipt_verified"`
	ReceiptReference           *string `json:"receipt_reference"`
}

type AP2TrustAnchor struct {
	Role                   string  `json:"role"`
	Kid                    *string `json:"kid"`
	Kty                    string  `json:"kty"`
	Crv                    string  `json:"crv"`
	FingerprintSHA256B64   string  `json:"fingerprint_sha256_b64url"`
}

type AP2Artifact struct {
	Role               string   `json:"role"`
	MediaType          string   `json:"media_type"`
	Serialization      string   `json:"serialization"`
	OriginalContent    string   `json:"original_content"`
	Disclosures        []string `json:"disclosures"`
	SHA256Hex          string   `json:"sha256_hex"`
	SHA256B64URL       string   `json:"sha256_b64url"`
	VerificationResult string   `json:"verification_result"`
	VerifiedAt         *string  `json:"verified_at"`
}

// PolicyEvaluationSection (Section E).
type PolicyEvaluationSection struct {
	RulesetVersion     string                 `json:"ruleset_version"`
	EngineDecision     string                 `json:"engine_decision"`
	ReasonCodes        []string               `json:"reason_codes"`
	ShortCircuited     bool                   `json:"short_circuited"`
	ShortCircuitRuleID *string                `json:"short_circuit_rule_id"`
	EvaluatedAt        *string                `json:"evaluated_at"`
	Rules              []RuleEvaluationRecord `json:"rules"`
	ExternalRisk       map[string]any         `json:"external_risk"`
}

type RuleEvaluationRecord struct {
	RuleID         string   `json:"rule_id"`
	RuleNumber     uint8    `json:"rule_number"`
	RuleVersion    string   `json:"rule_version"`
	Result         string   `json:"result"`
	DecisionEffect string   `json:"decision_effect"`
	ReasonCodes    []string `json:"reason_codes"`
	Explanation    string   `json:"explanation"`
	EvaluatedAt    *string  `json:"evaluated_at"`
	EvidenceRefs   []string `json:"evidence_refs"`
}

// PriceEvidenceSection (Section F).
type PriceEvidenceSection struct {
	Currency                    string          `json:"currency"`
	OriginalQuotedAmountMinor   uint64          `json:"original_quoted_amount_minor"`
	MerchantCheckoutAmountMinor uint64          `json:"merchant_checkout_amount_minor"`
	DifferenceMinor             int64           `json:"difference_minor"`
	DriftBpsTruncated           *uint64         `json:"drift_bps_truncated"`
	HasFractionalBpsRemainder   *bool           `json:"has_fractional_bps_remainder"`
	MaxAllowedDriftBps          *uint32         `json:"max_allowed_drift_bps"`
	DriftExceedsThreshold       *bool           `json:"drift_exceeds_threshold"`
	BreakdownValid              bool            `json:"breakdown_valid"`
	HasUndisclosedFees          bool            `json:"has_undisclosed_fees"`
	CheckoutArtifactRef         *string         `json:"checkout_artifact_ref"`
	SellerQuoteID               *string         `json:"seller_quote_id"`
	SellerQuoteDigestSHA256     *string         `json:"seller_quote_digest_sha256"`
	LineItems                   []json.RawMessage `json:"line_items"`
	PriceBreakdown              json.RawMessage `json:"price_breakdown"`
}

// UserDecisionSection (Section G).
type UserDecisionSection struct {
	ApprovalRequired      bool     `json:"approval_required"`
	AvailableOptions      []string `json:"available_options"`
	RecordedAction        *string  `json:"recorded_action"`
	AuthenticatedActorRef *string  `json:"authenticated_actor_ref"`
	ApprovalID            *string  `json:"approval_id"`
	DecisionTimestamp     *string  `json:"decision_timestamp"`
	DecisionOutcome       *string  `json:"decision_outcome"`
	PermitRef             *string  `json:"permit_ref"`
	ConsentProofNote      string   `json:"consent_proof_note"`
}

// ProviderLifecycleSection (Section H).
type ProviderLifecycleSection struct {
	ProviderName           string           `json:"provider_name"`
	CurrentAttemptState    string           `json:"current_attempt_state"`
	CurrentPermitState     *string          `json:"current_permit_state"`
	AuthorizationStatus    string           `json:"authorization_status"`
	CaptureStatus          string           `json:"capture_status"`
	SettlementStatus       string           `json:"settlement_status"`
	ProviderRef            *string          `json:"provider_ref"`
	CaptureRef             *string          `json:"capture_ref"`
	ProviderCode           *string          `json:"provider_code"`
	ProviderIdempotencyKey *string          `json:"provider_idempotency_key"`
	CaptureIdempotencyKey  *string          `json:"capture_idempotency_key"`
	Events                 []LifecycleEvent `json:"events"`
}

type LifecycleEvent struct {
	EventID        string         `json:"event_id"`
	PermitID       *string        `json:"permit_id"`
	TxID           string         `json:"tx_id"`
	SequenceNumber int64          `json:"sequence_number"`
	EventType      string         `json:"event_type"`
	OccurredAt     string         `json:"occurred_at"`
	RecordedAt     string         `json:"recorded_at"`
	EventSource    string         `json:"event_source"`
	Payload        map[string]any `json:"payload"`
	PrevEventHash  string         `json:"prev_event_hash"`
	EventHash      string         `json:"event_hash"`
}

// CompletenessSection (Section I).
type CompletenessSection struct {
	Status           string            `json:"status"`
	MissingArtifacts []MissingArtifact `json:"missing_artifacts"`
	Notes            []string          `json:"notes"`
}

type MissingArtifact struct {
	Category string `json:"category"`
	Required bool   `json:"required"`
	Reason   string `json:"reason"`
}

// IntegrityEnvelope holds canonical hash, event-chain summary, and optional Ed25519 signature.
type IntegrityEnvelope struct {
	Canonicalization     string             `json:"canonicalization"`
	HashAlgorithm        string             `json:"hash_algorithm"`
	PayloadDigestSHA256  string             `json:"payload_digest_sha256"`
	EventChainHeadHash   *string            `json:"event_chain_head_hash"`
	EventChainLength     int                `json:"event_chain_length"`
	EventChainVerified   bool               `json:"event_chain_verified"`
	SigningStatus        string             `json:"signing_status"`
	Signature            *SignatureEnvelope `json:"signature"`
}

type SignatureEnvelope struct {
	Algorithm    string `json:"algorithm"`
	KeyID        string `json:"key_id"`
	PublicKeyHex string `json:"public_key_hex"`
	SignatureHex string `json:"signature_hex"`
	SignedAt     string `json:"signed_at"`
}

// ExportFilter controls user-scoped VPEB export queries.
type ExportFilter struct {
	OwnerUserID string
	From        *time.Time
	To          *time.Time
	PermitID    string
	TxID        string
	TxIDs       []string
	Merchant    string
	Assistant   string
	Outcome     string
	Search      string
}
