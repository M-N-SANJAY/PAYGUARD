package evidence

import (
	"encoding/json"
	"strings"
	"time"
)

// AttemptStateMeta supplies current persisted lifecycle state (non-secret) for Sections A, B, G, H.
type AttemptStateMeta struct {
	BundleID               string
	AttemptID              string
	TxID                   string
	PermitID               *string
	OwnerUserID            string
	MissionID              string
	MissionVersion         uint64
	AgentID                string
	MerchantID             string
	PayeeID                string
	Currency               string
	AmountMinor            uint64
	Quantity               uint32
	Decision               string
	AttemptState           string
	PermitState            *string
	ReasonCodes            []string
	CheckoutHash           string
	ProviderRef            *string
	CaptureRef             *string
	ProviderCode           *string
	ProviderIdempotencyKey *string
	CaptureIdempotencyKey  *string
	PermitIssuedAt         *time.Time
	PermitExpiresAt        *time.Time
	CreatedAt              time.Time
	UpdatedAt              time.Time

	// Optional authorization-time metadata stored alongside snapshot
	AgentRegistrationStatus string
	AgentAuthorityActive    bool
	CapabilityGrant         *CapabilitySnapshot
	AgentKeyRefs            []KeyReference
	UserDecisionMeta        *UserDecisionSection
	ProviderName            string
	SnapshotMissing         bool
	RustSnapshotRaw         json.RawMessage
	Events                  []LifecycleEvent
}

// rustSnapshotMirror decodes the exact non-secret snapshot emitted by Rust `build_evidence_snapshot`.
type rustSnapshotMirror struct {
	SchemaVersion            string                   `json:"schema_version"`
	EvaluatedAt              string                   `json:"evaluated_at"`
	RequestFingerprintSHA256 string                   `json:"request_fingerprint_sha256"`
	IdempotencyKey           string                   `json:"idempotency_key"`
	TxID                     string                   `json:"tx_id"`
	ClaimedAgentID           string                   `json:"claimed_agent_id"`
	AuthenticatedAgentID     *string                  `json:"authenticated_agent_id"`
	CheckoutHash             string                   `json:"checkout_hash"`
	TxQuantity               uint32                   `json:"tx_quantity"`
	AgentAP2JWKFingerprint   *string                  `json:"agent_ap2_jwk_fingerprint"`
	MissionSnapshot          MissionSection           `json:"mission_snapshot"`
	MerchantSnapshot         rustMerchantSnapMirror   `json:"merchant_snapshot"`
	AP2Evidence              AP2EvidenceSection       `json:"ap2_evidence"`
	PolicyEvaluation         PolicyEvaluationSection  `json:"policy_evaluation"`
	PriceEvidence            PriceEvidenceSection     `json:"price_evidence"`
	UserDecision             UserDecisionSection      `json:"user_decision"`
	PermitSummary            *rustPermitSummaryMirror `json:"permit_summary"`
	SnapshotDigestSHA256     string                   `json:"snapshot_digest_sha256"`
}

type rustMerchantSnapMirror struct {
	MerchantID         string         `json:"merchant_id"`
	DisplayName        *string        `json:"display_name"`
	CanonicalDomain    *string        `json:"canonical_domain"`
	CheckoutDomain     string         `json:"checkout_domain"`
	PayeeID            string         `json:"payee_id"`
	RegisteredPayeeID  *string        `json:"registered_payee_id"`
	VerificationStatus string         `json:"verification_status"`
	PreviouslyPaid     *bool          `json:"previously_paid"`
	KeyReferences      []KeyReference `json:"key_references"`
	SellerQuoteID      *string        `json:"seller_quote_id"`
	SellerQuoteDigest  *string        `json:"seller_quote_digest_sha256"`
}

type rustPermitSummaryMirror struct {
	PermitID              string  `json:"permit_id"`
	MissionVersion        uint64  `json:"mission_version"`
	MissionDigestHex      string  `json:"mission_digest_hex"`
	AuthorizedAmountPaise uint64  `json:"authorized_amount_paise"`
	Currency              string  `json:"currency"`
	CheckoutHash          string  `json:"checkout_hash"`
	SellerQuoteDigestHex  *string `json:"seller_quote_digest_hex"`
	IssuedAt              string  `json:"issued_at"`
	ExpiresAt             string  `json:"expires_at"`
	SigningKeyID          string  `json:"signing_key_id"`
}

func formatTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

func deriveLifecycleStatuses(attemptState string, permitState *string) (authStatus, captureStatus, settlementStatus string) {
	ps := ""
	if permitState != nil {
		ps = strings.ToUpper(*permitState)
	}
	switch strings.ToUpper(attemptState) {
	case "BLOCKED":
		return "BLOCKED_BEFORE_DISPATCH", "NOT_CAPTURED", "NOT_SETTLED"
	case "ASK_USER":
		return "AWAITING_USER_DECISION", "NOT_CAPTURED", "NOT_SETTLED"
	case "HELD":
		return "PERMIT_ISSUED_NOT_DISPATCHED", "NOT_CAPTURED", "NOT_SETTLED"
	case "SENT":
		return "DISPATCH_IN_FLIGHT", "NOT_CAPTURED", "NOT_SETTLED"
	case "PROVIDER_AUTHORIZED":
		return "AUTHORIZED_AT_PROVIDER", "NOT_CAPTURED", "NOT_SETTLED"
	case "CAPTURE_SENT":
		return "AUTHORIZED_AT_PROVIDER", "CAPTURE_PENDING", "NOT_SETTLED"
	case "SUCCEEDED":
		return "AUTHORIZED_AT_PROVIDER", "CAPTURED", "CAPTURED_NOT_SETTLED"
	case "FAILED":
		if ps == "PROVIDER_DECLINED" {
			return "PROVIDER_DECLINED", "NOT_CAPTURED", "NOT_SETTLED"
		}
		return "FAILED", "NOT_CAPTURED", "NOT_SETTLED"
	case "UNKNOWN":
		return "UNKNOWN_IN_DOUBT", "UNKNOWN", "UNKNOWN"
	case "ABORTED":
		return "ABORTED_BEFORE_DISPATCH", "NOT_CAPTURED", "NOT_SETTLED"
	case "EXPIRED":
		return "EXPIRED", "NOT_CAPTURED", "NOT_SETTLED"
	default:
		return strings.ToUpper(attemptState), "NOT_CAPTURED", "NOT_SETTLED"
	}
}

func isInFlightState(state string) bool {
	switch strings.ToUpper(state) {
	case "RECEIVED", "ASK_USER", "HELD", "SENT", "PROVIDER_AUTHORIZED", "CAPTURE_SENT", "UNKNOWN":
		return true
	default:
		return false
	}
}

// BuildEvidencePayload assembles Sections A-I strictly from persisted immutable snapshot data
// and ordered lifecycle events. It NEVER recalculates Rust rules or reconstructs historical
// Mission policy from live mutable tables.
func BuildEvidencePayload(meta AttemptStateMeta) (EvidencePayload, error) {
	providerName := meta.ProviderName
	if providerName == "" {
		providerName = "payguard-simulated-provider"
	}
	authStatus, captureStatus, settlementStatus := deriveLifecycleStatuses(meta.AttemptState, meta.PermitState)
	events := meta.Events
	if events == nil {
		events = []LifecycleEvent{}
	}

	var missing []MissingArtifact
	var notes []string

	var snap rustSnapshotMirror
	hasSnapshot := !meta.SnapshotMissing && len(meta.RustSnapshotRaw) > 0
	if hasSnapshot {
		if err := json.Unmarshal(meta.RustSnapshotRaw, &snap); err != nil {
			hasSnapshot = false
			missing = append(missing, MissingArtifact{
				Category: "AUTHORIZATION_EVIDENCE_SNAPSHOT",
				Required: true,
				Reason:   "Persisted Rust authorization snapshot could not be parsed.",
			})
		}
	} else {
		missing = append(missing, MissingArtifact{
			Category: "AUTHORIZATION_EVIDENCE_SNAPSHOT",
			Required: true,
			Reason:   "No immutable authorization-time snapshot was persisted for this attempt.",
		})
	}

	createdStr := meta.CreatedAt.UTC().Format(time.RFC3339)
	updatedStr := meta.UpdatedAt.UTC().Format(time.RFC3339)
	attemptID := meta.AttemptID
	bundleID := meta.BundleID
	if bundleID == "" {
		bundleID = "VPEB_" + meta.TxID
	}

	var evalAt *string
	var reqFP *string
	idempotencyKey := ""
	if hasSnapshot {
		if snap.EvaluatedAt != "" {
			v := snap.EvaluatedAt
			evalAt = &v
		}
		if snap.RequestFingerprintSHA256 != "" {
			v := snap.RequestFingerprintSHA256
			reqFP = &v
		}
		idempotencyKey = snap.IdempotencyKey
	}

	permitIssuedAt := formatTimePtr(meta.PermitIssuedAt)
	permitExpiresAt := formatTimePtr(meta.PermitExpiresAt)
	if hasSnapshot && snap.PermitSummary != nil {
		if permitIssuedAt == nil && snap.PermitSummary.IssuedAt != "" {
			v := snap.PermitSummary.IssuedAt
			permitIssuedAt = &v
		}
		if permitExpiresAt == nil && snap.PermitSummary.ExpiresAt != "" {
			v := snap.PermitSummary.ExpiresAt
			permitExpiresAt = &v
		}
	}

	txSection := TransactionSection{
		BundleID:                 bundleID,
		PermitID:                 meta.PermitID,
		AttemptID:                &attemptID,
		TxID:                     meta.TxID,
		IdempotencyKey:           idempotencyKey,
		RequestFingerprintSHA256: reqFP,
		MissionID:                meta.MissionID,
		Currency:                 meta.Currency,
		AmountMinor:              meta.AmountMinor,
		Quantity:                 meta.Quantity,
		Decision:                 meta.Decision,
		LifecycleState:           meta.AttemptState,
		PermitState:              meta.PermitState,
		SettlementStatus:         settlementStatus,
		CheckoutHash:             meta.CheckoutHash,
		Timestamps: TransactionTimestamps{
			CreatedAt:       &createdStr,
			EvaluatedAt:     evalAt,
			PermitIssuedAt:  permitIssuedAt,
			PermitExpiresAt: permitExpiresAt,
			UpdatedAt:       &updatedStr,
		},
	}

	// Participants (Section B)
	agentKeyRefs := meta.AgentKeyRefs
	if agentKeyRefs == nil {
		agentKeyRefs = []KeyReference{}
	}
	if hasSnapshot && snap.AgentAP2JWKFingerprint != nil {
		agentKeyRefs = append(agentKeyRefs, KeyReference{
			Role:              "AGENT_AP2_CONFIRMATION_P256",
			Algorithm:         "ES256",
			FingerprintSHA256: *snap.AgentAP2JWKFingerprint,
		})
	}
	regStatus := meta.AgentRegistrationStatus
	if regStatus == "" {
		regStatus = "REGISTERED"
	}
	var regAgentID *string
	var authAgentID *string
	claimedAgentID := meta.AgentID
	if meta.AgentID != "" {
		aid := meta.AgentID
		regAgentID = &aid
		authAgentID = &aid
	}
	if hasSnapshot {
		if snap.ClaimedAgentID != "" {
			claimedAgentID = snap.ClaimedAgentID
		}
		if snap.AuthenticatedAgentID != nil {
			authAgentID = snap.AuthenticatedAgentID
		}
	}
	var userRef *string
	if meta.OwnerUserID != "" {
		u := meta.OwnerUserID
		userRef = &u
	}

	merchantPart := MerchantParticipant{
		MerchantID:         meta.MerchantID,
		CheckoutDomain:     "",
		PayeeID:            meta.PayeeID,
		VerificationStatus: "UNKNOWN",
		KeyReferences:      []KeyReference{},
	}
	if hasSnapshot {
		mk := snap.MerchantSnapshot.KeyReferences
		if mk == nil {
			mk = []KeyReference{}
		}
		merchantPart = MerchantParticipant{
			MerchantID:         snap.MerchantSnapshot.MerchantID,
			DisplayName:        snap.MerchantSnapshot.DisplayName,
			CanonicalDomain:    snap.MerchantSnapshot.CanonicalDomain,
			CheckoutDomain:     snap.MerchantSnapshot.CheckoutDomain,
			PayeeID:            snap.MerchantSnapshot.PayeeID,
			RegisteredPayeeID:  snap.MerchantSnapshot.RegisteredPayeeID,
			VerificationStatus: snap.MerchantSnapshot.VerificationStatus,
			PreviouslyPaid:     snap.MerchantSnapshot.PreviouslyPaid,
			KeyReferences:      mk,
		}
	}
	participants := ParticipantsSection{
		UserRef: userRef,
		Agent: AgentParticipant{
			RegisteredAgentID:      regAgentID,
			ClaimedAgentID:         claimedAgentID,
			AuthenticatedAgentID:   authAgentID,
			RegistrationStatus:     regStatus,
			PaymentAuthorityActive: meta.AgentAuthorityActive,
			CapabilityGrant:        meta.CapabilityGrant,
			KeyReferences:          agentKeyRefs,
		},
		Merchant: merchantPart,
	}

	// Mission snapshot (Section C) — NEVER reconstructed from mutable current missions table.
	missionSec := MissionSection{
		Present:   false,
		MissionID: meta.MissionID,
	}
	if hasSnapshot {
		missionSec = snap.MissionSnapshot
	} else {
		missing = append(missing, MissingArtifact{
			Category: "MISSION_POLICY_SNAPSHOT",
			Required: true,
			Reason:   "Historical Mission configuration at authorization time was not captured; live policy is never substituted.",
		})
	}

	// AP2 Evidence (Section D)
	ap2Sec := AP2EvidenceSection{
		Present:                false,
		Protocol:               "AP2",
		SpecVersion:            AP2SpecVersion,
		SpecCommit:             AP2SpecCommit,
		AdapterContractVersion: AP2ContractVersion,
		VerificationStatus:     "NOT_PRESENT",
		VerificationErrorCodes: []string{},
		TrustAnchors:           []AP2TrustAnchor{},
		Artifacts:              []AP2Artifact{},
	}
	if hasSnapshot {
		ap2Sec = snap.AP2Evidence
		if ap2Sec.VerificationErrorCodes == nil {
			ap2Sec.VerificationErrorCodes = []string{}
		}
		if ap2Sec.TrustAnchors == nil {
			ap2Sec.TrustAnchors = []AP2TrustAnchor{}
		}
		if ap2Sec.Artifacts == nil {
			ap2Sec.Artifacts = []AP2Artifact{}
		}
		// Surface missing AP2 receipt honestly when AP2 bundle is present without receipt artifact.
		if ap2Sec.Present {
			hasReceipt := false
			for _, a := range ap2Sec.Artifacts {
				if a.Role == "PAYMENT_RECEIPT" || a.Role == "CHECKOUT_RECEIPT" {
					hasReceipt = true
					break
				}
			}
			if !hasReceipt {
				for _, ev := range events {
					if ev.EventType == "AP2_RECEIPT_RECORDED" {
						hasReceipt = true
						break
					}
				}
			}
			if !hasReceipt {
				missing = append(missing, MissingArtifact{
					Category: "AP2_RECEIPT",
					Required: false,
					Reason:   "No AP2 checkout or payment receipt JWT was supplied for this transaction.",
				})
			}
			if ap2Sec.VerificationStatus == "VERIFIER_UNAVAILABLE" {
				missing = append(missing, MissingArtifact{
					Category: "AP2_VERIFICATION_RESULT",
					Required: true,
					Reason:   "AP2 verifier was unavailable during authorization.",
				})
			}
		} else if missionSec.MerchantRestrictions != nil && missionSec.MerchantRestrictions.RequireAP2Evidence {
			missing = append(missing, MissingArtifact{
				Category: "AP2_MANDATE_BUNDLE",
				Required: true,
				Reason:   "Mission required AP2 evidence but none was presented.",
			})
		}
	}

	// Policy evaluation (Section E)
	reasons := meta.ReasonCodes
	if reasons == nil {
		reasons = []string{}
	}
	policySec := PolicyEvaluationSection{
		RulesetVersion: PolicyRulesetVersion,
		EngineDecision: meta.Decision,
		ReasonCodes:    reasons,
		ShortCircuited: false,
		EvaluatedAt:    evalAt,
		Rules:          []RuleEvaluationRecord{},
	}
	if hasSnapshot {
		policySec = snap.PolicyEvaluation
		if policySec.ReasonCodes == nil {
			policySec.ReasonCodes = []string{}
		}
		if policySec.Rules == nil {
			policySec.Rules = []RuleEvaluationRecord{}
		}
		for i := range policySec.Rules {
			if policySec.Rules[i].ReasonCodes == nil {
				policySec.Rules[i].ReasonCodes = []string{}
			}
			if policySec.Rules[i].EvidenceRefs == nil {
				policySec.Rules[i].EvidenceRefs = []string{}
			}
		}
	} else {
		missing = append(missing, MissingArtifact{
			Category: "RULES_EVALUATION_TRACE",
			Required: true,
			Reason:   "Per-rule evaluation trace (Rules 1-10) was not captured at authorization time.",
		})
	}

	// Price evidence (Section F)
	priceSec := PriceEvidenceSection{
		Currency:                    meta.Currency,
		OriginalQuotedAmountMinor:   meta.AmountMinor,
		MerchantCheckoutAmountMinor: meta.AmountMinor,
		DifferenceMinor:             0,
		BreakdownValid:              false,
		HasUndisclosedFees:          false,
		LineItems:                   []json.RawMessage{},
		PriceBreakdown:              json.RawMessage("null"),
	}
	if hasSnapshot {
		priceSec = snap.PriceEvidence
		if priceSec.LineItems == nil {
			priceSec.LineItems = []json.RawMessage{}
		}
		if len(priceSec.PriceBreakdown) == 0 {
			priceSec.PriceBreakdown = json.RawMessage("null")
		}
	} else {
		missing = append(missing, MissingArtifact{
			Category: "PRICE_BREAKDOWN_EVIDENCE",
			Required: true,
			Reason:   "Original quoted amount and checkout breakdown were not captured.",
		})
	}

	// User decision evidence (Section G)
	userDec := UserDecisionSection{
		ApprovalRequired: meta.Decision == "ASK_USER",
		AvailableOptions: []string{},
		PermitRef:        meta.PermitID,
		ConsentProofNote: DefaultConsentNote,
	}
	if hasSnapshot {
		userDec = snap.UserDecision
		if userDec.AvailableOptions == nil {
			userDec.AvailableOptions = []string{}
		}
		if userDec.PermitRef == nil && meta.PermitID != nil {
			userDec.PermitRef = meta.PermitID
		}
		if userDec.ConsentProofNote == "" {
			userDec.ConsentProofNote = DefaultConsentNote
		}
	}
	if meta.UserDecisionMeta != nil {
		if meta.UserDecisionMeta.AuthenticatedActorRef != nil {
			userDec.AuthenticatedActorRef = meta.UserDecisionMeta.AuthenticatedActorRef
		}
		if meta.UserDecisionMeta.ApprovalID != nil {
			userDec.ApprovalID = meta.UserDecisionMeta.ApprovalID
		}
		if meta.UserDecisionMeta.DecisionTimestamp != nil {
			userDec.DecisionTimestamp = meta.UserDecisionMeta.DecisionTimestamp
		}
		if meta.UserDecisionMeta.RecordedAction != nil {
			userDec.RecordedAction = meta.UserDecisionMeta.RecordedAction
		}
		if meta.UserDecisionMeta.DecisionOutcome != nil {
			userDec.DecisionOutcome = meta.UserDecisionMeta.DecisionOutcome
		}
	}

	// Provider lifecycle (Section H)
	lifecycleSec := ProviderLifecycleSection{
		ProviderName:           providerName,
		CurrentAttemptState:    meta.AttemptState,
		CurrentPermitState:     meta.PermitState,
		AuthorizationStatus:    authStatus,
		CaptureStatus:          captureStatus,
		SettlementStatus:       settlementStatus,
		ProviderRef:            meta.ProviderRef,
		CaptureRef:             meta.CaptureRef,
		ProviderCode:           meta.ProviderCode,
		ProviderIdempotencyKey: meta.ProviderIdempotencyKey,
		CaptureIdempotencyKey:  meta.CaptureIdempotencyKey,
		Events:                 events,
	}
	if len(events) == 0 {
		missing = append(missing, MissingArtifact{
			Category: "LIFECYCLE_EVENT_CHAIN",
			Required: true,
			Reason:   "No lifecycle events were recorded for this payment attempt.",
		})
	}

	// Completeness (Section I) — distinct from transaction outcome!
	if settlementStatus == "CAPTURED_NOT_SETTLED" {
		notes = append(notes, "Provider confirmed capture only; bank settlement is not inferred from CAPTURED state.")
	}
	if missing == nil {
		missing = []MissingArtifact{}
	}
	hasRequiredMissing := false
	hasAnyMissing := len(missing) > 0
	for _, m := range missing {
		if m.Required {
			hasRequiredMissing = true
			break
		}
	}

	compStatus := CompletenessComplete
	if isInFlightState(meta.AttemptState) {
		compStatus = CompletenessPending
		notes = append(notes, "Transaction lifecycle is still in progress or awaiting reconciliation.")
	} else if hasRequiredMissing || hasAnyMissing {
		compStatus = CompletenessPartial
	}

	return EvidencePayload{
		Transaction:       txSection,
		Participants:      participants,
		Mission:           missionSec,
		AP2Evidence:       ap2Sec,
		PolicyEvaluation:  policySec,
		PriceEvidence:     priceSec,
		UserDecision:      userDec,
		ProviderLifecycle: lifecycleSec,
		Completeness: CompletenessSection{
			Status:           compStatus,
			MissingArtifacts: missing,
			Notes:            notes,
		},
	}, nil
}
