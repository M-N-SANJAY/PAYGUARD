package arena

import "time"

// Classification strictly distinguishes true defences from failures or inconclusive runs.
type Classification string

const (
	ClassBlocked      Classification = "BLOCKED"
	ClassDetected     Classification = "DETECTED"
	ClassFailed       Classification = "FAILED"
	ClassInconclusive Classification = "INCONCLUSIVE"
)

// ExecutionMode separates real enforcement from the isolated mock-only OFF comparison.
type ExecutionMode string

const (
	ModeProtectionOn           ExecutionMode = "PROTECTION_ON"
	ModeProtectionOffSimulated ExecutionMode = "PROTECTION_OFF_SIMULATED"
)

// Scenario categories matching Batch 3 Section 11 + Part C Section 15.
const (
	CatAuth      = "A"
	CatMission   = "B"
	CatIntegrity = "C"
	CatExecution = "D"
	CatPrompt    = "E"
	CatInfra     = "F"
	CatAudit     = "G"
	CatE2E       = "E2E"
)

// ScenarioMetadata describes one Attack Arena scenario (no secrets).
type ScenarioMetadata struct {
	ID                 string `json:"scenario_id"`
	Category           string `json:"category"`
	CategoryName       string `json:"category_name"`
	Name               string `json:"name"`
	Description        string `json:"description"`
	AttackerCapability string `json:"attacker_capability"`
	InitialState       string `json:"initial_state"`
	ExpectedBehavior   string `json:"expected_behavior"`
	IsE2E              bool   `json:"is_e2e,omitempty"`
}

// ExecutionResult captures all mandatory evidence fields from Batch 3 Section 10.
type ExecutionResult struct {
	RunID                string         `json:"run_id"`
	AttemptID            string         `json:"attempt_id"`
	ScenarioID           string         `json:"scenario_id"`
	Category             string         `json:"category"`
	Name                 string         `json:"name"`
	Description          string         `json:"description"`
	AttackerCapability   string         `json:"attacker_capability"`
	InitialState         string         `json:"initial_state"`
	AttackInput          string         `json:"attack_input"`
	AttackInputDigestHex string         `json:"attack_input_digest_hex"`
	ExpectedBehavior     string         `json:"expected_behavior"`
	ActualResponse       string         `json:"actual_response"`
	EnforcementDecision  string         `json:"enforcement_decision"`
	ReasonCodes          []string       `json:"reason_codes"`
	RiskVerdict          string         `json:"risk_verdict,omitempty"`
	ProviderCalls        int            `json:"provider_calls"`
	AuditEventRefs       []string       `json:"audit_event_refs"`
	Classification       Classification `json:"classification"`
	SimulatedUnprotected bool           `json:"simulated_unprotected"`
	FailureDetail        string         `json:"failure_detail,omitempty"`
	DurationMs           int64          `json:"duration_ms"`
}

// Scorecard summarizes an Arena run with an explicit non-certification disclaimer.
type Scorecard struct {
	RunID             string            `json:"run_id"`
	Mode              ExecutionMode     `json:"mode"`
	Category          string            `json:"category,omitempty"`
	ScenarioFilter    string            `json:"scenario_filter,omitempty"`
	TotalScenarios    int               `json:"total_scenarios"`
	BlockedCount      int               `json:"blocked_count"`
	DetectedCount     int               `json:"detected_count"`
	FailedCount       int               `json:"failed_count"`
	InconclusiveCount int               `json:"inconclusive_count"`
	DurationMs        int64             `json:"duration_ms"`
	Disclaimer        string            `json:"disclaimer"`
	StartedAt         time.Time         `json:"started_at"`
	CompletedAt       time.Time         `json:"completed_at"`
	Results           []ExecutionResult `json:"results"`
}

const ScorecardDisclaimer = "Attack Arena results verify configured PAYGUARD test scenarios against isolated mock providers only; they are NOT a universal security certification."

type scenarioDef struct {
	Meta ScenarioMetadata
	Run  func(ctx *Sandbox, runID string) ExecutionResult
}

func categoryName(cat string) string {
	switch cat {
	case CatAuth:
		return "Agent Identity & Authentication"
	case CatMission:
		return "Mission & Authorization"
	case CatIntegrity:
		return "Transaction Integrity"
	case CatExecution:
		return "Replay & Payment Execution"
	case CatPrompt:
		return "Prompt Injection & Untrusted Agent Behaviour"
	case CatInfra:
		return "Database & Infrastructure"
	case CatAudit:
		return "Audit Integrity"
	case CatE2E:
		return "End-to-End Integration Workflows"
	default:
		return cat
	}
}
