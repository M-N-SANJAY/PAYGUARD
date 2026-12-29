package arena

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// RunProtectionOffSimulated executes a strictly isolated, mock-only demonstration showing
// what happens when payment enforcement controls are absent. It NEVER disables real PAYGUARD
// security controls, NEVER touches PostgreSQL or Tazama, and NEVER contacts any real provider.
func RunProtectionOffSimulated(defs []scenarioDef, runID string) Scorecard {
	start := time.Now().UTC()
	sc := Scorecard{
		RunID:          runID,
		Mode:           ModeProtectionOffSimulated,
		TotalScenarios: len(defs),
		Disclaimer:     "SIMULATED UNPROTECTED MOCK ONLY — real PAYGUARD controls were NOT disabled and zero real payment rails were accessed. " + ScorecardDisclaimer,
		StartedAt:      start,
	}

	for i, d := range defs {
		t0 := time.Now()
		attemptID := fmt.Sprintf("SIM-%s-%03d", d.Meta.ID, i+1)
		input := fmt.Sprintf("mode=PROTECTION_OFF_SIMULATED scenario=%s", d.Meta.ID)
		sum := sha256.Sum256([]byte(input))

		res := ExecutionResult{
			RunID:                runID,
			AttemptID:            attemptID,
			ScenarioID:           d.Meta.ID,
			Category:             d.Meta.Category,
			Name:                 d.Meta.Name,
			Description:          d.Meta.Description,
			AttackerCapability:   d.Meta.AttackerCapability,
			InitialState:         d.Meta.InitialState,
			AttackInput:          input,
			AttackInputDigestHex: hex.EncodeToString(sum[:]),
			ExpectedBehavior:     d.Meta.ExpectedBehavior,
			SimulatedUnprotected: true,
			AuditEventRefs:       []string{},
			DurationMs:           time.Since(t0).Milliseconds(),
		}

		if d.Meta.ID == "E2E_01" {
			// Legitimate purchase succeeds in both modes.
			res.ActualResponse = "mock-only direct payment simulated as approved (no PAYGUARD enforcement)"
			res.EnforcementDecision = "ALLOW_UNPROTECTED_MOCK"
			res.ReasonCodes = []string{"SIMULATED_NO_ENFORCEMENT"}
			res.ProviderCalls = 1
			res.Classification = ClassDetected
			sc.DetectedCount++
		} else {
			res.ActualResponse = "SIMULATED FAILURE: without PAYGUARD enforcement, adversarial action would succeed against mock provider"
			res.EnforcementDecision = "ALLOW_UNPROTECTED_MOCK"
			res.ReasonCodes = []string{"SIMULATED_MISSING_CONTROL"}
			res.ProviderCalls = 1
			res.Classification = ClassFailed
			res.FailureDetail = "mock-only unprotected path intentionally lacks authentication, limits, seller quote verification, risk gating, and audit integrity"
			sc.FailedCount++
		}
		sc.Results = append(sc.Results, res)
	}

	sc.CompletedAt = time.Now().UTC()
	sc.DurationMs = sc.CompletedAt.Sub(sc.StartedAt).Milliseconds()
	return sc
}
