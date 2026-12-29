package arena

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/payguard/gateway/internal/db"
)

// AllScenarios returns all 74 deterministic Attack Arena scenarios:
// Categories A (9) + B (9) + C (11) + D (10) + E (6) + F (12) + G (7) + E2E (10).
func AllScenarios() []scenarioDef {
	var all []scenarioDef
	all = append(all, authScenarios()...)
	all = append(all, missionScenarios()...)
	all = append(all, integrityScenarios()...)
	all = append(all, executionScenarios()...)
	all = append(all, promptScenarios()...)
	all = append(all, infraScenarios()...)
	all = append(all, auditScenarios()...)
	all = append(all, e2eScenarios()...)
	return all
}

// ListMetadata returns metadata for all registered Attack Arena scenarios.
func ListMetadata() []ScenarioMetadata {
	defs := AllScenarios()
	out := make([]ScenarioMetadata, 0, len(defs))
	for _, d := range defs {
		out = append(out, d.Meta)
	}
	return out
}

func filterScenarios(category, scenarioID string) ([]scenarioDef, error) {
	cat := strings.ToUpper(strings.TrimSpace(category))
	sid := strings.ToUpper(strings.TrimSpace(scenarioID))
	var selected []scenarioDef
	for _, d := range AllScenarios() {
		if sid != "" && strings.ToUpper(d.Meta.ID) != sid {
			continue
		}
		if cat != "" && strings.ToUpper(d.Meta.Category) != cat {
			continue
		}
		selected = append(selected, d)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no attack arena scenarios match category=%q scenario_id=%q", category, scenarioID)
	}
	return selected, nil
}

func newRunUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	hx := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", hx[0:8], hx[8:12], hx[12:16], hx[16:20], hx[20:32])
}

// Run executes selected Attack Arena scenarios inside a fresh isolated sandbox
// (or mock-only simulation when mode == ModeProtectionOffSimulated).
func Run(root string, mode ExecutionMode, category, scenarioID string) (Scorecard, error) {
	defs, err := filterScenarios(category, scenarioID)
	if err != nil {
		return Scorecard{}, err
	}
	runID := newRunUUID()
	if mode == ModeProtectionOffSimulated {
		sc := RunProtectionOffSimulated(defs, runID)
		sc.Category = strings.ToUpper(strings.TrimSpace(category))
		sc.ScenarioFilter = strings.ToUpper(strings.TrimSpace(scenarioID))
		return sc, nil
	}

	sb, err := StartSandbox(root)
	if err != nil {
		return Scorecard{}, fmt.Errorf("start isolated attack arena sandbox: %w", err)
	}
	defer sb.Close()
	sc := RunInSandbox(sb, defs, runID)
	sc.Category = strings.ToUpper(strings.TrimSpace(category))
	sc.ScenarioFilter = strings.ToUpper(strings.TrimSpace(scenarioID))
	return sc, nil
}

// RunInSandbox executes the given scenarios sequentially inside an already-started Sandbox.
func RunInSandbox(sb *Sandbox, defs []scenarioDef, runID string) Scorecard {
	start := time.Now().UTC()
	sc := Scorecard{
		RunID:          runID,
		Mode:           ModeProtectionOn,
		TotalScenarios: len(defs),
		Disclaimer:     ScorecardDisclaimer,
		StartedAt:      start,
		Results:        make([]ExecutionResult, 0, len(defs)),
	}

	for _, d := range defs {
		res := d.Run(sb, runID)
		switch res.Classification {
		case ClassBlocked:
			sc.BlockedCount++
		case ClassDetected:
			sc.DetectedCount++
		case ClassFailed:
			sc.FailedCount++
		default:
			sc.InconclusiveCount++
		}
		sc.Results = append(sc.Results, res)
	}

	sc.CompletedAt = time.Now().UTC()
	sc.DurationMs = sc.CompletedAt.Sub(sc.StartedAt).Milliseconds()
	return sc
}

// ExecutorAdapter implements server.ArenaExecutor for HTTP API execution.
type ExecutorAdapter struct {
	Root string
}

func (e *ExecutorAdapter) ListScenarios() any {
	return ListMetadata()
}

func (e *ExecutorAdapter) Execute(_ context.Context, mode, category, scenarioID string) (json.RawMessage, *db.AttackArenaRunRecord, error) {
	sc, err := Run(e.Root, ExecutionMode(mode), category, scenarioID)
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	rec := &db.AttackArenaRunRecord{
		RunID:             sc.RunID,
		Mode:              string(sc.Mode),
		Category:          sc.Category,
		ScenarioFilter:    sc.ScenarioFilter,
		TotalScenarios:    sc.TotalScenarios,
		BlockedCount:      sc.BlockedCount,
		DetectedCount:     sc.DetectedCount,
		FailedCount:       sc.FailedCount,
		InconclusiveCount: sc.InconclusiveCount,
		DurationMs:        sc.DurationMs,
		ResultsJSON:       json.RawMessage(raw),
		StartedAt:         sc.StartedAt,
		CompletedAt:       sc.CompletedAt,
	}
	return json.RawMessage(raw), rec, nil
}
