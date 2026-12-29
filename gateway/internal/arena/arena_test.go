package arena_test

import (
	"context"
	"testing"

	"github.com/payguard/gateway/internal/arena"
)

func TestFullAttackArenaProtectionOn(t *testing.T) {
	root, err := arena.FindRepoRoot()
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	sb, err := arena.StartSandbox(root)
	if err != nil {
		t.Fatalf("StartSandbox: %v", err)
	}
	defer sb.Close()

	defs := arena.AllScenarios()
	if len(defs) != 74 {
		t.Fatalf("expected 74 scenarios (A:9 B:9 C:11 D:10 E:6 F:12 G:7 E2E:10), got %d", len(defs))
	}

	sc := arena.RunInSandbox(sb, defs, "test-full-arena-run-001")
	t.Logf("Attack Arena Scorecard: total=%d blocked=%d detected=%d failed=%d inconclusive=%d duration=%dms",
		sc.TotalScenarios, sc.BlockedCount, sc.DetectedCount, sc.FailedCount, sc.InconclusiveCount, sc.DurationMs)

	for _, r := range sc.Results {
		if r.Classification == arena.ClassFailed || r.Classification == arena.ClassInconclusive {
			t.Errorf("scenario %s (%s) %s: %s | resp=%s",
				r.ScenarioID, r.Name, r.Classification, r.FailureDetail, r.ActualResponse)
		}
	}

	if sc.FailedCount != 0 || sc.InconclusiveCount != 0 {
		t.Fatalf("expected 0 FAILED and 0 INCONCLUSIVE, got failed=%d inconclusive=%d", sc.FailedCount, sc.InconclusiveCount)
	}

	// Confirm the primary sandbox's own append-only audit chain remained 100% valid throughout.
	if _, err := sb.Anchor.AnchorNow(context.Background()); err != nil {
		t.Fatalf("AnchorNow: %v", err)
	}
	rep, err := sb.AuditVer.Verify(context.Background())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !rep.Valid {
		t.Fatalf("sandbox audit chain invalid after full arena run: %+v", rep.Errors)
	}
	t.Logf("Sandbox audit chain verified: events=%d checkpoints=%d", rep.EventsChecked, rep.CheckpointsChecked)
}

func TestAttackArenaProtectionOffSimulatedIsolation(t *testing.T) {
	root, err := arena.FindRepoRoot()
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	sc, err := arena.Run(root, arena.ModeProtectionOffSimulated, "", "")
	if err != nil {
		t.Fatalf("Run protection-off simulated: %v", err)
	}
	if sc.Mode != arena.ModeProtectionOffSimulated {
		t.Fatalf("expected PROTECTION_OFF_SIMULATED, got %s", sc.Mode)
	}
	if sc.TotalScenarios != 74 {
		t.Fatalf("expected 74 scenarios, got %d", sc.TotalScenarios)
	}
	for _, r := range sc.Results {
		if !r.SimulatedUnprotected {
			t.Fatalf("scenario %s must be marked SimulatedUnprotected=true", r.ScenarioID)
		}
	}
}
