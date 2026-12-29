package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/payguard/gateway/internal/db"
	"github.com/payguard/gateway/internal/tazama"
)

// ArenaExecutor decouples the HTTP server from internal/arena to avoid package cycles.
type ArenaExecutor interface {
	ListScenarios() any
	Execute(ctx context.Context, mode, category, scenarioID string) (json.RawMessage, *db.AttackArenaRunRecord, error)
}

func (s *Server) handleRiskHealth(w http.ResponseWriter, r *http.Request) {
	if s.riskEvaluator == nil {
		writeJSON(w, http.StatusOK, tazama.HealthStatus{
			Enabled:         false,
			Status:          "disabled",
			PolicyVersion:   tazama.PolicyVersion,
			ContractVersion: "tazama-v4.0.0",
		})
		return
	}
	hs := s.riskEvaluator.Health(r.Context())
	code := http.StatusOK
	if hs.Status == "unavailable" {
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, hs)
}

func (s *Server) handleListArenaScenarios(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.arenaExecutor == nil {
		writeError(w, http.StatusNotImplemented, "ARENA_UNCONFIGURED", "attack arena executor is not configured")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scenarios": s.arenaExecutor.ListScenarios()})
}

type runArenaRequestDTO struct {
	Mode       string `json:"mode,omitempty"`        // PROTECTION_ON | PROTECTION_OFF_SIMULATED
	Category   string `json:"category,omitempty"`    // A..G or E2E
	ScenarioID string `json:"scenario_id,omitempty"` // optional single scenario
}

func (s *Server) handleRunArena(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.arenaExecutor == nil {
		writeError(w, http.StatusNotImplemented, "ARENA_UNCONFIGURED", "attack arena executor is not configured")
		return
	}
	var req runArenaRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if req.Mode == "" {
		req.Mode = "PROTECTION_ON"
	}
	if req.Mode != "PROTECTION_ON" && req.Mode != "PROTECTION_OFF_SIMULATED" {
		writeError(w, http.StatusBadRequest, "INVALID_ARENA_MODE", "mode must be PROTECTION_ON or PROTECTION_OFF_SIMULATED")
		return
	}
	scorecardJSON, runRec, err := s.arenaExecutor.Execute(r.Context(), req.Mode, req.Category, req.ScenarioID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ARENA_EXECUTION_FAILED", err.Error())
		return
	}
	if s.durable != nil && runRec != nil {
		if saveErr := s.durable.SaveAttackArenaRun(r.Context(), *runRec); saveErr != nil {
			s.logger.Printf("warning: failed to persist attack arena run %s: %v", runRec.RunID, saveErr)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(scorecardJSON)
}

func (s *Server) handleListArenaRuns(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	runs, err := pg.ListAttackArenaRuns(r.Context(), 25)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleGetArenaRun(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	runID := r.PathValue("run_id")
	rec, err := pg.GetAttackArenaRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "ARENA_RUN_NOT_FOUND", err.Error())
			return
		}
		writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}
