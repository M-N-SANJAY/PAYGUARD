package recovery

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/payguard/gateway/internal/provider"
)

// ClaimedAttempt represents a single payment attempt leased exclusively by one recovery worker instance.
type ClaimedAttempt struct {
	AttemptID              string
	TxID                   string
	MissionID              string
	PermitID               string
	State                  string
	ProviderIdempotencyKey string
	CaptureIdempotencyKey  string
	ProviderRef            string
	AmountPaise            int64
	Quantity               int32
	ReconcileAttempts      int
}

// ReconcileStore abstracts the durable PostgreSQL lease and reconciliation operations.
type ReconcileStore interface {
	ExpireStaleHeldAttemptsTx(ctx context.Context, now time.Time, limit int) (int, error)
	ClaimReconcilableAttemptsTx(ctx context.Context, workerID string, now time.Time, leaseDuration time.Duration, staleAfter time.Duration, maxAttempts int, limit int) ([]ClaimedAttempt, error)
	ApplyReconciliationOutcomeTx(ctx context.Context, workerID string, attempt ClaimedAttempt, status provider.StatusResult, queryErr error, now time.Time) (string, error)
}

// Config configures the multi-instance-safe reconciliation worker.
type Config struct {
	WorkerID            string
	Interval            time.Duration
	LeaseDuration       time.Duration
	StaleSentAfter      time.Duration
	MaxReconcileAttempt int
	BatchSize           int
	Logger              *log.Logger
	NowFn               func() time.Time
}

// Worker inspects persisted SENT, CAPTURE_SENT, UNKNOWN, and expired HELD attempts
// and reconciles them safely using authoritative provider status evidence.
// UNKNOWN outcomes never auto-transition to FAILED or SUCCEEDED without provider proof.
type Worker struct {
	store    ReconcileStore
	provider provider.Provider
	cfg      Config
}

func NewWorker(store ReconcileStore, prov provider.Provider, cfg Config) *Worker {
	if cfg.WorkerID == "" {
		host, _ := os.Hostname()
		cfg.WorkerID = fmt.Sprintf("reconciler-%s-%d", host, os.Getpid())
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Second
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = 30 * time.Second
	}
	if cfg.StaleSentAfter <= 0 {
		cfg.StaleSentAfter = 5 * time.Second
	}
	if cfg.MaxReconcileAttempt <= 0 {
		cfg.MaxReconcileAttempt = 10
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 50
	}
	if cfg.NowFn == nil {
		cfg.NowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Worker{store: store, provider: prov, cfg: cfg}
}

// ReconcileSummary reports what a single reconciliation sweep did.
type ReconcileSummary struct {
	Expired    int
	Claimed    int
	Reconciled int
	StillOpen  int
	Errors     int
}

// ReconcileOnce performs one bounded, idempotent, multi-instance-safe reconciliation pass.
func (w *Worker) ReconcileOnce(ctx context.Context) (ReconcileSummary, error) {
	now := w.cfg.NowFn().UTC()
	var sum ReconcileSummary

	expCount, err := w.store.ExpireStaleHeldAttemptsTx(ctx, now, w.cfg.BatchSize)
	if err != nil {
		return sum, err
	}
	sum.Expired = expCount

	claimed, err := w.store.ClaimReconcilableAttemptsTx(
		ctx, w.cfg.WorkerID, now, w.cfg.LeaseDuration, w.cfg.StaleSentAfter, w.cfg.MaxReconcileAttempt, w.cfg.BatchSize,
	)
	if err != nil {
		return sum, err
	}
	sum.Claimed = len(claimed)

	for _, attempt := range claimed {
		if ctx.Err() != nil {
			break
		}
		idemKey := attempt.ProviderIdempotencyKey
		if attempt.State == "CAPTURE_SENT" && attempt.CaptureIdempotencyKey != "" {
			idemKey = attempt.CaptureIdempotencyKey
		}
		status, qErr := w.provider.QueryStatus(ctx, idemKey, attempt.ProviderRef)
		newState, applyErr := w.store.ApplyReconciliationOutcomeTx(ctx, w.cfg.WorkerID, attempt, status, qErr, w.cfg.NowFn().UTC())
		if applyErr != nil {
			sum.Errors++
			if w.cfg.Logger != nil {
				w.cfg.Logger.Printf("recovery worker=%s attempt=%s apply error: %v", w.cfg.WorkerID, attempt.AttemptID, applyErr)
			}
			continue
		}
		if newState == "UNKNOWN" {
			sum.StillOpen++
		} else {
			sum.Reconciled++
		}
	}
	return sum, nil
}

// Start runs reconciliation sweeps periodically until ctx is cancelled.
func (w *Worker) Start(ctx context.Context) {
	ticker := time.NewTicker(w.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := w.ReconcileOnce(ctx); err != nil && w.cfg.Logger != nil {
				w.cfg.Logger.Printf("recovery sweep error: %v", err)
			}
		}
	}
}
