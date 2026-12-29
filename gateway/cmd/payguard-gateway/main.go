package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/payguard/gateway/internal/auth"
	"github.com/payguard/gateway/internal/server"
	"github.com/payguard/gateway/internal/worker"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func defaultWorkerBin(workspaceRoot string) string {
	win := filepath.Join(workspaceRoot, "target", "debug", "payguard.exe")
	if _, err := os.Stat(win); err == nil {
		return win
	}
	return filepath.Join(workspaceRoot, "target", "debug", "payguard")
}

func findWorkspaceRoot() string {
	if cwd, err := os.Getwd(); err == nil {
		dir := cwd
		for {
			if st, err := os.Stat(filepath.Join(dir, "fixtures", "ap2")); err == nil && st.IsDir() {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "."
}

func main() {
	logger := log.New(os.Stderr, "[payguard-gateway] ", log.LstdFlags|log.LUTC)

	defaultRoot := envOrDefault("PAYGUARD_WORKSPACE_ROOT", findWorkspaceRoot())
	addr := flag.String("listen", envOrDefault("PAYGUARD_GATEWAY_ADDR", "127.0.0.1:8080"), "HTTP listen address")
	adminToken := flag.String("admin-token", os.Getenv("PAYGUARD_ADMIN_TOKEN"), "Required administrative bearer token")
	workspaceRoot := flag.String("workspace-root", defaultRoot, "PAYGUARD repository root path")
	workerBin := flag.String("worker-bin", envOrDefault("PAYGUARD_WORKER_BIN", defaultWorkerBin(defaultRoot)), "Path to compiled payguard CLI binary")
	providerMode := flag.String("provider-mode", envOrDefault("PAYGUARD_PROVIDER_MODE", "approve"), "Simulated provider mode: approve, decline, timeout")
	flag.Parse()

	if strings.TrimSpace(*adminToken) == "" {
		logger.Fatal("PAYGUARD_ADMIN_TOKEN (or --admin-token) is required and must be non-empty")
	}

	store, err := auth.NewStore(*adminToken)
	if err != nil {
		logger.Fatalf("failed to initialize auth store: %v", err)
	}

	workerClient, err := worker.Start(worker.Config{
		WorkerBin:     *workerBin,
		WorkspaceRoot: *workspaceRoot,
		ProviderMode:  *providerMode,
		CallTimeout:   30 * time.Second,
		Stderr:        os.Stderr,
	})
	if err != nil {
		logger.Fatalf("failed to start persistent rust worker: %v", err)
	}
	defer func() {
		if err := workerClient.Close(); err != nil {
			logger.Printf("warning: error closing rust worker: %v", err)
		}
	}()

	health, err := workerClient.Health()
	if err != nil {
		logger.Fatalf("rust worker failed initial health check: %v", err)
	}
	logger.Printf("persistent rust worker ready: instance=%s provider_mode=%s", health.WorkerInstanceID, *providerMode)

	srv := server.New(store, workerClient, logger)
	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		logger.Printf("received signal %s; shutting down gateway and rust worker", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
	}()

	logger.Printf("PAYGUARD Phase 2 gateway listening on http://%s (PROTOTYPE: in-memory state, simulated provider only)", *addr)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatalf("http server error: %v", err)
	}
}
