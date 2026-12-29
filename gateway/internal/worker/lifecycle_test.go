package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if st, err := os.Stat(filepath.Join(dir, "fixtures", "ap2")); err == nil && st.IsDir() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate PAYGUARD repo root from %s", dir)
		}
		dir = parent
	}
}

func workerBinPath(t *testing.T, root string) string {
	t.Helper()
	for _, name := range []string{"payguard.exe", "payguard"} {
		p := filepath.Join(root, "target", "debug", name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Fatalf("compiled payguard binary not found under %s/target/debug (run cargo build --workspace)", root)
	return ""
}

func pidExistsWindows(pid int) bool {
	out, err := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV", "/NH").Output()
	if err != nil {
		return false
	}
	line := strings.TrimSpace(string(out))
	return strings.Contains(line, fmt.Sprintf(`"%d"`, pid))
}

func waitForPIDGoneWindows(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !pidExistsWindows(pid) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("process PID %d still alive after %s", pid, timeout)
}

func TestHelperIgnoreEOF(t *testing.T) {
	if os.Getenv("PAYGUARD_TEST_HELPER_IGNORE_EOF") != "1" {
		return
	}
	time.Sleep(60 * time.Second)
}

func TestGracefulShutdownClosesRustWorker(t *testing.T) {
	root := findRepoRoot(t)
	c, err := Start(Config{
		WorkerBin:       workerBinPath(t, root),
		WorkspaceRoot:   root,
		ProviderMode:    "approve",
		CallTimeout:     10 * time.Second,
		ShutdownTimeout: 3 * time.Second,
		Stderr:          io.Discard,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	h, err := c.Health()
	if err != nil {
		_ = c.Close()
		t.Fatalf("Health: %v", err)
	}
	if h.PID == 0 || int(h.PID) != c.WorkerPID() {
		_ = c.Close()
		t.Fatalf("unexpected worker PID: health=%d client=%d", h.PID, c.WorkerPID())
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-c.WaitDone():
	case <-time.After(3 * time.Second):
		t.Fatalf("worker PID %d did not exit within 3s of Close()", h.PID)
	}
	if runtime.GOOS == "windows" {
		waitForPIDGoneWindows(t, int(h.PID), 2*time.Second)
	}
}

func TestWorkerCrashFailsClosedAndNeverSilentlyRestarts(t *testing.T) {
	root := findRepoRoot(t)
	c, err := Start(Config{
		WorkerBin:       workerBinPath(t, root),
		WorkspaceRoot:   root,
		ProviderMode:    "approve",
		CallTimeout:     5 * time.Second,
		ShutdownTimeout: 2 * time.Second,
		Stderr:          io.Discard,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	origPID := c.WorkerPID()
	if origPID <= 0 {
		t.Fatalf("invalid worker PID %d", origPID)
	}
	proc, err := os.FindProcess(origPID)
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill worker PID %d: %v", origPID, err)
	}

	select {
	case <-c.WaitDone():
	case <-time.After(3 * time.Second):
		t.Fatalf("killed worker PID %d did not report exit", origPID)
	}

	for i := 0; i < 3; i++ {
		if _, err := c.Health(); !errors.Is(err, ErrWorkerUnavailable) {
			t.Fatalf("attempt %d: expected ErrWorkerUnavailable after crash, got %v", i+1, err)
		}
		if c.WorkerPID() != origPID {
			t.Fatalf("worker must NOT silently restart: orig=%d now=%d", origPID, c.WorkerPID())
		}
	}
}

func TestBoundedShutdownDoesNotHang(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperIgnoreEOF")
	cmd.Env = append(os.Environ(), "PAYGUARD_TEST_HELPER_IGNORE_EOF=1")
	cmd.Stderr = io.Discard

	c, err := startCommand(cmd, 2*time.Second, 400*time.Millisecond)
	if err != nil {
		t.Fatalf("startCommand: %v", err)
	}

	start := time.Now()
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 3*time.Second {
		t.Fatalf("bounded shutdown took too long: %s", elapsed)
	}
	select {
	case <-c.WaitDone():
	case <-time.After(2 * time.Second):
		t.Fatalf("unresponsive child process was not terminated by bounded Close()")
	}
}

func TestUnexpectedGatewayForceKillTerminatesRustWorker(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows Job Object force-kill verification runs on Windows")
	}

	root := findRepoRoot(t)
	gwBin := filepath.Join(t.TempDir(), "payguard-gateway-test.exe")
	buildCmd := exec.Command("go", "build", "-o", gwBin, "./cmd/payguard-gateway")
	buildCmd.Dir = filepath.Join(root, "gateway")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build gateway: %v output=%s", err, string(out))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	gwCmd := exec.Command(gwBin, "--listen", addr, "--workspace-root", root, "--worker-bin", workerBinPath(t, root))
	gwCmd.Env = append(os.Environ(), "PAYGUARD_ADMIN_TOKEN=job-object-test-admin-token")
	gwCmd.Stderr = io.Discard
	if err := gwCmd.Start(); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	t.Cleanup(func() {
		if gwCmd.Process != nil {
			_ = gwCmd.Process.Kill()
			_ = gwCmd.Wait()
		}
	})

	var workerPID int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			var payload struct {
				Worker struct {
					PID int `json:"pid"`
				} `json:"worker"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&payload)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && payload.Worker.PID > 0 {
				workerPID = payload.Worker.PID
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if workerPID == 0 {
		t.Fatalf("gateway never reported healthy worker PID on %s", addr)
	}
	if !pidExistsWindows(workerPID) {
		t.Fatalf("expected worker PID %d to be running before force-kill", workerPID)
	}

	// Simulate crash / TerminateProcess: no defer or signal handler runs.
	if err := gwCmd.Process.Kill(); err != nil {
		t.Fatalf("force-kill gateway: %v", err)
	}
	_ = gwCmd.Wait()

	waitForPIDGoneWindows(t, workerPID, 3*time.Second)
}

func TestGracefulBackgroundShutdownViaLocalEvent(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows local named shutdown event runs on Windows")
	}

	root := findRepoRoot(t)
	gwBin := filepath.Join(t.TempDir(), "payguard-gateway-graceful.exe")
	buildCmd := exec.Command("go", "build", "-o", gwBin, "./cmd/payguard-gateway")
	buildCmd.Dir = filepath.Join(root, "gateway")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build gateway: %v output=%s", err, string(out))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	var stderrBuf strings.Builder
	gwCmd := exec.Command(gwBin, "--listen", addr, "--workspace-root", root, "--worker-bin", workerBinPath(t, root))
	gwCmd.Env = append(os.Environ(), "PAYGUARD_ADMIN_TOKEN=graceful-event-test-admin-token")
	gwCmd.Stderr = &stderrBuf
	if err := gwCmd.Start(); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	t.Cleanup(func() {
		if gwCmd.Process != nil {
			_ = gwCmd.Process.Kill()
		}
	})

	var workerPID int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			var payload struct {
				Worker struct {
					PID int `json:"pid"`
				} `json:"worker"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&payload)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && payload.Worker.PID > 0 {
				workerPID = payload.Worker.PID
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if workerPID == 0 {
		t.Fatalf("gateway never reported healthy worker PID on %s; stderr=%s", addr, stderrBuf.String())
	}

	// Signal Local\PAYGUARD_SHUTDOWN_<gwPID> via PowerShell EventWaitHandle (exact stop-payguard.ps1 mechanism).
	evtName := fmt.Sprintf(`Local\PAYGUARD_SHUTDOWN_%d`, gwCmd.Process.Pid)
	sigCmd := exec.Command("powershell", "-NoProfile", "-Command",
		fmt.Sprintf(`$e = [System.Threading.EventWaitHandle]::OpenExisting('%s'); [void]$e.Set(); $e.Dispose()`, evtName))
	if out, err := sigCmd.CombinedOutput(); err != nil {
		t.Fatalf("signal event %s: %v out=%s", evtName, err, string(out))
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- gwCmd.Wait() }()
	select {
	case err := <-waitCh:
		if err != nil {
			t.Fatalf("expected clean exit code 0 on graceful event shutdown, got %v; stderr=%s", err, stderrBuf.String())
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("gateway did not shut down gracefully within 6s; stderr=%s", stderrBuf.String())
	}

	logs := stderrBuf.String()
	if !strings.Contains(logs, "received local graceful shutdown event") {
		t.Fatalf("missing graceful shutdown event log; stderr=%s", logs)
	}
	if !strings.Contains(logs, "payguard-worker: exiting") {
		t.Fatalf("missing clean worker EOF exit log; stderr=%s", logs)
	}
	waitForPIDGoneWindows(t, workerPID, 3*time.Second)
}

func TestHealthzReportsGatewayPIDOnHealthyAndDegradedStates(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("uses Windows PID inspection helpers")
	}

	root := findRepoRoot(t)
	gwBin := filepath.Join(t.TempDir(), "payguard-gateway-healthz.exe")
	buildCmd := exec.Command("go", "build", "-o", gwBin, "./cmd/payguard-gateway")
	buildCmd.Dir = filepath.Join(root, "gateway")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build gateway: %v output=%s", err, string(out))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	gwCmd := exec.Command(gwBin, "--listen", addr, "--workspace-root", root, "--worker-bin", workerBinPath(t, root))
	gwCmd.Env = append(os.Environ(), "PAYGUARD_ADMIN_TOKEN=healthz-pid-test-admin-token")
	gwCmd.Stderr = io.Discard
	if err := gwCmd.Start(); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	t.Cleanup(func() {
		if gwCmd.Process != nil {
			_ = gwCmd.Process.Kill()
			_ = gwCmd.Wait()
		}
	})

	wantGwPID := gwCmd.Process.Pid
	var workerPID int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			var payload struct {
				GatewayStatus string `json:"gateway_status"`
				GatewayPID    int    `json:"gateway_pid"`
				WorkerStatus  string `json:"worker_status"`
				Worker        struct {
					PID int `json:"pid"`
				} `json:"worker"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&payload)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && payload.Worker.PID > 0 {
				if payload.GatewayStatus != "ok" || payload.WorkerStatus != "ok" {
					t.Fatalf("unexpected healthy status payload: %+v", payload)
				}
				if payload.GatewayPID != wantGwPID {
					t.Fatalf("healthy /healthz gateway_pid mismatch: want=%d got=%d", wantGwPID, payload.GatewayPID)
				}
				workerPID = payload.Worker.PID
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if workerPID == 0 {
		t.Fatalf("gateway never reported healthy worker PID on %s", addr)
	}

	// Kill only the Rust worker and verify degraded /healthz still reports gateway_pid.
	proc, err := os.FindProcess(workerPID)
	if err != nil {
		t.Fatalf("FindProcess(%d): %v", workerPID, err)
	}
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill worker PID %d: %v", workerPID, err)
	}
	waitForPIDGoneWindows(t, workerPID, 3*time.Second)

	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("degraded /healthz GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after worker kill, got %d", resp.StatusCode)
	}
	var deg struct {
		GatewayStatus string `json:"gateway_status"`
		GatewayPID    int    `json:"gateway_pid"`
		WorkerStatus  string `json:"worker_status"`
		ErrorCode     string `json:"error_code"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&deg); err != nil {
		t.Fatalf("decode degraded /healthz: %v", err)
	}
	if deg.GatewayStatus != "degraded" || deg.WorkerStatus != "unavailable" || deg.ErrorCode != "WORKER_UNAVAILABLE" {
		t.Fatalf("unexpected degraded /healthz payload: %+v", deg)
	}
	if deg.GatewayPID != wantGwPID {
		t.Fatalf("degraded /healthz gateway_pid mismatch: want=%d got=%d", wantGwPID, deg.GatewayPID)
	}
}

func TestDuplicatePortBindFailsFastWithoutSpawningOrphanWorker(t *testing.T) {
	root := findRepoRoot(t)
	gwBin := filepath.Join(t.TempDir(), "payguard-gateway-port-conflict.exe")
	buildCmd := exec.Command("go", "build", "-o", gwBin, "./cmd/payguard-gateway")
	buildCmd.Dir = filepath.Join(root, "gateway")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build gateway: %v output=%s", err, string(out))
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind dummy listener: %v", err)
	}
	defer func() { _ = ln.Close() }()
	addr := ln.Addr().String()

	var stderrBuf strings.Builder
	gwCmd := exec.Command(gwBin, "--listen", addr, "--workspace-root", root, "--worker-bin", workerBinPath(t, root))
	gwCmd.Env = append(os.Environ(), "PAYGUARD_ADMIN_TOKEN=port-conflict-test-admin-token")
	gwCmd.Stderr = &stderrBuf

	start := time.Now()
	if err := gwCmd.Start(); err != nil {
		t.Fatalf("start conflicting gateway: %v", err)
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- gwCmd.Wait() }()
	select {
	case err := <-waitCh:
		if err == nil {
			t.Fatalf("expected non-zero exit when port %s is already occupied", addr)
		}
	case <-time.After(3 * time.Second):
		_ = gwCmd.Process.Kill()
		<-waitCh
		t.Fatalf("conflicting gateway did not fail fast within 3s; stderr=%s", stderrBuf.String())
	}

	elapsed := time.Since(start)
	logs := stderrBuf.String()
	if strings.Contains(logs, "persistent rust worker ready") {
		t.Fatalf("gateway must bind port before spawning rust worker; stderr=%s", logs)
	}
	if !strings.Contains(logs, "bind listen address") {
		t.Fatalf("expected bind failure log (elapsed=%s); stderr=%s", elapsed, logs)
	}

	// Verify dummy listener remained intact and accepting connections.
	connCh := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			_ = c.Close()
		}
		connCh <- aerr
	}()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dummy listener should remain operational: %v", err)
	}
	_ = c.Close()
	if aerr := <-connCh; aerr != nil {
		t.Fatalf("dummy listener accept failed: %v", aerr)
	}
}
