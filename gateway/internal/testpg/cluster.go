package testpg

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/payguard/gateway/internal/db"
)

const (
	AppPassword      = "pg_test_app_pw_12345"
	WriterPassword   = "pg_test_writer_pw_12345"
	VerifierPassword = "pg_test_verifier_pw_12345"
)

type Cluster struct {
	MigratorDSN string
	AppDSN      string
	WriterDSN   string
	VerifierDSN string
	MigDir      string
	DataDir     string
	Port        int
	PgCtl       string
}

func FindRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if st, err := os.Stat(filepath.Join(dir, "db", "migrations")); err == nil && st.IsDir() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate db/migrations from %s", dir)
		}
		dir = parent
	}
}

func findPGBin(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	for _, dir := range []string{
		`C:\Program Files\PostgreSQL\19\bin`,
		`C:\Program Files\PostgreSQL\18\bin`,
		`C:\Program Files\PostgreSQL\17\bin`,
	} {
		for _, candidate := range []string{filepath.Join(dir, name), filepath.Join(dir, name+".exe")} {
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				return candidate, true
			}
		}
	}
	return "", false
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// Start launches an isolated ephemeral PostgreSQL cluster, applies all migrations, and sets role passwords.
func Start(t *testing.T) *Cluster {
	t.Helper()
	root := FindRepoRoot(t)
	migDir := filepath.Join(root, "db", "migrations")

	initdb, ok1 := findPGBin("initdb")
	pgCtl, ok2 := findPGBin("pg_ctl")
	if !ok1 || !ok2 {
		t.Fatalf("PostgreSQL initdb/pg_ctl not found")
	}

	tmpDir := t.TempDir()
	dataDir := filepath.Join(tmpDir, "pgdata")
	logFile := filepath.Join(tmpDir, "postgres.log")
	port := freePort(t)

	initCmd := exec.Command(initdb, "-D", dataDir, "-U", "payguard_migrator", "--auth=trust", "--encoding=UTF8", "--locale=C")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("initdb failed: %v\n%s", err, string(out))
	}

	confPath := filepath.Join(dataDir, "postgresql.conf")
	extraConf := fmt.Sprintf("\nlisten_addresses = '127.0.0.1'\nport = %d\nmax_connections = 150\nshared_buffers = 64MB\nfsync = off\n", port)
	f, err := os.OpenFile(confPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open postgresql.conf: %v", err)
	}
	if _, err := f.WriteString(extraConf); err != nil {
		_ = f.Close()
		t.Fatalf("write postgresql.conf: %v", err)
	}
	_ = f.Close()

	// Do NOT capture stdout/stderr via pipes on Windows; postgres.exe inherits them and hangs CombinedOutput().
	startCmd := exec.Command(pgCtl, "-D", dataDir, "-l", logFile, "-w", "start")
	startCmd.Stdin = nil
	startCmd.Stdout = nil
	startCmd.Stderr = nil
	if err := startCmd.Run(); err != nil {
		logBytes, _ := os.ReadFile(logFile)
		t.Fatalf("pg_ctl start failed: %v\nlog:\n%s", err, string(logBytes))
	}
	t.Cleanup(func() {
		stopCmd := exec.Command(pgCtl, "-D", dataDir, "-m", "immediate", "-w", "stop")
		stopCmd.Stdin = nil
		stopCmd.Stdout = nil
		stopCmd.Stderr = nil
		_ = stopCmd.Run()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminConn, err := pgx.Connect(ctx, fmt.Sprintf("postgres://payguard_migrator@127.0.0.1:%d/postgres?sslmode=disable", port))
	if err != nil {
		t.Fatalf("connect postgres db: %v", err)
	}
	if _, err := adminConn.Exec(ctx, "CREATE DATABASE payguard"); err != nil {
		_ = adminConn.Close(ctx)
		t.Fatalf("CREATE DATABASE payguard: %v", err)
	}
	_ = adminConn.Close(ctx)

	c := &Cluster{
		MigratorDSN: fmt.Sprintf("postgres://payguard_migrator@127.0.0.1:%d/payguard?sslmode=disable", port),
		AppDSN:      fmt.Sprintf("postgres://payguard_app:%s@127.0.0.1:%d/payguard?sslmode=disable", AppPassword, port),
		WriterDSN:   fmt.Sprintf("postgres://payguard_audit_writer:%s@127.0.0.1:%d/payguard?sslmode=disable", WriterPassword, port),
		VerifierDSN: fmt.Sprintf("postgres://payguard_audit_verifier:%s@127.0.0.1:%d/payguard?sslmode=disable", VerifierPassword, port),
		MigDir:      migDir,
		DataDir:     dataDir,
		Port:        port,
		PgCtl:       pgCtl,
	}

	migrator := db.NewMigrator(c.MigratorDSN, c.MigDir)
	if _, err := migrator.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp failed: %v", err)
	}
	if err := migrator.ConfigureRolePasswords(ctx, AppPassword, WriterPassword, VerifierPassword); err != nil {
		t.Fatalf("ConfigureRolePasswords failed: %v", err)
	}
	return c
}

func (c *Cluster) Stop(t *testing.T) {
	t.Helper()
	cmd := exec.Command(c.PgCtl, "-D", c.DataDir, "-m", "immediate", "-w", "stop")
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Run(); err != nil {
		t.Fatalf("pg_ctl stop failed: %v", err)
	}
}
