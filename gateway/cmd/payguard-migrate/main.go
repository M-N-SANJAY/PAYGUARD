package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/payguard/gateway/internal/db"
)

func findMigrationsDir() string {
	candidates := []string{
		filepath.Join("db", "migrations"),
		filepath.Join("..", "db", "migrations"),
	}
	if cwd, err := os.Getwd(); err == nil {
		dir := cwd
		for {
			candidates = append(candidates, filepath.Join(dir, "db", "migrations"))
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return filepath.Join("db", "migrations")
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "[payguard-migrate] fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	action := flag.String("action", "up", "Migration action: up, down, status")
	steps := flag.Int("steps", 1, "Number of migrations to roll back for -action=down (0 = all)")
	migrationsDir := flag.String("migrations-dir", findMigrationsDir(), "Path to SQL migrations directory")
	dsn := flag.String("dsn", strings.TrimSpace(os.Getenv("PAYGUARD_MIGRATOR_DATABASE_URL")), "Migrator PostgreSQL DSN")
	configureRoles := flag.Bool("configure-roles", false, "Configure least-privilege role passwords from environment variables")
	timeout := flag.Duration("timeout", 60*time.Second, "Migration operation timeout")
	flag.Parse()

	if strings.TrimSpace(*dsn) == "" {
		return errors.New("PAYGUARD_MIGRATOR_DATABASE_URL (or -dsn) is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	migrator := db.NewMigrator(*dsn, *migrationsDir)
	fmt.Printf("[payguard-migrate] target=%s dir=%s action=%s\n", db.RedactDSN(*dsn), *migrationsDir, *action)

	switch strings.ToLower(strings.TrimSpace(*action)) {
	case "up":
		applied, err := migrator.MigrateUp(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("[payguard-migrate] applied %d migration(s)\n", applied)
	case "down":
		if *steps < 0 {
			return errors.New("-steps must be >= 0 (0 = roll back all)")
		}
		rolledBack, err := migrator.MigrateDown(ctx, *steps)
		if err != nil {
			return err
		}
		fmt.Printf("[payguard-migrate] rolled back %d migration(s)\n", rolledBack)
	case "status":
		statuses, err := migrator.Status(ctx)
		if err != nil {
			return err
		}
		for _, st := range statuses {
			state := "pending"
			at := "-"
			if st.Applied {
				state = "applied"
				if st.AppliedAt != nil {
					at = st.AppliedAt.UTC().Format(time.RFC3339)
				}
			}
			fmt.Printf("%04d_%s\t%s\t%s\t%s\n", st.Version, st.Name, state, at, st.Checksum)
		}
	default:
		return fmt.Errorf("unsupported action %q (expected up, down, or status)", *action)
	}

	if *configureRoles {
		appPw := os.Getenv("PAYGUARD_DB_APP_PASSWORD")
		writerPw := os.Getenv("PAYGUARD_DB_AUDIT_WRITER_PASSWORD")
		verifierPw := os.Getenv("PAYGUARD_DB_AUDIT_VERIFIER_PASSWORD")
		if err := migrator.ConfigureRolePasswords(ctx, appPw, writerPw, verifierPw); err != nil {
			return err
		}
		fmt.Println("[payguard-migrate] configured role passwords for non-empty role password env vars")
	}

	return nil
}
