package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const migrationAdvisoryLockID int64 = 80658971

// MigrationFile describes a paired version-controlled up/down SQL migration.
type MigrationFile struct {
	Version  int64
	Name     string
	UpPath   string
	DownPath string
	UpSQL    string
	DownSQL  string
	Checksum string
}

// MigrationStatus reports the applied state of a migration.
type MigrationStatus struct {
	Version   int64
	Name      string
	Applied   bool
	AppliedAt *time.Time
	Checksum  string
}

// Migrator manages transactional forward/rollback SQL migrations with advisory locking.
type Migrator struct {
	dsn           string
	migrationsDir string
}

func NewMigrator(dsn, migrationsDir string) *Migrator {
	return &Migrator{dsn: dsn, migrationsDir: migrationsDir}
}

func (m *Migrator) loadMigrations() ([]MigrationFile, error) {
	entries, err := os.ReadDir(m.migrationsDir)
	if err != nil {
		return nil, fmt.Errorf("read migrations dir %q: %w", m.migrationsDir, err)
	}
	byVersion := make(map[int64]*MigrationFile)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		var isUp bool
		var base string
		if strings.HasSuffix(name, ".up.sql") {
			isUp = true
			base = strings.TrimSuffix(name, ".up.sql")
		} else if strings.HasSuffix(name, ".down.sql") {
			isUp = false
			base = strings.TrimSuffix(name, ".down.sql")
		} else {
			continue
		}
		idx := strings.IndexByte(base, '_')
		if idx < 1 {
			return nil, fmt.Errorf("invalid migration filename %q (expected <version>_<name>.up.sql)", name)
		}
		ver, err := strconv.ParseInt(base[:idx], 10, 64)
		if err != nil || ver <= 0 {
			return nil, fmt.Errorf("invalid migration version in %q", name)
		}
		mf, exists := byVersion[ver]
		if !exists {
			mf = &MigrationFile{Version: ver, Name: base[idx+1:]}
			byVersion[ver] = mf
		}
		fullPath := filepath.Join(m.migrationsDir, name)
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", fullPath, err)
		}
		if isUp {
			mf.UpPath = fullPath
			mf.UpSQL = string(raw)
			sum := sha256.Sum256(raw)
			mf.Checksum = hex.EncodeToString(sum[:])
		} else {
			mf.DownPath = fullPath
			mf.DownSQL = string(raw)
		}
	}

	list := make([]MigrationFile, 0, len(byVersion))
	for _, mf := range byVersion {
		if mf.UpSQL == "" {
			return nil, fmt.Errorf("migration %d (%s) is missing .up.sql", mf.Version, mf.Name)
		}
		if mf.DownSQL == "" {
			return nil, fmt.Errorf("migration %d (%s) is missing .down.sql", mf.Version, mf.Name)
		}
		list = append(list, *mf)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Version < list[j].Version })
	return list, nil
}

func (m *Migrator) withLockedConn(ctx context.Context, fn func(conn *pgx.Conn) error) error {
	conn, err := pgx.Connect(ctx, m.dsn)
	if err != nil {
		return fmt.Errorf("connect migrator (%s): %w", RedactDSN(m.dsn), err)
	}
	defer conn.Close(ctx)

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationAdvisoryLockID); err != nil {
		return fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", migrationAdvisoryLockID)
	}()

	_, err = conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version BIGINT PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			checksum_sha256 VARCHAR(64) NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)
	`)
	if err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	return fn(conn)
}

// MigrateUp applies all pending up migrations transactionally in ascending version order.
func (m *Migrator) MigrateUp(ctx context.Context) (int, error) {
	files, err := m.loadMigrations()
	if err != nil {
		return 0, err
	}
	appliedCount := 0
	err = m.withLockedConn(ctx, func(conn *pgx.Conn) error {
		applied := make(map[int64]string)
		rows, err := conn.Query(ctx, "SELECT version, checksum_sha256 FROM schema_migrations")
		if err != nil {
			return err
		}
		for rows.Next() {
			var ver int64
			var sum string
			if err := rows.Scan(&ver, &sum); err != nil {
				rows.Close()
				return err
			}
			applied[ver] = sum
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		for _, mf := range files {
			if existingSum, ok := applied[mf.Version]; ok {
				if existingSum != mf.Checksum {
					return fmt.Errorf("migration %d (%s) checksum mismatch (db=%s file=%s)", mf.Version, mf.Name, existingSum, mf.Checksum)
				}
				continue
			}
			tx, err := conn.Begin(ctx)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, mf.UpSQL); err != nil {
				_ = tx.Rollback(ctx)
				return fmt.Errorf("apply up migration %04d_%s: %w", mf.Version, mf.Name, err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version, name, checksum_sha256) VALUES ($1, $2, $3)", mf.Version, mf.Name, mf.Checksum); err != nil {
				_ = tx.Rollback(ctx)
				return fmt.Errorf("record migration %04d_%s: %w", mf.Version, mf.Name, err)
			}
			if err := tx.Commit(ctx); err != nil {
				return err
			}
			appliedCount++
		}
		return nil
	})
	return appliedCount, err
}

// MigrateDown rolls back up to `steps` applied migrations in descending version order (0 = roll back all).
func (m *Migrator) MigrateDown(ctx context.Context, steps int) (int, error) {
	files, err := m.loadMigrations()
	if err != nil {
		return 0, err
	}
	byVer := make(map[int64]MigrationFile, len(files))
	for _, f := range files {
		byVer[f.Version] = f
	}
	rolledBack := 0
	err = m.withLockedConn(ctx, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, "SELECT version FROM schema_migrations ORDER BY version DESC")
		if err != nil {
			return err
		}
		var versions []int64
		for rows.Next() {
			var v int64
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return err
			}
			versions = append(versions, v)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		for _, ver := range versions {
			if steps > 0 && rolledBack >= steps {
				break
			}
			mf, ok := byVer[ver]
			if !ok {
				return fmt.Errorf("applied migration version %d missing from migrations directory", ver)
			}
			tx, err := conn.Begin(ctx)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, mf.DownSQL); err != nil {
				_ = tx.Rollback(ctx)
				return fmt.Errorf("rollback down migration %04d_%s: %w", mf.Version, mf.Name, err)
			}
			if _, err := tx.Exec(ctx, "DELETE FROM schema_migrations WHERE version = $1", ver); err != nil {
				_ = tx.Rollback(ctx)
				return fmt.Errorf("remove schema_migrations record %d: %w", ver, err)
			}
			if err := tx.Commit(ctx); err != nil {
				return err
			}
			rolledBack++
		}
		return nil
	})
	return rolledBack, err
}

// Status returns the ordered status of all migrations.
func (m *Migrator) Status(ctx context.Context) ([]MigrationStatus, error) {
	files, err := m.loadMigrations()
	if err != nil {
		return nil, err
	}
	var out []MigrationStatus
	err = m.withLockedConn(ctx, func(conn *pgx.Conn) error {
		applied := make(map[int64]MigrationStatus)
		rows, err := conn.Query(ctx, "SELECT version, name, checksum_sha256, applied_at FROM schema_migrations")
		if err != nil {
			return err
		}
		for rows.Next() {
			var st MigrationStatus
			var t time.Time
			if err := rows.Scan(&st.Version, &st.Name, &st.Checksum, &t); err != nil {
				rows.Close()
				return err
			}
			st.Applied = true
			st.AppliedAt = &t
			applied[st.Version] = st
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, mf := range files {
			if st, ok := applied[mf.Version]; ok {
				out = append(out, st)
			} else {
				out = append(out, MigrationStatus{
					Version:  mf.Version,
					Name:     mf.Name,
					Applied:  false,
					Checksum: mf.Checksum,
				})
			}
		}
		return nil
	})
	return out, err
}

// ConfigureRolePasswords sets login passwords for the three least-privilege roles without logging secrets.
func (m *Migrator) ConfigureRolePasswords(ctx context.Context, appPw, writerPw, verifierPw string) error {
	conn, err := pgx.Connect(ctx, m.dsn)
	if err != nil {
		return fmt.Errorf("connect migrator (%s): %w", RedactDSN(m.dsn), err)
	}
	defer conn.Close(ctx)

	roles := []struct {
		name string
		pw   string
	}{
		{"payguard_app", appPw},
		{"payguard_audit_writer", writerPw},
		{"payguard_audit_verifier", verifierPw},
	}
	for _, r := range roles {
		if strings.TrimSpace(r.pw) == "" {
			continue
		}
		var stmt string
		if err := conn.QueryRow(ctx, "SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L', $1::text, $2::text)", r.name, r.pw).Scan(&stmt); err != nil {
			return fmt.Errorf("prepare role password update for %s", r.name)
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin role password tx for %s", r.name)
		}
		_, _ = tx.Exec(ctx, "SET LOCAL log_statement = 'none'")
		if _, err := tx.Exec(ctx, stmt); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("update password for role %s failed", r.name)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit password for role %s failed", r.name)
		}
	}
	return nil
}
