package db

import (
	"errors"
	"net/url"
	"os"
	"strings"

	"github.com/payguard/gateway/internal/crypto"
)

var ErrMissingDatabaseURL = errors.New("PAYGUARD_DATABASE_URL is required in production mode")

// Config holds environment-based PostgreSQL DSNs for separate least-privilege roles.
type Config struct {
	AppURL           string
	AuditWriterURL   string
	AuditVerifierURL string
	MigratorURL      string
}

// ConfigFromEnv loads PostgreSQL connection strings from environment variables.
// Production mode fails closed if PAYGUARD_DATABASE_URL is missing.
func ConfigFromEnv(mode crypto.RuntimeMode) (Config, error) {
	cfg := Config{
		AppURL:           strings.TrimSpace(os.Getenv("PAYGUARD_DATABASE_URL")),
		AuditWriterURL:   strings.TrimSpace(os.Getenv("PAYGUARD_AUDIT_WRITER_DATABASE_URL")),
		AuditVerifierURL: strings.TrimSpace(os.Getenv("PAYGUARD_AUDIT_VERIFIER_DATABASE_URL")),
		MigratorURL:      strings.TrimSpace(os.Getenv("PAYGUARD_MIGRATOR_DATABASE_URL")),
	}
	if mode == crypto.ModeProduction && cfg.AppURL == "" {
		return Config{}, ErrMissingDatabaseURL
	}
	return cfg, nil
}

// RedactDSN masks user passwords in connection URLs before logging or returning errors.
func RedactDSN(dsn string) string {
	if dsn == "" {
		return ""
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return "[REDACTED_DSN]"
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), "REDACTED")
		}
	}
	return u.String()
}
