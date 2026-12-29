package logging

import (
	"io"
	"log"
	"regexp"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+`),
	regexp.MustCompile(`(pg_sess_|pg_agt_|pg_wrk_)[A-Za-z0-9._-]+`),
	regexp.MustCompile(`(?i)("?(?:hmac_tag_hex|secret_token|agent_credential|session_token|admin_token|password|private_key)"?\s*[:=]\s*"?)[^"\s,&}]+`),
	regexp.MustCompile(`(postgres(?:ql)?://[^:/\s]+:)[^@\s]+(@)`),
}

// RedactSecrets scrubs bearer tokens, internal agent/session tokens, HMAC tags, and DSN passwords.
func RedactSecrets(s string) string {
	out := secretPatterns[0].ReplaceAllString(s, "${1}[REDACTED]")
	out = secretPatterns[1].ReplaceAllString(out, "${1}[REDACTED]")
	out = secretPatterns[2].ReplaceAllString(out, "${1}[REDACTED]")
	out = secretPatterns[3].ReplaceAllString(out, "${1}[REDACTED]${2}")
	return out
}

type redactingWriter struct {
	w io.Writer
}

func (rw redactingWriter) Write(p []byte) (int, error) {
	redacted := RedactSecrets(string(p))
	_, err := rw.w.Write([]byte(redacted))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// NewRedactingLogger returns a standard logger that scrubs secrets before writing.
func NewRedactingLogger(w io.Writer, prefix string, flag int) *log.Logger {
	return log.New(redactingWriter{w: w}, prefix, flag)
}
