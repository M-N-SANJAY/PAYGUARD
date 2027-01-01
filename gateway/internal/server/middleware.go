package server

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kynex/gateway/internal/crypto"
)

// SecurityConfig configures API boundary hardening middleware.
type SecurityConfig struct {
	AllowedOrigins []string
	AllowedHosts   []string
	RateLimitRPS   float64
	RateLimitBurst int
	TLSEnabled     bool
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

type ipRateLimiter struct {
	mu      sync.Mutex
	rps     float64
	burst   float64
	buckets map[string]*tokenBucket
}

func newIPRateLimiter(rps float64, burst int) *ipRateLimiter {
	if rps <= 0 {
		rps = 100
	}
	if burst <= 0 {
		burst = 200
	}
	return &ipRateLimiter{
		rps:     rps,
		burst:   float64(burst),
		buckets: make(map[string]*tokenBucket),
	}
}

func (l *ipRateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= 4096 {
			idleCutoff := now.Add(-5 * time.Minute)
			for k, v := range l.buckets {
				if v.lastRefill.Before(idleCutoff) {
					delete(l.buckets, k)
				}
			}
		}
		if len(l.buckets) >= 10000 {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range l.buckets {
				if oldestKey == "" || v.lastRefill.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.lastRefill
				}
			}
			if oldestKey != "" {
				delete(l.buckets, oldestKey)
			}
		}
		l.buckets[key] = &tokenBucket{tokens: l.burst - 1, lastRefill: now}
		return true
	}
	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rps
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.lastRefill = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func hostWithoutPort(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(strings.Trim(host, "[]"))
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

func clientIPKey(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// DefaultDevAllowedOrigins returns the explicit local development and preview frontend origins.
// Arbitrary localhost ports and wildcards are never permitted.
func DefaultDevAllowedOrigins() []string {
	return []string{
		"http://localhost:5173",
		"http://127.0.0.1:5173",
		"http://localhost:4173",
	}
}

// ValidateOrigin strictly validates and canonicalizes a complete origin (scheme://host[:port]).
// Wildcards, credentials, paths, query strings, and fragments are rejected.
func ValidateOrigin(raw string) (string, bool) {
	o := strings.TrimSpace(raw)
	if o == "" || strings.Contains(o, "*") {
		return "", false
	}
	u, err := url.Parse(o)
	if err != nil || u.User != nil || u.Host == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", false
	}
	if strings.Contains(o, "?") || strings.Contains(o, "#") {
		return "", false
	}
	port := u.Port()
	if port != "" {
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return "", false
		}
		return scheme + "://" + net.JoinHostPort(hostname, port), true
	}
	if strings.Contains(hostname, ":") {
		return scheme + "://[" + hostname + "]", true
	}
	return scheme + "://" + hostname, true
}

func (s *Server) wrapMiddleware(next http.Handler) http.Handler {
	rawAllowedOrigins := s.secCfg.AllowedOrigins
	if len(rawAllowedOrigins) == 0 && (s.km == nil || s.km.Mode != crypto.ModeProduction) {
		rawAllowedOrigins = DefaultDevAllowedOrigins()
	}
	allowedOrigins := make(map[string]struct{}, len(rawAllowedOrigins))
	for _, o := range rawAllowedOrigins {
		o = strings.TrimRight(strings.TrimSpace(o), "/")
		if norm, ok := ValidateOrigin(o); ok {
			allowedOrigins[norm] = struct{}{}
		}
	}

	allowedHosts := make(map[string]struct{})
	if len(s.secCfg.AllowedHosts) > 0 {
		for _, h := range s.secCfg.AllowedHosts {
			h = hostWithoutPort(h)
			if h != "" {
				allowedHosts[h] = struct{}{}
			}
		}
	} else {
		// Safe loopback defaults for local development & tests.
		for _, h := range []string{"127.0.0.1", "localhost", "::1"} {
			allowedHosts[h] = struct{}{}
		}
	}

	var limiter *ipRateLimiter
	if s.secCfg.RateLimitRPS > 0 || s.secCfg.RateLimitBurst > 0 {
		limiter = newIPRateLimiter(s.secCfg.RateLimitRPS, s.secCfg.RateLimitBurst)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Security headers (CSP-ready, anti-framing, no caching, cookie-less).
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-store")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		if s.secCfg.TLSEnabled || r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		// 2. Host allowlist validation.
		reqHost := hostWithoutPort(r.Host)
		if reqHost != "" {
			if _, ok := allowedHosts[reqHost]; !ok {
				writeError(w, http.StatusForbidden, "HOST_NOT_ALLOWED", "request Host header is not in allowlist")
				return
			}
		}

		// 3. Explicit CORS allowlist & complete-origin validation (never wildcard, never credentials/cookies).
		rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
		if rawOrigin != "" {
			h.Add("Vary", "Origin")
			normOrigin, valid := ValidateOrigin(rawOrigin)
			if !valid {
				writeError(w, http.StatusForbidden, "ORIGIN_NOT_ALLOWED", "request Origin is not in CORS allowlist")
				return
			}
			if _, ok := allowedOrigins[normOrigin]; !ok {
				writeError(w, http.StatusForbidden, "ORIGIN_NOT_ALLOWED", "request Origin is not in CORS allowlist")
				return
			}
			h.Set("Access-Control-Allow-Origin", normOrigin)
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Kynex-Agent-Id, X-Kynex-Key-Id, X-Kynex-Timestamp, X-Kynex-Nonce, X-Kynex-Signature")
			h.Set("Access-Control-Expose-Headers", "Content-Disposition, X-Kynex-Evidence-Schema, X-Kynex-Export-Format, X-Kynex-Record-Count, X-Kynex-Completeness-Summary, X-Kynex-Missing-Categories, X-Kynex-Signing-Status, X-Kynex-Export-Timestamp")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
			h.Set("Access-Control-Max-Age", "300")
			if r.Method == http.MethodOptions {
				h.Add("Vary", "Access-Control-Request-Method")
				h.Add("Vary", "Access-Control-Request-Headers")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		// 4. Rate limiting (skip /healthz liveness probe).
		if limiter != nil && r.URL.Path != "/healthz" {
			if !limiter.allow(clientIPKey(r), s.nowFn()) {
				retryAfter := "1"
				if s.secCfg.RateLimitRPS > 0 && s.secCfg.RateLimitRPS < 1 {
					retryAfter = strconv.Itoa(int(1/s.secCfg.RateLimitRPS) + 1)
				}
				h.Set("Retry-After", retryAfter)
				writeError(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", "too many requests; retry later")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}
