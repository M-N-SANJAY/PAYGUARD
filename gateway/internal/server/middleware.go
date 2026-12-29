package server

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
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

func (s *Server) wrapMiddleware(next http.Handler) http.Handler {
	allowedOrigins := make(map[string]struct{}, len(s.secCfg.AllowedOrigins))
	for _, o := range s.secCfg.AllowedOrigins {
		o = strings.TrimRight(strings.TrimSpace(o), "/")
		if o != "" {
			allowedOrigins[strings.ToLower(o)] = struct{}{}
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

		// 3. Explicit CORS allowlist & Origin validation (never wildcard, never credentials/cookies).
		origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
		if origin != "" {
			h.Add("Vary", "Origin")
			if _, ok := allowedOrigins[strings.ToLower(origin)]; !ok {
				writeError(w, http.StatusForbidden, "ORIGIN_NOT_ALLOWED", "request Origin is not in CORS allowlist")
				return
			}
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Payguard-Agent-Id, X-Payguard-Key-Id, X-Payguard-Timestamp, X-Payguard-Nonce, X-Payguard-Signature")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
			h.Set("Access-Control-Max-Age", "300")
			if r.Method == http.MethodOptions {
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
