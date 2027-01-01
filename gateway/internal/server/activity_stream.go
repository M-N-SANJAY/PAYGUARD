package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	activityStreamBufferSize = 32
	activityHeartbeatEvery   = 15 * time.Second
)

// activityHub manages in-process, owner-scoped real-time SSE subscribers.
// No payment authorization state is stored here; PostgreSQL remains the sole source of truth.
type activityHub struct {
	mu   sync.RWMutex
	subs map[string]map[chan []byte]struct{}
}

func newActivityHub() *activityHub {
	return &activityHub{
		subs: make(map[string]map[chan []byte]struct{}),
	}
}

func (h *activityHub) subscribe(ownerUserID string) (<-chan []byte, func()) {
	ch := make(chan []byte, activityStreamBufferSize)
	h.mu.Lock()
	if h.subs[ownerUserID] == nil {
		h.subs[ownerUserID] = make(map[chan []byte]struct{})
	}
	h.subs[ownerUserID][ch] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			h.mu.Lock()
			if set, ok := h.subs[ownerUserID]; ok {
				delete(set, ch)
				if len(set) == 0 {
					delete(h.subs, ownerUserID)
				}
			}
			close(ch)
			h.mu.Unlock()
		})
	}
	return ch, unsubscribe
}

func (h *activityHub) publish(ownerUserID string, payload []byte) {
	if h == nil || ownerUserID == "" || len(payload) == 0 {
		return
	}
	h.mu.RLock()
	set := h.subs[ownerUserID]
	if len(set) == 0 {
		h.mu.RUnlock()
		return
	}
	for ch := range set {
		select {
		case ch <- payload:
		default:
			// Drop oldest queued message? Keep non-blocking so payment commits never stall.
			// Clients run a periodic consistency poll on reconnect/interval to heal any dropped frame.
		}
	}
	h.mu.RUnlock()
}

func (h *activityHub) hasSubscribers(ownerUserID string) bool {
	if h == nil {
		return false
	}
	h.mu.RLock()
	n := len(h.subs[ownerUserID])
	h.mu.RUnlock()
	return n > 0
}

// notifyPaymentUpdated loads the authoritative, non-secret PaymentAttemptView from PostgreSQL
// and broadcasts it strictly to authenticated subscribers belonging to its mission owner.
func (s *Server) notifyPaymentUpdated(txID string) {
	if s.durable == nil || s.activityHub == nil {
		return
	}
	trimmed := strings.TrimSpace(txID)
	if trimmed == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	att, err := s.durable.GetPaymentAttemptByTxID(ctx, trimmed)
	if err != nil || att == nil || att.MissionOwnerUserID == "" {
		return
	}
	if !s.activityHub.hasSubscribers(att.MissionOwnerUserID) {
		return
	}
	raw, err := json.Marshal(att)
	if err != nil {
		return
	}
	s.activityHub.publish(att.MissionOwnerUserID, raw)
}

func writeSSEEvent(w http.ResponseWriter, flusher http.Flusher, event string, data []byte) error {
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

// handleStreamPayments serves an authenticated, cookie-less, owner-scoped SSE stream
// of real persisted payment attempt updates. Bearer tokens are accepted strictly via the
// Authorization header (never via query string).
func (s *Server) handleStreamPayments(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireDurableDB(w); !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	token, _ := extractBearerToken(r)

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "STREAM_UNSUPPORTED", "streaming responses are not supported by this HTTP server")
		return
	}

	// Clear the per-request write deadline so long-lived SSE streams stay open beyond WriteTimeout.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	headers := w.Header()
	headers.Set("Content-Type", "text/event-stream")
	headers.Set("Cache-Control", "no-store, no-transform")
	headers.Set("Connection", "keep-alive")
	headers.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch, unsubscribe := s.activityHub.subscribe(sess.User.ID)
	defer unsubscribe()

	if err := writeSSEEvent(w, flusher, "connected", []byte(`{"status":"connected"}`)); err != nil {
		return
	}

	ticker := time.NewTicker(activityHeartbeatEvery)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case payload, open := <-ch:
			if !open {
				return
			}
			if err := writeSSEEvent(w, flusher, "payment_updated", payload); err != nil {
				return
			}
		case <-ticker.C:
			if !s.nowFn().UTC().Before(sess.Session.ExpiresAt) {
				_ = writeSSEEvent(w, flusher, "session_expired", []byte(`{"error_code":"SESSION_EXPIRED"}`))
				return
			}
			if _, err := s.webauthn.AuthenticateSession(r.Context(), token); err != nil {
				_ = writeSSEEvent(w, flusher, "session_expired", []byte(`{"error_code":"SESSION_REVOKED"}`))
				return
			}
			if err := writeSSEEvent(w, flusher, "heartbeat", []byte(`{"status":"ok"}`)); err != nil {
				return
			}
		}
	}
}
