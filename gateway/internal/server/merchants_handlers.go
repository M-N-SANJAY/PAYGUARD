package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/kynex/gateway/internal/crypto"
	"github.com/kynex/gateway/internal/db"
)

type createMerchantRequestDTO struct {
	MerchantID         string          `json:"merchant_id"`
	DisplayName        string          `json:"display_name"`
	CanonicalDomain    string          `json:"canonical_domain"`
	AllowedSubdomains  []string        `json:"allowed_subdomains,omitempty"`
	RegisteredPayeeID  string          `json:"registered_payee_id"`
	VerificationStatus string          `json:"verification_status,omitempty"`
	OnboardingPolicy   string          `json:"onboarding_policy,omitempty"`
	AP2PublicJWK       json.RawMessage `json:"ap2_public_jwk,omitempty"`
	Ed25519KeyID       string          `json:"ed25519_key_id,omitempty"`
	Ed25519PublicKey   string          `json:"ed25519_public_key,omitempty"`
	KeyExpiresAtUnixTS *int64          `json:"key_expires_at_unix_ts,omitempty"`
}

func (s *Server) handleListConsumerMerchants(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	merchants, err := pg.ListMerchantsForConsumer(r.Context(), sess.User.ID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "failed to list trusted merchants")
		return
	}
	if merchants == nil {
		merchants = []db.ConsumerMerchantView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"merchants": merchants})
}

func (s *Server) handleCreateMerchant(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	var req createMerchantRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if !validMissionIDRe.MatchString(req.MerchantID) || strings.TrimSpace(req.CanonicalDomain) == "" || strings.TrimSpace(req.RegisteredPayeeID) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_MERCHANT", "merchant_id, canonical_domain, and registered_payee_id are required")
		return
	}
	var pubKey []byte
	if strings.TrimSpace(req.Ed25519PublicKey) != "" {
		pk, err := crypto.DecodeEd25519PublicKey(req.Ed25519PublicKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_PUBLIC_KEY", err.Error())
			return
		}
		pubKey = pk
	}
	var keyExp *time.Time
	if req.KeyExpiresAtUnixTS != nil {
		t := time.Unix(*req.KeyExpiresAtUnixTS, 0).UTC()
		keyExp = &t
	}
	mv, err := pg.CreateMerchantWithKeyTx(r.Context(), db.CreateMerchantParams{
		MerchantID:         req.MerchantID,
		DisplayName:        strings.TrimSpace(req.DisplayName),
		CanonicalDomain:    strings.TrimSpace(req.CanonicalDomain),
		AllowedSubdomains:  req.AllowedSubdomains,
		RegisteredPayeeID:  strings.TrimSpace(req.RegisteredPayeeID),
		VerificationStatus: strings.TrimSpace(req.VerificationStatus),
		OnboardingPolicy:   strings.TrimSpace(req.OnboardingPolicy),
		AP2PublicJWK:       req.AP2PublicJWK,
		InitialKeyID:       strings.TrimSpace(req.Ed25519KeyID),
		InitialPublicKey:   pubKey,
		KeyExpiresAt:       keyExp,
		ActorID:            "admin",
		Now:                s.nowFn(),
	})
	if err != nil {
		if errors.Is(err, db.ErrMerchantExists) || errors.Is(err, db.ErrMerchantKeyExists) {
			writeError(w, http.StatusConflict, "MERCHANT_ALREADY_EXISTS", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "MERCHANT_CREATE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, mv)
}

func (s *Server) handleGetMerchant(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	mv, err := pg.GetMerchantWithKeys(r.Context(), r.PathValue("merchant_id"))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "MERCHANT_NOT_FOUND", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "MERCHANT_FETCH_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, mv)
}

type merchantKeyAddDTO struct {
	KeyID            string `json:"key_id"`
	Ed25519PublicKey string `json:"ed25519_public_key"`
	ExpiresAtUnixTS  *int64 `json:"expires_at_unix_ts,omitempty"`
}

func (s *Server) handleAddMerchantKey(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	var req merchantKeyAddDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	pub, err := crypto.DecodeEd25519PublicKey(req.Ed25519PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PUBLIC_KEY", err.Error())
		return
	}
	var exp *time.Time
	if req.ExpiresAtUnixTS != nil {
		t := time.Unix(*req.ExpiresAtUnixTS, 0).UTC()
		exp = &t
	}
	kv, err := pg.AddMerchantKeyTx(r.Context(), r.PathValue("merchant_id"), req.KeyID, pub, exp, "admin", s.nowFn())
	if err != nil {
		writeMerchantErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, kv)
}

type merchantKeyRotateDTO struct {
	OldKeyID            string `json:"old_key_id"`
	NewKeyID            string `json:"new_key_id"`
	NewEd25519PublicKey string `json:"new_ed25519_public_key"`
	ExpiresAtUnixTS     *int64 `json:"expires_at_unix_ts,omitempty"`
}

func (s *Server) handleRotateMerchantKey(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	var req merchantKeyRotateDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	pub, err := crypto.DecodeEd25519PublicKey(req.NewEd25519PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PUBLIC_KEY", err.Error())
		return
	}
	var exp *time.Time
	if req.ExpiresAtUnixTS != nil {
		t := time.Unix(*req.ExpiresAtUnixTS, 0).UTC()
		exp = &t
	}
	kv, err := pg.RotateMerchantKeyTx(r.Context(), r.PathValue("merchant_id"), req.OldKeyID, req.NewKeyID, pub, exp, "admin", s.nowFn())
	if err != nil {
		writeMerchantErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, kv)
}

func (s *Server) handleRevokeMerchantKey(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	body, err := readBoundedBody(w, r, maxDispatchBodyBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	var req struct {
		Reason string `json:"reason,omitempty"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := decodeStrictJSONBytes(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
			return
		}
	}
	kv, err := pg.RevokeMerchantKeyTx(r.Context(), r.PathValue("merchant_id"), r.PathValue("key_id"), req.Reason, "admin", s.nowFn())
	if err != nil {
		writeMerchantErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, kv)
}

func (s *Server) handleUpdateMerchantAP2Key(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	if !s.requireAdmin(w, r) {
		return
	}
	var req struct {
		AP2PublicJWK json.RawMessage `json:"ap2_public_jwk"`
	}
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	mv, err := pg.UpdateMerchantAP2PublicJWKTx(r.Context(), r.PathValue("merchant_id"), req.AP2PublicJWK, "admin", s.nowFn())
	if err != nil {
		writeMerchantErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mv)
}

func writeMerchantErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrNotFound), errors.Is(err, db.ErrMerchantKeyNotFound):
		writeError(w, http.StatusNotFound, "MERCHANT_OR_KEY_NOT_FOUND", err.Error())
	case errors.Is(err, db.ErrMerchantKeyExists), errors.Is(err, db.ErrMerchantExists):
		writeError(w, http.StatusConflict, "MERCHANT_OR_KEY_CONFLICT", err.Error())
	default:
		writeError(w, http.StatusBadRequest, "MERCHANT_OPERATION_FAILED", err.Error())
	}
}
