package server

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/kynex/gateway/internal/crypto"
	"github.com/kynex/gateway/internal/db"
	"github.com/kynex/gateway/internal/lifecycle"
)

var validMissionIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{3,64}$`)

type createMissionRequestDTO struct {
	MissionID                       string `json:"mission_id"`
	AgentID                         string `json:"agent_id"`
	Purpose                         string `json:"purpose"`
	Currency                        string `json:"currency"`
	MaxItemPricePaise               int64  `json:"max_item_price_paise"`
	MaxTotalPaise                   int64  `json:"max_total_paise"`
	MaxQtyPerTx                     int32  `json:"max_qty_per_tx"`
	MaxTotalQty                     int32  `json:"max_total_qty"`
	VerifiedMerchantsOnly           *bool  `json:"verified_merchants_only,omitempty"`
	FirstTimeMerchantRequiresApprov *bool  `json:"first_time_merchant_requires_approval,omitempty"`
	MaxPriceDriftBps                *int32 `json:"max_price_drift_bps,omitempty"`
	FeePolicy                       string `json:"fee_policy,omitempty"`
	VelocityWindowSecs              *int32 `json:"velocity_window_secs,omitempty"`
	VelocityAskAfter                *int32 `json:"velocity_ask_after,omitempty"`
	VelocityBlockAfter              *int32 `json:"velocity_block_after,omitempty"`
	ValidFromUnixTS                 *int64 `json:"valid_from_unix_ts,omitempty"`
	ExpiresInSeconds                *int64 `json:"expires_in_seconds,omitempty"`
	PermitTTLSecs                   *int32 `json:"permit_ttl_secs,omitempty"`
	RequireAP2Evidence              *bool  `json:"require_ap2_evidence,omitempty"`
	RequireSellerQuote              *bool  `json:"require_seller_quote,omitempty"`
}

func (s *Server) requireDurableDB(w http.ResponseWriter) (*db.PostgresRepository, bool) {
	if s.durable == nil {
		writeError(w, http.StatusNotImplemented, "POSTGRES_REQUIRED", "this endpoint requires PostgreSQL-backed durable storage")
		return nil, false
	}
	return s.durable, true
}

func (s *Server) handleCreateMission(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	var req createMissionRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if !validMissionIDRe.MatchString(req.MissionID) {
		writeError(w, http.StatusBadRequest, "INVALID_MISSION_ID", "mission_id must match ^[A-Za-z0-9_-]{3,64}$")
		return
	}
	if strings.TrimSpace(req.AgentID) == "" || strings.TrimSpace(req.Purpose) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "agent_id and purpose are required")
		return
	}
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if len(currency) != 3 {
		currency = "INR"
	}
	if req.MaxItemPricePaise <= 0 || req.MaxTotalPaise <= 0 || req.MaxQtyPerTx <= 0 || req.MaxTotalQty <= 0 {
		writeError(w, http.StatusBadRequest, "INVALID_LIMITS", "limits must be strictly positive integers")
		return
	}

	now := s.nowFn().UTC()
	validFrom := now.Add(-60 * time.Second)
	if req.ValidFromUnixTS != nil {
		validFrom = time.Unix(*req.ValidFromUnixTS, 0).UTC()
	}
	expSecs := int64(3600)
	if req.ExpiresInSeconds != nil && *req.ExpiresInSeconds > 0 {
		expSecs = *req.ExpiresInSeconds
	}
	expiresAt := now.Add(time.Duration(expSecs) * time.Second)
	if !expiresAt.After(validFrom) {
		writeError(w, http.StatusBadRequest, "INVALID_VALIDITY_WINDOW", "expires_at must be after valid_from")
		return
	}

	verifiedOnly := true
	if req.VerifiedMerchantsOnly != nil {
		verifiedOnly = *req.VerifiedMerchantsOnly
	}
	firstTimeAppr := false
	if req.FirstTimeMerchantRequiresApprov != nil {
		firstTimeAppr = *req.FirstTimeMerchantRequiresApprov
	}
	driftBps := int32(300)
	if req.MaxPriceDriftBps != nil {
		driftBps = *req.MaxPriceDriftBps
	}
	feePolicy := strings.TrimSpace(req.FeePolicy)
	if feePolicy == "" {
		feePolicy = "REQUIRE_APPROVAL_ON_UNDISCLOSED_FEE"
	}
	velWin := int32(60)
	if req.VelocityWindowSecs != nil && *req.VelocityWindowSecs > 0 {
		velWin = *req.VelocityWindowSecs
	}
	velAsk := int32(200)
	if req.VelocityAskAfter != nil && *req.VelocityAskAfter > 0 {
		velAsk = *req.VelocityAskAfter
	}
	velBlock := int32(500)
	if req.VelocityBlockAfter != nil && *req.VelocityBlockAfter >= velAsk {
		velBlock = *req.VelocityBlockAfter
	}
	permitTTL := int32(300)
	if req.PermitTTLSecs != nil && *req.PermitTTLSecs > 0 {
		permitTTL = *req.PermitTTLSecs
	}
	reqAP2 := false
	if req.RequireAP2Evidence != nil {
		reqAP2 = *req.RequireAP2Evidence
	}
	reqQuote := true
	if req.RequireSellerQuote != nil {
		reqQuote = *req.RequireSellerQuote
	}
	if s.km.Mode == crypto.ModeProduction && !reqQuote && !reqAP2 {
		writeError(w, http.StatusBadRequest, "SELLER_QUOTE_REQUIRED_IN_PROD", "production missions must require either seller-signed quotes or AP2 evidence")
		return
	}

	created, err := pg.CreateMissionDraftTx(r.Context(), db.MissionView{
		MissionID:                       req.MissionID,
		OwnerUserID:                     sess.User.ID,
		AgentID:                         req.AgentID,
		Purpose:                         strings.TrimSpace(req.Purpose),
		Currency:                        currency,
		MaxItemPricePaise:               req.MaxItemPricePaise,
		MaxTotalPaise:                   req.MaxTotalPaise,
		MaxQtyPerTx:                     req.MaxQtyPerTx,
		MaxTotalQty:                     req.MaxTotalQty,
		VerifiedMerchantsOnly:           verifiedOnly,
		FirstTimeMerchantRequiresApprov: firstTimeAppr,
		MaxPriceDriftBps:                driftBps,
		FeePolicy:                       feePolicy,
		VelocityWindowSecs:              velWin,
		VelocityAskAfter:                velAsk,
		VelocityBlockAfter:              velBlock,
		ValidFrom:                       validFrom,
		ExpiresAt:                       expiresAt,
		PermitTTLSecs:                   permitTTL,
		RequireAP2Evidence:              reqAP2,
		RequireSellerQuote:              reqQuote,
	}, now)
	if err != nil {
		if errors.Is(err, db.ErrMissionAlreadyExists) {
			writeError(w, http.StatusConflict, "MISSION_ALREADY_EXISTS", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "MISSION_CREATE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleListMissions(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	missions, err := pg.ListMissionsByOwner(r.Context(), sess.User.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "MISSION_LIST_FAILED", err.Error())
		return
	}
	if missions == nil {
		missions = []db.MissionView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"missions": missions})
}

func (s *Server) handleGetMission(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	missionID := r.PathValue("mission_id")
	mv, err := pg.GetMissionForOwner(r.Context(), missionID, sess.User.ID)
	if err != nil {
		writeMissionErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mv)
}

type modifyMissionRequestDTO struct {
	Purpose                         *string `json:"purpose,omitempty"`
	MaxItemPricePaise               *int64  `json:"max_item_price_paise,omitempty"`
	MaxTotalPaise                   *int64  `json:"max_total_paise,omitempty"`
	MaxQtyPerTx                     *int32  `json:"max_qty_per_tx,omitempty"`
	MaxTotalQty                     *int32  `json:"max_total_qty,omitempty"`
	VerifiedMerchantsOnly           *bool   `json:"verified_merchants_only,omitempty"`
	FirstTimeMerchantRequiresApprov *bool   `json:"first_time_merchant_requires_approval,omitempty"`
	MaxPriceDriftBps                *int32  `json:"max_price_drift_bps,omitempty"`
	FeePolicy                       *string `json:"fee_policy,omitempty"`
	ExpiresAtUnixTS                 *int64  `json:"expires_at_unix_ts,omitempty"`
	PermitTTLSecs                   *int32  `json:"permit_ttl_secs,omitempty"`
	RequireAP2Evidence              *bool   `json:"require_ap2_evidence,omitempty"`
	RequireSellerQuote              *bool   `json:"require_seller_quote,omitempty"`
}

func (s *Server) handleModifyMission(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	missionID := r.PathValue("mission_id")
	var req modifyMissionRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if s.km.Mode == crypto.ModeProduction && req.RequireSellerQuote != nil && !*req.RequireSellerQuote && (req.RequireAP2Evidence == nil || !*req.RequireAP2Evidence) {
		writeError(w, http.StatusBadRequest, "SELLER_QUOTE_REQUIRED_IN_PROD", "production missions must require either seller-signed quotes or AP2 evidence")
		return
	}
	var exp *time.Time
	if req.ExpiresAtUnixTS != nil {
		t := time.Unix(*req.ExpiresAtUnixTS, 0).UTC()
		exp = &t
	}
	mv, err := pg.ModifyMissionTx(r.Context(), db.ModifyMissionParams{
		MissionID:                       missionID,
		OwnerUserID:                     sess.User.ID,
		Purpose:                         req.Purpose,
		MaxItemPricePaise:               req.MaxItemPricePaise,
		MaxTotalPaise:                   req.MaxTotalPaise,
		MaxQtyPerTx:                     req.MaxQtyPerTx,
		MaxTotalQty:                     req.MaxTotalQty,
		VerifiedMerchantsOnly:           req.VerifiedMerchantsOnly,
		FirstTimeMerchantRequiresApprov: req.FirstTimeMerchantRequiresApprov,
		MaxPriceDriftBps:                req.MaxPriceDriftBps,
		FeePolicy:                       req.FeePolicy,
		ExpiresAt:                       exp,
		PermitTTLSecs:                   req.PermitTTLSecs,
		RequireAP2Evidence:              req.RequireAP2Evidence,
		RequireSellerQuote:              req.RequireSellerQuote,
		Now:                             s.nowFn(),
	})
	if err != nil {
		writeMissionErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mv)
}

type approveMissionRequestDTO struct {
	ExpectedVersion   uint64 `json:"expected_version"`
	ExpectedDigestHex string `json:"expected_digest_hex"`
}

func (s *Server) handleApproveMission(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	missionID := r.PathValue("mission_id")
	var req approveMissionRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if req.ExpectedVersion < 1 || strings.TrimSpace(req.ExpectedDigestHex) == "" {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "expected_version and expected_digest_hex are required")
		return
	}
	keyID, tag := s.km.SignMissionApproval(missionID, req.ExpectedVersion, req.ExpectedDigestHex, sess.User.ID)
	mv, err := pg.ApproveAndActivateMissionTx(r.Context(), missionID, sess.User.ID, sess.Session.SessionID, req.ExpectedVersion, req.ExpectedDigestHex, keyID, tag, s.nowFn())
	if err != nil {
		writeMissionErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mv)
}

func (s *Server) handlePauseMission(w http.ResponseWriter, r *http.Request) {
	s.handleMissionStatusChange(w, r, lifecycle.MissionPaused)
}

func (s *Server) handleResumeMission(w http.ResponseWriter, r *http.Request) {
	s.handleMissionStatusChange(w, r, lifecycle.MissionActive)
}

func (s *Server) handleRevokeMission(w http.ResponseWriter, r *http.Request) {
	s.handleMissionStatusChange(w, r, lifecycle.MissionRevoked)
}

func (s *Server) handleMissionStatusChange(w http.ResponseWriter, r *http.Request, targetStatus string) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	missionID := r.PathValue("mission_id")
	if err := decodeEmptyOrEmptyObject(w, r); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	mv, err := pg.TransitionMissionStatusTx(r.Context(), missionID, sess.User.ID, targetStatus, s.nowFn())
	if err != nil {
		writeMissionErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mv)
}

type createTxApprovalRequestDTO struct {
	TxID             string `json:"tx_id"`
	CheckoutHash     string `json:"checkout_hash"`
	MerchantID       string `json:"merchant_id"`
	PayeeID          string `json:"payee_id"`
	AmountPaise      int64  `json:"amount_paise"`
	Currency         string `json:"currency"`
	ExpiresInSeconds int64  `json:"expires_in_seconds,omitempty"`
}

func (s *Server) handleCreateTxApproval(w http.ResponseWriter, r *http.Request) {
	pg, ok := s.requireDurableDB(w)
	if !ok {
		return
	}
	sess, ok := s.requireUserSession(w, r)
	if !ok {
		return
	}
	missionID := r.PathValue("mission_id")
	var req createTxApprovalRequestDTO
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if req.TxID == "" || req.CheckoutHash == "" || req.MerchantID == "" || req.PayeeID == "" || req.AmountPaise <= 0 {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "tx_id, checkout_hash, merchant_id, payee_id, and positive amount_paise are required")
		return
	}
	var idRaw [12]byte
	_, _ = rand.Read(idRaw[:])
	apprID := "APPR_" + base64.RawURLEncoding.EncodeToString(idRaw[:])
	currency := strings.ToUpper(strings.TrimSpace(req.Currency))
	if currency == "" {
		currency = "INR"
	}
	view, err := pg.CreateTxApprovalTx(r.Context(), db.CreateApprovalParams{
		ApprovalID:       apprID,
		MissionID:        missionID,
		OwnerUserID:      sess.User.ID,
		TxID:             req.TxID,
		CheckoutHash:     req.CheckoutHash,
		MerchantID:       req.MerchantID,
		PayeeID:          req.PayeeID,
		AmountPaise:      req.AmountPaise,
		Currency:         currency,
		ExpiresInSeconds: req.ExpiresInSeconds,
		Now:              s.nowFn(),
		SignFn:           s.km.SignApprovalV2,
	})
	if err != nil {
		writeMissionErr(w, err)
		return
	}
	s.notifyPaymentUpdated(req.TxID)
	writeJSON(w, http.StatusCreated, view)
}

func writeMissionErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrNotFound):
		writeError(w, http.StatusNotFound, "MISSION_NOT_FOUND", err.Error())
	case errors.Is(err, db.ErrForbidden):
		writeError(w, http.StatusForbidden, "MISSION_OWNERSHIP_REQUIRED", err.Error())
	case errors.Is(err, db.ErrMissionVersionStale):
		writeError(w, http.StatusConflict, "MISSION_VERSION_MISMATCH", err.Error())
	case errors.Is(err, db.ErrInvalidTransition):
		writeError(w, http.StatusConflict, "INVALID_MISSION_TRANSITION", err.Error())
	default:
		writeError(w, http.StatusBadRequest, "MISSION_OPERATION_FAILED", err.Error())
	}
}
