package tazama

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

// HarnessMode scripts exact Tazama v4.0.0 pipeline behavior for deterministic integration and Attack Arena tests.
type HarnessMode string

const (
	ModeClear                 HarnessMode = "CLEAR"
	ModeElevated              HarnessMode = "ELEVATED"
	ModeHighRisk              HarnessMode = "HIGH_RISK"
	ModeEFRuPBlock            HarnessMode = "EFRUP_BLOCK"
	ModeRuleError             HarnessMode = "RULE_ERROR"
	ModeUnknownStatus         HarnessMode = "UNKNOWN_STATUS"
	ModeMalformed             HarnessMode = "MALFORMED"
	ModeMismatchedCorrelation HarnessMode = "MISMATCHED_CORRELATION"
	ModeReplayed              HarnessMode = "REPLAYED"
	ModeStale                 HarnessMode = "STALE"
	ModeDelayed               HarnessMode = "DELAYED"
	ModeTMSError              HarnessMode = "TMS_ERROR"
	ModeSilent                HarnessMode = "SILENT"
)

type RecordedMessage struct {
	Endpoint string
	MsgID    string
	InstrID  string
	E2EID    string
	TxSts    string
	Raw      json.RawMessage
}

// LocalV4Harness runs a real embedded NATS 2.x broker and a strict Tazama v4.0.0 TMS HTTP server
// that validates outbound requests against the exact pacs.008.json & pacs.002.json schemas and
// publishes real CMSRequest JSON envelopes onto payguard.tazama.adjudication.
type LocalV4Harness struct {
	natsSrv *natsserver.Server
	pubConn *nats.Conn
	httpSrv *httptest.Server
	NATSURL string
	TMSURL  string

	mu            sync.Mutex
	mode          HarnessMode
	delay         time.Duration
	lastEvalID    string
	seq           int
	pacs008Msgs   []RecordedMessage
	pacs002Msgs   []RecordedMessage
	schemaErrors  []string
	txModeScripts map[string]HarnessMode
}

func StartLocalV4Harness() (*LocalV4Harness, error) {
	opts := &natsserver.Options{
		Host: "127.0.0.1",
		Port: -1, // ephemeral loopback port
	}
	ns, err := natsserver.NewServer(opts)
	if err != nil {
		return nil, err
	}
	go ns.Start()
	if !ns.ReadyForConnections(5 * time.Second) {
		ns.Shutdown()
		return nil, fmt.Errorf("embedded NATS did not become ready")
	}
	pubConn, err := nats.Connect(ns.ClientURL())
	if err != nil {
		ns.Shutdown()
		return nil, err
	}

	h := &LocalV4Harness{
		natsSrv:       ns,
		pubConn:       pubConn,
		NATSURL:       ns.ClientURL(),
		mode:          ModeClear,
		txModeScripts: make(map[string]HarnessMode),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+EndpointHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"UP"}`))
	})
	mux.HandleFunc("POST "+EndpointPacs008, h.handlePacs008)
	mux.HandleFunc("POST "+EndpointPacs002, h.handlePacs002)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		pubConn.Close()
		ns.Shutdown()
		return nil, err
	}
	h.httpSrv = httptest.NewUnstartedServer(mux)
	h.httpSrv.Listener = ln
	h.httpSrv.Start()
	h.TMSURL = h.httpSrv.URL
	return h, nil
}

func (h *LocalV4Harness) SetMode(mode HarnessMode) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.mode = mode
}

func (h *LocalV4Harness) SetDelay(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.delay = d
}

func (h *LocalV4Harness) ScriptTx(txID string, mode HarnessMode) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.txModeScripts[txID] = mode
}

func (h *LocalV4Harness) ResetRecords() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pacs008Msgs = nil
	h.pacs002Msgs = nil
	h.schemaErrors = nil
}

func (h *LocalV4Harness) Pacs008Messages() []RecordedMessage {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]RecordedMessage(nil), h.pacs008Msgs...)
}

func (h *LocalV4Harness) Pacs002Messages() []RecordedMessage {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]RecordedMessage(nil), h.pacs002Msgs...)
}

func (h *LocalV4Harness) SchemaErrors() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.schemaErrors...)
}

func (h *LocalV4Harness) Close() {
	if h.httpSrv != nil {
		h.httpSrv.Close()
	}
	if h.pubConn != nil {
		h.pubConn.Close()
	}
	if h.natsSrv != nil {
		h.natsSrv.Shutdown()
	}
}

func (h *LocalV4Harness) handlePacs008(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	h.mu.Lock()
	mode := h.mode
	h.mu.Unlock()
	if mode == ModeTMSError {
		http.Error(w, "simulated TMS outage", http.StatusInternalServerError)
		return
	}
	if err := ValidatePacs008Schema(body); err != nil {
		h.mu.Lock()
		h.schemaErrors = append(h.schemaErrors, err.Error())
		h.mu.Unlock()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var doc Pacs008Document
	_ = json.Unmarshal(body, &doc)
	h.mu.Lock()
	h.pacs008Msgs = append(h.pacs008Msgs, RecordedMessage{
		Endpoint: EndpointPacs008,
		MsgID:    doc.FIToFICstmrCdtTrf.GrpHdr.MsgId,
		InstrID:  doc.FIToFICstmrCdtTrf.CdtTrfTxInf.PmtId.InstrId,
		E2EID:    doc.FIToFICstmrCdtTrf.CdtTrfTxInf.PmtId.EndToEndId,
		Raw:      append([]byte(nil), body...),
	})
	h.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"message":"Transaction is valid"}`))
}

func (h *LocalV4Harness) handlePacs002(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	h.mu.Lock()
	mode := h.mode
	h.mu.Unlock()
	if mode == ModeTMSError {
		http.Error(w, "simulated TMS outage", http.StatusInternalServerError)
		return
	}
	if err := ValidatePacs002Schema(body); err != nil {
		h.mu.Lock()
		h.schemaErrors = append(h.schemaErrors, err.Error())
		h.mu.Unlock()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var doc Pacs002Document
	_ = json.Unmarshal(body, &doc)
	msgID := doc.FIToFIPmtSts.GrpHdr.MsgId
	instrID := doc.FIToFIPmtSts.TxInfAndSts.OrgnlInstrId
	e2eID := doc.FIToFIPmtSts.TxInfAndSts.OrgnlEndToEndId
	txSts := doc.FIToFIPmtSts.TxInfAndSts.TxSts

	h.mu.Lock()
	h.pacs002Msgs = append(h.pacs002Msgs, RecordedMessage{
		Endpoint: EndpointPacs002,
		MsgID:    msgID,
		InstrID:  instrID,
		E2EID:    e2eID,
		TxSts:    txSts,
		Raw:      append([]byte(nil), body...),
	})
	if scripted, ok := h.txModeScripts[instrID]; ok {
		mode = scripted
	}
	delay := h.delay
	h.seq++
	seq := h.seq
	prevEval := h.lastEvalID
	h.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"message":"Transaction is valid"}`))

	// Only pre-auth screening ("ACCP") emits adjudication results synchronously in the harness.
	// Post-payment feedback (ACSP/ACCC/RJCT/PDNG) is recorded without publishing stale adjudication.
	if txSts != TxStsPreAuth {
		return
	}

	if mode == ModeSilent {
		return
	}

	go func() {
		if mode == ModeDelayed && delay > 0 {
			time.Sleep(delay)
		}
		if mode == ModeMalformed {
			// Inject valid correlation wrapper with corrupt report payload.
			bad := map[string]any{
				"message": "bad",
				"report":  map[string]any{"status": "NALT"}, // missing evaluationID & typologyResult
				"transaction": map[string]any{
					"TenantId": DefaultTenantID,
					"FIToFIPmtSts": map[string]any{
						"GrpHdr":      map[string]any{"MsgId": msgID},
						"TxInfAndSts": map[string]any{"OrgnlInstrId": instrID, "OrgnlEndToEndId": e2eID},
					},
				},
			}
			b, _ := json.Marshal(bad)
			_ = h.pubConn.Publish(DefaultAdjudicationSubject, b)
			_ = h.pubConn.Flush()
			return
		}

		evalID := fmt.Sprintf("TAZ-EVAL-%06d-%d", seq, time.Now().UnixNano())
		if mode == ModeReplayed && prevEval != "" {
			evalID = prevEval
		} else {
			h.mu.Lock()
			h.lastEvalID = evalID
			h.mu.Unlock()
		}

		ts := time.Now().UTC()
		if mode == ModeStale {
			ts = ts.Add(-2 * time.Minute)
		}

		status := "NALT"
		score := 200.0
		review := false
		efrupRef := "none"
		r901Ref := ".01"
		switch mode {
		case ModeElevated:
			status = "ALRT"
			score = 300.0
			review = true
			r901Ref = ".02"
		case ModeHighRisk:
			status = "ALRT"
			score = 600.0
			review = true
			r901Ref = ".03"
		case ModeEFRuPBlock:
			status = "ALRT"
			score = 200.0
			review = true
			efrupRef = "non-overridable-block"
		case ModeRuleError:
			r901Ref = ".err"
		case ModeUnknownStatus:
			status = "WEIRD_STATUS"
		}

		txMsgID := msgID
		txInstrID := instrID
		txE2EID := e2eID
		if mode == ModeMismatchedCorrelation {
			txInstrID = "TX_WRONG_CORRELATION"
			txE2EID = "PGE2E-WRONG"
		}

		cms := CMSRequest{
			Message: "Successfully completed 1 typologies",
			Report: Alert{
				EvaluationID: evalID,
				Status:       status,
				Timestamp:    ts.Format(time.RFC3339Nano),
				TADPResult: TADPResult{
					ID:  "004@4.0.0",
					Cfg: "4.0.0",
					TypologyResult: []TypologyResult{
						{
							ID:       "typology-processor",
							Cfg:      "999-901-902@4.0.0",
							Result:   score,
							Review:   review,
							TenantId: DefaultTenantID,
							Workflow: TypologyWorkflow{
								AlertThreshold:        300,
								InterdictionThreshold: 500,
								FlowProcessor:         "EFRuP@4.0.0",
							},
							RuleResults: []RuleResult{
								{ID: "EFRuP@4.0.0", Cfg: "none", SubRuleRef: efrupRef},
								{ID: "901@4.0.0", Cfg: "4.0.0", SubRuleRef: r901Ref},
								{ID: "902@4.0.0", Cfg: "4.0.0", SubRuleRef: ".01"},
							},
						},
					},
				},
			},
			Transaction: map[string]any{
				"TxTp":     TxTypePacs002,
				"TenantId": DefaultTenantID,
				"FIToFIPmtSts": map[string]any{
					"GrpHdr": map[string]any{"MsgId": txMsgID, "CreDtTm": ts.Format(time.RFC3339Nano)},
					"TxInfAndSts": map[string]any{
						"OrgnlInstrId":    txInstrID,
						"OrgnlEndToEndId": txE2EID,
						"TxSts":           TxStsPreAuth,
					},
				},
			},
		}
		b, _ := json.Marshal(cms)
		_ = h.pubConn.Publish(DefaultAdjudicationSubject, b)
		_ = h.pubConn.Flush()
	}()
}
