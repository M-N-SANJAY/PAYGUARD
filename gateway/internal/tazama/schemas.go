package tazama

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Verified ISO 20022 message type identifiers for pinned Tazama v4.0.0.
const (
	TxTypePacs008 = "pacs.008.001.10"
	TxTypePacs002 = "pacs.002.001.12"

	EndpointHealth  = "/health"
	EndpointPacs008 = "/v1/evaluate/iso20022/pacs.008.001.10"
	EndpointPacs002 = "/v1/evaluate/iso20022/pacs.002.001.12"

	DefaultTenantID            = "DEFAULT"
	DefaultAdjudicationSubject = "payguard.tazama.adjudication"
	DefaultInterdictionSubject = "payguard.tazama.interdiction"

	// Pre-authorization risk screening MUST NOT claim settlement ("ACCC").
	// Tazama rule-901/rule-902 count historical velocity only for "ACCC" transactions.
	TxStsPreAuth    = "ACCP" // AcceptedCustomerProfile (pre-auth screening)
	TxStsAuthorized = "ACSP" // AcceptedSettlementInProcess (provider authorized, not yet captured)
	TxStsCaptured   = "ACCC" // AcceptedSettlementCompleted (captured / confirmed settlement)
	TxStsDeclined   = "RJCT" // Rejected (definite decline)
	TxStsPending    = "PDNG" // Pending (unknown / in-doubt outcome)
)

// AmountBlock matches Tazama v4.0.0 `{ "Amt": { "Amt": number, "Ccy": string } }`.
// `Amt` uses json.Number formatted from integer minor units (never float64!).
type AmountValue struct {
	Amt json.Number `json:"Amt"`
	Ccy string      `json:"Ccy"`
}

type AmtWrapper struct {
	Amt AmountValue `json:"Amt"`
}

type ClrSysMmbId struct {
	MmbId string `json:"MmbId"`
}

type FinInstnId struct {
	ClrSysMmbId ClrSysMmbId `json:"ClrSysMmbId"`
}

type AgentBlock struct {
	FinInstnId FinInstnId `json:"FinInstnId"`
}

type SchmeNm struct {
	Prtry string `json:"Prtry"`
}

type OthrEntry struct {
	Id      string  `json:"Id"`
	SchmeNm SchmeNm `json:"SchmeNm"`
}

type DtAndPlcOfBirth struct {
	BirthDt     string `json:"BirthDt"`
	CityOfBirth string `json:"CityOfBirth"`
	CtryOfBirth string `json:"CtryOfBirth"`
}

type PrvtId struct {
	DtAndPlcOfBirth DtAndPlcOfBirth `json:"DtAndPlcOfBirth"`
	Othr            []OthrEntry     `json:"Othr"`
}

type PartyId struct {
	PrvtId PrvtId `json:"PrvtId"`
}

type CtctDtls struct {
	MobNb string `json:"MobNb"`
}

type Party struct {
	Nm       string   `json:"Nm"`
	Id       PartyId  `json:"Id"`
	CtctDtls CtctDtls `json:"CtctDtls"`
}

type AccountId struct {
	Othr []OthrEntry `json:"Othr"`
}

type Account struct {
	Id AccountId `json:"Id"`
	Nm string    `json:"Nm"`
}

type ChargesInfo struct {
	Amt AmountValue `json:"Amt"`
	Agt AgentBlock  `json:"Agt"`
}

type PmtId struct {
	InstrId    string `json:"InstrId"`
	EndToEndId string `json:"EndToEndId"`
}

type Purp struct {
	Cd string `json:"Cd"`
}

type SttlmInf struct {
	SttlmMtd string `json:"SttlmMtd"`
}

type Pacs008GrpHdr struct {
	MsgId    string   `json:"MsgId"`
	CreDtTm  string   `json:"CreDtTm"`
	NbOfTxs  int      `json:"NbOfTxs"`
	SttlmInf SttlmInf `json:"SttlmInf"`
}

type CdtTrfTxInf struct {
	PmtId          PmtId       `json:"PmtId"`
	IntrBkSttlmAmt AmtWrapper  `json:"IntrBkSttlmAmt"`
	InstdAmt       AmtWrapper  `json:"InstdAmt"`
	ChrgBr         string      `json:"ChrgBr"`
	ChrgsInf       ChargesInfo `json:"ChrgsInf"`
	InitgPty       Party       `json:"InitgPty"`
	Dbtr           Party       `json:"Dbtr"`
	DbtrAcct       Account     `json:"DbtrAcct"`
	DbtrAgt        AgentBlock  `json:"DbtrAgt"`
	CdtrAgt        AgentBlock  `json:"CdtrAgt"`
	Cdtr           Party       `json:"Cdtr"`
	CdtrAcct       Account     `json:"CdtrAcct"`
	Purp           Purp        `json:"Purp"`
}

type RgltryRptgDtls struct {
	Tp string `json:"Tp"`
	Cd string `json:"Cd"`
}

type RgltryRptg struct {
	Dtls RgltryRptgDtls `json:"Dtls"`
}

type RmtInf struct {
	Ustrd string `json:"Ustrd"`
}

type Glctn struct {
	Lat  string `json:"Lat"`
	Long string `json:"Long"`
}

type SplmtryInitgPty struct {
	Glctn Glctn `json:"Glctn"`
}

type SplmtryDoc struct {
	InitgPty SplmtryInitgPty `json:"InitgPty"`
	Xprtn    string          `json:"Xprtn"`
}

type SplmtryEnvlp struct {
	Doc SplmtryDoc `json:"Doc"`
}

type SplmtryData struct {
	Envlp SplmtryEnvlp `json:"Envlp"`
}

type FIToFICstmrCdtTrf struct {
	GrpHdr      Pacs008GrpHdr `json:"GrpHdr"`
	CdtTrfTxInf CdtTrfTxInf   `json:"CdtTrfTxInf"`
	RgltryRptg  RgltryRptg    `json:"RgltryRptg"`
	RmtInf      RmtInf        `json:"RmtInf"`
	SplmtryData SplmtryData   `json:"SplmtryData"`
}

// Pacs008Document matches tazama-lf/tms-service@v4.0.0/src/schemas/pacs.008.json.
// Outbound HTTP requests to TMS MUST NOT contain TenantId ("not": {"required": ["TenantId"]}).
type Pacs008Document struct {
	TxTp              string            `json:"TxTp"`
	FIToFICstmrCdtTrf FIToFICstmrCdtTrf `json:"FIToFICstmrCdtTrf"`
}

type Pacs002GrpHdr struct {
	MsgId   string `json:"MsgId"`
	CreDtTm string `json:"CreDtTm"`
}

type TxInfAndSts struct {
	OrgnlInstrId    string        `json:"OrgnlInstrId"`
	OrgnlEndToEndId string        `json:"OrgnlEndToEndId"`
	TxSts           string        `json:"TxSts"`
	ChrgsInf        []ChargesInfo `json:"ChrgsInf"` // v4.0.0 schema defines 3 entries
	AccptncDtTm     string        `json:"AccptncDtTm"`
	InstgAgt        AgentBlock    `json:"InstgAgt"`
	InstdAgt        AgentBlock    `json:"InstdAgt"`
}

type FIToFIPmtSts struct {
	GrpHdr      Pacs002GrpHdr `json:"GrpHdr"`
	TxInfAndSts TxInfAndSts   `json:"TxInfAndSts"`
}

// Pacs002Document matches tazama-lf/tms-service@v4.0.0/src/schemas/pacs.002.json.
// Outbound HTTP requests to TMS MUST NOT contain TenantId ("not": {"required": ["TenantId"]}).
type Pacs002Document struct {
	TxTp         string       `json:"TxTp"`
	FIToFIPmtSts FIToFIPmtSts `json:"FIToFIPmtSts"`
}

// RuleResult matches @tazama-lf/frms-coe-lib RuleResult inside TypologyResult.
type RuleResult struct {
	ID         string `json:"id"`
	Cfg        string `json:"cfg"`
	SubRuleRef string `json:"subRuleRef"`
	Reason     string `json:"reason,omitempty"`
	PrcgTm     any    `json:"prcgTm,omitempty"`
}

type TypologyWorkflow struct {
	AlertThreshold        float64 `json:"alertThreshold"`
	InterdictionThreshold float64 `json:"interdictionThreshold,omitempty"`
	FlowProcessor         string  `json:"flowProcessor,omitempty"`
}

type TypologyResult struct {
	ID          string           `json:"id"`
	Cfg         string           `json:"cfg"`
	Result      float64          `json:"result"`
	Review      bool             `json:"review,omitempty"`
	TenantId    string           `json:"tenantId,omitempty"`
	RuleResults []RuleResult     `json:"ruleResults"`
	Workflow    TypologyWorkflow `json:"workflow"`
}

type TADPResult struct {
	ID             string           `json:"id"`
	Cfg            string           `json:"cfg"`
	TypologyResult []TypologyResult `json:"typologyResult"`
	PrcgTm         float64          `json:"prcgTm,omitempty"`
}

type Alert struct {
	EvaluationID string         `json:"evaluationID"`
	Status       string         `json:"status"` // "NALT" or "ALRT"
	Timestamp    string         `json:"timestamp"`
	MetaData     map[string]any `json:"metaData,omitempty"`
	TADPResult   TADPResult     `json:"tadpResult"`
}

// CMSRequest matches @tazama-lf/frms-coe-lib CMSRequest emitted by event-adjudicator -> relay-service-ea.
type CMSRequest struct {
	Message     string         `json:"message"`
	Report      Alert          `json:"report"`
	Transaction map[string]any `json:"transaction"`
	NetworkMap  map[string]any `json:"networkMap,omitempty"`
}

// FormatPaiseAsISOAmount converts exact integer minor units (paise/cents) into an ISO decimal JSON number
// without ANY floating-point arithmetic.
func FormatPaiseAsISOAmount(paise uint64) json.Number {
	whole := paise / 100
	frac := paise % 100
	return json.Number(fmt.Sprintf("%d.%02d", whole, frac))
}

func BuildPacs008(req RiskEvalRequest, msgID, endToEndID string, now time.Time) Pacs008Document {
	ts := now.UTC().Format(time.RFC3339Nano)
	expiry := now.UTC().Add(5 * time.Minute).Format(time.RFC3339Nano)
	amt := FormatPaiseAsISOAmount(req.AmountPaise)
	zero := json.Number("0.00")
	debtorParty := Party{
		Nm: req.AgentID,
		Id: PartyId{PrvtId: PrvtId{
			DtAndPlcOfBirth: DtAndPlcOfBirth{BirthDt: "2000-01-01", CityOfBirth: "PAYGUARD", CtryOfBirth: "IN"},
			Othr:            []OthrEntry{{Id: req.UserID, SchmeNm: SchmeNm{Prtry: "PAYGUARD_USR"}}},
		}},
		CtctDtls: CtctDtls{MobNb: "+0000000000"},
	}
	creditorParty := Party{
		Nm: req.MerchantID,
		Id: PartyId{PrvtId: PrvtId{
			DtAndPlcOfBirth: DtAndPlcOfBirth{BirthDt: "2000-01-01", CityOfBirth: "PAYGUARD", CtryOfBirth: "IN"},
			Othr:            []OthrEntry{{Id: req.MerchantID, SchmeNm: SchmeNm{Prtry: "PAYGUARD_MER"}}},
		}},
		CtctDtls: CtctDtls{MobNb: "+0000000000"},
	}
	debtorAgent := AgentBlock{FinInstnId: FinInstnId{ClrSysMmbId: ClrSysMmbId{MmbId: "PAYGUARD_DBTR"}}}
	creditorAgent := AgentBlock{FinInstnId: FinInstnId{ClrSysMmbId: ClrSysMmbId{MmbId: "PAYGUARD_CDTR"}}}

	return Pacs008Document{
		TxTp: TxTypePacs008,
		FIToFICstmrCdtTrf: FIToFICstmrCdtTrf{
			GrpHdr: Pacs008GrpHdr{
				MsgId:    msgID,
				CreDtTm:  ts,
				NbOfTxs:  1,
				SttlmInf: SttlmInf{SttlmMtd: "CLRG"},
			},
			CdtTrfTxInf: CdtTrfTxInf{
				PmtId:          PmtId{InstrId: req.TxID, EndToEndId: endToEndID},
				IntrBkSttlmAmt: AmtWrapper{Amt: AmountValue{Amt: amt, Ccy: req.Currency}},
				InstdAmt:       AmtWrapper{Amt: AmountValue{Amt: amt, Ccy: req.Currency}},
				ChrgBr:         "DEBT",
				ChrgsInf:       ChargesInfo{Amt: AmountValue{Amt: zero, Ccy: req.Currency}, Agt: debtorAgent},
				InitgPty:       debtorParty,
				Dbtr:           debtorParty,
				DbtrAcct:       Account{Id: AccountId{Othr: []OthrEntry{{Id: req.MissionID, SchmeNm: SchmeNm{Prtry: "PAYGUARD_MIS"}}}}, Nm: req.AgentID},
				DbtrAgt:        debtorAgent,
				CdtrAgt:        creditorAgent,
				Cdtr:           creditorParty,
				CdtrAcct:       Account{Id: AccountId{Othr: []OthrEntry{{Id: req.PayeeID, SchmeNm: SchmeNm{Prtry: "PAYGUARD_PAYEE"}}}}, Nm: req.MerchantID},
				Purp:           Purp{Cd: "GDSV"},
			},
			RgltryRptg: RgltryRptg{Dtls: RgltryRptgDtls{Tp: "CRED", Cd: "PAYGUARD"}},
			RmtInf:     RmtInf{Ustrd: fmt.Sprintf("tx=%s mission=%s agent=%s", req.TxID, req.MissionID, req.AgentID)},
			SplmtryData: SplmtryData{Envlp: SplmtryEnvlp{Doc: SplmtryDoc{
				InitgPty: SplmtryInitgPty{Glctn: Glctn{Lat: "0", Long: "0"}},
				Xprtn:    expiry,
			}}},
		},
	}
}

func BuildPacs002(msgID, origInstrID, origEndToEndID, txSts, currency string, now time.Time) Pacs002Document {
	ts := now.UTC().Format(time.RFC3339Nano)
	zero := json.Number("0.00")
	instg := AgentBlock{FinInstnId: FinInstnId{ClrSysMmbId: ClrSysMmbId{MmbId: "PAYGUARD_DBTR"}}}
	instd := AgentBlock{FinInstnId: FinInstnId{ClrSysMmbId: ClrSysMmbId{MmbId: "PAYGUARD_CDTR"}}}
	charges := []ChargesInfo{
		{Amt: AmountValue{Amt: zero, Ccy: currency}, Agt: instg},
		{Amt: AmountValue{Amt: zero, Ccy: currency}, Agt: instg},
		{Amt: AmountValue{Amt: zero, Ccy: currency}, Agt: instd},
	}
	return Pacs002Document{
		TxTp: TxTypePacs002,
		FIToFIPmtSts: FIToFIPmtSts{
			GrpHdr: Pacs002GrpHdr{MsgId: msgID, CreDtTm: ts},
			TxInfAndSts: TxInfAndSts{
				OrgnlInstrId:    origInstrID,
				OrgnlEndToEndId: origEndToEndID,
				TxSts:           txSts,
				ChrgsInf:        charges,
				AccptncDtTm:     ts,
				InstgAgt:        instg,
				InstdAgt:        instd,
			},
		},
	}
}

// ValidatePacs008Schema verifies outbound JSON matches Tazama v4.0.0 pacs.008.json requirements.
func ValidatePacs008Schema(raw []byte) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if _, forbidden := m["TenantId"]; forbidden {
		return errors.New("pacs.008 MUST NOT contain TenantId per tms-service v4.0.0 schema")
	}
	root, ok := m["FIToFICstmrCdtTrf"].(map[string]any)
	if !ok {
		return errors.New("missing FIToFICstmrCdtTrf")
	}
	for _, k := range []string{"GrpHdr", "CdtTrfTxInf", "RgltryRptg", "RmtInf", "SplmtryData"} {
		if _, exists := root[k]; !exists {
			return fmt.Errorf("missing FIToFICstmrCdtTrf.%s", k)
		}
	}
	hdr, _ := root["GrpHdr"].(map[string]any)
	if strings.TrimSpace(asStr(hdr["MsgId"])) == "" || strings.TrimSpace(asStr(hdr["CreDtTm"])) == "" {
		return errors.New("missing GrpHdr.MsgId or CreDtTm")
	}
	tx, _ := root["CdtTrfTxInf"].(map[string]any)
	pmt, _ := tx["PmtId"].(map[string]any)
	if strings.TrimSpace(asStr(pmt["InstrId"])) == "" || strings.TrimSpace(asStr(pmt["EndToEndId"])) == "" {
		return errors.New("missing CdtTrfTxInf.PmtId.InstrId or EndToEndId")
	}
	amtWrap, _ := tx["IntrBkSttlmAmt"].(map[string]any)
	amtVal, _ := amtWrap["Amt"].(map[string]any)
	amtStr := fmt.Sprint(amtVal["Amt"])
	if _, err := strconv.ParseFloat(amtStr, 64); err != nil {
		return fmt.Errorf("invalid IntrBkSttlmAmt.Amt.Amt: %v", amtVal["Amt"])
	}
	if len(asStr(amtVal["Ccy"])) != 3 {
		return errors.New("invalid IntrBkSttlmAmt.Amt.Ccy")
	}
	return nil
}

// ValidatePacs002Schema verifies outbound JSON matches Tazama v4.0.0 pacs.002.json requirements.
func ValidatePacs002Schema(raw []byte) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if _, forbidden := m["TenantId"]; forbidden {
		return errors.New("pacs.002 MUST NOT contain TenantId per tms-service v4.0.0 schema")
	}
	root, ok := m["FIToFIPmtSts"].(map[string]any)
	if !ok {
		return errors.New("missing FIToFIPmtSts")
	}
	hdr, ok := root["GrpHdr"].(map[string]any)
	if !ok || strings.TrimSpace(asStr(hdr["MsgId"])) == "" || strings.TrimSpace(asStr(hdr["CreDtTm"])) == "" {
		return errors.New("missing FIToFIPmtSts.GrpHdr.MsgId or CreDtTm")
	}
	inf, ok := root["TxInfAndSts"].(map[string]any)
	if !ok {
		return errors.New("missing FIToFIPmtSts.TxInfAndSts")
	}
	for _, k := range []string{"OrgnlInstrId", "OrgnlEndToEndId", "TxSts", "AccptncDtTm", "InstgAgt", "InstdAgt"} {
		if _, exists := inf[k]; !exists {
			return fmt.Errorf("missing TxInfAndSts.%s", k)
		}
	}
	chrgs, ok := inf["ChrgsInf"].([]any)
	if !ok || len(chrgs) != 3 {
		return errors.New("TxInfAndSts.ChrgsInf must be a 3-element array per Tazama v4.0.0 schema")
	}
	return nil
}

func asStr(v any) string {
	s, _ := v.(string)
	return s
}
