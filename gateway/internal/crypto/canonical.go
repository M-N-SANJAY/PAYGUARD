package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const (
	CanonicalPermitV1           = "payguard.canonical.permit.v1"
	CanonicalPermitV2           = "payguard.canonical.permit.v2"
	CanonicalApprovalV1         = "payguard.canonical.approval.v1"
	CanonicalApprovalV2         = "payguard.canonical.approval.v2"
	CanonicalMissionV1          = "payguard.canonical.mission.v1"
	CanonicalMissionV2          = "payguard.canonical.mission.v2"
	CanonicalRequestV1          = "payguard.canonical.request.v1"
	CanonicalAgentHTTPSigV1     = "payguard.agent-sig.v1"
	CanonicalSellerQuoteV1      = "payguard.canonical.seller-quote.v1"
	CanonicalAuditEventV1Schema = "payguard.canonical.audit-event.v1"
)

var (
	ErrFloatingPointForbidden = errors.New("floating-point numbers are forbidden in canonical security payloads")
	ErrDuplicateNormalizedKey = errors.New("duplicate object key after Unicode NFC normalization")
)

func normalizeText(s string) string {
	n := norm.NFC.String(s)
	if strings.Contains(n, "\r\n") {
		return strings.ReplaceAll(n, "\r\n", "\n")
	}
	return n
}

func writeCanonicalString(buf *bytes.Buffer, raw string) {
	s := normalizeText(raw)
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

func containsFloat(v reflect.Value) bool {
	if !v.IsValid() {
		return false
	}
	switch v.Kind() {
	case reflect.Float32, reflect.Float64:
		return true
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return false
		}
		return containsFloat(v.Elem())
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if containsFloat(v.Index(i)) {
				return true
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if containsFloat(iter.Value()) {
				return true
			}
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() && containsFloat(v.Field(i)) {
				return true
			}
		}
	}
	return false
}

func writeCanonicalJSONValue(buf *bytes.Buffer, val any) error {
	switch v := val.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		s := v.String()
		if strings.ContainsAny(s, ".eE") {
			return ErrFloatingPointForbidden
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			buf.WriteString(strconv.FormatInt(i, 10))
			return nil
		}
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			buf.WriteString(strconv.FormatUint(u, 10))
			return nil
		}
		return ErrFloatingPointForbidden
	case string:
		writeCanonicalString(buf, v)
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSONValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		normalized := make(map[string]any, len(v))
		keys := make([]string, 0, len(v))
		for k, mv := range v {
			nk := normalizeText(k)
			if _, exists := normalized[nk]; exists {
				return fmt.Errorf("%w: %q", ErrDuplicateNormalizedKey, nk)
			}
			normalized[nk] = mv
			keys = append(keys, nk)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalJSONValue(buf, normalized[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical JSON value type %T", val)
	}
	return nil
}

// CanonicalMarshal encodes v using PAYGUARD's deterministic canonical JSON rules,
// matching crates/payguard-core/src/canonical.rs byte-for-byte.
func CanonicalMarshal(v any) ([]byte, error) {
	if v == nil {
		return []byte("null"), nil
	}
	if containsFloat(reflect.ValueOf(v)) {
		return nil, ErrFloatingPointForbidden
	}

	var encoded bytes.Buffer
	enc := json.NewEncoder(&encoded)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("canonical intermediate encode: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(encoded.Bytes()))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, fmt.Errorf("canonical intermediate decode: %w", err)
	}

	var out bytes.Buffer
	if err := writeCanonicalJSONValue(&out, generic); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// CanonicalSHA256 computes SHA-256 over the canonical JSON encoding of v.
func CanonicalSHA256(v any) ([32]byte, error) {
	b, err := CanonicalMarshal(v)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// CanonicalSHA256Hex computes lowercase hex SHA-256 over the canonical JSON encoding of v.
func CanonicalSHA256Hex(v any) (string, error) {
	sum, err := CanonicalSHA256(v)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum[:]), nil
}

// CanonicalHMACSHA256 computes HMAC-SHA-256 over the canonical JSON encoding of v.
func CanonicalHMACSHA256(key []byte, v any) ([32]byte, error) {
	b, err := CanonicalMarshal(v)
	if err != nil {
		return [32]byte{}, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(b)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out, nil
}

// VerifyCanonicalHMACSHA256 compares an expected 32-byte tag in constant time.
func VerifyCanonicalHMACSHA256(key []byte, v any, expected [32]byte) bool {
	actual, err := CanonicalHMACSHA256(key, v)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(actual[:], expected[:]) == 1
}

// CanonicalMissionPayloadV2 matches Rust's CanonicalMissionPayloadV2 byte-for-byte.
type CanonicalMissionPayloadV2 struct {
	SchemaVersion                 string `json:"schema_version"`
	MissionID                     string `json:"mission_id"`
	OwnerUserID                   string `json:"owner_user_id"`
	AgentID                       string `json:"agent_id"`
	Purpose                       string `json:"purpose"`
	Currency                      string `json:"currency"`
	MaxItemPricePaise             uint64 `json:"max_item_price_paise"`
	MaxTotalExpenditurePaise      uint64 `json:"max_total_expenditure_paise"`
	MaxQuantityPerTx              uint32 `json:"max_quantity_per_tx"`
	MaxCumulativeQuantity         uint32 `json:"max_cumulative_quantity"`
	Version                       uint64 `json:"version"`
	VerifiedMerchantsOnly         bool   `json:"verified_merchants_only"`
	FirstTimeMerchantRequiresAppr bool   `json:"first_time_merchant_requires_approval"`
	MaxPriceDriftBps              uint32 `json:"max_price_drift_bps"`
	FeePolicy                     string `json:"fee_policy"`
	VelocityWindowSecs            int64  `json:"velocity_window_secs"`
	VelocityAskAfterRequests      uint64 `json:"velocity_ask_after_requests"`
	VelocityBlockAfterRequests    uint64 `json:"velocity_block_after_requests"`
	ValidFromUnixTS               int64  `json:"valid_from_unix_ts"`
	ValidUntilUnixTS              int64  `json:"valid_until_unix_ts"`
	PermitTTLSecs                 int64  `json:"permit_ttl_secs"`
	RequireAP2Evidence            bool   `json:"require_ap2_evidence"`
	RequireSellerQuote            bool   `json:"require_seller_quote"`
}

// CanonicalApprovalPayloadV2 matches Rust's CanonicalApprovalPayloadV2 byte-for-byte.
type CanonicalApprovalPayloadV2 struct {
	SchemaVersion    string `json:"schema_version"`
	ApprovalTokenID  string `json:"approval_token_id"`
	SigningKeyID     string `json:"signing_key_id"`
	MissionID        string `json:"mission_id"`
	MissionVersion   uint64 `json:"mission_version"`
	MissionDigestHex string `json:"mission_digest_hex"`
	TxID             string `json:"tx_id"`
	CheckoutHash     string `json:"checkout_hash"`
	MerchantID       string `json:"merchant_id"`
	PayeeID          string `json:"payee_id"`
	AmountPaise      uint64 `json:"amount_paise"`
	Currency         string `json:"currency"`
	IssuedAtUnixTS   int64  `json:"issued_at_unix_ts"`
	ExpiresAtUnixTS  int64  `json:"expires_at_unix_ts"`
}

// CanonicalAuditEventV1 is the deterministic envelope hashed in the append-only audit chain.
// H_n = SHA256(H_(n-1) || Canonical(CanonicalAuditEventV1))
type CanonicalAuditEventV1 struct {
	SchemaVersion  string   `json:"schema_version"`
	SeqNo          int64    `json:"seq_no"`
	EventID        string   `json:"event_id"`
	EventType      string   `json:"event_type"`
	ActorType      string   `json:"actor_type"`
	ActorID        *string  `json:"actor_id"`
	MissionID      *string  `json:"mission_id"`
	AttemptID      *string  `json:"attempt_id"`
	ServerUnixNano int64    `json:"server_unix_nano"`
	ReasonCodes    []string `json:"reason_codes"`
	Payload        any      `json:"payload"`
}

// ComputeAuditHash computes H_n = SHA256(H_(n-1) || canonicalEventBytes).
func ComputeAuditHash(prevHash [32]byte, canonicalEventBytes []byte) [32]byte {
	h := sha256.New()
	h.Write(prevHash[:])
	h.Write(canonicalEventBytes)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// CanonicalSellerQuoteLineItem matches Rust's LineItem JSON schema.
type CanonicalSellerQuoteLineItem struct {
	ItemID         string `json:"item_id"`
	Title          string `json:"title"`
	Quantity       uint32 `json:"quantity"`
	UnitPricePaise uint64 `json:"unit_price_paise"`
}

// CanonicalSellerQuoteFee matches Rust's FeeEntry JSON schema.
type CanonicalSellerQuoteFee struct {
	Label            string `json:"label"`
	AmountPaise      uint64 `json:"amount_paise"`
	DisclosedUpfront bool   `json:"disclosed_upfront"`
}

// CanonicalSellerQuoteBreakdown matches Rust's PriceBreakdown JSON schema.
type CanonicalSellerQuoteBreakdown struct {
	ItemsSubtotalPaise uint64                    `json:"items_subtotal_paise"`
	TaxPaise           uint64                    `json:"tax_paise"`
	ShippingPaise      uint64                    `json:"shipping_paise"`
	Fees               []CanonicalSellerQuoteFee `json:"fees"`
	DiscountPaise      uint64                    `json:"discount_paise"`
	FinalPayablePaise  uint64                    `json:"final_payable_paise"`
}

// CanonicalSellerQuotePayloadV1 matches Rust's CanonicalSellerQuotePayloadV1 byte-for-byte.
type CanonicalSellerQuotePayloadV1 struct {
	SchemaVersion   string                         `json:"schema_version"`
	SigningKeyID    string                         `json:"signing_key_id"`
	QuoteID         string                         `json:"quote_id"`
	MerchantID      string                         `json:"merchant_id"`
	CheckoutDomain  string                         `json:"checkout_domain"`
	PayeeID         string                         `json:"payee_id"`
	Currency        string                         `json:"currency"`
	LineItems       []CanonicalSellerQuoteLineItem `json:"line_items"`
	PriceBreakdown  CanonicalSellerQuoteBreakdown  `json:"price_breakdown"`
	TotalPaise      uint64                         `json:"total_paise"`
	IssuedAtUnixTS  int64                          `json:"issued_at_unix_ts"`
	ExpiresAtUnixTS int64                          `json:"expires_at_unix_ts"`
}
