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
	CanonicalPermitV1       = "payguard.canonical.permit.v1"
	CanonicalApprovalV1     = "payguard.canonical.approval.v1"
	CanonicalMissionV1      = "payguard.canonical.mission.v1"
	CanonicalRequestV1      = "payguard.canonical.request.v1"
	CanonicalAgentHTTPSigV1 = "payguard.agent-sig.v1"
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
