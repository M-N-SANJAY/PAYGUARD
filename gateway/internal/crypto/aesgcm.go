package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"strings"
)

const (
	AESGCMEnvelopeVersionV1 = "payguard.aes256gcm.v1"
	AADFormatVersionV1      = "payguard.aad.v1"
	aesGCMNonceLen          = 12
	aesGCMTagLen            = 16
)

var (
	ErrInvalidAAD                 = errors.New("invalid AAD context")
	ErrUnsupportedEnvelopeVersion = errors.New("unsupported AES-256-GCM envelope version")
	ErrAuthenticationFailed       = errors.New("AES-256-GCM authenticated decryption failed")
)

// AADContext binds ciphertext to its record type, identity, and version.
type AADContext struct {
	RecordType    string
	RecordID      string
	RecordVersion uint64
}

// Bytes encodes AAD unambiguously using length-prefixed UTF-8 segments matching Rust.
func (a AADContext) Bytes() ([]byte, error) {
	if strings.TrimSpace(a.RecordType) == "" {
		return nil, fmt.Errorf("%w: record_type must be non-empty", ErrInvalidAAD)
	}
	if strings.TrimSpace(a.RecordID) == "" {
		return nil, fmt.Errorf("%w: record_id must be non-empty", ErrInvalidAAD)
	}
	encoded := fmt.Sprintf("%s|%d:%s|%d:%s|v%d",
		AADFormatVersionV1,
		len(a.RecordType), a.RecordType,
		len(a.RecordID), a.RecordID,
		a.RecordVersion,
	)
	return []byte(encoded), nil
}

// EncryptedEnvelope stores AES-256-GCM output with key versioning metadata.
type EncryptedEnvelope struct {
	SchemaVersion string
	KeyID         string
	KeyVersion    uint32
	Nonce         [aesGCMNonceLen]byte
	// Ciphertext concatenated with the 16-byte GCM authentication tag.
	Ciphertext []byte
}

// Encrypt encrypts plaintext under the active key in ring with a unique 96-bit OS-CSPRNG nonce and AAD.
func Encrypt(ring *KeyRing, plaintext []byte, aad AADContext) (*EncryptedEnvelope, error) {
	if ring == nil {
		return nil, ErrKeyNotFound
	}
	aadBytes, err := aad.Bytes()
	if err != nil {
		return nil, err
	}
	active := ring.Active()
	block, err := aes.NewCipher(active.secret[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSlice, err := GenerateCSPRNGBytes(aesGCMNonceLen)
	if err != nil {
		return nil, err
	}
	var nonce [aesGCMNonceLen]byte
	copy(nonce[:], nonceSlice)

	ciphertext := gcm.Seal(nil, nonce[:], plaintext, aadBytes)
	return &EncryptedEnvelope{
		SchemaVersion: AESGCMEnvelopeVersionV1,
		KeyID:         active.KeyID,
		KeyVersion:    active.KeyVersion,
		Nonce:         nonce,
		Ciphertext:    ciphertext,
	}, nil
}

// Decrypt authenticates and decrypts env using the exact (KeyID, KeyVersion) and AAD.
func Decrypt(ring *KeyRing, env *EncryptedEnvelope, aad AADContext) ([]byte, error) {
	if ring == nil || env == nil {
		return nil, ErrAuthenticationFailed
	}
	if env.SchemaVersion != AESGCMEnvelopeVersionV1 {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedEnvelopeVersion, env.SchemaVersion)
	}
	if len(env.Ciphertext) < aesGCMTagLen {
		return nil, ErrAuthenticationFailed
	}
	aadBytes, err := aad.Bytes()
	if err != nil {
		return nil, err
	}
	k, ok := ring.Find(env.KeyID, env.KeyVersion)
	if !ok {
		return nil, fmt.Errorf("%w: key_id=%s version=%d", ErrKeyNotFound, env.KeyID, env.KeyVersion)
	}
	block, err := aes.NewCipher(k.secret[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, env.Nonce[:], env.Ciphertext, aadBytes)
	if err != nil {
		return nil, ErrAuthenticationFailed
	}
	return plaintext, nil
}

// ReencryptToActive decrypts under the envelope's old key version and re-encrypts under the active key
// with a fresh 96-bit nonce.
func ReencryptToActive(ring *KeyRing, env *EncryptedEnvelope, aad AADContext) (*EncryptedEnvelope, error) {
	plaintext, err := Decrypt(ring, env, aad)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range plaintext {
			plaintext[i] = 0
		}
	}()
	return Encrypt(ring, plaintext, aad)
}
