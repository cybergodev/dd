package dd

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HashAlgorithm defines the hash algorithm for integrity verification.
type HashAlgorithm int

const (
	// HashAlgorithmSHA256 uses SHA-256 for HMAC signatures.
	HashAlgorithmSHA256 HashAlgorithm = iota
)

// String returns the string representation of the hash algorithm.
func (a HashAlgorithm) String() string {
	switch a {
	case HashAlgorithmSHA256:
		return "SHA256"
	default:
		return "Unknown"
	}
}

// IntegrityConfig configures log integrity verification.
type IntegrityConfig struct {
	// SecretKey is the secret key for HMAC signatures; must be at least 32 bytes for SHA-256.
	// IMPORTANT: Keep this key secure and rotate periodically.
	SecretKey []byte

	// HashAlgorithm is the hash algorithm to use.
	// Default: SHA256
	HashAlgorithm HashAlgorithm

	// IncludeTimestamp determines if timestamps are included in signatures.
	IncludeTimestamp bool

	// IncludeSequence determines if monotonic sequence numbers are included in the signed payload.
	// Enables replay-attack detection during verification,
	// provided consumers track observed sequence numbers to reject duplicates;
	// it does not by itself prevent replay.
	// Verify also accepts legacy entries signed without a sequence,
	// so requiring IncludeSequence on the verifier side does not reject those.
	IncludeSequence bool

	// SignaturePrefix is the prefix for signatures in log output.
	// A bracket in the prefix is fine (Verify scans for the closing bracket from the prefix END),
	// but the exact prefix "]" is rejected:
	// Verify locates the signature via LastIndex,
	// and "]" matches the signature's own closing bracket,
	// so every Sign→Verify round-trip would silently report invalid.
	// Default: "[SIG:"
	SignaturePrefix string
}

// Validate validates the IntegrityConfig and returns an error if any field is invalid.
func (c IntegrityConfig) Validate() error {
	if len(c.SecretKey) < 32 {
		return fmt.Errorf("secret key must be at least 32 bytes, got %d", len(c.SecretKey))
	}
	switch c.HashAlgorithm {
	case HashAlgorithmSHA256:
		// Supported
	default:
		return fmt.Errorf("unsupported hash algorithm: %v", c.HashAlgorithm)
	}
	if c.SignaturePrefix == "]" {
		return fmt.Errorf("signature prefix %q collides with the signature closing bracket and can never verify", c.SignaturePrefix)
	}
	return nil
}

// DefaultIntegrityConfigSafe returns an IntegrityConfig with sensible defaults.
// Returns an error if the secure random key generation fails (does not panic).
// Recommended for production.
//
// Example:
//
//	cfg, err := dd.DefaultIntegrityConfigSafe()
//	if err != nil {
//	    // Handle error gracefully
//	    log.Fatal(err)
//	}
func DefaultIntegrityConfigSafe() (IntegrityConfig, error) {
	// Generate a cryptographically secure random key
	defaultKey := make([]byte, 32)
	if _, err := rand.Read(defaultKey); err != nil {
		return IntegrityConfig{}, fmt.Errorf("failed to generate secure random key: %w", err)
	}

	return IntegrityConfig{
		SecretKey:        defaultKey,
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: true,
		IncludeSequence:  true,
		SignaturePrefix:  "[SIG:",
	}, nil
}

// signDataPool pools bytes.Buffer for sign/verify operations to reduce allocations.
// Used for building the data to be hashed. Security-critical: zeroed before return.
var signDataPool = sync.Pool{
	New: func() any {
		buf := &bytes.Buffer{}
		buf.Grow(256) // typical signed data size
		return buf
	},
}

// maxSignDataBufferCap bounds the capacity of buffers kept in signDataPool.
// One huge signed payload would otherwise park an equally large buffer in the
// pool for the process lifetime — the same oversized-buffer gate every other
// buffer pool in this package applies (contents are zeroed on the pooled path,
// so this is memory retention, not a data-leak concern).
const maxSignDataBufferCap = 64 * 1024

// putSignDataBuffer zeroes a sign/verify payload buffer and returns it to the
// pool unless it grew past maxSignDataBufferCap (oversized buffers are left
// for GC, matching lineBufferPool's gate-first pattern).
func putSignDataBuffer(data *bytes.Buffer) {
	if data.Cap() > maxSignDataBufferCap {
		return
	}
	data.Reset()
	signDataPool.Put(data)
}

// signResultPool pools signResult structs to reduce allocations in the hot signing path.
var signResultPool = sync.Pool{
	New: func() any {
		return &signResult{}
	},
}

// IntegritySigner signs log entries for integrity verification.
// It creates a new HMAC hasher for each Sign/Verify operation,
// ensuring correct key management without pool-related complications.
type IntegritySigner struct {
	config    *IntegrityConfig
	secretKey []byte // Store key for creating new hashers
	sequence  atomic.Uint64
}

// NewIntegritySigner creates a new IntegritySigner with the given configuration.
// Use DefaultIntegrityConfigSafe() to generate a cryptographically secure key.
//
// SECURITY: after the key is copied into the signer,
// the caller's cfg.SecretKey bytes are zeroed so the key material exists in only one place.
// The passed config therefore cannot be reused to create a second signer —
// clone it BEFORE the first NewIntegritySigner call (IntegrityConfig.Clone()),
// one clone per signer; cloning after the fact yields an emptied key.
//
// Returns an error when SecretKey is shorter than 32 bytes or HashAlgorithm is unsupported.
//
// Example:
//
//	cfg, err := dd.DefaultIntegrityConfigSafe()
//	if err != nil { /* handle */ }
//	signer, err := dd.NewIntegritySigner(cfg)
func NewIntegritySigner(cfg IntegrityConfig) (*IntegritySigner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	if cfg.SignaturePrefix == "" {
		cfg.SignaturePrefix = "[SIG:"
	}

	// Copy the secret key to ensure we own the memory
	secretKey := make([]byte, len(cfg.SecretKey))
	copy(secretKey, cfg.SecretKey)

	// SECURITY: Zero the config's copy so only secretKey field holds the material.
	// Prevents key material from existing in two memory locations.
	for i := range cfg.SecretKey {
		cfg.SecretKey[i] = 0
	}
	cfg.SecretKey = nil

	return &IntegritySigner{
		config:    &cfg,
		secretKey: secretKey,
	}, nil
}

// newHasher creates a new HMAC-SHA256 hasher configured with the secret key.
// Each operation gets a fresh hasher to avoid pool-related key management issues:
// hmac.Reset() restores the original creation key, not a nil-key state.
// The allocation cost is negligible compared to the crypto operation itself.
func (s *IntegritySigner) newHasher() hash.Hash {
	return hmac.New(sha256.New, s.secretKey)
}

// signResult contains the components needed to build a signature string
type signResult struct {
	timestamp int64
	sequence  uint64
	signature []byte
}

// signData computes the HMAC signature for the given data buffer content.
// It appends timestamp and sequence if configured, then computes the signature.
// Uses pooled buffer to avoid allocations.
func (s *IntegritySigner) signData(data *bytes.Buffer) *signResult {
	result := signResultPool.Get().(*signResult)
	result.timestamp = 0
	result.sequence = 0
	result.signature = result.signature[:0]

	if s.config.IncludeTimestamp {
		result.timestamp = time.Now().UnixNano()
		data.WriteString("|")
		data.WriteString(strconv.FormatInt(result.timestamp, 10))
	}

	if s.config.IncludeSequence {
		result.sequence = s.sequence.Add(1)
		data.WriteString("|")
		data.WriteString(strconv.FormatUint(result.sequence, 10))
	}

	// Create a fresh hasher and compute HMAC directly from buffer bytes
	hasher := s.newHasher()
	hasher.Write(data.Bytes())
	result.signature = hasher.Sum(result.signature)

	return result
}

// buildSignatureString constructs the signature output string from the sign result.
// It is pure with respect to the pools: it borrows nothing and does NOT recycle result —
// the caller owns result and releases it (see Sign/SignFields),
// keeping borrow and release lexically adjacent.
// The string is short-lived and already allocation-bound (String + base64),
// so a strings.Builder beats pooling here;
// this also stops the HMAC-payload pool (signDataPool) from being borrowed for an unrelated purpose.
func (s *IntegritySigner) buildSignatureString(result *signResult) string {
	var sb strings.Builder
	// prefix + worst-case ts (19 digits) + seq (20 digits) + separators + base64 of a 32-byte HMAC (43 chars) + "]"
	sb.Grow(len(s.config.SignaturePrefix) + 88)

	sb.WriteString(s.config.SignaturePrefix)
	if s.config.IncludeTimestamp {
		sb.WriteString(strconv.FormatInt(result.timestamp, 10))
	}
	sb.WriteString(":")
	if s.config.IncludeSequence {
		sb.WriteString(strconv.FormatUint(result.sequence, 10))
	}
	sb.WriteString(":")
	sb.WriteString(base64.RawURLEncoding.EncodeToString(result.signature))
	sb.WriteString("]")
	return sb.String()
}

// putSignResult zeroes the signature bytes and recycles the signResult.
// Callers must invoke it exactly once per signResultPool.Get, via defer next to the Get.
func putSignResult(result *signResult) {
	for i := range result.signature {
		result.signature[i] = 0
	}
	result.signature = result.signature[:0]
	signResultPool.Put(result)
}

// Sign generates an HMAC signature for a log message.
// The signature includes the message, timestamp, and sequence number (if configured).
// Returns the signature string to append to the log entry.
// A nil or zero-value signer (no NewIntegritySigner) returns the empty string.
// Sign is thread-safe and can be called concurrently.
//
// Signature format: [SIG:timestamp:sequence:signature];
// timestamp and sequence are included only if configured.
func (s *IntegritySigner) Sign(message string) string {
	if s == nil || s.config == nil {
		return "" // zero-value signer (no NewIntegritySigner): nothing to sign with
	}

	data := signDataPool.Get().(*bytes.Buffer)
	data.Reset()
	data.WriteString(message)

	// SECURITY: Zero buffer on panic to prevent key material leak from pool
	defer func() {
		b := data.Bytes()
		for i := range b {
			b[i] = 0
		}
		putSignDataBuffer(data)
	}()

	result := s.signData(data)
	defer putSignResult(result)

	return s.buildSignatureString(result)
}

// SignFields signs a message together with its structured fields,
// folded into the signed payload ("message|key=value|...").
// SignFields is thread-safe and can be called concurrently.
//
// LIMITATION: SignFields output verifies through Verify only when the line is the signed payload.
// SignFields hashes the message plus "|key=value" per field (values via %v),
// then "|timestamp" and "|sequence" as configured;
// Verify rebuilds the whole pre-signature line (a single trailing space is tolerated)
// and re-derives "|timestamp|sequence" from the strings embedded in the signature,
// so IncludeTimestamp/IncludeSequence do not affect the round-trip;
// what matters is that the emitted line equals the field concatenation.
// To get a verifiable signature, format the line first and sign it with Sign;
// use SignFields only when the verifier rebuilds the same payload.
//
// Signature format: same as Sign ([SIG:timestamp:sequence:signature]).
// A nil or zero-value signer (no NewIntegritySigner) returns the empty string.
func (s *IntegritySigner) SignFields(message string, fields []Field) string {
	if s == nil || s.config == nil {
		return "" // zero-value signer (no NewIntegritySigner): nothing to sign with
	}

	data := signDataPool.Get().(*bytes.Buffer)
	data.Reset()
	data.WriteString(message)

	for _, f := range fields {
		data.WriteString("|")
		data.WriteString(f.Key)
		data.WriteString("=")
		fmt.Fprintf(data, "%v", f.Get())
	}

	// SECURITY: Zero buffer on panic to prevent key material leak from pool
	defer func() {
		b := data.Bytes()
		for i := range b {
			b[i] = 0
		}
		putSignDataBuffer(data)
	}()

	result := s.signData(data)
	defer putSignResult(result)

	return s.buildSignatureString(result)
}

// LogIntegrity contains the result of integrity verification.
type LogIntegrity struct {
	// Valid indicates if the signature is valid.
	Valid bool
	// Timestamp is the timestamp from the log entry (if included).
	Timestamp time.Time
	// Sequence is the sequence number (if included).
	Sequence uint64
	// Message is the extracted message without signature.
	Message string
}

// Verify verifies the integrity of a log entry.
// It validates that the signature matches the message, timestamp, and sequence (if configured).
// A non-nil error is returned when the signer itself is nil or was never initialized
// (a zero-value IntegritySigner, not built by NewIntegritySigner);
// an invalid signature yields Valid=false with a nil error.
// Verify is thread-safe and can be called concurrently.
//
// TRUST BOUNDARY: only a bare end of line ("", "\n", "\r\n") may follow the
// signature's closing bracket — content after it is never authenticated,
// so any other trailing text marks the entry invalid.
//
// The signed payload is rebuilt from the timestamp/sequence strings embedded
// IN the signature, so a line signed with fields the verifier's
// IncludeTimestamp/IncludeSequence flags leave unset still verifies and vice
// versa: the flags no longer influence validation.
func (s *IntegritySigner) Verify(entry string) (*LogIntegrity, error) {
	if s == nil {
		return nil, fmt.Errorf("signer is nil")
	}
	if s.config == nil {
		return nil, fmt.Errorf("signer is not initialized")
	}

	// Find signature prefix
	sigStart := strings.LastIndex(entry, s.config.SignaturePrefix)
	if sigStart == -1 {
		return &LogIntegrity{
			Valid:   false,
			Message: entry,
		}, nil
	}

	// SEC-003: scan for the closing ']' only AFTER the prefix.
	// A custom SignaturePrefix may itself contain ']' (Validate does not reject one),
	// and scanning from the prefix start would find that inner bracket first,
	// inverting the content slice bounds (entry[hi:lo]) and panicking —
	// reachable from the Sign→Verify round-trip itself.
	// For prefixes without ']' the first bracket after the prefix start is also the first after the prefix end,
	// so this is byte-identical to the old scan.
	prefixEnd := sigStart + len(s.config.SignaturePrefix)
	sigEnd := strings.Index(entry[prefixEnd:], "]")
	if sigEnd == -1 {
		return &LogIntegrity{
			Valid:   false,
			Message: entry,
		}, nil
	}

	// Trailing content after the signature is attacker-controlled and never
	// authenticated: audit lines end with Fprintln's "\n" (or "\r\n" in CRLF
	// files), and anything else mirrors the bad-signature path below.
	switch tail := entry[prefixEnd+sigEnd+1:]; tail {
	case "", "\n", "\r\n":
	default:
		return &LogIntegrity{
			Valid:   false,
			Message: entry[:sigStart],
		}, nil
	}

	// Extract the signature content (between prefix and ])
	sigContent := entry[prefixEnd : prefixEnd+sigEnd]
	message := entry[:sigStart]

	// Parse signature format: [SIG:ts:seq:sig]
	// Emitted forms (buildSignatureString always writes both colons):
	// ts:seq:sig, :seq:sig, ts::sig, or ::sig
	parts := strings.SplitN(sigContent, ":", 3)
	if len(parts) != 3 {
		// Try legacy format (just base64 signature without metadata)
		return s.verifyLegacy(message, sigContent)
	}

	timestampStr := parts[0]
	sequenceStr := parts[1]
	signatureStr := parts[2]

	// Decode signature
	signature, err := base64.RawURLEncoding.DecodeString(signatureStr)
	if err != nil {
		return &LogIntegrity{
			Valid:   false,
			Message: message,
		}, nil
	}

	// Parse timestamp and sequence from the signature itself, not the
	// verifier's flags: a flag-gated parse silently rejected lines whose
	// signature section carried that field (see Verify's godoc).
	var timestamp time.Time
	var sequence uint64

	if timestampStr != "" {
		ts, err := strconv.ParseInt(timestampStr, 10, 64)
		if err != nil {
			return &LogIntegrity{
				Valid:   false,
				Message: message,
			}, nil
		}
		timestamp = time.Unix(0, ts)
	}

	if sequenceStr != "" {
		seq, err := strconv.ParseUint(sequenceStr, 10, 64)
		if err != nil {
			return &LogIntegrity{
				Valid:   false,
				Message: message,
			}, nil
		}
		sequence = seq
	}

	// Rebuild the signed payload and compare signatures (constant-time).
	// Try the message as extracted first; on mismatch,
	// retry once with a single trailing space stripped:
	// AuditLogger.writeEvent (and other callers) append the signature after a one-space separator,
	// but Sign() signs the message WITHOUT that separator. Without the retry,
	// every audit-written entry failed verification because the separator byte leaked into the re-signed payload.
	if hmac.Equal(signature, s.expectedSignature(message, timestampStr, sequenceStr)) {
		return &LogIntegrity{
			Valid:     true,
			Message:   message,
			Timestamp: timestamp,
			Sequence:  sequence,
		}, nil
	}
	if trimmed, ok := strings.CutSuffix(message, " "); ok {
		if hmac.Equal(signature, s.expectedSignature(trimmed, timestampStr, sequenceStr)) {
			return &LogIntegrity{
				Valid:     true,
				Message:   trimmed,
				Timestamp: timestamp,
				Sequence:  sequence,
			}, nil
		}
	}

	return &LogIntegrity{
		Valid:   false,
		Message: message,
	}, nil
}

// expectedSignature rebuilds the signed payload that Sign() would hash for message,
// using the timestamp and sequence strings exactly as they appeared inside the signature.
// The payload carries exactly the fields present in the signature (flag-independent,
// mirroring Verify's parse), so verifier config cannot change the rebuild.
// It returns the HMAC for that combination.
// Shared by Verify and verifyLegacy so both stay in lock-step with signData's payload format.
func (s *IntegritySigner) expectedSignature(message, timestampStr, sequenceStr string) []byte {
	data := signDataPool.Get().(*bytes.Buffer)
	data.Reset()
	data.WriteString(message)

	if timestampStr != "" {
		data.WriteString("|")
		data.WriteString(timestampStr)
	}
	if sequenceStr != "" {
		data.WriteString("|")
		data.WriteString(sequenceStr)
	}

	// SECURITY: Zero buffer on panic to prevent key material leak from pool
	defer func() {
		bufBytes := data.Bytes()
		for i := range bufBytes {
			bufBytes[i] = 0
		}
		putSignDataBuffer(data)
	}()

	// Create a fresh hasher and recompute signature directly from buffer bytes
	hasher := s.newHasher()
	hasher.Write(data.Bytes())
	return hasher.Sum(nil)
}

// verifyLegacy handles verification of legacy signature format (just base64 without metadata),
// preserving backward compatibility with signatures created before the format change.
func (s *IntegritySigner) verifyLegacy(message, sigStr string) (*LogIntegrity, error) {
	// Decode signature
	signature, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil {
		return &LogIntegrity{
			Valid:   false,
			Message: message,
		}, nil
	}

	// For legacy signatures, we can only verify the message portion. On mismatch,
	// retry once with a single trailing space stripped —
	// the same separator handling as Verify (see the comment there).
	valid := hmac.Equal(signature, s.expectedSignature(message, "", ""))
	msg := message
	if !valid {
		if trimmed, ok := strings.CutSuffix(message, " "); ok {
			if hmac.Equal(signature, s.expectedSignature(trimmed, "", "")) {
				valid = true
				msg = trimmed
			}
		}
	}
	if !valid {
		return &LogIntegrity{
			Valid:   false,
			Message: message,
		}, nil
	}

	// Legacy signature valid but without timestamp/sequence verification
	return &LogIntegrity{
		Valid:   true,
		Message: msg,
	}, nil
}

// GetSequence returns the current sequence number.
func (s *IntegritySigner) GetSequence() uint64 {
	if s == nil {
		return 0
	}
	return s.sequence.Load()
}

// ResetSequence resets the sequence counter to 0.
// NOT safe to call concurrently with Sign/SignFields: it breaks the monotonic
// sequence guarantee that replay detection relies on. Test and initialization
// use only, with no signing in flight.
func (s *IntegritySigner) ResetSequence() {
	if s != nil {
		s.sequence.Store(0)
	}
}

// Zero zeroes the signer's secret key bytes and marks the signer uninitialized,
// so subsequent Sign calls return "" and Verify returns the not-initialized
// error, exactly like a zero-value signer. Intended for key rotation; NOT safe
// to call concurrently with in-flight Sign/Verify operations. A second Zero is
// a no-op; NewIntegritySigner behavior is unchanged.
func (s *IntegritySigner) Zero() {
	if s == nil {
		return
	}
	for i := range s.secretKey {
		s.secretKey[i] = 0
	}
	s.secretKey = nil
	s.config = nil
}

// Clone creates a copy of the IntegrityConfig.
func (c *IntegrityConfig) Clone() IntegrityConfig {
	if c == nil {
		return IntegrityConfig{}
	}

	copiedKey := make([]byte, len(c.SecretKey))
	copy(copiedKey, c.SecretKey)

	return IntegrityConfig{
		SecretKey:        copiedKey,
		HashAlgorithm:    c.HashAlgorithm,
		IncludeTimestamp: c.IncludeTimestamp,
		IncludeSequence:  c.IncludeSequence,
		SignaturePrefix:  c.SignaturePrefix,
	}
}

// MarshalJSON implements json.Marshaler for IntegrityConfig.
// SecretKey is intentionally not marshaled for security reasons (only its length is exposed).
// The error return is always nil for this fixed field set.
func (c *IntegrityConfig) MarshalJSON() ([]byte, error) {
	if c == nil {
		return []byte("null"), nil
	}
	return json.Marshal(map[string]any{
		"hashAlgorithm":    c.HashAlgorithm.String(),
		"includeTimestamp": c.IncludeTimestamp,
		"includeSequence":  c.IncludeSequence,
		"signaturePrefix":  c.SignaturePrefix,
		"secretKeyLength":  len(c.SecretKey),
	})
}

// IntegrityStats holds integrity signer statistics.
type IntegrityStats struct {
	Sequence         uint64 // Current sequence number
	Algorithm        string // Hash algorithm name
	IncludeTimestamp bool   // Whether timestamps are included
	IncludeSequence  bool   // Whether sequence numbers are included
}

// Stats returns current integrity signer statistics.
// A zero-value signer (no NewIntegritySigner) returns the zero IntegrityStats.
func (s *IntegritySigner) Stats() IntegrityStats {
	if s == nil || s.config == nil {
		return IntegrityStats{}
	}

	return IntegrityStats{
		Sequence:         s.sequence.Load(),
		Algorithm:        s.config.HashAlgorithm.String(),
		IncludeTimestamp: s.config.IncludeTimestamp,
		IncludeSequence:  s.config.IncludeSequence,
	}
}
