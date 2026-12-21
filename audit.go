package dd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybergodev/dd/internal"
)

// AuditEventType represents the type of security audit event.
//
// The library itself emits only SensitiveDataRedacted and RateLimitExceeded.
// Other event types are vocabulary for applications recording their own detections via Log* methods.
// The logger's built-in validators return errors but do not write audit events of their own.
type AuditEventType int

const (
	// AuditEventSensitiveDataRedacted is logged when sensitive data is redacted.
	AuditEventSensitiveDataRedacted AuditEventType = iota
	// AuditEventRateLimitExceeded is logged when rate limiting is triggered.
	AuditEventRateLimitExceeded
	// AuditEventReDoSAttempt is logged when a potential ReDoS pattern is detected.
	AuditEventReDoSAttempt
	// AuditEventSecurityViolation is logged for general security violations.
	AuditEventSecurityViolation
	// AuditEventIntegrityViolation is logged when log integrity verification fails.
	AuditEventIntegrityViolation
	// AuditEventInputSanitized is logged when input is sanitized.
	AuditEventInputSanitized
	// AuditEventPathTraversalAttempt is logged when path traversal is detected.
	AuditEventPathTraversalAttempt
	// AuditEventLog4ShellAttempt is logged when Log4Shell pattern is detected.
	AuditEventLog4ShellAttempt
	// AuditEventNullByteInjection is logged when null byte injection is detected.
	AuditEventNullByteInjection
	// AuditEventOverlongEncoding is logged when UTF-8 overlong encoding is detected.
	AuditEventOverlongEncoding
	// AuditEventHomographAttack is logged when homograph attack is detected.
	AuditEventHomographAttack
)

// String returns the string representation of the audit event type.
func (e AuditEventType) String() string {
	switch e {
	case AuditEventSensitiveDataRedacted:
		return "SENSITIVE_DATA_REDACTED"
	case AuditEventRateLimitExceeded:
		return "RATE_LIMIT_EXCEEDED"
	case AuditEventReDoSAttempt:
		return "REDOS_ATTEMPT"
	case AuditEventSecurityViolation:
		return "SECURITY_VIOLATION"
	case AuditEventIntegrityViolation:
		return "INTEGRITY_VIOLATION"
	case AuditEventInputSanitized:
		return "INPUT_SANITIZED"
	case AuditEventPathTraversalAttempt:
		return "PATH_TRAVERSAL_ATTEMPT"
	case AuditEventLog4ShellAttempt:
		return "LOG4SHELL_ATTEMPT"
	case AuditEventNullByteInjection:
		return "NULL_BYTE_INJECTION"
	case AuditEventOverlongEncoding:
		return "OVERLONG_ENCODING"
	case AuditEventHomographAttack:
		return "HOMOGRAPH_ATTACK"
	default:
		return "UNKNOWN"
	}
}

// AuditEvent represents a security audit event.
type AuditEvent struct {
	// Type is the type of audit event.
	// It serializes as a BARE INTEGER in JSON (only Severity has a custom string MarshalJSON).
	// Intentional and test-pinned (audit_test.go: "JSON output uses numeric type values");
	// human-readable names are available via AuditEventType.String().
	// Do not "fix" one side without a format migration.
	Type AuditEventType `json:"type"`
	// Timestamp is when the event occurred.
	Timestamp time.Time `json:"timestamp"`
	// Message is a human-readable description of the event.
	Message string `json:"message"`
	// Pattern is the regex pattern that triggered the event (if applicable).
	Pattern string `json:"pattern,omitempty"`
	// Field is the field name that triggered the event (if applicable).
	Field string `json:"field,omitempty"`
	// Metadata contains additional context about the event.
	Metadata map[string]any `json:"metadata,omitempty"`
	// Severity indicates the severity level of the event.
	Severity AuditSeverity `json:"severity"`
}

// AuditSeverity represents the severity level of an audit event.
type AuditSeverity int

const (
	// AuditSeverityInfo is for informational events.
	AuditSeverityInfo AuditSeverity = iota
	// AuditSeverityWarning is for warning events.
	AuditSeverityWarning
	// AuditSeverityError is for error events.
	AuditSeverityError
	// AuditSeverityCritical is for critical security events.
	AuditSeverityCritical
)

// String returns the string representation of the audit severity.
func (s AuditSeverity) String() string {
	switch s {
	case AuditSeverityInfo:
		return "INFO"
	case AuditSeverityWarning:
		return "WARNING"
	case AuditSeverityError:
		return "ERROR"
	case AuditSeverityCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

// MarshalJSON implements json.Marshaler for AuditSeverity.
func (s AuditSeverity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON implements json.Unmarshaler for AuditSeverity,
// accepting the string form emitted by MarshalJSON ("INFO", "WARNING", "ERROR", "CRITICAL").
// Without it, a JSON string cannot unmarshal into the int underlying type,
// so decoding AuditEvent back from the library's own JSON output would leave its Event field nil.
func (s *AuditSeverity) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err != nil {
		return fmt.Errorf("audit severity must be a string, got %s", data)
	}
	switch name {
	case "INFO":
		*s = AuditSeverityInfo
	case "WARNING":
		*s = AuditSeverityWarning
	case "ERROR":
		*s = AuditSeverityError
	case "CRITICAL":
		*s = AuditSeverityCritical
	default:
		return fmt.Errorf("unknown audit severity %q", name)
	}
	return nil
}

// AuditConfig configures the audit logger.
type AuditConfig struct {
	// Enabled determines if audit logging is enabled.
	Enabled bool
	// Output is the destination for audit logs.
	// If nil, audit events are accepted and counted but produce no output.
	Output *os.File
	// BufferSize is the size of the async event buffer.
	// Default: 1000 events
	BufferSize int
	// IncludeTimestamp determines if timestamps are included.
	// Applies to TEXT output only:
	// JSON output always includes the timestamp field (the JSON tag has no omitempty),
	// matching the schema consumers of the default JSON format rely on.
	IncludeTimestamp bool
	// JSONFormat determines if output should be JSON formatted.
	JSONFormat bool
	// MinimumSeverity is the minimum severity level to log.
	MinimumSeverity AuditSeverity
	// IntegritySigner provides optional integrity protection for audit logs.
	// When configured, each audit event is signed to detect tampering.
	//
	// Scope: each line is signed INDEPENDENTLY —
	// the HMAC covers that line's content only, with no chaining to earlier lines.
	// Detects edits to a single line's content;
	// it cannot detect deletion or reordering of whole lines.
	// To catch those, verify every line in file order,
	// and check that the embedded sequence numbers are strictly consecutive.
	IntegritySigner *IntegritySigner
}

// Validate validates the AuditConfig and returns an error if any field is invalid.
func (c AuditConfig) Validate() error {
	if c.BufferSize < 0 {
		return fmt.Errorf("audit buffer size must be non-negative, got %d", c.BufferSize)
	}
	return nil
}

// defaultAuditBufferSize applies when an enabled AuditConfig leaves BufferSize at zero;
// see newAuditLoggerWithConfig.
const defaultAuditBufferSize = 1000

// DefaultAuditConfig returns an AuditConfig with sensible defaults.
// Audit logging is enabled by default for security monitoring.
func DefaultAuditConfig() AuditConfig {
	return AuditConfig{
		Enabled:          true,
		Output:           os.Stderr,
		BufferSize:       defaultAuditBufferSize,
		IncludeTimestamp: true,
		JSONFormat:       true,
		MinimumSeverity:  AuditSeverityInfo,
	}
}

// auditEncoderPool pools json.Encoder for audit event marshaling to reduce allocations.
var auditEncoderPool = sync.Pool{
	New: func() any {
		buf := &bytes.Buffer{}
		buf.Grow(512) // typical audit event size
		enc := json.NewEncoder(buf)
		enc.SetEscapeHTML(true)
		return &auditEncoder{buf: buf, enc: enc}
	},
}

// auditEncoder holds a buffer and encoder pair for reuse.
type auditEncoder struct {
	buf *bytes.Buffer
	enc *json.Encoder
}

// maxAuditEncoderBufferCap bounds the capacity of buffers kept in
// auditEncoderPool (see putSignDataBuffer for the retention rationale).
const maxAuditEncoderBufferCap = 64 * 1024

// AuditLogger logs security audit events asynchronously.
// It uses a buffered channel for event processing to avoid blocking the hot path in the logger.
type AuditLogger struct {
	config *AuditConfig
	events chan AuditEvent
	done   chan struct{}
	wg     sync.WaitGroup
	closed atomic.Bool
	// sendMu closes the Log/Close race: Log re-checks closed and sends under the read lock,
	// Close takes the write lock before signaling done,
	// so no event can land in the channel after the drain loop has exited.
	// An event stranded there is counted as logged by Stats but never written —
	// the worst failure mode for a security audit trail.
	sendMu  sync.RWMutex
	dropped atomic.Int64 // Count of dropped events due to full buffer
	// writeFailures counts events whose final output write failed (after passing
	// the buffer). Unlike drops, these are already counted in TotalEvents, so
	// without this counter a persistently failing Output would show events as
	// recorded while they never reached the audit destination.
	writeFailures atomic.Int64

	// Statistics
	totalEvents atomic.Int64
	byType      sync.Map // map[AuditEventType]*atomic.Int64
}

// NewAuditLogger creates a new AuditLogger with the given configuration.
// Use DefaultAuditConfig() to obtain an AuditConfig with sensible defaults.
//
// Returns an error if the configuration is invalid (e.g., negative BufferSize).
//
// Example:
//
//	cfg := dd.DefaultAuditConfig()
//	cfg.BufferSize = 2000
//	auditLogger, err := dd.NewAuditLogger(cfg)
func NewAuditLogger(cfg AuditConfig) (*AuditLogger, error) {
	return newAuditLoggerWithConfig(cfg)
}

func newAuditLoggerWithConfig(config AuditConfig) (*AuditLogger, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}

	// SECURITY:
	// clamp a zero BufferSize to the documented default instead of building an UNBUFFERED channel.
	// With an unbuffered channel, the non-blocking send succeeds only when the worker is parked in its receive,
	// which is essentially never: it spends its time inside writeEvent (a file write under load),
	// so events are silently dropped.
	// The zero value of AuditConfig{} (the natural `&AuditConfig{Enabled:
	// true}` usage) hits exactly this,
	// discarding most security events with no signal beyond a counter nobody polls.
	if config.Enabled && config.BufferSize <= 0 {
		config.BufferSize = defaultAuditBufferSize
	}

	al := &AuditLogger{
		config: &config,
		events: make(chan AuditEvent, config.BufferSize),
		done:   make(chan struct{}),
	}

	if config.Enabled {
		al.wg.Add(1)
		go al.processEvents()
	}

	return al, nil
}

// Log records an audit event asynchronously.
// If the buffer is full, the event is dropped and the dropped counter is
// incremented; the drop is severity-blind — Critical events are not exempt.
func (al *AuditLogger) Log(event AuditEvent) {
	// Zero-value &AuditLogger{} (config nil) is treated as disabled: the
	// constructor is the only supported way to enable audit logging.
	if al == nil || al.config == nil || !al.config.Enabled {
		return
	}

	// Check severity threshold
	if event.Severity < al.config.MinimumSeverity {
		return
	}

	// Set timestamp if not set
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now()
	}

	// Send under the read lock, re-checking closed inside:
	// Close takes the write lock BEFORE signaling done,
	// so once we hold the read lock and still see closed == false,
	// the drain loop cannot exit before our send lands in the channel.
	al.sendMu.RLock()
	defer al.sendMu.RUnlock()
	if al.closed.Load() {
		return
	}

	// Try to send without blocking
	select {
	case al.events <- event:
		al.totalEvents.Add(1)
		al.incrementTypeCount(event.Type)
	default:
		// Buffer full, drop event
		al.dropped.Add(1)
	}
}

// LogSensitiveDataRedaction logs a sensitive data redaction event.
func (al *AuditLogger) LogSensitiveDataRedaction(pattern, field, message string) {
	al.Log(AuditEvent{
		Type:     AuditEventSensitiveDataRedacted,
		Message:  message,
		Pattern:  pattern,
		Field:    field,
		Severity: AuditSeverityInfo,
	})
}

// LogRateLimitExceeded logs a rate limit exceeded event.
func (al *AuditLogger) LogRateLimitExceeded(message string, metadata map[string]any) {
	al.Log(AuditEvent{
		Type:     AuditEventRateLimitExceeded,
		Message:  message,
		Metadata: metadata,
		Severity: AuditSeverityWarning,
	})
}

// LogSecurityViolation logs a security violation event.
func (al *AuditLogger) LogSecurityViolation(violationType string, message string, metadata map[string]any) {
	al.Log(AuditEvent{
		Type:     AuditEventSecurityViolation,
		Message:  fmt.Sprintf("%s: %s", violationType, message),
		Metadata: metadata,
		Severity: AuditSeverityError,
	})
}

// LogReDoSAttempt logs a ReDoS attempt event.
func (al *AuditLogger) LogReDoSAttempt(pattern, message string) {
	al.Log(AuditEvent{
		Type:     AuditEventReDoSAttempt,
		Message:  message,
		Pattern:  pattern,
		Severity: AuditSeverityCritical,
	})
}

// LogIntegrityViolation logs an integrity violation event.
func (al *AuditLogger) LogIntegrityViolation(message string, metadata map[string]any) {
	al.Log(AuditEvent{
		Type:     AuditEventIntegrityViolation,
		Message:  message,
		Metadata: metadata,
		Severity: AuditSeverityCritical,
	})
}

// LogPathTraversalAttempt logs a path traversal attempt event.
func (al *AuditLogger) LogPathTraversalAttempt(path, message string) {
	al.Log(AuditEvent{
		Type:     AuditEventPathTraversalAttempt,
		Message:  message,
		Metadata: map[string]any{"path": path},
		Severity: AuditSeverityCritical,
	})
}

// processEvents processes audit events asynchronously.
func (al *AuditLogger) processEvents() {
	defer al.wg.Done()
	for {
		select {
		case <-al.done:
			// Drain remaining events
			for {
				select {
				case event := <-al.events:
					al.writeEventSafe(event)
				default:
					return
				}
			}
		case event := <-al.events:
			al.writeEventSafe(event)
		}
	}
}

// writeEventSafe processes one audit event with panic recovery.
// It runs on the background event-processing goroutine, where no caller can recover (SEC-003):
// encoding the event, the optional IntegritySigner,
// and the configured output can all fail in ways that panic,
// and a panic here would take down the host process.
// The offending event is dropped with a stderr note and processing continues with the next event;
// it was already counted in TotalEvents when accepted, so the recover path
// increments writeFailures — the event never reached the output destination.
func (al *AuditLogger) writeEventSafe(event AuditEvent) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: audit event panic: %v\n", r)
			al.writeFailures.Add(1)
		}
	}()
	al.writeEvent(event)
}

// writeEvent writes an event to the configured output.
// If an IntegritySigner is configured, the event is signed for tamper detection.
func (al *AuditLogger) writeEvent(event AuditEvent) {
	if al.config.Output == nil {
		return
	}

	var output string
	if al.config.JSONFormat {
		// Use pooled encoder for better performance than json.Marshal. SECURITY:
		// the deferred cleanup zeroes the buffer before it returns to the pool on every path,
		// encode failure included, so encoded event data never lingers in pooled memory.
		pe := auditEncoderPool.Get().(*auditEncoder)
		pe.buf.Reset()
		defer func() {
			// Oversized gate first (no zeroing, no retention): one huge audit
			// event would otherwise park an equally large buffer in the pool for
			// the process lifetime — the package-wide oversized-buffer gate.
			if pe.buf.Cap() > maxAuditEncoderBufferCap {
				return
			}
			b := pe.buf.Bytes()
			for i := range b {
				b[i] = 0
			}
			pe.buf.Reset()
			auditEncoderPool.Put(pe)
		}()

		if err := pe.enc.Encode(event); err != nil {
			al.writeFailures.Add(1)
			fmt.Fprintf(os.Stderr, "dd: failed to marshal audit event: %v\n", err)
			return
		}

		// json.Encoder adds a trailing newline, remove it
		data := pe.buf.Bytes()
		if len(data) > 0 && data[len(data)-1] == '\n' {
			data = data[:len(data)-1]
		}
		output = string(data)
	} else {
		// SECURITY: TEXT output passes user-influenced strings through SanitizeControlChars —
		// a newline in Message would otherwise forge additional audit lines; the JSON branch escapes via its encoder.
		if al.config.IncludeTimestamp {
			// RFC3339Nano matches the JSON branch (time.Time marshals with
			// sub-second precision), so both formats render one event identically.
			output = fmt.Sprintf("[%s] %s: %s",
				event.Timestamp.Format(time.RFC3339Nano),
				event.Type,
				internal.SanitizeControlChars(event.Message))
		} else {
			output = fmt.Sprintf("[%s] %s", event.Type, internal.SanitizeControlChars(event.Message))
		}
		if event.Pattern != "" {
			output += fmt.Sprintf(" pattern=%s", internal.SanitizeControlChars(event.Pattern))
		}
		if event.Field != "" {
			output += fmt.Sprintf(" field=%s", internal.SanitizeControlChars(event.Field))
		}
		// Severity and Metadata ride along so TEXT output carries the same forensic
		// content as the JSON branch (which encodes the whole AuditEvent): without
		// them a PATH_TRAVERSAL_ATTEMPT line loses both the severity gate and the
		// attack path that exists only in Metadata. Keys are sorted so lines are
		// deterministic (map range order is not).
		output += fmt.Sprintf(" severity=%s", event.Severity.String())
		if len(event.Metadata) > 0 {
			keys := make([]string, 0, len(event.Metadata))
			for k := range event.Metadata {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				output += fmt.Sprintf(" %s=%s",
					internal.SanitizeControlChars(k),
					internal.SanitizeControlChars(fmt.Sprint(event.Metadata[k])))
			}
		}
	}

	// Sign the event if integrity protection is configured
	if al.config.IntegritySigner != nil {
		signature := al.config.IntegritySigner.Sign(output)
		output = output + " " + signature
	}

	// Best-effort audit output; a write failure cannot be returned to the caller,
	// but it is counted — WriteFailures in Stats() is the only signal that events
	// TotalEvents already reports may be missing from the output destination.
	if _, err := fmt.Fprintln(al.config.Output, output); err != nil {
		al.writeFailures.Add(1)
	}
}

// incrementTypeCount increments the count for an event type.
// Uses LoadOrStore to atomically handle the check-then-act pattern,
// preventing race conditions where multiple goroutines could create duplicate counters for the same event type.
func (al *AuditLogger) incrementTypeCount(eventType AuditEventType) {
	// Try to load existing counter first (fast path)
	if ptr, ok := al.byType.Load(eventType); ok {
		if counter, ok := ptr.(*atomic.Int64); ok {
			counter.Add(1)
			return
		}
	}

	// Slow path: use LoadOrStore to atomically get or create the counter. New counter starts at 0;
	// the first Add(1) happens when the caller wins the LoadOrStore race. If the caller loses,
	// it increments the existing counter directly.
	counter := &atomic.Int64{}
	if actual, loaded := al.byType.LoadOrStore(eventType, counter); loaded {
		if existingCounter, ok := actual.(*atomic.Int64); ok {
			existingCounter.Add(1)
		}
	} else {
		// We won the race — this is the first event of this type
		counter.Add(1)
	}
}

// AuditStats holds audit logger statistics.
type AuditStats struct {
	TotalEvents int64 // Total events logged
	Dropped     int64 // Events dropped due to full buffer (severity-blind; Critical not exempt)
	// WriteFailures counts events whose final output write failed. A persistently
	// failing Output can leave TotalEvents reported but never written; this counter
	// is the signal to monitor for that gap.
	WriteFailures int64                    // Output write failures (event was accepted, write failed)
	ByType        map[AuditEventType]int64 // Events by type
	BufferSize    int                      // Configured buffer size
	BufferUsage   int                      // Current buffer usage
}

// Stats returns current audit logger statistics.
func (al *AuditLogger) Stats() AuditStats {
	if al == nil {
		return AuditStats{}
	}

	bufferSize := 0
	if al.config != nil {
		bufferSize = al.config.BufferSize
	}
	stats := AuditStats{
		TotalEvents:   al.totalEvents.Load(),
		Dropped:       al.dropped.Load(),
		WriteFailures: al.writeFailures.Load(),
		BufferSize:    bufferSize,
		BufferUsage:   len(al.events),
		ByType:        make(map[AuditEventType]int64),
	}

	al.byType.Range(func(key, value any) bool {
		if eventType, ok := key.(AuditEventType); ok {
			if counter, ok := value.(*atomic.Int64); ok {
				stats.ByType[eventType] = counter.Load()
			}
		}
		return true
	})

	return stats
}

// Close stops the audit logger and flushes remaining events.
// ByType statistics are retained after Close (the key space is bounded by the
// event-type enum, so retaining it cannot grow unboundedly) to keep post-close
// Stats coherent with the persisted TotalEvents/Dropped/WriteFailures counters.
// It is safe to call more than once; the error return is always nil.
func (al *AuditLogger) Close() error {
	if al == nil {
		return nil
	}

	// Mark closed under the write lock:
	// any Log holding the read lock either completed its channel send before we got here,
	// or sees closed == true and returns without sending.
	// Either way the drain loop below is guaranteed to observe every event Stats already counted.
	// Without this exclusion,
	// a send that raced past an unlocked closed check could land after the drain loop exited,
	// leaving the event to sit in the channel forever, reported as logged but never written.
	al.sendMu.Lock()
	alreadyClosed := al.closed.Swap(true)
	al.sendMu.Unlock()
	// done == nil marks the zero-value logger: nothing was ever started, so
	// there is no channel to close and no goroutine to wait for.
	if alreadyClosed || al.done == nil {
		return nil
	}

	close(al.done)
	al.wg.Wait()

	return nil
}

// Clone creates a copy of the AuditConfig.
// IntegritySigner is shared (not cloned) as it maintains internal state.
func (c *AuditConfig) Clone() AuditConfig {
	if c == nil {
		return AuditConfig{}
	}

	return AuditConfig{
		Enabled:          c.Enabled,
		Output:           c.Output,
		BufferSize:       c.BufferSize,
		IncludeTimestamp: c.IncludeTimestamp,
		JSONFormat:       c.JSONFormat,
		MinimumSeverity:  c.MinimumSeverity,
		IntegritySigner:  c.IntegritySigner, // Shared reference
	}
}

// AuditVerificationResult contains the result of audit event verification.
type AuditVerificationResult struct {
	// Valid indicates if the signature is valid.
	Valid bool
	// Event is the parsed audit event (if valid JSON).
	Event *AuditEvent
	// RawEvent is the raw event string without signature.
	RawEvent string
	// Error contains any error encountered during verification.
	Error error
}

// VerifyAuditEvent verifies the integrity of an audit log entry.
// Returns the verification result including the parsed event if valid.
func VerifyAuditEvent(entry string, signer *IntegritySigner) *AuditVerificationResult {
	result := &AuditVerificationResult{}

	if signer == nil {
		result.Valid = false
		result.Error = fmt.Errorf("signer is nil")
		return result
	}

	// Verify the signature
	integrity, err := signer.Verify(entry)
	if err != nil {
		result.Valid = false
		result.Error = err
		return result
	}

	if !integrity.Valid {
		result.Valid = false
		result.RawEvent = integrity.Message
		// A concrete error distinguishes "tampered" from "no signature" for callers that switch on Error instead of Valid.
		result.Error = fmt.Errorf("signature mismatch: entry may have been tampered with")
		return result
	}

	result.Valid = true
	result.RawEvent = integrity.Message

	// Try to parse as JSON
	var event AuditEvent
	if err := json.Unmarshal([]byte(result.RawEvent), &event); err == nil {
		result.Event = &event
	}

	return result
}
