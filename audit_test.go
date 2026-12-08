package dd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuditEventType_String(t *testing.T) {
	assertEnumStringer(t, "AuditEventType", []stringerCase[AuditEventType]{
		{AuditEventSensitiveDataRedacted, "SENSITIVE_DATA_REDACTED"},
		{AuditEventRateLimitExceeded, "RATE_LIMIT_EXCEEDED"},
		{AuditEventReDoSAttempt, "REDOS_ATTEMPT"},
		{AuditEventSecurityViolation, "SECURITY_VIOLATION"},
		{AuditEventIntegrityViolation, "INTEGRITY_VIOLATION"},
		{AuditEventInputSanitized, "INPUT_SANITIZED"},
		{AuditEventPathTraversalAttempt, "PATH_TRAVERSAL_ATTEMPT"},
		{AuditEventLog4ShellAttempt, "LOG4SHELL_ATTEMPT"},
		{AuditEventNullByteInjection, "NULL_BYTE_INJECTION"},
		{AuditEventOverlongEncoding, "OVERLONG_ENCODING"},
		{AuditEventHomographAttack, "HOMOGRAPH_ATTACK"},
		{AuditEventType(999), "UNKNOWN"},
	}, AuditEventType.String)
}

func TestAuditSeverity_String(t *testing.T) {
	assertEnumStringer(t, "AuditSeverity", []stringerCase[AuditSeverity]{
		{AuditSeverityInfo, "INFO"},
		{AuditSeverityWarning, "WARNING"},
		{AuditSeverityError, "ERROR"},
		{AuditSeverityCritical, "CRITICAL"},
		{AuditSeverity(999), "UNKNOWN"},
	}, AuditSeverity.String)
}

func TestAuditSeverity_MarshalJSON(t *testing.T) {
	severity := AuditSeverityError
	data, err := json.Marshal(severity)
	if err != nil {
		t.Fatalf("MarshalJSON() error = %v", err)
	}
	if string(data) != `"ERROR"` {
		t.Errorf("MarshalJSON() = %s, want %q", string(data), `"ERROR"`)
	}
}

func TestDefaultAuditConfig(t *testing.T) {
	config := DefaultAuditConfig()

	// Security enhancement: audit logging is now enabled by default
	if !config.Enabled {
		t.Error("Default config should have Enabled=true (security enhancement)")
	}
	if config.BufferSize != 1000 {
		t.Errorf("Default BufferSize = %d, want 1000", config.BufferSize)
	}
	if !config.IncludeTimestamp {
		t.Error("Default config should have IncludeTimestamp=true")
	}
	if !config.JSONFormat {
		t.Error("Default config should have JSONFormat=true")
	}
}

func TestAuditLogger_Log(t *testing.T) {
	// Test with nil output to just capture events in stats

	config := AuditConfig{
		Enabled:          true,
		Output:           nil, // No output, just capture events
		BufferSize:       100,
		IncludeTimestamp: true,
		JSONFormat:       true,
		MinimumSeverity:  AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }() // best-effort cleanup

	// Log some events
	al.Log(AuditEvent{
		Type:     AuditEventSensitiveDataRedacted,
		Message:  "Test redaction",
		Pattern:  `\b\d{16}\b`,
		Severity: AuditSeverityInfo,
	})

	// Wait for async processing
	time.Sleep(50 * time.Millisecond)

	stats := al.Stats()
	if stats.TotalEvents != 1 {
		t.Errorf("TotalEvents = %d, want 1", stats.TotalEvents)
	}
}

func TestAuditLogger_SeverityFilter(t *testing.T) {
	config := AuditConfig{
		Enabled:         true,
		Output:          nil,
		BufferSize:      100,
		MinimumSeverity: AuditSeverityWarning,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }() // best-effort cleanup

	// Log events below threshold - should be filtered
	al.Log(AuditEvent{
		Type:     AuditEventSensitiveDataRedacted,
		Message:  "Info event",
		Severity: AuditSeverityInfo,
	})

	// Log events at threshold
	al.Log(AuditEvent{
		Type:     AuditEventRateLimitExceeded,
		Message:  "Warning event",
		Severity: AuditSeverityWarning,
	})

	// Log events above threshold
	al.Log(AuditEvent{
		Type:     AuditEventSecurityViolation,
		Message:  "Error event",
		Severity: AuditSeverityError,
	})

	time.Sleep(50 * time.Millisecond)

	stats := al.Stats()
	if stats.TotalEvents != 2 {
		t.Errorf("TotalEvents = %d, want 2 (filtered info events)", stats.TotalEvents)
	}
}

func TestAuditLogger_HelperMethods(t *testing.T) {
	config := AuditConfig{
		Enabled:         true,
		Output:          nil,
		BufferSize:      100,
		MinimumSeverity: AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }() // best-effort cleanup

	// Test all helper methods
	al.LogSensitiveDataRedaction("pattern", "field", "message")
	al.LogRateLimitExceeded("rate limit", map[string]any{"count": 100})
	al.LogSecurityViolation("type", "message", map[string]any{"key": "value"})
	al.LogReDoSAttempt("pattern", "message")
	al.LogIntegrityViolation("message", map[string]any{"hash": "abc123"})
	al.LogPathTraversalAttempt("/etc/passwd", "path traversal detected")

	time.Sleep(50 * time.Millisecond)

	stats := al.Stats()
	if stats.TotalEvents != 6 {
		t.Errorf("TotalEvents = %d, want 6", stats.TotalEvents)
	}
}

func TestAuditLogger_BufferOverflow(t *testing.T) {
	config := AuditConfig{
		Enabled:         true,
		Output:          nil,
		BufferSize:      10, // Small buffer
		MinimumSeverity: AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }() // best-effort cleanup

	// Send more events than buffer can hold
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			al.Log(AuditEvent{
				Type:     AuditEventSensitiveDataRedacted,
				Message:  "Test event",
				Severity: AuditSeverityInfo,
			})
		}()
	}
	wg.Wait()

	stats := al.Stats()
	// Accounting must be exact: every event was either recorded or dropped —
	// a smaller sum would mean silent loss.
	if got := stats.TotalEvents + stats.Dropped; got != 100 {
		t.Errorf("TotalEvents(%d) + Dropped(%d) = %d, want 100 (no silent loss)", stats.TotalEvents, stats.Dropped, got)
	}
}

func TestAuditLogger_Disabled(t *testing.T) {
	config := AuditConfig{
		Enabled: false,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }() // best-effort cleanup

	al.Log(AuditEvent{
		Type:     AuditEventSensitiveDataRedacted,
		Message:  "Test event",
		Severity: AuditSeverityInfo,
	})

	stats := al.Stats()
	if stats.TotalEvents != 0 {
		t.Errorf("Disabled logger should not log events, got %d", stats.TotalEvents)
	}
}

func TestAuditLogger_NilSafety(t *testing.T) {
	var al *AuditLogger

	// Should not panic
	al.Log(AuditEvent{Type: AuditEventSensitiveDataRedacted})
	al.LogSensitiveDataRedaction("pattern", "field", "message")
	_ = al.Close() // best-effort cleanup

	stats := al.Stats()
	if stats.TotalEvents != 0 {
		t.Error("Nil logger should return zero stats")
	}
}

func TestAuditLogger_Close(t *testing.T) {
	config := AuditConfig{
		Enabled:         true,
		Output:          nil,
		BufferSize:      100,
		MinimumSeverity: AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}

	// Log some events
	for i := 0; i < 10; i++ {
		al.Log(AuditEvent{
			Type:     AuditEventSensitiveDataRedacted,
			Message:  "Test event",
			Severity: AuditSeverityInfo,
		})
	}

	// Close should flush remaining events
	err = al.Close()
	if err != nil {
		t.Errorf("Close() error = %v", err)
	}

	// Double close should be safe
	err = al.Close()
	if err != nil {
		t.Errorf("Second Close() error = %v", err)
	}
}

func TestAuditLogger_StatsByType(t *testing.T) {
	config := AuditConfig{
		Enabled:         true,
		Output:          nil,
		BufferSize:      100,
		MinimumSeverity: AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }() // best-effort cleanup

	// Log different types of events
	al.Log(AuditEvent{Type: AuditEventSensitiveDataRedacted, Severity: AuditSeverityInfo})
	al.Log(AuditEvent{Type: AuditEventSensitiveDataRedacted, Severity: AuditSeverityInfo})
	al.Log(AuditEvent{Type: AuditEventRateLimitExceeded, Severity: AuditSeverityInfo})
	al.Log(AuditEvent{Type: AuditEventSecurityViolation, Severity: AuditSeverityInfo})

	time.Sleep(50 * time.Millisecond)

	stats := al.Stats()
	if stats.ByType[AuditEventSensitiveDataRedacted] != 2 {
		t.Errorf("SensitiveDataRedacted count = %d, want 2", stats.ByType[AuditEventSensitiveDataRedacted])
	}
	if stats.ByType[AuditEventRateLimitExceeded] != 1 {
		t.Errorf("RateLimitExceeded count = %d, want 1", stats.ByType[AuditEventRateLimitExceeded])
	}
}

func TestAuditConfig_Clone(t *testing.T) {
	original := AuditConfig{
		Enabled:          true,
		BufferSize:       500,
		IncludeTimestamp: false,
		JSONFormat:       false,
		MinimumSeverity:  AuditSeverityWarning,
	}

	cloned := original.Clone()

	if cloned.BufferSize != original.BufferSize {
		t.Error("BufferSize should be copied")
	}

	// Modify original
	original.BufferSize = 999
	if cloned.BufferSize == 999 {
		t.Error("Clone should not be affected by original modifications")
	}
}

func TestAuditConfig_CloneNil(t *testing.T) {
	var config *AuditConfig
	cloned := config.Clone()
	// Cloning nil pointer returns zero-value AuditConfig
	if cloned.Enabled || cloned.BufferSize != 0 {
		t.Error("Cloning nil should return zero-value AuditConfig")
	}
}

func TestNewAuditLogger_NilConfig(t *testing.T) {
	// Calling with default config
	al, err := NewAuditLogger(DefaultAuditConfig())
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}

	if al == nil {
		t.Fatal("NewAuditLogger should not return nil")
	}

	if al.config.BufferSize != 1000 {
		t.Error("Default config should have BufferSize=1000")
	}

	_ = al.Close() // best-effort cleanup
}

// TestAuditLogger_ConcurrentTypeCount tests that incrementTypeCount correctly
// handles concurrent increments for the same event type without losing counts.
// This test validates the fix for the check-then-act race condition.
func TestAuditLogger_ConcurrentTypeCount(t *testing.T) {
	config := AuditConfig{
		Enabled:         true,
		Output:          nil,
		BufferSize:      1000,
		MinimumSeverity: AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }() // best-effort cleanup

	numGoroutines := 100
	eventsPerGoroutine := 100
	expectedTotal := numGoroutines * eventsPerGoroutine

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	// All goroutines log the same event type concurrently
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < eventsPerGoroutine; j++ {
				al.Log(AuditEvent{
					Type:     AuditEventSensitiveDataRedacted,
					Message:  "concurrent test",
					Severity: AuditSeverityInfo,
				})
			}
		}()
	}

	wg.Wait()

	// Wait for async processing to complete
	time.Sleep(100 * time.Millisecond)

	stats := al.Stats()

	// Verify no events were dropped (buffer should be large enough)
	if stats.Dropped > 0 {
		t.Logf("Warning: %d events were dropped due to buffer overflow", stats.Dropped)
	}

	// Verify total events
	actualTotal := stats.TotalEvents
	if actualTotal != int64(expectedTotal)-stats.Dropped {
		t.Errorf("TotalEvents = %d, want %d (dropped: %d)",
			actualTotal, expectedTotal, stats.Dropped)
	}

	// Verify type-specific count matches total
	typeCount := stats.ByType[AuditEventSensitiveDataRedacted]
	if typeCount != actualTotal {
		t.Errorf("Type count mismatch: ByType=%d, TotalEvents=%d", typeCount, actualTotal)
	}

	t.Logf("Concurrent test passed: %d events logged, %d dropped, type count=%d",
		stats.TotalEvents, stats.Dropped, typeCount)
}

// TestAuditLogger_ConcurrentMultipleTypes tests concurrent logging of multiple
// event types to verify that LoadOrStore handles multiple new types correctly.
func TestAuditLogger_ConcurrentMultipleTypes(t *testing.T) {
	config := AuditConfig{
		Enabled:         true,
		Output:          nil,
		BufferSize:      2000,
		MinimumSeverity: AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }() // best-effort cleanup

	eventTypes := []AuditEventType{
		AuditEventSensitiveDataRedacted,
		AuditEventRateLimitExceeded,
		AuditEventSecurityViolation,
		AuditEventIntegrityViolation,
		AuditEventReDoSAttempt,
	}

	numGoroutines := 50
	eventsPerGoroutine := 20

	var wg sync.WaitGroup
	wg.Add(numGoroutines * len(eventTypes))

	// Each event type gets its own set of goroutines
	for _, eventType := range eventTypes {
		eventType := eventType // capture
		for i := 0; i < numGoroutines; i++ {
			go func() {
				defer wg.Done()
				for j := 0; j < eventsPerGoroutine; j++ {
					al.Log(AuditEvent{
						Type:     eventType,
						Message:  "concurrent multi-type test",
						Severity: AuditSeverityInfo,
					})
				}
			}()
		}
	}

	wg.Wait()
	time.Sleep(100 * time.Millisecond)

	stats := al.Stats()
	expectedPerType := numGoroutines * eventsPerGoroutine

	for _, eventType := range eventTypes {
		count := stats.ByType[eventType]
		// Account for possible drops due to buffer overflow
		if count < int64(expectedPerType) && stats.Dropped == 0 {
			t.Errorf("EventType %v: count=%d, expected at least %d",
				eventType, count, expectedPerType)
		}
		t.Logf("EventType %v: %d events logged", eventType, count)
	}

	totalByType := int64(0)
	for _, count := range stats.ByType {
		totalByType += count
	}

	if totalByType != stats.TotalEvents {
		t.Errorf("Sum of type counts (%d) != TotalEvents (%d)", totalByType, stats.TotalEvents)
	}
}

// TestAuditLogger_WriteEventWithOutput tests the writeEvent function through the public API
// by logging events with actual output, covering JSON and text formats.
func TestAuditLogger_WriteEventWithOutput(t *testing.T) {
	t.Run("JSON format with output", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "audit_json.log")
		f, err := os.Create(tmpFile)
		if err != nil {
			t.Fatalf("Failed to create temp file: %v", err)
		}
		defer func() { _ = f.Close() }() // best-effort cleanup

		config := AuditConfig{
			Enabled:          true,
			Output:           f,
			BufferSize:       100,
			IncludeTimestamp: true,
			JSONFormat:       true,
			MinimumSeverity:  AuditSeverityInfo,
		}

		al, err := NewAuditLogger(config)
		if err != nil {
			t.Fatalf("NewAuditLogger() error = %v", err)
		}
		defer func() { _ = al.Close() }() // best-effort cleanup

		al.Log(AuditEvent{
			Type:     AuditEventSecurityViolation,
			Message:  "test security event",
			Pattern:  `\b\d{16}\b`,
			Field:    "password",
			Severity: AuditSeverityError,
		})

		time.Sleep(100 * time.Millisecond)

		// Read the file content
		content, err := os.ReadFile(tmpFile)
		if err != nil {
			t.Fatalf("Failed to read temp file: %v", err)
		}
		output := string(content)

		// JSON output uses numeric type values
		if !strings.Contains(output, `"type":3`) {
			t.Errorf("Expected JSON type in output, got: %s", output)
		}
		if !strings.Contains(output, `"message":"test security event"`) {
			t.Errorf("Expected JSON message in output, got: %s", output)
		}
		if !strings.Contains(output, `"pattern"`) {
			t.Errorf("Expected JSON pattern field in output, got: %s", output)
		}
		if !strings.Contains(output, `"field":"password"`) {
			t.Errorf("Expected JSON field in output, got: %s", output)
		}
	})

	t.Run("Text format with output", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "audit_text.log")
		f, err := os.Create(tmpFile)
		if err != nil {
			t.Fatalf("Failed to create temp file: %v", err)
		}
		defer func() { _ = f.Close() }() // best-effort cleanup

		config := AuditConfig{
			Enabled:          true,
			Output:           f,
			BufferSize:       100,
			IncludeTimestamp: true,
			JSONFormat:       false,
			MinimumSeverity:  AuditSeverityInfo,
		}

		al, _ := NewAuditLogger(config)
		defer func() { _ = al.Close() }() // best-effort cleanup

		al.Log(AuditEvent{
			Type:     AuditEventRateLimitExceeded,
			Message:  "rate limit test",
			Pattern:  "test-pattern",
			Field:    "api_key",
			Severity: AuditSeverityWarning,
		})

		time.Sleep(100 * time.Millisecond)

		// Read the file content
		content, err := os.ReadFile(tmpFile)
		if err != nil {
			t.Fatalf("Failed to read temp file: %v", err)
		}
		output := string(content)

		if !strings.Contains(output, "RATE_LIMIT_EXCEEDED") {
			t.Errorf("Expected type in output, got: %s", output)
		}
		if !strings.Contains(output, "rate limit test") {
			t.Errorf("Expected message in output, got: %s", output)
		}
		if !strings.Contains(output, "pattern=test-pattern") {
			t.Errorf("Expected pattern in output, got: %s", output)
		}
		if !strings.Contains(output, "field=api_key") {
			t.Errorf("Expected field in output, got: %s", output)
		}
	})

	t.Run("Text format without timestamp", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "audit_notime.log")
		f, err := os.Create(tmpFile)
		if err != nil {
			t.Fatalf("Failed to create temp file: %v", err)
		}
		defer func() { _ = f.Close() }() // best-effort cleanup

		config := AuditConfig{
			Enabled:          true,
			Output:           f,
			BufferSize:       100,
			IncludeTimestamp: false,
			JSONFormat:       false,
			MinimumSeverity:  AuditSeverityInfo,
		}

		al, _ := NewAuditLogger(config)
		defer func() { _ = al.Close() }() // best-effort cleanup

		al.Log(AuditEvent{
			Type:     AuditEventPathTraversalAttempt,
			Message:  "path traversal test",
			Severity: AuditSeverityWarning,
		})

		time.Sleep(100 * time.Millisecond)

		// Read the file content
		content, err := os.ReadFile(tmpFile)
		if err != nil {
			t.Fatalf("Failed to read temp file: %v", err)
		}
		output := string(content)

		// Should have format: [TYPE] message (no timestamp prefix)
		if !strings.Contains(output, "[PATH_TRAVERSAL_ATTEMPT] path traversal test") {
			t.Errorf("Expected text format without timestamp, got: %s", output)
		}
	})
}

// TestAuditLoggerZeroBufferSizeClamped pins that an enabled AuditConfig with
// zero BufferSize is clamped to the documented default rather than building
// an UNBUFFERED channel — where the non-blocking send in Log only succeeds
// while the worker is parked in its receive, silently dropping the vast
// majority of security events (&AuditConfig{Enabled: true} hits this).
func TestAuditLoggerZeroBufferSizeClamped(t *testing.T) {
	al, err := NewAuditLogger(AuditConfig{Enabled: true, Output: nil})
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }()

	if got := al.Stats().BufferSize; got != defaultAuditBufferSize {
		t.Errorf("BufferSize = %d, want %d (zero must clamp to the default, not an unbuffered channel)", got, defaultAuditBufferSize)
	}
}

// TestAuditLoggerCloseLeavesNoStrandedEvents pins the Log/Close exclusion:
// after Close returns, no event may remain in the channel. Before the
// sendMu exclusion, a Log that raced past the unlocked closed check could
// deliver into the buffer after the drain loop saw an empty channel and
// exited — the event was counted by Stats as logged but never written, the
// worst failure mode for a security audit trail.
func TestAuditLoggerCloseLeavesNoStrandedEvents(t *testing.T) {
	al, err := NewAuditLogger(AuditConfig{Enabled: true, Output: nil})
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					al.Log(AuditEvent{
						Type:     AuditEventSecurityViolation,
						Severity: AuditSeverityWarning,
					})
				}
			}
		}()
	}

	time.Sleep(2 * time.Millisecond)
	_ = al.Close()
	close(stop)
	wg.Wait()

	if n := len(al.events); n != 0 {
		t.Errorf("%d events stranded in channel after Close (counted as logged but never written)", n)
	}
}

// ============================================================================
// VERIFY AUDIT EVENT
// ============================================================================

// TestVerifyAuditEvent pins sign→verify round-trip, bad-signature rejection
// and malformed-entry rejection.
func TestVerifyAuditEvent(t *testing.T) {
	// Create a signer with predictable settings for testing
	config := IntegrityConfig{
		SecretKey:        make([]byte, 32),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: false, // Disable for predictable signatures
		IncludeSequence:  false,
		SignaturePrefix:  "[SIG:",
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("Failed to create signer: %v", err)
	}

	event := `{"type":"TEST","message":"test message"}`

	// Sign the event; entry format: "message[SIG:...]" (no space between)
	signature := signer.Sign(event)
	signedEntry := event + signature

	if result := VerifyAuditEvent(signedEntry, signer); !result.Valid {
		t.Errorf("VerifyAuditEvent should return valid, got error: %v", result.Error)
	}

	// Invalid signature
	invalidEntry := event + "[SIG:invalid]"
	if result := VerifyAuditEvent(invalidEntry, signer); result.Valid {
		t.Error("VerifyAuditEvent should return invalid for bad signature")
	}

	// Malformed entry (no signature)
	malformedEntry := "no_signature_here"
	if result := VerifyAuditEvent(malformedEntry, signer); result.Valid {
		t.Error("VerifyAuditEvent should return invalid for entry without signature")
	}
}

// TestVerifyAuditEventWithNilSigner pins nil-signer safety.
func TestVerifyAuditEventWithNilSigner(t *testing.T) {
	if result := VerifyAuditEvent("test", nil); result.Valid {
		t.Error("VerifyAuditEvent with nil signer should return invalid")
	}
}

// TestVerifyAuditEventWithEmptyEntry pins empty-entry rejection.
func TestVerifyAuditEventWithEmptyEntry(t *testing.T) {
	config, err := DefaultIntegrityConfigSafe()
	if err != nil {
		t.Fatalf("DefaultIntegrityConfigSafe error = %v", err)
	}
	signer, _ := NewIntegritySigner(config)

	if result := VerifyAuditEvent("", signer); result.Valid {
		t.Error("VerifyAuditEvent with empty entry should return invalid")
	}
}

// ============================================================================
// AUDIT BOUNDARY
// ============================================================================

// TestAuditLoggerEmptyMessage pins empty-message audit events as valid.
func TestAuditLoggerEmptyMessage(t *testing.T) {
	cfg := DefaultAuditConfig()
	logger, err := NewAuditLogger(cfg)
	if err != nil {
		t.Fatalf("NewAuditLogger() error: %v", err)
	}

	// Should not panic with empty message
	logger.Log(AuditEvent{Type: AuditEventInputSanitized, Message: ""})

	stats := logger.Stats()
	if stats.TotalEvents != 1 {
		t.Errorf("Expected 1 event, got %d", stats.TotalEvents)
	}
}

// ============================================================================
// INTEGRITY SIGNER BOUNDARIES
// ============================================================================

// TestIntegrityConfigMarshalJSON pins SecretKey redaction in MarshalJSON.
func TestIntegrityConfigMarshalJSON(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:        []byte("sensitive-key-that-should-not-appear"),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: true,
		IncludeSequence:  true,
		SignaturePrefix:  "[SIG:",
	}

	data, err := json.Marshal(&config)
	if err != nil {
		t.Fatalf("MarshalJSON error = %v", err)
	}

	output := string(data)

	// SecretKey should NOT appear in JSON output
	if strings.Contains(output, "sensitive-key") {
		t.Error("MarshalJSON should not expose SecretKey")
	}

	// Should contain expected fields
	if !strings.Contains(output, "SHA256") {
		t.Error("Should contain hash algorithm")
	}
	if !strings.Contains(output, `"includeTimestamp":true`) {
		t.Error("Should contain includeTimestamp")
	}
}

// TestIntegritySignerBoundaryKeys pins the SecretKey length validation.
func TestIntegritySignerBoundaryKeys(t *testing.T) {
	tests := []struct {
		name    string
		key     []byte
		wantErr bool
	}{
		{"EmptyKey", []byte{}, true},
		{"ShortKey_16bytes", make([]byte, 16), true},
		{"ExactMinKey_32bytes", make([]byte, 32), false},
		{"AboveMinKey_33bytes", make([]byte, 33), false},
		{"LongKey_64bytes", make([]byte, 64), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := IntegrityConfig{
				SecretKey:     tt.key,
				HashAlgorithm: HashAlgorithmSHA256,
			}
			_, err := NewIntegritySigner(config)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewIntegritySigner(keyLen=%d) error = %v, wantErr %v", len(tt.key), err, tt.wantErr)
			}
		})
	}
}

// TestIntegritySignerSignEmptyMessage pins Sign on an empty message.
func TestIntegritySignerSignEmptyMessage(t *testing.T) {
	config, err := DefaultIntegrityConfigSafe()
	if err != nil {
		t.Fatalf("DefaultIntegrityConfigSafe error = %v", err)
	}
	signer, _ := NewIntegritySigner(config)

	if sig := signer.Sign(""); sig == "" {
		t.Error("Sign('') should produce a non-empty signature")
	}
}

// TestIntegritySignerResetSequenceNil pins nil-receiver safety.
func TestIntegritySignerResetSequenceNil(t *testing.T) {
	var signer *IntegritySigner
	signer.ResetSequence() // Should not panic
}

// TestIntegrityConfigCloneCompleteness pins Clone independence across all
// mutated fields.
func TestIntegrityConfigCloneCompleteness(t *testing.T) {
	original := IntegrityConfig{
		SecretKey:        []byte(strings.Repeat("x", 32)),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: true,
		IncludeSequence:  true,
		SignaturePrefix:  "[SIG:",
	}

	cloned := original.Clone()

	// Modify original
	original.HashAlgorithm = HashAlgorithm(99) // invalid but non-zero
	original.IncludeTimestamp = false
	original.SignaturePrefix = "[CUSTOM:"

	if cloned.HashAlgorithm == HashAlgorithm(99) {
		t.Error("Clone should be independent: HashAlgorithm")
	}
	if !cloned.IncludeTimestamp {
		t.Error("Clone should be independent: IncludeTimestamp")
	}
	if cloned.SignaturePrefix == "[CUSTOM:" {
		t.Error("Clone should be independent: SignaturePrefix")
	}
}

func TestIntegritySigner_Sign(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:        make([]byte, 32),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: true,
		IncludeSequence:  true,
		SignaturePrefix:  "[SIG:",
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	message := "Test log message"
	signature := signer.Sign(message)

	if signature == "" {
		t.Error("Sign() returned empty signature")
	}
	if !strings.HasPrefix(signature, "[SIG:") {
		t.Errorf("Sign() signature should start with prefix, got %s", signature)
	}
	if !strings.HasSuffix(signature, "]") {
		t.Errorf("Sign() signature should end with ], got %s", signature)
	}
}

func TestIntegritySigner_SignFields(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:        make([]byte, 32),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: true,
		IncludeSequence:  true,
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	fields := []Field{
		String("user", "test"),
		String("action", "login"),
	}

	signature := signer.SignFields("Test message", fields)

	if signature == "" {
		t.Error("SignFields() returned empty signature")
	}
}

func TestIntegritySigner_Verify(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:        make([]byte, 32),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: false, // Disable for predictable signatures
		IncludeSequence:  false,
		SignaturePrefix:  "[SIG:",
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	message := "Test log message"
	signature := signer.Sign(message)
	entry := message + signature

	result, err := signer.Verify(entry)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	if result == nil {
		t.Fatal("Verify() returned nil result")
	}
	if !result.Valid {
		t.Errorf("Verify() of a correctly signed entry should be Valid, got %+v", result)
	}
}

func TestIntegritySigner_VerifyNoSignature(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:        make([]byte, 32),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: false,
		IncludeSequence:  false,
		SignaturePrefix:  "[SIG:",
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	entry := "Test log message without signature"

	result, err := signer.Verify(entry)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}

	if result.Valid {
		t.Error("Verify() should return Valid=false for entry without signature")
	}
}

func TestIntegritySigner_GetSequence(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:       make([]byte, 32),
		HashAlgorithm:   HashAlgorithmSHA256,
		IncludeSequence: true,
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	if signer.GetSequence() != 0 {
		t.Errorf("Initial sequence should be 0, got %d", signer.GetSequence())
	}

	signer.Sign("message 1")
	if signer.GetSequence() != 1 {
		t.Errorf("Sequence should be 1 after one sign, got %d", signer.GetSequence())
	}

	signer.Sign("message 2")
	if signer.GetSequence() != 2 {
		t.Errorf("Sequence should be 2 after two signs, got %d", signer.GetSequence())
	}
}

func TestIntegritySigner_ResetSequence(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:       make([]byte, 32),
		HashAlgorithm:   HashAlgorithmSHA256,
		IncludeSequence: true,
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	signer.Sign("message 1")
	signer.Sign("message 2")
	if signer.GetSequence() != 2 {
		t.Fatalf("Sequence should be 2, got %d", signer.GetSequence())
	}

	signer.ResetSequence()
	if signer.GetSequence() != 0 {
		t.Errorf("Sequence should be 0 after reset, got %d", signer.GetSequence())
	}
}

func TestIntegritySigner_Stats(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:        make([]byte, 32),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: true,
		IncludeSequence:  true,
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	stats := signer.Stats()
	if stats.Algorithm != "SHA256" {
		t.Errorf("Algorithm should be SHA256, got %s", stats.Algorithm)
	}
	if !stats.IncludeTimestamp {
		t.Error("IncludeTimestamp should be true")
	}
	if !stats.IncludeSequence {
		t.Error("IncludeSequence should be true")
	}
}

func TestIntegritySigner_NilSafety(t *testing.T) {
	var signer *IntegritySigner

	// Should not panic
	signature := signer.Sign("test")
	if signature != "" {
		t.Error("Nil signer should return empty signature")
	}

	signature = signer.SignFields("test", nil)
	if signature != "" {
		t.Error("Nil signer should return empty signature")
	}

	result, err := signer.Verify("test")
	if err == nil {
		t.Error("Nil signer should return error")
	}
	if result != nil {
		t.Error("Nil signer should return nil result")
	}

	seq := signer.GetSequence()
	if seq != 0 {
		t.Errorf("Nil signer should return 0 sequence, got %d", seq)
	}

	stats := signer.Stats()
	if stats.Algorithm != "" || stats.Sequence != 0 {
		t.Error("Nil signer should return empty stats")
	}
}

func TestNewIntegritySigner_NilConfig(t *testing.T) {
	// Calling with generated default config
	cfg, err := DefaultIntegrityConfigSafe()
	if err != nil {
		t.Fatalf("DefaultIntegrityConfigSafe() error = %v", err)
	}
	signer, err := NewIntegritySigner(cfg)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	if signer == nil {
		t.Fatal("NewIntegritySigner should not return nil")
	}
}

// TestIntegritySignerBoundaryKeys (regression_test.go) asserts the same
// 16-byte rejection inside its empty/16/32/33/64-byte key table.

func TestIntegrityConfig_Clone(t *testing.T) {
	original := IntegrityConfig{
		SecretKey:        []byte("test-key-32-bytes-long-enough!!"),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: true,
		IncludeSequence:  false,
		SignaturePrefix:  "[CUSTOM:",
	}

	cloned := original.Clone()

	if string(cloned.SecretKey) != string(original.SecretKey) {
		t.Error("SecretKey should be copied")
	}

	// Modify original
	original.SecretKey[0] = 'X'
	if cloned.SecretKey[0] == 'X' {
		t.Error("Clone should not be affected by original modifications")
	}
}

func TestIntegrityConfig_CloneNil(t *testing.T) {
	var config *IntegrityConfig
	cloned := config.Clone()
	// Cloning nil pointer returns zero-value IntegrityConfig
	if cloned.HashAlgorithm != 0 || len(cloned.SecretKey) != 0 {
		t.Error("Cloning nil should return zero-value IntegrityConfig")
	}
}

func TestDefaultIntegrityConfig(t *testing.T) {
	config, err := DefaultIntegrityConfigSafe()
	if err != nil {
		t.Fatalf("DefaultIntegrityConfigSafe error = %v", err)
	}

	if len(config.SecretKey) != 32 {
		t.Errorf("Default SecretKey length should be 32, got %d", len(config.SecretKey))
	}

	if config.HashAlgorithm != HashAlgorithmSHA256 {
		t.Errorf("Default HashAlgorithm should be SHA256")
	}

	if config.SignaturePrefix != "[SIG:" {
		t.Errorf("Default SignaturePrefix should be [SIG:")
	}
}

func TestDefaultIntegrityConfigSafe_UniqueKeys(t *testing.T) {
	config1, err := DefaultIntegrityConfigSafe()
	if err != nil {
		t.Fatalf("DefaultIntegrityConfigSafe error: %v", err)
	}

	config2, err := DefaultIntegrityConfigSafe()
	if err != nil {
		t.Fatalf("DefaultIntegrityConfigSafe error: %v", err)
	}

	// Keys should be different (randomly generated)
	if string(config1.SecretKey) == string(config2.SecretKey) {
		t.Error("Two calls to DefaultIntegrityConfigSafe should generate different keys")
	}
}

func TestHashAlgorithm_String(t *testing.T) {
	assertEnumStringer(t, "HashAlgorithm", []stringerCase[HashAlgorithm]{
		{HashAlgorithmSHA256, "SHA256"},
		{HashAlgorithm(999), "Unknown"},
	}, HashAlgorithm.String)
}

func TestIntegritySigner_VerifyWithSpaceSeparator(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:        make([]byte, 32),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: true,
		IncludeSequence:  true,
		SignaturePrefix:  "[SIG:",
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	message := "audit event line"
	sig := signer.Sign(message)

	// AuditLogger.writeEvent composes entries as message + " " + signature.
	// Verify must accept this form and report the message WITHOUT the separator.
	entry := message + " " + sig
	result, err := signer.Verify(entry)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !result.Valid {
		t.Error("Verify() should accept an entry with a space-separated signature")
	}
	if result.Message != message {
		t.Errorf("Message = %q, want %q", result.Message, message)
	}

	// Tampering must still be detected in the separator form.
	tampered := message + "!" + " " + sig
	result, err = signer.Verify(tampered)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if result.Valid {
		t.Error("Verify() should reject a tampered message")
	}
}

func TestIntegritySigner_VerifyMessageEndingWithSpace(t *testing.T) {
	config := IntegrityConfig{
		SecretKey:        make([]byte, 32),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: false,
		IncludeSequence:  false,
		SignaturePrefix:  "[SIG:",
	}

	signer, err := NewIntegritySigner(config)
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	// A message that itself ends with a space, signed directly (no separator):
	// only the single-separator retry must be stripped, never the message's own
	// trailing bytes.
	message := "trailing space "
	sig := signer.Sign(message)

	result, err := signer.Verify(message + sig)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !result.Valid {
		t.Error("Verify() should accept a directly-concatenated entry whose message ends with a space")
	}
	if result.Message != message {
		t.Errorf("Message = %q, want %q", result.Message, message)
	}
}

// ============================================================================
// AUDIT SEVERITY JSON ROUND-TRIP / INTEGRITY VALIDATE BOUNDARIES
// ============================================================================

// TestAuditSeverityUnmarshalJSON pins the JSON round-trip: MarshalJSON's
// string form must decode back (VerifyAuditEvent depends on it), and
// non-string / unknown inputs must error.
func TestAuditSeverityUnmarshalJSON(t *testing.T) {
	t.Run("round-trips every severity", func(t *testing.T) {
		severities := []AuditSeverity{
			AuditSeverityInfo,
			AuditSeverityWarning,
			AuditSeverityError,
			AuditSeverityCritical,
		}
		for _, s := range severities {
			data, err := json.Marshal(s)
			if err != nil {
				t.Fatalf("Marshal(%v) error: %v", s, err)
			}
			var got AuditSeverity
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatalf("Unmarshal(%s) error: %v", data, err)
			}
			if got != s {
				t.Errorf("round-trip %v = %v", s, got)
			}
		}
	})

	t.Run("rejects non-string and unknown values", func(t *testing.T) {
		for _, data := range []string{`42`, `null`, `"UNKNOWN"`} {
			var got AuditSeverity
			if err := json.Unmarshal([]byte(data), &got); err == nil {
				t.Errorf("Unmarshal(%s) should error", data)
			}
		}
	})
}

// TestIntegrityConfigValidateBoundary pins IntegrityConfig.Validate: the
// key-length floor, the algorithm switch and the "]" prefix rejection.
func TestIntegrityConfigValidateBoundary(t *testing.T) {
	tests := []struct {
		name    string
		cfg     IntegrityConfig
		wantErr bool
	}{
		{"valid minimal", IntegrityConfig{SecretKey: make([]byte, 32), HashAlgorithm: HashAlgorithmSHA256}, false},
		{"short key", IntegrityConfig{SecretKey: make([]byte, 31), HashAlgorithm: HashAlgorithmSHA256}, true},
		{"nil key", IntegrityConfig{HashAlgorithm: HashAlgorithmSHA256}, true},
		{"unknown algorithm", IntegrityConfig{SecretKey: make([]byte, 32), HashAlgorithm: HashAlgorithm(99)}, true},
		{"] prefix can never verify", IntegrityConfig{SecretKey: make([]byte, 32), HashAlgorithm: HashAlgorithmSHA256, SignaturePrefix: "]"}, true},
		{"valid custom prefix", IntegrityConfig{SecretKey: make([]byte, 32), HashAlgorithm: HashAlgorithmSHA256, SignaturePrefix: "[SIG:"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Validate(); (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
