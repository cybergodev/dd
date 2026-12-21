package dd

import (
	"encoding/base64"
	"encoding/json"
	"math"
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
	// Output defaults to stderr, not nil: audit events must reach a destination
	// without extra configuration.
	if config.Output != os.Stderr {
		t.Errorf("Default Output = %v, want os.Stderr", config.Output)
	}
	if config.MinimumSeverity != AuditSeverityInfo {
		t.Errorf("Default MinimumSeverity = %v, want %v (INFO)", config.MinimumSeverity, AuditSeverityInfo)
	}
	if config.IntegritySigner != nil {
		t.Error("Default IntegritySigner should be nil (signing is opt-in)")
	}
}

// TestAuditLogger_Log pins accepted-event accounting through the async
// pipeline, including the empty-message boundary — no production branch
// treats empty messages specially, so one must still count exactly once.
func TestAuditLogger_Log(t *testing.T) {
	tests := []struct {
		name  string
		event AuditEvent
	}{
		{"populated event", AuditEvent{
			Type:     AuditEventSensitiveDataRedacted,
			Message:  "Test redaction",
			Pattern:  `\b\d{16}\b`,
			Severity: AuditSeverityInfo,
		}},
		{"empty message", AuditEvent{
			Type: AuditEventInputSanitized,
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Nil output: events are accepted and counted but produce no output.
			config := AuditConfig{
				Enabled:          true,
				Output:           nil,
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

			al.Log(tt.event)

			// Wait for async processing
			time.Sleep(50 * time.Millisecond)

			stats := al.Stats()
			if stats.TotalEvents != 1 {
				t.Errorf("TotalEvents = %d, want 1", stats.TotalEvents)
			}
			if got := stats.ByType[tt.event.Type]; got != 1 {
				t.Errorf("ByType[%v] = %d, want 1", tt.event.Type, got)
			}
		})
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

// TestAuditLogger_HelperMethods pins each Log* helper's Type/Severity routing
// by decoding the JSON lines it produces — Stats().ByType alone cannot see
// severity, so the events are written to a file and unmarshaled back.
func TestAuditLogger_HelperMethods(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "audit_helpers.log")
	f, err := os.Create(tmpFile)
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer func() { _ = f.Close() }() // best-effort cleanup

	config := AuditConfig{
		Enabled:         true,
		Output:          f,
		BufferSize:      100,
		JSONFormat:      true,
		MinimumSeverity: AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}
	defer func() { _ = al.Close() }() // best-effort cleanup

	// Test all helper methods
	al.LogSensitiveDataRedaction("pattern", "field", "redaction message")
	al.LogRateLimitExceeded("rate limit message", map[string]any{"count": 100})
	al.LogSecurityViolation("injection", "violation message", map[string]any{"key": "value"})
	al.LogReDoSAttempt("evil-pattern", "redos message")
	al.LogIntegrityViolation("integrity message", map[string]any{"hash": "abc123"})
	al.LogPathTraversalAttempt("/etc/passwd", "traversal message")

	// Close drains the async pipeline, guaranteeing every accepted event is written.
	if err := al.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	content, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("Failed to read temp file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 6 {
		t.Fatalf("Got %d output lines, want 6 (output: %s)", len(lines), content)
	}

	// FIFO through a single-channel/single-worker pipeline keeps call order.
	tests := []struct {
		name         string
		wantType     AuditEventType
		wantSeverity AuditSeverity
		wantMessage  string
	}{
		{"LogSensitiveDataRedaction", AuditEventSensitiveDataRedacted, AuditSeverityInfo, "redaction message"},
		{"LogRateLimitExceeded", AuditEventRateLimitExceeded, AuditSeverityWarning, "rate limit message"},
		// LogSecurityViolation formats the message as "<violationType>: <message>".
		{"LogSecurityViolation", AuditEventSecurityViolation, AuditSeverityError, "injection: violation message"},
		{"LogReDoSAttempt", AuditEventReDoSAttempt, AuditSeverityCritical, "redos message"},
		{"LogIntegrityViolation", AuditEventIntegrityViolation, AuditSeverityCritical, "integrity message"},
		{"LogPathTraversalAttempt", AuditEventPathTraversalAttempt, AuditSeverityCritical, "traversal message"},
	}

	for i, tt := range tests {
		var got AuditEvent
		if err := json.Unmarshal([]byte(lines[i]), &got); err != nil {
			t.Fatalf("Line %d (%s) is not a decodable audit event: %v (line: %s)", i, tt.name, err, lines[i])
		}
		if got.Type != tt.wantType {
			t.Errorf("%s: Type = %v, want %v", tt.name, got.Type, tt.wantType)
		}
		if got.Severity != tt.wantSeverity {
			t.Errorf("%s: Severity = %v, want %v", tt.name, got.Severity, tt.wantSeverity)
		}
		if got.Message != tt.wantMessage {
			t.Errorf("%s: Message = %q, want %q", tt.name, got.Message, tt.wantMessage)
		}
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

// unique nil-receiver calls consolidated into TestSEC003NilReceiverComponentSafety (panic_safety_test.go)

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

// TestAuditLoggerStatsCountsWriteFailures pins the AD-002 M3 fix: a write
// failure against the Output must surface in Stats().WriteFailures while the
// event is still counted in TotalEvents, instead of failing silently.
func TestAuditLoggerStatsCountsWriteFailures(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "audit")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	cfg := DefaultAuditConfig()
	cfg.Enabled = true
	cfg.BufferSize = 16
	cfg.Output = f
	al, err := NewAuditLogger(cfg)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	_ = f.Close() // force every output write to fail from here on

	al.Log(AuditEvent{
		Type:      AuditEventSensitiveDataRedacted,
		Timestamp: time.Now(),
		Message:   "event whose write must fail",
		Severity:  AuditSeverityInfo,
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if al.Stats().WriteFailures >= 1 {
			if al.Stats().TotalEvents < 1 {
				t.Fatalf("WriteFailures counted but TotalEvents missing")
			}
			_ = al.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = al.Close()
	t.Fatalf("Stats().WriteFailures stayed 0 despite a closed Output")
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

// TestAuditConfigCloneIntegritySignerSharedReference pins the AuditConfig.Clone
// contract for IntegritySigner: the signer is copied as a SHARED reference, not
// cloned, because it maintains internal sequence state.
func TestAuditConfigCloneIntegritySignerSharedReference(t *testing.T) {
	signer := newAuditTestSigner(t, false, true)

	cfg := DefaultAuditConfig()
	cfg.IntegritySigner = signer

	cloned := cfg.Clone()
	if cloned.IntegritySigner != cfg.IntegritySigner {
		t.Error("Clone must share the IntegritySigner reference, not copy it")
	}

	// Behavioral proof of the shared reference: signing through the clone
	// advances the sequence visible through the original.
	cloned.IntegritySigner.Sign("via clone")
	if got := cfg.IntegritySigner.GetSequence(); got != 1 {
		t.Errorf("Original signer sequence = %d, want 1 (clone must share the signer's state)", got)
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

// TestAuditLogger_WriteEventWithOutput drives writeEvent through the public API
// as a format/feature table: each row pins the substrings its output must contain.
func TestAuditLogger_WriteEventWithOutput(t *testing.T) {
	tests := []struct {
		name             string
		jsonFormat       bool
		includeTimestamp bool
		event            AuditEvent
		wantSubstrings   []string
	}{
		{
			name:             "JSON format with output",
			jsonFormat:       true,
			includeTimestamp: true,
			event: AuditEvent{
				Type:     AuditEventSecurityViolation,
				Message:  "test security event",
				Pattern:  `\b\d{16}\b`,
				Field:    "password",
				Severity: AuditSeverityError,
			},
			// JSON output uses numeric type values
			wantSubstrings: []string{`"type":3`, `"message":"test security event"`, `"pattern"`, `"field":"password"`},
		},
		{
			name:             "Text format with output",
			jsonFormat:       false,
			includeTimestamp: true,
			event: AuditEvent{
				Type:     AuditEventRateLimitExceeded,
				Message:  "rate limit test",
				Pattern:  "test-pattern",
				Field:    "api_key",
				Severity: AuditSeverityWarning,
			},
			wantSubstrings: []string{"RATE_LIMIT_EXCEEDED", "rate limit test", "pattern=test-pattern", "field=api_key"},
		},
		{
			name:             "Text format without timestamp",
			jsonFormat:       false,
			includeTimestamp: false,
			event: AuditEvent{
				Type:     AuditEventPathTraversalAttempt,
				Message:  "path traversal test",
				Severity: AuditSeverityWarning,
			},
			// Format: [TYPE] message, no timestamp prefix
			wantSubstrings: []string{"[PATH_TRAVERSAL_ATTEMPT] path traversal test"},
		},
		{
			// AD-002 M4: TEXT lines must carry severity and metadata, not just
			// the [TYPE] message prefix.
			name:             "Text format severity and metadata",
			jsonFormat:       false,
			includeTimestamp: false,
			event: AuditEvent{
				Type:     AuditEventPathTraversalAttempt,
				Message:  "traversal blocked",
				Severity: AuditSeverityCritical,
				Metadata: map[string]any{"path": "/etc/shadow"},
			},
			wantSubstrings: []string{"[PATH_TRAVERSAL_ATTEMPT] traversal blocked", "severity=CRITICAL", "path=/etc/shadow"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpFile := filepath.Join(t.TempDir(), "audit_output.log")
			f, err := os.Create(tmpFile)
			if err != nil {
				t.Fatalf("Failed to create temp file: %v", err)
			}
			defer func() { _ = f.Close() }() // best-effort cleanup

			config := AuditConfig{
				Enabled:          true,
				Output:           f,
				BufferSize:       100,
				IncludeTimestamp: tt.includeTimestamp,
				JSONFormat:       tt.jsonFormat,
				MinimumSeverity:  AuditSeverityInfo,
			}

			al, err := NewAuditLogger(config)
			if err != nil {
				t.Fatalf("NewAuditLogger() error = %v", err)
			}

			al.Log(tt.event)

			// Close drains the async pipeline, so the file is complete without a sleep.
			if err := al.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}

			content, err := os.ReadFile(tmpFile)
			if err != nil {
				t.Fatalf("Failed to read temp file: %v", err)
			}
			output := string(content)
			for _, want := range tt.wantSubstrings {
				if !strings.Contains(output, want) {
					t.Errorf("Output missing %q, got: %s", want, output)
				}
			}
		})
	}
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

// TestVerifyAuditEventTable merges VerifyAuditEvent coverage — sign→verify
// round-trip (JSON-decodable and opaque payloads), bad-signature, missing
// signature, nil-signer and empty-entry rejection — and pins the parsed
// Event/RawEvent fields on the valid path.
func TestVerifyAuditEventTable(t *testing.T) {
	sharedSigner := newAuditTestSigner(t, false, false)

	jsonPayload := `{"type":3,"message":"test message","severity":"ERROR"}`
	// "TEST" is not a decodable AuditEventType, so the JSON parse inside
	// VerifyAuditEvent must fail while the signature still verifies.
	nonJSONPayload := `{"type":"TEST","message":"test message"}`

	tests := []struct {
		name      string
		signer    func() *IntegritySigner // nil func = sharedSigner
		entry     string
		wantValid bool
		check     func(t *testing.T, result *AuditVerificationResult)
	}{
		{
			name:      "valid signed JSON event",
			entry:     jsonPayload + sharedSigner.Sign(jsonPayload),
			wantValid: true,
			check: func(t *testing.T, result *AuditVerificationResult) {
				t.Helper()
				if result.Event == nil {
					t.Fatalf("Event = nil, want decoded AuditEvent (RawEvent = %q)", result.RawEvent)
				}
				if result.Event.Type != AuditEventSecurityViolation {
					t.Errorf("Event.Type = %v, want %v", result.Event.Type, AuditEventSecurityViolation)
				}
				if result.Event.Message != "test message" {
					t.Errorf("Event.Message = %q, want %q", result.Event.Message, "test message")
				}
				if result.Event.Severity != AuditSeverityError {
					t.Errorf("Event.Severity = %v, want %v", result.Event.Severity, AuditSeverityError)
				}
				if result.RawEvent != jsonPayload {
					t.Errorf("RawEvent = %q, want %q (payload without signature)", result.RawEvent, jsonPayload)
				}
			},
		},
		{
			name:      "valid signed non-JSON entry",
			entry:     nonJSONPayload + sharedSigner.Sign(nonJSONPayload),
			wantValid: true,
			check: func(t *testing.T, result *AuditVerificationResult) {
				t.Helper()
				if result.Event != nil {
					t.Errorf("Event = %+v, want nil (non-decodable payload must not parse)", result.Event)
				}
			},
		},
		{
			name:      "invalid signature",
			entry:     jsonPayload + "[SIG:invalid]",
			wantValid: false,
			check: func(t *testing.T, result *AuditVerificationResult) {
				t.Helper()
				if result.Error == nil {
					t.Error("Error = nil, want a signature-mismatch error")
				}
			},
		},
		{
			name:      "entry without signature",
			entry:     "no_signature_here",
			wantValid: false,
		},
		{
			name:      "nil signer",
			signer:    func() *IntegritySigner { return nil },
			entry:     "test",
			wantValid: false,
		},
		{
			name:      "empty entry",
			entry:     "",
			wantValid: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := sharedSigner
			if tt.signer != nil {
				signer = tt.signer()
			}

			result := VerifyAuditEvent(tt.entry, signer)
			if result.Valid != tt.wantValid {
				t.Errorf("VerifyAuditEvent Valid = %v, want %v (result: %+v)", result.Valid, tt.wantValid, result)
			}
			if tt.check != nil {
				tt.check(t, result)
			}
		})
	}
}

// ============================================================================
// AUDIT BOUNDARY
// ============================================================================

// panicMeta is a hostile metadata value for the TEXT output branch: the TEXT
// path fmt.Sprint's metadata values, so a value of this type exercises the
// pipeline under a panicking Stringer.
type panicMeta struct{}

func (panicMeta) String() string { panic("audit metadata String panic") }

// TestWriteEventSafePanicRecovery pins how the audit pipeline behaves under a
// metadata value whose String() panics: fmt.Sprint ABSORBS the panic into the
// %!v(PANIC=...) render verb, so the event is fully written (pinned actual
// behavior — NOT the writeEventSafe recover branch, which fmt's absorption
// makes unreachable from this trigger), no panic escapes the processing
// goroutine, and the next event still writes.
func TestWriteEventSafePanicRecovery(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "audit_panic.log")
	f, err := os.Create(tmpFile)
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer func() { _ = f.Close() }() // best-effort cleanup

	config := AuditConfig{
		Enabled:         true,
		Output:          f,
		BufferSize:      100,
		JSONFormat:      false, // TEXT branch evaluates fmt.Sprint(event.Metadata[k])
		MinimumSeverity: AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}

	al.Log(AuditEvent{
		Type:     AuditEventSecurityViolation,
		Message:  "panicking event",
		Metadata: map[string]any{"boom": panicMeta{}},
		Severity: AuditSeverityError,
	})
	al.Log(AuditEvent{
		Type:     AuditEventSecurityViolation,
		Message:  "healthy event",
		Severity: AuditSeverityError,
	})

	// If the panic escaped the processing goroutine, the test binary would
	// crash before reaching these assertions.
	if err := al.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	stats := al.Stats()
	if stats.TotalEvents != 2 {
		t.Errorf("TotalEvents = %d, want 2 (both events are counted)", stats.TotalEvents)
	}
	if stats.WriteFailures != 0 {
		t.Errorf("WriteFailures = %d, want 0 (fmt's panic absorption means the write succeeds)", stats.WriteFailures)
	}

	content, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("Failed to read temp file: %v", err)
	}
	output := string(content)
	// fmt.Sprint renders the panicking Stringer inline instead of propagating.
	if !strings.Contains(output, "boom=%!v(PANIC=String method: audit metadata String panic)") {
		t.Errorf("Panicking Stringer must be absorbed as a %%!v(PANIC=...) verb, got: %s", output)
	}
	if !strings.Contains(output, "healthy event") {
		t.Errorf("Processing must continue after a panicking Stringer; healthy event missing, got: %s", output)
	}
}

// TestWriteEventSafeJSONEncodeError pins the JSON encode-failure branch: a
// metadata NaN is rejected by encoding/json, so the event must be counted as
// a write failure (and in TotalEvents) while nothing reaches the output file.
func TestWriteEventSafeJSONEncodeError(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "audit_nan.log")
	f, err := os.Create(tmpFile)
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer func() { _ = f.Close() }() // best-effort cleanup

	config := AuditConfig{
		Enabled:         true,
		Output:          f,
		BufferSize:      100,
		JSONFormat:      true,
		MinimumSeverity: AuditSeverityInfo,
	}

	al, err := NewAuditLogger(config)
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}

	al.Log(AuditEvent{
		Type:     AuditEventSecurityViolation,
		Message:  "nan metadata event",
		Metadata: map[string]any{"ratio": math.NaN()},
		Severity: AuditSeverityError,
	})

	if err := al.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	stats := al.Stats()
	if stats.TotalEvents != 1 {
		t.Errorf("TotalEvents = %d, want 1 (the event is counted even though its write failed)", stats.TotalEvents)
	}
	if stats.WriteFailures != 1 {
		t.Errorf("WriteFailures = %d, want 1 (encode failure must count as a write failure)", stats.WriteFailures)
	}

	content, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("Failed to read temp file: %v", err)
	}
	if got := strings.TrimSpace(string(content)); got != "" {
		t.Errorf("Failed event must not reach the output, got: %s", got)
	}
}

// TestWriteEventSafeRecoverCountsFailure pins the F-J loss-accounting fix: a
// panic that escapes writeEvent is swallowed by the recover, but the event was
// already counted in TotalEvents when accepted, so the recover path must
// increment writeFailures instead of recording the event as silently lost.
// The branch is driven white-box (writeEventSafe called directly): a nil
// config makes writeEvent panic on its first field access.
func TestWriteEventSafeRecoverCountsFailure(t *testing.T) {
	al := &AuditLogger{} // config nil: writeEvent dereferences it and panics

	al.writeEventSafe(AuditEvent{
		Type:     AuditEventSecurityViolation,
		Message:  "event whose processing panics",
		Severity: AuditSeverityError,
	})

	if got := al.writeFailures.Load(); got != 1 {
		t.Errorf("writeFailures after a recovered event panic = %d, want 1", got)
	}
}

// TestAuditLoggerCloseRetainsByType pins the F-J Close contract: byType
// entries survive Close (bounded by the event-type enum), so post-close
// Stats() stays coherent with the persisted TotalEvents instead of losing its
// breakdown.
func TestAuditLoggerCloseRetainsByType(t *testing.T) {
	al, err := NewAuditLogger(AuditConfig{
		Enabled:         true,
		BufferSize:      100,
		MinimumSeverity: AuditSeverityInfo,
	})
	if err != nil {
		t.Fatalf("NewAuditLogger() error = %v", err)
	}

	al.Log(AuditEvent{Type: AuditEventSecurityViolation, Severity: AuditSeverityError})
	al.Log(AuditEvent{Type: AuditEventRateLimitExceeded, Severity: AuditSeverityWarning})

	if err := al.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	stats := al.Stats()
	if stats.TotalEvents != 2 {
		t.Errorf("TotalEvents after Close = %d, want 2", stats.TotalEvents)
	}
	if got := stats.ByType[AuditEventSecurityViolation]; got != 1 {
		t.Errorf("ByType[SecurityViolation] after Close = %d, want 1 (retained, not cleared)", got)
	}
	if got := stats.ByType[AuditEventRateLimitExceeded]; got != 1 {
		t.Errorf("ByType[RateLimitExceeded] after Close = %d, want 1 (retained, not cleared)", got)
	}
}

// TestSignedAuditOutputEndToEnd is the first end-to-end coverage of the
// IntegritySigner branch in writeEvent: with a signer configured, every JSON
// and TEXT output line must carry a verifiable signature, round-trip the
// logged event, and a tampered line must fail verification.
func TestSignedAuditOutputEndToEnd(t *testing.T) {
	signer := newAuditTestSigner(t, true, true)

	events := []AuditEvent{
		{Type: AuditEventSecurityViolation, Message: "signed security event", Severity: AuditSeverityError},
		{Type: AuditEventSensitiveDataRedacted, Message: "signed redaction event", Pattern: `\b\d{16}\b`, Field: "password", Severity: AuditSeverityInfo},
		{Type: AuditEventReDoSAttempt, Message: "tamper-target-unique", Severity: AuditSeverityCritical},
	}

	// writeSigned logs the fixed event set with the shared signer and returns
	// the flushed output lines; Close makes the file complete without a sleep.
	writeSigned := func(t *testing.T, jsonFormat bool) []string {
		t.Helper()
		tmpFile := filepath.Join(t.TempDir(), "audit_signed.log")
		f, err := os.Create(tmpFile)
		if err != nil {
			t.Fatalf("Failed to create temp file: %v", err)
		}
		defer func() { _ = f.Close() }() // best-effort cleanup

		config := AuditConfig{
			Enabled:          true,
			Output:           f,
			BufferSize:       100,
			IncludeTimestamp: false, // keeps the TEXT layout deterministic
			JSONFormat:       jsonFormat,
			MinimumSeverity:  AuditSeverityInfo,
			IntegritySigner:  signer,
		}

		al, err := NewAuditLogger(config)
		if err != nil {
			t.Fatalf("NewAuditLogger() error = %v", err)
		}

		for _, ev := range events {
			al.Log(ev)
		}
		if err := al.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}

		content, err := os.ReadFile(tmpFile)
		if err != nil {
			t.Fatalf("Failed to read temp file: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(content)), "\n")
		if len(lines) != len(events) {
			t.Fatalf("Got %d output lines, want %d (output: %s)", len(lines), len(events), content)
		}
		return lines
	}

	t.Run("JSON lines verify and round-trip", func(t *testing.T) {
		for i, line := range writeSigned(t, true) {
			result := VerifyAuditEvent(line, signer)
			if !result.Valid {
				t.Fatalf("Line %d failed verification: %v (line: %s)", i, result.Error, line)
			}
			if !strings.Contains(line, "[SIG:") {
				t.Errorf("Line %d missing signature block: %s", i, line)
			}
			if result.Event == nil {
				t.Fatalf("Line %d Event = nil, want decoded AuditEvent (line: %s)", i, line)
			}
			if result.Event.Type != events[i].Type || result.Event.Message != events[i].Message {
				t.Errorf("Line %d round-trip = (type %v, message %q), want (type %v, message %q)",
					i, result.Event.Type, result.Event.Message, events[i].Type, events[i].Message)
			}
		}
	})

	t.Run("tampered JSON line fails verification", func(t *testing.T) {
		lines := writeSigned(t, true)
		if !strings.Contains(lines[2], "tamper-target-unique") {
			t.Fatalf("Tamper target not found in line: %s", lines[2])
		}
		tampered := strings.Replace(lines[2], "tamper-target-unique", "tamper-target-tampered", 1)
		if result := VerifyAuditEvent(tampered, signer); result.Valid {
			t.Error("VerifyAuditEvent accepted a tampered line")
		}
	})

	t.Run("TEXT line verifies", func(t *testing.T) {
		// TEXT layout with timestamps disabled:
		// "[TYPE] message severity=..." + " " + signature.
		lines := writeSigned(t, false)
		result := VerifyAuditEvent(lines[0], signer)
		if !result.Valid {
			t.Fatalf("VerifyAuditEvent(TEXT line) failed: %v (line: %s)", result.Error, lines[0])
		}
		wantRaw := "[SECURITY_VIOLATION] signed security event severity=ERROR"
		if result.RawEvent != wantRaw {
			t.Errorf("RawEvent = %q, want %q", result.RawEvent, wantRaw)
		}
	})
}

// TestAuditConfigValidateNegativeBufferSize pins AuditConfig.Validate: a
// negative BufferSize must be rejected by NewAuditLogger, while the smallest
// valid buffer (1) constructs successfully and is kept verbatim.
func TestAuditConfigValidateNegativeBufferSize(t *testing.T) {
	cfg := DefaultAuditConfig()
	cfg.BufferSize = -1

	al, err := NewAuditLogger(cfg)
	if err == nil {
		if al != nil {
			_ = al.Close() // best-effort cleanup on unexpected success
		}
		t.Fatal("NewAuditLogger(negative BufferSize) error = nil, want rejection")
	}
	if al != nil {
		t.Errorf("NewAuditLogger(negative BufferSize) logger = %v, want nil", al)
	}
	if !strings.Contains(err.Error(), "non-negative") {
		t.Errorf("Error %q should mention non-negative", err.Error())
	}

	okCfg := DefaultAuditConfig()
	okCfg.BufferSize = 1
	al, err = NewAuditLogger(okCfg)
	if err != nil {
		t.Fatalf("NewAuditLogger(BufferSize=1) error = %v", err)
	}
	if got := al.Stats().BufferSize; got != 1 {
		t.Errorf("BufferSize = %d, want 1 (smallest valid buffer must not be clamped)", got)
	}
	_ = al.Close() // best-effort cleanup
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

// newAuditTestSigner builds an IntegritySigner with a fixed 32-byte key and
// the "[SIG:" prefix for the tests in this file.
func newAuditTestSigner(t *testing.T, includeTimestamp, includeSequence bool) *IntegritySigner {
	t.Helper()
	signer, err := NewIntegritySigner(IntegrityConfig{
		SecretKey:        make([]byte, 32),
		HashAlgorithm:    HashAlgorithmSHA256,
		IncludeTimestamp: includeTimestamp,
		IncludeSequence:  includeSequence,
		SignaturePrefix:  "[SIG:",
	})
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}
	return signer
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

	// SecretKey is the only field Clone deep-copies (integrity.go Clone): the
	// copied value must arrive intact and stay independent of the original's bytes.
	if string(cloned.SecretKey) != strings.Repeat("x", 32) {
		t.Errorf("cloned SecretKey = %q, want the copied 32-byte key", cloned.SecretKey)
	}

	// Modify original
	original.HashAlgorithm = HashAlgorithm(99) // invalid but non-zero
	original.IncludeTimestamp = false
	original.SignaturePrefix = "[CUSTOM:"
	original.SecretKey[0] = 'X'

	if cloned.HashAlgorithm == HashAlgorithm(99) {
		t.Error("Clone should be independent: HashAlgorithm")
	}
	if !cloned.IncludeTimestamp {
		t.Error("Clone should be independent: IncludeTimestamp")
	}
	if cloned.SignaturePrefix == "[CUSTOM:" {
		t.Error("Clone should be independent: SignaturePrefix")
	}
	if cloned.SecretKey[0] == 'X' {
		t.Error("Clone should be independent: SecretKey (deep copy)")
	}
}

// TestIntegritySignerSignTable merges the Sign/SignFields/empty-message
// coverage: every row must produce a non-empty, "[SIG:"-prefixed,
// bracket-terminated signature.
func TestIntegritySignerSignTable(t *testing.T) {
	tests := []struct {
		name      string
		message   string
		viaFields bool
		fields    []Field
	}{
		{"message with timestamp and sequence", "Test log message", false, nil},
		{"sign fields folds key=value pairs", "Test message", true, []Field{
			String("user", "test"),
			String("action", "login"),
		}},
		{"empty message", "", false, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := newAuditTestSigner(t, true, true)

			var signature string
			if tt.viaFields {
				signature = signer.SignFields(tt.message, tt.fields)
			} else {
				signature = signer.Sign(tt.message)
			}

			if signature == "" {
				t.Error("signature returned empty")
			}
			if !strings.HasPrefix(signature, "[SIG:") {
				t.Errorf("signature should start with prefix, got %s", signature)
			}
			if !strings.HasSuffix(signature, "]") {
				t.Errorf("signature should end with ], got %s", signature)
			}
		})
	}
}

// TestIntegritySignerVerifyTable merges the Verify coverage: direct-concat and
// space-separated round-trips, no-signature and tamper rejection, and message
// extraction (including a message that itself ends with a space).
func TestIntegritySignerVerifyTable(t *testing.T) {
	tests := []struct {
		name             string
		includeTimestamp bool
		includeSequence  bool
		message          string
		buildEntry       func(signer *IntegritySigner, message string) string
		wantValid        bool
		wantMessage      string // extracted message expected on the result
	}{
		{
			name:       "direct concat round-trip",
			message:    "Test log message",
			buildEntry: func(s *IntegritySigner, msg string) string { return msg + s.Sign(msg) },
			wantValid:  true,
			// Verify reports the message WITHOUT the signature block.
			wantMessage: "Test log message",
		},
		{
			name:       "entry without signature",
			message:    "Test log message without signature",
			buildEntry: func(_ *IntegritySigner, msg string) string { return msg },
			wantValid:  false,
			// No-signature entries come back with the whole entry as Message.
			wantMessage: "Test log message without signature",
		},
		{
			name:             "space separator round-trip",
			includeTimestamp: true,
			includeSequence:  true,
			message:          "audit event line",
			buildEntry:       func(s *IntegritySigner, msg string) string { return msg + " " + s.Sign(msg) },
			wantValid:        true,
			// writeEvent composes "message + \" \" + signature"; Verify must
			// strip the separator and report the bare message.
			wantMessage: "audit event line",
		},
		{
			name:             "tampered with space separator",
			includeTimestamp: true,
			includeSequence:  true,
			message:          "audit event line",
			buildEntry:       func(s *IntegritySigner, msg string) string { return msg + "!" + " " + s.Sign(msg) },
			wantValid:        false,
		},
		{
			name:       "message ends with space, direct concat",
			message:    "trailing space ",
			buildEntry: func(s *IntegritySigner, msg string) string { return msg + s.Sign(msg) },
			wantValid:  true,
			// Only the single-separator retry may be stripped, never the
			// message's own trailing bytes.
			wantMessage: "trailing space ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := newAuditTestSigner(t, tt.includeTimestamp, tt.includeSequence)
			entry := tt.buildEntry(signer, tt.message)

			result, err := signer.Verify(entry)
			if err != nil {
				t.Fatalf("Verify() error = %v", err)
			}
			if result == nil {
				t.Fatal("Verify() returned nil result")
			}
			if result.Valid != tt.wantValid {
				t.Errorf("Verify() Valid = %v, want %v (result: %+v)", result.Valid, tt.wantValid, result)
			}
			if tt.wantMessage != "" && result.Message != tt.wantMessage {
				t.Errorf("Verify() Message = %q, want %q", result.Message, tt.wantMessage)
			}
		})
	}
}

// TestIntegritySignerSequenceLifecycle pins the monotonic sequence counter:
// it starts at 0, advances once per Sign, and ResetSequence returns it to 0
// (test/init use only — no signing may be in flight).
func TestIntegritySignerSequenceLifecycle(t *testing.T) {
	signer := newAuditTestSigner(t, false, true)

	if got := signer.GetSequence(); got != 0 {
		t.Errorf("Initial sequence should be 0, got %d", got)
	}

	signer.Sign("message 1")
	if got := signer.GetSequence(); got != 1 {
		t.Errorf("Sequence should be 1 after one sign, got %d", got)
	}

	signer.Sign("message 2")
	if got := signer.GetSequence(); got != 2 {
		t.Errorf("Sequence should be 2 after two signs, got %d", got)
	}

	signer.ResetSequence()
	if got := signer.GetSequence(); got != 0 {
		t.Errorf("Sequence should be 0 after reset, got %d", got)
	}
}

// TestIntegrityVerifyRejectsTrailingContent pins the F-B trust boundary:
// content after the signature's closing bracket is attacker-controlled and
// never authenticated — only a bare end of line may follow it. The rule
// covers the legacy (metadata-less) format too, since the tail check runs
// before the format dispatch.
func TestIntegrityVerifyRejectsTrailingContent(t *testing.T) {
	signer := newAuditTestSigner(t, true, true)
	msg := "audit tail boundary"

	tests := []struct {
		name      string
		entry     string
		wantValid bool
	}{
		{"no tail verifies", msg + signer.Sign(msg), true},
		{"newline tail verifies (Fprintln output)", msg + " " + signer.Sign(msg) + "\n", true},
		{"CRLF tail verifies", msg + " " + signer.Sign(msg) + "\r\n", true},
		{"arbitrary text tail rejects", msg + " " + signer.Sign(msg) + " appended by attacker", false},
		{"appended second signature rejects", msg + " " + signer.Sign(msg) + signer.Sign(msg), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := signer.Verify(tt.entry)
			if err != nil {
				t.Fatalf("Verify() error = %v", err)
			}
			if res.Valid != tt.wantValid {
				t.Errorf("Verify() Valid = %v, want %v (Message = %q)", res.Valid, tt.wantValid, res.Message)
			}
			if tt.wantValid && res.Message != msg {
				t.Errorf("Verify() Message = %q, want %q", res.Message, msg)
			}
		})
	}

	// Legacy format (base64 signature without metadata): clean line verifies,
	// trailing content rejects through the same pre-dispatch rule.
	legacy := "[SIG:" + base64.RawURLEncoding.EncodeToString(signer.expectedSignature(msg, "", "")) + "]"
	if res, err := signer.Verify(msg + " " + legacy); err != nil || !res.Valid {
		t.Errorf("clean legacy entry: Valid=%v err=%v, want valid", res.Valid, err)
	}
	if res, err := signer.Verify(msg + " " + legacy + " trailing"); err != nil || res.Valid {
		t.Errorf("legacy entry with trailing content: Valid=%v err=%v, want invalid", res.Valid, err)
	}
}

// TestIntegrityVerifyFlagIndependentPayload pins the F-C fix: the signed
// payload is rebuilt from the timestamp/sequence strings embedded IN the
// signature, so a signer/verifier IncludeTimestamp/IncludeSequence mismatch
// (shared key) no longer rejects, and the fields still decode into
// LogIntegrity whenever the signature carries them.
func TestIntegrityVerifyFlagIndependentPayload(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	build := func(t *testing.T, includeTs, includeSeq bool) *IntegritySigner {
		t.Helper()
		signer, err := NewIntegritySigner(IntegrityConfig{
			SecretKey:        append([]byte(nil), key...), // fresh copy per signer
			HashAlgorithm:    HashAlgorithmSHA256,
			IncludeTimestamp: includeTs,
			IncludeSequence:  includeSeq,
			SignaturePrefix:  "[SIG:",
		})
		if err != nil {
			t.Fatalf("NewIntegritySigner() error = %v", err)
		}
		return signer
	}

	tests := []struct {
		name                string
		signTs, signSeq     bool
		verifyTs, verifySeq bool
	}{
		{"signer sequence only, verifier flags off", false, true, false, false},
		{"signer flags off, verifier sequence", false, false, false, true},
		{"signer timestamp only, verifier flags off", true, false, false, false},
		{"signer both, verifier both off", true, true, false, false},
		{"signer both off, verifier both", false, false, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := build(t, tt.signTs, tt.signSeq)
			verifier := build(t, tt.verifyTs, tt.verifySeq)
			msg := "cross-flag payload"
			entry := msg + " " + signer.Sign(msg)

			res, err := verifier.Verify(entry)
			if err != nil {
				t.Fatalf("Verify() error = %v", err)
			}
			if !res.Valid {
				t.Fatalf("Verify() Valid = false, want true across flag mismatch (Message = %q)", res.Message)
			}
			if res.Message != msg {
				t.Errorf("Verify() Message = %q, want %q", res.Message, msg)
			}
			// Fields decode from the signature regardless of the verifier's flags.
			if tt.signSeq && res.Sequence == 0 {
				t.Error("Sequence not decoded from the signature")
			}
			if tt.signTs && res.Timestamp.IsZero() {
				t.Error("Timestamp not decoded from the signature")
			}
		})
	}
}

// TestIntegritySignerZeroDisposal pins the F-D disposal path: Zero clears the
// key material and disables the signer, subsequent Sign/Verify behave exactly
// like a zero-value signer, and a second Zero is a no-op.
func TestIntegritySignerZeroDisposal(t *testing.T) {
	signer := newAuditTestSigner(t, true, true)
	msg := "dispose me"
	if signer.Sign(msg) == "" {
		t.Fatal("Sign returned empty before Zero")
	}

	signer.Zero()

	if got := signer.Sign(msg); got != "" {
		t.Errorf("Sign after Zero = %q, want empty (uninitialized-signer path)", got)
	}
	if _, err := signer.Verify(msg); err == nil {
		t.Error("Verify after Zero error = nil, want the not-initialized error")
	}

	signer.Zero() // second call: no panic, state unchanged
	if got := signer.Sign(msg); got != "" {
		t.Errorf("Sign after second Zero = %q, want empty", got)
	}
	if _, err := signer.Verify(msg); err == nil {
		t.Error("Verify after second Zero error = nil, want the not-initialized error")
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

// unique nil-receiver calls consolidated into TestSEC003NilReceiverComponentSafety (panic_safety_test.go)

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
		{"above-min key 33 bytes", IntegrityConfig{SecretKey: make([]byte, 33), HashAlgorithm: HashAlgorithmSHA256}, false},
		{"long key 64 bytes", IntegrityConfig{SecretKey: make([]byte, 64), HashAlgorithm: HashAlgorithmSHA256}, false},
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
