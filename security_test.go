package dd

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cybergodev/dd/internal"
)

// ============================================================================
// EMPTY FILTER TESTS
// ============================================================================

func TestEmptySensitiveDataFilter(t *testing.T) {
	filter := NewEmptySensitiveDataFilter()

	// Empty filter should not filter anything
	input := "password=secret123"
	result := filter.Filter(input)
	if result != input {
		t.Errorf("Empty filter should not modify input, got: %s", result)
	}

	// Add pattern and test
	err := filter.AddPattern(`password=\w+`)
	if err != nil {
		t.Fatalf("Failed to add pattern: %v", err)
	}

	result = filter.Filter(input)
	if !strings.Contains(result, "[REDACTED]") {
		t.Errorf("Filter should redact after adding pattern, got: %s", result)
	}
}

func TestCustomSensitiveDataFilter(t *testing.T) {
	filter, err := NewCustomSensitiveDataFilter(
		`custom_secret=\w+`,
		`internal_id=\d+`,
	)
	if err != nil {
		t.Fatalf("Failed to create custom filter: %v", err)
	}

	tests := []struct {
		name     string
		input    string
		contains string
	}{
		{
			name:     "custom secret",
			input:    "custom_secret=abc123",
			contains: "[REDACTED]",
		},
		{
			name:     "internal id",
			input:    "internal_id=12345",
			contains: "[REDACTED]",
		},
		{
			name:     "normal text",
			input:    "hello world",
			contains: "hello world",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := filter.Filter(tt.input)
			if !strings.Contains(result, tt.contains) {
				t.Errorf("Expected %q in result, got: %s", tt.contains, result)
			}
		})
	}
}

// ============================================================================
// FILTER MANAGEMENT TESTS
// ============================================================================

func TestFilterPatternManagement(t *testing.T) {
	filter := NewEmptySensitiveDataFilter()

	// Test initial state
	if filter.PatternCount() != 0 {
		t.Error("Empty filter should have 0 patterns")
	}

	// Test adding patterns
	patterns := []string{
		`pattern1=\w+`,
		`pattern2=\d+`,
		`pattern3=[a-z]+`,
	}

	err := filter.AddPatterns(patterns...)
	if err != nil {
		t.Fatalf("Failed to add patterns: %v", err)
	}

	if filter.PatternCount() != 3 {
		t.Errorf("Expected 3 patterns, got %d", filter.PatternCount())
	}

	// Test clearing patterns
	filter.ClearPatterns()
	if filter.PatternCount() != 0 {
		t.Error("Pattern count should be 0 after clear")
	}

	// Filter should not filter anything after clear
	result := filter.Filter("password=secret123")
	if result != "password=secret123" {
		t.Error("Should not filter after clearing patterns")
	}
}

// ============================================================================
// FIELD VALUE FILTERING TESTS
// ============================================================================

func TestFilterFieldValue(t *testing.T) {
	filter := NewSensitiveDataFilter()

	tests := []struct {
		name     string
		key      string
		value    interface{}
		expected string
	}{
		{
			name:     "password field",
			key:      "password",
			value:    "secret123",
			expected: "[REDACTED]",
		},
		{
			name:     "api_key field",
			key:      "api_key",
			value:    "sk-1234567890",
			expected: "[REDACTED]",
		},
		{
			name:     "token field",
			key:      "token",
			value:    "abc123xyz",
			expected: "[REDACTED]",
		},
		{
			name:     "normal field",
			key:      "username",
			value:    "john_doe",
			expected: "john_doe",
		},
		{
			name:     "non-string value",
			key:      "count",
			value:    42,
			expected: "42",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := filter.FilterFieldValue(tt.key, tt.value)
			resultStr := ""
			if str, ok := result.(string); ok {
				resultStr = str
			} else {
				resultStr = "42" // For the non-string test case
			}

			if tt.name != "non-string value" && !strings.Contains(resultStr, tt.expected) {
				t.Errorf("Expected %q in result, got: %v", tt.expected, result)
			}
		})
	}
}

func TestFilterFieldValueSubstring(t *testing.T) {
	filter := NewSensitiveDataFilter()

	tests := []struct {
		key      string
		value    string
		redacted bool
	}{
		{"user_password", "secret", true},
		{"password_hash", "hash123", true},
		{"api_key_prod", "key123", true},
		{"secret_token", "token123", true},
		{"username", "john", false},
		{"user_id", "12345", false},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			result := filter.FilterFieldValue(tt.key, tt.value)
			resultStr := result.(string)

			if tt.redacted {
				if resultStr != "[REDACTED]" {
					t.Errorf("Expected [REDACTED] for key %q, got: %s", tt.key, resultStr)
				}
			} else {
				if resultStr == "[REDACTED]" {
					t.Errorf("Should not redact key %q", tt.key)
				}
			}
		})
	}
}

// TestFilterValueRecursiveTracking pins the M-1 changed-flag contract per
// value shape: scalars never report changed, sensitive keys do, and clean
// containers come back with changed=false — so processFields can distinguish
// a real redaction from a rebuilt-but-clean container and skip the copy of a
// clean value (which used to fire spurious HookOnFilter/audit events).
func TestFilterValueRecursiveTracking(t *testing.T) {
	filter := NewSensitiveDataFilter()
	filter.Enable()

	tests := []struct {
		name    string
		key     string
		value   any
		changed bool
	}{
		// Scalar fast path: never a redaction.
		{"int clean key", "count", 42, false},
		{"float clean key", "ratio", 3.14, false},
		{"bool clean key", "enabled", true, false},
		// Sensitive key redacts any scalar.
		{"int sensitive key", "password", 12345, true},
		{"bool sensitive key", "api_key", true, true},
		// Clean containers keep their value; changed must stay false.
		{"clean map", "request", map[string]any{"path": "/login", "user": "john"}, false},
		{"clean slice", "tags", []string{"vip", "premium"}, false},
		// Containers holding sensitive values inside DO report changed.
		{"map with sensitive leaf", "request", map[string]any{"password": "secret123"}, true},
		{"slice with sensitive leaf", "tags", []string{"password=secret123"}, true},
		// Plain string values behave like before: matched -> redacted.
		{"clean string", "message", "hello world", false},
		{"sensitive string value", "note", "password=secret123", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, changed := filter.filterValueRecursiveTracking(tt.key, tt.value)
			if changed != tt.changed {
				t.Errorf("filterValueRecursiveTracking(%q, %v) changed = %v, want %v",
					tt.key, tt.value, changed, tt.changed)
			}
		})
	}
}

// ============================================================================
// FILTER CLONING TESTS
// ============================================================================

func TestFilterClone(t *testing.T) {
	original := NewSensitiveDataFilter()
	originalCount := original.PatternCount()

	clone := original.clone()

	if clone == nil {
		t.Fatal("Clone should not be nil")
	}

	if clone.PatternCount() != originalCount {
		t.Error("Clone should have same pattern count")
	}

	// Modify clone
	_ = clone.AddPattern(`test_pattern=\w+`) // no meaningful recovery for a test call

	// Original should not be affected
	if original.PatternCount() == clone.PatternCount() {
		t.Error("Modifying clone should not affect original")
	}
}

func TestNilFilterClone(t *testing.T) {
	var filter *SensitiveDataFilter
	clone := filter.clone()

	if clone != nil {
		t.Error("Cloning nil filter should return nil")
	}
}

// ============================================================================
// REDOS PROTECTION TESTS
// ============================================================================

// TestFilterValueRecursiveCircularReferences consolidates the three
// per-container-kind circular-reference tests: every cycle must terminate
// and be marked [CIRCULAR_REFERENCE] at the point it closes.
func TestFilterValueRecursiveCircularReferences(t *testing.T) {
	filter := NewSensitiveDataFilter()

	type node struct {
		Value int
		Next  *node
	}
	type container struct {
		Items []*container
	}

	cases := []struct {
		name  string
		build func() any
		mark  func(t *testing.T, result any)
	}{
		{
			name: "struct chain",
			build: func() any {
				a := &node{Value: 1}
				b := &node{Value: 2}
				a.Next = b
				b.Next = a
				return a
			},
			mark: func(t *testing.T, result any) {
				next := result.(map[string]any)["Next"].(map[string]any)
				if next["Next"] != "[CIRCULAR_REFERENCE]" {
					t.Errorf("Next.Next = %v, want [CIRCULAR_REFERENCE]", next["Next"])
				}
			},
		},
		{
			name: "slice container",
			build: func() any {
				a := &container{}
				b := &container{}
				a.Items = []*container{b}
				b.Items = []*container{a}
				return a
			},
			mark: func(t *testing.T, result any) {
				items := result.(map[string]any)["Items"].([]any)
				first := items[0].(map[string]any)
				// The marker sits inside the (converted) slice field.
				inner, ok := first["Items"].([]any)
				if !ok || len(inner) != 1 || inner[0] != "[CIRCULAR_REFERENCE]" {
					t.Errorf("Items[0].Items = %v, want [CIRCULAR_REFERENCE]", first["Items"])
				}
			},
		},
		{
			name: "map reference",
			build: func() any {
				mapA := make(map[string]any)
				mapB := make(map[string]any)
				mapA["ref"] = mapB
				mapB["ref"] = mapA
				return mapA
			},
			mark: func(t *testing.T, result any) {
				ref := result.(map[string]any)["ref"].(map[string]any)
				if ref["ref"] != "[CIRCULAR_REFERENCE]" {
					t.Errorf("ref.ref = %v, want [CIRCULAR_REFERENCE]", ref["ref"])
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Must not panic or hang on the cycle.
			result := filter.FilterValueRecursive("", tc.build())
			if result == nil {
				t.Fatal("FilterValueRecursive(cyclic) = nil, want a marked structure")
			}
			tc.mark(t, result)
		})
	}
}

func TestReDoSAlternationPattern(t *testing.T) {
	filter := NewEmptySensitiveDataFilter()

	tests := []struct {
		name    string
		pattern string
		safe    bool
	}{
		// Dangerous alternation patterns
		{"alternation with quantifier first", "(a+|b)+", false},
		{"alternation with quantifier second", "(a|b+)+", false},
		{"alternation both quantified", "(a+|b+)+", false},
		{"alternation with star", "(a*|b)+", false},
		{"nested alternation", "((a|b)+|c)+", false},

		// Safe alternation patterns
		{"simple alternation", "(a|b)", true},
		{"alternation optional", "(a|b)?", true},
		{"alternation with count", "(a|b){3}", true},
		{"alternation with range", "(a|b){1,5}", true},

		// Dangerous excessive ranges
		{"excessive range", "a{1,10000}", false},
		{"exact excessive", "a{5000}", false},

		// Safe ranges
		{"safe range", "a{1,100}", true},
		{"safe exact", "a{50}", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := filter.AddPattern(tt.pattern)
			if tt.safe {
				if err != nil {
					t.Errorf("Pattern %q should be safe, got error: %v", tt.pattern, err)
				}
			} else {
				if err == nil {
					t.Errorf("Pattern %q should be rejected as dangerous", tt.pattern)
				}
			}
		})
	}
}

func TestFilterTimeout(t *testing.T) {
	filter := NewSensitiveDataFilter()

	// Try to add a dangerous ReDoS pattern - should be rejected
	err := filter.AddPattern(`(a+)+b`)
	if err == nil {
		t.Error("Should reject dangerous nested quantifier pattern (a+)+b")
	}

	// Add a safe pattern instead
	err = filter.AddPattern(`a+b`)
	if err != nil {
		t.Fatalf("Failed to add safe pattern: %v", err)
	}

	// Input that could cause backtracking with the dangerous pattern
	// but is safe with the simple pattern
	input := strings.Repeat("a", 50)

	result := filter.Filter(input)

	// Should not hang
	if result == "" {
		t.Error("Filter should return a result")
	}
}

// TestFilterWithTimeoutMediumTier drives the medium tier of filterWithTimeout
// (fastPathThreshold <= len < filterMediumInputThreshold): the synchronous,
// cancellation-aware path. An already-expired base timeout must count
// TotalTimeouts and never return the input unfiltered, while a healthy timeout
// completes with correct redaction and no timeout counted. MatchString is not
// injectable, so the goroutine-side recover branch cannot be exercised here;
// semaphore starvation and DD_DEBUG branches are unobservable/flaky and out of scope.
func TestFilterWithTimeoutMediumTier(t *testing.T) {
	const mediumLen = 512 // >= fastPathThreshold (100), < filterMediumInputThreshold (10KB)

	padded := func(msg string) string {
		return msg + " " + strings.Repeat("x", mediumLen-len(msg)-1)
	}

	t.Run("expired timeout fails closed and counts", func(t *testing.T) {
		f := newBasicSensitiveDataFilter()
		// Negative duration: context.WithTimeout detects the expired deadline
		// synchronously, so ctx is already Done at the entry probe. A tiny
		// positive timeout (e.g. 1ns) would race the timer callback against
		// the microsecond-scale scan and flake.
		f.timeout = -1 * time.Nanosecond

		input := padded("password=secret123")
		before := f.GetFilterStats().TotalTimeouts

		got := f.Filter(input)

		if got == input {
			t.Error("expired medium-tier timeout returned the input unfiltered (fail-open)")
		}
		if strings.Contains(got, "secret123") {
			t.Errorf("expired medium-tier timeout leaked the sensitive value: %q", got)
		}
		// The post-scan deadline check observes the synchronously expired
		// context, so the counter must have advanced.
		if after := f.GetFilterStats().TotalTimeouts; after <= before {
			t.Errorf("medium-tier timeout counter did not advance: %d -> %d", before, after)
		}
	})

	t.Run("healthy timeout completes without counting", func(t *testing.T) {
		f := newBasicSensitiveDataFilter() // default 50ms base timeout
		before := f.GetFilterStats().TotalTimeouts

		got := f.Filter(padded("password=secret123"))

		if strings.Contains(got, "secret123") {
			t.Errorf("medium-tier input not redacted: %q", got)
		}
		if !strings.Contains(got, "[REDACTED]") {
			t.Errorf("expected [REDACTED] in medium-tier result, got: %q", got)
		}
		if after := f.GetFilterStats().TotalTimeouts; after != before {
			t.Errorf("healthy medium-tier input counted timeouts: %d -> %d", before, after)
		}
	})
}

// TestFilterLargeInputBoundaryRedaction guards against the historical chunked
// reassembly bug: when redaction changes a chunk's length ([REDACTED] differs
// from the matched text), slicing a redacted chunk by a fixed byte offset
// corrupted output around chunk boundaries for inputs beyond the direct-process
// threshold. The matcher must redact every occurrence exactly once and leave no
// fragment behind.
func TestFilterLargeInputBoundaryRedaction(t *testing.T) {
	filter := NewSensitiveDataFilter()
	if err := filter.AddPattern(`LEAK-\d{12}`); err != nil {
		t.Fatalf("AddPattern: %v", err)
	}

	secret := "LEAK-123456789012"

	// Establish how a single occurrence is redacted, without assuming how many
	// [REDACTED] markers it yields (built-in patterns may contribute).
	single := filter.Filter(secret)
	markersPerOccurrence := strings.Count(single, "[REDACTED]")
	if markersPerOccurrence == 0 {
		t.Fatalf("pattern did not redact the secret in isolation: %q -> %q", secret, single)
	}

	// ~64 KB with the secret every 4000 bytes, so it repeatedly straddles the
	// former 4 KB chunk boundary and lives deep in the >32 KB region.
	var sb strings.Builder
	for sb.Len() < 64*1024 {
		sb.WriteString(strings.Repeat("x", 4000))
		sb.WriteString(secret)
	}
	large := sb.String()
	occurrences := strings.Count(large, secret)

	result := filter.Filter(large)

	want := occurrences * markersPerOccurrence
	if got := strings.Count(result, "[REDACTED]"); got != want {
		t.Fatalf("redaction markers = %d, want %d — boundary reassembly corrupted the output", got, want)
	}
	if strings.Contains(result, secret) {
		t.Error("an unredacted secret survived in the large input")
	}
}

// ============================================================================
// CONCURRENT ACCESS TESTS
// ============================================================================

func TestConcurrentFilterAccess(t *testing.T) {
	filter := NewSensitiveDataFilter()

	var wg sync.WaitGroup

	// Concurrent filtering
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				filter.Filter("password=secret123 card=4532015112830366")
			}
		}(i)
	}

	// Concurrent pattern addition
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_ = filter.AddPattern(`test\d+`) // no meaningful recovery for a test call
		}(i)
	}

	// Concurrent introspection and toggling
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_ = filter.PatternCount()
			_ = filter.IsEnabled()
			if id%2 == 0 {
				filter.Enable()
			} else {
				filter.Disable()
			}
		}(i)
	}

	wg.Wait()

	// After the dust settles the filter must still be usable.
	filter.Enable()
	if got := filter.Filter("password=secret123"); !strings.Contains(got, "[REDACTED]") {
		t.Errorf("filter unusable after concurrent access: %q", got)
	}
}

// ============================================================================
// INTEGRATION TESTS
// ============================================================================

func TestSecurityIntegrationWithLogger(t *testing.T) {
	var buf strings.Builder
	config := DefaultConfig()
	config.Targets = []OutputTarget{CustomOutput(&buf)}
	config.Security = &SecurityConfig{
		MaxMessageSize:  1024,
		MaxWriters:      10,
		SensitiveFilter: newBasicSensitiveDataFilter(),
	}

	logger, err := New(config)
	if err != nil {
		t.Fatalf("Failed to create logger: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	// Test message filtering
	logger.Info("User password: secret123")

	output := buf.String()
	if !strings.Contains(output, "[REDACTED]") {
		t.Error("Password should be filtered in logger output")
	}
	if strings.Contains(output, "secret123") {
		t.Error("Password value should not appear in logger output")
	}
}

func TestSecurityMessageSizeLimit(t *testing.T) {
	var buf strings.Builder
	config := DefaultConfig()
	config.Targets = []OutputTarget{CustomOutput(&buf)}
	config.Security = &SecurityConfig{
		MaxMessageSize: 100, // Small limit for testing
		MaxWriters:     10,
	}

	logger, err := New(config)
	if err != nil {
		t.Fatalf("Failed to create logger: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	// Create message larger than limit
	largeMessage := strings.Repeat("A", 200)
	logger.Info(largeMessage)

	output := buf.String()
	// Message should be truncated
	if len(output) > 150 { // Account for timestamp, level, etc.
		t.Error("Message should be truncated due to size limit")
	}
	if !strings.Contains(output, "...") {
		t.Error("Truncated message should contain ellipsis")
	}
}

// newSecurityRedactionLogger builds a JSON-format logger with the basic
// sensitive-data filter writing into buf — the shared scaffold for
// TestSecurityLoggerFieldRedaction's rows.
func newSecurityRedactionLogger(t *testing.T, buf *strings.Builder) *Logger {
	t.Helper()
	config := JSONConfig()
	config.Targets = []OutputTarget{CustomOutput(buf)}
	config.Security = &SecurityConfig{
		SensitiveFilter: newBasicSensitiveDataFilter(),
	}

	logger, err := New(config)
	if err != nil {
		t.Fatalf("Failed to create logger: %v", err)
	}
	return logger
}

// TestSecurityLoggerFieldRedaction consolidates the former
// TestSecurityFieldFiltering / TestPhoneNumberFieldFiltering /
// TestDatabaseConnectionFieldFiltering / TestDatabaseConnectionInMessage into
// one table: each row runs real log calls through the basic filter and pins
// which substrings must be redacted and which must survive (field names,
// benign values, and — in basic mode — email addresses).
func TestSecurityLoggerFieldRedaction(t *testing.T) {
	tests := []struct {
		name           string
		log            func(l *Logger)
		mustContain    []string
		mustNotContain []string
	}{
		{
			name: "credential fields",
			log: func(l *Logger) {
				l.InfoWith("User login",
					String("username", "john"),
					String("password", "secret123"),
					String("api_key", "sk-1234567890"),
				)
			},
			mustContain:    []string{"john", "[REDACTED]"},
			mustNotContain: []string{"secret123", "sk-1234567890"},
		},
		{
			name: "phone fields",
			log: func(l *Logger) {
				l.InfoWith("User contact",
					String("username", "john"),
					String("phone", "+1-415-555-2671"),
					String("mobile", "13812345678"),
					String("email", "john@example.com"),
				)
			},
			mustContain: []string{"john", "[REDACTED]",
				// Email is NOT filtered in basic mode (false-positive risk on
				// user@host); only the full filter redacts emails.
				"john@example.com"},
			mustNotContain: []string{"+1-415-555-2671", "13812345678"},
		},
		{
			name: "database connection fields",
			log: func(l *Logger) {
				l.InfoWith("Database connection established",
					String("location", "localhost"),
					String("name", "myapp"),
					String("connection", "mysql://user:pass@localhost:3306/myapp"),
					String("dsn", "postgresql://admin:secret@db.example.com:5432/production"),
				)
			},
			mustContain:    []string{`"localhost"`, `"myapp"`, "[REDACTED]"},
			mustNotContain: []string{"mysql://user:pass@localhost:3306/myapp", "postgresql://admin:secret@db.example.com:5432/production"},
		},
		{
			name: "database connection in message",
			log: func(l *Logger) {
				l.Info("Connecting to mysql://user:pass@localhost:3306/db")
				l.Info("Database postgresql://admin:secret@db.example.com:5432/production connected")
			},
			mustContain:    []string{"mysql://[REDACTED]", "postgresql://[REDACTED]"},
			mustNotContain: []string{"mysql://user:pass@localhost:3306/db", "postgresql://admin:secret@db.example.com:5432/production"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf strings.Builder
			logger := newSecurityRedactionLogger(t, &buf)
			defer func() { _ = logger.Close() }() // best-effort cleanup

			tt.log(logger)

			output := buf.String()
			for _, want := range tt.mustContain {
				if !strings.Contains(output, want) {
					t.Errorf("output must contain %q, got: %s", want, output)
				}
			}
			for _, banned := range tt.mustNotContain {
				if strings.Contains(output, banned) {
					t.Errorf("output must not contain %q, got: %s", banned, output)
				}
			}
		})
	}
}

// ============================================================================
// PHONE NUMBER FILTERING TESTS
// ============================================================================

func TestPhoneNumberFiltering(t *testing.T) {
	filter := NewSensitiveDataFilter()

	tests := []struct {
		name     string
		input    string
		contains string
	}{
		// Phone number fields with field names (preserve field name)
		{
			name:     "phone field with colon",
			input:    "phone: +1-415-555-2671",
			contains: "phone: [REDACTED]",
		},
		{
			name:     "mobile field",
			input:    "mobile=13812345678",
			contains: "mobile=[REDACTED]",
		},
		{
			name:     "tel field",
			input:    "tel +86 138 1234 5678",
			contains: "tel [REDACTED]",
		},
		{
			name:     "telephone field",
			input:    "telephone: (415) 555-2671",
			contains: "telephone: [REDACTED]",
		},
		{
			name:     "cell field",
			input:    "cell=+44 7700 900077",
			contains: "cell=[REDACTED]",
		},
		{
			name:     "fax field",
			input:    "fax: +1-415-555-2671",
			contains: "fax: [REDACTED]",
		},
		{
			name:     "contact field",
			input:    "contact +49 30 12345678",
			contains: "contact [REDACTED]",
		},

		// International E.164 format
		{
			name:     "E.164 with plus",
			input:    "Call me at +14155552671",
			contains: "[REDACTED]",
		},
		{
			name:     "E.164 medium",
			input:    "+8613812345678",
			contains: "[REDACTED]",
		},

		// 00 prefix international
		{
			name:     "00 prefix",
			input:    "0014155552671",
			contains: "[REDACTED]",
		},

		// NANP (North America) format
		{
			name:     "NANP with parentheses",
			input:    "(415) 555-2671",
			contains: "[REDACTED]",
		},
		{
			name:     "NANP with dashes",
			input:    "415-555-2671",
			contains: "[REDACTED]",
		},
		{
			name:     "NANP with dots",
			input:    "415.555.2671",
			contains: "[REDACTED]",
		},
		{
			name:     "NANP with spaces",
			input:    "415 555 2671",
			contains: "[REDACTED]",
		},
		{
			name:     "NANP with area code",
			input:    "1-415-555-2671",
			contains: "[REDACTED]",
		},

		// Chinese mobile numbers
		// Note: Standalone 11-digit numbers are NOT filtered to avoid over-matching
		// order IDs, timestamps, user IDs, etc. They ARE filtered when used with
		// sensitive field names like "phone", "mobile", etc.
		{
			name:     "Chinese mobile 11 digits (standalone - not filtered)",
			input:    "13812345678",
			contains: "13812345678",
		},
		{
			name:     "Chinese mobile with country code",
			input:    "+86 138 1234 5678",
			contains: "[REDACTED]",
		},
		{
			name:     "Chinese mobile with dash",
			input:    "+86-138-1234-5678",
			contains: "[REDACTED]",
		},
		{
			name:     "Chinese mobile starts with 13 (standalone - not filtered)",
			input:    "13123456789",
			contains: "13123456789",
		},
		{
			name:     "Chinese mobile starts with 18 (standalone - not filtered)",
			input:    "18123456789",
			contains: "18123456789",
		},
		{
			name:     "Chinese mobile starts with 19 (standalone - not filtered)",
			input:    "19123456789",
			contains: "19123456789",
		},

		// UK mobile numbers
		{
			name:     "UK mobile with country code",
			input:    "+44 7700 900077",
			contains: "[REDACTED]",
		},
		{
			name:     "UK mobile with dashes",
			input:    "+44-7700-900077",
			contains: "[REDACTED]",
		},
		{
			name:     "UK mobile local format",
			input:    "07700 900077",
			contains: "[REDACTED]",
		},

		// German phone numbers
		{
			name:     "German local format",
			input:    "030 12345678",
			contains: "[REDACTED]",
		},
		{
			name:     "German with area code in parentheses",
			input:    "+49 (030) 12345678",
			contains: "[REDACTED]",
		},

		// Japanese phone numbers
		{
			name:     "Japanese local format",
			input:    "090-1234-5678",
			contains: "[REDACTED]",
		},

		// Korean phone numbers
		{
			name:     "Korean local format",
			input:    "010-1234-5678",
			contains: "[REDACTED]",
		},

		// Indian phone numbers
		{
			name:     "Indian local format",
			input:    "098765 43210",
			contains: "[REDACTED]",
		},

		// Edge cases - non-phone numbers
		{
			name:     "short number (not a phone)",
			input:    "12345",
			contains: "12345",
		},
		{
			name:     "regular text",
			input:    "hello world",
			contains: "hello world",
		},
		{
			name:     "year number",
			input:    "year 2024",
			contains: "year 2024",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := filter.Filter(tt.input)
			if !strings.Contains(result, tt.contains) {
				t.Errorf("Expected result to contain %q, got: %s", tt.contains, result)
			}
		})
	}
}

// ============================================================================
// DATABASE CONNECTION STRING FILTERING TESTS
// ============================================================================

func TestDatabaseConnectionFiltering(t *testing.T) {
	filter := NewSensitiveDataFilter()

	tests := []struct {
		name     string
		input    string
		contains string
	}{
		// MySQL connection strings
		{
			name:     "MySQL with protocol",
			input:    "mysql://user:pass@localhost:3306/db",
			contains: "mysql://[REDACTED]",
		},
		{
			name:     "MySQL with credentials",
			input:    "mysql://admin:secret123@db.example.com:3306/production",
			contains: "mysql://[REDACTED]",
		},
		{
			name:     "MySQL with SSL options",
			input:    "mysql://user:pass@host:3306/db?sslmode=require",
			contains: "mysql://[REDACTED]",
		},

		// PostgreSQL connection strings
		{
			name:     "PostgreSQL with protocol",
			input:    "postgresql://user:pass@localhost:5432/db",
			contains: "postgresql://[REDACTED]",
		},
		{
			name:     "PostgreSQL with host",
			input:    "postgresql://admin:secret@db.prod.example.com:5432/appdb",
			contains: "postgresql://[REDACTED]",
		},
		{
			name:     "PostgreSQL with options",
			input:    "postgresql://user:pass@host:5432/db?sslmode=verify-full",
			contains: "postgresql://[REDACTED]",
		},

		// MongoDB connection strings
		{
			name:     "MongoDB with protocol",
			input:    "mongodb://user:pass@localhost:27017/db",
			contains: "mongodb://[REDACTED]",
		},
		{
			name:     "MongoDB replica set",
			input:    "mongodb://admin:pass@host1:27017,host2:27017,host3:27017/db?replicaSet=mySet",
			contains: "mongodb://[REDACTED]",
		},

		// Redis connection strings
		{
			name:     "Redis with protocol",
			input:    "redis://user:pass@localhost:6379/0",
			contains: "redis://[REDACTED]",
		},
		{
			name:     "Redis with DB",
			input:    "redis://:password@redis.example.com:6379/1",
			contains: "redis://[REDACTED]",
		},

		// SQLite connection strings
		{
			name:     "SQLite file",
			input:    "sqlite:///path/to/database.db",
			contains: "sqlite://[REDACTED]",
		},
		{
			name:     "SQLite memory",
			input:    "sqlite:///:memory:",
			contains: "sqlite://[REDACTED]",
		},

		// Cassandra connection strings
		{
			name:     "Cassandra with protocol",
			input:    "cassandra://user:pass@localhost:9042/keyspace",
			contains: "cassandra://[REDACTED]",
		},

		// InfluxDB connection strings
		{
			name:     "InfluxDB with protocol",
			input:    "influx://user:pass@localhost:8086/db",
			contains: "influx://[REDACTED]",
		},

		// JDBC connection strings
		{
			name:     "JDBC MySQL",
			input:    "jdbc:mysql://localhost:3306/db?user=root&password=secret",
			contains: "jdbc:mysql://[REDACTED]",
		},
		{
			name:     "JDBC PostgreSQL",
			input:    "jdbc:postgresql://host:5432/db?user=postgres&password=pass",
			contains: "jdbc:postgresql://[REDACTED]",
		},
		{
			name:     "JDBC SQL Server",
			input:    "jdbc:sqlserver://localhost:1433;databaseName=adb;user=sa;password=secret",
			contains: "jdbc:sqlserver:[REDACTED]",
		},
		{
			name:     "JDBC Oracle",
			input:    "jdbc:oracle:thin:@localhost:1521:ORCL",
			contains: "jdbc:oracle:[REDACTED]",
		},

		// SQL Server connection strings
		{
			name:     "SQL Server with server keyword",
			input:    "Server=localhost;user id=sa;password=secret;database=production",
			contains: "Server=[REDACTED]",
		},
		{
			name:     "SQL Server with Data Source",
			input:    "Data Source=tcp:localhost,1433;Initial Catalog=db;User Id=sa;Password=pass",
			contains: "Data Source=[REDACTED]",
		},
		{
			name:     "SQL Server with host keyword",
			input:    "host=db.example.com;username=admin;password=secret123;database=mydb",
			contains: "host=[REDACTED]",
		},

		// Oracle DSN format
		{
			name:     "Oracle DSN",
			input:    "oracle=scott/tiger@localhost:1521/ORCL",
			contains: "oracle=[REDACTED]",
		},
		{
			name:     "Oracle SID",
			input:    "sid=prod:admin:pass@dbhost:1521/service",
			contains: "sid=[REDACTED]",
		},
		{
			name:     "TNS format",
			input:    "tns=(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=localhost)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=ORCL)))",
			contains: "tns=[REDACTED]",
		},

		// Database credential strings (user:pass@host format)
		{
			name:     "MySQL DSN format",
			input:    "user:pass@tcp(localhost:3306)/dbname",
			contains: "[REDACTED]",
		},
		{
			name:     "PostgreSQL DSN",
			input:    "postgres://user:pass@localhost/dbname?sslmode=disable",
			contains: "[REDACTED]",
		},
		{
			name:     "Credentials with IP",
			input:    "admin:secret@192.168.1.100:3306/production",
			contains: "[REDACTED]",
		},
		{
			name:     "Credentials with port",
			input:    "root:password123@db.example.com:5432/app",
			contains: "[REDACTED]",
		},

		// Edge cases - non-sensitive strings
		{
			name:     "URL without protocol",
			input:    "example.com/path",
			contains: "example.com/path",
		},
		{
			name:     "regular text",
			input:    "connect to database server",
			contains: "connect to database server",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := filter.Filter(tt.input)
			if !strings.Contains(result, tt.contains) {
				t.Errorf("Expected result to contain %q, got: %s", tt.contains, result)
			}
		})
	}
}

// ============================================================================
// BOUNDARY SECURITY TESTS (Truncation & Chunking)
// ============================================================================

// TestTruncationBoundarySensitiveData tests that sensitive data patterns spanning
// the truncation boundary are still detected and redacted.
func TestTruncationBoundarySensitiveData(t *testing.T) {
	// Initialize patterns first
	internal.InitPatterns()

	// Create a custom filter with smaller max input length for testing
	smallFilter := &SensitiveDataFilter{
		maxInputLength: 1000, // Small limit for testing
		timeout:        defaultFilterTimeout,
		semaphore:      make(chan struct{}, maxConcurrentFilters),
	}
	smallFilter.enabled.Store(true)

	// Copy patterns from default filter
	patterns := make([]*regexp.Regexp, len(internal.CompiledBasicPatterns))
	copy(patterns, internal.CompiledBasicPatterns)
	smallFilter.patternsPtr.Store(&patterns)

	tests := []struct {
		name             string
		input            string
		shouldNotContain string
		description      string
	}{
		{
			name: "password at truncation boundary",
			// Create input where password spans the 1000 byte boundary (must exceed maxInputLength)
			input:            strings.Repeat("x", 950) + "password=supersecret123 more text here that exceeds the limit",
			shouldNotContain: "supersecret123",
			description:      "Password value should be redacted even at truncation boundary",
		},
		{
			name: "credit card at truncation boundary",
			// Credit card format: 4532-0151-1283-0366 matches the pattern
			input:            strings.Repeat("x", 930) + "card=4532-0151-1283-0366 end of message",
			shouldNotContain: "4532-0151-1283-0366",
			description:      "Credit card should be redacted even at truncation boundary",
		},
		{
			name: "api key at truncation boundary",
			// API key format: sk- followed by 16-48 alphanumeric chars
			input:            strings.Repeat("x", 920) + "api_key=sk-1234567890abcdefghijkl more data here",
			shouldNotContain: "sk-1234567890abcdefghijkl",
			description:      "API key should be redacted even at truncation boundary",
		},
		{
			name:             "connection string at truncation boundary",
			input:            strings.Repeat("x", 880) + "mysql://user:pass@localhost:3306/db tail of message",
			shouldNotContain: "user:pass@localhost:3306",
			description:      "Connection string should be redacted even at truncation boundary",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Ensure input exceeds maxInputLength
			if len(tt.input) <= 1000 {
				tt.input = tt.input + strings.Repeat("x", 1001-len(tt.input))
			}

			result := smallFilter.Filter(tt.input)

			// Check that the sensitive data was redacted
			if strings.Contains(result, tt.shouldNotContain) {
				t.Errorf("%s\nInput length: %d, Result contains sensitive data: %s\nResult preview: %s",
					tt.description, len(tt.input), tt.shouldNotContain, result[:min(200, len(result))])
			}

			// Verify the result contains truncation marker
			if !strings.Contains(result, "[TRUNCATED") {
				t.Errorf("Expected [TRUNCATED] marker for input length %d", len(tt.input))
			}
		})
	}
}

// TestChunkedProcessingBoundarySensitiveData tests that sensitive data patterns
// spanning chunk boundaries during chunked processing are still detected.
func TestChunkedProcessingBoundarySensitiveData(t *testing.T) {
	filter := NewSensitiveDataFilter()

	// Create large inputs that will trigger chunked processing
	// Chunk size is 4096, so we create inputs larger than that
	// NOTE: Test inputs must have word boundaries (spaces) around sensitive data
	// for the patterns to match correctly.

	tests := []struct {
		name             string
		input            string
		shouldNotContain string
		description      string
	}{
		{
			name: "credit card spanning chunk boundary",
			// Place credit card number at chunk boundary (4096 byte mark) with spaces for word boundary
			input:            strings.Repeat("x ", 2045) + " 4532-0151-1283-0366 " + strings.Repeat(" y", 500),
			shouldNotContain: "4532-0151-1283-0366",
			description:      "Credit card spanning chunk boundary should be redacted",
		},
		{
			name:             "password spanning chunk boundary",
			input:            strings.Repeat("x ", 2040) + " password=supersecretvalue " + strings.Repeat(" y", 500),
			shouldNotContain: "supersecretvalue",
			description:      "Password spanning chunk boundary should be redacted",
		},
		{
			name:             "SSN spanning chunk boundary",
			input:            strings.Repeat("x ", 2045) + " 123-45-6789 " + strings.Repeat(" y", 500),
			shouldNotContain: "123-45-6789",
			description:      "SSN spanning chunk boundary should be redacted",
		},
		{
			name:             "API key spanning chunk boundary",
			input:            strings.Repeat("x ", 2035) + " sk-1234567890abcdefghijklmnop " + strings.Repeat(" y", 500),
			shouldNotContain: "sk-1234567890abcdefghijklmnop",
			description:      "API key spanning chunk boundary should be redacted",
		},
		{
			name:             "connection string spanning chunk boundary",
			input:            strings.Repeat("x ", 2000) + " mysql://admin:secretpass@db.host:3306/prod " + strings.Repeat(" y", 500),
			shouldNotContain: "admin:secretpass@db.host:3306",
			description:      "Connection string spanning chunk boundary should be redacted",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := filter.Filter(tt.input)

			// Check that the sensitive data was redacted
			if strings.Contains(result, tt.shouldNotContain) {
				t.Errorf("%s\nInput length: %d, Result still contains: %s",
					tt.description, len(tt.input), tt.shouldNotContain)
			}

			// Verify result contains [REDACTED]
			if !strings.Contains(result, "[REDACTED]") {
				t.Errorf("Expected [REDACTED] in result for: %s", tt.name)
			}
		})
	}
}

// TestChunkedProcessingPreservesNonSensitiveData tests that chunked processing
// doesn't corrupt non-sensitive data.
func TestChunkedProcessingPreservesNonSensitiveData(t *testing.T) {
	filter := NewSensitiveDataFilter()

	// Create a large input without any sensitive data
	input := strings.Repeat("hello world ", 1000) // ~12KB

	result := filter.Filter(input)

	// The result should be very similar (may have some differences due to final pass)
	// but should not contain [REDACTED] since there's no sensitive data
	if strings.Contains(result, "[REDACTED]") {
		t.Error("Non-sensitive data should not be redacted")
	}

	// Most of the content should be preserved
	if len(result) < len(input)/2 {
		t.Errorf("Result too short: got %d, input was %d", len(result), len(input))
	}
}

// TestTruncationWithNoSensitiveDataAtBoundary tests that truncation works
// correctly when there's no sensitive data at the boundary.
func TestTruncationWithNoSensitiveDataAtBoundary(t *testing.T) {
	// Create a filter with small max input length
	smallFilter := &SensitiveDataFilter{
		maxInputLength: 500,
		timeout:        defaultFilterTimeout,
		semaphore:      make(chan struct{}, maxConcurrentFilters),
	}
	smallFilter.enabled.Store(true)

	// Copy patterns from default filter
	patterns := make([]*regexp.Regexp, len(internal.CompiledBasicPatterns))
	copy(patterns, internal.CompiledBasicPatterns)
	smallFilter.patternsPtr.Store(&patterns)

	// Create input with no sensitive data near the boundary
	input := strings.Repeat("normal text ", 100) // ~1200 bytes, no sensitive data

	result := smallFilter.Filter(input)

	// Should contain truncation marker
	if !strings.Contains(result, "[TRUNCATED") {
		t.Error("Large input should be truncated")
	}

	// Should not contain [REDACTED] since there's no sensitive data
	if strings.Contains(result, "[REDACTED]") {
		t.Error("Non-sensitive data should not be redacted")
	}
}

// TestTruncateAtRuneBoundaryMultibyte pins the cut-retreat loop of
// truncateAtRuneBoundary: when the cut lands inside a multibyte rune, it must
// retreat to the rune start so the retained prefix never ends in a dangling
// UTF-8 sequence, while sensitive data in the kept region stays redacted.
func TestTruncateAtRuneBoundaryMultibyte(t *testing.T) {
	// "日志记录" is 3 bytes per rune, so cut offsets ≢0 (mod 3) land inside a
	// rune and must retreat; 😀 covers the 4-byte case.
	t.Run("unit retreats to rune start", func(t *testing.T) {
		tests := []struct {
			name  string
			input string
			cut   int
			want  string
		}{
			{"ascii cut unchanged", "abcDEF", 3, "abc"},
			{"cut at rune start stays", "日志记录", 3, "日"},
			{"cut inside rune retreats", "日志记录", 4, "日"},
			{"cut at first continuation byte", "日志记录", 1, ""},
			{"emoji 4-byte rune", "a😀b", 2, "a"},
			{"cut at len returns whole", "日志", 6, "日志"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if got := truncateAtRuneBoundary(tt.input, tt.cut); got != tt.want {
					t.Errorf("truncateAtRuneBoundary(%q, %d) = %q, want %q", tt.input, tt.cut, got, tt.want)
				}
			})
		}
	})

	const marker = "... [TRUNCATED FOR SECURITY]"
	prefixBefore := func(t *testing.T, result string) string {
		t.Helper()
		idx := strings.LastIndex(result, marker)
		if idx < 0 {
			t.Fatalf("expected truncation marker in result, got: %q", result)
		}
		return result[:idx]
	}

	t.Run("filter direct truncation cut lands mid-rune", func(t *testing.T) {
		f := newBasicSensitiveDataFilter()
		f.maxInputLength = 1000 // 1000-18 ≡ 1 (mod 3): input[1000] is a continuation byte

		// Token entirely in the kept region; the boundary region [488:end]
		// holds only CJK padding, so the direct branch truncates at
		// maxInputLength and the post-truncation pass redacts the token.
		input := "password=secret123" + strings.Repeat("日志记录", 100)
		if utf8.RuneStart(input[f.maxInputLength]) {
			t.Fatalf("setup: byte at cut %d must land inside a multibyte rune", f.maxInputLength)
		}

		result := f.Filter(input)
		prefix := prefixBefore(t, result)

		if !utf8.ValidString(prefix) {
			t.Errorf("truncated prefix ends in a dangling UTF-8 sequence: %q", prefix[max(0, len(prefix)-4):])
		}
		if len(prefix) > f.maxInputLength {
			t.Errorf("truncated prefix length %d exceeds maxInputLength %d", len(prefix), f.maxInputLength)
		}
		if strings.Contains(result, "secret123") {
			t.Errorf("sensitive token survived truncation + filtering: %q", result)
		}
		if !strings.Contains(result, "[REDACTED]") {
			t.Errorf("sensitive token not redacted in truncated output: %q", result)
		}
	})

	t.Run("filter boundary-region cut lands mid-rune", func(t *testing.T) {
		f := newBasicSensitiveDataFilter()
		f.maxInputLength = 1002 // boundaryStart = 490 ≡ 1 (mod 3): mid-rune cut

		// Token inside the boundary region [490:end] → the boundary branch
		// filters the region and rebuilds with cut = boundaryStart, whose
		// retreat loop must also fire. The retained prefix (input[:489]) is
		// rune-aligned; the region slice itself intentionally starts with the
		// tail bytes of a rune, so UTF-8 validity is only pinned for the
		// direct branch above, not for the rebuilt interior.
		input := strings.Repeat("日志记录", 52) + "password=secret123" + strings.Repeat("日志记录", 50)
		boundaryStart := f.maxInputLength - boundaryCheckSize
		if utf8.RuneStart(input[boundaryStart]) {
			t.Fatalf("setup: boundary cut %d must land inside a multibyte rune", boundaryStart)
		}

		result := f.Filter(input)

		if !strings.Contains(result, marker) {
			t.Errorf("expected truncation marker in result: %q", result)
		}
		if strings.Contains(result, "secret123") {
			t.Errorf("sensitive token in the boundary region survived filtering: %q", result)
		}
		if !strings.Contains(result, "[REDACTED]") {
			t.Errorf("boundary region not redacted: %q", result)
		}
	})
}

// ============================================================================
// SECURITY PRESET CONFIGURATION TESTS
// ============================================================================

// TestSecurityPresetSurface consolidates the preset-constructor coverage of
// the former TestSecurityPresetConfigs / TestPresetConfigsHaveMaxWriters /
// TestSecurityLevelPresets / TestSecurityConfigForLevel into one table: every
// shipped preset — the industry constructors, DefaultSecurityConfig and
// SecurityConfigForLevel across all five levels — must yield a usable config
// (positive size and writer limits, an enabled filter except Development's
// contract-mandated nil), and each preset must redact its domain tokens plus
// the shared credential baseline.
func TestSecurityPresetSurface(t *testing.T) {
	type filterCase struct {
		name             string
		input            string
		shouldNotContain string
	}

	// Password redaction is common to the basic, full and extras-extended
	// pattern sets, so it doubles as a baseline case for every filtered preset.
	credentialBaseline := []filterCase{
		{"password baseline", "password=secret123", "secret123"},
	}

	presets := []struct {
		name      string
		config    *SecurityConfig
		filterNil bool // Development explicitly ships no filter
		cases     []filterCase
	}{
		{"HealthcareConfig", HealthcareConfig(), false, []filterCase{
			{"NPI with context", "provider_id=1234567890", "1234567890"},
			{"MRN with context", "mrn=PATIENT123456", "PATIENT123456"},
			{"Patient ID with context", "patient_id=AB12345678", "AB12345678"},
			{"password in healthcare", "password=healthsecret123", "healthsecret123"},
		}},
		{"FinancialConfig", FinancialConfig(), false, []filterCase{
			{"CVV with context", "cvv=123", "123"},
			{"account number with context", "account_number=12345678901", "12345678901"},
			{"bank account with context", "bank_account=98765432100", "98765432100"},
			{"credit card in financial", "card=4532-0151-1283-0366", "4532-0151-1283-0366"},
			{"password in financial", "password=financesecret", "financesecret"},
		}},
		{"GovernmentConfig", GovernmentConfig(), false, []filterCase{
			{"passport with context", "passport_number=123456789", "123456789"},
			{"driver license with context", "driver_license=AB1234567", "AB1234567"},
			{"case number with context", "case_number=CASE12345", "CASE12345"},
			{"password in government", "password=govsecret", "govsecret"},
		}},
		{"DefaultSecurityConfig", DefaultSecurityConfig(), false, credentialBaseline},
		{"SecurityConfigForLevel(Development)", SecurityConfigForLevel(SecurityLevelDevelopment), true, nil},
		{"SecurityConfigForLevel(Basic)", SecurityConfigForLevel(SecurityLevelBasic), false, credentialBaseline},
		{"SecurityConfigForLevel(Standard)", SecurityConfigForLevel(SecurityLevelStandard), false, credentialBaseline},
		{"SecurityConfigForLevel(Strict)", SecurityConfigForLevel(SecurityLevelStrict), false, credentialBaseline},
		{"SecurityConfigForLevel(Paranoid)", SecurityConfigForLevel(SecurityLevelParanoid), false, credentialBaseline},
	}

	for _, p := range presets {
		t.Run(p.name, func(t *testing.T) {
			if p.config == nil {
				t.Fatalf("%s should not return nil", p.name)
			}
			if p.config.MaxMessageSize <= 0 {
				t.Errorf("%s should have MaxMessageSize > 0", p.name)
			}
			if p.config.MaxWriters <= 0 {
				t.Errorf("%s should have MaxWriters > 0", p.name)
			}
			if p.filterNil {
				// Development disables filtering by contract: config present, filter nil.
				if p.config.SensitiveFilter != nil {
					t.Errorf("%s should ship no sensitive filter, got one", p.name)
				}
				return
			}
			if p.config.SensitiveFilter == nil {
				t.Fatalf("%s should have a sensitive filter", p.name)
			}
			if !p.config.SensitiveFilter.IsEnabled() {
				t.Errorf("%s filter should be enabled", p.name)
			}

			for _, c := range p.cases {
				t.Run(c.name, func(t *testing.T) {
					result := p.config.SensitiveFilter.Filter(c.input)
					if strings.Contains(result, c.shouldNotContain) {
						t.Errorf("%s should filter %q, got: %s", p.name, c.shouldNotContain, result)
					}
				})
			}
		})
	}
}

func TestSecurityConfigClone(t *testing.T) {
	// SecurityConfig clone contract (scalar-field
	// independence on DefaultSecurityConfig) and the former
	// TestSecurityConfigCloning (filter independence on HealthcareConfig) into
	// one parameterized check across every preset: Clone() must deep-copy both
	// the scalar fields and the SensitiveFilter.
	presets := []struct {
		name   string
		config *SecurityConfig
	}{
		{"DefaultSecurityConfig", DefaultSecurityConfig()},
		{"HealthcareConfig", HealthcareConfig()},
		{"FinancialConfig", FinancialConfig()},
		{"GovernmentConfig", GovernmentConfig()},
	}
	for _, p := range presets {
		t.Run(p.name, func(t *testing.T) {
			clone := p.config.Clone()
			if clone == nil {
				t.Fatal("Clone should not return nil")
			}
			if clone.SensitiveFilter == nil {
				t.Fatal("Clone should preserve the sensitive filter")
			}

			// Scalar-field independence.
			originalMax := p.config.MaxMessageSize
			clone.MaxMessageSize = 999
			if p.config.MaxMessageSize != originalMax {
				t.Error("Modifying clone's scalar field should not affect original")
			}

			// Filter independence: adding a pattern to the clone must not change
			// the original's pattern count.
			originalCount := p.config.SensitiveFilter.PatternCount()
			_ = clone.SensitiveFilter.AddPattern(`test_pattern_clone=\w+`) // no meaningful recovery for a test call
			if p.config.SensitiveFilter.PatternCount() != originalCount {
				t.Error("Modifying clone's filter should not affect original")
			}
		})
	}
}

// TestFilterCacheBoundaries covers the filter result cache's safety limits
// directly: a zero-value filter's cacheResult is safe, long inputs are never
// cached (hash collision defense), and the direct-mapped slot table bounds
// itself by overwriting instead of growing.
func TestFilterCacheBoundaries(t *testing.T) {
	t.Run("zero-value filter cacheResult is safe", func(t *testing.T) {
		f := &SensitiveDataFilter{}
		f.cacheResult(1, "input", "result", time.Now()) // must not panic
	})

	t.Run("long inputs are never cached", func(t *testing.T) {
		f := newSensitiveDataFilterWithPatterns(nil, nil, emptyFilterTimeout)
		long := strings.Repeat("a", cacheInputMaxLen+1)
		f.cacheResult(2, long, "r", time.Now())

		if cached := filterCacheLen(f); cached != 0 {
			t.Errorf("input of %d bytes was cached, want skipped (cache len %d)", len(long), cached)
		}
	})

	t.Run("slot table is bounded, not growing", func(t *testing.T) {
		f := newSensitiveDataFilterWithPatterns(nil, nil, emptyFilterTimeout)
		// Consecutive hashes i fill slots i&1023: after filterCacheSlots+32
		// distinct inputs the first 32 slots have been overwritten, so exactly
		// filterCacheSlots entries remain — the direct-mapped bound.
		n := filterCacheSlots + 32
		for i := 0; i < n; i++ {
			f.cacheResult(uint64(i), fmt.Sprintf("input-%d", i), "r", time.Now())
		}

		if cached := filterCacheLen(f); cached != filterCacheSlots {
			t.Errorf("cache holds %d entries after %d inserts, want bounded at %d", cached, n, filterCacheSlots)
		}
	})

	t.Run("colliding hash overwrites its slot", func(t *testing.T) {
		f := newSensitiveDataFilterWithPatterns(nil, nil, emptyFilterTimeout)
		f.cacheResult(7, "first", "r1", time.Now())
		f.cacheResult(7, "second", "r2", time.Now())

		if cached := filterCacheLen(f); cached != 1 {
			t.Errorf("cache holds %d entries for one slot, want 1 (last writer wins)", cached)
		}
	})
}

// filterCacheLen counts the occupied slots of the direct-mapped cache. Test
// helper for asserting cache capacity behavior.
func filterCacheLen(f *SensitiveDataFilter) (n int) {
	table := f.slotsPtr.Load()
	if table == nil {
		return 0
	}
	for i := range table {
		if table[i].Load() != nil {
			n++
		}
	}
	return n
}

// boomStringer is a fmt.Stringer whose String method panics — simulating a
// misbehaving user type inside a logged structure.
type boomStringer struct{}

func (boomStringer) String() string { panic("boom") }

// TestFilterValueRecursiveStringerPanicFailClosed pins the fail-CLOSED
// behavior of a panicking Stringer inside a filtered structure. The struct
// fast path used to call v.String() directly; the panic then unwound to
// FilterValueRecursive's coarse recover, whose fallback returns the ENTIRE
// structure unfiltered — a "password"-keyed sibling entry bypassed redaction
// (fail-open). The panic-safe helper now degrades only the panicking value to
// a placeholder while the rest of the structure stays filtered.
func TestFilterValueRecursiveStringerPanicFailClosed(t *testing.T) {
	f := DefaultSecurityConfig().SensitiveFilter

	value := map[string]any{
		"password": "hunter2-secret-value",
		"note":     boomStringer{},
	}
	got := f.FilterValueRecursive("data", value)
	rendered := fmt.Sprintf("%v", got)
	if strings.Contains(rendered, "hunter2-secret-value") {
		t.Errorf("fail-open redaction bypass: sensitive field leaked around panicking Stringer: %q", rendered)
	}
}

// TestFilterValueRecursiveStringerAndErrorFastPathFiltered pins the AD-002 M2
// fix: the Stringer/error render fast path must still run pattern filtering,
// so credentials emitted by a healthy Stringer or error cannot bypass
// redaction, while clean rendered text passes through unchanged.
func TestFilterValueRecursiveStringerAndErrorFastPathFiltered(t *testing.T) {
	filter := DefaultSecurityConfig().SensitiveFilter

	v := filter.FilterValueRecursive("note", credLeakStringer{})
	if s := fmt.Sprint(v); strings.Contains(s, "sup3rs3cret") {
		t.Fatalf("credentials leaked through Stringer fast path: %s", s)
	}

	v2 := filter.FilterValueRecursive("conn_err", errors.New("dsn=postgres://admin:sup3rs3cret@db/pay"))
	if s := fmt.Sprint(v2); strings.Contains(s, "sup3rs3cret") {
		t.Fatalf("credentials leaked through error fast path: %s", s)
	}
	if s := fmt.Sprint(v2); !strings.Contains(s, "dsn=") {
		t.Fatalf("error rendering lost by the sweep: %s", s)
	}
	// A rendering with no pattern-matching shape passes through as its message
	// text — the sweep decides by pattern, it does not blank every error.
	v2b := filter.FilterValueRecursive("conn_err", errors.New("connection refused"))
	if s := fmt.Sprint(v2b); s != "connection refused" {
		t.Fatalf("benign error message altered: %q", s)
	}

	v3 := filter.FilterValueRecursive("note", cleanRenderStringer{})
	if s := fmt.Sprint(v3); s != "plain renderable text" {
		t.Fatalf("clean Stringer value altered: %q", s)
	}
}

// credLeakStringer renders an embedded credential DSN — the shape of a
// healthy Stringer whose output happens to contain secrets.
type credLeakStringer struct{}

func (credLeakStringer) String() string {
	return "mysql://admin:sup3rs3cret@db.prod:3306/paydb"
}

// cleanRenderStringer renders text without sensitive content.
type cleanRenderStringer struct{}

func (cleanRenderStringer) String() string { return "plain renderable text" }

// TestCredentialKeywordPreGateSeparatorForms pins that the digit-less
// separator spellings of credential keywords reach the regex filter. The
// password/token patterns match digit-less values, so the
// couldContainSensitiveData hard pre-gate can only admit them through the
// credential-keyword list — which lacked "pwd" and "api-key" while the
// patterns accepted them, so these messages were returned unchanged without
// any regex ever running.
func TestCredentialKeywordPreGateSeparatorForms(t *testing.T) {
	f := DefaultSecurityConfig().SensitiveFilter

	inputs := []string{
		"pwd: hunterXX",        // no digits: only the keyword can pass the pre-gate
		"api-key: abcdefghXYZ", // ditto; api_key/apikey were listed, api-key was not
	}
	for _, in := range inputs {
		if got := f.Filter(in); got == in {
			t.Errorf("Filter(%q) returned input unchanged — credential keyword missing from pre-gate", in)
		}
	}
}

// ============================================================================
// Rate Limiting (public configuration surface) — GEN-001
// ============================================================================

// TestRateLimitConfigPublicSurface pins the exported rate-limit configuration
// surface: SecurityConfig.RateLimitConfig was previously typed
// *internal.RateLimitConfig — publicly visible but unconstructible outside
// the module. The RateLimitConfig alias and DefaultRateLimitConfig must make
// it externally usable.
func TestRateLimitConfigPublicSurface(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	if cfg == nil {
		t.Fatal("DefaultRateLimitConfig() = nil, want non-nil")
	}
	if cfg.MaxMessagesPerSecond != 10000 || cfg.MaxBytesPerSecond != 10*1024*1024 ||
		cfg.BurstSize != 1000 || cfg.Strategy != RateLimitStrategyDrop || cfg.SamplingRate != 100 {
		t.Errorf("DefaultRateLimitConfig() = %+v, want documented defaults", cfg)
	}

	// External-style construction via struct literal.
	custom := &RateLimitConfig{
		MaxMessagesPerSecond: 5,
		Strategy:             RateLimitStrategySample,
		SamplingRate:         2,
	}
	if custom.Strategy != RateLimitStrategySample || custom.MaxMessagesPerSecond != 5 {
		t.Errorf("custom RateLimitConfig = %+v", custom)
	}

	// SecurityConfig.Clone must deep-copy the rate limit config.
	sc := DefaultSecurityConfig()
	sc.RateLimitConfig = custom
	clone := sc.Clone()
	if clone.RateLimitConfig == sc.RateLimitConfig {
		t.Fatal("SecurityConfig.Clone() aliased RateLimitConfig instead of deep-copying")
	}
	if clone.RateLimitConfig.MaxMessagesPerSecond != 5 || clone.RateLimitConfig.Strategy != RateLimitStrategySample {
		t.Errorf("cloned RateLimitConfig = %+v, want field values preserved", clone.RateLimitConfig)
	}
}

// TestRateLimitConfigWiringDropsMessages verifies end-to-end that a configured
// RateLimitConfig actually gates the log path: New wires it into the internal
// RateLimiter and over-limit messages are dropped.
func TestRateLimitConfigWiringDropsMessages(t *testing.T) {
	w := &countWriter{}

	cfg := DefaultConfig()
	cfg.Security.RateLimitConfig = &RateLimitConfig{
		MaxMessagesPerSecond: 10,
		BurstSize:            0,
		Strategy:             RateLimitStrategyDrop,
	}
	cfg.Targets = []OutputTarget{CustomOutput(w)}

	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = logger.Close() }()

	const total = 100
	for i := 0; i < total; i++ {
		logger.Info("flood")
	}

	// All calls complete within one or two wall-clock seconds: the per-second
	// budget (10) may refill once on a boundary crossing, but the vast
	// majority of the 100 messages must be dropped.
	if n := w.n.Load(); n >= total {
		t.Fatalf("rate limiter did not drop any message: %d/%d written", n, total)
	} else if n < 10 {
		t.Errorf("expected at least the per-second budget (10) to pass, got %d", n)
	}
}

// TestSensitiveDataFilterBoundary pins nil-receiver safety and the pattern
// add/count/clear contracts of SensitiveDataFilter.
func TestSensitiveDataFilterBoundary(t *testing.T) {
	t.Run("AddPattern/AddPatterns on nil filter", func(t *testing.T) {
		var f *SensitiveDataFilter
		if err := f.AddPattern("test"); !errors.Is(err, ErrNilFilter) {
			t.Errorf("nil AddPattern() = %v, want ErrNilFilter", err)
		}
		if err := f.AddPatterns("test"); !errors.Is(err, ErrNilFilter) {
			t.Errorf("nil AddPatterns() = %v, want ErrNilFilter", err)
		}
	})

	t.Run("AddPattern empty and too long", func(t *testing.T) {
		f := NewSensitiveDataFilter()
		if err := f.AddPattern(""); !errors.Is(err, ErrEmptyPattern) {
			t.Errorf("AddPattern('') = %v, want ErrEmptyPattern", err)
		}
		longPattern := strings.Repeat("a", 10001)
		if err := f.AddPattern(longPattern); !errors.Is(err, ErrPatternTooLong) {
			t.Errorf("AddPattern(too long) = %v, want ErrPatternTooLong", err)
		}
	})

	t.Run("AddPattern invalid regex", func(t *testing.T) {
		// Former standalone TestInvalidPattern.
		f := NewSensitiveDataFilter()
		if err := f.AddPattern(`[invalid(`); !errors.Is(err, ErrInvalidPattern) {
			t.Errorf("AddPattern(invalid regex) = %v, want ErrInvalidPattern", err)
		}
	})

	t.Run("AddPatterns fails on first invalid pattern", func(t *testing.T) {
		// Former standalone TestAddPatternsWithInvalid.
		f := NewSensitiveDataFilter()
		err := f.AddPatterns(`valid_pattern=\w+`, `[invalid(`, `another_valid=\d+`)
		if !errors.Is(err, ErrPatternFailed) || !errors.Is(err, ErrInvalidPattern) {
			t.Errorf("AddPatterns(one invalid) = %v, want ErrPatternFailed wrapping ErrInvalidPattern", err)
		}
	})

	t.Run("AddPatterns skips empty", func(t *testing.T) {
		f := NewSensitiveDataFilter()
		initial := f.PatternCount()
		if err := f.AddPatterns("", "valid_pattern_test", ""); err != nil {
			t.Errorf("AddPatterns() error: %v", err)
		}
		if f.PatternCount() != initial+1 {
			t.Errorf("PatternCount() = %d, want %d+1", f.PatternCount(), initial)
		}
	})

	t.Run("nil receiver accessors are safe", func(t *testing.T) {
		var f *SensitiveDataFilter
		if f.PatternCount() != 0 {
			t.Error("nil PatternCount() should be 0")
		}
		if f.IsEnabled() {
			t.Error("nil IsEnabled() should be false")
		}
		f.Enable()  // Should not panic
		f.Disable() // Should not panic
	})

	t.Run("ClearPatterns", func(t *testing.T) {
		f := NewSensitiveDataFilter()
		f.ClearPatterns()
		if f.PatternCount() != 0 {
			t.Errorf("PatternCount() after Clear = %d, want 0", f.PatternCount())
		}
	})
}

// TestFilterPerformanceMetrics pins the filter performance counters: totals,
// redaction tracking and average latency.
func TestFilterPerformanceMetrics(t *testing.T) {
	t.Run("GetFilterStats returns metrics", func(t *testing.T) {
		filter := newBasicSensitiveDataFilter()

		filter.Filter("hello world")
		filter.Filter("password=secret123")
		filter.Filter("normal text")

		stats := filter.GetFilterStats()

		if stats.TotalFiltered != 3 {
			t.Errorf("Expected TotalFiltered=3, got %d", stats.TotalFiltered)
		}
		if stats.PatternCount == 0 {
			t.Error("Expected PatternCount > 0")
		}
		if !stats.Enabled {
			t.Error("Expected Enabled=true")
		}
	})

	t.Run("redactions are tracked", func(t *testing.T) {
		filter := newBasicSensitiveDataFilter()

		filter.Filter("password=test123")
		filter.Filter("normal text without sensitive data")

		stats := filter.GetFilterStats()

		if stats.TotalFiltered != 2 {
			t.Errorf("Expected TotalFiltered=2, got %d", stats.TotalFiltered)
		}
		if stats.TotalRedactions < 1 {
			t.Errorf("Expected TotalRedactions >= 1, got %d", stats.TotalRedactions)
		}
	})

	t.Run("average latency is calculated", func(t *testing.T) {
		filter := newBasicSensitiveDataFilter()

		for range 100 {
			filter.Filter("test message with some content")
		}

		stats := filter.GetFilterStats()

		if stats.TotalFiltered != 100 {
			t.Errorf("Expected TotalFiltered=100, got %d", stats.TotalFiltered)
		}
		if stats.AverageLatency == 0 {
			t.Error("Expected AverageLatency > 0")
		}
	})
}

// ============================================================================
// FILTER BEHAVIOR TABLE
// ============================================================================

// TestSensitiveDataFilter pins redaction behavior of the full and basic
// filters across credential, token, card, email and clean inputs.
func TestSensitiveDataFilter(t *testing.T) {
	tests := []struct {
		name     string
		filter   *SensitiveDataFilter
		input    string
		contains string
	}{
		// Full filter
		{"full/password", NewSensitiveDataFilter(), "password=secret123", "[REDACTED]"},
		{"full/api_key", NewSensitiveDataFilter(), "api_key=sk-1234567890", "[REDACTED]"},
		{"full/credit_card", NewSensitiveDataFilter(), "card number: 4532015112830366", "[REDACTED]"},
		{"full/email", NewSensitiveDataFilter(), "email: user@example.com", "[REDACTED]"},
		{"full/normal_text", NewSensitiveDataFilter(), "hello world", "hello world"},
		// Basic filter
		{"basic/password", newBasicSensitiveDataFilter(), "password=secret123", "[REDACTED]"},
		{"basic/token", newBasicSensitiveDataFilter(), "token=abc123xyz", "[REDACTED]"},
		{"basic/api_key", newBasicSensitiveDataFilter(), "api_key=sk-1234567890", "[REDACTED]"},
		{"basic/normal_text", newBasicSensitiveDataFilter(), "username=john_doe", "username=john_doe"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if result := tt.filter.Filter(tt.input); !strings.Contains(result, tt.contains) {
				t.Errorf("Expected %q in result, got: %s", tt.contains, result)
			}
		})
	}
}

// TestHookOnFilterFiresOnRedaction verifies that the previously-never-triggered
// HookOnFilter event now fires when sensitive data is redacted, carrying the
// redacted field's key (never its value).
func TestHookOnFilterFiresOnRedaction(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Level = LevelInfo
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Security = DefaultSecurityConfig()

	var fired int
	var seenKey string

	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	_ = logger.AddHook(HookOnFilter, func(ctx context.Context, h *HookContext) error { // no meaningful recovery for a test call
		fired++
		if h.Metadata != nil {
			if k, ok := h.Metadata["field"].(string); ok {
				seenKey = k
			}
		}
		return nil
	})

	// "password" is a sensitive key → its value is redacted → HookOnFilter fires.
	logger.InfoWith("login attempt", String("password", "secret123"))
	// Non-sensitive content → no redaction → hook must not fire.
	logger.InfoWith("plain message", String("user", "alice"))
	_ = logger.Close() // best-effort cleanup

	if fired != 1 {
		t.Fatalf("HookOnFilter fired %d time(s), want 1 (once for the redacted field)", fired)
	}
	if seenKey != "password" {
		t.Errorf("HookOnFilter metadata field = %q, want %q", seenKey, "password")
	}
	// The sensitive value must never reach the output.
	if strings.Contains(buf.String(), "secret123") {
		t.Error("redacted value leaked to the output")
	}
}

// ============================================================================
// SECURITY LEVELS
// ============================================================================

// TestSecurityLevelString pins the SecurityLevel String() table including
// the unknown-value fallback.
func TestSecurityLevelString(t *testing.T) {
	tests := []struct {
		level    SecurityLevel
		expected string
	}{
		{SecurityLevelDevelopment, "Development"},
		{SecurityLevelBasic, "Basic"},
		{SecurityLevelStandard, "Standard"},
		{SecurityLevelStrict, "Strict"},
		{SecurityLevelParanoid, "Paranoid"},
		{SecurityLevel(999), "Unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			if got := tt.level.String(); got != tt.expected {
				t.Errorf("SecurityLevel(%d).String() = %q, want %q", tt.level, got, tt.expected)
			}
		})
	}
}

// ============================================================================
// FILTER LIFECYCLE
// ============================================================================

// TestSensitiveFilterClose pins the post-Close pass-through contract.
func TestSensitiveFilterClose(t *testing.T) {
	filter := NewSensitiveDataFilter()
	filter.Enable()

	// Filter should work before close
	if result := filter.Filter("password=secret"); !strings.Contains(result, "[REDACTED]") {
		t.Error("Filter should redact before close")
	}

	if completed := filter.Close(); !completed {
		t.Log("Close did not complete within timeout")
	}

	// Filter should pass through after close
	if result := filter.Filter("password=secret"); strings.Contains(result, "[REDACTED]") {
		t.Error("Filter should not redact after close")
	}
}

// TestSensitiveFilterNilReceiver pins nil-receiver safety of the lifecycle
// accessors.
func TestSensitiveFilterNilReceiver(t *testing.T) {
	var filter *SensitiveDataFilter
	if !filter.Close() {
		t.Error("Close on nil should return true")
	}
	if !filter.WaitForGoroutines(time.Second) {
		t.Error("WaitForGoroutines on nil should return true")
	}
	if count := filter.ActiveGoroutineCount(); count != 0 {
		t.Errorf("ActiveGoroutineCount on nil = %d, want 0", count)
	}
}

// TestSecurityFilterEnableDisable pins the Enable/Disable switch and its
// effect on redaction.
func TestSecurityFilterEnableDisable(t *testing.T) {
	filter := NewSensitiveDataFilter()

	t.Run("Enable", func(t *testing.T) {
		filter.Disable()
		filter.Enable()

		if !filter.IsEnabled() {
			t.Error("Filter should be enabled after Enable()")
		}
	})

	t.Run("Disable", func(t *testing.T) {
		filter.Enable()
		filter.Disable()

		if filter.IsEnabled() {
			t.Error("Filter should be disabled after Disable()")
		}
	})

	t.Run("IsEnabled", func(t *testing.T) {
		filter.Enable()
		if !filter.IsEnabled() {
			t.Error("IsEnabled() should return true when enabled")
		}

		filter.Disable()
		if filter.IsEnabled() {
			t.Error("IsEnabled() should return false when disabled")
		}
	})

	t.Run("FilterRespectsEnableDisable", func(t *testing.T) {
		filter.Enable()
		if result := filter.Filter("password=secret123"); !strings.Contains(result, "[REDACTED]") {
			t.Error("Enabled filter should redact")
		}

		filter.Disable()
		result := filter.Filter("password=secret123")
		if strings.Contains(result, "[REDACTED]") {
			t.Error("Disabled filter should not redact")
		}
		if result != "password=secret123" {
			t.Errorf("Disabled filter should return original, got %s", result)
		}
	})
}

// TestFilterCacheTwoPhaseInsert pins the hash-staged cache insert: the first
// sighting of a message stages only its hash (no cache entry), the second
// sighting inserts the full entry, and the third hits. Filtering itself must
// produce the identical redaction on every sighting — staging defers only
// the caching, never the filter.
func TestFilterCacheTwoPhaseInsert(t *testing.T) {
	filter := newBasicSensitiveDataFilter()
	msg := "password=stage-1-unique"
	before := filter.GetFilterStats().CacheHits

	// 1st sighting: pipeline runs; nothing cached, so no hit.
	if got := filter.Filter(msg); !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("1st sighting: got %q, want redaction", got)
	}
	hits1 := filter.GetFilterStats().CacheHits
	if hits1 != before {
		t.Fatalf("1st sighting must not hit the cache: hits %d, want %d", hits1, before)
	}

	// 2nd sighting: promotes to a full cache entry — still a miss.
	if got := filter.Filter(msg); !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("2nd sighting: got %q, want redaction", got)
	}
	hits2 := filter.GetFilterStats().CacheHits
	if hits2 != before {
		t.Fatalf("2nd sighting must still miss: hits %d, want %d", hits2, before)
	}

	// 3rd sighting: entry is in place — hit.
	if got := filter.Filter(msg); !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("3rd sighting: got %q, want redaction", got)
	}
	if hits3 := filter.GetFilterStats().CacheHits; hits3 != before+1 {
		t.Fatalf("3rd sighting must hit the cache: hits %d, want %d", hits3, before+1)
	}
}

// TestFilterCacheStagingConcurrent drives the staged-insert path under
// concurrent unique-message traffic so the race detector covers the
// seen-hash staging stores and promotions.
func TestFilterCacheStagingConcurrent(t *testing.T) {
	filter := newBasicSensitiveDataFilter()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				msg := fmt.Sprintf("password=g%d-%d", id, i)
				if got := filter.Filter(msg); !strings.Contains(got, "[REDACTED]") {
					t.Errorf("input %q: got %q, want redaction", msg, got)
				}
			}
		}(g)
	}
	wg.Wait()
}

// TestFilterCacheStagingAfterPatternMutation verifies a pattern mutation
// invalidates both the cached entries and the staged hashes: a result cached
// clean before AddPattern must be recomputed with the new pattern set.
func TestFilterCacheStagingAfterPatternMutation(t *testing.T) {
	filter := newBasicSensitiveDataFilter()
	msg := "account ref 42 marker"

	// Warm through both sighting phases: result is clean under basic patterns.
	for i := 0; i < 3; i++ {
		if got := filter.Filter(msg); got != msg {
			t.Fatalf("sighting %d: got %q, want unchanged %q", i+1, got, msg)
		}
	}

	if err := filter.AddPattern(`(?i)marker`); err != nil {
		t.Fatalf("AddPattern() error: %v", err)
	}
	if got := filter.Filter(msg); !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("after AddPattern: got %q, want redaction — stale cache reused", got)
	}
}

// ============================================================================
// FUZZ TARGETS
// ============================================================================

// FuzzSanitizeControlChars tests the control character sanitization with random inputs.
func FuzzSanitizeControlChars(f *testing.F) {
	// Seed corpus with known test cases
	f.Add("hello world")
	f.Add("hello\nworld")
	f.Add("hello\rworld")
	f.Add("hello\tworld")
	f.Add("test\x00null")
	f.Add("\x1b[31mcolor\x1b[0m")
	f.Add("\u200Bzero-width")
	f.Add("\u202Ertl-override")
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {
		result := internal.SanitizeControlChars(input)

		// Result should never contain raw control characters (except tab)
		for i, r := range result {
			if r < 32 && r != '\t' {
				t.Errorf("Result contains unescaped control character at index %d: %d", i, r)
			}
		}

		// Result should never contain ANSI escape sequences
		if strings.Contains(result, "\x1b[") {
			t.Error("Result should not contain ANSI CSI sequences")
		}
		if strings.Contains(result, "\x1b]") {
			t.Error("Result should not contain ANSI OSC sequences")
		}

		// Result should never contain null bytes
		if strings.Contains(result, "\x00") {
			t.Error("Result should not contain null bytes")
		}

		// Result should never contain Unicode control characters
		if strings.ContainsAny(result, "\u200B\u200C\u200D\u200E\u200F\u2028\u2029\u202A\u202B\u202C\u202D\u202E\uFEFF") {
			t.Error("Result should not contain Unicode control characters")
		}

		// Result should not panic or crash
		_ = len(result)
	})
}

// FuzzValidateAndSecurePath tests path validation with random inputs.
func FuzzValidateAndSecurePath(f *testing.F) {
	// Seed corpus with valid and invalid paths
	f.Add("logs/app.log")
	f.Add("../etc/passwd")
	f.Add("test\x00.log")
	f.Add("%2e%2e%2fsecret")
	f.Add("")
	f.Add("normal_file.txt")
	f.Add("/var/log/application.log")

	f.Fuzz(func(t *testing.T, path string) {
		// Limit path length to avoid excessive memory usage
		if len(path) > 4096 {
			path = path[:4096]
		}

		result, err := internal.ValidateAndSecurePath(
			path, 4096,
			ErrEmptyFilePath,
			ErrNullByte,
			ErrPathTooLong,
			ErrPathTraversal,
			ErrInvalidPath,
			ErrOverlongEncoding,
		)

		if err != nil {
			// Error is expected for malicious paths
			return
		}

		// If no error, result should be a clean path
		if result == "" && path != "" {
			t.Error("Non-empty valid path should return non-empty result")
		}

		// Result should not contain null bytes
		if strings.Contains(result, "\x00") {
			t.Error("Validated path should not contain null bytes")
		}

		// Result should not contain path traversal
		if strings.Contains(result, "..") {
			t.Error("Validated path should not contain path traversal")
		}
	})
}

// FuzzSensitiveDataFilter tests the sensitive data filter with random inputs.
func FuzzSensitiveDataFilter(f *testing.F) {
	// Initialize patterns
	internal.InitPatterns()

	// Create filter
	filter := newBasicSensitiveDataFilter()

	// Seed corpus with various inputs
	f.Add("hello world")
	f.Add("password=secret123")
	f.Add("api_key=sk-1234567890abcdef")
	f.Add("card=4532-0151-1283-0366")
	f.Add("email=test@example.com")
	f.Add("phone=+1-415-555-2671")
	f.Add("")
	f.Add(strings.Repeat("a", 10000)) // Large input

	f.Fuzz(func(t *testing.T, input string) {
		// Limit input size to avoid timeout
		if len(input) > 100000 {
			input = input[:100000]
		}

		result := filter.Filter(input)

		// Result should not be empty unless input was filtered to nothing
		if result == "" && len(input) > 0 {
			// This is acceptable for inputs that are entirely sensitive data
			return
		}

		// Result should not contain common sensitive data patterns
		// Note: We don't check for the actual sensitive values because they may
		// appear in benign contexts. We just ensure the function doesn't panic.

		// Most importantly, the function should not panic
		_ = len(result)
	})
}

// FuzzFilterFieldValue tests field value filtering with random key-value pairs.
func FuzzFilterFieldValue(f *testing.F) {
	filter := newBasicSensitiveDataFilter()

	// Seed corpus
	f.Add("username", "john_doe")
	f.Add("password", "secret123")
	f.Add("api_key", "sk-test123")
	f.Add("normal_field", "normal_value")
	f.Add("", "")
	f.Add("count", "12345")

	f.Fuzz(func(t *testing.T, key, value string) {
		// Limit input size
		if len(key) > 256 {
			key = key[:256]
		}
		if len(value) > 10000 {
			value = value[:10000]
		}

		result := filter.FilterFieldValue(key, value)

		// Sensitive keys must always be fully redacted: FilterFieldValue returns
		// "[REDACTED]" whenever IsSensitiveKey(key) holds and the value is a
		// string, so this is a deterministic invariant, not a heuristic.
		if internal.IsSensitiveKey(key) {
			if str, ok := result.(string); ok && str != "[REDACTED]" {
				t.Errorf("sensitive key %q was not redacted: %q", key, str)
			}
		}

		// Function should not panic
		_ = result
	})
}

// ============================================================================
// VALUE-SHAPE COVERAGE REGRESSION TESTS
//
// The filtering pre-pass historically tripped only on FieldTypeString values
// and IsComplexValue Any-kind values, which let several real-world shapes skip
// the pattern sweep entirely: a plain string boxed in dd.Any, error/Stringer
// renderings, pointer dereferences, named string types, and []byte content.
// These tests pin that every shape now reaches the sweep, on both the direct
// filter units and the end-to-end logger path.
// ============================================================================

// namedSQLValue mirrors the common `type X string` idiom that carries
// credentials-shaped text (a raw query, a DSN fragment).
type namedSQLValue string

type namedTokenCount int32

func (n namedTokenCount) String() string { return "password=hunter2-count" }

type secretStringer struct{}

func (secretStringer) String() string { return "connect ok: password=hunter2" }

func TestFilterNamedStringSweptRecursive(t *testing.T) {
	filter := newBasicSensitiveDataFilter()

	got, changed := filter.filterValueRecursiveTracking("sql", namedSQLValue("SELECT 1; password='hunter2'"))
	if !changed {
		t.Fatalf("named string value not reported as redacted: %v", got)
	}
	if s, ok := got.(string); !ok || strings.Contains(s, "hunter2") {
		t.Errorf("named string leaked secret: %v", got)
	}
}

func TestFilterScalarStringerSweptRecursive(t *testing.T) {
	filter := newBasicSensitiveDataFilter()

	got, changed := filter.filterValueRecursiveTracking("counter", namedTokenCount(7))
	if !changed {
		t.Fatalf("named scalar Stringer rendering not swept: %v", got)
	}
	if s, ok := got.(string); !ok || strings.Contains(s, "hunter2") {
		t.Errorf("Stringer rendering leaked secret: %v", got)
	}
}

func TestFilterByteSliceSweptRecursive(t *testing.T) {
	filter := newBasicSensitiveDataFilter()

	t.Run("raw text secret in bytes", func(t *testing.T) {
		got, changed := filter.filterValueRecursiveTracking("dump", []byte("payload password=hunter2 tail"))
		if !changed {
			t.Fatalf("raw []byte secret not swept: %v", got)
		}
		if s, ok := got.(string); !ok || strings.Contains(s, "hunter2") {
			t.Errorf("[]byte raw secret leaked: %v", got)
		}
	})

	t.Run("base64-rendered secret in bytes", func(t *testing.T) {
		// "4532015112830366" is valid base64 AND a card-number match: bytes that
		// encode to it are exactly what a JSON encoder emits for this shape.
		blob, err := base64.StdEncoding.DecodeString("4532015112830366")
		if err != nil {
			t.Fatalf("test precondition broken: %v", err)
		}
		got, changed := filter.filterValueRecursiveTracking("blob", blob)
		if !changed {
			t.Fatalf("base64-rendered []byte secret not swept: %v", got)
		}
		if s, ok := got.(string); !ok || strings.Contains(s, "4532015112830366") {
			t.Errorf("[]byte base64 secret leaked: %v", got)
		}
	})
}

func TestFilterMapKeyRedactedRecursive(t *testing.T) {
	filter := newBasicSensitiveDataFilter()

	m := map[string]string{"4532015112830366": "primary card", "label": "ok"}
	got, changed := filter.filterValueRecursiveTracking("cards", m)
	if !changed {
		t.Fatalf("secret-bearing map key not reported as redacted: %v", got)
	}
	out, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("= %T, want map[string]any", got)
	}
	if _, leaked := out["4532015112830366"]; leaked {
		t.Errorf("secret survived as a map key: %v", out)
	}
	if out["label"] != "ok" {
		t.Errorf("clean key/value pair corrupted: %v", out)
	}
	if _, redacted := out["[REDACTED]"]; !redacted && !keyWasRedacted(out) {
		t.Errorf("redacted key missing from output: %v", out)
	}
}

func keyWasRedacted(out map[string]any) bool {
	for k := range out {
		if strings.Contains(k, "[REDACTED]") {
			return true
		}
	}
	return false
}

// TestFilterValueShapesEndToEnd drives the shapes through a real logger so the
// pre-pass gate (not just the recursive walk) is covered.
func TestFilterValueShapesEndToEnd(t *testing.T) {
	tests := []struct {
		name string
		log  func(l *Logger)
	}{
		{"any plain string", func(l *Logger) {
			l.InfoWith("memo", Any("blob", "password=hunter2"))
		}},
		{"error value", func(l *Logger) {
			l.ErrorWith("db failed", Any("err", errors.New("dsn=postgres://admin:hunter2@db/pay")))
		}},
		{"stringer struct", func(l *Logger) {
			l.InfoWith("conn", Any("detail", secretStringer{}))
		}},
		{"named string", func(l *Logger) {
			l.InfoWith("query", Any("sql", namedSQLValue("SELECT 1; password='hunter2'")))
		}},
		{"string pointer", func(l *Logger) {
			ptrSecret := "password=hunter2"
			l.InfoWith("ptr", Any("memo", &ptrSecret))
		}},
		{"named scalar stringer", func(l *Logger) {
			l.InfoWith("stat", Any("counter", namedTokenCount(7)))
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf strings.Builder
			logger := newSecurityRedactionLogger(t, &buf)
			defer func() { _ = logger.Close() }() // best-effort cleanup

			tt.log(logger)

			if out := buf.String(); strings.Contains(out, "hunter2") {
				t.Errorf("secret leaked in output: %s", out)
			}
			if out := buf.String(); !strings.Contains(out, "[REDACTED]") {
				t.Errorf("redaction marker missing from output: %s", out)
			}
		})
	}
}

// TestFilterBudgetPreflightWideContainer pins the wide-container preflight: a
// slice wider than the whole element budget degrades whole instead of paying
// the full-length result allocation for a partial walk.
func TestFilterBudgetPreflightWideContainer(t *testing.T) {
	filter := newBasicSensitiveDataFilter()

	wide := make([]int, maxFilterElements+1)
	got, changed := filter.filterValueRecursiveTracking("nums", wide)
	if !changed || got != "[FILTER_LIMIT_EXCEEDED]" {
		t.Fatalf("wide slice = %v (changed %v), want whole-container placeholder", got, changed)
	}
}

// TestFilterHiddenCharSmuggling pins the pre-scan normalization: control bytes
// the render-time sanitizer deletes (or visibly escapes) must not be able to
// split a credential keyword from its value and dodge the patterns.
func TestFilterHiddenCharSmuggling(t *testing.T) {
	filter := newBasicSensitiveDataFilter()

	tests := []struct {
		name  string
		input string
	}{
		{"null between keyword and separator", "password\x00=hunter2"},
		{"DEL between keyword and separator", "password\x7f=hunter2"},
		{"ANSI escape between keyword and value", "password\x1b[31m=hunter2"},
		{"BOM between keyword and separator", "password\xef\xbb\xbf=hunter2"},
		{"zero-width space between keyword and value", "password\xe2\x80\x8bhunter2"},
		{"null inside keyword", "pass\x00word=hunter2"},
		{"other control collapsed to separator", "password\x01hunter2"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := filter.Filter(tt.input)
			if strings.Contains(got, "hunter2") {
				t.Errorf("smuggled secret survived %q: %q", tt.input, got)
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Errorf("redaction marker missing: %q", got)
			}
		})
	}

	t.Run("no-match returns input byte-identical", func(t *testing.T) {
		input := "plain message\twith tabs\nand newlines"
		if got := filter.Filter(input); got != input {
			t.Errorf("clean input changed: %q -> %q", input, got)
		}
		input = "value\x00\x7f kept when no pattern matches"
		if got := filter.Filter(input); got != input {
			t.Errorf("unmatched input with hidden bytes changed: %q -> %q", input, got)
		}
	})
}
