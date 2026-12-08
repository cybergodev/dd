package dd

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// Regression tests for the M-1 fix: processFields must distinguish a REAL
// redaction from a rebuilt-but-clean container. filterValueRecursiveTracking
// reports the changed flag; the copy-on-write fast path keeps a clean
// container as its original value instead of rebuilding it into []any /
// map[string]any (which used to be indistinguishable from a redaction and
// fired spurious HookOnFilter / audit events).

// TestFilterValueRecursiveTracking pins the changed-flag contract per value
// shape: scalars never report changed, sensitive keys do, and clean
// containers come back with changed=false.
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
		// Plain string values behave like before: matched → redacted.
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

// TestProcessFieldsCleanContainerKeepsOriginalValue pins the end-to-end
// contract: logging a clean container field with filtering enabled must not
// fire HookOnFilter (no spurious redaction events) and must not leak or
// rebuild the value.
func TestProcessFieldsCleanContainerKeepsOriginalValue(t *testing.T) {
	var buf bytes.Buffer
	hookFired := 0

	cfg := DefaultConfig()
	cfg.Format = FormatJSON
	cfg.Security = DefaultSecurityConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Hooks = NewHookRegistry()
	cfg.Hooks.Add(HookOnFilter, func(ctx context.Context, h *HookContext) error {
		hookFired++
		return nil
	})

	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.InfoWith("clean containers",
		Any("request", map[string]any{"path": "/login", "user": "john"}),
		Any("tags", []string{"vip", "premium"}),
		Any("sensitive", map[string]any{"password": "secret123"}),
	)

	out := buf.String()

	// The one real redaction must fire exactly one HookOnFilter; the clean
	// containers must not contribute spurious events.
	if hookFired != 1 {
		t.Errorf("HookOnFilter fired %d time(s), want 1 (only for the real redaction)", hookFired)
	}
	if !bytes.Contains(buf.Bytes(), []byte("[REDACTED]")) {
		t.Errorf("expected [REDACTED] for the nested password, got: %s", out)
	}
	for _, leak := range []string{"secret123"} {
		if bytes.Contains(buf.Bytes(), []byte(leak)) {
			t.Errorf("sensitive value %q leaked into output: %s", leak, out)
		}
	}
	// Clean content survives.
	for _, want := range []string{"/login", "john", "vip"} {
		if !bytes.Contains(buf.Bytes(), []byte(want)) {
			t.Errorf("clean content %q missing from output: %s", want, out)
		}
	}
}

// TestProcessFieldsComplexValuesNoPanic: logging map/slice-typed field values
// with filtering enabled must not panic, and nested sensitive values must
// still be redacted.
func TestProcessFieldsComplexValuesNoPanic(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Format = FormatJSON
	cfg.Security = DefaultSecurityConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}

	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.InfoWith("complex field values",
		Any("request", map[string]any{
			"path": "/login",
			"body": map[string]any{"user": "john", "password": "secret123"},
		}),
		Any("tags", []string{"vip", "premium"}),
	)

	out := buf.String()
	if strings.Contains(out, "secret123") {
		t.Errorf("sensitive value leaked into output: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Errorf("expected [REDACTED] marker for nested password, got: %s", out)
	}
	if !strings.Contains(out, "vip") {
		t.Errorf("non-sensitive slice content missing from output: %s", out)
	}
}

// TestProcessFieldsComparableUnchangedSkipsHook: when nothing was redacted and
// the value is comparable and unchanged, the field must not be treated as
// filtered (no HookOnFilter fired).
func TestProcessFieldsComparableUnchangedSkipsHook(t *testing.T) {
	hookFired := false

	cfg := DefaultConfig()
	cfg.Security = DefaultSecurityConfig()
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	if err := logger.AddHook(HookOnFilter, func(_ context.Context, _ *HookContext) error {
		hookFired = true
		return nil
	}); err != nil {
		t.Fatalf("AddHook() error = %v", err)
	}

	// No sensitive key present anywhere; the string field forces a filter
	// pass (pattern scan) but nothing is redacted.
	logger.InfoWith("clean entry",
		String("user", "john"),
		Int("count", 42),
	)

	if hookFired {
		t.Error("HookOnFilter fired although nothing was redacted")
	}
}
