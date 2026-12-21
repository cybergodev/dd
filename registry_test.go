package dd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// ============================================================================
// HOOK REGISTRY TESTS
// ============================================================================

func TestNewHookRegistry(t *testing.T) {
	registry := NewHookRegistry()
	if registry == nil {
		t.Fatal("expected non-nil registry")
	}
	if registry.count() != 0 {
		t.Errorf("expected empty registry, got %d hooks", registry.count())
	}
}

func TestHookRegistry_Add(t *testing.T) {
	registry := NewHookRegistry()

	hook := func(ctx context.Context, hc *HookContext) error {
		return nil
	}
	registry.Add(HookBeforeLog, hook)

	if registry.count() != 1 {
		t.Errorf("expected 1 hook, got %d", registry.count())
	}
	if registry.countFor(HookBeforeLog) != 1 {
		t.Errorf("expected 1 BeforeLog hook, got %d", registry.countFor(HookBeforeLog))
	}

	// Test adding nil hook (should be ignored)
	registry.Add(HookBeforeLog, nil)
	if registry.count() != 1 {
		t.Errorf("expected 1 hook after adding nil, got %d", registry.count())
	}

	// Add hook for different event
	registry.Add(HookAfterLog, hook)
	if registry.count() != 2 {
		t.Errorf("expected 2 hooks, got %d", registry.count())
	}
}

func TestHookRegistry_Remove(t *testing.T) {
	registry := NewHookRegistry()
	hook := func(ctx context.Context, hc *HookContext) error {
		return nil
	}
	registry.Add(HookBeforeLog, hook)
	registry.Add(HookAfterLog, hook)

	if registry.count() != 2 {
		t.Fatalf("expected 2 hooks, got %d", registry.count())
	}

	registry.Remove(HookBeforeLog)
	if registry.count() != 1 {
		t.Errorf("expected 1 hook after remove, got %d", registry.count())
	}
	if registry.countFor(HookBeforeLog) != 0 {
		t.Errorf("expected 0 BeforeLog hooks, got %d", registry.countFor(HookBeforeLog))
	}
}

func TestHookRegistry_Trigger(t *testing.T) {
	t.Run("no hooks", func(t *testing.T) {
		registry := NewHookRegistry()
		hookCtx := &HookContext{Event: HookBeforeLog}
		err := registry.Trigger(context.Background(), HookBeforeLog, hookCtx)
		if err != nil {
			t.Errorf("expected no error, got %v", err)
		}
	})

	t.Run("single hook success", func(t *testing.T) {
		registry := NewHookRegistry()
		called := false
		registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
			called = true
			return nil
		})

		hookCtx := &HookContext{Event: HookBeforeLog}
		err := registry.Trigger(context.Background(), HookBeforeLog, hookCtx)
		if err != nil {
			t.Errorf("expected no error, got %v", err)
		}
		if !called {
			t.Error("expected hook to be called")
		}
	})

	t.Run("multiple hooks in order", func(t *testing.T) {
		registry := NewHookRegistry()
		var order []int

		registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
			order = append(order, 1)
			return nil
		})
		registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
			order = append(order, 2)
			return nil
		})

		hookCtx := &HookContext{Event: HookBeforeLog}
		err := registry.Trigger(context.Background(), HookBeforeLog, hookCtx)
		if err != nil {
			t.Errorf("expected no error, got %v", err)
		}

		if len(order) != 2 || order[0] != 1 || order[1] != 2 {
			t.Errorf("expected hooks to be called in order [1, 2], got %v", order)
		}
	})

	t.Run("hook returns error", func(t *testing.T) {
		registry := NewHookRegistry()
		expectedErr := errors.New("hook error")

		registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
			return expectedErr
		})

		hookCtx := &HookContext{Event: HookBeforeLog}
		err := registry.Trigger(context.Background(), HookBeforeLog, hookCtx)
		if err != expectedErr {
			t.Errorf("expected error %v, got %v", expectedErr, err)
		}
	})

	t.Run("hook error stops execution", func(t *testing.T) {
		registry := NewHookRegistry()
		secondCalled := false

		registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
			return errors.New("stop")
		})
		registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
			secondCalled = true
			return nil
		})

		hookCtx := &HookContext{Event: HookBeforeLog}
		_ = registry.Trigger(context.Background(), HookBeforeLog, hookCtx)

		if secondCalled {
			t.Error("expected second hook not to be called after first returns error")
		}
	})

	t.Run("nil registry", func(t *testing.T) {
		var registry *HookRegistry
		hookCtx := &HookContext{Event: HookBeforeLog}
		err := registry.Trigger(context.Background(), HookBeforeLog, hookCtx)
		if err != nil {
			t.Errorf("expected no error for nil registry, got %v", err)
		}
	})
}

func TestHookRegistry_Clone(t *testing.T) {
	registry := NewHookRegistry()
	registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
		return nil
	})

	clone := registry.clone()
	if clone == nil {
		t.Fatal("expected non-nil clone")
	}

	if clone.count() != registry.count() {
		t.Errorf("clone count mismatch: got %d, want %d", clone.count(), registry.count())
	}

	// Modify original and verify clone is independent
	registry.Add(HookAfterLog, func(ctx context.Context, hc *HookContext) error {
		return nil
	})

	if registry.count() == clone.count() {
		t.Error("clone should be independent of original")
	}

	// Test nil registry
	var nilRegistry *HookRegistry
	if nilRegistry.clone() != nil {
		t.Error("expected nil for nil registry clone")
	}
}

func TestHookRegistry_Clear(t *testing.T) {
	registry := NewHookRegistry()
	registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
		return nil
	})
	registry.Add(HookAfterLog, func(ctx context.Context, hc *HookContext) error {
		return nil
	})

	if registry.count() != 2 {
		t.Fatalf("expected 2 hooks, got %d", registry.count())
	}

	registry.Clear()
	if registry.count() != 0 {
		t.Errorf("expected 0 hooks after clear, got %d", registry.count())
	}
}

func TestHookEvent_String(t *testing.T) {
	assertEnumStringer(t, "HookEvent", []stringerCase[HookEvent]{
		{HookBeforeLog, "BeforeLog"},
		{HookAfterLog, "AfterLog"},
		{HookOnFilter, "OnFilter"},
		{HookOnRotate, "OnRotate"},
		{HookOnClose, "OnClose"},
		{HookOnError, "OnError"},
		{HookEvent(999), "Unknown"},
	}, HookEvent.String)
}

func TestHooksConfig(t *testing.T) {
	registry := NewHooksFromConfig(HooksConfig{
		BeforeLog: []Hook{func(ctx context.Context, hc *HookContext) error { return nil }},
		AfterLog:  []Hook{func(ctx context.Context, hc *HookContext) error { return nil }},
		OnFilter:  []Hook{func(ctx context.Context, hc *HookContext) error { return nil }},
		OnRotate:  []Hook{func(ctx context.Context, hc *HookContext) error { return nil }},
		OnClose:   []Hook{func(ctx context.Context, hc *HookContext) error { return nil }},
		OnError:   []Hook{func(ctx context.Context, hc *HookContext) error { return nil }},
	})

	if registry == nil {
		t.Fatal("expected non-nil registry")
	}
	if registry.count() != 6 {
		t.Errorf("expected 6 hooks, got %d", registry.count())
	}

	// Verify each event has one hook
	events := []HookEvent{HookBeforeLog, HookAfterLog, HookOnFilter, HookOnRotate, HookOnClose, HookOnError}
	for _, event := range events {
		if registry.countFor(event) != 1 {
			t.Errorf("expected 1 hook for %v, got %d", event, registry.countFor(event))
		}
	}
}

// TestHookRegistryZeroValueAdd covers the lazy map initialization: a
// zero-value &HookRegistry{} (hooks map nil) must accept Add and Trigger like
// a registry from NewHookRegistry instead of panicking on the nil map.
func TestHookRegistryZeroValueAdd(t *testing.T) {
	registry := &HookRegistry{}

	var called atomic.Int32
	registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
		called.Add(1)
		return nil
	})
	registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
		called.Add(1)
		return nil
	})

	if got := registry.count(); got != 2 {
		t.Errorf("count() after Add on zero-value registry = %d, want 2", got)
	}

	if err := registry.Trigger(context.Background(), HookBeforeLog, &HookContext{Event: HookBeforeLog}); err != nil {
		t.Errorf("Trigger on zero-value registry error: %v", err)
	}
	if got := called.Load(); got != 2 {
		t.Errorf("hooks called = %d, want 2", got)
	}

	// Reading an event with no hooks off the lazily created map stays nil-map safe.
	if err := registry.Trigger(context.Background(), HookAfterLog, &HookContext{Event: HookAfterLog}); err != nil {
		t.Errorf("Trigger for unregistered event error: %v", err)
	}
}

// TestHookRegistryMultiErrorRun covers the second-error accumulation path:
// with an ErrorHandler set, a second failing hook's error must still reach the
// handler even though the first error is already retained as Trigger's return
// value — all hooks run, and the first error is returned.
func TestHookRegistryMultiErrorRun(t *testing.T) {
	errFirst := errors.New("first hook failure")
	errSecond := errors.New("second hook failure")
	var recorded []error

	registry := NewHookRegistry()
	registry.SetErrorHandler(func(event HookEvent, hc *HookContext, err error) {
		recorded = append(recorded, err)
	})

	registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error { return errFirst })
	registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error { return errSecond })

	got := registry.Trigger(context.Background(), HookBeforeLog, &HookContext{Event: HookBeforeLog})
	if !errors.Is(got, errFirst) {
		t.Errorf("Trigger error = %v, want the first hook's error %v", got, errFirst)
	}

	if len(recorded) != 2 {
		t.Fatalf("handler received %d errors, want 2 (one per failing hook)", len(recorded))
	}
	if !errors.Is(recorded[0], errFirst) || !errors.Is(recorded[1], errSecond) {
		t.Errorf("handler errors = [%v, %v], want [%v, %v]", recorded[0], recorded[1], errFirst, errSecond)
	}
}

// TestNewHooksFromConfigErrorHandler covers the ErrorHandler wiring in
// NewHooksFromConfig: a handler from HooksConfig must be installed on the
// registry and fire when a hook from the same config fails.
func TestNewHooksFromConfigErrorHandler(t *testing.T) {
	hookErr := errors.New("hook failure from config")
	var recorded []error

	registry := NewHooksFromConfig(HooksConfig{
		BeforeLog: []Hook{func(ctx context.Context, hc *HookContext) error { return hookErr }},
		ErrorHandler: func(event HookEvent, hc *HookContext, err error) {
			recorded = append(recorded, err)
		},
	})

	if registry == nil {
		t.Fatal("expected non-nil registry")
	}
	if err := registry.Trigger(context.Background(), HookBeforeLog, &HookContext{Event: HookBeforeLog}); !errors.Is(err, hookErr) {
		t.Errorf("Trigger error = %v, want %v", err, hookErr)
	}
	if len(recorded) != 1 || !errors.Is(recorded[0], hookErr) {
		t.Errorf("wired handler recorded %v, want [%v]", recorded, hookErr)
	}
}

func TestHookRegistry_ConcurrentAccess(t *testing.T) {
	registry := NewHookRegistry()

	var wg sync.WaitGroup
	numGoroutines := 100

	// Concurrent adds
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
				return nil
			})
		}()
	}

	// Concurrent triggers
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hookCtx := &HookContext{Event: HookBeforeLog}
			_ = registry.Trigger(context.Background(), HookBeforeLog, hookCtx)
		}()
	}

	// Concurrent count
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = registry.count()
		}()
	}

	wg.Wait()

	if registry.countFor(HookBeforeLog) != numGoroutines {
		t.Errorf("expected %d BeforeLog hooks, got %d", numGoroutines, registry.countFor(HookBeforeLog))
	}
}

func TestHookRegistry_NilContext(t *testing.T) {
	registry := NewHookRegistry()
	called := false

	registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
		called = true
		return nil
	})

	hookCtx := &HookContext{Event: HookBeforeLog}
	//nolint:staticcheck // SA1012: deliberately nil, pinning Trigger's nil-context tolerance
	err := registry.Trigger(nil, HookBeforeLog, hookCtx)

	// The hook should be called even with nil context (hooks handle nil context)
	if !called {
		t.Error("expected hook to be called even with nil context")
	}
	_ = err // We don't check the error as behavior with nil context may vary
}

// TestHookRegistryPanicRecovery pins panic recovery in Trigger with and
// without an ErrorHandler: without one, execution stops at the panicking hook;
// with one, the remaining hooks still run and the error reaches the handler.
// The recovered error must identify the event ("hook panic for event
// BeforeLog") and carry the panic value — not merely be non-empty.
func TestHookRegistryPanicRecovery(t *testing.T) {
	tests := []struct {
		name           string
		withHandler    bool
		wantSecondHook bool
	}{
		{"stops without error handler", false, false},
		{"continues with error handler", true, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secondHookCalled := false
			var recordedErrors []error

			registry := NewHookRegistry()
			if tt.withHandler {
				registry.SetErrorHandler(func(event HookEvent, hc *HookContext, err error) {
					recordedErrors = append(recordedErrors, err)
				})
			}

			registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
				panic("intentional test panic")
			})
			registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
				secondHookCalled = true
				return nil
			})

			// Trigger must recover the panic and return it as an error.
			err := registry.Trigger(context.Background(), HookBeforeLog, &HookContext{Event: HookBeforeLog})
			if err == nil {
				t.Fatal("expected error from panicked hook")
			}
			// Pin the recovery format: a hook panic renders as
			// "hook panic for event <event>: <value>", distinct from a
			// panicking error handler ("hook error handler panic for event ...").
			for _, want := range []string{"hook panic for event BeforeLog", "intentional test panic"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("panic error %q should reference the panicking hook: want substring %q", err, want)
				}
			}

			if secondHookCalled != tt.wantSecondHook {
				t.Errorf("second hook called = %v, want %v (error handler set = %v)",
					secondHookCalled, tt.wantSecondHook, tt.withHandler)
			}
			if tt.withHandler && len(recordedErrors) != 1 {
				t.Errorf("expected 1 recorded error, got %d", len(recordedErrors))
			}
		})
	}
}

// ============================================================================
// CONTEXT EXTRACTOR REGISTRY TESTS (merged from context_extractor_test.go)
// ============================================================================

func TestExtractorRegistry_New(t *testing.T) {
	registry := newContextExtractorRegistry()
	if registry == nil {
		t.Fatal("expected non-nil registry")
	}
	if registry.count() != 0 {
		t.Errorf("expected empty registry, got %d extractors", registry.count())
	}
}

func TestExtractorRegistry_Add(t *testing.T) {
	registry := newContextExtractorRegistry()

	// Test adding extractor
	extractor := func(ctx context.Context) []Field {
		return []Field{String("test", "value")}
	}
	registry.Add(extractor)

	if registry.count() != 1 {
		t.Errorf("expected 1 extractor, got %d", registry.count())
	}

	// Test adding nil extractor (should be ignored)
	registry.Add(nil)
	if registry.count() != 1 {
		t.Errorf("expected 1 extractor after adding nil, got %d", registry.count())
	}
}

func TestExtractorRegistry_Extract(t *testing.T) {
	t.Run("empty registry", func(t *testing.T) {
		registry := newContextExtractorRegistry()
		ctx := context.Background()
		fields := registry.Extract(ctx)
		if fields != nil {
			t.Errorf("expected nil fields from empty registry, got %v", fields)
		}
	})

	t.Run("single extractor", func(t *testing.T) {
		registry := newContextExtractorRegistry()
		registry.Add(func(ctx context.Context) []Field {
			return []Field{String("key1", "value1")}
		})

		ctx := context.Background()
		fields := registry.Extract(ctx)

		if len(fields) != 1 {
			t.Fatalf("expected 1 field, got %d", len(fields))
		}
		if fields[0].Key != "key1" || fields[0].Get() != "value1" {
			t.Errorf("unexpected field: %v", fields[0])
		}
	})

	t.Run("multiple extractors", func(t *testing.T) {
		registry := newContextExtractorRegistry()
		registry.Add(func(ctx context.Context) []Field {
			return []Field{String("key1", "value1")}
		})
		registry.Add(func(ctx context.Context) []Field {
			return []Field{String("key2", "value2")}
		})

		ctx := context.Background()
		fields := registry.Extract(ctx)

		if len(fields) != 2 {
			t.Fatalf("expected 2 fields, got %d", len(fields))
		}
	})

	t.Run("extractor returns nil", func(t *testing.T) {
		registry := newContextExtractorRegistry()
		registry.Add(func(ctx context.Context) []Field {
			return nil
		})
		registry.Add(func(ctx context.Context) []Field {
			return []Field{String("key1", "value1")}
		})

		ctx := context.Background()
		fields := registry.Extract(ctx)

		if len(fields) != 1 {
			t.Fatalf("expected 1 field, got %d", len(fields))
		}
	})

	t.Run("nil context with nil-safe extractor", func(t *testing.T) {
		registry := newContextExtractorRegistry()
		registry.Add(func(ctx context.Context) []Field {
			if ctx == nil {
				return nil
			}
			return []Field{String("key1", "value1")}
		})

		//nolint:staticcheck // SA1012: deliberately nil, pinning Extract's nil-context safety
		fields := registry.Extract(nil)
		if fields != nil {
			t.Errorf("expected nil fields for nil context with nil-safe extractor, got %v", fields)
		}
	})
}

func TestExtractorRegistry_Clone(t *testing.T) {
	registry := newContextExtractorRegistry()
	registry.Add(func(ctx context.Context) []Field {
		return []Field{String("key1", "value1")}
	})

	clone := registry.clone()
	if clone == nil {
		t.Fatal("expected non-nil clone")
	}

	if clone.count() != registry.count() {
		t.Errorf("clone count mismatch: got %d, want %d", clone.count(), registry.count())
	}

	// Modify original and verify clone is independent
	registry.Add(func(ctx context.Context) []Field {
		return []Field{String("key2", "value2")}
	})

	if registry.count() == clone.count() {
		t.Error("clone should be independent of original")
	}

	// Test nil registry
	var nilRegistry *contextExtractorRegistry
	if nilRegistry.clone() != nil {
		t.Error("expected nil for nil registry clone")
	}
}

func TestExtractorRegistry_ConcurrentAccess(t *testing.T) {
	registry := newContextExtractorRegistry()

	var wg sync.WaitGroup
	numGoroutines := 100

	// Concurrent adds
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			registry.Add(func(ctx context.Context) []Field {
				return []Field{Int("index", idx)}
			})
		}(i)
	}

	// Concurrent extracts
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = registry.Extract(context.Background())
		}()
	}

	// Concurrent count
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = registry.count()
		}()
	}

	wg.Wait()

	if registry.count() != numGoroutines {
		t.Errorf("expected %d extractors, got %d", numGoroutines, registry.count())
	}
}

// TestExtractorRegistry_PanicRecovery pins that Extract recovers extractor
// panics and still returns the fields of the non-panicking extractors, with
// one or several panicking extractors registered before them.
func TestExtractorRegistry_PanicRecovery(t *testing.T) {
	tests := []struct {
		name           string
		panickingCount int
	}{
		{"single panicking extractor", 1},
		{"multiple panicking extractors", 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			registry := newContextExtractorRegistry()
			for i := 0; i < tt.panickingCount; i++ {
				registry.Add(func(ctx context.Context) []Field {
					panic(fmt.Sprintf("intentional test panic %d", i))
				})
			}

			// The extractor after the panicking ones must still be called.
			registry.Add(func(ctx context.Context) []Field {
				return []Field{String("key1", "value1")}
			})

			fields := registry.Extract(context.Background())
			if len(fields) != 1 {
				t.Fatalf("expected 1 field from the non-panicking extractor, got %d", len(fields))
			}
			if fields[0].Key != "key1" || fields[0].Get() != "value1" {
				t.Errorf("unexpected field: %v", fields[0])
			}
		})
	}
}

// ============================================================================
// HOOK CONTEXT / EXTRACTOR INTEGRATION
// ============================================================================

// TestHookContextOriginalFields pins the hook-context contract: hooks see the
// UNFILTERED fields in OriginalFields and the post-security-filter fields in
// Fields.
func TestHookContextOriginalFields(t *testing.T) {
	var buf bytes.Buffer
	var capturedOriginal, capturedFiltered []Field

	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Security = DefaultSecurityConfig()
	cfg.Hooks = NewHookRegistry()
	cfg.Hooks.Add(HookBeforeLog, func(ctx context.Context, h *HookContext) error {
		capturedOriginal = h.OriginalFields
		capturedFiltered = h.Fields
		return nil
	})

	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }()

	// Log with a field that gets filtered
	logger.InfoWith("test", String("password", "secret123"), String("name", "john"))

	if len(capturedOriginal) != 2 || len(capturedFiltered) != 2 {
		t.Fatalf("Expected 2 original/filtered fields, got %d/%d", len(capturedOriginal), len(capturedFiltered))
	}

	var originalPassword, filteredPassword string
	for _, f := range capturedOriginal {
		if f.Key == "password" {
			originalPassword = fmt.Sprintf("%v", f.Get())
		}
	}
	for _, f := range capturedFiltered {
		if f.Key == "password" {
			filteredPassword = fmt.Sprintf("%v", f.Get())
		}
	}

	// Original should have the actual value, filtered must be redacted
	if originalPassword != "secret123" {
		t.Errorf("Expected original password 'secret123', got '%s'", originalPassword)
	}
	if filteredPassword == "secret123" {
		t.Error("Expected filtered password to be redacted, got original value")
	}
}

// TestContextExtractor_RegistryIntegration pins the logger-level extractor
// integration: storage/retrieval and context-based extraction.
func TestContextExtractor_RegistryIntegration(t *testing.T) {
	t.Run("extractor is stored and can be extracted", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		if err := logger.AddContextExtractor(func(ctx context.Context) []Field {
			return []Field{String("extracted", "value")}
		}); err != nil {
			t.Fatalf("AddContextExtractor error: %v", err)
		}

		extractors := logger.GetContextExtractors()
		if len(extractors) != 1 {
			t.Fatalf("Expected 1 extractor, got %d", len(extractors))
		}

		fields := extractors[0](context.Background())
		if len(fields) != 1 || fields[0].Key != "extracted" {
			t.Errorf("Expected extracted field, got %v", fields)
		}
	})

	t.Run("registry can extract from context", func(t *testing.T) {
		registry := newContextExtractorRegistry()
		registry.Add(func(ctx context.Context) []Field {
			if traceID := GetTraceID(ctx); traceID != "" {
				return []Field{String("trace_id", traceID)}
			}
			return nil
		})

		ctx := WithTraceID(context.Background(), "trace-123")
		fields := registry.Extract(ctx)

		if len(fields) != 1 {
			t.Fatalf("Expected 1 field, got %d", len(fields))
		}
		if fields[0].Key != "trace_id" || fields[0].Get() != "trace-123" {
			t.Errorf("Expected trace_id=trace-123, got %v", fields)
		}
	})

	// Extractor registration must not disturb normal logging.
	t.Run("logging still works with extractors registered", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		if err := logger.AddContextExtractor(func(ctx context.Context) []Field {
			if traceID := ctx.Value("trace_id"); traceID != nil {
				return []Field{String("trace_id", traceID.(string))}
			}
			return nil
		}); err != nil {
			t.Errorf("AddContextExtractor error = %v", err)
		}

		logger.Info("after extractor")
		if !strings.Contains(buf.String(), "after extractor") {
			t.Error("logger should still produce output after adding an extractor")
		}
	})
}

// TestHookRegistrySetErrorHandler pins the registry-level error handler
// invocation when a hook fails.
func TestHookRegistrySetErrorHandler(t *testing.T) {
	registry := NewHookRegistry()

	var handlerCalled atomic.Int32
	registry.SetErrorHandler(func(event HookEvent, hookCtx *HookContext, err error) {
		handlerCalled.Add(1)
	})

	// Add a hook that always fails
	registry.Add(HookBeforeLog, func(ctx context.Context, hc *HookContext) error {
		return errors.New("hook error")
	})

	// Trigger the hook
	_ = registry.Trigger(context.Background(), HookBeforeLog, &HookContext{}) // no meaningful recovery for a test call

	if handlerCalled.Load() == 0 {
		t.Error("Error handler should have been called")
	}
}
