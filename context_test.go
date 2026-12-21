package dd

import (
	"context"
	"testing"
)

// TestContextSettersAndGetters pins the trace/span/request context helpers
// round-tripping through a context.
func TestContextSettersAndGetters(t *testing.T) {
	tests := []struct {
		name    string
		setFunc func(context.Context, string) context.Context
		getFunc func(context.Context) string
		value   string
	}{
		{"TraceID", WithTraceID, GetTraceID, "trace-123"},
		{"SpanID", WithSpanID, GetSpanID, "span-456"},
		{"RequestID", WithRequestID, GetRequestID, "req-789"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newCtx := tt.setFunc(context.Background(), tt.value)
			if newCtx == nil {
				t.Fatalf("%s should return non-nil context", tt.name)
			}
			if got := tt.getFunc(newCtx); got != tt.value {
				t.Errorf("got = %q, want %q", got, tt.value)
			}
		})
	}
}

// TestContextGettersEmpty pins the getters returning empty strings on a bare
// context.
func TestContextGettersEmpty(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		got  string
	}{
		{"GetTraceID", GetTraceID(ctx)},
		{"GetSpanID", GetSpanID(ctx)},
		{"GetRequestID", GetRequestID(ctx)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != "" {
				t.Errorf("%s() on empty context = %q, want empty", tt.name, tt.got)
			}
		})
	}
}

// TestContextHelpersBoundaries pins the getter fallbacks: a nil context and a
// non-string value stored under a dd key both yield empty strings without
// panicking (the type-assertion miss branch in getContextString).
func TestContextHelpersBoundaries(t *testing.T) {
	t.Run("nil context", func(t *testing.T) {
		tests := []struct {
			name string
			got  string
		}{
			{"GetTraceID", GetTraceID(nil)},     //nolint:staticcheck // SA1012: nil-Context tolerance is the behavior under test
			{"GetSpanID", GetSpanID(nil)},       //nolint:staticcheck // SA1012: nil-Context tolerance is the behavior under test
			{"GetRequestID", GetRequestID(nil)}, //nolint:staticcheck // SA1012: nil-Context tolerance is the behavior under test
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if tt.got != "" {
					t.Errorf("%s(nil) = %q, want empty", tt.name, tt.got)
				}
			})
		}
	})

	t.Run("non-string value under dd key", func(t *testing.T) {
		ctx := context.WithValue(context.Background(), ContextKeyTraceID, 42)
		if got := GetTraceID(ctx); got != "" {
			t.Errorf("GetTraceID with int value = %q, want empty (type-assertion miss)", got)
		}
	})
}
