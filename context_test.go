package dd

import (
	"bytes"
	"context"
	"strings"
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

// TestContextKeysWithLogger pins that context values survive into logger
// output when passed as fields.
func TestContextKeysWithLogger(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelInfo
	cfg.Format = FormatJSON
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create logger: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	ctx := context.Background()
	ctx = WithTraceID(ctx, "trace-abc")
	ctx = WithSpanID(ctx, "span-def")
	ctx = WithRequestID(ctx, "req-ghi")

	logger.InfoWith("test message with context",
		String("trace_id", GetTraceID(ctx)),
		String("span_id", GetSpanID(ctx)),
		String("request_id", GetRequestID(ctx)),
		String("user", "test"),
	)

	if !strings.Contains(buf.String(), "trace-abc") {
		t.Errorf("Output should contain trace_id, got: %s", buf.String())
	}
}
