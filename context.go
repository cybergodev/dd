package dd

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
)

// ============================================================================
// Context Keys
// ============================================================================

// ContextKey is a type-safe key for context values;
// the custom type prevents key collisions with other packages that also store values in context.
//
// Example:
//
//	ctx := dd.WithTraceID(context.Background(), "abc123")
//	traceID := dd.GetTraceID(ctx)
type ContextKey string

const (
	// ContextKeyTraceID is the context key used by WithTraceID/GetTraceID.
	ContextKeyTraceID ContextKey = "trace_id"

	// ContextKeySpanID is the context key used by WithSpanID/GetSpanID.
	ContextKeySpanID ContextKey = "span_id"

	// ContextKeyRequestID is the context key used by WithRequestID/GetRequestID.
	ContextKeyRequestID ContextKey = "request_id"
)

// IMPORTANT: dd's log methods take no context;
// configured ContextExtractors receive context.Background() (they see no request context);
// values stored by With* are therefore storage helpers for your own retrieval —
// pass them as fields at the call site. See the Context Integration section in doc.go.

// WithTraceID adds a trace ID to the context for later retrieval with GetTraceID;
// nothing is extracted automatically (see the note above).
//
// Example:
//
//	ctx := dd.WithTraceID(context.Background(), "trace-123")
//	logger.InfoWith("processing request", dd.String("trace_id", dd.GetTraceID(ctx)))
func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, ContextKeyTraceID, traceID)
}

// WithSpanID adds a span ID to the context for later retrieval with GetSpanID;
// nothing is extracted automatically (see the note above).
//
// Example:
//
//	ctx := dd.WithSpanID(context.Background(), "span-456")
//	logger.InfoWith("processing request", dd.String("span_id", dd.GetSpanID(ctx)))
func WithSpanID(ctx context.Context, spanID string) context.Context {
	return context.WithValue(ctx, ContextKeySpanID, spanID)
}

// WithRequestID adds a request ID to the context for later retrieval with GetRequestID;
// nothing is extracted automatically (see the note above).
//
// Example:
//
//	ctx := dd.WithRequestID(context.Background(), "req-789")
//	logger.InfoWith("processing request", dd.String("request_id", dd.GetRequestID(ctx)))
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, ContextKeyRequestID, requestID)
}

// getContextString retrieves a string value from context by key, shared by the getter functions.
func getContextString(ctx context.Context, key ContextKey) string {
	if ctx == nil {
		// Match the registry's Extract/HookRegistry.Trigger nil tolerance:
		// ctx.Value on a nil interface would panic.
		return ""
	}
	if v := ctx.Value(key); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// GetTraceID retrieves the trace ID from the context, or an empty string if none is found.
//
// Example:
//
//	traceID := dd.GetTraceID(ctx)
//	if traceID != "" {
//	    // Trace ID is present
//	}
func GetTraceID(ctx context.Context) string {
	return getContextString(ctx, ContextKeyTraceID)
}

// GetSpanID retrieves the span ID from the context, or an empty string if none is found.
//
// Example:
//
//	spanID := dd.GetSpanID(ctx)
//	if spanID != "" {
//	    // Span ID is present
//	}
func GetSpanID(ctx context.Context) string {
	return getContextString(ctx, ContextKeySpanID)
}

// GetRequestID retrieves the request ID from the context, or an empty string if none is found.
//
// Example:
//
//	requestID := dd.GetRequestID(ctx)
//	if requestID != "" {
//	    // Request ID is present
//	}
func GetRequestID(ctx context.Context) string {
	return getContextString(ctx, ContextKeyRequestID)
}

// ============================================================================
// Context Extractors
// ============================================================================

// ContextExtractor extracts logging fields from a context,
// enabling integration with tracing frameworks (OpenTelemetry, Jaeger, etc.).
//
// IMPORTANT: log methods take no context, so extractors always receive context.Background() —
// an extractor reading the span from its ctx argument sees an empty span and contributes nothing;
// pass trace IDs as explicit fields (dd.WithTraceID/dd.GetTraceID).
// Extractors are for process-global enrichment only (hostname, service name, environment):
//
//	hostnameExtractor := func(ctx context.Context) []Field {
//	    hostname, _ := os.Hostname()
//	    return []Field{String("hostname", hostname)}
//	}
type ContextExtractor func(ctx context.Context) []Field

// contextExtractorRegistry manages a thread-safe collection of context extractors;
// additions are serialized by a mutex and reads are lock-free via atomic.Pointer.
type contextExtractorRegistry struct {
	extractorsPtr atomic.Pointer[[]ContextExtractor]
	mu            sync.Mutex // protects modification operations
}

// newContextExtractorRegistry creates a new empty extractor registry.
func newContextExtractorRegistry() *contextExtractorRegistry {
	r := &contextExtractorRegistry{}
	emptySlice := make([]ContextExtractor, 0)
	r.extractorsPtr.Store(&emptySlice)
	return r
}

// Add adds a context extractor to the registry, ignoring nil extractors. Thread-safe.
func (r *contextExtractorRegistry) Add(extractor ContextExtractor) {
	if extractor == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	// Load current extractors
	currentPtr := r.extractorsPtr.Load()
	current := *currentPtr

	// Create new slice with the extractor added
	newExtractors := make([]ContextExtractor, len(current)+1)
	copy(newExtractors, current)
	newExtractors[len(current)] = extractor

	// Atomically swap the pointer
	r.extractorsPtr.Store(&newExtractors)
}

// Extract executes all registered extractors, in the order they were added,
// and returns the combined fields. Thread-safe, with lock-free reads.
//
// If an extractor panics, the panic is recovered, logged to stderr,
// and the extractor is skipped, so a misbehaving extractor cannot crash the application.
func (r *contextExtractorRegistry) Extract(ctx context.Context) []Field {
	if r == nil {
		return nil
	}

	// Lock-free read
	extractorsPtr := r.extractorsPtr.Load()
	if extractorsPtr == nil {
		return nil
	}
	extractors := *extractorsPtr

	if len(extractors) == 0 {
		return nil
	}

	// Pre-allocate result slice with estimated capacity (1 field per extractor is typical)
	var fields []Field
	for _, extractor := range extractors {
		// Execute extractor with panic recovery
		extracted := r.executeExtractorWithRecovery(ctx, extractor)
		if len(extracted) > 0 {
			if fields == nil {
				// Lazy allocation: only allocate when we have actual results
				fields = make([]Field, 0, len(extractors))
			}
			fields = append(fields, extracted...)
		}
	}

	return fields
}

// executeExtractorWithRecovery executes an extractor with panic recovery.
// If the extractor panics, the panic is recovered, logged to stderr, and nil is returned.
func (r *contextExtractorRegistry) executeExtractorWithRecovery(ctx context.Context, extractor ContextExtractor) (fields []Field) {
	defer func() {
		if rec := recover(); rec != nil {
			// Log panic to stderr
			fmt.Fprintf(os.Stderr, "dd: context extractor panic: %v\n", rec)
			fields = nil
		}
	}()

	return extractor(ctx)
}

// clone creates a copy of the registry with the same extractors.
// The extractors themselves are shared (functions are not copied).
func (r *contextExtractorRegistry) clone() *contextExtractorRegistry {
	if r == nil {
		return nil
	}

	extractorsPtr := r.extractorsPtr.Load()
	if extractorsPtr == nil {
		return newContextExtractorRegistry()
	}
	extractors := *extractorsPtr

	clone := &contextExtractorRegistry{}
	clonedSlice := make([]ContextExtractor, len(extractors))
	copy(clonedSlice, extractors)
	clone.extractorsPtr.Store(&clonedSlice)

	return clone
}

// count returns the number of registered extractors.
func (r *contextExtractorRegistry) count() int {
	if r == nil {
		return 0
	}
	extractorsPtr := r.extractorsPtr.Load()
	if extractorsPtr == nil {
		return 0
	}
	return len(*extractorsPtr)
}
