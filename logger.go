package dd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/cybergodev/dd/internal"
)

// Compile-time interface verification.
// LogProvider covers the full method set;
// the narrower documented interfaces (doc.go) are asserted explicitly,
// so they cannot silently drift apart.
var _ LogProvider = (*Logger)(nil)

var (
	_ CoreLogger         = (*Logger)(nil)
	_ LevelLogger        = (*Logger)(nil)
	_ ConfigurableLogger = (*Logger)(nil)
)

// LogLevel represents the verbosity level for log messages.
// Higher values indicate higher severity. Use LevelDebug through LevelFatal constants.
type LogLevel = internal.LogLevel

const (
	// LevelDebug logs detailed information for debugging during development.
	LevelDebug = internal.LevelDebug
	// LevelInfo logs general operational information about application behavior.
	LevelInfo = internal.LevelInfo
	// LevelWarn logs warning conditions that may indicate potential problems.
	LevelWarn = internal.LevelWarn
	// LevelError logs error conditions that should be investigated.
	LevelError = internal.LevelError
	// LevelFatal logs severe errors and then runs the fatal termination path:
	// the logger is flushed and closed, then os.Exit(1) is called, skipping deferred functions.
	// If a custom FatalHandler is set, it is invoked instead and must exit itself;
	// if it returns, execution continues normally and deferred functions run.
	LevelFatal = internal.LevelFatal
)

// FatalHandler is called after a fatal-level log message is written,
// once the logger has been flushed and closed.
// The handler is responsible for terminating the process;
// if it returns without exiting, execution continues normally and deferred functions run.
// If nil, the default handler calls os.Exit(1).
// If the handler panics, the panic is recovered, logged to stderr,
// and the process exits with status 1 anyway.
type FatalHandler func()

// WriteErrorHandler is called when a write operation to an io.Writer fails.
// The handler receives the writer that failed and the error that occurred.
// If no handler is set, write errors are silently ignored BY THE HANDLER LAYER —
// HookOnError hooks (if any are registered) still observe every write error.
type WriteErrorHandler func(writer io.Writer, err error)

// LevelResolver is a function that determines the effective log level at runtime,
// allowing dynamic adjustment based on runtime conditions such as system load,
// error rate, or time of day.
// The function is called for each log entry and for each IsLevelEnabled check,
// so it should be efficient.
//
// Example:
//
//	// Adjust level based on system load
//	resolver := func(ctx context.Context) LogLevel {
//	    if getCPULoad() > 0.8 {
//	        return LevelWarn  // Only log warnings and above under high load
//	    }
//	    return LevelDebug
//	}
//	logger.SetLevelResolver(resolver)
type LevelResolver func(ctx context.Context) LogLevel

// Flusher is an interface for writers that can flush buffered data.
// Writers implementing this interface have their Flush method called during Logger.Flush(),
// so all buffered data is written.
type Flusher interface {
	Flush() error
}

// Logger is the core type providing thread-safe, structured logging with sensitive data filtering,
// context extraction, hooks, and sampling support.
// Create instances using New() with a Config struct.
//
// All methods are safe for concurrent use across goroutines.
//
// Setter behavior on a closed Logger is tiered:
//
//   - Operations that would accept external resources or grow registries return
//     ErrLoggerClosed (AddWriter, RemoveWriter, AddHook, SetHooks,
//     AddContextExtractor, SetContextExtractors)
//   - SetSampling is silently ignored
//   - Purely in-memory configuration (SetLevel, SetSecurityConfig, SetFieldValidation,
//     SetLevelResolver, SetWriteErrorHandler) still applies
//
// Entries logged after Close are dropped (a Fatal log still runs its termination path).
type Logger struct {
	level  atomic.Int32
	closed atomic.Bool

	callerDepth       int
	fatalHandler      FatalHandler
	writeErrorHandler atomic.Pointer[WriteErrorHandler]
	formatter         *internal.MessageFormatter

	// dynamicCaller mirrors Config.DynamicCaller:
	// when false, entry methods skip caller resolution entirely (no stack capture at all).
	dynamicCaller bool

	// levelResolver stores an optional dynamic level resolver function.
	// When set, its clamped return value is used unconditionally as the effective level for each entry;
	// only a resolver panic falls back to the static level (safeResolveLevel).
	levelResolver atomic.Pointer[LevelResolver]

	// fieldValidation stores the field validation configuration.
	// When set, field keys are validated against the configured naming convention.
	fieldValidation atomic.Pointer[FieldValidationConfig]

	// writersPtr stores an immutable slice of writers using atomic pointer.
	// This eliminates slice copying during write operations.
	// The slice is replaced atomically when writers are added/removed.
	writersPtr     atomic.Pointer[[]io.Writer]
	writersMu      sync.Mutex // protects AddWriter/RemoveWriter operations
	securityConfig atomic.Pointer[SecurityConfig]

	// contextExtractors stores the contextExtractorRegistry for extracting fields from context.
	// If nil, extraction is skipped entirely (no default registry exists).
	contextExtractors atomic.Pointer[contextExtractorRegistry]
	// contextExtractorsMu protects the Clone-Modify-Store sequence in AddContextExtractor
	contextExtractorsMu sync.Mutex

	// hooks stores the HookRegistry for lifecycle hooks.
	hooks atomic.Pointer[HookRegistry]
	// hooksMu protects the Clone-Modify-Store sequence in AddHook to prevent race conditions
	hooksMu sync.Mutex

	// sampling stores the sampling configuration and state.
	sampling atomic.Pointer[samplingState]

	// rateLimiter provides rate limiting to prevent log flooding.
	// Initialized from SecurityConfig.RateLimitConfig when set.
	// Stored in an atomic pointer: SetSecurityConfig can replace it at runtime,
	// concurrently with the hot-path reads in shouldLog/logCoreWithDepth;
	// a bare pointer field would be a data race under those concurrent accesses.
	rateLimiter atomic.Pointer[internal.RateLimiter]

	// auditLogger records security events for audit trail.
	// Initialized from Config.Audit when set.
	auditLogger *AuditLogger
}

// samplingState holds the runtime state for log sampling.
type samplingState struct {
	config  *SamplingConfig
	counter atomic.Int64 // Atomic counter for thread-safe increment
	start   time.Time
	startMu sync.Mutex // serializes the tick reset and the counter-reset+increment pairing under it
}

var (
	defaultOutput                    = os.Stdout
	defaultFatalHandler FatalHandler = func() {
		os.Exit(1)
	}
)

// New creates a new Logger with the provided configuration.
// If no configuration is provided, default settings are used.
// Returns ErrMultipleConfigs for multiple configs, or the configuration validation error.
//
// Example:
//
//	// Simple usage with defaults
//	logger, _ := dd.New()
//	logger.Info("hello")
//
//	// With custom configuration
//	cfg := dd.DefaultConfig()
//	cfg.Level = dd.LevelDebug
//	cfg.Format = dd.FormatJSON
//	logger, _ := dd.New(cfg)
func New(cfg ...Config) (*Logger, error) {
	// Return error if multiple configs provided - this is likely a developer mistake
	if len(cfg) > 1 {
		return nil, fmt.Errorf("%w: %d configs provided, expected 0 or 1", ErrMultipleConfigs, len(cfg))
	}
	if len(cfg) == 0 {
		return DefaultConfig().build()
	}
	return cfg[0].build()
}

// newFromInternalConfig creates a Logger from the internal configuration.
func newFromInternalConfig(config *internalConfig) (*Logger, error) {
	// Pre-allocate writers slice with expected capacity
	initialWriters := make([]io.Writer, 0, len(config.writers))

	// Create formatter config from logger config
	formatterConfig := &internal.FormatterConfig{
		Format:        internal.LogFormat(config.format),
		TimeFormat:    config.timeFormat,
		IncludeTime:   config.includeTime,
		IncludeLevel:  config.includeLevel,
		FullPath:      config.fullPath,
		DynamicCaller: config.dynamicCaller,
		JSON:          config.json,
	}

	l := &Logger{
		callerDepth:   defaultCallerDepth,
		fatalHandler:  config.fatalHandler,
		formatter:     internal.NewMessageFormatter(formatterConfig),
		dynamicCaller: config.dynamicCaller,
	}

	// Initialize writers pointer with empty slice
	l.writersPtr.Store(&initialWriters)

	// Copied to a local so the stored pointer does not keep the whole
	// internalConfig alive (same discipline as the levelResolver below).
	if config.writeErrorHandler != nil {
		handler := config.writeErrorHandler
		l.writeErrorHandler.Store(&handler)
	}

	// Install the constructor-configured level resolver (Config.LevelResolver).
	// Copied to a local so the stored pointer does not keep the whole internalConfig alive.
	if config.levelResolver != nil {
		resolver := config.levelResolver
		l.levelResolver.Store(&resolver)
	}

	l.level.Store(int32(config.level))
	if config.securityConfig != nil {
		l.securityConfig.Store(config.securityConfig.Clone())
		// Initialize rate limiter from security config
		if config.securityConfig.RateLimitConfig != nil {
			l.rateLimiter.Store(internal.NewRateLimiter(config.securityConfig.RateLimitConfig))
		}
	} else {
		l.securityConfig.Store(DefaultSecurityConfig())
	}

	// Initialize field validation (copied so the caller's Config field cannot alias logger state;
	// FieldValidationConfig holds only value fields)
	if config.fieldValidation != nil && config.fieldValidation.Mode != FieldValidationNone {
		fv := *config.fieldValidation
		l.fieldValidation.Store(&fv)
	}

	// Initialize context extractors
	if len(config.contextExtractors) > 0 {
		registry := newContextExtractorRegistry()
		for _, extractor := range config.contextExtractors {
			registry.Add(extractor)
		}
		l.contextExtractors.Store(registry)
	}

	// Initialize hooks
	if config.hooks != nil && config.hooks.count() > 0 {
		l.hooks.Store(config.hooks.clone())
	}

	// Initialize sampling
	if config.sampling != nil && config.sampling.Enabled {
		l.SetSampling(config.sampling)
	}

	// Initialize audit logger.
	// Config.Validate() already rejects invalid audit configs,
	// so this error path is unreachable from New() —
	// it exists as a correctness backstop for direct newFromInternalConfig callers,
	// rather than silently disabling audit.
	if config.auditConfig != nil && config.auditConfig.Enabled {
		al, err := newAuditLoggerWithConfig(*config.auditConfig)
		if err != nil {
			// No writer has been registered with the logger yet,
			// so the writers resolved by build() must be closed here or they leak:
			// file targets own open handles plus cleanup goroutines.
			// Mirrors the AddWriter-failure cleanup below.
			for _, w := range config.writers {
				_ = closeWriter(w) // best-effort cleanup
			}
			return nil, fmt.Errorf("failed to initialize audit logger: %w", err)
		}
		l.auditLogger = al
	}

	if config.writers != nil {
		for i, writer := range config.writers {
			if err := l.AddWriter(writer); err != nil {
				// Close writers already added before failing: they own real resources —
				// file handles — that would otherwise leak for the lifetime of the process.
				// The never-attempted remainder (config.writers[i:], starting at the rejected writer)
				// never entered the logger's list, so it is closed directly.
				// Best-effort — teardown cannot act on individual close errors.
				if current := l.writersPtr.Load(); current != nil {
					for _, w := range *current {
						_ = closeWriter(w) // best-effort cleanup
					}
				}
				for _, w := range config.writers[i:] {
					_ = closeWriter(w) // best-effort cleanup
				}
				return nil, fmt.Errorf("failed to add writer: %w", err)
			}
		}
	}

	return l, nil
}

// SetWriteErrorHandler sets a callback for handling write errors (thread-safe).
// When a write operation fails, the handler is called with the writer and error.
// If no handler is set, write errors are silently ignored.
func (l *Logger) SetWriteErrorHandler(handler WriteErrorHandler) {
	if l == nil {
		return
	}
	if handler != nil {
		l.writeErrorHandler.Store(&handler)
	} else {
		l.writeErrorHandler.Store(nil)
	}
}

// getWriteErrorHandler returns the current write error handler (thread-safe).
func (l *Logger) getWriteErrorHandler() WriteErrorHandler {
	if p := l.writeErrorHandler.Load(); p != nil {
		return *p
	}
	return nil
}

// loadHooks returns the current hook registry or nil if no hooks are set.
func (l *Logger) loadHooks() *HookRegistry {
	return l.hooks.Load()
}

// loadContextExtractors returns the current context extractor registry or nil.
func (l *Logger) loadContextExtractors() *contextExtractorRegistry {
	return l.contextExtractors.Load()
}

// loadSamplingState returns the current sampling state or nil.
func (l *Logger) loadSamplingState() *samplingState {
	return l.sampling.Load()
}

// shouldLog checks if a message should be logged based on level and logger state.
// When a LevelResolver is set, it determines the effective level dynamically.
// Otherwise, the static level is used.
//
// Fatal is exempt from every drop path after the level gate: rate limiting, sampling,
// and the closed flag. A Fatal log must reach handleFatal — the default path flushes,
// closes the logger, and calls os.Exit(1),
// and a custom FatalHandler must at least get the chance to terminate the process;
// skipping handleFatal would leave the process running after a Fatal log.
// On a closed logger the write itself is skipped (the writers are already torn down),
// but handleFatal still runs.
func (l *Logger) shouldLog(level LogLevel) bool {
	if level < l.effectiveLevel() || level > LevelFatal {
		return false
	}
	if level == LevelFatal {
		return true
	}
	if l.closed.Load() {
		return false
	}
	// Message-count rate gate (pre-format).
	// Byte limiting is applied post-format in logCoreWithDepth, where the message size is known —
	// applying it here with size 0 would leave MaxBytesPerSecond inert.
	// Load the rate limiter once; it may be replaced concurrently by SetSecurityConfig,
	// so the bare field must not be read directly.
	if rl := l.rateLimiter.Load(); rl != nil && !rl.AllowMessage() {
		// Emit audit event for rate limit
		if l.auditLogger != nil {
			l.auditLogger.LogRateLimitExceeded("log message rate limited", nil)
		}
		return false
	}
	return l.shouldSample()
}

// effectiveLevel returns the level gate currently in effect:
// the dynamic resolver's value when one is installed (panic-safe;
// falls back to the static level if the resolver panics), otherwise the static level.
// Shared by shouldLog and IsLevelEnabled,
// so the actual gate and the public predicate can never disagree about whether a level passes.
func (l *Logger) effectiveLevel() LogLevel {
	if resolver := l.getLevelResolver(); resolver != nil {
		return clampLevel(l.safeResolveLevel(resolver))
	}
	return LogLevel(l.level.Load())
}

// clampLevel bounds a dynamically resolved level to the valid range. SetLevel validates its input,
// but a LevelResolver's return value is unvalidated user output:
// an out-of-range resolver value would make `LevelFatal < effectiveLevel` true,
// silently dropping Fatal entries at the level gate so handleFatal never runs.
func clampLevel(level LogLevel) LogLevel {
	if level < LevelDebug {
		return LevelDebug
	}
	if level > LevelFatal {
		return LevelFatal
	}
	return level
}

// safeResolveLevel calls a user LevelResolver with panic recovery,
// falling back to the static level when the resolver panics.
//
// SEC-003: shouldLog and IsLevelEnabled run BEFORE logCoreWithDepth's deferred recover,
// so without this backstop a panicking resolver would escape the public logging methods,
// and crash the caller.
func (l *Logger) safeResolveLevel(resolver LevelResolver) (level LogLevel) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: level resolver panic (using static level): %v\n", r)
			level = LogLevel(l.level.Load())
		}
	}()
	// Public log methods accept no context, so the resolver receives context.TODO().
	return resolver(context.TODO())
}

// ============================================================================
// Level Methods
// ============================================================================

// GetLevel returns the configured static log level (thread-safe).
// A LevelResolver is NOT consulted: the gate in effect is dynamic, so use
// IsLevelEnabled to test whether a level would actually pass when a resolver is installed.
func (l *Logger) GetLevel() LogLevel {
	if l == nil {
		return LevelDebug
	}
	return LogLevel(l.level.Load())
}

// SetLevel atomically sets the log level (thread-safe).
// Returns ErrInvalidLevel if level is outside the valid range [LevelDebug, LevelFatal].
func (l *Logger) SetLevel(level LogLevel) error {
	if l == nil {
		return ErrNilLogger
	}
	if level < LevelDebug || level > LevelFatal {
		return ErrInvalidLevel
	}
	l.level.Store(int32(level))
	return nil
}

// IsLevelEnabled checks if logging is enabled for the given level (thread-safe).
// Returns true if a log call at this level would pass the level gate.
//
// When a LevelResolver is set, it determines the effective level here too —
// not only on actual log calls — so IsLevelEnabled stays consistent with the logger's real gating.
// A resolver must therefore expect more frequent calls,
// and its output may make the result change between calls.
// Levels above LevelFatal are reported as disabled, matching the gate.
//
// Example:
//
//	if logger.IsLevelEnabled(dd.LevelDebug) {
//	    // Expensive debug computation only when debug is enabled
//	    logger.DebugWith("Details", dd.Any("data", computeExpensiveDebugInfo()))
//	}
func (l *Logger) IsLevelEnabled(level LogLevel) bool {
	if l == nil {
		return false
	}
	return level >= l.effectiveLevel() && level <= LevelFatal
}

// IsDebugEnabled returns true if debug level logging is enabled.
func (l *Logger) IsDebugEnabled() bool {
	if l == nil {
		return false
	}
	return l.IsLevelEnabled(LevelDebug)
}

// IsInfoEnabled returns true if info level logging is enabled.
func (l *Logger) IsInfoEnabled() bool {
	if l == nil {
		return false
	}
	return l.IsLevelEnabled(LevelInfo)
}

// IsWarnEnabled returns true if warn level logging is enabled.
func (l *Logger) IsWarnEnabled() bool {
	if l == nil {
		return false
	}
	return l.IsLevelEnabled(LevelWarn)
}

// IsErrorEnabled returns true if error level logging is enabled.
func (l *Logger) IsErrorEnabled() bool {
	if l == nil {
		return false
	}
	return l.IsLevelEnabled(LevelError)
}

// IsFatalEnabled returns true if fatal level logging is enabled.
func (l *Logger) IsFatalEnabled() bool {
	if l == nil {
		return false
	}
	return l.IsLevelEnabled(LevelFatal)
}

// SetLevelResolver sets a dynamic level resolver function (thread-safe).
// The resolver is called for each log entry to determine the effective log level,
// enabling runtime adjustment based on conditions like system load, error rates, or request context.
// Set to nil to disable dynamic resolution.
//
// Example:
//
//	// Adaptive logging based on error rate
//	var errorCount atomic.Int64
//	logger.SetLevelResolver(func(ctx context.Context) LogLevel {
//	    if errorCount.Load() > 100 {
//	        return LevelWarn  // Reduce logging under high error rate
//	    }
//	    return LevelDebug
//	})
func (l *Logger) SetLevelResolver(resolver LevelResolver) {
	if l == nil {
		return
	}
	if resolver == nil {
		l.levelResolver.Store(nil)
	} else {
		l.levelResolver.Store(&resolver)
	}
}

// GetLevelResolver returns the current level resolver function.
// Returns nil if no resolver is set.
func (l *Logger) GetLevelResolver() LevelResolver {
	if l == nil {
		return nil
	}
	return l.getLevelResolver()
}

// getLevelResolver safely returns the level resolver function.
func (l *Logger) getLevelResolver() LevelResolver {
	if ptr := l.levelResolver.Load(); ptr != nil {
		return *ptr
	}
	return nil
}

// ============================================================================
// Context Extractor Methods
// ============================================================================

// AddContextExtractor adds a context extractor to the logger (thread-safe).
// Extractors are called in order to extract fields from context during logging.
// If the logger has no extractors, the provided extractor becomes the first one.
// Returns ErrNilExtractor if the extractor is nil, or ErrLoggerClosed if the logger is closed.
func (l *Logger) AddContextExtractor(extractor ContextExtractor) error {
	if l == nil {
		return ErrNilLogger
	}
	if extractor == nil {
		return ErrNilExtractor
	}
	if l.closed.Load() {
		return ErrLoggerClosed
	}

	l.contextExtractorsMu.Lock()
	defer l.contextExtractorsMu.Unlock()

	// Load existing registry or create new one
	var registry *contextExtractorRegistry
	if existing := l.loadContextExtractors(); existing != nil {
		registry = existing.clone()
	} else {
		registry = newContextExtractorRegistry()
	}

	registry.Add(extractor)
	l.contextExtractors.Store(registry)
	return nil
}

// SetContextExtractors replaces all context extractors with the provided list (thread-safe).
// Pass no arguments to clear all extractors (extraction then yields no fields).
// Returns ErrLoggerClosed if the logger is closed.
func (l *Logger) SetContextExtractors(extractors ...ContextExtractor) error {
	if l == nil {
		return ErrNilLogger
	}
	if l.closed.Load() {
		return ErrLoggerClosed
	}

	// Same mutex discipline as AddContextExtractor and SetHooks: the whole-replace
	// store is part of the Clone-Modify-Store sequence contextExtractorsMu protects,
	// so a concurrent AddContextExtractor cannot interleave its clone-modify-store
	// with this replacement and be silently lost.
	l.contextExtractorsMu.Lock()
	defer l.contextExtractorsMu.Unlock()

	if len(extractors) == 0 {
		// Store an empty registry rather than a nil pointer:
		// the cleared state stays a well-formed registry: Extract returns nil,
		// GetContextExtractors an empty slice,
		// while a nil pointer is reserved for the never-configured state.
		l.contextExtractors.Store(newContextExtractorRegistry())
		return nil
	}

	registry := newContextExtractorRegistry()
	for _, extractor := range extractors {
		registry.Add(extractor)
	}
	l.contextExtractors.Store(registry)
	return nil
}

// GetContextExtractors returns a copy of the current context extractors (thread-safe).
// Returns nil only when extractors were never configured;
// after SetContextExtractors() with no arguments it returns an empty non-nil slice.
func (l *Logger) GetContextExtractors() []ContextExtractor {
	if l == nil {
		return nil
	}
	registry := l.loadContextExtractors()
	if registry == nil {
		return nil
	}
	extractorsPtr := registry.extractorsPtr.Load()
	if extractorsPtr == nil {
		return nil
	}
	extractors := make([]ContextExtractor, len(*extractorsPtr))
	copy(extractors, *extractorsPtr)
	return extractors
}

// ============================================================================
// Hook Methods
// ============================================================================

// AddHook registers a hook for a specific event type (thread-safe).
// Hooks are called in order during the logging lifecycle.
// Returns ErrNilHook if the hook is nil, or ErrLoggerClosed if the logger is closed.
func (l *Logger) AddHook(event HookEvent, hook Hook) error {
	if l == nil {
		return ErrNilLogger
	}
	if hook == nil {
		return ErrNilHook
	}
	if l.closed.Load() {
		return ErrLoggerClosed
	}

	l.hooksMu.Lock()
	defer l.hooksMu.Unlock()

	// Load existing registry or create new one
	var registry *HookRegistry
	if existing := l.loadHooks(); existing != nil {
		registry = existing.clone()
	} else {
		registry = NewHookRegistry()
	}

	registry.Add(event, hook)
	l.hooks.Store(registry)
	return nil
}

// SetHooks replaces the hook registry with the provided one (thread-safe).
// Pass nil to clear all hooks.
// Returns ErrLoggerClosed if the logger is closed.
func (l *Logger) SetHooks(registry *HookRegistry) error {
	if l == nil {
		return ErrNilLogger
	}
	if l.closed.Load() {
		return ErrLoggerClosed
	}

	l.hooksMu.Lock()
	defer l.hooksMu.Unlock()

	if registry == nil {
		// Store an empty registry rather than a nil pointer:
		// nil is reserved for the never-configured state (the allocation-free no-hooks fast path),
		// while clearing produces a well-formed empty registry whose Trigger is a no-op,
		// and whose GetHooks returns an empty clone.
		l.hooks.Store(NewHookRegistry())
		return nil
	}

	l.hooks.Store(registry.clone())
	return nil
}

// GetHooks returns a copy of the current hook registry (thread-safe).
// Returns nil only when hooks were never configured; after SetHooks(nil),
// it returns a non-nil empty clone of the cleared registry.
func (l *Logger) GetHooks() *HookRegistry {
	if l == nil {
		return nil
	}
	if registry := l.loadHooks(); registry != nil {
		return registry.clone()
	}
	return nil
}

// triggerHooks triggers hooks for the given event and context.
// Returns an error if any hook returns an error.
func (l *Logger) triggerHooks(ctx context.Context, hookCtx *HookContext) error {
	if registry := l.loadHooks(); registry != nil {
		if reentrantHookCall() {
			// This call arrives from a hook that is itself logging through this logger.
			// Re-triggering hooks would recurse without bound and end in a fatal,
			// unrecoverable stack overflow; the entry is written without hooks instead —
			// see reentrantHookCall.
			return nil
		}
		return registry.Trigger(ctx, hookCtx.Event, hookCtx)
	}
	return nil
}

// reentrantHookCall reports whether this goroutine is already inside hook dispatch for a log entry.
// That is, a hook logged through this logger whose entry is now reaching hook dispatch again.
// Go has no recover for the "goroutine stack exceeds" fatal error,
// so an unguarded logging hook — a natural audit-hook mistake — otherwise kills the process.
//
// Detection counts two frame classes, and two or more of either combined mean
// a log entry was started from inside a hook:
//
//   - Funnel frames: every log entry on both API layers passes through exactly one funnel frame
//     whose function name contains "logCoreWithDepth" —
//     the hooks/no-hooks pipelines logCoreWithDepth/logCoreWithDepthHooks;
//     the branch happens in their callers, which carry no matching name (see logCoreWithDepth).
//     Both pipelines are far too large to inline.
//     A normal triggerHooks call sees at most one such frame (the current entry's own funnel);
//     a second one belongs to an outer entry being logged from inside a hook.
//
//   - Filter-hook frames: fireFilterHook sits between the pre-funnel filtering phase
//     (processFields/applyMessageSecurity) and triggerHooks, so a HookOnFilter dispatch
//     always carries that frame — BEFORE the current entry's funnel frame exists.
//     An entry whose redaction fires HookOnFilter from inside a hook therefore stacks a
//     second fireFilterHook with no second funnel to count, which an unguarded audit hook
//     (logging a credential-shaped message) would otherwise recurse on without bound.
//
// OnRotate-style single-shot callbacks that log still dispatch (their event frame
// carries no counted name at dispatch depth); entries such a hook logs are written
// without hooks, per the one-extra-level contract.
func reentrantHookCall() bool {
	var pcs [24]uintptr
	n := runtime.Callers(3, pcs[:]) // skip Callers, reentrantHookCall, triggerHooks
	prefix := internal.DDPackagePrefix() + "."
	depth := 0
	for i := 0; i < n; i++ {
		fn := runtime.FuncForPC(pcs[i] - 1)
		if fn == nil {
			continue
		}
		name := fn.Name()
		if strings.HasPrefix(name, prefix) &&
			(strings.Contains(name, "logCoreWithDepth") || strings.Contains(name, "fireFilterHook")) {
			depth++
			if depth >= 2 {
				return true
			}
		}
	}
	return false
}

// ============================================================================
// Sampling Methods
// ============================================================================

// shouldSample determines if a log message should be recorded based on sampling configuration.
// Returns true if:
//   - Sampling is disabled (default)
//   - The counter is less than or equal to Initial
//   - The counter, minus Initial, modulo Thereafter equals 0
//
// Thread-safe using atomic operations for counter and mutex only for tick reset.
func (l *Logger) shouldSample() bool {
	state := l.loadSamplingState()
	if state == nil {
		return true // No sampling configured
	}

	if state.config == nil || !state.config.Enabled {
		return true
	}

	var count int64

	// Check if tick interval has passed and reset if needed, then increment atomically.
	// Both run under the lock so a reset cannot race with another goroutine's increment.
	if state.config.Tick > 0 {
		state.startMu.Lock()
		elapsed := time.Since(state.start)
		if elapsed >= state.config.Tick {
			state.counter.Store(0)
			state.start = time.Now()
		}
		count = state.counter.Add(1)
		state.startMu.Unlock()
	} else {
		// No tick reset needed — pure atomic increment
		count = state.counter.Add(1)
	}

	// Always log the first Initial messages
	if count <= int64(state.config.Initial) {
		return true
	}

	// Log 1 out of every Thereafter messages after Initial
	if state.config.Thereafter > 0 {
		return (count-int64(state.config.Initial))%int64(state.config.Thereafter) == 0
	}

	// If Thereafter is 0 after Initial, don't log anymore
	return false
}

// SetSampling enables or disables log sampling at runtime (thread-safe).
// Pass nil to disable sampling. The config is copied, so the caller's value is never mutated.
func (l *Logger) SetSampling(config *SamplingConfig) {
	if l == nil {
		return
	}
	if l.closed.Load() {
		return
	}

	if config == nil || !config.Enabled {
		// Store an explicit disabled state rather than a nil pointer:
		// the cleared state is distinguishable from never-configured; GetSampling reports nil for both,
		// and shouldSample passes everything through.
		disabledState := &samplingState{
			config: &SamplingConfig{Enabled: false},
		}
		disabledState.counter.Store(0)
		l.sampling.Store(disabledState)
		return
	}

	// Create a copy to avoid mutating caller's config
	cfg := &SamplingConfig{
		Enabled:    config.Enabled,
		Initial:    config.Initial,
		Thereafter: config.Thereafter,
		Tick:       config.Tick,
	}

	// Apply defaults to the copy
	if cfg.Initial < 0 {
		cfg.Initial = 0
	}
	// Thereafter=0 is valid and means "log nothing after Initial"
	// Thereafter<0 is treated as "log everything" (set to 1)
	if cfg.Thereafter < 0 {
		cfg.Thereafter = 1
	}
	if cfg.Tick <= 0 {
		cfg.Tick = 0 // No tick reset
	}

	newState := &samplingState{
		config: cfg,
		start:  time.Now(),
	}
	newState.counter.Store(0)
	l.sampling.Store(newState)
}

// GetSampling returns a copy of the current sampling configuration (thread-safe).
// Returns nil if sampling is not enabled. Mutating the returned value does not affect the logger;
// use SetSampling to change the configuration.
func (l *Logger) GetSampling() *SamplingConfig {
	if l == nil {
		return nil
	}
	state := l.loadSamplingState()
	if state == nil {
		return nil
	}
	if state.config == nil || !state.config.Enabled {
		return nil
	}
	copied := *state.config
	return &copied
}

// ============================================================================
// Security Methods
// ============================================================================

// SetSecurityConfig atomically sets the security configuration (thread-safe).
// The configuration is cloned before being stored,
// so later mutations of the caller's config or of its SensitiveFilter do not affect the logger —
// matching New(), which also clones Config.Security.
func (l *Logger) SetSecurityConfig(config *SecurityConfig) {
	if l == nil {
		return
	}
	if config == nil {
		config = DefaultSecurityConfig()
	}
	config = config.Clone()
	// Update rate limiter when security config changes.
	// Store atomically: the hot path reads rateLimiter without a lock.
	if config.RateLimitConfig != nil {
		l.rateLimiter.Store(internal.NewRateLimiter(config.RateLimitConfig))
	} else {
		l.rateLimiter.Store(nil)
	}
	l.securityConfig.Store(config)
}

// GetSecurityConfig returns a copy of the current security configuration (thread-safe).
// Returns DefaultSecurityConfig() if no security config has been set.
// The returned config is a clone, so modifications do not affect the logger's config.
// For internal use within the logger, use getSecurityConfig() which returns the original.
func (l *Logger) GetSecurityConfig() *SecurityConfig {
	if l == nil {
		return nil
	}
	secConfig := l.securityConfig.Load()
	if secConfig == nil {
		return DefaultSecurityConfig()
	}
	return secConfig.Clone()
}

// getSecurityConfig returns the current security configuration (internal use).
// This returns the original config pointer, not a clone, for efficiency.
// For external access, use GetSecurityConfig() which returns a safe clone.
func (l *Logger) getSecurityConfig() *SecurityConfig {
	if secConfig := l.securityConfig.Load(); secConfig != nil {
		return secConfig
	}
	return DefaultSecurityConfig()
}

// processFields processes and filters structured fields
func (l *Logger) processFields(fields []Field) []Field {
	if len(fields) == 0 {
		return fields
	}

	// Validate field keys if validation is enabled
	l.validateFields(fields)

	secConfig := l.getSecurityConfig()
	if secConfig == nil || secConfig.SensitiveFilter == nil || !secConfig.SensitiveFilter.IsEnabled() {
		return fields // Early return - no allocation
	}

	// First pass: check if any field actually needs filtering
	// This avoids allocation when all values are non-sensitive
	needsFiltering := false
	hasPatterns := secConfig.SensitiveFilter.PatternCount() > 0

	for _, field := range fields {
		// Check if value is a string that might contain sensitive data patterns.
		// Cheapest discriminating check first: with patterns registered, any string field forces a scan,
		// and the other two conditions set the same flag,
		// so ordering only affects which check short-circuits — never the outcome.
		// Typed kinds: string → scan gate,
		// numeric kinds and Duration → never complex,
		// Time → also not complex; only Any-kind values consult the filter-scan predicate.
		// AnyValueNeedsFilterScan is deliberately broader than IsComplexValue —
		// it answers "can this rendering carry scannable text", not "is this JSON-complex":
		// a plain string boxed into an Any field renders verbatim like a string field,
		// and error/Stringer renderings and pointer dereferences are text too.
		// The historical IsComplexValue gate let all of those shapes skip the sweep entirely.
		if field.Type == internal.FieldTypeString && hasPatterns {
			needsFiltering = true
			break
		}
		if field.Type == internal.FieldTypeAny {
			if internal.AnyValueNeedsFilterScan(field.AnyValue()) && hasPatterns {
				needsFiltering = true
				break
			}
		}
		// Check if key is sensitive (requires redaction regardless of patterns)
		if internal.IsSensitiveKey(field.Key) {
			needsFiltering = true
			break
		}
	}

	// If no field needs filtering, return original slice
	if !needsFiltering {
		return fields
	}

	// Filter each field using copy-on-write: allocate the result slice only when a value is redacted.
	// The common case (no sensitive data present) returns the original slice with zero allocations.
	var result []Field
	for i, field := range fields {
		var filtered any
		switch field.Type {
		case internal.FieldTypeString:
			// String fast path: same semantics as FilterValueRecursive's string branch,
			// but the usually-unchanged result stays a plain string —
			// returning it inside an `any` would allocate a boxed copy per string field per log call.
			str := field.StringValue()
			if fs := secConfig.SensitiveFilter.FilterString(field.Key, str); fs != str {
				filtered = fs
			} else {
				continue // unchanged — defer allocation until a real redaction occurs
			}
		default:
			if !internal.IsFilterScalarKind(field.Type) {
				var redacted bool
				filtered, redacted = secConfig.SensitiveFilter.filterValueRecursiveTracking(field.Key, field.AnyValue())
				if !redacted {
					// Nothing was redacted: keep the original value.
					// The recursive filter rebuilds containers as []any / map[string]any even when clean,
					// and treating that rebuild as a redaction fired HookOnFilter + audit events for untouched content,
					// and degraded output shapes ([]byte base64 -> number arrays).
					continue
				}
				break
			}
			// Scalar fast path: numbers, booleans, and durations can never match a value pattern,
			// so only the key check applies (patterns match text shapes) —
			// the same outcome as filterValueRecursiveTracking's scalar path and duration walk.
			// The filter is enabled here (IsEnabled == enabled.Load).
			// Reading the field's key, not its boxed value, keeps the value out of the tracker;
			// its slow-path reflection leaks every boxed scalar to the heap.
			if !internal.IsSensitiveKey(field.Key) {
				continue
			}
			filtered = "[REDACTED]"
		}
		// First redaction: lazily allocate result and seed it with the originals.
		if result == nil {
			result = make([]Field, len(fields))
			copy(result, fields)
		}
		result[i] = internal.NewAnyField(field.Key, filtered)
		// Notify HookOnFilter subscribers (key only — never the value).
		l.fireFilterHook(field.Key)
		// Emit audit event for sensitive data redaction
		if l.auditLogger != nil {
			l.auditLogger.LogSensitiveDataRedaction("", field.Key, "field value redacted during processing")
		}
	}

	if result == nil {
		return fields
	}
	return result
}

// fireFilterHook notifies HookOnFilter subscribers that sensitive data was redacted.
// key is the redacted field's key, or empty for message-level redaction.
// It carries only the key (never the redacted value,
// to avoid re-leaking the very data the filter removed).
// It is a no-op — and allocation-free — when no hooks are registered.
func (l *Logger) fireFilterHook(key string) {
	if l.loadHooks() == nil {
		return
	}
	hookCtx := &HookContext{Event: HookOnFilter, Timestamp: time.Now()}
	if key != "" {
		hookCtx.Metadata = map[string]any{"field": key}
	}
	_ = l.triggerHooks(context.Background(), hookCtx)
}

// applyMessageSecurity applies sensitive data filtering to the raw message (before formatting)
func (l *Logger) applyMessageSecurity(message string) string {
	secConfig := l.getSecurityConfig()
	if secConfig == nil {
		return internal.SanitizeControlChars(message)
	}

	if secConfig.SensitiveFilter != nil && secConfig.SensitiveFilter.IsEnabled() {
		filtered := secConfig.SensitiveFilter.Filter(message)
		if filtered != message {
			l.fireFilterHook("")
			// Audit the message-level redaction for parity with the field path:
			// sensitive data reaching the raw message is the more serious sighting,
			// so it must not be the one redaction class missing from the audit trail.
			if l.auditLogger != nil {
				l.auditLogger.LogSensitiveDataRedaction("", "", "message-level redaction during processing")
			}
			message = filtered
		}
	}

	return internal.SanitizeControlChars(message)
}

// applySizeLimitBuffer applies the message size limit to a formatted log line,
// after formatting and before writing, truncating the buffer in place.
func (l *Logger) applySizeLimitBuffer(buf *bytes.Buffer) {
	secConfig := l.getSecurityConfig()
	if secConfig == nil {
		return
	}

	if secConfig.MaxMessageSize > 0 && buf.Len() > secConfig.MaxMessageSize {
		const ellipsis = "..."
		// Reserve room for the ellipsis so the result never exceeds MaxMessageSize.
		// When the limit is too small to hold the ellipsis, hard-truncate instead.
		limit := secConfig.MaxMessageSize
		useEllipsis := limit >= len(ellipsis)
		if useEllipsis {
			limit -= len(ellipsis)
		}
		// Truncate at a valid UTF-8 rune boundary to avoid corrupting multi-byte characters
		message := buf.Bytes()
		truncIdx := limit
		for truncIdx > 0 && !utf8.RuneStart(message[truncIdx]) {
			truncIdx--
		}
		buf.Truncate(truncIdx)
		if useEllipsis {
			buf.WriteString(ellipsis)
		}
	}
}

// stderrNoticeInterval bounds how often field-validation notices reach stderr.
// A warn-mode validation misfire on a hot path would otherwise write one stderr
// line per log call; when stderr is a pipe (systemd, container runtime), a full
// pipe blocks the writing goroutine — one notice per interval keeps the signal
// without the flood.
const stderrNoticeInterval = time.Second

var lastValidationNotice atomic.Int64

func reportValidationNotice(err error) {
	now := time.Now().UnixNano()
	last := lastValidationNotice.Load()
	if now-last < int64(stderrNoticeInterval) {
		return
	}
	if !lastValidationNotice.CompareAndSwap(last, now) {
		return
	}
	fmt.Fprintf(os.Stderr, "dd: field validation: %v (further notices suppressed for %v)\n", err, stderrNoticeInterval)
}

// validateFields validates field keys against the configured naming convention.
// In warn mode, validation errors are logged as warnings.
// In strict mode, validation errors are logged as errors.
func (l *Logger) validateFields(fields []Field) {
	fv := l.getFieldValidation()
	if fv == nil || fv.Mode == FieldValidationNone {
		return
	}

	for _, field := range fields {
		if err := fv.ValidateFieldKey(field.Key); err != nil {
			reportValidationNotice(err)
		}
	}
}

// getFieldValidation returns the field validation configuration, or nil when no validation is set.
func (l *Logger) getFieldValidation() *FieldValidationConfig {
	return l.fieldValidation.Load()
}

// SetFieldValidation sets the field validation configuration at runtime (thread-safe).
// The configuration is copied, so later mutations of the caller's value do not affect the logger.
//
// Example:
//
//	// Enable strict snake_case validation
//	logger.SetFieldValidation(dd.StrictSnakeCaseConfig())
func (l *Logger) SetFieldValidation(config *FieldValidationConfig) {
	if l == nil {
		return
	}
	if config == nil || config.Mode == FieldValidationNone {
		l.fieldValidation.Store(nil)
	} else {
		fv := *config // copy: FieldValidationConfig holds only value fields
		l.fieldValidation.Store(&fv)
	}
}

// GetFieldValidation returns a copy of the current field validation configuration.
// Returns nil if no validation is configured. Mutating the returned value does not affect the logger;
// use SetFieldValidation to change it.
func (l *Logger) GetFieldValidation() *FieldValidationConfig {
	if l == nil {
		return nil
	}
	if fv := l.getFieldValidation(); fv != nil {
		copied := *fv
		return &copied
	}
	return nil
}

// ============================================================================
// Writer Methods
// ============================================================================

// AddWriter adds a writer to the logger in a thread-safe manner.
// Returns ErrNilWriter if writer is nil, ErrLoggerClosed if the logger is closed,
// and ErrMaxWritersExceeded when the writer list already holds the 100-writer maximum.
func (l *Logger) AddWriter(writer io.Writer) error {
	if l == nil {
		return ErrNilLogger
	}
	if writer == nil {
		return ErrNilWriter
	}

	if l.closed.Load() {
		return ErrLoggerClosed
	}

	l.writersMu.Lock()
	defer l.writersMu.Unlock()

	if err := addToWriterList(&l.writersPtr, writer, false); err != nil {
		if errors.Is(err, errWriterListClosed) {
			return ErrLoggerClosed
		}
		return err
	}

	// Wire FileWriter rotation callback to trigger HookOnRotate — AFTER the list
	// add succeeded. Wiring first and rolling back on failure would let two
	// loggers sharing one *FileWriter race: the failing rollback could clear the
	// OTHER logger's already-installed callback (SetOnRotateCallback holds a
	// single slot). The cost of wiring post-add is a rotation firing before the
	// callback lands delivers no OnRotate hooks — identical to the pre-existing
	// behavior for a writer already mid-rotation when it was added.
	if fw, ok := writer.(*FileWriter); ok {
		fw.SetOnRotateCallback(func(path string) {
			if registry := l.loadHooks(); registry != nil {
				hookCtx := &HookContext{
					Event:     HookOnRotate,
					Timestamp: time.Now(),
					Metadata:  map[string]any{"path": path},
				}
				_ = registry.Trigger(context.Background(), HookOnRotate, hookCtx)
			}
		})
	}
	return nil
}

// RemoveWriter removes a writer from the logger in a thread-safe manner.
// Returns ErrNilWriter if writer is nil, ErrLoggerClosed if the logger is closed,
// and ErrWriterNotFound when the writer is not registered.
func (l *Logger) RemoveWriter(writer io.Writer) error {
	if l == nil {
		return ErrNilLogger
	}
	if writer == nil {
		return ErrNilWriter
	}

	if l.closed.Load() {
		return ErrLoggerClosed
	}

	l.writersMu.Lock()
	defer l.writersMu.Unlock()

	if err := removeFromWriterList(&l.writersPtr, writer); err != nil {
		if errors.Is(err, errWriterListClosed) {
			return ErrLoggerClosed
		}
		return err // ErrWriterNotFound
	}

	// Un-wire the rotation callback added by AddWriter: the closure captures
	// this Logger, so leaving it installed on a removed *FileWriter would keep
	// the whole logger (buffers, filter, registries) reachable through a writer
	// the caller now owns again. HookOnRotate from a writer outside the logger's
	// list has no observable meaning anyway.
	if fw, ok := writer.(*FileWriter); ok {
		fw.SetOnRotateCallback(nil)
	}
	return nil
}

// WriterCount returns the number of registered writers (thread-safe).
func (l *Logger) WriterCount() int {
	if l == nil {
		return 0
	}
	writersPtr := l.writersPtr.Load()
	if writersPtr == nil {
		return 0
	}
	return len(*writersPtr)
}

// Flush flushes all buffered writers (thread-safe).
// Writers that implement Flusher interface will be flushed.
// A panic raised by a writer's Flush method is recovered and returned as an error.
// Returns the first flush error, or nil when all writers flush successfully.
func (l *Logger) Flush() error {
	if l == nil {
		return nil
	}
	writersPtr := l.writersPtr.Load()
	if writersPtr == nil {
		return nil
	}

	var firstErr error
	for _, w := range *writersPtr {
		if flusher, ok := w.(Flusher); ok {
			if err := safeFlush(flusher); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// safeFlush calls a writer's Flush with panic recovery. SEC-003:
// Flush is a public API entry point with no surrounding recover,
// so a panicking writer must not crash the caller (mirrors safeWrite/safeClose).
func safeFlush(f Flusher) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("flush panic: %v", r)
		}
	}()
	return f.Flush()
}

// writeMessageBuffer writes one formatted log line to all configured writers,
// and releases the line buffer back to the pool. It takes ownership of buf:
// callers must not touch buf after this returns.
// The trailing newline is appended to the assembled line,
// so each writer receives the complete entry in a SINGLE Write call:
// a line is never split across two writes, preventing interleaved corruption ("msgAmsgB\n\n")
// when two goroutines share a writer.
// Writers are still called through safeWrite, so a panicking writer is recovered here,
// rather than unwinding into logCoreWithDepth's deferred recover —
// which would skip the AfterLog hook and, for Fatal, skip handleFatal() entirely.
func (l *Logger) writeMessageBuffer(buf *bytes.Buffer) {
	if l.closed.Load() || buf.Len() == 0 {
		internal.PutLineBuffer(buf)
		return
	}

	writersPtr := l.writersPtr.Load()
	if writersPtr == nil || len(*writersPtr) == 0 {
		internal.PutLineBuffer(buf)
		return
	}
	writers := *writersPtr

	buf.WriteByte('\n')
	line := buf.Bytes()
	for _, writer := range writers {
		if _, err := l.safeWrite(writer, line); err != nil {
			l.handleWriteError(writer, err)
		}
	}

	internal.PutLineBuffer(buf)
}

// handleWriteError handles write errors by calling both legacy handler and hooks.
func (l *Logger) handleWriteError(writer io.Writer, err error) {
	// Call legacy write error handler
	if handler := l.getWriteErrorHandler(); handler != nil {
		l.safeCallWriteErrorHandler(handler, writer, err)
	}

	// Trigger OnError hook. Fast path when no hooks are registered:
	// skip the HookContext allocation and time.Now() call, mirroring the hasHooks fast path in logCoreWithDepth.
	if l.loadHooks() == nil {
		return
	}
	hookCtx := &HookContext{
		Event:     HookOnError,
		Error:     err,
		Writer:    writer,
		Timestamp: time.Now(),
	}
	// context.Background() like every other trigger site: this is a per-event dispatch context,
	// not a lifecycle signal: a stored ctx would be canceled after Close but live after Shutdown,
	// two different semantics for one event handed to OnError hooks.
	_ = l.triggerHooks(context.Background(), hookCtx)
}

// safeCallWriteErrorHandler calls the user WriteErrorHandler with panic recovery.
// SEC-003: recovered here rather than by logCoreWithDepth's deferred recover,
// for the same reason as safeWrite — a panic unwinding that far would skip the AfterLog hook and,
// for Fatal logs, handleFatal() entirely.
func (l *Logger) safeCallWriteErrorHandler(handler WriteErrorHandler, writer io.Writer, err error) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: write error handler panic: %v (original write error: %v)\n", r, err)
		}
	}()
	handler(writer, err)
}

// safeWrite writes to a writer with panic recovery.
// Prevents a panicking writer from crashing the entire application,
// or blocking other writers in a multi-writer setup.
func (l *Logger) safeWrite(writer io.Writer, buf []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("writer panic: %v", r)
		}
	}()
	return writer.Write(buf)
}

// ============================================================================
// Lifecycle Methods
// ============================================================================

// closeWritersLocked flushes and closes all writers. Must be called with writersMu held.
// Teardown is unconditional: once this runs,
// the writer list is swapped out and its writers are unreachable to every other code path,
// so the loop must run to completion —
// aborting on the caller's deadline —
// or bailing out before the swap after the logger is already marked closed —
// would leak the writers and their file handles permanently.
// Deadline semantics are enforced by the callers instead:
// Shutdown returns early on ctx expiry while this loop finishes in the background,
// and Shutdown's entry check handles an already-expired context before anything is taken.
func (l *Logger) closeWritersLocked() error {
	currentWriters := l.writersPtr.Swap(nil)
	if currentWriters == nil {
		return nil
	}

	errs := make([]error, 0, len(*currentWriters))
	for _, writer := range *currentWriters {
		// flushAndCloseWriter implements the shared flush-before-close teardown
		// discipline (see its doc comment).
		if err := flushAndCloseWriter(writer); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// Close closes the logger and all associated resources (thread-safe).
// If multiple writers fail to close, all errors are collected and returned.
// Triggers OnClose hooks before closing writers.
// Waits for in-flight security filter goroutines to complete before closing writers.
// Writers implementing the Flusher interface are flushed before being closed,
// so buffered data is not lost even for custom writers whose Close does not flush or does not exist.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	return l.teardown(context.Background())
}

// teardown is the single ordered shutdown sequence shared by Close and Shutdown:
// OnClose hooks (with the caller-supplied context — Background for Close,
// the shutdown context for Shutdown), audit close,
// drain of in-flight security filter goroutines, then flush+close of writers.
// Sharing one sequence keeps Close and Shutdown in lock-step —
// the same wait for filter goroutines and the same step order —
// so the two entry points cannot drift apart.
func (l *Logger) teardown(hookCtx context.Context) error {
	// Trigger OnClose hook
	hook := &HookContext{
		Event:     HookOnClose,
		Timestamp: time.Now(),
	}
	_ = l.triggerHooks(hookCtx, hook)

	// Close audit logger.
	// Its Close has no failure mode the caller can act on during logger teardown —
	// audit events are best-effort by design — so the error is intentionally discarded.
	if l.auditLogger != nil {
		_ = l.auditLogger.Close()
	}

	// Best-effort wait for in-flight security filter goroutines before closing writers.
	// The bound is generous for default-timeout (50ms) scans, but large inputs scale
	// the filter timeout up (security.go scaledFilterTimeout) and a scan runs to
	// completion once started (Go regexp is not interruptible), so on such workloads
	// this warning can fire without resource consequence: filter goroutines only
	// process strings and never touch writers.
	if !l.WaitForFilterGoroutines(defaultFilterTimeout * 4) {
		fmt.Fprintln(os.Stderr, "[dd] Warning: some filter goroutines did not complete during close")
	}

	l.writersMu.Lock()
	defer l.writersMu.Unlock()

	return l.closeWritersLocked()
}

// Shutdown gracefully closes the logger with a timeout; the recommended close path in production.
//
// Shutdown performs the following steps:
//  1. Marks the logger as closed to prevent new log entries
//  2. Triggers OnClose hooks with the provided context
//  3. Waits for any in-flight operations to complete
//  4. Flushes and closes all writers; this step always runs to completion, ignoring the deadline
//
// If the timeout is exceeded, Shutdown returns the context error (context.DeadlineExceeded);
// teardown errors from the background sequence are discarded.
//
// An already-expired context fails fast: its error is returned and the logger is left open,
// so shutdown can be retried with a fresh context (or Close).
//
// On a timeout DURING teardown, Shutdown returns the context error.
// Writer teardown continues in the background: the writers have already been taken out of the logger,
// and the flush/close loop always runs to completion,
// so no writer is leaked even though the caller stopped waiting.
// A subsequent Close or Shutdown returns nil immediately (the logger is already marked closed),
// not as a guarantee that the background teardown has finished.
//
// Recommended usage:
//
//	logger, _ := dd.New(dd.DefaultConfig())
//	defer func() {
//	    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
//	    defer cancel()
//	    if err := logger.Shutdown(ctx); err != nil {
//	        fmt.Fprintf(os.Stderr, "Logger shutdown error: %v\n", err)
//	    }
//	}()
func (l *Logger) Shutdown(ctx context.Context) error {
	if l == nil {
		return nil
	}
	// Fail fast on an already-expired context BEFORE marking the logger closed:
	// returning here leaves the logger open, so shutdown can be retried with a
	// fresh context (or Close). Past the CAS the logger is marked closed for good —
	// writer teardown itself is unconditional and cannot be aborted by ctx
	// (see closeWritersLocked).
	if err := ctx.Err(); err != nil {
		return err
	}

	if !l.closed.CompareAndSwap(false, true) {
		return nil // Already closed
	}

	// Create a done channel to signal completion
	done := make(chan error, 1)

	go func() {
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "dd: recovered from panic during Shutdown: %v\n", r)
				select {
				case done <- fmt.Errorf("shutdown panic: %v", r):
				default:
				}
			}
		}()

		// teardown runs to completion regardless of the caller's deadline:
		// if ctx expires first, Shutdown returns the context error;
		// the shared sequence finishes flushing/closing in the background.
		done <- l.teardown(ctx)
	}()

	// Wait for completion or timeout
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// IsClosed returns true if the logger has been closed (thread-safe).
func (l *Logger) IsClosed() bool {
	if l == nil {
		return false
	}
	return l.closed.Load()
}

// handleFatal handles fatal log messages with timeout protection.
// If Close() takes longer than defaultFatalFlushTimeout,
// a warning is printed and the fatal termination proceeds anyway to prevent indefinite hanging.
func (l *Logger) handleFatal() {
	done := make(chan struct{})
	go func() {
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "dd: recovered from panic during fatal close: %v\n", r)
			}
			close(done)
		}()
		_ = l.Close()
	}()

	select {
	case <-done:
		// Close completed successfully
	case <-time.After(defaultFatalFlushTimeout):
		fmt.Fprintf(os.Stderr, "[dd] Warning: logger close timed out after %s\n", defaultFatalFlushTimeout)
	}

	if l.fatalHandler != nil {
		safeCallFatalHandler(l.fatalHandler)
	} else {
		os.Exit(1)
	}
}

// safeCallFatalHandler invokes the user FatalHandler with panic recovery.
// SEC-003: handleFatal runs inside logCoreWithDepth,
// whose deferred recover would swallow a handler panic —
// silently leaving the process running after a Fatal log —
// the same no-exit bug class that safeCallWriteErrorHandler guards against.
// A panicking handler falls back to the documented default — os.Exit(1) —
// so the fatal path always ends in a defined termination behavior.
func safeCallFatalHandler(handler FatalHandler) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: fatal handler panic (falling back to exit 1): %v\n", r)
			os.Exit(1)
		}
	}()
	handler()
}

// ActiveFilterGoroutines returns the number of active filter goroutines in the security filter.
// Use it to monitor for goroutine leaks in high-concurrency scenarios.
// A consistently high count may indicate that filter operations are timing out frequently.
func (l *Logger) ActiveFilterGoroutines() int32 {
	if l == nil {
		return 0
	}
	secConfig := l.getSecurityConfig()
	if secConfig == nil || secConfig.SensitiveFilter == nil {
		return 0
	}
	return secConfig.SensitiveFilter.ActiveGoroutineCount()
}

// WaitForFilterGoroutines waits for all active filter goroutines to complete,
// or until the timeout is reached.
//
// IMPORTANT: Call this before Close() in graceful shutdown scenarios to prevent goroutine leaks.
// The security filter may spawn background goroutines to process large inputs with regex patterns.
// Failing to wait for these goroutines can result in resource leaks.
//
// Example graceful shutdown:
//
//	// 1. Stop accepting new requests/logs
//	// 2. Wait for filter goroutines (use 2-5 seconds typically)
//	if !logger.WaitForFilterGoroutines(3 * time.Second) {
//	    log.Println("Warning: some filter goroutines did not complete in time")
//	}
//	// 3. Close the logger
//	logger.Close()
//
// Returns true if all goroutines completed, false if timeout was reached.
func (l *Logger) WaitForFilterGoroutines(timeout time.Duration) bool {
	if l == nil {
		return true
	}
	secConfig := l.getSecurityConfig()
	if secConfig == nil || secConfig.SensitiveFilter == nil {
		return true
	}
	return secConfig.SensitiveFilter.WaitForGoroutines(timeout)
}

// ============================================================================
// Log Methods
// ============================================================================

// logEntry contains the data needed to write a log entry
type logEntry struct {
	msg            string
	caller         string // pre-resolved caller (entry-site capture); empty if not resolved
	fields         []Field
	originalFields []Field // fields before processing (for hooks)
}

// logCore is the internal implementation for all log methods. It handles security filtering, hooks,
// formatting, writing, and fatal handling. The arg-family entry carries no fields slice,
// so the hooks branch here is for pipeline uniformity rather than escape hygiene (see logCoreDispatchDepth).
func (l *Logger) logCore(level LogLevel, entry logEntry) {
	if l.loadHooks() != nil {
		l.logCoreWithDepthHooks(level, entry, 0)
		return
	}
	l.logCoreWithDepth(level, entry, 0)
}

// logCoreWithDepth is the no-hooks half of the dispatch funnel;
// see logCoreDispatchDepth for the split rationale.
// It is used by LoggerEntry to skip the extra stack frames introduced by the entry wrapper.
// It must never touch HookContext: with no hook stores reachable from this function,
// the caller's variadic fields slice stays stack-allocated.
//
// WHY TWO PIPELINES: escape analysis is path-insensitive,
// so a shared funnel that can store entry.fields into a heap HookContext leaks,
// on every structured log call and even when no hooks are registered,
// the caller's variadic field slice to the heap (measured as 96-128 B + 1 alloc per entry).
// The hooks branch therefore lives in each pipeline CALLER (logCore, logFiltered,
// logFilteredPrefiltered), never in a shared dispatcher. NAME CONSTRAINT:
// both pipelines MUST contain "logCoreWithDepth" in their names,
// and no other frame between the entry method and them may —
// reentrantHookCall counts matching frames and requires exactly one per entry (see its doc comment).
func (l *Logger) logCoreWithDepth(level LogLevel, entry logEntry, extraDepth int) {
	// SEC-003: Recover from panics in formatting, field processing, and writing.
	// A logging library must never crash the application.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: recovered from panic in logCore: %v\n", r)
		}
	}()

	// Extract context fields from configured extractors. When extractors are registered,
	// they are called with context.Background() since log methods do not accept a context parameter.
	// Fields are merged with the entry fields so they appear in the final output.
	var contextFields []Field
	if registry := l.loadContextExtractors(); registry != nil {
		contextFields = registry.Extract(context.Background())
	}

	// Merge context fields with entry fields (entry fields take precedence)
	allFields := entry.fields
	if len(contextFields) > 0 {
		if len(allFields) == 0 {
			// Context fields have not been filtered yet — apply security filtering
			allFields = l.processFields(contextFields)
		} else {
			// entry.fields are already filtered; contextFields need filtering
			allFields = mergeFieldSlices(l.processFields(contextFields), allFields)
		}
	}

	callerDepth := l.callerDepth + extraDepth
	// Entry methods resolve the caller at their own (shallow) stack position and pass it in;
	// resolving here would force the stack capture to unwind every intervening library frame,
	// the dominant CPU cost per pprof.
	// The formatter-position resolution remains as a fallback for paths without entry-site capture,
	// so caller reporting can never be silently lost.
	caller := entry.caller
	if l.dynamicCaller && caller == "" {
		caller = l.formatter.ResolveCaller(callerDepth)
	}
	// FormatFastWithMessageBytes keeps entry.msg/entry.fields stack-resident:
	// its message/caller parameters are leak-free (see its ESCAPE-HYGIENE note),
	// so the logEntry struct — variadic fields slice included — never escapes.
	line := l.formatter.FormatFastWithMessageBytes(level, caller, entry.msg, allFields)

	// Post-format byte rate gate (Fatal is exempt:
	// it must always be written before handleFatal runs).
	// The formatted message size is only known here,
	// so byte limiting (MaxBytesPerSecond) is enforced at this point,
	// not in the pre-format shouldLog gate.
	if level != LevelFatal {
		// Load once: rateLimiter may be swapped concurrently by SetSecurityConfig.
		if rl := l.rateLimiter.Load(); rl != nil && !rl.AllowBytes(line.Len()) {
			internal.PutLineBuffer(line)
			if l.auditLogger != nil {
				l.auditLogger.LogRateLimitExceeded("log message byte-limited", nil)
			}
			return
		}
	}

	l.applySizeLimitBuffer(line)
	l.writeMessageBuffer(line)

	if level == LevelFatal {
		l.handleFatal()
	}
}

// logCoreWithDepthHooks is the hooks half of the dispatch funnel;
// see logCoreDispatchDepth for the split rationale and the name constraint.
// Behaviorally identical across both pipelines:
// BeforeLog can suppress the entry (Fatal exempt), AfterLog always fires after the write,
// and both see the merged field set.
func (l *Logger) logCoreWithDepthHooks(level LogLevel, entry logEntry, extraDepth int) {
	// SEC-003: Recover from panics in formatting, field processing, hooks, and writing.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: recovered from panic in logCore: %v\n", r)
		}
	}()

	// Extract context fields from configured extractors (same contract as logCoreWithDepth).
	var contextFields []Field
	if registry := l.loadContextExtractors(); registry != nil {
		contextFields = registry.Extract(context.Background())
	}

	// Merge context fields with entry fields (entry fields take precedence)
	allFields := entry.fields
	if len(contextFields) > 0 {
		if len(allFields) == 0 {
			allFields = l.processFields(contextFields)
		} else {
			allFields = mergeFieldSlices(l.processFields(contextFields), allFields)
		}
	}

	hookCtx := &HookContext{
		Event:          HookBeforeLog,
		Level:          level,
		Message:        entry.msg,
		Fields:         allFields,
		OriginalFields: entry.originalFields,
		Timestamp:      time.Now(),
	}
	if err := l.triggerHooks(context.Background(), hookCtx); err != nil {
		if level != LevelFatal {
			return // Hook aborted the log
		}
		// Fatal is exempt from hook suppression, like the byte gate below:
		// the entry must be written and handleFatal must run,
		// because the default fatal path terminates the process.
	}

	callerDepth := l.callerDepth + extraDepth
	caller := entry.caller
	if l.dynamicCaller && caller == "" {
		caller = l.formatter.ResolveCaller(callerDepth)
	}
	line := l.formatter.FormatWithMessageBytes(level, caller, entry.msg, allFields)

	if level != LevelFatal {
		// Load once: rateLimiter may be swapped concurrently by SetSecurityConfig.
		if rl := l.rateLimiter.Load(); rl != nil && !rl.AllowBytes(line.Len()) {
			internal.PutLineBuffer(line)
			if l.auditLogger != nil {
				l.auditLogger.LogRateLimitExceeded("log message byte-limited", nil)
			}
			return
		}
	}

	l.applySizeLimitBuffer(line)
	l.writeMessageBuffer(line)

	// Trigger AfterLog hook. A fresh HookContext, not an in-place Event rewrite of the BeforeLog one:
	// a hook that retains the pointer (audit-style usage) would otherwise race with the write here,
	// seeing the event silently flip underneath it.
	afterCtx := &HookContext{
		Event:          HookAfterLog,
		Level:          level,
		Message:        entry.msg,
		Fields:         allFields,
		OriginalFields: entry.originalFields,
		Timestamp:      hookCtx.Timestamp,
	}
	_ = l.triggerHooks(context.Background(), afterCtx)

	if level == LevelFatal {
		l.handleFatal()
	}
}

// logDispatch is the single funnel for the non-structured entry methods (Log, the level wrappers,
// and the Print family). Every entry method calls it DIRECTLY —
// CaptureEntryCaller relies on this fixed frame shape (see internal.CaptureEntryCaller);
// routing one entry method through another would shift the caller capture onto the wrong frame.
func (l *Logger) logDispatch(level LogLevel, args ...any) {
	if l == nil {
		return
	}
	if !l.shouldLog(level) {
		return
	}

	// Entry-dispatch caller capture (see internal.EntryCaller).
	var caller string
	if l.dynamicCaller {
		caller = internal.EntryCaller(l.formatter.FullPath())
	}
	msg := l.applyMessageSecurity(l.formatter.FormatArgsToString(args...))
	l.logCore(level, logEntry{msg: msg, caller: caller})
}

// logfDispatch is logDispatch for the formatted-message entry family (Logf,
// the level wrappers, and Printf).
// Same frame-shape requirement.
func (l *Logger) logfDispatch(level LogLevel, format string, args ...any) {
	if l == nil {
		return
	}
	if !l.shouldLog(level) {
		return
	}

	// Entry-dispatch caller capture (see internal.EntryCaller).
	var caller string
	if l.dynamicCaller {
		caller = internal.EntryCaller(l.formatter.FullPath())
	}
	msg := l.applyMessageSecurity(fmt.Sprintf(format, args...))
	l.logCore(level, logEntry{msg: msg, caller: caller})
}

// logWithDispatch is logDispatch for the structured entry family (LogWith and the level wrappers).
// Same frame-shape requirement.
func (l *Logger) logWithDispatch(level LogLevel, msg string, fields ...Field) {
	if l == nil {
		return
	}
	if !l.shouldLog(level) {
		return
	}

	// Entry-dispatch caller capture (see internal.EntryCaller).
	var caller string
	if l.dynamicCaller {
		caller = internal.EntryCaller(l.formatter.FullPath())
	}
	l.logFiltered(level, msg, fields, caller, 0)
}

// logFiltered runs the post-gate pipeline shared by both structured-logging layers —
// (*Logger).logWithDispatch (extraDepth 0) and the (*LoggerEntry) dispatchers (extraDepth entryCallerDepth):
// the hook copy of original fields, message security filtering,
// and field processing. caller is the entry-dispatch caller capture. The hooks branch is made HERE,
// not in a shared funnel,
// so the no-hooks pipeline never stores entry.fields into hook context memory —
// that store is what forces the caller's variadic field slice to the heap (see logCoreWithDepth).
func (l *Logger) logFiltered(level LogLevel, msg string, fields []Field, caller string, extraDepth int) {
	if l.loadHooks() != nil {
		l.logFilteredHooks(level, msg, fields, caller, extraDepth)
		return
	}
	msg = l.applyMessageSecurity(msg)
	processedFields := l.processFields(fields)
	l.logCoreWithDepth(level, logEntry{
		msg:    msg,
		caller: caller,
		fields: processedFields,
	}, extraDepth)
}

// logFilteredHooks is logFiltered's hooks pipeline. It runs the same steps in the same order,
// and additionally hands the hooks pipeline a heap-owned copy of the processed fields:
// hooks retain HookContext.Fields beyond the call,
// and that store is what would otherwise force the caller's (potentially stack-allocated)
// variadic slice to the heap.
// The formatter reads the same copy the hooks see,
// so a BeforeLog hook mutating Fields still affects the written line.
func (l *Logger) logFilteredHooks(level LogLevel, msg string, fields []Field, caller string, extraDepth int) {
	// Copy original fields for the hooks (they may need them)
	var originalFields []Field
	if len(fields) > 0 {
		originalFields = make([]Field, len(fields))
		copy(originalFields, fields)
	}

	msg = l.applyMessageSecurity(msg)
	processedFields := l.processFields(fields)

	var fieldsForHooks []Field
	if len(processedFields) > 0 {
		fieldsForHooks = make([]Field, len(processedFields))
		copy(fieldsForHooks, processedFields)
	}

	l.logCoreWithDepthHooks(level, logEntry{
		msg:            msg,
		caller:         caller,
		fields:         fieldsForHooks,
		originalFields: originalFields,
	}, extraDepth)
}

// logFilteredPrefiltered is logFiltered for fields that were already security-filtered —
// LoggerEntry preset fields filtered once at WithFields time (see newLoggerEntry).
// The no-hooks fast path skips processFields and the hook copy of original fields:
// it is only taken when no hooks are registered,
// and the security configuration is unchanged since the pre-filter,
// so the skipped steps have no observable effect.
// The hooks branch is a rare-window backstop that re-runs both (see below).
func (l *Logger) logFilteredPrefiltered(level LogLevel, msg string, fields []Field, caller string, extraDepth int) {
	if l.loadHooks() != nil {
		// Reachable only in the AddHook window between the entry dispatcher's
		// preset-fields-prefiltered check and this call (plus direct callers).
		// Aligned with logFilteredHooks: hooks get the original-fields copy, and
		// the fields — filtered once at WithFields time under the then-current
		// security config — are re-run through processFields so a pattern set
		// installed inside that window still applies to this entry.
		originalFields := make([]Field, len(fields))
		copy(originalFields, fields)
		processedFields := l.processFields(fields)
		fieldsForHooks := make([]Field, len(processedFields))
		copy(fieldsForHooks, processedFields)
		l.logCoreWithDepthHooks(level, logEntry{
			msg:            l.applyMessageSecurity(msg),
			caller:         caller,
			fields:         fieldsForHooks,
			originalFields: originalFields,
		}, extraDepth)
		return
	}
	msg = l.applyMessageSecurity(msg)
	l.logCoreWithDepth(level, logEntry{
		msg:    msg,
		caller: caller,
		fields: fields,
	}, extraDepth)
}

// Log logs a message at the specified level.
// A level outside [LevelDebug, LevelFatal] drops the entry silently (unlike
// SetLevel, which validates) — compute levels defensively or clamp before calling.
func (l *Logger) Log(level LogLevel, args ...any) { l.logDispatch(level, args...) }

// Logf logs a formatted message at the specified level
func (l *Logger) Logf(level LogLevel, format string, args ...any) {
	l.logfDispatch(level, format, args...)
}

// LogWith logs a structured message with fields at the specified level
func (l *Logger) LogWith(level LogLevel, msg string, fields ...Field) {
	l.logWithDispatch(level, msg, fields...)
}

// Debug logs a message at DEBUG level.
func (l *Logger) Debug(args ...any) { l.logDispatch(LevelDebug, args...) }

// Info logs a message at INFO level.
func (l *Logger) Info(args ...any) { l.logDispatch(LevelInfo, args...) }

// Warn logs a message at WARN level.
func (l *Logger) Warn(args ...any) { l.logDispatch(LevelWarn, args...) }

// Error logs a message at ERROR level.
func (l *Logger) Error(args ...any) { l.logDispatch(LevelError, args...) }

// Fatal logs a message at FATAL level, then runs the fatal termination path:
// the logger is flushed and closed, then os.Exit(1) is called, skipping deferred functions.
// If a custom FatalHandler is set, it is invoked instead and is responsible for exiting.
// For graceful shutdown, use Error() with custom logic.
func (l *Logger) Fatal(args ...any) { l.logDispatch(LevelFatal, args...) }

// Debugf logs a formatted message at DEBUG level.
func (l *Logger) Debugf(format string, args ...any) { l.logfDispatch(LevelDebug, format, args...) }

// Infof logs a formatted message at INFO level.
func (l *Logger) Infof(format string, args ...any) { l.logfDispatch(LevelInfo, format, args...) }

// Warnf logs a formatted message at WARN level.
func (l *Logger) Warnf(format string, args ...any) { l.logfDispatch(LevelWarn, format, args...) }

// Errorf logs a formatted message at ERROR level.
func (l *Logger) Errorf(format string, args ...any) { l.logfDispatch(LevelError, format, args...) }

// Fatalf logs a formatted message at FATAL level, then runs the fatal termination path:
// the logger is flushed and closed, then os.Exit(1) is called, skipping deferred functions.
// If a custom FatalHandler is set, it is invoked instead and is responsible for exiting.
// For graceful shutdown, use Errorf() with custom logic.
func (l *Logger) Fatalf(format string, args ...any) { l.logfDispatch(LevelFatal, format, args...) }

// DebugWith logs a structured message with fields at DEBUG level.
func (l *Logger) DebugWith(msg string, fields ...Field) {
	l.logWithDispatch(LevelDebug, msg, fields...)
}

// InfoWith logs a structured message with fields at INFO level.
func (l *Logger) InfoWith(msg string, fields ...Field) {
	l.logWithDispatch(LevelInfo, msg, fields...)
}

// WarnWith logs a structured message with fields at WARN level.
func (l *Logger) WarnWith(msg string, fields ...Field) {
	l.logWithDispatch(LevelWarn, msg, fields...)
}

// ErrorWith logs a structured message with fields at ERROR level.
func (l *Logger) ErrorWith(msg string, fields ...Field) {
	l.logWithDispatch(LevelError, msg, fields...)
}

// FatalWith logs a structured message at FATAL level, then runs the fatal termination path:
// the logger is flushed and closed, then os.Exit(1) is called, skipping deferred functions.
// If a custom FatalHandler is set, it is invoked instead and is responsible for exiting.
// For graceful shutdown, use ErrorWith() with custom logic.
func (l *Logger) FatalWith(msg string, fields ...Field) {
	l.logWithDispatch(LevelFatal, msg, fields...)
}

// fmt package replacement methods — output via the logger's configured writers with caller info,
// using LevelInfo for filtering and applying sensitive-data filtering based on SecurityConfig.
//
// The package-level dd.Print / dd.Println / dd.Printf functions do NOT call these methods:
// they dispatch straight to Default().logDispatch/logfDispatch,
// so the entry-caller capture sees exactly one entry-method frame.
// See the FRAME-SHAPE NOTE in debug_visual.go.
//
// Both layers funnel into the same dispatchers, so behavior is identical —
// do not "simplify" one layer into delegating to the other;
// it shifts the caller frame and breaks caller reporting.
//
// NOTE: These methods are NOT the debug-visualization helpers logger.Text / logger.JSON,
// nor dd.Text / dd.JSON — both write directly to stdout WITHOUT security filtering,
// and must never be used with sensitive data.
//
// DESIGN NOTE: Print() and Println() behave identically in this library.
// Unlike the standard fmt package,
// both produce identical output because the underlying Log() method always adds a trailing newline.

// Print writes to configured writers with caller info and newline.
// Uses LevelInfo for filtering. Arguments are joined with spaces.
// Applies sensitive data filtering based on SecurityConfig.
func (l *Logger) Print(args ...any) { l.logDispatch(LevelInfo, args...) }

// Println writes to configured writers with caller info and newline.
// Uses LevelInfo for filtering. Applies sensitive data filtering based on SecurityConfig.
//
// Note: Behaves identically to Print() — the underlying Log() method always adds a trailing newline.
// This differs from fmt.Println behavior.
func (l *Logger) Println(args ...any) { l.logDispatch(LevelInfo, args...) }

// Printf formats according to a format specifier and writes to configured writers with caller info.
// Uses LevelInfo for filtering.
func (l *Logger) Printf(format string, args ...any) {
	l.logfDispatch(LevelInfo, format, args...)
}

// Debug utilities - Text and JSON output for debugging
//
// The JSON helpers are duplicated from the package-level dd.JSON/dd.JSONF in debug_visual.go,
// not delegated: they resolve the caller at a FIXED depth (debugVisualizationDepth = 2),
// so each layer must call internal.Output* directly.
// Delegating would add a stack frame and report the wrapper, not the caller.
// See debug_visual.go for the full rationale.
//
// Text/Textf do not resolve the caller;
// the package-level dd.Text/dd.Textf delegate to these methods (see debug_visual.go),
// so they are not duplicated.

// Text outputs data as pretty-printed format to stdout for debugging.
//
// SECURITY WARNING: No sensitive data filtering is applied —
// do not use with sensitive data in production environments.
// For secure logging, use logger.Info(), logger.Debug(), etc., which apply sensitive data filtering.
func (l *Logger) Text(data ...any) {
	internal.OutputTextData(os.Stdout, data...)
}

// Textf outputs formatted text to stdout for debugging.
func (l *Logger) Textf(format string, args ...any) {
	formatted := fmt.Sprintf(format, args...)
	_, _ = fmt.Fprintln(os.Stdout, formatted) // debug output: stdout write errors are not actionable // no meaningful recovery for a test call
}

// JSON outputs data as JSON to stdout for debugging.
func (l *Logger) JSON(data ...any) {
	caller := internal.GetCaller(debugVisualizationDepth, false)
	internal.OutputJSON(os.Stdout, caller, data...)
}

// JSONF outputs formatted JSON to stdout for debugging.
func (l *Logger) JSONF(format string, args ...any) {
	formatted := fmt.Sprintf(format, args...)
	caller := internal.GetCaller(debugVisualizationDepth, false)
	internal.OutputJSON(os.Stdout, caller, formatted)
}

// ============================================================================
// Global Logger State and Functions
// ============================================================================

// Global logger state variables
var (
	defaultLogger atomic.Pointer[Logger]
	defaultOnce   sync.Once
	// defaultInitErr stores the error from Default()'s build attempt, if any;
	// a nil pointer means initialization succeeded or has not occurred yet.
	// It is an atomic.Pointer[error] rather than an atomic.Value,
	// so every Store is type-consistent by construction:
	// atomic.Value panics when the same Value receives different concrete error types,
	// and the sentinel workaround that constraint forces (a placeholder *errorString)
	// would reintroduce exactly that panic on the failure path it guards.
	defaultInitErr atomic.Pointer[error]

	// backgroundCloseWg tracks goroutines spawned by SetDefault/InitDefault to close old loggers.
	// Prevents goroutine leaks during rapid replacement.
	backgroundCloseWg sync.WaitGroup
)

// DefaultInitError returns the error that occurred during default logger initialization.
// Returns nil if initialization was successful or hasn't occurred yet,
// so applications can detect a default logger running in fallback mode.
//
// Example:
//
//	logger := dd.Default()
//	if err := dd.DefaultInitError(); err != nil {
//	    log.Printf("Warning: default logger initialized with error: %v", err)
//	}
func DefaultInitError() error {
	if p := defaultInitErr.Load(); p != nil {
		return *p
	}
	return nil
}

// DefaultWithErr returns the default logger and any initialization error,
// for verifying that the default logger was created correctly.
//
// Example:
//
//	logger, err := dd.DefaultWithErr()
//	if err != nil {
//	    // Handle initialization error
//	    log.Fatalf("Failed to initialize default logger: %v", err)
//	}
//	logger.Info("Application started")
func DefaultWithErr() (*Logger, error) {
	return Default(), DefaultInitError()
}

// Default returns the default global logger (thread-safe).
// The logger is created on first call with default configuration.
// Package-level convenience functions use this logger.
// Note: If SetDefault() is called before Default(), the custom logger is returned.
//
// To check whether initialization succeeded, use DefaultInitError() or DefaultWithErr():
//
//	if err := dd.DefaultInitError(); err != nil {
//	    // Logger is running in fallback mode
//	}
func Default() *Logger {
	if logger := defaultLogger.Load(); logger != nil {
		return logger
	}

	defaultOnce.Do(func() {
		// Only create if not already set by SetDefault()
		if defaultLogger.Load() == nil {
			logger, err := DefaultConfig().build()
			if err != nil {
				// Store the error for later retrieval
				defaultInitErr.Store(&err)

				// Print warning to stderr about fallback logger creation
				fmt.Fprintf(os.Stderr, "[dd] WARNING: Default logger initialization failed: %v\n", err)
				fmt.Fprintln(os.Stderr, "[dd] WARNING: Using fallback logger with stderr output")

				// Create fallback logger via the normal Config→internalConfig mapping (toInternalConfig),
				// then force stderr output.
				// The fallback thus carries every Config field in lock-step with the primary path,
				// instead of hand-rolling a partial internalConfig.
				fallbackInternalCfg := DefaultConfig().toInternalConfig()
				fallbackInternalCfg.writers = []io.Writer{os.Stderr}
				// The fallback config is fully defaulted (no audit config, a single non-nil writer),
				// so newFromInternalConfig cannot fail here and ignoring the error is safe.
				logger, _ = newFromInternalConfig(fallbackInternalCfg)
			}
			// Install via CAS rather than Store:
			// if SetDefault/InitDefault stored a logger while this build was running,
			// the user's logger wins and the freshly built one is closed.
			// A plain Store would silently overwrite the user's logger —
			// discarding their configuration and leaking it (it was never closed by anyone).
			if logger != nil && !defaultLogger.CompareAndSwap(nil, logger) {
				_ = logger.Close() // lost the install race; don't leak our build
			}
		}
	})

	return defaultLogger.Load()
}

// SetDefault sets the default global logger (thread-safe).
// If a previous default logger exists, it is safely closed in background.
// Passing nil is ignored (no change).
func SetDefault(logger *Logger) {
	if logger == nil {
		return
	}

	closePreviousDefault(defaultLogger.Swap(logger))

	// Clear any initialization error recorded by a previous (fallback) default logger:
	// the newly installed logger is caller-provided and known-good,
	// so DefaultInitError/DefaultWithErr must not keep reporting the stale error.
	// Mirrors InitDefault's clear-on-success.
	defaultInitErr.Store(nil)
}

// InitDefault initializes the default logger with the provided configuration.
// Returns an error if initialization fails. If a default logger already exists,
// it is closed and replaced with a new one.
// Passing more than one config is rejected with ErrMultipleConfigs — the same misuse guard as New —
// instead of silently ignoring the extras.
//
// Example:
//
//	cfg := dd.DefaultConfig()
//	cfg.Level = dd.LevelDebug
//	if err := dd.InitDefault(cfg); err != nil {
//	    log.Fatalf("Failed to initialize logger: %v", err)
//	}
func InitDefault(cfg ...Config) error {
	if len(cfg) > 1 {
		return fmt.Errorf("%w: %d configs provided, expected 0 or 1", ErrMultipleConfigs, len(cfg))
	}
	var c Config
	if len(cfg) > 0 {
		c = cfg[0]
	} else {
		c = DefaultConfig()
	}
	logger, err := c.build()
	if err != nil {
		return err
	}

	oldLogger := defaultLogger.Swap(logger)
	closePreviousDefault(oldLogger)

	// Clear any previous initialization error
	defaultInitErr.Store(nil)

	return nil
}

// closePreviousDefault closes a previously-installed default logger after a short delay,
// on a tracked background goroutine,
// so in-flight writes to the old logger can drain before it is torn down.
// A nil oldLogger is a no-op. Shared by SetDefault and InitDefault.
func closePreviousDefault(oldLogger *Logger) {
	if oldLogger == nil {
		return
	}
	backgroundCloseWg.Go(func() {
		time.Sleep(defaultLoggerCloseDelay)
		_ = oldLogger.Close()
	})
}

// ============================================================================
// Package-level Logging Functions (use default logger)
//
// FRAME-SHAPE NOTE: these functions call the dispatch funnels directly —
// logDispatch/logfDispatch/logWithDispatch —
// not the (*Logger).Log/Logf/LogWith/Print entry methods.
// The entry-caller capture assumes exactly one entry-method frame between user code and the funnel;
// routing a package-level function through another entry method adds a second frame,
// making the capture report this wrapper (e.g. "logger.go:NNN") as the caller.
// With the direct call,
// the package-level function itself is the entry-method frame and the capture lands on user code.

// Debug logs a message at DEBUG level using the default logger.
func Debug(args ...any) { Default().logDispatch(LevelDebug, args...) }

// Info logs a message at INFO level using the default logger.
func Info(args ...any) { Default().logDispatch(LevelInfo, args...) }

// Warn logs a message at WARN level using the default logger.
func Warn(args ...any) { Default().logDispatch(LevelWarn, args...) }

// Error logs a message at ERROR level using the default logger.
func Error(args ...any) { Default().logDispatch(LevelError, args...) }

// Fatal logs a message at FATAL level using the default logger,
// then runs the fatal termination path: the logger is flushed and closed,
// then os.Exit(1) is called, skipping deferred functions.
// If a custom FatalHandler is set, it is invoked instead and is responsible for exiting.
// For graceful shutdown, use Error() with custom logic.
func Fatal(args ...any) { Default().logDispatch(LevelFatal, args...) }

// Debugf logs a formatted message at DEBUG level using the default logger.
func Debugf(format string, args ...any) { Default().logfDispatch(LevelDebug, format, args...) }

// Infof logs a formatted message at INFO level using the default logger.
func Infof(format string, args ...any) { Default().logfDispatch(LevelInfo, format, args...) }

// Warnf logs a formatted message at WARN level using the default logger.
func Warnf(format string, args ...any) { Default().logfDispatch(LevelWarn, format, args...) }

// Errorf logs a formatted message at ERROR level using the default logger.
func Errorf(format string, args ...any) { Default().logfDispatch(LevelError, format, args...) }

// Fatalf logs a formatted message at FATAL level using the default logger,
// then runs the fatal termination path: the logger is flushed and closed,
// then os.Exit(1) is called, skipping deferred functions.
// If a custom FatalHandler is set, it is invoked instead and is responsible for exiting.
// For graceful shutdown, use Errorf() with custom logic.
func Fatalf(format string, args ...any) { Default().logfDispatch(LevelFatal, format, args...) }

// SetLevel sets the log level for the default logger.
// Returns ErrInvalidLevel if the level is outside the valid range [LevelDebug, LevelFatal].
func SetLevel(level LogLevel) error {
	return Default().SetLevel(level)
}

// GetLevel returns the current log level of the default logger.
func GetLevel() LogLevel {
	return Default().GetLevel()
}

// ============================================================================
// Generic Level Logging Functions
// ============================================================================

// Log logs a message at the specified level using the default logger.
func Log(level LogLevel, args ...any) { Default().logDispatch(level, args...) }

// Logf logs a formatted message at the specified level using the default logger.
func Logf(level LogLevel, format string, args ...any) {
	Default().logfDispatch(level, format, args...)
}

// LogWith logs a structured message at the specified level using the default logger.
func LogWith(level LogLevel, msg string, fields ...Field) {
	Default().logWithDispatch(level, msg, fields...)
}

// ============================================================================
// Level Check Functions
// ============================================================================

// IsLevelEnabled checks if the specified log level is enabled for the default logger.
func IsLevelEnabled(level LogLevel) bool { return Default().IsLevelEnabled(level) }

// IsDebugEnabled checks if DEBUG level is enabled for the default logger.
func IsDebugEnabled() bool { return Default().IsDebugEnabled() }

// IsInfoEnabled checks if INFO level is enabled for the default logger.
func IsInfoEnabled() bool { return Default().IsInfoEnabled() }

// IsWarnEnabled checks if WARN level is enabled for the default logger.
func IsWarnEnabled() bool { return Default().IsWarnEnabled() }

// IsErrorEnabled checks if ERROR level is enabled for the default logger.
func IsErrorEnabled() bool { return Default().IsErrorEnabled() }

// IsFatalEnabled checks if FATAL level is enabled for the default logger.
func IsFatalEnabled() bool { return Default().IsFatalEnabled() }

// ============================================================================
// Field Chaining Functions
// ============================================================================

// WithFields returns a LoggerEntry with pre-set fields using the default logger.
// The fields are inherited by all logging calls on the returned entry.
//
// Example:
//
//	dd.WithFields(dd.String("service", "api"), dd.String("version", "1.0")).
//	    Info("request received")
func WithFields(fields ...Field) *LoggerEntry {
	return Default().WithFields(fields...)
}

// WithField returns a LoggerEntry with a single pre-set field using the default logger.
//
// Example:
//
//	dd.WithField("request_id", "abc123").Info("processing request")
func WithField(key string, value any) *LoggerEntry {
	return Default().WithField(key, value)
}

// ============================================================================
// Lifecycle Functions
// ============================================================================

// Flush flushes any buffered data in the default logger.
// It mirrors Logger.Flush: writers implementing Flusher are flushed,
// and the first flush error (or a recovered writer-Flush panic) is returned.
func Flush() error { return Default().Flush() }

// Close closes the default logger and all associated resources (thread-safe).
// Package-level counterpart of Logger.Close, completing the lifecycle mirror alongside Flush;
// it returns the errors joined from closing each writer, mirroring Logger.Close.
// After Close, package-level log functions behave as they would on a closed Logger:
// entries are dropped, though a Fatal log still runs its termination path.
//
// Prefer Shutdown for production code paths that need a bounded teardown.
//
// Example:
//
//	defer dd.Close()
func Close() error { return Default().Close() }

// Shutdown gracefully closes the default logger with a timeout (thread-safe).
// Package-level counterpart of Logger.Shutdown;
// on timeout the writer teardown continues in the background;
// see Logger.Shutdown for the full semantics.
//
// Example:
//
//	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
//	defer cancel()
//	if err := dd.Shutdown(ctx); err != nil {
//	    fmt.Fprintf(os.Stderr, "Logger shutdown error: %v\n", err)
//	}
func Shutdown(ctx context.Context) error { return Default().Shutdown(ctx) }

// ============================================================================
// Writer Management Functions
// ============================================================================

// AddWriter adds a writer to the default logger.
// It mirrors Logger.AddWriter's error contract:
// ErrNilWriter for a nil writer, ErrLoggerClosed after Close,
// and ErrMaxWritersExceeded at the 100-writer maximum.
func AddWriter(writer io.Writer) error { return Default().AddWriter(writer) }

// RemoveWriter removes a writer from the default logger.
// It mirrors Logger.RemoveWriter's error contract:
// ErrNilWriter for a nil writer, ErrLoggerClosed after Close,
// and ErrWriterNotFound when the writer is not registered.
func RemoveWriter(writer io.Writer) error { return Default().RemoveWriter(writer) }

// WriterCount returns the number of writers in the default logger.
func WriterCount() int { return Default().WriterCount() }

// ============================================================================
// Sampling Functions
// ============================================================================

// SetSampling sets the sampling configuration for the default logger.
func SetSampling(config *SamplingConfig) { Default().SetSampling(config) }

// GetSampling returns the sampling configuration for the default logger.
func GetSampling() *SamplingConfig { return Default().GetSampling() }
