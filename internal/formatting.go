package internal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Cached default JSON options to avoid repeated allocations
var defaultJSONOptions = &JSONOptions{
	PrettyPrint: false,
	Indent:      DefaultJSONIndent,
}

// ddPackagePrefix stores the dynamically detected package path prefix,
// so the logger keeps working when the package is forked or the module path changes.
var (
	ddPackagePrefix     string
	ddPackagePrefixOnce sync.Once
)

// getDDPackagePrefix returns the package path prefix for the dd package.
// It uses runtime.Caller(0) to get the fully qualified function name,
// then extracts the module path by finding the "/internal." boundary.
// More robust than file-path-based detection, which could match unrelated directories named "dd".
func getDDPackagePrefix() string {
	ddPackagePrefixOnce.Do(func() {
		// runtime.Caller(0) returns the function name of the caller.
		// Example: github.com/cybergodev/dd/internal.getDDPackagePrefix
		// We want: github.com/cybergodev/dd
		if pc, _, _, ok := runtime.Caller(0); ok {
			fn := runtime.FuncForPC(pc).Name()
			// Find the "/internal." boundary to extract the module root.
			// The function name contains the full import path before the ".func" part.
			if idx := strings.LastIndex(fn, "/internal."); idx > 0 {
				ddPackagePrefix = fn[:idx]
				return
			}
			// Fallback: try to strip ".func" suffix for the dd package itself
			if idx := strings.LastIndex(fn, "/dd."); idx > 0 {
				ddPackagePrefix = fn[:idx+3]
				return
			}
		}
		// Fallback to known prefix if detection fails
		ddPackagePrefix = "github.com/cybergodev/dd"
	})
	return ddPackagePrefix
}

// DDPackagePrefix returns this module's package path prefix,
// for example "github.com/cybergodev/dd",
// detected at runtime so forked or renamed modules keep working.
// Prefer this over hardcoding the import path.
func DDPackagePrefix() string {
	return getDDPackagePrefix()
}

// lineBufferPool pools the bytes.Buffer objects that carry one fully formatted log line,
// from the formatter to the writers.
// The formatter fills a pooled buffer and hands ownership to the caller (FormatWithMessageBytes),
// so the write path emits the bytes directly —
// the previous design returned a string per line (bytes.Buffer.String)
// and writeMessage then copied that string into a second pooled buffer for the trailing newline;
// pprof showed the String copy alone was ~65% of allocation volume on the logging hot path.
// Initial capacity of 2048 bytes covers most common log messages:
// base (~80) + timestamp (~35) + caller (~50) + message (~500) + 10 fields (~400) + safety margin
// SECURITY: Uses bytes.Buffer (not strings.Builder)
// so pooled contents can be zeroed (see PutLineBuffer).
var lineBufferPool = sync.Pool{
	New: func() any {
		buf := &bytes.Buffer{}
		buf.Grow(2048) // optimized for typical log entries, reduced grow overhead
		return buf
	},
}

// maxLineBufferCap bounds the capacity of buffers kept in lineBufferPool.
// Buffers that had to grow beyond this (very large log lines) are dropped on return and left for GC,
// limiting sensitive-data retention in pooled memory.
const maxLineBufferCap = 4 * 1024

// maxArgsBuilderCap bounds the capacity of buffers kept in argsBuilderPool (same retention rationale as maxLineBufferCap;
// sized for the shorter joined-arguments strings that pool builds).
const maxArgsBuilderCap = 1024

// GetLineBuffer returns an empty buffer from the line pool for formatting one log line.
// Pair every Get with exactly one PutLineBuffer.
func GetLineBuffer() *bytes.Buffer {
	buf := lineBufferPool.Get().(*bytes.Buffer)
	buf.Reset() // defensive: PutLineBuffer already resets, this guards misuse
	return buf
}

// PutLineBuffer zeroes a line buffer's contents and returns it to the pool.
// Ownership of a buffer returned by FormatWithMessageBytes ends here;
// callers must pass every such buffer to PutLineBuffer exactly once, on every path.
func PutLineBuffer(buf *bytes.Buffer) {
	if buf == nil {
		return
	}
	if buf.Cap() > maxLineBufferCap {
		return // oversized: let GC reclaim it rather than retain pooled memory
	}
	// SECURITY: Zero the buffer contents before returning to pool
	zeroBuffer(buf)
	lineBufferPool.Put(buf)
}

// argsBuilderPool pools bytes.Buffer objects for argument concatenation,
// reducing allocations when formatting multiple arguments.
// Capacity 512 (raised from 256) reduces grow() overhead on the hot path.
// SECURITY: bytes.Buffer (not strings.Builder), so pooled contents can be zeroed.
var argsBuilderPool = sync.Pool{
	New: func() any {
		buf := &bytes.Buffer{}
		buf.Grow(512) // optimized for typical args concatenation
		return buf
	},
}

// paddedLevelStrings caches formatted level strings with leading spaces for alignment.
// Pre-computed to avoid repeated string formatting in the hot path.
// Format: " DEBUG", "  INFO", "  WARN", " ERROR", " FATAL" (6 chars each)
var paddedLevelStrings = [5]string{
	" DEBUG", // LevelDebug = 0
	"  INFO", // LevelInfo = 1
	"  WARN", // LevelWarn = 2
	" ERROR", // LevelError = 3
	" FATAL", // LevelFatal = 4
}

// CallerHint memoizes the index of the first user (non-dd) frame,
// per capture anchor; both values are constant for a given build and entry site.
// Knowing the offset lets the steady-state path capture only offset+1 frames —
// unwinding was the dominant CPU cost of every log call;
// pprof showed 76% of SimpleLogging when the capture sat deep in the formatter.
type CallerHint struct {
	AnchorPC uintptr
	Offset   int
}

// jsonEntryMapPool pools map[string]any objects for JSON formatting,
// reducing allocations during high-frequency JSON logging.
var jsonEntryMapPool = sync.Pool{
	New: func() any {
		m := make(map[string]any, 10) // increased from 8 for typical log entries
		return &m
	},
}

// jsonFieldsMapPool pools map[string]any objects for JSON fields,
// reducing allocations when logging with structured fields.
var jsonFieldsMapPool = sync.Pool{
	New: func() any {
		m := make(map[string]any, 6) // increased from 4 for typical field counts
		return &m
	},
}

// cachedTimeEntry stores a single cached timestamp entry
type cachedTimeEntry struct {
	sec       int64  // Unix timestamp in seconds
	formatted string // Cached formatted timestamp
}

// timeCache stores cached formatted timestamp for high-frequency logging.
// Uses atomic pointer for lock-free reads with better cache locality.
// Caches the formatted string within the same second to reduce time formatting overhead.
type timeCache struct {
	current    atomic.Pointer[cachedTimeEntry] // Atomic pointer to current cache entry
	timeFormat string                          // Time format string (immutable after creation)
	// subSecond is true when the format renders sub-second precision (e.g. "15:04:05.000").
	// The cache is keyed by whole seconds, so it must be bypassed for such formats —
	// otherwise entries in that second reused the first call's fractional digits (stale timestamps).
	subSecond bool
}

// newTimeCache creates a new time cache with the given format
func newTimeCache(timeFormat string) *timeCache {
	tc := &timeCache{
		timeFormat: timeFormat,
		subSecond:  formatHasSubSecond(timeFormat),
	}
	// Initialize with zero entry to avoid nil checks
	tc.current.Store(&cachedTimeEntry{sec: -1, formatted: ""})
	return tc
}

// formatHasSubSecond reports whether layout renders sub-second precision,
// by comparing the rendering of two times that differ only below the second mark.
// Behavior-based detection stays correct for any fractional-second layout (".000", ".999999",
// ",000", ...), without parsing the layout grammar.
func formatHasSubSecond(layout string) bool {
	base := time.Date(2006, 1, 2, 15, 4, 5, 0, time.UTC)
	frac := time.Date(2006, 1, 2, 15, 4, 5, 500000000, time.UTC)
	return base.Format(layout) != frac.Format(layout)
}

// getFormattedTime returns the formatted current time via lock-free atomic reads.
// The cache-hit path has no mutex contention.
// SECURITY: Compare-And-Swap prevents races that would format the same second inconsistently.
func (tc *timeCache) getFormattedTime() string {
	now := time.Now()

	// Sub-second formats must not use the per-second cache:
	// the cached string would freeze the fractional digits for the whole second.
	if tc.subSecond {
		return now.Format(tc.timeFormat)
	}

	currentSec := now.Unix()

	// Fast path: atomic load to check cache (completely lock-free)
	cached := tc.current.Load()
	if cached != nil && cached.sec == currentSec {
		return cached.formatted
	}

	// Slow path: format time and atomically swap
	// SECURITY: the CAS loop ensures only one goroutine updates the cache,
	// preventing races where goroutines format the same second with different nanosecond offsets
	formatted := now.Format(tc.timeFormat)
	newEntry := &cachedTimeEntry{
		sec:       currentSec,
		formatted: formatted,
	}

	// CAS loop: only update if the cache is still stale, atomically and without mutex contention.
	// SECURITY: Limit retries to prevent theoretical infinite loop.
	const maxCASRetries = 100
	for i := 0; i < maxCASRetries; i++ {
		oldEntry := tc.current.Load()
		if oldEntry != nil && oldEntry.sec == currentSec {
			// Another goroutine already updated it with the same second
			return oldEntry.formatted
		}
		if tc.current.CompareAndSwap(oldEntry, newEntry) {
			return formatted
		}
		// CAS failed, retry
	}

	// Fallback: After CAS consistently fails, check one more time for consistency
	// SECURITY: This ensures we return a cached value if available for the same second
	finalEntry := tc.current.Load()
	if finalEntry != nil && finalEntry.sec == currentSec {
		return finalEntry.formatted
	}
	// Return the locally formatted time as last resort
	// This is extremely unlikely but provides safety guarantee
	return formatted
}

// FormatterConfig holds the configuration for creating a MessageFormatter.
// It carries configuration from the root package without importing it.
type FormatterConfig struct {
	Format        LogFormat
	TimeFormat    string
	IncludeTime   bool
	IncludeLevel  bool
	FullPath      bool
	DynamicCaller bool
	JSON          *JSONOptions
}

// MessageFormatter handles formatting of log messages.
// It supports both text and JSON formats and caches resources for performance.
type MessageFormatter struct {
	format        LogFormat
	timeFormat    string
	includeTime   bool
	includeLevel  bool
	fullPath      bool
	dynamicCaller bool
	// Cached JSON options to avoid repeated allocations
	jsonOpts *JSONOptions
	// Cached merged field names to avoid allocations during logging
	cachedFieldNames *JSONFieldNames
	// Time cache for reducing time formatting overhead
	timeCache *timeCache
	// Learned anchor→offset hint for resolveDynamicCaller's short capture (the formatter-position resolver;
	// entry methods use EntryCaller, the fixed-skip resolver, instead)
	callerHint atomic.Pointer[CallerHint]
}

// NewMessageFormatter creates a new MessageFormatter with the given configuration.
func NewMessageFormatter(config *FormatterConfig) *MessageFormatter {
	mf := &MessageFormatter{
		format:        config.Format,
		timeFormat:    config.TimeFormat,
		includeTime:   config.IncludeTime,
		includeLevel:  config.IncludeLevel,
		fullPath:      config.FullPath,
		dynamicCaller: config.DynamicCaller,
		timeCache:     newTimeCache(config.TimeFormat),
	}

	// Pre-compute JSON options to avoid allocations during logging.
	// CONCURRENCY: jsonOpts.FieldNames points at the merged (formatter-owned)
	// copy, not config.JSON.FieldNames — the formatter must retain no
	// caller-owned pointers, or a post-New config mutation would race the
	// logging hot path (see MergeWithDefaults).
	if config.JSON != nil {
		// Pre-merge field names at creation time
		mf.cachedFieldNames = MergeWithDefaults(config.JSON.FieldNames)
		mf.jsonOpts = &JSONOptions{
			PrettyPrint: config.JSON.PrettyPrint,
			Indent:      config.JSON.Indent,
			FieldNames:  mf.cachedFieldNames,
		}
	} else {
		mf.jsonOpts = defaultJSONOptions
		// Use default field names when no JSON config provided
		mf.cachedFieldNames = DefaultJSONFieldNames()
	}

	return mf
}

// FormatArgsToString converts arguments to a single space-joined string for filtering;
// complex types (slices, maps, structs) are formatted as JSON.
// SECURITY: the pooled buffer is zeroed before returning to the pool.
func (f *MessageFormatter) FormatArgsToString(args ...any) string {
	if len(args) == 0 {
		return ""
	}
	if len(args) == 1 {
		return f.formatArgToString(args[0])
	}

	// Use pooled buffer for multiple arguments
	buf := argsBuilderPool.Get().(*bytes.Buffer)
	buf.Reset()

	// SECURITY: Zero buffer contents before returning to pool
	defer func() {
		if buf.Cap() > maxArgsBuilderCap {
			// Don't return large buffers to pool - let GC collect them
			// This prevents sensitive data retention in pooled memory
			return
		}
		// Zero the buffer contents for security
		zeroBuffer(buf)
		argsBuilderPool.Put(buf)
	}()

	for i, arg := range args {
		if i > 0 {
			buf.WriteByte(' ')
		}
		buf.WriteString(f.formatArgToString(arg))
	}
	return buf.String()
}

// formatArgToString converts a single argument to string.
// Uses type switch for common types to avoid fmt.Sprint reflection overhead.
func (f *MessageFormatter) formatArgToString(arg any) string {
	switch val := arg.(type) {
	case string:
		return val
	case int:
		return strconv.FormatInt(int64(val), 10)
	case int64:
		return strconv.FormatInt(val, 10)
	case int32:
		return strconv.FormatInt(int64(val), 10)
	case int16:
		return strconv.FormatInt(int64(val), 10)
	case int8:
		return strconv.FormatInt(int64(val), 10)
	case uint:
		return strconv.FormatUint(uint64(val), 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case uint32:
		return strconv.FormatUint(uint64(val), 10)
	case uint16:
		return strconv.FormatUint(uint64(val), 10)
	case uint8:
		return strconv.FormatUint(uint64(val), 10)
	case float64:
		return strconv.FormatFloat(val, 'g', -1, 64)
	case float32:
		return strconv.FormatFloat(float64(val), 'g', -1, 32)
	case bool:
		if val {
			return "true"
		}
		return "false"
	case time.Duration:
		return val.String()
	case time.Time:
		// RFC3339Nano matches the JSON path and the fields text path, which both
		// render sub-second precision; plain RFC3339 silently drops it.
		return val.Format(time.RFC3339Nano)
	case error:
		// SEC-003: user-controlled Error method;
		// FormatArgsToString is called before logCoreWithDepth's recover,
		// so the call must be panic-safe.
		return SafeErrorString(val)
	case fmt.Stringer:
		// SEC-003: user-controlled String method, same rationale as error above.
		return SafeStringerString(val)
	case nil:
		return "<nil>"
	default:
		if IsComplexValue(arg) {
			if jsonData, err := json.Marshal(ConvertValue(arg)); err == nil {
				return string(jsonData)
			}
		}
		return fmt.Sprint(arg)
	}
}

// FormatWithMessage formats a complete log message with level, caller, and fields.
func (f *MessageFormatter) FormatWithMessage(level LogLevel, callerDepth int, message string, fields []Field) string {
	// Resolve the caller from this method's own stack position (fallback capture;
	// the logger's hot path resolves at its entry sites and calls FormatWithMessageBytes directly).
	var caller string
	if f.dynamicCaller {
		caller = f.resolveDynamicCaller(callerDepth)
	}
	buf := f.FormatWithMessageBytes(level, caller, message, fields)
	s := buf.String()
	PutLineBuffer(buf)
	return s
}

// FormatWithMessageBytes is FormatWithMessage returning the formatted line in a pooled buffer,
// not a string, so the write path emits the bytes directly without a per-line string copy.
// The caller must already have resolved the caller string (empty when caller reporting is disabled;
// use EntryCaller at the logging entry site). Ownership passes to the caller,
// which must release the buffer with PutLineBuffer exactly once on every path.
func (f *MessageFormatter) FormatWithMessageBytes(level LogLevel, caller string, message string, fields []Field) *bytes.Buffer {
	buf := GetLineBuffer()
	switch f.format {
	case LogFormatJSON:
		f.formatJSONInto(buf, level, caller, message, fields)
	default:
		f.formatTextInto(buf, level, caller, message, fields)
	}
	return buf
}

// FormatFastWithMessageBytes is the allocation-lean twin of FormatWithMessageBytes for the logger's no-hooks pipeline.
// Output is byte-identical. ESCAPE-HYGIENE: this method's message/caller parameters are leak-free —
// the text and direct-JSON writers only copy bytes into buf,
// and the map-based fallback runs on strings.Clone'd copies, so its own summary never leaks them.
// That lets callers pass stack-resident strings (and a stack-resident variadic fields slice) without forcing them to the heap;
// storing the caller's message into the fallback's heap map directly would mark the caller's whole log entry —
// fields slice included — as escaping.
// A leaked string costs nothing (built strings are heap-resident, constants are static),
// so the clones are pure bookkeeping.
func (f *MessageFormatter) FormatFastWithMessageBytes(level LogLevel, caller string, message string, fields []Field) *bytes.Buffer {
	buf := GetLineBuffer()
	if f.format != LogFormatJSON {
		f.formatTextInto(buf, level, caller, message, fields)
		return buf
	}

	// Fast path: direct buffer writing, avoiding the map allocation entirely.
	// Same conditions as formatJSONInto; see its doc comment.
	fieldNames := f.getJSONFieldNames()
	if (!f.jsonOpts.PrettyPrint && allFieldsAreSimple(fields)) ||
		(f.jsonOpts.PrettyPrint && allFieldsAreScalars(fields)) {
		if f.formatJSONDirectInto(buf, level, caller, message, fields, fieldNames) {
			return buf
		}
		buf.Reset() // fast path bailed out mid-line; rebuild via the map path
	}

	f.formatJSONMapInto(buf, level, strings.Clone(caller), strings.Clone(message), fields)
	return buf
}

// formatTextInto writes the text-format log line for one entry into buf,
// which must be empty (fresh from GetLineBuffer).
// The message is written verbatim — this layer does not escape control characters;
// every logger entry path sanitizes them upstream (SanitizeControlChars), so a
// direct formatter caller must apply that itself. Text format targets
// human/console reading; use LogFormatJSON for strict line-oriented outputs
// (its encoder escapes all control characters, keeping one entry per line).
func (f *MessageFormatter) formatTextInto(buf *bytes.Buffer, level LogLevel, caller string, message string, fields []Field) {
	// Pre-calculate capacity to reduce memory allocations
	// Base: timestamp (~35) + level (7) + brackets (2) + caller (~30) + message + fields
	estimatedLen := 64 + len(message) + len(fields)*EstimatedFieldSize
	// Grow if needed.
	// Grow(n) only guarantees capacity for n more bytes beyond the current length (0 here),
	// so the argument is the full estimate, not a delta against the current capacity;
	// a delta would under-grow the buffer and defeat the single-allocation intent.
	if buf.Cap() < estimatedLen {
		buf.Grow(estimatedLen)
	}

	// Add timestamp and level with brackets
	if f.includeTime || f.includeLevel {
		buf.WriteByte('[')

		// Add timestamp (using cached time for performance)
		if f.includeTime {
			buf.WriteString(f.timeCache.getFormattedTime())
		}

		// Add level with alignment (5 character width, left-padded with spaces)
		if f.includeLevel {
			if f.includeTime {
				buf.WriteString(" ") // Space before level for alignment
			}
			// Use pre-computed padded level string to avoid repeated formatting
			if int(level) >= 0 && int(level) < len(paddedLevelStrings) {
				buf.WriteString(paddedLevelStrings[level])
			} else {
				buf.WriteString(level.String())
			}
		}

		buf.WriteByte(']')
	}

	// Add caller (resolved once in FormatWithMessage)
	if caller != "" {
		if buf.Len() > 0 {
			buf.WriteByte(' ')
		}
		buf.WriteString(caller)
	}

	// Add message
	if buf.Len() > 0 {
		buf.WriteByte(' ')
	}
	buf.WriteString(message)

	// Add fields directly to buffer to avoid intermediate string allocation.
	// Duplicate keys render every occurrence here; the JSON writers collapse
	// them last-wins (hasLaterFieldKey). Duplicates are a pathological caller
	// shape (mergeFieldSlices caps slices at 1000), and the O(n²) collapse scan
	// is deliberately not paid on the text path — the two formats agree for
	// any well-formed entry.
	if len(fields) > 0 {
		for _, field := range fields {
			if field.Key == "" {
				continue
			}
			buf.WriteByte(' ')
			// SECURITY: quote/escape the key like a value (formatStringValueBytes quotes
			// only when NeedsQuoting fires, so clean identifiers are byte-identical to the
			// previous raw write). A raw key write let a newline inside a caller-derived key
			// forge additional log lines (CWE-117), the same class the value path already guards.
			formatStringValueBytes(buf, field.Key)
			buf.WriteByte('=')
			formatFieldBytes(buf, field)
		}
	}
}

// formatJSONInto writes the JSON-format log line for one entry into buf,
// which must be empty (fresh from GetLineBuffer).
func (f *MessageFormatter) formatJSONInto(buf *bytes.Buffer, level LogLevel, caller string, message string, fields []Field) {
	fieldNames := f.getJSONFieldNames()

	// Fast path: direct buffer writing, avoiding the map allocation entirely.
	// Compact mode accepts every "simple" value the direct writer renders;
	// pretty mode additionally requires scalar values,
	// because nested arrays/objects would need pretty indentation,
	// which only the encoding/json fallback below produces.
	if (!f.jsonOpts.PrettyPrint && allFieldsAreSimple(fields)) ||
		(f.jsonOpts.PrettyPrint && allFieldsAreScalars(fields)) {
		if f.formatJSONDirectInto(buf, level, caller, message, fields, fieldNames) {
			return
		}
		buf.Reset() // fast path bailed out mid-line; rebuild via the map path
	}

	// Slow path: map-based approach for complex types or pretty print
	f.formatJSONMapInto(buf, level, caller, message, fields)
}

// formatJSONMapInto is the map-based JSON fallback for complex field types,
// and for pretty-printed entries with nested containers:
// the entry is built in pooled maps and encoded via encoding/json.
// Its message/caller/fields parameters leak into the constructed heap maps —
// callers that must keep their own data stack-resident pass copies (see FormatFastWithMessageBytes).
func (f *MessageFormatter) formatJSONMapInto(buf *bytes.Buffer, level LogLevel, caller string, message string, fields []Field) {
	fieldNames := f.getJSONFieldNames()

	// Use pooled entry map for better performance.
	entryPtr := jsonEntryMapPool.Get().(*map[string]any)
	entry := *entryPtr

	// Clear the map for reuse - clear is more efficient than delete loop
	clear(entry)

	// Add timestamp if enabled (using cached time for performance)
	if f.includeTime {
		entry[fieldNames.Timestamp] = f.timeCache.getFormattedTime()
	}

	// Add level if enabled
	if f.includeLevel {
		entry[fieldNames.Level] = level.String()
	}

	// Add caller (resolved once in FormatWithMessage)
	if caller != "" {
		entry[fieldNames.Caller] = caller
	}

	// Add message
	entry[fieldNames.Message] = message

	// Add structured fields if present
	var fieldsMapPtr *map[string]any
	fieldsCount := len(fields)
	if fieldsCount > 0 {
		// Use pooled fields map
		fieldsMapPtr = jsonFieldsMapPool.Get().(*map[string]any)
		fieldsMap := *fieldsMapPtr
		clear(fieldsMap)
		for _, field := range fields {
			if field.Key == "" {
				continue // match the text and direct-JSON paths: empty keys are dropped
			}
			v := field.Get()
			// Normalize top-level values the two paths otherwise encode differently:
			// encoding/json writes a bare float64 Duration as a nanosecond count and rejects NaN/±Inf outright,
			// while the direct writer renders Duration.String() and null.
			// SCOPE: top-level only. Durations nested inside typed containers
			// (e.g. []time.Duration) skip this switch and encode via encoding/json
			// as nanosecond counts; recursive normalization would add a reflection
			// walk to the structured JSON hot path — deliberate tradeoff.
			switch n := v.(type) {
			case float64:
				if math.IsNaN(n) || math.IsInf(n, 0) {
					v = nil
				}
			case float32:
				if math.IsNaN(float64(n)) || math.IsInf(float64(n), 0) {
					v = nil
				}
			case time.Duration:
				v = n.String()
			}
			fieldsMap[field.Key] = v
		}
		entry[fieldNames.Fields] = fieldsMap
	}

	// Format JSON directly into the line buffer (no intermediate string copy)
	FormatJSONInto(buf, entry, f.getJSONOptions())

	// SECURITY: Clean up and return maps to pool
	// For large maps, clear and discard to prevent sensitive data retention
	if fieldsMapPtr != nil {
		fieldsMap := *fieldsMapPtr
		clear(fieldsMap) // SECURITY: Zero all values before deciding
		// Use pre-clear count to decide whether to return to pool.
		// GATE CALIBER: this pool gates by entry count (<=20 keys), unlike the
		// byte-cap gates on the buffer pools — contents are cleared either way.
		if fieldsCount <= 20 {
			// Only return small maps to pool
			jsonFieldsMapPool.Put(fieldsMapPtr)
		}
		// Large maps are discarded (already cleared, GC will collect)
	}

	// Return entry map to pool (only if small)
	// Count entry fields: timestamp(1) + level(1) + caller(1) + message(1) + fields(0-1) = max 5
	clear(entry)
	// Entry maps are always small (max 5 fields), always return to pool
	jsonEntryMapPool.Put(entryPtr)
}

// allFieldsAreScalars reports whether every field renders as a single JSON token (string/number/bool/null;
// typed kinds always do), so the pretty direct writer can emit them inline without recursion.
func allFieldsAreScalars(fields []Field) bool {
	for _, field := range fields {
		if !fieldIsScalarJSON(field) {
			return false
		}
	}
	return true
}

// allFieldsAreSimple checks if all field values can be written by the fast JSON path.
// Complex types (structs, maps, slices of interfaces) require the map-based approach.
func allFieldsAreSimple(fields []Field) bool {
	for _, field := range fields {
		if !fieldIsSimpleJSON(field) {
			return false
		}
	}
	return true
}

// isSimpleJSONValue returns true if the value can be written directly to JSON,
// without going through the map-based encoding/json path.
func isSimpleJSONValue(v any) bool {
	switch v.(type) {
	case string, int, int64, int32, int16, int8,
		uint, uint64, uint32, uint16, uint8,
		float64, float32, bool, nil,
		time.Time, time.Duration:
		return true
	case []string, []int, []int64, []float64, []bool:
		return true
	default:
		return false
	}
}

// formatJSONDirectInto writes JSON directly into buf without creating maps, in compact form or —
// when PrettyPrint is enabled — with encoding/json-style indentation. Returns true on success,
// or false if the map-based fallback is needed (buf then holds a partial line the caller must Reset before the fallback).
//
// Output matches the shape encoding/json produces for the same entry (newline + indent nesting, ":
// " after keys) but with a deterministic key order (timestamp, level, caller, message,
// fields). The map fallback path emits members in Go map iteration order — NOT sorted;
// only PrettyPrint output (produced by encoding/json, which sorts map keys) is
// alphabetical. Byte-stable top-level member order therefore exists only on the
// direct path; consumers needing it should stay on compact mode.
// Scalar values are formatted by the same writers as the compact fast path,
// so the two paths stay byte-consistent.
//
// Implemented with plain helper calls rather than closures on purpose:
// the compact path is the JSON logging hot path,
// and calls through closure values cannot be inlined (measured as a ~30% JSON-path regression).
func (f *MessageFormatter) formatJSONDirectInto(buf *bytes.Buffer, level LogLevel, caller string, message string, fields []Field, fieldNames *JSONFieldNames) bool {
	if f.jsonOpts.PrettyPrint {
		return f.formatJSONDirectPrettyInto(buf, level, caller, message, fields, fieldNames)
	}
	return f.formatJSONDirectCompactInto(buf, level, caller, message, fields, fieldNames)
}

// formatJSONDirectCompactInto is the compact-mode branch of formatJSONDirectInto (see its doc comment above).
// Each member fuses its separator,
// quotes and colon into three buffer calls where the unfused sequence used five to seven —
// measurable on the JSON hot path, where a line is assembled from many small writes.
// Output is byte-identical to the shared sequence it replaces.
func (f *MessageFormatter) formatJSONDirectCompactInto(buf *bytes.Buffer, level LogLevel, caller string, message string, fields []Field, fieldNames *JSONFieldNames) bool {
	first := true
	// Write timestamp
	if f.includeTime {
		writeCompactMemberPrefix(buf, fieldNames.Timestamp, first, true)
		writeJSONStringBody(buf, f.timeCache.getFormattedTime())
		first = false
	}

	// Write level
	if f.includeLevel {
		writeCompactMemberPrefix(buf, fieldNames.Level, first, true)
		writeJSONStringBody(buf, level.String())
		first = false
	}

	// Write caller
	if caller != "" {
		writeCompactMemberPrefix(buf, fieldNames.Caller, first, true)
		writeJSONStringBody(buf, caller)
		first = false
	}

	// Write message
	writeCompactMemberPrefix(buf, fieldNames.Message, first, true)
	writeJSONStringBody(buf, message)
	first = false

	// Write fields
	if len(fields) > 0 {
		writeCompactMemberPrefix(buf, fieldNames.Fields, first, false)
		buf.WriteByte('{')
		fieldFirst := true
		for i, field := range fields {
			if field.Key == "" {
				continue
			}
			// Last-wins on duplicate keys, matching the map-based path:
			// emitting both would produce duplicate JSON members ({"k":1,"k":2}).
			if hasLaterFieldKey(fields, i+1, field.Key) {
				continue
			}
			// The inner object opener `{"fields":{` already wrote the brace:
			// the first field key opens with just a quote, later ones with a comma.
			// Field values are complete tokens (writeJSONValueFast supplies its own quotes),
			// so their prefixes end at the colon.
			writeJSONFieldKeyPrefix(buf, field.Key, fieldFirst)
			fieldFirst = false
			if !writeJSONFieldFast(buf, field) {
				return false // Need fallback for complex type
			}
		}
		buf.WriteByte('}')
	}

	buf.WriteByte('}')
	return true
}

// formatJSONDirectPrettyInto is the pretty-mode branch of formatJSONDirectInto (see its doc comment above);
// unchanged from the original shared implementation it was extracted from.
func (f *MessageFormatter) formatJSONDirectPrettyInto(buf *bytes.Buffer, level LogLevel, caller string, message string, fields []Field, fieldNames *JSONFieldNames) bool {
	indent := f.jsonOpts.Indent

	buf.WriteByte('{')

	first := true
	// Write timestamp
	if f.includeTime {
		first = jsonMemberSep(buf, true, indent, first, 1)
		writeJSONMemberKey(buf, fieldNames.Timestamp, true)
		writeJSONString(buf, f.timeCache.getFormattedTime())
	}

	// Write level
	if f.includeLevel {
		first = jsonMemberSep(buf, true, indent, first, 1)
		writeJSONMemberKey(buf, fieldNames.Level, true)
		writeJSONString(buf, level.String())
	}

	// Write caller
	if caller != "" {
		first = jsonMemberSep(buf, true, indent, first, 1)
		writeJSONMemberKey(buf, fieldNames.Caller, true)
		writeJSONString(buf, caller)
	}

	// Write message
	first = jsonMemberSep(buf, true, indent, first, 1)
	writeJSONMemberKey(buf, fieldNames.Message, true)
	writeJSONString(buf, message)

	// Write fields
	if len(fields) > 0 {
		// fields is the last entry member, so the separator state it returns is not needed —
		// only the separator bytes it writes matter.
		jsonMemberSep(buf, true, indent, first, 1)
		writeJSONString(buf, fieldNames.Fields)
		buf.WriteString(": {")
		fieldFirst := true
		for i, field := range fields {
			if field.Key == "" {
				continue
			}
			// Last-wins on duplicate keys, matching the map-based path:
			// emitting both would produce duplicate JSON members ({"k":1,"k":2}).
			if hasLaterFieldKey(fields, i+1, field.Key) {
				continue
			}
			fieldFirst = jsonMemberSep(buf, true, indent, fieldFirst, 2)
			writeJSONMemberKey(buf, field.Key, true)
			if !writeJSONFieldFast(buf, field) {
				return false // Need fallback for complex type
			}
		}
		if !fieldFirst {
			jsonNl(buf, true, indent, 1) // non-empty object: closing brace on its own line
		}
		buf.WriteByte('}')
	}

	jsonNl(buf, true, indent, 0)
	buf.WriteByte('}')
	return true
}

// jsonKeyNeedsEscape reports whether key contains any byte that requires JSON escaping:
// control chars, quote, backslash, HTML-significant chars, or any non-ASCII byte
// (its UTF-8 validity is decided by the escaping writer). Clean keys skip the escape path.
func jsonKeyNeedsEscape(key string) bool {
	for i := range len(key) {
		if needsJSONEscape[key[i]] || key[i] >= 0x80 {
			return true
		}
	}
	return false
}

// writeCompactMemberPrefix writes the separator,
// quoted key and colon that open a compact-mode JSON member: `{"key":` before the first member,
// `,"key":` after it. quoteValue selects the ending:
// true emits the string value's opening quote (`":"`) for content written via writeJSONStringBody (which closes the quote);
// false leaves the bare colon for a complete token written by writeJSONValueFast (or nested `{` of the fields object).
// SECURITY: a key that needs JSON escaping (quotes, control bytes, non-ASCII) is escaped;
// a raw write would let a hostile key (e.g. a caller-derived HTTP header name) close the
// string early and forge JSON members or break the JSON Lines line.
func writeCompactMemberPrefix(buf *bytes.Buffer, key string, first, quoteValue bool) {
	if first {
		buf.WriteString(`{"`)
	} else {
		buf.WriteString(`,"`)
	}
	if jsonKeyNeedsEscape(key) {
		writeJSONStringBody(buf, key) // escaped body + closing quote
		if quoteValue {
			buf.WriteString(`:"`)
		} else {
			buf.WriteByte(':')
		}
		return
	}
	buf.WriteString(key)
	if quoteValue {
		buf.WriteString(`":"`)
	} else {
		buf.WriteString(`":`)
	}
}

// writeJSONFieldKeyPrefix writes one fields-object member key for the compact direct writer:
// `"key":` before the first field, `,"key":` after it (the object's `{` was already written).
// SECURITY: same escaping rule as writeCompactMemberPrefix —
// field keys can be caller-derived and must never pass through raw.
func writeJSONFieldKeyPrefix(buf *bytes.Buffer, key string, first bool) {
	if first {
		buf.WriteByte('"')
	} else {
		buf.WriteString(`,"`)
	}
	if jsonKeyNeedsEscape(key) {
		writeJSONStringBody(buf, key) // escaped body + closing quote
		buf.WriteByte(':')
		return
	}
	buf.WriteString(key)
	buf.WriteString(`":`)
}

// hasLaterFieldKey reports whether any field at index from onward carries key.
// Used by the direct JSON writer for last-wins duplicate handling; fields slices are short,
// so the linear scan beats allocating a set per entry.
func hasLaterFieldKey(fields []Field, from int, key string) bool {
	for i := from; i < len(fields); i++ {
		if fields[i].Key == key {
			return true
		}
	}
	return false
}

// jsonNl writes the pretty-mode newline+indent separator;
// depth 0 = the entry object's closing brace, 1 = entry members, 2 = field members.
// A no-op in compact mode.
func jsonNl(buf *bytes.Buffer, pretty bool, indent string, depth int) {
	if !pretty {
		return
	}
	buf.WriteByte('\n')
	for i := 0; i < depth; i++ {
		buf.WriteString(indent)
	}
}

// jsonMemberSep writes the separator before an object member:
// nothing before the first member in compact mode;
// in pretty mode every member (including the first) starts on its own indented line,
// later ones after a comma.
// Returns the updated first-member state.
func jsonMemberSep(buf *bytes.Buffer, pretty bool, indent string, first bool, depth int) bool {
	if first {
		jsonNl(buf, pretty, indent, depth)
		return false
	}
	buf.WriteByte(',')
	jsonNl(buf, pretty, indent, depth)
	return false
}

// writeJSONMemberKey writes a member key and the colon that follows it —
// ": " in pretty mode (matching encoding/json), ":" in compact mode.
func writeJSONMemberKey(buf *bytes.Buffer, key string, pretty bool) {
	writeJSONString(buf, key)
	if pretty {
		buf.WriteString(": ")
	} else {
		buf.WriteByte(':')
	}
}

// getJSONFieldNames returns the cached JSON field names configuration.
// Field names are pre-merged at formatter creation time to avoid allocations.
func (f *MessageFormatter) getJSONFieldNames() *JSONFieldNames {
	// Return the pre-cached merged field names
	if f.cachedFieldNames != nil {
		return f.cachedFieldNames
	}
	// Fallback (should never happen if properly initialized)
	return DefaultJSONFieldNames()
}

// getJSONOptions returns the JSON formatting options (cached at initialization)
func (f *MessageFormatter) getJSONOptions() *JSONOptions {
	return f.jsonOpts
}

// FullPath reports whether caller strings use the full file path.
// Consumed by the entry-dispatch caller capture (EntryCaller).
func (f *MessageFormatter) FullPath() bool {
	return f.fullPath
}

// resolveDynamicCaller returns the formatted caller resolved from the formatter's own stack position.
// It is retained for callers that format a message without going through the logger's entry sites (FormatWithMessage,
// and as the fallback for log-entry paths that did not capture a caller);
// the logger's hot path uses EntryCaller instead,
// which captures the stack from the entry dispatch functions — several frames closer to user code,
// so the runtime.Callers unwind (the dominant per-entry CPU cost) resolves the minimum number of frames.
//
// Steady-state path (anchor offset learned):
//  1. One runtime.Callers capture of exactly offset+1 frames — the unwind cost
//     scales with frames walked, and the user frame sits only a handful of
//     frames above the capture anchor, so capturing a full 32-frame window
//     wastes most of the work.
//  2. Verify pcs[0] still matches the learned anchor (guards against a future
//     second call site of FormatWithMessage sharing this formatter).
//  3. Index straight to the user-code frame's PC (no frame walking).
//  4. Resolve that PC's file:line through the shared callerCacheTable.
//
// Cold path (first call from an anchor, anchor changed,
// or a stack too shallow to contain the user frame): full capture + walk,
// learn the hint, or fall back to GetCaller(baseDepth) —
// preserving the exact previous behavior, so correctness is never worse than before.
//
// SECURITY: frame indexing is bounded by maxSafeOffset to prevent out-of-range access;
// the hint is published race-free via atomic pointer.
func (f *MessageFormatter) resolveDynamicCaller(baseDepth int) string {
	if baseDepth < 0 {
		baseDepth = 0
	}

	// On-stack capture buffer:
	// maxSafeOffset+1 slots cover every frame index the resolver can address (no pool traffic,
	// no bounds risk).
	var pcs [maxSafeOffset + 1]uintptr

	// Hot path: capture only the frames the hint needs (offset+1, typically
	// 4-5) instead of unwinding the full 32-frame window.
	if hint := f.callerHint.Load(); hint != nil && hint.Offset <= maxSafeOffset {
		need := hint.Offset + 1
		// pcs[0] is the first frame above the three skipped frames (Callers,
		// resolveDynamicCaller, and its direct caller). Via ResolveCaller,
		// the logger hot path, that caller is ResolveCaller,
		// and pcs[0] is logCoreWithDepth;
		// via FormatWithMessage it is that method's caller.
		if n := runtime.Callers(3, pcs[:need]); n == need && pcs[0] == hint.AnchorPC {
			if caller, ok := callerForPCValidated(pcs[hint.Offset], f.fullPath); ok {
				return caller
			}
			// The anchored offset landed on a dd-internal frame:
			// an entry path with a different depth warmed this anchor first —
			// the "same anchor, different depth" poisoning described on EntryCaller.
			// Fall through and re-learn instead of reporting library internals as the caller.
		}
		// Anchor changed or shallow stack: re-learn below.
	}

	// Cold path: full capture, then find the first user (non-dd) frame.
	n := runtime.Callers(3, pcs[:])
	off, found := findUserFrame(pcs[:], n)
	if !found {
		// No user frame in the captured window: fall back to a full GetCaller.
		return GetCaller(baseDepth, f.fullPath)
	}

	f.callerHint.Store(&CallerHint{AnchorPC: pcs[0], Offset: off})
	return callerForPC(pcs[off], f.fullPath)
}

// entryCallerSkip is the fixed runtime.Callers skip;
// it lands directly on the first frame outside the dd module,
// at the entry-dispatch capture point. Logical stack at the capture:
//
//	Callers(0) EntryCaller(1) entry dispatch(2) entry method(3) user code(4)
//
// The count is stable across the compiler's inlining decisions:
// an inlined function still reports as its own logical frame,
// and there is exactly one library function (EntryCaller itself) between the dispatch and the capture.
// A second wrapper layer is NOT stable —
// a tail-positioned wrapper call that gets inlined can lose its logical frame entirely (observed empirically) —
// so the dispatch functions must call EntryCaller DIRECTLY.
// The shape is pinned by TestEntrySiteCallerAccuracy,
// which asserts exact caller lines for every entry method.
const entryCallerSkip = 4

// ddModuleDir is this module's source root (…/dd), derived once from this file's own path.
// It scopes the entry-funnel file check below to THIS module's logger.go/entry.go —
// a user module's own logger.go must not be mistaken for the funnel.
var ddModuleDir = func() string {
	_, file, _, _ := runtime.Caller(0)
	if i := strings.LastIndex(file, "/internal/"); i > 0 {
		return file[:i]
	}
	if i := strings.LastIndex(file, "\\internal\\"); i > 0 {
		return file[:i]
	}
	return ""
}()

// isFunnelSourceFile reports whether a source file is one of dd's entry funnel files —
// the files containing the entry dispatchers and entry methods (logger.go,
// entry.go in THIS module).
// The entry-caller capture uses it to reject frames that the fixed skip produces only on a violated frame shape.
func isFunnelSourceFile(file string) bool {
	if ddModuleDir == "" || !strings.HasPrefix(file, ddModuleDir) {
		return false
	}
	return strings.HasSuffix(file, "logger.go") || strings.HasSuffix(file, "entry.go")
}

// degenerateEntryCallerDepth is the depth-based fallback used when the fixed-skip capture misses user code.
// See EntryCaller. From GetCaller's position the user frame sits four frames up: GetCaller,
// EntryCaller, the entry dispatch, the entry method.
const degenerateEntryCallerDepth = 4

// EntryCaller resolves the caller for a log entry from the shared entry-dispatch functions,
// (logDispatch/logfDispatch/logWithDispatch on Logger and LoggerEntry),
// which must call it DIRECTLY:
// the fixed skip assumes exactly one dispatch frame plus one entry-method frame below the capture.
// Resolving here walks the fewest frames: the old formatter-position unwind, 7-9 frames deeper,
// was 76% of SimpleLogging's CPU (pprof).
// A memoized offset cannot replace the fixed skip:
// wrapper entries (Info→Log) and direct Log calls reach the funnel at different depths,
// so any learned anchor→offset hint is poisoned by whichever path warms it first.
// The captured frame is validated against dd's entry-funnel files via isFunnelSourceFile;
// a funnel frame means the skip landed too shallow;
// resolution degrades to the depth-based fallback instead of reporting a dd-internal frame.
func EntryCaller(fullPath bool) string {
	var pcs [1]uintptr
	if runtime.Callers(entryCallerSkip, pcs[:]) == 0 {
		return GetCaller(degenerateEntryCallerDepth, fullPath)
	}
	if caller, ok := callerForPCValidated(pcs[0], fullPath); ok {
		return caller
	}
	// Shape violation (a future internal path breaking the frame shape) or an in-module caller:
	// resolve by depth instead of reporting a dd-internal frame.
	return GetCaller(degenerateEntryCallerDepth, fullPath)
}

// findUserFrame walks pcs[0:n] (an already-captured PC window) and returns the index of the first user (non-dd) frame,
// or found=false when the window contains none. It contains no runtime.Callers call on purpose:
// a capture issued from a different function sits one frame lower,
// shifting the anchor out from under the hot path's hint validation,
// which costs a fresh CallerHint allocation per log call. FuncForPC indexes pcs 1:1 (unlike CallersFrames,
// which expands inlined frames), so the returned index is safe to reuse as a pcs subscript.
// Shared by both dynamic-caller resolvers.
func findUserFrame(pcs []uintptr, n int) (off int, found bool) {
	if n == 0 {
		return 0, false
	}

	pkgPrefix := getDDPackagePrefix()
	pkgLen := len(pkgPrefix)
	for i := 0; i < n && i <= maxSafeOffset; i++ {
		fn := runtime.FuncForPC(pcs[i])
		if fn == nil {
			continue
		}
		if !isDDFunction(fn.Name(), pkgPrefix, pkgLen) {
			return i, true
		}
	}
	return 0, false
}

// ResolveCaller resolves the caller from the formatter's own stack position.
// Exported fallback for log-entry paths that reach the formatter without an entry-site capture,
// so no path can silently lose caller reporting.
func (f *MessageFormatter) ResolveCaller(callerDepth int) string {
	if !f.dynamicCaller {
		return ""
	}
	return f.resolveDynamicCaller(callerDepth)
}

// maxSafeOffset bounds resolveDynamicCaller's frame indexing,
// preventing out-of-range access on pathological stacks.
// The user frame sits only a handful of frames above the capture anchor,
// so the pcs buffer capacity (33) is a safe ceiling.
const maxSafeOffset = 32

// isDDFunction reports whether a fully-qualified function name belongs to dd's own packages (root or subpackage);
// dynamic caller detection skips such frames as non-user frames.
func isDDFunction(name, prefix string, pkgLen int) bool {
	if len(name) <= pkgLen || name[:pkgLen] != prefix {
		return false
	}
	rest := name[pkgLen:]
	return len(rest) > 0 && (rest[0] == '.' || rest[0] == '/')
}
