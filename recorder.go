package dd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cybergodev/dd/internal"
)

// LogEntry represents a captured log entry for testing purposes.
type LogEntry struct {
	Level     LogLevel
	Message   string
	Fields    []Field
	Timestamp time.Time
	Format    LogFormat
	RawOutput string // Original formatted output
}

// LoggerRecorder captures log entries for testing.
// Writer() supplies an io.Writer for use as a logger output.
// Thread-safe for concurrent use.
//
// MEMORY: every captured entry (raw output, fields, parsed values) is retained
// for the lifetime of the recorder — there is no cap or compaction. This is a
// testing utility; do not attach it to a long-running service logger.
type LoggerRecorder struct {
	mu      sync.Mutex
	entries []LogEntry
	format  LogFormat
}

// Pre-compiled regex patterns for text log entry parsing.
// Compiled once at package init to avoid recompilation on every parse call.
//
// LIMITATION: These patterns assume the default time format (ISO 8601)
// and default level strings (DEBUG/INFO/WARN/ERROR/FATAL).
// If you customize TimeFormat or JSONFieldNames in the logger config,
// the text-mode parsing may silently fail to extract level/timestamp.
// For custom formats, use JSON format (FormatJSON) which parses reliably via encoding/json.
var (
	// levelRegex extracts log level from format "[TIMESTAMP  LEVEL]"
	levelRegex = regexp.MustCompile(`\[\d{4}-\d{2}-\d{2}T[^\]]*?\s+(\w+)\]`)
	// tsRegex extracts timestamp from "[YYYY-MM-DDTHH:MM:SS..."
	tsRegex = regexp.MustCompile(`\[(\d{4}-\d{2}-\d{2}T[^\s]+)`)
	// afterBracketRegex extracts content after "] file:line "
	afterBracketRegex = regexp.MustCompile(`\] [^:]+:\d+ (.*)$`)
	// fieldStartRegex finds where key=value pairs begin
	fieldStartRegex = regexp.MustCompile(`\s+(\w+=)`)
)

// NewLoggerRecorder creates a new LoggerRecorder.
// It parses entries as FormatText by default; use SetFormat to match the logger's format.
//
// Example:
//
//	recorder := dd.NewLoggerRecorder()
//	cfg := dd.DefaultConfig()
//	cfg.Targets = []dd.OutputTarget{dd.CustomOutput(recorder.Writer())}
//	logger, _ := dd.New(cfg)
//	logger.Info("test message")
//	entries := recorder.Entries()
func NewLoggerRecorder() *LoggerRecorder {
	return &LoggerRecorder{
		entries: make([]LogEntry, 0),
		format:  FormatText,
	}
}

// Writer returns an io.Writer for use with logger configuration.
// The writer captures all log output for later inspection.
func (r *LoggerRecorder) Writer() io.Writer {
	if r == nil {
		return nil
	}
	return &recorderWriter{recorder: r}
}

// SetFormat sets the expected log format for parsing.
// This should match the format configured in the logger.
func (r *LoggerRecorder) SetFormat(format LogFormat) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.format = format
}

// recorderWriter wraps LoggerRecorder to implement io.Writer
type recorderWriter struct {
	recorder *LoggerRecorder
}

// Write implements io.Writer. Each write is parsed as a complete log entry;
// parsing never fails the write, so the error return is always nil.
func (w *recorderWriter) Write(p []byte) (n int, err error) {
	w.recorder.write(p)
	return len(p), nil
}

// write parses and stores a log entry.
// Whitespace-only writes (e.g., standalone newlines from the single-writer fast path)
// are silently ignored to avoid creating empty entries.
func (r *LoggerRecorder) write(p []byte) {
	// Skip whitespace-only writes produced by the single-writer newline optimization
	if len(bytes.TrimSpace(p)) == 0 {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	raw := string(p)
	entry := LogEntry{
		RawOutput: raw,
		Format:    r.format,
	}

	// Parse based on format
	if r.format == FormatJSON {
		r.parseJSONEntry(&entry, raw)
	} else {
		r.parseTextEntry(&entry, raw)
	}

	r.entries = append(r.entries, entry)
}

// parseJSONEntry parses a JSON formatted log entry
func (r *LoggerRecorder) parseJSONEntry(entry *LogEntry, raw string) {
	var data map[string]any
	if err := json.Unmarshal([]byte(raw), &data); err == nil {
		if level, ok := data["level"].(string); ok {
			entry.Level = parseLevelString(level)
		}
		if msg, ok := data["message"].(string); ok {
			entry.Message = msg
		}
		if ts, ok := data["timestamp"].(string); ok {
			if t, err := time.Parse(time.RFC3339, ts); err == nil {
				entry.Timestamp = t
			}
		}
		// Extract fields from JSON
		entry.Fields = extractFieldsFromJSON(data)
	}
}

// parseTextEntry parses a text formatted log entry
// Format: [TIMESTAMP  LEVEL] file:line message key=value ...
// Example: [2024-01-15T10:30:00+08:00  INFO] test.go:14 Test message user=john
func (r *LoggerRecorder) parseTextEntry(entry *LogEntry, raw string) {
	// Remove trailing newline for easier parsing
	raw = trimNewline(raw)

	// Extract level - format is "[TIMESTAMP  LEVEL]"
	if matches := levelRegex.FindStringSubmatch(raw); len(matches) > 1 {
		entry.Level = parseLevelString(matches[1])
	}

	// Extract timestamp (ISO format with timezone)
	if matches := tsRegex.FindStringSubmatch(raw); len(matches) > 1 {
		if t, err := time.Parse(time.RFC3339, matches[1]); err == nil {
			entry.Timestamp = t
		}
	}

	// Extract message and fields
	if matches := afterBracketRegex.FindStringSubmatch(raw); len(matches) > 1 {
		remainder := matches[1]
		// Find where key=value pairs start
		if idx := fieldStartRegex.FindStringIndex(remainder); idx != nil {
			entry.Message = remainder[:idx[0]]
			// Parse fields
			fieldPart := remainder[idx[0]+1:]
			entry.Fields = parseKeyValueFields(fieldPart)
		} else {
			entry.Message = remainder
		}
	}
}

// trimNewline removes trailing newline characters
func trimNewline(s string) string {
	if len(s) > 0 && s[len(s)-1] == '\n' {
		s = s[:len(s)-1]
	}
	if len(s) > 0 && s[len(s)-1] == '\r' {
		s = s[:len(s)-1]
	}
	return s
}

// parseKeyValueFields parses "key=value key2=value2" format.
func parseKeyValueFields(s string) []Field {
	var fields []Field
	// Simple parsing - split by space, then by =
	parts := splitFields(s)
	for _, part := range parts {
		if eq := strings.IndexByte(part, '='); eq > 0 {
			key := part[:eq]
			value := unquoteFieldValue(part[eq+1:])
			fields = append(fields, internal.NewAnyField(key, value))
		}
	}
	return fields
}

// splitFields splits by space but handles quoted values.
// Escaped quotes (\", as emitted by the text formatter's quoting) do not toggle the quote state —
// without this, a value like `x "y" z` swallowed the following field's token,
// silently dropping that field from the parsed entry.
func splitFields(s string) []string {
	var result []string
	inQuote := false
	start := 0

	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			// Escaped character inside a quoted value:
			// the next byte belongs to the value (the formatter escapes '"' and '\') and must not affect quote state or splitting.
			if inQuote && i+1 < len(s) {
				i++
			}
		case '"':
			inQuote = !inQuote
		case ' ':
			if !inQuote {
				if i > start {
					result = append(result, s[start:i])
				}
				start = i + 1
			}
		}
	}
	if start < len(s) {
		result = append(result, s[start:])
	}
	return result
}

// unquoteFieldValue reverses the formatter's quoting of values with spaces/quotes/backslashes:
// strips the surrounding quotes and unescapes \" and \\,
// so GetFieldValue returns the value the caller logged rather than a formatter artifact.
// Control-character escapes (\n, \xNN) are left as visible text,
// mirroring how message sanitization is displayed. Values that were never quoted are returned as-is.
func unquoteFieldValue(v string) string {
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return v
	}
	inner := v[1 : len(v)-1]
	if !strings.ContainsAny(inner, "\\\"") {
		return inner
	}
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\\' && i+1 < len(inner) && (inner[i+1] == '"' || inner[i+1] == '\\') {
			i++
			c = inner[i]
		}
		b.WriteByte(c)
	}
	return b.String()
}

// parseLevelString converts a level string to LogLevel
func parseLevelString(s string) LogLevel {
	switch s {
	case "DEBUG":
		return LevelDebug
	case "INFO":
		return LevelInfo
	case "WARN", "WARNING":
		return LevelWarn
	case "ERROR":
		return LevelError
	case "FATAL":
		return LevelFatal
	default:
		return LevelInfo
	}
}

// extractFieldsFromJSON extracts fields from a JSON log entry
func extractFieldsFromJSON(data map[string]any) []Field {
	var fields []Field
	reserved := map[string]bool{
		"level": true, "message": true, "timestamp": true,
		"time": true, "caller": true, "file": true, "line": true,
	}

	// dd's JSON output nests structured fields under the "fields" key;
	// flatten that object instead of recording it as a single field.
	if nested, ok := data["fields"].(map[string]any); ok {
		for k, v := range nested {
			fields = append(fields, internal.NewAnyField(k, v))
		}
		return fields
	}

	for k, v := range data {
		if reserved[k] {
			continue
		}
		fields = append(fields, internal.NewAnyField(k, v))
	}
	return fields
}

// NewLogger creates a new Logger configured to write to this recorder.
// Returns ErrMultipleConfigs when more than one config is provided (matching dd.New),
// or an error if logger creation fails.
//
// Example:
//
//	recorder := dd.NewLoggerRecorder()
//	logger, err := recorder.NewLogger()
//	if err != nil {
//	    t.Fatal(err)
//	}
//	logger.Info("test")
func (r *LoggerRecorder) NewLogger(cfg ...Config) (*Logger, error) {
	if len(cfg) > 1 {
		return nil, fmt.Errorf("%w: %d configs provided, expected 0 or 1", ErrMultipleConfigs, len(cfg))
	}
	var c Config
	if len(cfg) == 1 {
		c = cfg[0]
	} else {
		c = DefaultConfig()
	}
	c.Targets = []OutputTarget{CustomOutput(r.Writer())}
	return c.build()
}

// Entries returns copies of all captured log entries;
// the entry structs AND their Fields slices are duplicated,
// so callers cannot mutate the recorder's internal entries through them.
func (r *LoggerRecorder) Entries() []LogEntry {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	result := make([]LogEntry, len(r.entries))
	copy(result, r.entries)
	for i := range result {
		if result[i].Fields != nil {
			result[i].Fields = append([]Field(nil), result[i].Fields...)
		}
	}
	return result
}

// Count returns the number of captured log entries.
func (r *LoggerRecorder) Count() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries)
}

// Clear removes all captured log entries.
func (r *LoggerRecorder) Clear() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = make([]LogEntry, 0)
}

// HasEntries returns true if at least one entry has been captured.
func (r *LoggerRecorder) HasEntries() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.entries) > 0
}

// LastEntry returns the most recent log entry, or nil if no entries exist.
// The returned entry (including its Fields slice) is a copy;
// mutating it does not affect the recorder's internal state.
func (r *LoggerRecorder) LastEntry() *LogEntry {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.entries) == 0 {
		return nil
	}
	entry := r.entries[len(r.entries)-1]
	if entry.Fields != nil {
		entry.Fields = append([]Field(nil), entry.Fields...)
	}
	return &entry
}

// EntriesAtLevel returns all entries at the specified log level.
// Like Entries, the entry structs and their Fields slices are copies.
func (r *LoggerRecorder) EntriesAtLevel(level LogLevel) []LogEntry {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	var result []LogEntry
	for _, entry := range r.entries {
		if entry.Level == level {
			if entry.Fields != nil {
				entry.Fields = append([]Field(nil), entry.Fields...)
			}
			result = append(result, entry)
		}
	}
	return result
}

// ContainsMessage returns true if any entry contains the specified message.
func (r *LoggerRecorder) ContainsMessage(msg string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, entry := range r.entries {
		// Contains subsumes equality: x == msg implies Contains(x, msg).
		if strings.Contains(entry.Message, msg) {
			return true
		}
	}
	return false
}

// ContainsField returns true if any entry contains a field with the specified key.
func (r *LoggerRecorder) ContainsField(key string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, entry := range r.entries {
		for _, field := range entry.Fields {
			if field.Key == key {
				return true
			}
		}
	}
	return false
}

// GetFieldValue returns the value of the first field with the specified key,
// or nil if no such field exists.
func (r *LoggerRecorder) GetFieldValue(key string) any {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, entry := range r.entries {
		for _, field := range entry.Fields {
			if field.Key == key {
				return field.Get()
			}
		}
	}
	return nil
}
