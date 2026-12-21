package dd

import (
	"errors"
	"testing"
	"time"
)

// mustNewRecorderLogger builds a logger bound to the recorder, failing the
// test on construction error and closing the logger when the test ends.
func mustNewRecorderLogger(t *testing.T, recorder *LoggerRecorder, cfg ...Config) *Logger {
	t.Helper()
	logger, err := recorder.NewLogger(cfg...)
	if err != nil {
		t.Fatalf("recorder.NewLogger() error: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() }) // best-effort cleanup
	return logger
}

func TestLoggerRecorder_Levels(t *testing.T) {
	recorder := NewLoggerRecorder()

	cfg := DefaultConfig()
	cfg.Level = LevelDebug
	logger := mustNewRecorderLogger(t, recorder, cfg)

	logger.Debug("debug message")
	logger.Info("info message")
	logger.Warn("warn message")
	logger.Error("error message")

	entries := recorder.Entries()
	if len(entries) != 4 {
		t.Errorf("Expected 4 entries, got %d", len(entries))
	}

	expectedLevels := []LogLevel{LevelDebug, LevelInfo, LevelWarn, LevelError}
	for i, entry := range entries {
		if entry.Level != expectedLevels[i] {
			t.Errorf("Entry %d: expected level %v, got %v", i, expectedLevels[i], entry.Level)
		}
	}
}

func TestLoggerRecorder_EntriesAtLevel(t *testing.T) {
	recorder := NewLoggerRecorder()
	logger := mustNewRecorderLogger(t, recorder)

	logger.Info("info 1")
	logger.Warn("warn 1")
	logger.Info("info 2")
	logger.Error("error 1")

	infoEntries := recorder.EntriesAtLevel(LevelInfo)
	if len(infoEntries) != 2 {
		t.Errorf("Expected 2 info entries, got %d", len(infoEntries))
	}

	warnEntries := recorder.EntriesAtLevel(LevelWarn)
	if len(warnEntries) != 1 {
		t.Errorf("Expected 1 warn entry, got %d", len(warnEntries))
	}
}

func TestLoggerRecorder_LastEntry(t *testing.T) {
	recorder := NewLoggerRecorder()
	logger := mustNewRecorderLogger(t, recorder)

	if recorder.LastEntry() != nil {
		t.Error("Expected nil for empty recorder")
	}

	logger.Info("first")
	logger.Warn("second")

	last := recorder.LastEntry()
	if last == nil {
		t.Fatal("Expected last entry, got nil")
	}
	if last.Level != LevelWarn {
		t.Errorf("Expected level %v, got %v", LevelWarn, last.Level)
	}
}

func TestLoggerRecorder_ContainsMessage(t *testing.T) {
	recorder := NewLoggerRecorder()
	logger := mustNewRecorderLogger(t, recorder)

	logger.Info("hello world")
	logger.Info("another message")

	if !recorder.ContainsMessage("hello world") {
		t.Error("Expected to find 'hello world'")
	}
	if !recorder.ContainsMessage("hello") {
		t.Error("Expected to find 'hello' as substring")
	}
	if recorder.ContainsMessage("not found") {
		t.Error("Did not expect to find 'not found'")
	}
}

// TestLoggerRecorderFieldQueries pins ContainsField/GetFieldValue across
// every field type the text parser round-trips (merged from the former
// TestLoggerRecorder_WithFields and TestLoggerRecorder_AllFieldTypes).
// The text parser returns values as strings, so each want is the exact
// string form the formatter emitted.
func TestLoggerRecorderFieldQueries(t *testing.T) {
	recorder := NewLoggerRecorder()
	logger := mustNewRecorderLogger(t, recorder)

	logger.InfoWith("field queries",
		String("user", "john"),
		Int("count", 42),
		Bool("flag", true),
		Float64("ratio", 3.14),
		Duration("duration", 5*time.Second),
		Time("time", time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC)),
		Err(errors.New("test error")),
	)

	tests := []struct {
		key  string
		want string
	}{
		{"user", "john"},
		{"count", "42"},
		{"flag", "true"},
		{"ratio", "3.14"},
		{"duration", "5s"},
		{"time", "2024-01-15T10:30:00Z"}, // RFC3339Nano, matching the text formatter
		{"error", "test error"},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			if !recorder.ContainsField(tt.key) {
				t.Errorf("ContainsField(%q) = false, want true", tt.key)
			}
			if got := recorder.GetFieldValue(tt.key); got != tt.want {
				t.Errorf("GetFieldValue(%q) = %v, want %q", tt.key, got, tt.want)
			}
		})
	}
}

func TestLoggerRecorder_RawOutput(t *testing.T) {
	recorder := NewLoggerRecorder()
	logger := mustNewRecorderLogger(t, recorder)

	logger.Info("test")

	entries := recorder.Entries()
	if len(entries) != 1 {
		t.Fatalf("Expected 1 entry, got %d", len(entries))
	}

	if entries[0].RawOutput == "" {
		t.Error("Expected RawOutput to be populated")
	}
}

func TestLoggerRecorder_JSONFormat(t *testing.T) {
	recorder := NewLoggerRecorder()
	recorder.SetFormat(FormatJSON)

	cfg := DefaultConfig()
	cfg.Format = FormatJSON
	logger := mustNewRecorderLogger(t, recorder, cfg)

	logger.Info("json test")

	entries := recorder.Entries()
	if len(entries) != 1 {
		t.Fatalf("Expected 1 entry, got %d", len(entries))
	}

	if entries[0].Format != FormatJSON {
		t.Errorf("Expected JSON format, got %v", entries[0].Format)
	}
}

func TestLoggerRecorder_ThreadSafety(t *testing.T) {
	recorder := NewLoggerRecorder()
	logger := mustNewRecorderLogger(t, recorder)

	// Run multiple goroutines writing to the same recorder
	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func(id int) {
			for j := 0; j < 100; j++ {
				logger.InfoWith("message",
					Int("goroutine", id),
					Int("iteration", j),
				)
			}
			done <- true
		}(i)
	}

	// Wait for all goroutines to complete
	for i := 0; i < 10; i++ {
		<-done
	}

	// Should have 1000 entries
	if recorder.Count() != 1000 {
		t.Errorf("Expected 1000 entries, got %d", recorder.Count())
	}
}

func TestParseLevelString(t *testing.T) {
	tests := []struct {
		input    string
		expected LogLevel
	}{
		{"DEBUG", LevelDebug},
		{"INFO", LevelInfo},
		{"WARN", LevelWarn},
		{"WARNING", LevelWarn},
		{"ERROR", LevelError},
		{"FATAL", LevelFatal},
		{"UNKNOWN", LevelInfo}, // defaults to Info
	}

	for _, tc := range tests {
		result := parseLevelString(tc.input)
		if result != tc.expected {
			t.Errorf("parseLevelString(%q) = %v, want %v", tc.input, result, tc.expected)
		}
	}
}

// TestTrimNewline pins the line-ending normalization applied to recorded
// output: exactly one trailing LF and then one trailing CR are removed.
func TestTrimNewline(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"empty", "", ""},
		{"no newline", "value", "value"},
		{"trailing LF", "value\n", "value"},
		{"trailing CR", "value\r", "value"},
		{"trailing CRLF", "value\r\n", "value"},
		{"LF only", "\n", ""},
		{"CRLF only", "\r\n", ""},
		{"embedded LF kept", "a\nb", "a\nb"},
		{"double LF strips one", "value\n\n", "value\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := trimNewline(tt.input); got != tt.want {
				t.Errorf("trimNewline(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// TestLoggerRecorder_QuotedFieldValues pins that the recorder's text parser
// handles the formatter's value quoting correctly. A value ENDING with a
// quote made the old quote-state tracker unbalanced (escaped quotes toggled
// it), so the token swallowed the space separator and every following field
// ("b" below) silently vanished from the parsed entry; quoted values were
// also returned with their surrounding quotes as part of the string.
func TestLoggerRecorder_QuotedFieldValues(t *testing.T) {
	recorder := NewLoggerRecorder()
	logger := mustNewRecorderLogger(t, recorder)

	logger.InfoWith("quoted values",
		String("note", `value "quoted"`), // ends with a quote: old parser went unbalanced
		String("b", "2"),                 // old parser swallowed this token into "note"
		String("spaced", "hello world"),
		String("path", `a\b`), // formatter escapes the backslash ("a\\b"); parser must unescape
	)

	if got, ok := recorder.GetFieldValue("note").(string); !ok || got != `value "quoted"` {
		t.Errorf("GetFieldValue(note) = %v, want %q", recorder.GetFieldValue("note"), `value "quoted"`)
	}
	if got := recorder.GetFieldValue("b"); got != "2" {
		t.Errorf("GetFieldValue(b) = %v, want \"2\" — field after escaped-quote value must not be swallowed", got)
	}
	if got, ok := recorder.GetFieldValue("spaced").(string); !ok || got != "hello world" {
		t.Errorf("GetFieldValue(spaced) = %v, want %q (surrounding quotes must be stripped)", recorder.GetFieldValue("spaced"), "hello world")
	}
	// unquoteFieldValue's backslash branch: \" and \\ inside a quoted value
	// must unescape to the value the caller logged.
	if got, ok := recorder.GetFieldValue("path").(string); !ok || got != `a\b` {
		t.Errorf("GetFieldValue(path) = %v, want %q (escaped backslash must unescape)", recorder.GetFieldValue("path"), `a\b`)
	}
}

// TestLoggerRecorder_ClearComplete pins the complete post-Clear state:
// count, HasEntries, LastEntry and EntriesAtLevel all reset.
func TestLoggerRecorder_ClearComplete(t *testing.T) {
	recorder := NewLoggerRecorder()
	logger := mustNewRecorderLogger(t, recorder)

	logger.InfoWith("test", String("key", "value"))
	logger.Warn("warn")

	recorder.Clear()

	if recorder.Count() != 0 {
		t.Errorf("Count after clear = %d, want 0", recorder.Count())
	}
	if recorder.HasEntries() {
		t.Error("HasEntries should be false after clear")
	}
	if recorder.LastEntry() != nil {
		t.Error("LastEntry should be nil after clear")
	}
	if entries := recorder.EntriesAtLevel(LevelInfo); len(entries) != 0 {
		t.Errorf("EntriesAtLevel after clear = %d, want 0", len(entries))
	}
}

// TestRecorderNewLoggerMultipleConfigsError pins the recorder mirroring
// dd.New's config-count guard.
func TestRecorderNewLoggerMultipleConfigsError(t *testing.T) {
	recorder := NewLoggerRecorder()

	_, err := recorder.NewLogger(DefaultConfig(), DefaultConfig())
	if !errors.Is(err, ErrMultipleConfigs) {
		t.Errorf("NewLogger with 2 configs: error = %v, want ErrMultipleConfigs", err)
	}
}

// TestRecorderSkipsWhitespaceWrites pins the whitespace-skip branch: the
// single-writer newline optimization emits bare line endings, which must not
// create empty entries.
func TestRecorderSkipsWhitespaceWrites(t *testing.T) {
	recorder := NewLoggerRecorder()

	w := recorder.Writer()
	for _, chunk := range []string{"\n", "   \n", "\r\n", "\t \n"} {
		n, err := w.Write([]byte(chunk))
		if err != nil {
			t.Fatalf("Write(%q) error: %v", chunk, err)
		}
		if n != len(chunk) {
			t.Errorf("Write(%q) = %d bytes, want %d", chunk, n, len(chunk))
		}
	}

	if got := recorder.Count(); got != 0 {
		t.Errorf("whitespace-only writes created %d entries, want 0", got)
	}
}

// TestRecorderInvalidJSONEntry pins the parse-fallback branch: JSON parsing
// never fails the write, so an invalid entry is recorded unparsed (raw
// output kept, no level/message/fields extracted) instead of being dropped.
func TestRecorderInvalidJSONEntry(t *testing.T) {
	recorder := NewLoggerRecorder()
	recorder.SetFormat(FormatJSON)

	w := recorder.Writer()
	if _, err := w.Write([]byte(`{"level":"INFO","message":"ok"}`)); err != nil {
		t.Fatalf("Write(valid) error: %v", err)
	}
	if _, err := w.Write([]byte(`{not json`)); err != nil {
		t.Fatalf("Write(invalid) error: %v", err)
	}

	if got := recorder.Count(); got != 2 {
		t.Fatalf("Count = %d, want 2 (invalid JSON is recorded unparsed, not dropped)", got)
	}

	last := recorder.LastEntry()
	if last == nil {
		t.Fatal("LastEntry() = nil, want the invalid entry")
	}
	if last.Message != "" {
		t.Errorf("Message = %q, want empty (nothing parsed from invalid JSON)", last.Message)
	}
	if last.Level != LevelDebug {
		t.Errorf("Level = %v, want the zero level (nothing parsed from invalid JSON)", last.Level)
	}
	if last.RawOutput != "{not json" {
		t.Errorf("RawOutput = %q, want the raw bytes preserved", last.RawOutput)
	}
}

// TestRecorderTopLevelFieldsExtraction pins the top-level fallback of
// extractFieldsFromJSON: without a nested "fields" object every non-reserved
// key becomes a field, and the reserved envelope keys (level, message,
// timestamp, time, caller, file, line) never surface as fields.
func TestRecorderTopLevelFieldsExtraction(t *testing.T) {
	recorder := NewLoggerRecorder()
	recorder.SetFormat(FormatJSON)

	raw := `{"level":"INFO","message":"top-level","timestamp":"2024-01-15T10:30:00Z",` +
		`"time":"2024-01-15T10:30:00Z","caller":"test.go:1","file":"test.go","line":42,` +
		`"custom":"value","attempt":3}`
	if _, err := recorder.Writer().Write([]byte(raw)); err != nil {
		t.Fatalf("Write() error: %v", err)
	}

	entry := recorder.LastEntry()
	if entry == nil {
		t.Fatal("LastEntry() = nil, want one recorded entry")
	}
	if entry.Message != "top-level" {
		t.Errorf("Message = %q, want %q", entry.Message, "top-level")
	}

	for _, reserved := range []string{"level", "message", "timestamp", "time", "caller", "file", "line"} {
		if recorder.ContainsField(reserved) {
			t.Errorf("reserved key %q surfaced as a field, want it skipped", reserved)
		}
	}
	if got := recorder.GetFieldValue("custom"); got != "value" {
		t.Errorf("GetFieldValue(custom) = %v, want %q", got, "value")
	}
	// JSON numbers decode as float64 — pin the type the fallback produces.
	if got, ok := recorder.GetFieldValue("attempt").(float64); !ok || got != 3 {
		t.Errorf("GetFieldValue(attempt) = %v, want float64(3)", recorder.GetFieldValue("attempt"))
	}
}

// Regression: dd's JSON output nests structured fields under the "fields"
// key; the recorder used to record that whole object as a single "fields"
// field, so ContainsField/GetFieldValue never saw the individual keys.
func TestRecorderJSONNestedFields(t *testing.T) {
	recorder := NewLoggerRecorder()
	recorder.SetFormat(FormatJSON)
	logger := mustNewRecorderLogger(t, recorder, JSONConfig())

	logger.InfoWith("HTTP request",
		String("method", "GET"),
		Int("status", 200),
	)

	entries := recorder.Entries()
	if len(entries) != 1 {
		t.Fatalf("captured %d entries, want 1 (raw: %v)", len(entries), entries)
	}
	if entries[0].Message != "HTTP request" {
		t.Errorf("Message = %q, want %q", entries[0].Message, "HTTP request")
	}
	if !recorder.ContainsField("method") {
		t.Error("ContainsField(method) = false, want true")
	}
	if got := recorder.GetFieldValue("method"); got != "GET" {
		t.Errorf("GetFieldValue(method) = %v, want GET", got)
	}
	if !recorder.ContainsField("status") {
		t.Error("ContainsField(status) = false, want true")
	}
	// The wrapper object itself must not surface as a field.
	if recorder.ContainsField("fields") {
		t.Error(`ContainsField("fields") = true, want false (nested object must be flattened)`)
	}
}
