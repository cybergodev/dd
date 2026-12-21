package internal

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNewMessageFormatter(t *testing.T) {
	tests := []struct {
		name   string
		config *FormatterConfig
	}{
		{
			name: "default config",
			config: &FormatterConfig{
				Format:        LogFormatText,
				TimeFormat:    time.RFC3339,
				IncludeTime:   true,
				IncludeLevel:  true,
				FullPath:      false,
				DynamicCaller: true,
			},
		},
		{
			name: "json format",
			config: &FormatterConfig{
				Format:       LogFormatJSON,
				TimeFormat:   time.RFC3339,
				IncludeTime:  true,
				IncludeLevel: true,
				FullPath:     true,
				JSON: &JSONOptions{
					PrettyPrint: true,
					Indent:      "  ",
				},
			},
		},
		{
			name: "custom json field names",
			config: &FormatterConfig{
				Format:     LogFormatJSON,
				TimeFormat: time.RFC3339,
				JSON: &JSONOptions{
					FieldNames: &JSONFieldNames{
						Timestamp: "ts",
						Level:     "lvl",
						Caller:    "src",
						Message:   "msg",
						Fields:    "data",
					},
				},
			},
		},
		{
			name: "nil json config",
			config: &FormatterConfig{
				Format:     LogFormatText,
				TimeFormat: time.RFC3339,
				JSON:       nil,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			formatter := NewMessageFormatter(tt.config)
			if formatter == nil {
				t.Fatal("NewMessageFormatter returned nil")
			}
			if formatter.timeCache == nil {
				t.Error("timeCache should be initialized")
			}
		})
	}
}

func TestFormatArgsToString(t *testing.T) {
	formatter := NewMessageFormatter(&FormatterConfig{
		Format:     LogFormatText,
		TimeFormat: time.RFC3339,
	})

	tests := []struct {
		name     string
		args     []any
		expected string
	}{
		{"empty", []any{}, ""},
		{"single string", []any{"hello"}, "hello"},
		{"single int", []any{42}, "42"},
		{"single int64", []any{int64(123456789)}, "123456789"},
		{"single int32", []any{int32(1000)}, "1000"},
		{"single int16", []any{int16(100)}, "100"},
		{"single int8", []any{int8(10)}, "10"},
		{"single uint", []any{uint(42)}, "42"},
		{"single uint64", []any{uint64(123456789)}, "123456789"},
		{"single uint32", []any{uint32(1000)}, "1000"},
		{"single uint16", []any{uint16(100)}, "100"},
		{"single uint8", []any{uint8(10)}, "10"},
		{"single float64", []any{3.14}, "3.14"},
		{"single float32", []any{float32(2.5)}, "2.5"},
		{"single bool true", []any{true}, "true"},
		{"single bool false", []any{false}, "false"},
		{"single duration", []any{5 * time.Second}, "5s"},
		{"single time", []any{time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)}, "2024-01-01T12:00:00Z"},
		{"single error", []any{errorStub("test error")}, "test error"},
		{"single nil", []any{nil}, "<nil>"},
		{"multiple args", []any{"hello", 42, true}, "hello 42 true"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatter.FormatArgsToString(tt.args...)
			if result != tt.expected {
				t.Errorf("FormatArgsToString() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestFormatArgsToStringComplexTypes(t *testing.T) {
	formatter := NewMessageFormatter(&FormatterConfig{
		Format:     LogFormatText,
		TimeFormat: time.RFC3339,
	})

	// Test stringer
	result := formatter.FormatArgsToString(stringerStub("stringer value"))
	if result != "stringer value" {
		t.Errorf("Stringer not handled: got %q", result)
	}

	// Test slice (complex type)
	result = formatter.FormatArgsToString([]int{1, 2, 3})
	if !strings.Contains(result, "1") {
		t.Errorf("Slice not formatted properly: got %q", result)
	}

	// Test map (complex type): rendered as JSON, not fmt's map[a:1]
	result = formatter.FormatArgsToString(map[string]int{"a": 1})
	if !strings.Contains(result, `{"a":1}`) {
		t.Errorf("Map not formatted properly: got %q", result)
	}
}

func TestFormatWithMessage(t *testing.T) {
	tests := []struct {
		name             string
		config           *FormatterConfig
		level            LogLevel
		message          string
		fields           []Field
		wantContains     []string
		dontWantContains []string
	}{
		{
			name: "text format with all options",
			config: &FormatterConfig{
				Format:        LogFormatText,
				TimeFormat:    time.RFC3339,
				IncludeTime:   true,
				IncludeLevel:  true,
				FullPath:      false,
				DynamicCaller: false,
			},
			level:        LevelInfo,
			message:      "test message",
			fields:       []Field{NewStringField("key", "value")},
			wantContains: []string{"INFO", "test message", "key=value"},
		},
		{
			name: "text format no time",
			config: &FormatterConfig{
				Format:        LogFormatText,
				TimeFormat:    time.RFC3339,
				IncludeTime:   false,
				IncludeLevel:  true,
				DynamicCaller: false,
			},
			level:        LevelDebug,
			message:      "debug msg",
			wantContains: []string{"DEBUG", "debug msg"},
		},
		{
			name: "text format no level",
			config: &FormatterConfig{
				Format:        LogFormatText,
				TimeFormat:    time.RFC3339,
				IncludeTime:   true,
				IncludeLevel:  false,
				DynamicCaller: false,
			},
			level:            LevelWarn,
			message:          "warning msg",
			dontWantContains: []string{"WARN"},
		},
		{
			name: "json format",
			config: &FormatterConfig{
				Format:        LogFormatJSON,
				TimeFormat:    time.RFC3339,
				IncludeTime:   true,
				IncludeLevel:  true,
				DynamicCaller: false,
			},
			level:        LevelError,
			message:      "error message",
			fields:       []Field{NewIntField("error_code", 500)},
			wantContains: []string{`"level":"ERROR"`, `"message":"error message"`, `"error_code"`},
		},
		{
			name: "json format with custom field names",
			config: &FormatterConfig{
				Format:        LogFormatJSON,
				TimeFormat:    time.RFC3339,
				IncludeTime:   true,
				IncludeLevel:  true,
				DynamicCaller: false,
				JSON: &JSONOptions{
					FieldNames: &JSONFieldNames{
						Timestamp: "ts",
						Level:     "lvl",
						Message:   "msg",
						Fields:    "data",
					},
				},
			},
			level:        LevelInfo,
			message:      "custom fields",
			wantContains: []string{`"lvl":"INFO"`, `"msg":"custom fields"`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			formatter := NewMessageFormatter(tt.config)
			result := formatter.FormatWithMessage(tt.level, 10, tt.message, tt.fields)

			for _, want := range tt.wantContains {
				if !strings.Contains(result, want) {
					t.Errorf("Result should contain %q, got: %s", want, result)
				}
			}

			for _, dontWant := range tt.dontWantContains {
				if strings.Contains(result, dontWant) {
					t.Errorf("Result should NOT contain %q, got: %s", dontWant, result)
				}
			}
		})
	}
}

func TestTimeCache(t *testing.T) {
	tc := newTimeCache(time.RFC3339)

	// First call - should format time
	result1 := tc.getFormattedTime()
	if result1 == "" {
		t.Error("getFormattedTime should return non-empty string")
	}

	// Second call within same second - should return cached value
	result2 := tc.getFormattedTime()
	if result1 != result2 {
		// This might happen if we crossed a second boundary
		// Just verify both are valid timestamps
		if len(result2) < 10 {
			t.Errorf("Invalid timestamp: %s", result2)
		}
	}
}

// TestTimeCacheSubSecondFormat pins that the per-second cache does not freeze
// sub-second digits. timeCache keyed its single cache entry by whole Unix
// seconds, so with a fractional-second layout (DevelopmentConfig's
// "15:04:05.000", or any custom ".000"/".999999" format) every entry logged
// within one second reused the first call's milliseconds — stale timestamps.
func TestTimeCacheSubSecondFormat(t *testing.T) {
	layout := "15:04:05.000"
	tc := newTimeCache(layout)
	if !tc.subSecond {
		t.Fatalf("formatHasSubSecond(%q) = false, want true", layout)
	}

	first := tc.getFormattedTime()
	time.Sleep(6 * time.Millisecond)
	second := tc.getFormattedTime()
	if first == second {
		t.Errorf("sub-second timestamp frozen within one second: first=%s second=%s", first, second)
	}
	if _, err := time.Parse(layout, second); err != nil {
		t.Errorf("formatted time %q does not parse with layout %q: %v", second, layout, err)
	}
}

// TestFormatHasSubSecond checks layout classification for the cache bypass.
func TestFormatHasSubSecond(t *testing.T) {
	cases := []struct {
		layout string
		want   bool
	}{
		{"2006-01-02T15:04:05Z07:00", false},
		{"15:04:05", false},
		{"15:04:05.000", true},
		{"15:04:05.999", true},
		{"2006-01-02 15:04:05.000000", true},
		{"15:04:05,000", true},
		{"", false},
	}
	for _, tc := range cases {
		if got := formatHasSubSecond(tc.layout); got != tc.want {
			t.Errorf("formatHasSubSecond(%q) = %v, want %v", tc.layout, got, tc.want)
		}
	}
}

// ============================================================================
// CALLER RESOLUTION (absorbs caller_test.go)
// ============================================================================

// TestGetCaller covers GetCaller's depth and fullPath dimensions in one table
// (the former TestGetCallerComprehensive plus the helper-frame case): depth 1
// resolves this test file, a helper frame reports the same file, the short
// path strips separators, and a depth past the stack top returns empty.
func TestGetCaller(t *testing.T) {
	tests := []struct {
		name         string
		call         func() string
		wantContains string
		wantEmpty    bool
		// wantShort marks short-path rows: no path separators may appear.
		wantShort bool
	}{
		{"depth 1 with full path", func() string { return GetCaller(1, true) }, "formatting_test.go", false, false},
		{"depth 1 without full path", func() string { return GetCaller(1, false) }, "formatting_test.go", false, true},
		{"depth 2 through helper frame", func() string { return getCallerHelper() }, "formatting_test.go", false, true},
		{"invalid high depth", func() string { return GetCaller(1000, false) }, "", true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.call()

			if tt.wantEmpty {
				if result != "" {
					t.Errorf("GetCaller should return empty, got %q", result)
				}
				return
			}

			if !strings.Contains(result, ":") {
				t.Errorf("GetCaller() should contain ':', got %q", result)
			}

			if tt.wantContains != "" && !strings.Contains(result, tt.wantContains) {
				t.Errorf("GetCaller() should contain %q, got %q", tt.wantContains, result)
			}

			if tt.wantShort && (strings.Contains(result, "\\") || strings.Contains(result, "/")) {
				t.Errorf("GetCaller(fullPath=false) should not contain path separators, got %q", result)
			}
		})
	}
}

func getCallerHelper() string {
	return GetCaller(2, false)
}

// TestGetCallerCacheConsistency drives the caller cache's hit path: repeated
// resolutions of the same frame must return identical strings.
func TestGetCallerCacheConsistency(t *testing.T) {
	results := make([]string, 10)
	for i := range 10 {
		results[i] = GetCaller(1, false)
	}

	for i := 1; i < 10; i++ {
		if results[i] != results[0] {
			t.Errorf("Inconsistent results: [%d]=%q vs [0]=%q", i, results[i], results[0])
		}
	}
}

// TestDynamicCallerResolution drives the three caller-resolution entry APIs in
// one table (absorbs TestFormatterResolveCaller, TestResolveDynamicCaller, and
// TestFormatWithMessageDynamicCaller): the exported fallback, the internal
// resolver, and the FormatWithMessage path that embeds the caller in the line.
// From inside the module every API must walk past dd's own frames (the test
// binary's frames included) to the first user frame — the testing harness.
func TestDynamicCallerResolution(t *testing.T) {
	tests := []struct {
		name         string
		resolve      func(f *MessageFormatter) string
		wantContains []string
	}{
		{
			name:         "ResolveCaller exported fallback",
			resolve:      func(f *MessageFormatter) string { return f.ResolveCaller(2) },
			wantContains: []string{"testing.go", ":"},
		},
		{
			name:         "resolveDynamicCaller internal",
			resolve:      func(f *MessageFormatter) string { return f.resolveDynamicCaller(2) },
			wantContains: []string{"testing.go", ":"},
		},
		{
			name:         "FormatWithMessage embeds resolved caller",
			resolve:      func(f *MessageFormatter) string { return f.FormatWithMessage(LevelInfo, 2, "test", nil) },
			wantContains: []string{"testing.go", ":", "test"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fd := NewMessageFormatter(&FormatterConfig{Format: LogFormatText, DynamicCaller: true})
			got := tt.resolve(fd)
			for _, want := range tt.wantContains {
				if !strings.Contains(got, want) {
					t.Errorf("result should contain %q, got %q", want, got)
				}
			}
		})
	}

	t.Run("non-dynamic formatter resolves empty", func(t *testing.T) {
		f := NewMessageFormatter(&FormatterConfig{Format: LogFormatText})
		if got := f.ResolveCaller(2); got != "" {
			t.Errorf("ResolveCaller without dynamic caller = %q, want empty", got)
		}
	})

	// Depth normalization and warm-cache consistency: every depth (including
	// the negative one, normalized to 0) must return a "file:line" string,
	// and repeated calls through the memoized offset hint must stay stable.
	t.Run("depths and warm cache", func(t *testing.T) {
		f := NewMessageFormatter(&FormatterConfig{Format: LogFormatText, DynamicCaller: true})

		for _, depth := range []int{-1, 0, 5, 10} {
			result := f.resolveDynamicCaller(depth)
			if result == "" {
				t.Errorf("resolveDynamicCaller(%d) returned empty string", depth)
			}
			if !strings.Contains(result, ":") {
				t.Errorf("resolveDynamicCaller(%d) = %q, expected a \"file:line\" string", depth, result)
			}
		}

		first := f.resolveDynamicCaller(0)
		for i := 0; i < 20; i++ {
			if got := f.resolveDynamicCaller(0); got != first {
				t.Fatalf("resolveDynamicCaller returned inconsistent result after warming cache: %q vs %q", first, got)
			}
		}
	})
}

// TestFindUserFrameEmptyWindow pins the empty-window boundary: no captured PCs
// means no user frame, with a zero offset.
func TestFindUserFrameEmptyWindow(t *testing.T) {
	if off, found := findUserFrame(nil, 0); found || off != 0 {
		t.Errorf("findUserFrame(empty) = (%d, %v), want (0, false)", off, found)
	}
}

func TestIsDDFunction(t *testing.T) {
	prefix := getDDPackagePrefix()
	pkgLen := len(prefix)

	cases := []struct {
		name string
		want bool
	}{
		// dd-internal helper
		{"github.com/cybergodev/dd/internal.resolveDynamicCaller", true},
		// dd root package method (e.g. (*Logger).Info)
		{"github.com/cybergodev/dd.(*Logger).Info", true},
		// dd subpackage
		{"github.com/cybergodev/dd/internal/caller.callerForPC", true},
		// External packages and user code are NOT dd frames
		{"github.com/someuser/theirapp.run", false},
		{"main.serve", false},
		{"example.com/foo/bar.Baz", false},
		// A name that merely shares the prefix as a substring but is a different module
		{"github.com/cybergodev/dd-fork/internal.x", false},
	}

	for _, tc := range cases {
		got := isDDFunction(tc.name, prefix, pkgLen)
		if got != tc.want {
			t.Errorf("isDDFunction(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestDDPackagePrefix verifies the runtime-detected module prefix actually
// prefixes this package's own frames. The assertion is fork-safe: it derives
// the expectation from the runtime rather than a hardcoded import path.
func TestDDPackagePrefix(t *testing.T) {
	prefix := DDPackagePrefix()
	if prefix == "" {
		t.Fatal("DDPackagePrefix() is empty")
	}

	pc, _, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fn := runtime.FuncForPC(pc).Name() // <prefix>/internal.TestDDPackagePrefix
	if !strings.HasPrefix(fn, prefix+"/internal.") {
		t.Errorf("DDPackagePrefix() = %q does not prefix this package's frame %q", prefix, fn)
	}
}

// TestEntryCallerPin pins the package-level EntryCaller: it reports the
// caller's file:line (base name or full path per flag) without panicking.
func TestEntryCallerPin(t *testing.T) {
	for _, fullPath := range []bool{false, true} {
		caller := EntryCaller(fullPath)
		if caller == "" {
			t.Errorf("EntryCaller(fullPath=%v) returned empty string", fullPath)
		}
	}
}

// ============================================================================
// FORMAT OUTPUT
// ============================================================================

// TestFormatPooledBuffers drives both format paths through many cycles so
// pooled buffers are reused and corrupted state (stale bytes, missed resets)
// would surface as a wrong message.
func TestFormatPooledBuffers(t *testing.T) {
	tests := []struct {
		name      string
		format    LogFormat
		wantFrag  string
		withField bool
	}{
		{"text", LogFormatText, "test message", false},
		{"json", LogFormatJSON, `"message":"test message"`, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			formatter := NewMessageFormatter(&FormatterConfig{
				Format:       tt.format,
				TimeFormat:   time.RFC3339,
				IncludeTime:  true,
				IncludeLevel: true,
			})

			for i := 0; i < 100; i++ {
				var fields []Field
				if tt.withField {
					fields = []Field{
						NewIntField("iteration", i),
						NewStringField("data", "test"),
					}
				}
				result := formatter.FormatWithMessage(LevelInfo, 10, "test message", fields)
				if !strings.Contains(result, tt.wantFrag) {
					t.Errorf("iteration %d: result should contain %q, got %q", i, tt.wantFrag, result)
				}
			}
		})
	}
}

// TestFormatJSONPrettyDirect pins the pretty-print fast path's byte layout.
// The direct writer is deterministic (timestamp, level, caller, message,
// fields — in that order), unlike the map-based path whose keys come out
// alphabetically sorted (encoding/json sorts map keys), so an exact-string
// comparison is possible and worthwhile: the layout must stay
// shape-compatible with encoding/json's indented output (newline + indent
// nesting, ": " after keys, closing braces on their own lines).
func TestFormatJSONPrettyDirect(t *testing.T) {
	formatter := NewMessageFormatter(&FormatterConfig{
		Format:       LogFormatJSON,
		TimeFormat:   "15:04:05",
		IncludeTime:  false,
		IncludeLevel: true,
		FullPath:     false,
		JSON: &JSONOptions{
			PrettyPrint: true,
			Indent:      "  ",
		},
	})
	buf := formatter.FormatWithMessageBytes(LevelInfo, "file.go:42", "hello", []Field{
		NewStringField("k1", "v1"),
		NewIntField("k2", 42),
		NewBoolField("k3", true),
	})
	got := buf.String()
	PutLineBuffer(buf)

	want := strings.Join([]string{
		`{`,
		`  "level": "INFO",`,
		`  "caller": "file.go:42",`,
		`  "message": "hello",`,
		`  "fields": {`,
		`    "k1": "v1",`,
		`    "k2": 42,`,
		`    "k3": true`,
		`  }`,
		`}`,
	}, "\n")
	if got != want {
		t.Errorf("pretty fast path output mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

// TestFormatJSONPrettyFallback checks that a complex field value in pretty
// mode bypasses the direct writer and takes the encoding/json path, which
// indents nested structures. The subtest absorbs the former
// TestFormatJSONSlowPath: the message and the complex field key must both
// survive the slow path.
func TestFormatJSONPrettyFallback(t *testing.T) {
	formatter := NewMessageFormatter(&FormatterConfig{
		Format: LogFormatJSON,
		JSON: &JSONOptions{
			PrettyPrint: true,
			Indent:      "\t",
		},
	})
	buf := formatter.FormatWithMessageBytes(LevelInfo, "", "hi", []Field{
		NewAnyField("nested", map[string]any{"a": 1}),
	})
	got := buf.String()
	PutLineBuffer(buf)

	if !strings.Contains(got, "\"nested\"") || !strings.Contains(got, "\"a\"") {
		t.Errorf("pretty fallback output missing nested field: %s", got)
	}
	if !strings.Contains(got, "\n\t") {
		t.Errorf("pretty fallback output not indented: %s", got)
	}

	t.Run("slow path message and key survive", func(t *testing.T) {
		formatter := NewMessageFormatter(&FormatterConfig{
			Format:      LogFormatJSON,
			TimeFormat:  time.RFC3339,
			IncludeTime: true,
			JSON: &JSONOptions{
				PrettyPrint: true,
				Indent:      "  ",
			},
		})
		out := formatter.FormatWithMessage(LevelInfo, 0, "hello", []Field{
			NewAnyField("complex", map[string]any{"nested": 1}),
		})
		if !strings.Contains(out, "hello") {
			t.Errorf("JSON slow-path output missing message: %s", out)
		}
		if !strings.Contains(out, "complex") {
			t.Errorf("JSON slow-path output missing field key: %s", out)
		}
	})
}

// TestFormatJSONPrettyCompactUnchanged verifies the compact direct path is
// untouched by the pretty support (no newlines, no spaces after colons).
func TestFormatJSONPrettyCompactUnchanged(t *testing.T) {
	formatter := NewMessageFormatter(&FormatterConfig{
		Format: LogFormatJSON,
		JSON:   &JSONOptions{PrettyPrint: false},
	})
	buf := formatter.FormatWithMessageBytes(LevelInfo, "", "hi", []Field{
		NewStringField("k", "v"),
	})
	got := buf.String()
	PutLineBuffer(buf)

	if strings.ContainsAny(got, "\n\t") || !strings.Contains(got, `"k":"v"`) {
		t.Errorf("compact fast path output changed: %s", got)
	}
}

// ============================================================================
// AD-003: field-key injection regressions (CWE-117)
// ============================================================================
//
// Field keys reach the writers raw from callers — they can be caller-derived
// (HTTP header names, user-supplied dimension names). The compact JSON direct
// writer and the text writer used to emit them verbatim, letting a newline in
// a key forge additional log lines (text) or a quote close the key string
// early and forge JSON members / break the JSON Lines line. Both writers now
// escape keys that need it; clean keys are byte-identical to the raw write.

// newKeyEscapeFormatter builds the minimal formatter for field-key rows:
// timestamp/level disabled and no caller, so the line is message + fields only.
func newKeyEscapeFormatter(format LogFormat) *MessageFormatter {
	return NewMessageFormatter(&FormatterConfig{
		Format:       format,
		TimeFormat:   time.RFC3339,
		IncludeTime:  false,
		IncludeLevel: false,
		JSON:         &JSONOptions{PrettyPrint: false},
	})
}

// TestFormatFieldKeyEscaping merges the field-key handling coverage into one
// format x key matrix with exact expected bytes (absorbs
// TestFormatJSONDirectCompactMinimalMembers, _HostileFieldKey,
// _HostileFieldKeyNewline, TestFormatTextHostileFieldKeyQuoted, and
// TestFormatTextCleanFieldKeyUnchanged). The exact match pins everything at
// once: escaped hostile keys (no forged lines or early-closed key strings),
// clean keys byte-identical to the raw write, the compact writer's
// first-member handling (`{"message":"` then `,"fields":{`), and no trailing
// newline (the newline is appended by writeMessageBuffer, not the formatter).
func TestFormatFieldKeyEscaping(t *testing.T) {
	tests := []struct {
		name    string
		format  LogFormat
		message string
		fields  []Field
		want    string
	}{
		{
			name:    "json compact clean key and minimal members",
			format:  LogFormatJSON,
			message: "hello",
			fields:  []Field{NewStringField("k", "v")},
			want:    `{"message":"hello","fields":{"k":"v"}}`,
		},
		{
			name:    "json compact key with quote",
			format:  LogFormatJSON,
			message: "hello",
			fields:  []Field{NewStringField(`user"}`, "v"), NewStringField("role", "guest")},
			want:    `{"message":"hello","fields":{"user\"}":"v","role":"guest"}}`,
		},
		{
			name:    "json compact key with newline",
			format:  LogFormatJSON,
			message: "hello",
			fields:  []Field{NewStringField("a\nb", "x")},
			want:    `{"message":"hello","fields":{"a\nb":"x"}}`,
		},
		{
			name:    "text clean keys unchanged",
			format:  LogFormatText,
			message: "msg",
			fields:  []Field{NewStringField("user_id", "alice"), NewIntField("status", 200)},
			want:    "msg user_id=alice status=200",
		},
		{
			name:    "text key with quote",
			format:  LogFormatText,
			message: "msg",
			fields:  []Field{NewStringField(`user"}`, "v")},
			want:    `msg "user\"}"=v`,
		},
		{
			name:    "text key with newline is quoted with visible escape",
			format:  LogFormatText,
			message: "msg",
			fields:  []Field{NewStringField("a\nb", "x")},
			want:    `msg "a\nb"=x`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line := newKeyEscapeFormatter(tt.format).FormatWithMessageBytes(LevelInfo, "", tt.message, tt.fields)
			got := line.String()
			PutLineBuffer(line)

			if strings.Contains(got, "\n") {
				t.Errorf("output contains a raw newline (forged line): %q", got)
			}
			if got != tt.want {
				t.Errorf("output:\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

// TestCompactEntryMemberKeyEscaping covers writeCompactMemberPrefix's
// escaped-key branches for hostile TOP-LEVEL member names (JSONOptions.
// FieldNames): string-valued members take the quoteValue=true ending, the
// fields member the quoteValue=false bare-colon ending.
func TestCompactEntryMemberKeyEscaping(t *testing.T) {
	tests := []struct {
		name  string
		names *JSONFieldNames
		want  string
	}{
		{
			name:  "message name with quote (quoteValue=true)",
			names: &JSONFieldNames{Message: `msg"x`, Fields: "fields"},
			want:  `{"msg\"x":"hi","fields":{"k":"v"}}`,
		},
		{
			name:  "fields name with newline (quoteValue=false)",
			names: &JSONFieldNames{Message: "message", Fields: "data\nnext"},
			want:  `{"message":"hi","data\nnext":{"k":"v"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			formatter := NewMessageFormatter(&FormatterConfig{
				Format:       LogFormatJSON,
				TimeFormat:   time.RFC3339,
				IncludeTime:  false,
				IncludeLevel: false,
				JSON:         &JSONOptions{PrettyPrint: false, FieldNames: tt.names},
			})
			line := formatter.FormatWithMessageBytes(LevelInfo, "", "hi",
				[]Field{NewStringField("k", "v")})
			got := line.String()
			PutLineBuffer(line)

			if strings.Contains(got, "\n") {
				t.Errorf("output contains a raw newline (forged line): %q", got)
			}
			if got != tt.want {
				t.Errorf("hostile member-name output:\n got %q\nwant %q", got, tt.want)
			}
		})
	}
}

// TestFormatFastParity locks FormatFastWithMessageBytes' documented
// byte-identical claim: its output must equal FormatWithMessageBytes' across
// format x field-count x key-hostility combinations.
func TestFormatFastParity(t *testing.T) {
	tests := []struct {
		name   string
		format LogFormat
		fields []Field
	}{
		{"text 0 fields", LogFormatText, nil},
		{"text 2 clean fields", LogFormatText, []Field{NewStringField("k", "v"), NewIntField("n", 1)}},
		{"text 2 fields hostile key", LogFormatText, []Field{NewStringField("a\nb", "x"), NewStringField("role", "guest")}},
		{"json 0 fields", LogFormatJSON, nil},
		{"json 2 clean fields", LogFormatJSON, []Field{NewStringField("k", "v"), NewIntField("n", 1)}},
		{"json 2 fields hostile key", LogFormatJSON, []Field{NewStringField("a\nb", "x"), NewStringField("role", "guest")}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := NewMessageFormatter(&FormatterConfig{
				Format:       tt.format,
				TimeFormat:   time.RFC3339,
				IncludeTime:  false,
				IncludeLevel: false,
			})
			slow := f.FormatWithMessageBytes(LevelInfo, "", "msg", tt.fields)
			slowStr := slow.String()
			PutLineBuffer(slow)
			fast := f.FormatFastWithMessageBytes(LevelInfo, "", "msg", tt.fields)
			fastStr := fast.String()
			PutLineBuffer(fast)

			if slowStr != fastStr {
				t.Errorf("parity broken:\n slow %q\n fast %q", slowStr, fastStr)
			}
		})
	}
}

// TestFormatTextInvalidLevel pins the text writer's out-of-range level
// fallback: a LogLevel outside LevelDebug..LevelFatal renders level.String()
// ("UNKNOWN") instead of indexing paddedLevelStrings out of range.
func TestFormatTextInvalidLevel(t *testing.T) {
	f := NewMessageFormatter(&FormatterConfig{
		Format:       LogFormatText,
		TimeFormat:   time.RFC3339,
		IncludeTime:  false,
		IncludeLevel: true,
	})

	for _, level := range []LogLevel{LogLevel(99), LogLevel(-1)} {
		buf := GetLineBuffer()
		f.formatTextInto(buf, level, "", "msg", nil)
		got := buf.String()
		PutLineBuffer(buf)

		if want := "[UNKNOWN] msg"; got != want {
			t.Errorf("formatTextInto(level=%d) = %q, want %q", int(level), got, want)
		}
	}
}

// TestPutLineBufferOversizedDrop exercises the line pool's oversized-buffer
// gate: a buffer grown past maxLineBufferCap must be dropped on Put (GC
// reclaim; sensitive-data retention guard), so no oversized capacity can come
// back out of the pool afterwards.
func TestPutLineBufferOversizedDrop(t *testing.T) {
	small := GetLineBuffer()
	oversized := &bytes.Buffer{}
	oversized.Grow(maxLineBufferCap + 1)
	if oversized.Cap() <= maxLineBufferCap {
		t.Fatalf("precondition: oversized cap = %d, want > %d", oversized.Cap(), maxLineBufferCap)
	}

	PutLineBuffer(small)
	PutLineBuffer(oversized) // must be dropped, not pooled

	// Two Gets drain both pool slots (private + shared): if the oversized
	// buffer had been pooled, one of them would come back oversized.
	first := GetLineBuffer()
	second := GetLineBuffer()
	if first.Cap() > maxLineBufferCap || second.Cap() > maxLineBufferCap {
		t.Errorf("oversized buffer leaked into the pool: caps %d and %d", first.Cap(), second.Cap())
	}
	PutLineBuffer(first)
	PutLineBuffer(second)
}

// TestIsSimpleJSONValue classifies values for the JSON fast path: scalars and
// homogeneous string/int slices are simple; structs, maps, and []any are not.
func TestIsSimpleJSONValue(t *testing.T) {
	tests := []struct {
		name string
		v    any
		want bool
	}{
		{"string", "s", true},
		{"int", 1, true},
		{"int64", int64(1), true},
		{"uint", uint(1), true},
		{"float64", 1.5, true},
		{"bool", true, true},
		{"nil", nil, true},
		{"time", time.Time{}, true},
		{"duration", time.Second, true},
		{"[]string", []string{"a"}, true},
		{"[]int", []int{1}, true},
		{"struct", struct{ A int }{}, false},
		{"map", map[string]int{"a": 1}, false},
		{"[]any", []any{1}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSimpleJSONValue(tt.v); got != tt.want {
				t.Errorf("isSimpleJSONValue(%T) = %v, want %v", tt.v, got, tt.want)
			}
		})
	}
}

// ============================================================================
// JSON CONFIG ACCESSORS
// ============================================================================

func TestGetJSONFieldNames(t *testing.T) {
	// Test with custom field names
	customNames := &JSONFieldNames{
		Timestamp: "ts",
		Level:     "lvl",
		Caller:    "src",
		Message:   "msg",
		Fields:    "data",
	}
	formatter := NewMessageFormatter(&FormatterConfig{
		Format: LogFormatJSON,
		JSON: &JSONOptions{
			FieldNames: customNames,
		},
	})

	names := formatter.getJSONFieldNames()
	if names.Timestamp != "ts" {
		t.Errorf("Expected custom timestamp field name, got %s", names.Timestamp)
	}

	// Test with nil config
	formatter2 := NewMessageFormatter(&FormatterConfig{
		Format: LogFormatText,
		JSON:   nil,
	})
	names2 := formatter2.getJSONFieldNames()
	if names2.Timestamp != "timestamp" {
		t.Errorf("Expected default timestamp field name, got %s", names2.Timestamp)
	}
}

// TestGetJSONFieldNamesFallback pins the zero-value formatter's fallback:
// with the pre-cached names absent, getJSONFieldNames returns the defaults.
func TestGetJSONFieldNamesFallback(t *testing.T) {
	f := &MessageFormatter{} // zero value: pre-cached names absent
	got := f.getJSONFieldNames()
	if got == nil {
		t.Fatal("getJSONFieldNames() = nil, want default names")
	}
	if want := DefaultJSONFieldNames(); *got != *want {
		t.Errorf("getJSONFieldNames() fallback = %+v, want %+v", *got, *want)
	}
}

func TestGetJSONOptions(t *testing.T) {
	// Test with custom options
	customOpts := &JSONOptions{
		PrettyPrint: true,
		Indent:      "    ",
	}
	formatter := NewMessageFormatter(&FormatterConfig{
		Format: LogFormatJSON,
		JSON:   customOpts,
	})

	opts := formatter.getJSONOptions()
	if !opts.PrettyPrint {
		t.Error("Expected PrettyPrint to be true")
	}
	if opts.Indent != "    " {
		t.Errorf("Expected indent '    ', got %q", opts.Indent)
	}
}

// TestMessageFormatterFullPathAccessor pins the FullPath accessor mirror.
func TestMessageFormatterFullPathAccessor(t *testing.T) {
	f := NewMessageFormatter(&FormatterConfig{Format: LogFormatText, FullPath: true})
	if !f.FullPath() {
		t.Error("FullPath() = false, want true (configured)")
	}
}
