package internal

import (
	"bytes"
	"math"
	"testing"
)

func TestNewDebugBuffer(t *testing.T) {
	buf := NewDebugBuffer()
	if buf == nil {
		t.Fatal("NewDebugBuffer returned nil")
	}
	if buf.Buffer == nil {
		t.Error("DebugBuffer.Buffer is nil")
	}
}

func TestDebugBufferRelease(t *testing.T) {
	buf := NewDebugBuffer()
	buf.WriteString("test data")

	// Release should reset and return to pool
	buf.Release()

	if buf.Buffer != nil {
		t.Error("Buffer should be nil after release")
	}

	// Test with buffer larger than max size
	largeBuf := NewDebugBuffer()
	// Write data to exceed max size
	largeData := make([]byte, MaxDebugBufferSize+1)
	largeBuf.Write(largeData)

	largeBuf.Release()

	if largeBuf.Buffer != nil {
		t.Error("Large buffer should be nil after release")
	}
}

func TestDebugBufferReuse(t *testing.T) {
	// Get buffer, write, release
	buf1 := NewDebugBuffer()
	buf1.WriteString("first")
	buf1.Release()

	// Get another buffer - should be reset
	buf2 := NewDebugBuffer()
	if buf2.Len() != 0 {
		t.Errorf("Reused buffer should be empty, got len %d", buf2.Len())
	}
	buf2.Release()
}

func TestIsSimpleType(t *testing.T) {
	tests := []struct {
		name     string
		value    any
		expected bool
	}{
		{"nil", nil, true},
		{"string", "hello", true},
		{"int", 42, true},
		{"bool", true, true},
		{"error", errorStub("test"), true},
		{"slice", []int{1, 2, 3}, false},
		{"map", map[string]int{"a": 1}, false},
		{"struct", struct{ Name string }{"test"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsSimpleType(tt.value)
			if result != tt.expected {
				t.Errorf("IsSimpleType(%T) = %v, want %v", tt.value, result, tt.expected)
			}
		})
	}
}

func TestFormatSimpleValue(t *testing.T) {
	val := 42
	var nilPtr *int
	var nilErr error

	tests := []struct {
		name     string
		value    any
		expected string
	}{
		{"nil", nil, "nil"},
		{"nil error", nilErr, "nil"},
		{"string", "hello", "hello"},
		{"int", 42, "42"},
		{"bool true", true, "true"},
		{"bool false", false, "false"},
		{"error", errorStub("test error"), "test error"},
		{"*int dereferenced", &val, "42"},
		{"nil *int", nilPtr, "nil"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := FormatSimpleValue(tt.value)
			if result != tt.expected {
				t.Errorf("FormatSimpleValue(%T) = %q, want %q", tt.value, result, tt.expected)
			}
		})
	}
}

// TestFormatJSONDataArity pins FormatJSONData's arity behavior with exact
// output: zero args yield "{}", one value encodes as a bare JSON value,
// paired args become an object, an odd trailing key is kept with a null
// value, and an unencodable value falls back to "{}".
func TestFormatJSONDataArity(t *testing.T) {
	tests := []struct {
		name string
		data []any
		want string
	}{
		{"zero args", nil, "{}"},
		{"single string", []any{"hello"}, `"hello"`},
		{"single int", []any{42}, `42`},
		{"single bool", []any{true}, `true`},
		{"single slice", []any{[]int{1, 2, 3}}, `[1,2,3]`},
		{"single map", []any{map[string]int{"a": 1}}, `{"a":1}`},
		{"nested structure", []any{map[string]any{
			"nested": map[string]any{"array": []int{1, 2, 3}, "string": "value"},
		}}, `{"nested":{"array":[1,2,3],"string":"value"}}`},
		{"even pairs", []any{"key1", "value1", "key2", 42}, `{"key1":"value1","key2":42}`},
		{"odd trailing key kept with null", []any{"key1", "value1", "key2"}, `{"key1":"value1","key2":null}`},
		{"unencodable single value falls back to empty object", []any{math.NaN()}, "{}"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FormatJSONData(tt.data...); got != tt.want {
				t.Errorf("FormatJSONData arity %q = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}

// debugWriteCall adapts the three debug writers to one call signature for the
// TestDebugOutput table; OutputTextData ignores the caller argument.
type debugWriteCall func(w *bytes.Buffer, caller string, data ...any)

func writeTextData(w *bytes.Buffer, _ string, data ...any)  { OutputTextData(w, data...) }
func writeJSON(w *bytes.Buffer, caller string, data ...any) { OutputJSON(w, caller, data...) }
func writeText(w *bytes.Buffer, caller string, data ...any) { OutputText(w, caller, data...) }

// TestDebugOutput merges the three debug-writer suites into one exact-output
// table over the caller axis (set vs empty) and data arity (empty, single,
// multi, complex). The old check-closures only asserted substrings; the exact
// bytes here keep the shared item writer and the JSON paths from drifting.
func TestDebugOutput(t *testing.T) {
	complexData := map[string]int{"a": 1}
	prettyComplex := "{\n  \"a\": 1\n}" // indented JSON, trailing newline stripped

	tests := []struct {
		name   string
		write  debugWriteCall
		caller string
		data   []any
		want   string
	}{
		// OutputTextData: no caller prefix, items space-separated.
		{"text data empty", writeTextData, "", nil, "\n"},
		{"text data single string", writeTextData, "", []any{"hello"}, "hello\n"},
		{"text data single int", writeTextData, "", []any{42}, "42\n"},
		{"text data multiple simple", writeTextData, "", []any{"hello", 42, true}, "hello 42 true\n"},
		{"text data complex pretty json", writeTextData, "", []any{complexData}, prettyComplex + "\n"},

		// OutputJSON: caller prefix + compact FormatJSONData output.
		{"json empty with caller", writeJSON, "dbg.go:10", nil, "dbg.go:10 {}\n"},
		{"json empty without caller", writeJSON, "", nil, " {}\n"},
		{"json single value", writeJSON, "dbg.go:20", []any{"hello"}, "dbg.go:20 \"hello\"\n"},
		{"json pair", writeJSON, "dbg.go:21", []any{"key", "value"}, `dbg.go:21 {"key":"value"}` + "\n"},
		{"json odd trailing key kept as null", writeJSON, "dbg.go:22", []any{"key1", "value1", "key2"}, `dbg.go:22 {"key1":"value1","key2":null}` + "\n"},
		{"json complex compact", writeJSON, "dbg.go:23", []any{complexData}, `dbg.go:23 {"a":1}` + "\n"},

		// OutputText: caller prefix + writeTextItems with one leading space.
		{"text empty with caller", writeText, "dbg.go:30", nil, "dbg.go:30\n"},
		{"text empty without caller", writeText, "", nil, "\n"},
		{"text multiple simple", writeText, "dbg.go:31", []any{"hello", 42}, "dbg.go:31 hello 42\n"},
		{"text without caller keeps leading space", writeText, "", []any{"hello", 42}, " hello 42\n"},
		{"text complex pretty json", writeText, "dbg.go:32", []any{complexData}, "dbg.go:32 " + prettyComplex + "\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			tt.write(&buf, tt.caller, tt.data...)
			if got := buf.String(); got != tt.want {
				t.Errorf("debug output = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestOutputTextDataEncodingError pins the per-item encoding fallback bytes:
// a complex item ConvertValue cannot make encodable (NaN inside a slice makes
// the JSON encode fail) degrades to the exact "[i] value" rendering from
// debug.go instead of failing the whole call.
func TestOutputTextDataEncodingError(t *testing.T) {
	var buf bytes.Buffer
	OutputTextData(&buf, []any{math.NaN()})
	if got, want := buf.String(), "[0] [NaN]\n"; got != want {
		t.Errorf("OutputTextData(unencodable item) = %q, want %q", got, want)
	}
}

// TestOutputTextUnifiedItemFormatting locks the exact byte layout produced by
// the shared item writer behind OutputTextData/OutputText, so the unification
// cannot drift: items separated by single spaces, one leading space only when
// a caller prefix precedes the list, and a trailing newline.
func TestOutputTextUnifiedItemFormatting(t *testing.T) {
	var buf bytes.Buffer
	OutputTextData(&buf, "a", 42, true)
	if got, want := buf.String(), "a 42 true\n"; got != want {
		t.Errorf("OutputTextData output = %q, want %q", got, want)
	}

	buf.Reset()
	OutputText(&buf, "c:1", "a", 42)
	if got, want := buf.String(), "c:1 a 42\n"; got != want {
		t.Errorf("OutputText output = %q, want %q", got, want)
	}
}
