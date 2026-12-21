package internal

import (
	"bytes"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// formatFieldsForTest renders fields through the production text formatter
// (formatText → formatFieldValueBytes), the path used by real log calls.
func formatFieldsForTest(fields []Field) string {
	formatter := NewMessageFormatter(&FormatterConfig{Format: LogFormatText})
	return formatter.FormatWithMessage(LevelInfo, 10, "msg", fields)
}

// ============================================================================
// FORMAT FIELD VALUE TESTS - ALL TYPE BRANCHES
// ============================================================================

func TestFormatFieldValue(t *testing.T) {
	t.Run("empty fields produce message only", func(t *testing.T) {
		if got := formatFieldsForTest(nil); got != "msg" {
			t.Errorf("nil fields: got %q, want %q", got, "msg")
		}
		if got := formatFieldsForTest([]Field{}); got != "msg" {
			t.Errorf("empty fields: got %q, want %q", got, "msg")
		}
	})

	t.Run("single field", func(t *testing.T) {
		got := formatFieldsForTest([]Field{NewStringField("key", "value")})
		if expected := "msg key=value"; got != expected {
			t.Errorf("got %q, want %q", got, expected)
		}
	})

	t.Run("multiple fields", func(t *testing.T) {
		got := formatFieldsForTest([]Field{
			NewStringField("service", "api"),
			NewIntField("port", 8080),
		})
		if !strings.Contains(got, "service=api") {
			t.Errorf("Expected 'service=api' in result, got: %s", got)
		}
		if !strings.Contains(got, "port=8080") {
			t.Errorf("Expected 'port=8080' in result, got: %s", got)
		}
	})

	t.Run("empty key is skipped", func(t *testing.T) {
		got := formatFieldsForTest([]Field{
			NewStringField("", "ignored"),
			NewStringField("valid", "value"),
		})
		if strings.Contains(got, "ignored") {
			t.Errorf("Empty key field should be skipped, got: %s", got)
		}
		if !strings.Contains(got, "valid=value") {
			t.Errorf("Expected 'valid=value' in result, got: %s", got)
		}
	})

	tests := []struct {
		name     string
		value    any
		contains string
	}{
		// String types
		{"string simple", "hello", "hello"},
		{"string with spaces", "hello world", `"hello world"`},
		{"string with special chars", `test"quote`, `"test\"quote"`},
		{"string with backslash", `test\path`, `"test\\path"`},
		// SECURITY: control characters in field values must be escaped, never
		// emitted raw inside the quotes — a raw \n would forge an extra log
		// line for any consumer that splits on newlines (log injection).
		{"string with newline", "a\nb", `"a\nb"`},
		{"string with CR", "a\rb", `"a\rb"`},
		{"string with control byte", "a\x01b", `"a\x01b"`},
		{"string with DEL", "a\x7fb", `"a\x7fb"`},
		{"string with tab kept raw inside quotes", "a\tb", "\"a\tb\""},
		{"log forgery via field value", "ok\n[2099-01-01T00:00:00Z] FATAL forged", `"ok\n[2099-01-01T00:00:00Z] FATAL forged"`},

		// Integer types
		{"int", int(42), "42"},
		{"int64", int64(12345678901234), "12345678901234"},
		{"int32", int32(12345), "12345"},
		{"int16", int16(1000), "1000"},
		{"int8", int8(100), "100"},

		// Unsigned integer types
		{"uint", uint(42), "42"},
		{"uint64", uint64(12345678901234), "12345678901234"},
		{"uint32", uint32(12345), "12345"},
		{"uint16", uint16(1000), "1000"},
		{"uint8", uint8(100), "100"},

		// Float types
		{"float64", float64(3.14159), "3.14159"},
		{"float32", float32(2.5), "2.5"},

		// Boolean
		{"bool true", true, "true"},
		{"bool false", false, "false"},

		// Time types
		{"time.Duration", time.Hour, "1h0m0s"},
		{"time.Time", time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC), "2024-01-15T10:30:00Z"},

		// Nil
		{"nil", nil, "<nil>"},

		// Complex types (use JSON marshaling)
		{"slice", []string{"a", "b"}, `["a","b"]`},
		{"map", map[string]int{"x": 1}, `{"x":1}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fields := []Field{NewAnyField("test", tt.value)}
			result := formatFieldsForTest(fields)
			if !strings.Contains(result, "test="+tt.contains) {
				t.Errorf("got %q, should contain %q", result, "test="+tt.contains)
			}
		})
	}
}

// ============================================================================
// NEEDS QUOTING TESTS
// ============================================================================

func TestNeedsQuoting(t *testing.T) {
	tests := []struct {
		s     string
		needs bool
	}{
		// Empty string needs quoting
		{"", true},

		// Simple strings don't need quoting
		{"hello", false},
		{"test123", false},
		{"user_id", false},
		{"service-name", false},

		// Strings with spaces need quoting
		{"hello world", true},
		{"test value", true},

		// Strings with control characters need quoting
		{"test\tvalue", true},
		{"test\nvalue", true},

		// Strings with quotes need quoting
		{`test"value`, true},

		// Strings with backslash need quoting
		{`test\value`, true},

		// AD-004: message-classified Unicode controls force quoting
		// (U+2028 line separator, U+2029 paragraph separator, U+200B ZWSP,
		// U+202E RTL override, BOM) so the quoted branch escapes them.
		{"line\u2028sep", true},
		{"para\u2029sep", true},
		{"zw\u200bsp", true},
		{"rtl\u202eovr", true},
		{"bom\ufeffmark", true},

		// AD-004 negatives: ordinary E2/EF-led text stays unquoted —
		// CJK curly quotes, em dash, ellipsis, fullwidth forms are NOT
		// message-classified controls.
		{"\u2018curly\u2019", false},
		{"em\u2014dash", false},
		{"ell\u2026ipsis", false},
		{"\uFF21fullwidth", false},
		{"\u3000ideographic", false},
	}

	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			result := NeedsQuoting(tt.s)
			if result != tt.needs {
				t.Errorf("NeedsQuoting(%q) = %v, want %v", tt.s, result, tt.needs)
			}
		})
	}
}

// ============================================================================
// FIELD VALUE FORMATTING EDGE CASES
// ============================================================================

func TestFormatFieldValue_EdgeCases(t *testing.T) {
	t.Run("negative integers", func(t *testing.T) {
		fields := []Field{NewIntField("neg", -42)}
		result := formatFieldsForTest(fields)
		if !strings.Contains(result, "neg=-42") {
			t.Errorf("Expected 'neg=-42' in result, got: %s", result)
		}
	})

	t.Run("zero values", func(t *testing.T) {
		fields := []Field{
			NewIntField("int_zero", 0),
			NewStringField("str_empty", ""),
			NewBoolField("bool_false", false),
		}
		result := formatFieldsForTest(fields)
		if !strings.Contains(result, "int_zero=0") {
			t.Errorf("Expected 'int_zero=0' in result, got: %s", result)
		}
		if !strings.Contains(result, `str_empty=""`) {
			t.Errorf("Expected 'str_empty=\"\"' in result, got: %s", result)
		}
		if !strings.Contains(result, "bool_false=false") {
			t.Errorf("Expected 'bool_false=false' in result, got: %s", result)
		}
	})

	t.Run("struct default formatting", func(t *testing.T) {
		type Person struct {
			Name string
			Age  int
		}
		p := Person{Name: "John", Age: 30}
		fields := []Field{NewAnyField("person", p)}
		result := formatFieldsForTest(fields)
		// Should use fmt.Fprint for structs without custom JSON marshaler
		if !strings.Contains(result, "person=") {
			t.Errorf("Expected 'person=' in output, got: %s", result)
		}
	})

	t.Run("very long string", func(t *testing.T) {
		longStr := strings.Repeat("a", 10000)
		fields := []Field{NewStringField("long", longStr)}
		result := formatFieldsForTest(fields)
		if !strings.Contains(result, longStr) {
			t.Errorf("Expected long string in output")
		}
	})

	t.Run("unicode string", func(t *testing.T) {
		fields := []Field{NewStringField("unicode", "日本語テスト")}
		result := formatFieldsForTest(fields)
		if !strings.Contains(result, "unicode=日本語テスト") {
			t.Errorf("Expected unicode string in output, got: %s", result)
		}
	})
}

// ============================================================================
// TYPED FIELD UNION BOUNDARIES
// ============================================================================

// sameFieldGet reports whether the boxed Get() result matches the expectation.
// NaN needs a dedicated branch: DeepEqual (like ==) rejects NaN==NaN.
func sameFieldGet(got, want any) bool {
	if gf, ok := got.(float64); ok {
		if wf, ok := want.(float64); ok && math.IsNaN(gf) && math.IsNaN(wf) {
			return true
		}
	}
	if gf, ok := got.(float32); ok {
		if wf, ok := want.(float32); ok && math.IsNaN(float64(gf)) && math.IsNaN(float64(wf)) {
			return true
		}
	}
	return reflect.DeepEqual(got, want)
}

// TestFieldTypedUnionRoundTrip drives every Field kind through
// construct → Get → formatFieldBytes with exact expectations, including the
// width-kind boundaries (sized int min/max, uint8 max, uint64 max), the
// non-finite floats, and the two interface-slot kinds (Any, Time).
// This is the contract both writers build on: Get must reconstruct the
// original concrete type and the text renderer must emit the canonical form.
func TestFieldTypedUnionRoundTrip(t *testing.T) {
	ts := time.Date(2024, 1, 15, 10, 30, 0, 123456789, time.UTC)

	tests := []struct {
		name     string
		field    Field
		wantGet  any
		wantText string
	}{
		// Interface-slot kinds.
		{"Any nil", NewAnyField("k", nil), nil, "<nil>"},
		{"Any boxed int", NewAnyField("k", 42), 42, "42"},
		{"String clean", NewStringField("k", "plain"), "plain", "plain"},
		{"String needing quotes", NewStringField("k", `has "quote" and \backslash`),
			`has "quote" and \backslash`, `"has \"quote\" and \\backslash"`},
		{"Time UTC renders RFC3339Nano", NewTimeField("k", ts), ts, "2024-01-15T10:30:00.123456789Z"},

		// Bool.
		{"Bool true", NewBoolField("k", true), true, "true"},
		{"Bool false", NewBoolField("k", false), false, "false"},

		// Signed kinds: sized widths at both boundaries.
		{"Int negative", NewIntField("k", -5), -5, "-5"},
		{"Int8 min", NewSizedIntField("k", FieldTypeInt8, -128), int8(-128), "-128"},
		{"Int8 max", NewSizedIntField("k", FieldTypeInt8, 127), int8(127), "127"},
		{"Int16 min", NewSizedIntField("k", FieldTypeInt16, -32768), int16(-32768), "-32768"},
		{"Int16 max", NewSizedIntField("k", FieldTypeInt16, 32767), int16(32767), "32767"},
		{"Int32 min", NewSizedIntField("k", FieldTypeInt32, -2147483648), int32(-2147483648), "-2147483648"},
		{"Int32 max", NewSizedIntField("k", FieldTypeInt32, 2147483647), int32(2147483647), "2147483647"},
		{"Int64 negative min", NewInt64Field("k", math.MinInt64), int64(math.MinInt64), "-9223372036854775808"},

		// Unsigned kinds.
		{"Uint", NewUintField("k", 7), uint(7), "7"},
		{"Uint8 max", NewSizedUintField("k", FieldTypeUint8, 255), uint8(255), "255"},
		{"Uint16 max", NewSizedUintField("k", FieldTypeUint16, 65535), uint16(65535), "65535"},
		{"Uint32 max", NewSizedUintField("k", FieldTypeUint32, 4294967295), uint32(4294967295), "4294967295"},
		{"Uint64 max", NewUint64Field("k", math.MaxUint64), uint64(math.MaxUint64), "18446744073709551615"},

		// Floats.
		{"Float64", NewFloat64Field("k", 3.5), 3.5, "3.5"},
		{"Float64 NaN", NewFloat64Field("k", math.NaN()), math.NaN(), "NaN"},
		{"Float64 +Inf", NewFloat64Field("k", math.Inf(1)), math.Inf(1), "+Inf"},
		{"Float64 -Inf", NewFloat64Field("k", math.Inf(-1)), math.Inf(-1), "-Inf"},
		// Stored as float64 widening so both writers use 32-bit shortest formatting.
		{"Float32 exact widening", NewFloat32Field("k", 2.5), float32(2.5), "2.5"},

		// Duration.
		{"Duration 1500ms", NewDurationField("k", 1500*time.Millisecond), 1500 * time.Millisecond, "1.5s"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.field.Get()
			if !sameFieldGet(got, tt.wantGet) {
				t.Errorf("Get() = %#v (%T), want %#v (%T)", got, got, tt.wantGet, tt.wantGet)
			}

			var buf bytes.Buffer
			formatFieldBytes(&buf, tt.field)
			if text := buf.String(); text != tt.wantText {
				t.Errorf("formatFieldBytes() = %q, want %q", text, tt.wantText)
			}
		})
	}
}

// TestFieldAccessors pins the slot accessors: they read their own kind's slot
// and return the zero value on any other kind (no panics, no cross-slot reads).
func TestFieldAccessors(t *testing.T) {
	t.Run("StringValue on String field", func(t *testing.T) {
		if got := NewStringField("k", "v").StringValue(); got != "v" {
			t.Errorf("StringValue() = %q, want %q", got, "v")
		}
	})

	t.Run("StringValue on wrong kinds is zero", func(t *testing.T) {
		for _, f := range []Field{
			NewIntField("k", 1),
			NewBoolField("k", true),
			NewAnyField("k", "boxed"),
		} {
			if got := f.StringValue(); got != "" {
				t.Errorf("StringValue() on kind %d = %q, want empty", f.Type, got)
			}
		}
	})

	t.Run("AnyValue on Any field", func(t *testing.T) {
		if got := NewAnyField("k", "boxed").AnyValue(); got != "boxed" {
			t.Errorf("AnyValue() = %v, want boxed string", got)
		}
	})

	t.Run("AnyValue on Time field returns the time", func(t *testing.T) {
		ts := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
		got := NewTimeField("k", ts).AnyValue()
		if !(got.(time.Time)).Equal(ts) {
			t.Errorf("AnyValue() = %v, want %v", got, ts)
		}
	})

	t.Run("AnyValue on wrong kinds is nil", func(t *testing.T) {
		for _, f := range []Field{
			NewStringField("k", "s"),
			NewIntField("k", 1),
			NewInt64Field("k", 1),
		} {
			if got := f.AnyValue(); got != nil {
				t.Errorf("AnyValue() on kind %d = %v, want nil", f.Type, got)
			}
		}
	})
}

// TestIsFilterScalarKind pins the sensitive-data filter's scalar-kind set:
// every numeric/boolean kind plus Duration is key-only filtered; String,
// Time, and Any are excluded (they take the value-pattern/recursive paths).
func TestIsFilterScalarKind(t *testing.T) {
	tests := []struct {
		kind FieldType
		want bool
	}{
		{FieldTypeBool, true},
		{FieldTypeInt, true},
		{FieldTypeInt8, true},
		{FieldTypeInt16, true},
		{FieldTypeInt32, true},
		{FieldTypeInt64, true},
		{FieldTypeUint, true},
		{FieldTypeUint8, true},
		{FieldTypeUint16, true},
		{FieldTypeUint32, true},
		{FieldTypeUint64, true},
		{FieldTypeFloat64, true},
		{FieldTypeFloat32, true},
		{FieldTypeDuration, true},
		{FieldTypeAny, false},
		{FieldTypeString, false},
		{FieldTypeTime, false},
	}

	for _, tt := range tests {
		t.Run("kind_"+strconv.FormatUint(uint64(tt.kind), 10), func(t *testing.T) {
			if got := IsFilterScalarKind(tt.kind); got != tt.want {
				t.Errorf("IsFilterScalarKind(%d) = %v, want %v", tt.kind, got, tt.want)
			}
		})
	}
}

// ============================================================================
// BENCHMARK TESTS
// ============================================================================

func BenchmarkFormatTextWithFields(b *testing.B) {
	formatter := NewMessageFormatter(&FormatterConfig{Format: LogFormatText})
	fields := []Field{
		NewStringField("service", "api"),
		NewIntField("port", 8080),
		NewStringField("status", "ok"),
		NewIntField("latency_ms", 42),
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		formatter.FormatWithMessage(LevelInfo, 10, "msg", fields)
	}
}

func BenchmarkNeedsQuoting(b *testing.B) {
	s := "hello world test value with spaces"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		NeedsQuoting(s)
	}
}
