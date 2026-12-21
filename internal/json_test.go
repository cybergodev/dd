package internal

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func TestDefaultJSONFieldNames(t *testing.T) {
	names := DefaultJSONFieldNames()

	if names.Timestamp != "timestamp" {
		t.Errorf("Timestamp = %q, want 'timestamp'", names.Timestamp)
	}
	if names.Level != "level" {
		t.Errorf("Level = %q, want 'level'", names.Level)
	}
	if names.Caller != "caller" {
		t.Errorf("Caller = %q, want 'caller'", names.Caller)
	}
	if names.Message != "message" {
		t.Errorf("Message = %q, want 'message'", names.Message)
	}
	if names.Fields != "fields" {
		t.Errorf("Fields = %q, want 'fields'", names.Fields)
	}
}

func TestJSONFieldNamesMergeWithDefaults(t *testing.T) {
	tests := []struct {
		name   string
		input  *JSONFieldNames
		verify func(*testing.T, *JSONFieldNames)
	}{
		{
			name:  "nil input",
			input: nil,
			verify: func(t *testing.T, result *JSONFieldNames) {
				defaults := DefaultJSONFieldNames()
				if result.Timestamp != defaults.Timestamp {
					t.Error("Should use default timestamp")
				}
			},
		},
		{
			name: "partial custom",
			input: &JSONFieldNames{
				Level:   "severity",
				Message: "msg",
				// Others empty - should use defaults
			},
			verify: func(t *testing.T, result *JSONFieldNames) {
				if result.Level != "severity" {
					t.Error("Should use custom level")
				}
				if result.Message != "msg" {
					t.Error("Should use custom message")
				}
				if result.Timestamp != "timestamp" {
					t.Error("Should use default timestamp")
				}
				if result.Caller != "caller" {
					t.Error("Should use default caller")
				}
				if result.Fields != "fields" {
					t.Error("Should use default fields")
				}
			},
		},
		{
			name: "all custom",
			input: &JSONFieldNames{
				Timestamp: "ts",
				Level:     "lvl",
				Caller:    "src",
				Message:   "msg",
				Fields:    "data",
			},
			verify: func(t *testing.T, result *JSONFieldNames) {
				if result.Timestamp != "ts" {
					t.Error("Should use custom timestamp")
				}
				if result.Level != "lvl" {
					t.Error("Should use custom level")
				}
				if result.Caller != "src" {
					t.Error("Should use custom caller")
				}
				if result.Message != "msg" {
					t.Error("Should use custom message")
				}
				if result.Fields != "data" {
					t.Error("Should use custom fields")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := MergeWithDefaults(tt.input)
			tt.verify(t, result)
		})
	}
}

func TestFormatJSON(t *testing.T) {
	tests := []struct {
		name         string
		entry        map[string]any
		opts         *JSONOptions
		wantContains []string
	}{
		{
			name: "basic entry",
			entry: map[string]any{
				"message": "test",
				"level":   "INFO",
			},
			opts:         nil,
			wantContains: []string{`"message":"test"`, `"level":"INFO"`},
		},
		{
			name: "pretty print",
			entry: map[string]any{
				"message": "test",
			},
			opts: &JSONOptions{
				PrettyPrint: true,
				Indent:      "  ",
			},
			wantContains: []string{`"message"`, "test"},
		},
		{
			name: "complex entry",
			entry: map[string]any{
				"string": "value",
				"int":    42,
				"float":  3.14,
				"bool":   true,
				"null":   nil,
				"array":  []int{1, 2, 3},
				"object": map[string]string{"nested": "value"},
			},
			opts:         nil,
			wantContains: []string{`"string":"value"`, `"int":42`, `"float":3.14`, `"bool":true`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := FormatJSON(tt.entry, tt.opts)

			// Verify it's valid JSON
			var jsonData map[string]any
			if err := json.Unmarshal([]byte(result), &jsonData); err != nil {
				t.Fatalf("Result is not valid JSON: %v, got: %s", err, result)
			}

			// Check required content
			for _, want := range tt.wantContains {
				if !strings.Contains(result, want) {
					t.Errorf("Result should contain %q, got: %s", want, result)
				}
			}

			// Test pretty print
			if tt.opts != nil && tt.opts.PrettyPrint {
				if !strings.Contains(result, "\n") {
					t.Error("Pretty print should contain newlines")
				}
			}
		})
	}
}

// TestWriteJSONValueFastTable unifies the fast-path encoder coverage into one
// table (the former TestWriteJSONValueFast, _Unsupported, and _DepthLimit):
// supported types carry exact expected bytes, unsupported types and the
// depth-guard case carry wantOK=false so callers fall back to the standard
// encoder instead of emitting malformed JSON.
func TestWriteJSONValueFastTable(t *testing.T) {
	// Build maxJSONDepth+1 levels of nested single-key maps.
	tooDeep := any("leaf")
	for range maxJSONDepth + 1 {
		tooDeep = map[string]any{"k": tooDeep}
	}

	tests := []struct {
		name   string
		value  any
		wantOK bool
		want   string // exact output when wantOK; ignored otherwise
	}{
		{"string", "hello", true, `"hello"`},
		{"int", int(42), true, "42"},
		{"int8", int8(8), true, "8"},
		{"int16", int16(16), true, "16"},
		{"int32", int32(32), true, "32"},
		{"int64", int64(64), true, "64"},
		{"uint", uint(42), true, "42"},
		{"uint8", uint8(8), true, "8"},
		{"uint16", uint16(16), true, "16"},
		{"uint32", uint32(32), true, "32"},
		{"uint64", uint64(64), true, "64"},
		{"float32", float32(3.14), true, "3.14"},
		{"float64", float64(3.14), true, "3.14"},
		{"bool true", true, true, "true"},
		{"bool false", false, true, "false"},
		{"nil", nil, true, "null"},
		{"time.Time", time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC), true, `"2024-01-15T10:30:00Z"`},
		{"time.Duration", time.Hour, true, `"1h0m0s"`},
		{"nested map", map[string]any{"key": map[string]any{"nested": "value"}}, true, `{"key":{"nested":"value"}}`},
		{"string slice", []string{"a", "b"}, true, `["a","b"]`},
		{"int slice", []int{1, 2}, true, `[1,2]`},
		{"int64 slice", []int64{1, 2}, true, `[1,2]`},
		{"float64 slice", []float64{1.5, 2.5}, true, `[1.5,2.5]`},
		{"bool slice", []bool{true, false}, true, `[true,false]`},
		{"heterogeneous slice", []any{"a", 1, true}, true, `["a",1,true]`},
		{"empty slice", []any{}, true, `[]`},

		// Unsupported types decline (ok=false) so the standard encoder takes over.
		{"func", func() {}, false, ""},
		{"chan", make(chan int), false, ""},
		{"struct", struct{ A int }{A: 1}, false, ""},
		{"slice with unsupported element", []any{func() {}}, false, ""},

		// Depth guard: nesting beyond maxJSONDepth declines instead of overflowing.
		{"beyond maxJSONDepth", tooDeep, false, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			ok := writeJSONValueFast(&buf, tt.value)
			if ok != tt.wantOK {
				t.Fatalf("writeJSONValueFast(%T) ok = %v, want %v (buf %q)", tt.value, ok, tt.wantOK, buf.String())
			}
			if ok && buf.String() != tt.want {
				t.Errorf("writeJSONValueFast(%T) = %s, want %s", tt.value, buf.String(), tt.want)
			}
		})
	}
}

// TestWriteJSONStringBodyInvalidUTF8 pins the exact \ufffd replacement bytes
// for invalid UTF-8 through writeJSONStringBody: a lone bad byte, and a
// truncated trailing three-byte sequence (E2 80 without its continuation).
func TestWriteJSONStringBodyInvalidUTF8(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"lone invalid byte", "\xff", `"\ufffd"`},
		{"truncated trailing pair", "a\xe2\x80", `"a\ufffd\ufffd"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			buf.WriteByte('"')
			writeJSONStringBody(&buf, tt.input)
			if got := buf.String(); got != tt.want {
				t.Errorf("writeJSONStringBody(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// TestWriteJSONStringEscapes pins the exact escaping behavior of the
// hand-rolled JSON string writer, including the HTML-safe escapes (<, >, &)
// and \uNNNN control-character escapes.
func TestWriteJSONStringEscapes(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"clean string needs no escape", "hello world", `"hello world"`},
		{"double quote", `say "hi"`, `"say \"hi\""`},
		{"backslash", `C:\path`, `"C:\\path"`},
		{"newline", "a\nb", `"a\nb"`},
		{"carriage return", "a\rb", `"a\rb"`},
		{"tab", "a\tb", `"a\tb"`},
		{"less than (XSS)", "<script>", `"\u003cscript\u003e"`},
		{"ampersand (entity injection)", "a&b", `"a\u0026b"`},
		{"control char", "a\x01b", `"a\u0001b"`},
		{"DEL passes through raw", "a\x7fb", "\"a\x7fb\""},
		{"multi-byte UTF-8 passes through", "日本語", `"日本語"`},
		{"empty string", "", `""`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			writeJSONString(&buf, tt.input)
			if got := buf.String(); got != tt.want {
				t.Errorf("writeJSONString(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestFormatJSONSpecialCharacters(t *testing.T) {
	entry := map[string]any{
		"message": `message with "quotes" and \backslashes and
newlines`,
	}

	result := FormatJSON(entry, nil)

	// Verify it's valid JSON (should properly escape special characters)
	var jsonData map[string]any
	if err := json.Unmarshal([]byte(result), &jsonData); err != nil {
		t.Fatalf("Result is not valid JSON: %v", err)
	}

	// Verify message is preserved correctly
	expected := `message with "quotes" and \backslashes and
newlines`
	if jsonData["message"] != expected {
		t.Error("Message with special characters not preserved correctly")
	}
}

// TestJSONFloatFormatAndExponentCleanup pins the encoding/json float parity
// helpers: the verb thresholds and the e-0X → e-X exponent rewrite (M-18).
func TestJSONFloatFormatAndExponentCleanup(t *testing.T) {
	t.Run("jsonFloatFormat verb thresholds", func(t *testing.T) {
		tests := []struct {
			abs  float64
			want byte
		}{
			{0, 'f'},
			{1e-6, 'f'},   // boundary: >= 1e-6 uses 'f'
			{9.9e-7, 'e'}, // < 1e-6 uses 'e'
			{1e21, 'e'},   // boundary: >= 1e21 uses 'e'
			{1e20, 'f'},
			{42.5, 'f'},
		}
		for _, tt := range tests {
			if got := jsonFloatFormat(tt.abs); got != tt.want {
				t.Errorf("jsonFloatFormat(%v) = %q, want %q", tt.abs, got, tt.want)
			}
		}
	})

	t.Run("cleanJSONExponent rewrites only trailing e-0X", func(t *testing.T) {
		tests := []struct {
			in  string
			out string
		}{
			{"1e-07", "1e-7"},
			{"1.5e-09", "1.5e-9"},
			{"1e-7", "1e-7"},   // already short: untouched
			{"1e+07", "1e+07"}, // plus form: untouched (strconv never emits it)
			{"1234", "1234"},   // no exponent
			{"2e-10", "2e-10"}, // e-10: two-digit exponent, not e-0X
		}
		for _, tt := range tests {
			if got := string(cleanJSONExponent([]byte(tt.in))); got != tt.out {
				t.Errorf("cleanJSONExponent(%q) = %q, want %q", tt.in, got, tt.out)
			}
		}
	})
}

// TestFormatJSONNonFiniteFloats pins NaN/±Inf rendering as null on the JSON
// path instead of invalid JSON tokens (C-5).
func TestFormatJSONNonFiniteFloats(t *testing.T) {
	nonFinite := []float64{math.NaN(), math.Inf(1), math.Inf(-1)}
	for _, f := range nonFinite {
		result := FormatJSON(map[string]any{"message": "nonfinite", "v": f}, nil)
		var jsonData map[string]any
		if err := json.Unmarshal([]byte(result), &jsonData); err != nil {
			t.Errorf("FormatJSON(%v) is not valid JSON: %v (%q)", f, err, result)
			continue
		}
		if v := jsonData["v"]; v != nil {
			t.Errorf("non-finite %v rendered as %v, want null", f, v)
		}
	}
}

// TestWriteJSONStringU2028Parity pins AD-004: U+2028/U+2029 are escaped as
// \u2028/\u2029 by the fast writer, byte-matching encoding/json — so a value
// containing them renders identically whether the entry takes the fast path
// or the standard map path.
func TestWriteJSONStringU2028Parity(t *testing.T) {
	const value = "a\u2028b\u2029c"

	// Fast path: direct writer over a simple entry.
	var fast bytes.Buffer
	if !formatJSONFastInto(&fast, map[string]any{"k": value}) {
		t.Fatal("fast path declined a simple entry")
	}

	// Standard path: force the encoding/json route via a complex sibling value.
	var std bytes.Buffer
	FormatJSONInto(&std, map[string]any{"k": value, "c": []any{"x"}}, nil)

	// Extract the "k" member bytes from each rendering and compare.
	fastK := extractJSONMember(t, fast.String(), "k")
	stdK := extractJSONMember(t, std.String(), "k")
	if fastK != stdK {
		t.Fatalf("fast/standard path divergence for U+2028 value:\n fast %s\n std  %s", fastK, stdK)
	}
	if !strings.Contains(fastK, `\u2028`) || !strings.Contains(fastK, `\u2029`) {
		t.Fatalf("U+2028/U+2029 not escaped on the fast path: %s", fastK)
	}
}

// extractJSONMember returns the raw JSON bytes of the top-level member key
// (including the trailing value) from a compact object rendering.
func extractJSONMember(t *testing.T, line, key string) string {
	t.Helper()
	needle := `"` + key + `":`
	i := strings.Index(line, needle)
	if i < 0 {
		t.Fatalf("member %q not found in %q", key, line)
	}
	// Value ends at the next top-level comma or the closing brace.
	rest := line[i+len(needle):]
	end := len(rest)
	if j := strings.Index(rest, `,"`); j >= 0 {
		end = j
	}
	if j := strings.LastIndex(rest, "}"); j >= 0 && j < end {
		end = j
	}
	return needle + rest[:end]
}

// TestJSONEncoderPoolGateAndContinuity pins the SSP-003 retention gate on
// jsonEncoderPool AND its placement: the oversized gate must run at PUT time
// inside the deferred cleanup. A gate misplaced at entry would inspect the
// buffer's PREVIOUS life and — once a large entry had ever been pooled —
// silently skip every subsequent encode, returning an empty buffer.
func TestJSONEncoderPoolGateAndContinuity(t *testing.T) {
	opts := &JSONOptions{PrettyPrint: false}
	dst := &bytes.Buffer{}

	// Large complex entry: grows the pooled encoder's buffer past
	// MaxDebugBufferSize; the gate must drop it instead of pooling it.
	big := map[string]any{"msg": strings.Repeat("x", 128*1024), "s": struct{ A int }{1}}
	FormatJSONInto(dst, big, opts)
	if !strings.Contains(dst.String(), `"msg":"`) {
		t.Fatalf("large entry did not encode: %d bytes", dst.Len())
	}

	// Small complex entry immediately after: must still encode correctly
	// through the (fresh) pooled encoder.
	dst.Reset()
	small := map[string]any{"msg": "small", "s": struct{ A int }{2}}
	FormatJSONInto(dst, small, opts)
	var m map[string]any
	if err := json.Unmarshal(dst.Bytes(), &m); err != nil {
		t.Fatalf("entry after a large one is not valid JSON (gate misplaced at entry?): %v — got %q", err, dst.String())
	}
	if m["msg"] != "small" {
		t.Fatalf("small entry content wrong: %v", m["msg"])
	}

	// The pool must not be holding the oversized buffer.
	pe := jsonEncoderPool.Get().(*pooledEncoder)
	if pe.buf.Cap() > MaxDebugBufferSize {
		t.Fatalf("jsonEncoderPool retained an oversized buffer: cap=%d", pe.buf.Cap())
	}
}

// TestFormatJSONIntoNilEntry pins the nil-map branch of the fast path: a nil
// entry renders as the empty object, never a panic or an error.
func TestFormatJSONIntoNilEntry(t *testing.T) {
	dst := &bytes.Buffer{}
	FormatJSONInto(dst, nil, nil)
	if got := dst.String(); got != "{}" {
		t.Errorf("FormatJSONInto(nil) = %q, want {}", got)
	}
}

// TestWriteJSONFieldFastKinds drives every Field kind through the JSON field
// writer (writeJSONFieldFast) with exact bytes — the slot-direct path the
// compact/pretty direct formatters use. Covers the FieldTypeFloat64/Float32
// NaN/±Inf → null branches on the field-slot path and the Any-kind decline
// path (a complex boxed value reports ok=false for the map fallback).
func TestWriteJSONFieldFastKinds(t *testing.T) {
	ts := time.Date(2024, 1, 15, 10, 30, 0, 123456789, time.UTC)

	tests := []struct {
		name   string
		field  Field
		wantOK bool
		want   string // exact output when wantOK; ignored otherwise
	}{
		{"String", NewStringField("k", "v"), true, `"v"`},
		{"String with quote", NewStringField("k", `a"b`), true, `"a\"b"`},
		{"Bool true", NewBoolField("k", true), true, "true"},
		{"Bool false", NewBoolField("k", false), true, "false"},
		{"Int negative", NewIntField("k", -5), true, "-5"},
		{"Int8 min", NewSizedIntField("k", FieldTypeInt8, -128), true, "-128"},
		{"Int16 min", NewSizedIntField("k", FieldTypeInt16, -32768), true, "-32768"},
		{"Int32 max", NewSizedIntField("k", FieldTypeInt32, 2147483647), true, "2147483647"},
		{"Int64 min", NewInt64Field("k", math.MinInt64), true, "-9223372036854775808"},
		{"Uint", NewUintField("k", 7), true, "7"},
		{"Uint8 max", NewSizedUintField("k", FieldTypeUint8, 255), true, "255"},
		{"Uint32 max", NewSizedUintField("k", FieldTypeUint32, 4294967295), true, "4294967295"},
		{"Uint64 max", NewUint64Field("k", math.MaxUint64), true, "18446744073709551615"},
		{"Float64", NewFloat64Field("k", 3.14), true, "3.14"},
		{"Float64 NaN renders null", NewFloat64Field("k", math.NaN()), true, "null"},
		{"Float64 +Inf renders null", NewFloat64Field("k", math.Inf(1)), true, "null"},
		{"Float64 -Inf renders null", NewFloat64Field("k", math.Inf(-1)), true, "null"},
		// Stored as float64 widening so both writers use 32-bit shortest formatting.
		{"Float32 exact widening", NewFloat32Field("k", 2.5), true, "2.5"},
		{"Float32 NaN renders null", NewFloat32Field("k", float32(math.NaN())), true, "null"},
		{"Float32 +Inf renders null", NewFloat32Field("k", float32(math.Inf(1))), true, "null"},
		{"Float32 -Inf renders null", NewFloat32Field("k", float32(math.Inf(-1))), true, "null"},
		{"Duration", NewDurationField("k", 1500*time.Millisecond), true, `"1.5s"`},
		{"Time renders RFC3339Nano", NewTimeField("k", ts), true, `"2024-01-15T10:30:00.123456789Z"`},
		{"Any nil", NewAnyField("k", nil), true, "null"},
		{"Any scalar", NewAnyField("k", 42), true, "42"},
		// Complex boxed values decline so the entry falls back to the map path.
		{"Any complex declines", NewAnyField("k", struct{ A int }{A: 1}), false, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			ok := writeJSONFieldFast(&buf, tt.field)
			if ok != tt.wantOK {
				t.Fatalf("writeJSONFieldFast(kind %d) ok = %v, want %v (buf %q)", tt.field.Type, ok, tt.wantOK, buf.String())
			}
			if ok && buf.String() != tt.want {
				t.Errorf("writeJSONFieldFast(kind %d) = %s, want %s", tt.field.Type, buf.String(), tt.want)
			}
		})
	}
}

// badMarshalJSON is a marshalable type whose MarshalJSON emits INVALID JSON:
// rebuildEncodableValue must detect the unmarshal failure and fall back to
// ConvertValue instead of returning corrupt bytes.
// NOTE: a MarshalJSON returning syntactically INVALID json errors at marshal
// time (encoding/json validates custom output) and lands in the <unencodable>
// branch instead; the ConvertValue fallback needs valid JSON that still fails
// to decode into any — a number outside float64's range.
type outOfRangeMarshalJSON struct{ V int }

func (b outOfRangeMarshalJSON) MarshalJSON() ([]byte, error) { return []byte("1e400"), nil }

// TestRebuildEncodableValue pins rebuildEncodableValue's degradation ladder:
// a marshalable value round-trips with its custom MarshalJSON output intact,
// containers degrade per child under the cycle guard, non-container leaves
// degrade to a reason string, and a marshaler whose output decodes-fails
// (valid JSON, undecodable value) falls back to ConvertValue.
func TestRebuildEncodableValue(t *testing.T) {
	t.Run("marshalable nested struct round-trips", func(t *testing.T) {
		got := rebuildEncodableJSONValue(struct{ A int }{A: 1})
		m, ok := got.(map[string]any)
		if !ok {
			t.Fatalf("= %T, want map[string]any", got)
		}
		// JSON round-trip: numbers decode as float64.
		if m["A"] != float64(1) {
			t.Errorf("A = %v (%T), want 1", m["A"], m["A"])
		}
	})

	t.Run("cyclic slice degrades with marker", func(t *testing.T) {
		cyclic := make([]any, 1)
		cyclic[0] = cyclic

		got, ok := rebuildEncodableJSONValue(cyclic).([]any)
		if !ok {
			t.Fatalf("= %T, want []any", got)
		}
		if len(got) != 1 || got[0] != "[CIRCULAR_REFERENCE]" {
			t.Errorf("= %v, want [[CIRCULAR_REFERENCE]]", got)
		}
	})

	t.Run("shared subtree renders at every occurrence", func(t *testing.T) {
		// A healthy DAG — one map referenced by two siblings plus an unencodable
		// leaf — must not have its second reference degraded: the rebuild's
		// visited set is path-scoped, so only the true cycle gets the marker.
		shared := map[string]any{"k": "v"}
		entry := map[string]any{
			"a":   shared,
			"b":   shared,
			"bad": outOfRangeMarshalJSON{V: 1},
		}

		got, ok := rebuildEncodableJSONValue(entry).(map[string]any)
		if !ok {
			t.Fatalf("= %T, want map[string]any", got)
		}
		for _, key := range []string{"a", "b"} {
			m, mok := got[key].(map[string]any)
			if !mok || m["k"] != "v" {
				t.Errorf("shared subtree under %q degraded: %v", key, got[key])
			}
		}
	})

	t.Run("non-container unencodable leaf degrades to reason string", func(t *testing.T) {
		got, ok := rebuildEncodableJSONValue(func() {}).(string)
		if !ok {
			t.Fatalf("= %T, want string", got)
		}
		if !strings.HasPrefix(got, "<unencodable: ") {
			t.Errorf("= %q, want prefix <unencodable: ...>", got)
		}
	})

	t.Run("undecodable MarshalJSON output falls back to ConvertValue", func(t *testing.T) {
		got := rebuildEncodableJSONValue(outOfRangeMarshalJSON{V: 7})
		m, ok := got.(map[string]any)
		if !ok {
			t.Fatalf("= %v (%T), want map[string]any from ConvertValue", got, got)
		}
		if m["V"] != 7 {
			t.Errorf("V = %v (%T), want 7", m["V"], m["V"])
		}
	})
}

// TestFormatJSONIntoCycleDegradesFieldLocally pins the M6 fix (AD-002
// quality round, see changes.log 2026-12-22 batch): ONE unmarshalable field
// value must degrade locally and never destroy the whole JSON entry —
// the message and healthy sibling fields must survive.
func TestFormatJSONIntoCycleDegradesFieldLocally(t *testing.T) {
	cyclic := map[string]any{}
	cyclic["self"] = cyclic

	entry := map[string]any{
		"timestamp": "2026-01-01T00:00:00Z",
		"level":     "INFO",
		"message":   "entry must survive",
		"fields": map[string]any{
			"bad":  cyclic,
			"good": "untouched",
		},
	}

	dst := &bytes.Buffer{}
	FormatJSONInto(dst, entry, nil)

	out := dst.String()
	if strings.Contains(out, `"error":`) {
		t.Fatalf("whole entry replaced by error object: %s", out)
	}
	if !strings.Contains(out, "entry must survive") {
		t.Fatalf("message lost in degraded entry: %s", out)
	}
	if !strings.Contains(out, "untouched") {
		t.Fatalf("healthy sibling field lost: %s", out)
	}

	// Control case: a clean entry must be untouched by the two-phase rebuild —
	// no error object, exact member rendering preserved.
	t.Run("clean entry unchanged by two-phase", func(t *testing.T) {
		entry := map[string]any{
			"timestamp": "2026-01-01T00:00:00Z",
			"level":     "INFO",
			"message":   "hello",
			"fields":    map[string]any{"k": "v", "n": float64(1)},
		}

		dst := &bytes.Buffer{}
		FormatJSONInto(dst, entry, nil)
		out := dst.String()

		if strings.Contains(out, `"error":`) {
			t.Fatalf("clean entry produced error object: %s", out)
		}
		for _, want := range []string{`"message":"hello"`, `"k":"v"`, `"n":1`} {
			if !strings.Contains(out, want) {
				t.Fatalf("clean entry missing %s: %s", want, out)
			}
		}
	})
}
