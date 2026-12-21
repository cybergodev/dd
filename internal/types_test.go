package internal

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// SHARED TEST STUBS
// ============================================================================
//
// Test-local stand-ins used across the package's test files. Keeping them in
// one block prevents test files from depending on each other's declarations.

// errorStub is a string carrying an Error method.
type errorStub string

func (e errorStub) Error() string { return string(e) }

// stringerStub is a string carrying a String method.
type stringerStub string

func (s stringerStub) String() string { return string(s) }

// panickingError's Error method always panics — a stand-in for third-party
// error types whose formatting code may be broken.
type panickingError struct{}

func (panickingError) Error() string { panic("Error method exploded") }

// panickingStringer's String method always panics.
type panickingStringer struct{}

func (panickingStringer) String() string { panic("String method exploded") }

// stringerSlice is a slice with a String() method: IsComplexValue must treat
// it as simple despite the slice kind.
type stringerSlice []int

func (s stringerSlice) String() string { return fmt.Sprint(len(s), " items") }

// TestSafeErrorString verifies SEC-003 panic containment: a panicking Error
// method surfaces as an fmt-style placeholder instead of escaping to the
// caller, while healthy errors pass through unchanged.
func TestSafeErrorString(t *testing.T) {
	if got, want := SafeErrorString(errors.New("boom")), "boom"; got != want {
		t.Errorf("SafeErrorString(healthy) = %q, want %q", got, want)
	}

	got := SafeErrorString(panickingError{})
	if !strings.Contains(got, "PANIC=Error method") {
		t.Errorf("SafeErrorString(panicking) = %q, want placeholder containing %q", got, "PANIC=Error method")
	}
}

// TestSafeStringerString is the Stringer counterpart of TestSafeErrorString.
func TestSafeStringerString(t *testing.T) {
	if got, want := SafeStringerString(stringerStub("fine")), "fine"; got != want {
		t.Errorf("SafeStringerString(healthy) = %q, want %q", got, want)
	}

	got := SafeStringerString(panickingStringer{})
	if !strings.Contains(got, "PANIC=String method") {
		t.Errorf("SafeStringerString(panicking) = %q, want placeholder containing %q", got, "PANIC=String method")
	}
}

func TestLogFormatString(t *testing.T) {
	tests := []struct {
		format   LogFormat
		expected string
	}{
		{LogFormatText, "text"},
		{LogFormatJSON, "json"},
		{LogFormat(99), "unknown"},
		{LogFormat(-1), "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			result := tt.format.String()
			if result != tt.expected {
				t.Errorf("LogFormat.String() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestLogLevelString(t *testing.T) {
	tests := []struct {
		level    LogLevel
		expected string
	}{
		{LevelDebug, "DEBUG"},
		{LevelInfo, "INFO"},
		{LevelWarn, "WARN"},
		{LevelError, "ERROR"},
		{LevelFatal, "FATAL"},
		{LogLevel(99), "UNKNOWN"},
		{LogLevel(-1), "UNKNOWN"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			result := tt.level.String()
			if result != tt.expected {
				t.Errorf("LogLevel.String() = %q, want %q", result, tt.expected)
			}
		})
	}
}

func TestLogLevelIsValid(t *testing.T) {
	tests := []struct {
		level    LogLevel
		expected bool
	}{
		{LevelDebug, true},
		{LevelInfo, true},
		{LevelWarn, true},
		{LevelError, true},
		{LevelFatal, true},
		{LogLevel(-1), false},
		{LogLevel(99), false},
	}

	for _, tt := range tests {
		name := tt.level.String()
		t.Run(name, func(t *testing.T) {
			result := tt.level.IsValid()
			if result != tt.expected {
				t.Errorf("LogLevel(%d).IsValid() = %v, want %v", tt.level, result, tt.expected)
			}
		})
	}
}

func TestJSONFieldNamesIsComplete(t *testing.T) {
	tests := []struct {
		name     string
		names    *JSONFieldNames
		expected bool
	}{
		{
			name:     "nil",
			names:    nil,
			expected: false,
		},
		{
			name:     "empty",
			names:    &JSONFieldNames{},
			expected: false,
		},
		{
			name: "partial",
			names: &JSONFieldNames{
				Timestamp: "ts",
				Level:     "lvl",
			},
			expected: false,
		},
		{
			name: "complete",
			names: &JSONFieldNames{
				Timestamp: "ts",
				Level:     "lvl",
				Caller:    "src",
				Message:   "msg",
				Fields:    "data",
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.names.IsComplete()
			if result != tt.expected {
				t.Errorf("IsComplete() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestIsComplexValueExtended(t *testing.T) {
	var errIface error = errorStub("iface")
	var stringerIface fmt.Stringer = stringerStub("iface")

	tests := []struct {
		name     string
		value    any
		expected bool
	}{
		// Simple types
		{"nil", nil, false},
		{"string", "hello", false},
		{"bool", true, false},
		{"int", 42, false},
		{"int8", int8(8), false},
		{"int16", int16(16), false},
		{"int32", int32(32), false},
		{"int64", int64(64), false},
		{"uint", uint(42), false},
		{"uint8", uint8(8), false},
		{"uint16", uint16(16), false},
		{"uint32", uint32(32), false},
		{"uint64", uint64(64), false},
		{"float32", float32(3.14), false},
		{"float64", 3.14, false},
		{"complex64", complex64(1 + 2i), false},
		{"complex128", complex(1, 2), false},
		{"time.Time", time.Now(), false},
		{"time.Duration", 5 * time.Second, false},

		// Pointer types
		{"*string", ptr("hello"), false},
		{"*int", ptr(int(42)), false},
		{"*time.Time", ptr(time.Now()), false},
		{"*time.Duration", ptr(5 * time.Second), false},

		// Interface types - error and stringer are not complex
		{"error", errorStub("test"), false},
		{"stringerStub", stringerStub("test"), false},
		{"*error (nil)", (*errorStub)(nil), false},
		{"*error (non-nil)", ptr(errorStub("test")), false}, // pointer to error implements error interface
		{"*error interface (nil)", (*error)(nil), false},
		{"*error interface (non-nil)", &errIface, false},
		{"*fmt.Stringer interface (non-nil)", &stringerIface, false},

		// Complex types
		{"slice", []int{1, 2, 3}, true},
		{"map", map[string]int{"a": 1}, true},
		{"struct", struct{ Name string }{"test"}, true},
		{"[]byte", []byte("hello"), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsComplexValue(tt.value)
			if result != tt.expected {
				t.Errorf("IsComplexValue(%T) = %v, want %v", tt.value, result, tt.expected)
			}
		})
	}
}

func ptr[T any](v T) *T {
	return &v
}

// Kinds whose underlying type is complex128: they fall past the main switch
// in ConvertValue and exercise the default branch's error/Stringer handling
// and the final fmt fallback.
type complexError complex128

func (c complexError) Error() string { return "complex error" }

type complexStringer complex128

func (c complexStringer) String() string { return "stringer!" }

// TestConvertValueDefaultBranch pins ConvertValue's fallback rendering for
// kinds outside the main switch, plus interface unwrapping.
func TestConvertValueDefaultBranch(t *testing.T) {
	var nilErr error
	var stringerIface fmt.Stringer = stringerStub("wrapped")

	tests := []struct {
		name  string
		input any
		want  any
	}{
		// json.Marshal cannot encode complex numbers, so the fmt fallback runs.
		{"plain complex uses fmt fallback", complex(1, 2), "<complex128:(1+2i)>"},
		{"Error() method wins over fmt fallback", complexError(1), "complex error"},
		{"String() method wins over fmt fallback", complexStringer(2), "stringer!"},
		// A non-nil interface stored in any unwraps to its dynamic value.
		{"interface unwraps to dynamic value", stringerIface, stringerStub("wrapped")},
		{"nil interface converts to nil", nilErr, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ConvertValue(tt.input); got != tt.want {
				t.Errorf("ConvertValue(%T) = %#v, want %#v", tt.input, got, tt.want)
			}
		})
	}
}

func TestConvertValue(t *testing.T) {
	tests := []struct {
		name  string
		input any
		check func(any) bool
	}{
		{
			name:  "nil",
			input: nil,
			check: func(v any) bool { return v == nil },
		},
		{
			name:  "string",
			input: "hello",
			check: func(v any) bool { return v == "hello" },
		},
		{
			name:  "int",
			input: 42,
			check: func(v any) bool { return v == 42 },
		},
		{
			name:  "bool",
			input: true,
			check: func(v any) bool { return v == true },
		},
		{
			name:  "time.Time",
			input: time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC),
			check: func(v any) bool {
				s, ok := v.(string)
				return ok && s == "2024-01-01T12:00:00Z"
			},
		},
		{
			name:  "time.Duration",
			input: 5 * time.Second,
			check: func(v any) bool {
				// time.Duration is a named type for int64, so it's returned as-is
				d, ok := v.(time.Duration)
				return ok && d == 5*time.Second
			},
		},
		{
			name:  "error",
			input: errorStub("test error"),
			check: func(v any) bool {
				// errorStub is a string type alias, returned as-is
				s, ok := v.(errorStub)
				return ok && s == "test error"
			},
		},
		{
			name:  "func",
			input: func() {},
			check: func(v any) bool {
				s, ok := v.(string)
				return ok && s != ""
			},
		},
		{
			name:  "chan",
			input: make(chan int),
			check: func(v any) bool {
				s, ok := v.(string)
				return ok && s != ""
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ConvertValue(tt.input)
			if !tt.check(result) {
				t.Errorf("ConvertValue(%T) check failed, got: %v (%T)", tt.input, result, result)
			}
		})
	}
}

// TestConvertValueMaxDepth pins the recursion guard on a structure deeper
// than MaxConvertDepth (the constant itself is pinned to its documented 100
// so the test's +10 overshoot stays meaningful).
func TestConvertValueMaxDepth(t *testing.T) {
	if MaxConvertDepth != 100 {
		t.Fatalf("MaxConvertDepth = %d, want 100 (the deep fixture below overshoots by 10)", MaxConvertDepth)
	}

	// Create deeply nested structure
	type Node struct {
		Children []Node
	}

	// Create a very deep nesting by embedding slices
	var createDeepNode func(depth int) Node
	createDeepNode = func(depth int) Node {
		if depth <= 0 {
			return Node{}
		}
		return Node{Children: []Node{createDeepNode(depth - 1)}}
	}

	// Create structure exceeding max depth
	deepNode := createDeepNode(MaxConvertDepth + 10)

	result := ConvertValue(deepNode)

	// Should contain MAX_DEPTH_EXCEEDED somewhere in the result
	// (the check happens at each struct conversion level)
	resultStr, ok := result.(map[string]any)
	if !ok {
		t.Errorf("Expected map result, got: %T", result)
		return
	}

	// Traverse to find MAX_DEPTH_EXCEEDED
	found := false
	var traverse func(map[string]any)
	traverse = func(m map[string]any) {
		for _, v := range m {
			if s, ok := v.(string); ok && s == "[MAX_DEPTH_EXCEEDED]" {
				found = true
				return
			}
			if child, ok := v.(map[string]any); ok {
				traverse(child)
			}
			if children, ok := v.([]any); ok {
				for _, child := range children {
					if childMap, ok := child.(map[string]any); ok {
						traverse(childMap)
					}
				}
			}
			if found {
				return
			}
		}
	}
	traverse(resultStr)

	if !found {
		t.Error("Expected to find MAX_DEPTH_EXCEEDED in deeply nested structure")
	}
}

func TestConvertValueStructWithJSONTags(t *testing.T) {
	type TestStruct struct {
		Name     string `json:"name"`
		Value    int    `json:"value"`
		NoTag    string
		EmptyTag string `json:""`
	}

	input := TestStruct{
		Name:     "test",
		Value:    42,
		NoTag:    "notag",
		EmptyTag: "empty",
	}

	result := ConvertValue(input)
	m, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("Expected map[string]any, got %T", result)
	}

	// Check JSON tag names are used
	if _, ok := m["name"]; !ok {
		t.Error("Expected 'name' key from JSON tag")
	}
	if _, ok := m["value"]; !ok {
		t.Error("Expected 'value' key from JSON tag")
	}
	// NoTag should be present (uses field name when no tag)
	if _, ok := m["NoTag"]; !ok {
		t.Error("Expected 'NoTag' key (no JSON tag)")
	}
}

// TestConvertContainers merges the slice/map/struct conversion coverage into
// one matrix over container kind x shape: empty, populated, nested, and
// json-tagged struct fields. Absorbs the former TestConvertSliceWithDepth,
// TestConvertMapWithDepth, and TestConvertStructWithDepth.
func TestConvertContainers(t *testing.T) {
	type Nested struct {
		Value int
	}
	type Outer struct {
		Name   string
		Nested Nested
	}
	type Tagged struct {
		Name  string `json:"name"`
		Value int    `json:"value"`
		NoTag string
	}

	tests := []struct {
		name   string
		input  any
		verify func(t *testing.T, got any)
	}{
		{"empty slice", []int{}, func(t *testing.T, got any) {
			arr, ok := got.([]any)
			if !ok {
				t.Fatalf("= %T, want []any", got)
			}
			if len(arr) != 0 {
				t.Errorf("len = %d, want 0", len(arr))
			}
		}},
		{"populated slice of ints", []int{1, 2, 3}, func(t *testing.T, got any) {
			arr, ok := got.([]any)
			if !ok {
				t.Fatalf("= %T, want []any", got)
			}
			if len(arr) != 3 {
				t.Fatalf("len = %d, want 3", len(arr))
			}
			if arr[0] != 1 || arr[2] != 3 {
				t.Errorf("elements = %v, want [1 .. 3]", arr)
			}
		}},
		{"populated slice of strings", []string{"a", "b"}, func(t *testing.T, got any) {
			arr, ok := got.([]any)
			if !ok {
				t.Fatalf("= %T, want []any", got)
			}
			if len(arr) != 2 || arr[0] != "a" {
				t.Errorf("= %v, want [a b]", arr)
			}
		}},
		{"nested slice", [][]int{{1}, {2, 3}}, func(t *testing.T, got any) {
			arr, ok := got.([]any)
			if !ok {
				t.Fatalf("= %T, want []any", got)
			}
			if len(arr) != 2 {
				t.Fatalf("len = %d, want 2", len(arr))
			}
			inner, ok := arr[1].([]any)
			if !ok {
				t.Fatalf("inner = %T, want []any", arr[1])
			}
			if len(inner) != 2 || inner[1] != 3 {
				t.Errorf("inner = %v, want [2 3]", inner)
			}
		}},
		{"empty map", map[string]int{}, func(t *testing.T, got any) {
			m, ok := got.(map[string]any)
			if !ok {
				t.Fatalf("= %T, want map[string]any", got)
			}
			if len(m) != 0 {
				t.Errorf("len = %d, want 0", len(m))
			}
		}},
		{"populated map", map[string]int{"a": 1, "b": 2}, func(t *testing.T, got any) {
			m, ok := got.(map[string]any)
			if !ok {
				t.Fatalf("= %T, want map[string]any", got)
			}
			if len(m) != 2 {
				t.Fatalf("len = %d, want 2", len(m))
			}
			if m["a"] != 1 || m["b"] != 2 {
				t.Errorf("values = %v, want a=1 b=2", m)
			}
		}},
		{"nested map", map[string]any{"outer": map[string]int{"x": 1}}, func(t *testing.T, got any) {
			m, ok := got.(map[string]any)
			if !ok {
				t.Fatalf("= %T, want map[string]any", got)
			}
			inner, ok := m["outer"].(map[string]any)
			if !ok {
				t.Fatalf("inner = %T, want map[string]any", m["outer"])
			}
			if inner["x"] != 1 {
				t.Errorf("inner[x] = %v, want 1", inner["x"])
			}
		}},
		{"nil typed map pointer converts to nil", (*map[string]int)(nil), func(t *testing.T, got any) {
			if got != nil {
				t.Errorf("= %v (%T), want nil", got, got)
			}
		}},
		{"populated struct with nested struct", Outer{Name: "test", Nested: Nested{Value: 42}}, func(t *testing.T, got any) {
			m, ok := got.(map[string]any)
			if !ok {
				t.Fatalf("= %T, want map[string]any", got)
			}
			if m["Name"] != "test" {
				t.Errorf("Name = %v, want test", m["Name"])
			}
			nested, ok := m["Nested"].(map[string]any)
			if !ok {
				t.Fatalf("Nested = %T, want map[string]any", m["Nested"])
			}
			if nested["Value"] != 42 {
				t.Errorf("Nested.Value = %v, want 42", nested["Value"])
			}
		}},
		{"json-tagged struct keys", Tagged{Name: "n", Value: 1, NoTag: "x"}, func(t *testing.T, got any) {
			m, ok := got.(map[string]any)
			if !ok {
				t.Fatalf("= %T, want map[string]any", got)
			}
			// Tag-derived keys plus the untagged Go field name.
			for _, key := range []string{"name", "value", "NoTag"} {
				if _, exists := m[key]; !exists {
					t.Errorf("missing key %q in %v", key, m)
				}
			}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.verify(t, ConvertValue(tt.input))
		})
	}
}

// TestIsComplexValueNilBoundaries pins IsComplexValue's nil-typed-value
// boundaries: nil pointers and nil interfaces are never complex, and a slice
// with a String method stays simple despite the slice kind.
func TestIsComplexValueNilBoundaries(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want bool
	}{
		{"typed nil pointer to Stringer", (*fmt.Stringer)(nil), false},
		{"nil Stringer interface", fmt.Stringer(nil), false},
		{"nil typed pointer to slice", (*[]int)(nil), false},
		{"slice with String method stays simple", stringerSlice{1}, false},
		{"plain slice is complex", []int{1}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsComplexValue(tc.in); got != tc.want {
				t.Errorf("IsComplexValue(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// TestConvertValueNilBoundaries pins ConvertValue's nil handling: nil typed
// pointers convert to nil, and a nil interface field (including one stored in
// a non-nil any) converts to nil instead of panicking.
func TestConvertValueNilBoundaries(t *testing.T) {
	t.Run("nil typed pointer converts to nil", func(t *testing.T) {
		var p *int
		if got := ConvertValue(p); got != nil {
			t.Errorf("ConvertValue(nil pointer) = %v, want nil", got)
		}
	})

	t.Run("nil interface field inside struct", func(t *testing.T) {
		type errHolder struct {
			Err error `json:"err"`
		}
		got, ok := ConvertValue(errHolder{}).(map[string]any)
		if !ok {
			t.Fatalf("ConvertValue(struct) = %T, want map[string]any", got)
		}
		if v, exists := got["err"]; !exists || v != nil {
			t.Errorf("struct nil-error field = %v (exists=%v), want nil", v, exists)
		}
	})

	t.Run("non-nil any holding nil interface", func(t *testing.T) {
		// A non-nil any whose dynamic value is a nil error exercises the
		// reflect.Interface nil branch.
		var nilErr error
		var i any = nilErr
		if got := ConvertValue(i); got != nil {
			t.Errorf("ConvertValue(nil-in-any) = %v, want nil", got)
		}
	})
}

// TestConvertStructWithDepthNilErrorField pins the struct converter directly:
// a nil error field round-trips as an explicit nil member.
func TestConvertStructWithDepthNilErrorField(t *testing.T) {
	type errHolder struct {
		Err error `json:"err"`
	}
	got, ok := convertStructWithDepth(reflect.ValueOf(errHolder{}), 0).(map[string]any)
	if !ok {
		t.Fatalf("convertStructWithDepth() = %T, want map[string]any", got)
	}
	if v, exists := got["err"]; !exists || v != nil {
		t.Errorf("nil error field = %v (exists=%v), want nil", v, exists)
	}
}

// TestJSONFieldName pins the json-struct-tag name resolution shared by
// ConvertValue and the root package's recursive sensitive-data filter, so the
// two call sites cannot drift apart.
func TestJSONFieldName(t *testing.T) {
	type tagged struct {
		NoTag      string
		Custom     string `json:"custom_name"`
		WithOpts   string `json:"opts_name,omitempty"`
		OptsOnly   string `json:",omitempty"`
		DropMarker string `json:"-"`
	}

	tests := []struct {
		field string
		want  string
	}{
		{"NoTag", "NoTag"},
		{"Custom", "custom_name"},
		{"WithOpts", "opts_name"},
		{"OptsOnly", "OptsOnly"},
		{"DropMarker", "DropMarker"},
	}

	typ := reflect.TypeFor[tagged]()
	for _, tt := range tests {
		field, ok := typ.FieldByName(tt.field)
		if !ok {
			t.Fatalf("field %s not found", tt.field)
		}
		if got := JSONFieldName(field); got != tt.want {
			t.Errorf("JSONFieldName(%s) = %q, want %q", tt.field, got, tt.want)
		}
	}

	// `json:","` (comma with empty name) keeps the Go field name. Built
	// manually because declaring that tag on a struct field trips SA5008.
	commaTag := reflect.StructField{Name: "EmptyName", Tag: `json:","`}
	if got := JSONFieldName(commaTag); got != "EmptyName" {
		t.Errorf("JSONFieldName(json comma tag) = %q, want %q", got, "EmptyName")
	}
}

// TestJSONFieldDropped pins the drop predicate: a json tag whose name part is
// "-" together with options must drop the field (matching encoding/json, which
// never emits a literal "-" member), while the exact "-" tag keeps the field
// under its Go name — dd's documented full-fidelity divergence.
func TestJSONFieldDropped(t *testing.T) {
	tests := []struct {
		tag  string
		want bool
	}{
		{"", false},
		{"-", false}, // documented keep-behavior
		{`-,`, true}, // encoding/json drops
		{`-,omitempty`, true},
		{`custom_name`, false},
		{`opts_name,omitempty`, false},
		{`,omitempty`, false},
	}
	for _, tt := range tests {
		f := reflect.StructField{Name: "F", Tag: reflect.StructTag(`json:"` + tt.tag + `"}`)}
		if got := JSONFieldDropped(f); got != tt.want {
			t.Errorf("JSONFieldDropped(json:%s) = %v, want %v", tt.tag, got, tt.want)
		}
	}
}

// TestConvertValueDropsOptionsDropMarker pins the ConvertValue side of the
// "-," handling: the field must not surface under a literal "-" key.
func TestConvertValueDropsOptionsDropMarker(t *testing.T) {
	// Built manually because declaring the tag on a struct field trips SA5008.
	typ := reflect.StructOf([]reflect.StructField{
		{Name: "Keep", Type: reflect.TypeFor[string](), Tag: `json:"keep"`},
		{Name: "Drop", Type: reflect.TypeFor[string](), Tag: `json:"-,"`},
	})
	v := reflect.New(typ).Elem()
	v.Field(0).SetString("visible")
	v.Field(1).SetString("hidden")

	got := ConvertValue(v.Interface()).(map[string]any)
	if _, exists := got["-"]; exists {
		t.Errorf("options drop-marker field emitted under \"-\": %v", got)
	}
	if got["keep"] != "visible" {
		t.Errorf("keep field missing: %v", got)
	}
}

// TestAnyValueNeedsFilterScan pins the filter pre-pass predicate: every Any-kind
// shape whose rendering can carry text must trip the scan, while provably
// pattern-blind scalars must not (the logger hot path consults this per field).
func TestAnyValueNeedsFilterScan(t *testing.T) {
	s := "text"
	tests := []struct {
		name  string
		value any
		want  bool
	}{
		{"nil", nil, false},
		{"plain string", "text", true},
		{"bool", true, false},
		{"int", 42, false},
		{"float", 4.2, false},
		{"time", time.Unix(0, 0), false},
		{"duration", time.Second, false},
		{"error", errors.New("x"), true},
		{"stringer", fmt.Stringer(nil), false}, // nil interface short-circuits earlier, but pin the type
		{"string pointer", &s, true},
		{"slice", []int{1}, true},
		{"map", map[string]int{}, true},
		{"struct", struct{ A int }{}, true},
	}
	for _, tt := range tests {
		if got := AnyValueNeedsFilterScan(tt.value); got != tt.want {
			t.Errorf("AnyValueNeedsFilterScan(%s) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestMapKeyToString pins the map-key rendering used when converting
// arbitrary maps to map[string]any for debug/JSON output.
func TestMapKeyToString(t *testing.T) {
	tests := []struct {
		name string
		key  reflect.Value
		want string
	}{
		{"string", reflect.ValueOf("abc"), "abc"},
		{"int", reflect.ValueOf(int(42)), "42"},
		{"int64", reflect.ValueOf(int64(42)), "42"},
		{"float64", reflect.ValueOf(3.5), "3.5"},
		{"bool_true", reflect.ValueOf(true), "true"},
		{"bool_false", reflect.ValueOf(false), "false"},
		{"other", reflect.ValueOf(struct{ X int }{X: 1}), "{1}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MapKeyToString(tt.key); got != tt.want {
				t.Errorf("MapKeyToString() = %q, want %q", got, tt.want)
			}
		})
	}
}
