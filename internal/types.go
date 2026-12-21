// Package internal provides the unexported implementation details of the dd logger:
// field storage, JSON/text formatting, sensitive-data patterns and filtering helpers,
// caller capture, file rotation, rate limiting, and buffer sanitization.
//
// This package is internal to github.com/cybergodev/dd;
// its API is not part of the public interface and may change at any time.
package internal

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// MapKeyToString converts a reflect.Value map key to its string representation.
// Shared by ConvertValue (internal) and FilterValueRecursive (security) to avoid duplication.
func MapKeyToString(key reflect.Value) string {
	switch k := key.Interface().(type) {
	case string:
		return k
	case int:
		return strconv.FormatInt(int64(k), 10)
	case int64:
		return strconv.FormatInt(k, 10)
	case float64:
		return strconv.FormatFloat(k, 'g', -1, 64)
	case bool:
		if k {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%v", k)
	}
}

// DefaultJSONIndent is the default indentation string for JSON output.
const DefaultJSONIndent = "  "

// JSONFieldName returns the output name for a struct field:
// the name portion of its `json` tag when present (options after the comma are ignored),
// the Go field name otherwise (a "-" drop marker also keeps it).
// Shared by ConvertValue and the root package's recursive sensitive-data filter,
// so both honor identical tag semantics.
func JSONFieldName(field reflect.StructField) string {
	name := field.Name
	if tag := field.Tag.Get("json"); tag != "" && tag != "-" {
		if tagName, _, found := strings.Cut(tag, ","); found {
			if tagName != "" {
				name = tagName
			}
		} else {
			name = tag
		}
	}
	return name
}

// JSONFieldDropped reports whether a struct field must be excluded from walked output:
// a `json` tag whose name part is "-" together with options ("-," or "-,opts")
// means encoding/json drops the field, so emitting it under a literal "-" key
// would diverge from the encoder the output claims to match.
// The exact "-" tag (no options) is NOT covered — dd deliberately keeps such
// fields under their Go name for full-fidelity log capture (see JSONFieldName).
func JSONFieldDropped(field reflect.StructField) bool {
	tag := field.Tag.Get("json")
	if tag == "" || tag == "-" {
		return false
	}
	if name, _, found := strings.Cut(tag, ","); found && name == "-" {
		return true
	}
	return false
}

// AnyValueNeedsFilterScan reports whether an Any-kind field value can carry
// text that the value patterns must sweep, so the logger's filtering pre-pass
// must not skip the field. This is a FILTER-visibility predicate, deliberately
// broader than IsComplexValue (which answers a rendering question):
// plain strings, error/Stringer renderings, and pointer dereferences all
// surface text in the output, and each was a shape the pre-pass skipped.
// Only values whose rendering is provably pattern-blind (nil, plain numerics,
// bools, time.Time/time.Duration) return false, keeping the common case free
// of any extra work.
func AnyValueNeedsFilterScan(v any) bool {
	if v == nil {
		return false
	}
	switch v.(type) {
	case string:
		// A plain string inside an Any field renders verbatim, same as a
		// FieldTypeString value — it must reach the pattern sweep too.
		return true
	case bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64, complex64, complex128,
		time.Time, time.Duration:
		return false
	default:
		return true
	}
}

// MaxConvertDepth is the maximum recursion depth for ConvertValue.
// This prevents stack overflow when converting deeply nested structures.
const MaxConvertDepth = 100

// LogFormat defines the output format for log messages.
type LogFormat int8

const (
	// LogFormatText is the plain-text LogFormat.
	LogFormatText LogFormat = iota
	// LogFormatJSON is the JSON LogFormat.
	LogFormatJSON
)

// String implements fmt.Stringer, returning "text", "json", or "unknown" for invalid values.
func (f LogFormat) String() string {
	switch f {
	case LogFormatText:
		return "text"
	case LogFormatJSON:
		return "json"
	default:
		return "unknown"
	}
}

// LogLevel is the severity level of a log message.
type LogLevel int8

const (
	// LevelDebug is the debug severity level (most verbose).
	LevelDebug LogLevel = iota
	// LevelInfo is the informational severity level.
	LevelInfo
	// LevelWarn is the warning severity level.
	LevelWarn
	// LevelError is the error severity level.
	LevelError
	// LevelFatal is the fatal severity level (most severe).
	LevelFatal
)

// Pre-cached level strings to avoid allocations in hot path
var levelStrings = [5]string{
	"DEBUG",
	"INFO",
	"WARN",
	"ERROR",
	"FATAL",
}

// String implements fmt.Stringer, returning the uppercase level name or "UNKNOWN" when invalid.
func (l LogLevel) String() string {
	if l >= 0 && int(l) < len(levelStrings) {
		return levelStrings[l]
	}
	return "UNKNOWN"
}

// IsValid reports whether l is one of the defined levels (LevelDebug through LevelFatal).
func (l LogLevel) IsValid() bool {
	return l >= LevelDebug && l <= LevelFatal
}

// JSONFieldNames holds the output field names for JSON-formatted log entries.
type JSONFieldNames struct {
	Timestamp string
	Level     string
	Caller    string
	Message   string
	Fields    string
}

// IsComplete reports whether all five field names are non-empty; a nil receiver reports false.
func (j *JSONFieldNames) IsComplete() bool {
	return j != nil &&
		j.Timestamp != "" &&
		j.Level != "" &&
		j.Caller != "" &&
		j.Message != "" &&
		j.Fields != ""
}

// JSONOptions configures JSON output formatting.
type JSONOptions struct {
	// PrettyPrint indents each JSON entry over multiple lines for human reading
	// (development consoles). Multi-line entries are NOT valid JSON Lines:
	// do not enable it for file targets consumed line-by-line (aggregators,
	// parsers) — keep the default compact form there.
	PrettyPrint bool
	// Indent is the PrettyPrint indentation string.
	Indent string
	// FieldNames overrides the JSON member names of a log entry.
	FieldNames *JSONFieldNames
}

// IsComplexValue checks if a field value is a complex type that should be JSON-formatted.
// This is used to determine if a value needs JSON marshaling in structured logging.
// Uses type switch fast paths to avoid reflection for common types.
func IsComplexValue(v any) bool {
	if v == nil {
		return false
	}

	// Fast path: type switch for common simple types (avoids reflection)
	switch v := v.(type) {
	// Primitive types - not complex
	case string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64,
		complex64, complex128:
		return false

	// Time types have good String() methods
	case time.Time, time.Duration:
		return false

	// Pointer types - must be before interface types to avoid being shadowed.
	// These specific pointer types implement fmt.Stringer, so they must come first.
	case *time.Time:
		return false

	case *time.Duration:
		return false

	// Pointer to Stringer - use String() method
	case *interface{ String() string }:
		return false

	// Types with String() method - use their formatting.
	// Note: fmt.Stringer is equivalent to interface{ String() string }.
	// This must come AFTER specific pointer types that implement Stringer.
	case fmt.Stringer:
		return false

	// Error interface - use Error() method
	case error:
		return false

	// Pointer types - dereference and check
	case *string, *bool,
		*int, *int8, *int16, *int32, *int64,
		*uint, *uint8, *uint16, *uint32, *uint64,
		*float32, *float64:
		return false

	// nil pointer check for interface types
	case *error:
		if v == nil {
			return false
		}
		return IsComplexValue(*v)

	case *fmt.Stringer:
		if v == nil {
			return false
		}
		return IsComplexValue(*v)

	// byte slice is common and can be represented as hex/base64
	case []byte:
		return true

		// For all other types, fall through to reflection
	}

	// Slow path: use reflection for unknown types
	val := reflect.ValueOf(v)
	kind := val.Kind()

	// Handle pointers
	if kind == reflect.Pointer {
		if val.IsNil() {
			return false
		}
		val = val.Elem()
		kind = val.Kind()
	}

	// Check for complex types that benefit from JSON formatting
	switch kind {
	case reflect.Slice, reflect.Array, reflect.Map, reflect.Struct:
		// Special case: types with String() method
		if _, ok := v.(interface{ String() string }); ok {
			return false
		}
		return true
	default:
		return false
	}
}

// ConvertValue converts any value to a JSON-serializable format,
// for debug visualization and complex value formatting.
// Recursion is capped at MaxConvertDepth to prevent stack overflow.
func ConvertValue(v any) any {
	return convertValueWithDepth(v, 0)
}

// convertValueWithDepth is the internal implementation with depth tracking.
func convertValueWithDepth(v any, depth int) any {
	// Check recursion depth to prevent stack overflow
	if depth > MaxConvertDepth {
		return "[MAX_DEPTH_EXCEEDED]"
	}

	if v == nil {
		return nil
	}

	val := reflect.ValueOf(v)

	if !val.IsValid() {
		return nil
	}

	// Handle pointers
	if val.Kind() == reflect.Pointer {
		if val.IsNil() {
			return nil
		}
		val = val.Elem()
	}

	// Handle interfaces
	if val.Kind() == reflect.Interface {
		if val.IsNil() {
			return nil
		}
		return convertValueWithDepth(val.Elem().Interface(), depth+1)
	}

	switch val.Kind() {
	case reflect.String, reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64:
		return val.Interface()

	case reflect.Func:
		return fmt.Sprintf("<func:%s>", val.Type().String())

	case reflect.Chan:
		return fmt.Sprintf("<chan:%s>", val.Type().String())

	case reflect.Slice, reflect.Array:
		return convertSliceWithDepth(val, depth)

	case reflect.Map:
		return convertMapWithDepth(val, depth)

	case reflect.Struct:
		return convertStructWithDepth(val, depth)

	default:
		// Handle special common types
		if converted, ok := convertSpecialValue(val); ok {
			return converted
		}

		// Try JSON marshaling as fallback
		if val.CanInterface() {
			// SEC-003: named complex/unsafe-pointer types can carry a user MarshalJSON,
			// so the marshal must be panic-safe.
			if data, err := SafeJSONMarshal(val.Interface()); err == nil {
				var result any
				if json.Unmarshal(data, &result) == nil {
					return result
				}
			}
		}

		return fmt.Sprintf("<%s:%v>", val.Type().String(), val)
	}
}

// convertSpecialValue renders the well-known types (error, time.Time,
// time.Duration, fmt.Stringer) with their canonical representations.
// Single copy shared by convertValueWithDepth's default branch and convertStructWithDepth,
// so the two cannot drift apart.
func convertSpecialValue(val reflect.Value) (any, bool) {
	if !val.CanInterface() {
		return nil, false
	}
	switch v := val.Interface().(type) {
	case error:
		if v == nil {
			return nil, true
		}
		// SEC-003: user Error method —
		// ConvertValue also feeds the debug Text/JSON helpers, which run outside any recover.
		return SafeErrorString(v), true
	case time.Time:
		// RFC3339Nano matches encoding/json's time rendering so a value converted
		// here and one encoded directly render identically.
		return v.Format(time.RFC3339Nano), true
	case time.Duration:
		return v.String(), true
	case fmt.Stringer:
		// SEC-003: user String method, same rationale as error above.
		return SafeStringerString(v), true
	}
	return nil, false
}

func convertSliceWithDepth(val reflect.Value, depth int) any {
	// Check depth before processing
	if depth > MaxConvertDepth {
		return "[MAX_DEPTH_EXCEEDED]"
	}

	length := val.Len()
	if length == 0 {
		return []any{}
	}

	result := make([]any, length)
	for i := 0; i < length; i++ {
		result[i] = convertValueWithDepth(val.Index(i).Interface(), depth+1)
	}
	return result
}

func convertMapWithDepth(val reflect.Value, depth int) any {
	// Check depth before processing
	if depth > MaxConvertDepth {
		return "[MAX_DEPTH_EXCEEDED]"
	}

	if val.IsNil() {
		return nil
	}

	keys := val.MapKeys()
	result := make(map[string]any, len(keys))

	for _, key := range keys {
		keyStr := MapKeyToString(key)
		result[keyStr] = convertValueWithDepth(val.MapIndex(key).Interface(), depth+1)
	}

	return result
}

func convertStructWithDepth(val reflect.Value, depth int) any {
	// Check depth before processing
	if depth > MaxConvertDepth {
		return "[MAX_DEPTH_EXCEEDED]"
	}

	typ := val.Type()

	// Handle special types
	if converted, ok := convertSpecialValue(val); ok {
		return converted
	}

	result := make(map[string]any)

	for i := 0; i < val.NumField(); i++ {
		field := val.Field(i)
		fieldType := typ.Field(i)

		if !field.CanInterface() || JSONFieldDropped(fieldType) {
			continue
		}

		fieldName := JSONFieldName(fieldType)

		if fieldName != "" {
			result[fieldName] = convertValueWithDepth(field.Interface(), depth+1)
		}
	}

	return result
}
