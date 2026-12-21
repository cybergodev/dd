package internal

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"time"
)

// FieldType identifies which slot of a Field stores its value.
// Scalar kinds store bits in Field.num and never allocate an interface box;
// FieldTypeString stores in Field.str;
// FieldTypeAny and FieldTypeTime store the value in Field.anyV.
type FieldType uint8

const (
	// FieldTypeAny is the escape hatch for arbitrary values (dd.Any) and the kind reported for values outside the typed slots.
	FieldTypeAny FieldType = iota
	FieldTypeString
	FieldTypeBool
	FieldTypeInt
	FieldTypeInt8
	FieldTypeInt16
	FieldTypeInt32
	FieldTypeInt64
	FieldTypeUint
	FieldTypeUint8
	FieldTypeUint16
	FieldTypeUint32
	FieldTypeUint64
	FieldTypeFloat64
	FieldTypeFloat32
	FieldTypeDuration
	FieldTypeTime
)

// Field represents a structured log field with a key-value pair. The value lives in a typed union:
// scalar kinds store their bits in num, so dynamic scalars never pay a heap-allocated interface box at construction.
// Construct fields with the package-level constructors (dd.String, dd.Int,
// ...) and read values back with Field.Get.
type Field struct {
	Key  string
	Type FieldType
	str  string // FieldTypeString slot
	num  uint64 // numeric slot: int64/uint64 bits, IEEE-754 float bits, bool, duration nanoseconds
	anyV any    // FieldTypeAny/FieldTypeTime slot
}

// NewAnyField constructs an Any-kind field holding an arbitrary boxed value.
func NewAnyField(key string, value any) Field {
	return Field{Key: key, Type: FieldTypeAny, anyV: value}
}

// NewStringField constructs a String-kind field.
func NewStringField(key, value string) Field {
	return Field{Key: key, Type: FieldTypeString, str: value}
}

// NewBoolField constructs a Bool-kind field.
func NewBoolField(key string, value bool) Field {
	num := uint64(0)
	if value {
		num = 1
	}
	return Field{Key: key, Type: FieldTypeBool, num: num}
}

// NewIntField constructs an Int-kind field (platform int).
func NewIntField(key string, value int) Field {
	return Field{Key: key, Type: FieldTypeInt, num: uint64(value)}
}

// NewInt64Field constructs an Int64-kind field.
func NewInt64Field(key string, value int64) Field {
	return Field{Key: key, Type: FieldTypeInt64, num: uint64(value)}
}

// NewSizedIntField constructs an int-kind field with an explicit width kind (FieldTypeInt8/16/32),
// storing the value sign-extended as int64.
func NewSizedIntField(key string, kind FieldType, value int64) Field {
	return Field{Key: key, Type: kind, num: uint64(value)}
}

// NewUintField constructs a Uint-kind field (platform uint).
func NewUintField(key string, value uint) Field {
	return Field{Key: key, Type: FieldTypeUint, num: uint64(value)}
}

// NewUint64Field constructs a Uint64-kind field.
func NewUint64Field(key string, value uint64) Field {
	return Field{Key: key, Type: FieldTypeUint64, num: value}
}

// NewSizedUintField constructs a uint-kind field with an explicit width kind (FieldTypeUint8/16/32),
// storing the value zero-extended as uint64.
func NewSizedUintField(key string, kind FieldType, value uint64) Field {
	return Field{Key: key, Type: kind, num: value}
}

// NewFloat64Field constructs a Float64-kind field.
func NewFloat64Field(key string, value float64) Field {
	return Field{Key: key, Type: FieldTypeFloat64, num: math.Float64bits(value)}
}

// NewFloat32Field constructs a Float32-kind field;
// the value is stored as its exact float64 widening so both text ('g',
// 32) and JSON writers render it with 32-bit shortest formatting.
func NewFloat32Field(key string, value float32) Field {
	return Field{Key: key, Type: FieldTypeFloat32, num: math.Float64bits(float64(value))}
}

// NewDurationField constructs a Duration-kind field (stored as nanoseconds).
func NewDurationField(key string, value time.Duration) Field {
	return Field{Key: key, Type: FieldTypeDuration, num: uint64(value)}
}

// NewTimeField constructs a Time-kind field;
// time.Time is kept in the any slot so location and monotonic reading survive for RFC3339 rendering.
func NewTimeField(key string, value time.Time) Field {
	return Field{Key: key, Type: FieldTypeTime, anyV: value}
}

// Get returns the field's value boxed as any,
// reconstructing the original concrete type for every scalar kind (Int8 yields int8,
// Float32 yields float32, ...). The allocation happens only here —
// reading a field never requires one until the caller keeps the boxed result.
func (f Field) Get() any {
	switch f.Type {
	case FieldTypeString:
		return f.str
	case FieldTypeBool:
		return f.num != 0
	case FieldTypeInt:
		return int(int64(f.num))
	case FieldTypeInt8:
		return int8(int64(f.num))
	case FieldTypeInt16:
		return int16(int64(f.num))
	case FieldTypeInt32:
		return int32(int64(f.num))
	case FieldTypeInt64:
		return int64(f.num)
	case FieldTypeUint:
		return uint(f.num)
	case FieldTypeUint8:
		return uint8(f.num)
	case FieldTypeUint16:
		return uint16(f.num)
	case FieldTypeUint32:
		return uint32(f.num)
	case FieldTypeUint64:
		return f.num
	case FieldTypeFloat64:
		return math.Float64frombits(f.num)
	case FieldTypeFloat32:
		return float32(math.Float64frombits(f.num))
	case FieldTypeDuration:
		return time.Duration(int64(f.num))
	case FieldTypeTime:
		return f.anyV
	default:
		return f.anyV
	}
}

// StringValue returns the string slot. Meaningful only for FieldTypeString;
// zero value otherwise.
func (f Field) StringValue() string { return f.str }

// AnyValue returns the any slot — the boxed value of FieldTypeAny and
// FieldTypeTime fields. Meaningful only for those kinds; nil otherwise.
func (f Field) AnyValue() any { return f.anyV }

// IsFilterScalarKind reports whether the sensitive-data filter reduces a kind to a key-only check,
// i.e. one of the numeric/boolean kinds (matching filterValueRecursiveTracking's scalar fast path),
// plus Duration, whose reflection walk also returns it unchanged unless the key is sensitive.
// String and Time are NOT included: strings take the value-pattern path,
// time.Time the recursive path.
func IsFilterScalarKind(t FieldType) bool {
	switch t {
	case FieldTypeBool,
		FieldTypeInt, FieldTypeInt8, FieldTypeInt16, FieldTypeInt32, FieldTypeInt64,
		FieldTypeUint, FieldTypeUint8, FieldTypeUint16, FieldTypeUint32, FieldTypeUint64,
		FieldTypeFloat64, FieldTypeFloat32,
		FieldTypeDuration:
		return true
	}
	return false
}

// fieldIsSimpleJSON reports whether the field renders via the direct JSON writers:
// typed kinds always can; Any-kind fields defer to the boxed value.
func fieldIsSimpleJSON(f Field) bool {
	if f.Type == FieldTypeAny {
		return isSimpleJSONValue(f.anyV)
	}
	return true
}

// fieldIsScalarJSON reports whether the field renders as a single JSON token,
// for pretty-mode inline layout; Any-kind fields count as scalar only when nil.
func fieldIsScalarJSON(f Field) bool {
	if f.Type == FieldTypeAny {
		return f.anyV == nil
	}
	return true
}

// EstimatedFieldSize is the per-field byte estimate used to pre-size formatted output buffers.
const (
	EstimatedFieldSize = 40
)

// Numeric field writers: strconv.Append* into a stack-allocated scratch buffer,
// avoiding the intermediate string allocation of strconv.FormatInt / FormatUint / FormatFloat,
// which profiling showed as ~20% of allocation objects on the structured-logging path,
// one string per numeric field.
// The scratch sizes are worst-case for the type: int64 fits 19 digits plus a sign;
// float64's shortest 'g' representation fits well within 32 bytes.

// appendInt writes v in base 10 to buf without allocating.
func appendInt(buf *bytes.Buffer, v int64) {
	var scratch [20]byte
	buf.Write(strconv.AppendInt(scratch[:0], v, 10))
}

// appendUint writes v in base 10 to buf without allocating.
func appendUint(buf *bytes.Buffer, v uint64) {
	var scratch [20]byte
	buf.Write(strconv.AppendUint(scratch[:0], v, 10))
}

// appendFloat64 writes v's shortest 'g' representation to buf without allocating,
// matching strconv.FormatFloat(v, 'g', -1, 64).
func appendFloat64(buf *bytes.Buffer, v float64) {
	var scratch [32]byte
	buf.Write(strconv.AppendFloat(scratch[:0], v, 'g', -1, 64))
}

// appendFloat32 writes v's shortest 'g' representation to buf without allocating,
// matching strconv.FormatFloat(v, 'g', -1, 32).
func appendFloat32(buf *bytes.Buffer, v float32) {
	var scratch [32]byte
	buf.Write(strconv.AppendFloat(scratch[:0], float64(v), 'g', -1, 32))
}

// formatFieldBytes formats a single field's typed-union value to the buffer.
// Typed kinds write directly from their slots;
// String/Time/Any-kind values defer to formatFieldValueBytes.
func formatFieldBytes(buf *bytes.Buffer, f Field) {
	switch f.Type {
	case FieldTypeString:
		formatStringValueBytes(buf, f.str)
	case FieldTypeInt:
		appendInt(buf, int64(f.num))
	case FieldTypeInt8:
		appendInt(buf, int64(int8(f.num)))
	case FieldTypeInt16:
		appendInt(buf, int64(int16(f.num)))
	case FieldTypeInt32:
		appendInt(buf, int64(int32(f.num)))
	case FieldTypeInt64:
		appendInt(buf, int64(f.num))
	case FieldTypeUint:
		appendUint(buf, f.num)
	case FieldTypeUint8:
		appendUint(buf, uint64(uint8(f.num)))
	case FieldTypeUint16:
		appendUint(buf, uint64(uint16(f.num)))
	case FieldTypeUint32:
		appendUint(buf, uint64(uint32(f.num)))
	case FieldTypeUint64:
		appendUint(buf, f.num)
	case FieldTypeFloat64:
		appendFloat64(buf, math.Float64frombits(f.num))
	case FieldTypeFloat32:
		appendFloat32(buf, float32(math.Float64frombits(f.num)))
	case FieldTypeBool:
		if f.num != 0 {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case FieldTypeDuration:
		buf.WriteString(time.Duration(int64(f.num)).String())
	default: // FieldTypeAny, FieldTypeTime
		formatFieldValueBytes(buf, f.anyV)
	}
}

// appendUnicodeEscape writes the \uXXXX escape for the codepoint carried by a
// complete 3-byte UTF-8 sequence (standard 3-byte decoding).
func appendUnicodeEscape(buf *bytes.Buffer, b1, b2, b3 byte) {
	cp := uint32(b1&0x0F)<<12 | uint32(b2&0x3F)<<6 | uint32(b3&0x3F)
	buf.WriteString(`\u`)
	buf.WriteByte(HexChars[cp>>12&0xF])
	buf.WriteByte(HexChars[cp>>8&0xF])
	buf.WriteByte(HexChars[cp>>4&0xF])
	buf.WriteByte(HexChars[cp&0xF])
}

// formatStringValueBytes writes a string value with the text formatter's quoting rules.
func formatStringValueBytes(buf *bytes.Buffer, val string) {
	if NeedsQuoting(val) {
		buf.WriteByte('"')
		for j := 0; j < len(val); j++ {
			c := val[j]
			switch {
			case c == '"' || c == '\\':
				buf.WriteByte('\\')
				buf.WriteByte(c)
			case c == '\n':
				// SECURITY: line breaks are escaped,
				// so a quoted field value can never forge additional log lines (log injection);
				// the quotes alone do not protect consumers that split output on newlines.
				// \r gets the same treatment.
				buf.WriteString("\\n")
			case c == '\r':
				buf.WriteString("\\r")
			case (c == 0xE2 || c == 0xEF) && j+2 < len(val) &&
				val[j+1]&0xC0 == 0x80 && val[j+2]&0xC0 == 0x80 &&
				((c == 0xE2 && isUnicodeControlSequence(val[j+1], val[j+2])) ||
					(c == 0xEF && val[j+1] == 0xBB && val[j+2] == 0xBF)):
				// SECURITY: message-classified Unicode controls and BOM become
				// visible \uXXXX escapes — same classification as SanitizeControlChars'
				// message handling, preserving the codepoint for debugging while making
				// it inert for line-splitting consumers (U+2028/U+2029) and display.
				appendUnicodeEscape(buf, c, val[j+1], val[j+2])
				j += 2
			case (c < 0x20 && c != '\t') || c == 0x7f:
				// SECURITY: remaining control bytes (incl. DEL) become visible \xNN escapes —
				// inert for terminals and parsers, unlike raw bytes.
				// \t stays raw (allowed, matches SanitizeControlChars' policy for messages).
				buf.WriteString("\\x")
				buf.WriteByte(HexChars[c>>4])
				buf.WriteByte(HexChars[c&0x0f])
			default:
				buf.WriteByte(c)
			}
		}
		buf.WriteByte('"')
	} else {
		buf.WriteString(val)
	}
}

// formatFieldValueBytes formats a single boxed any value to the buffer.
// Retained for Any-kind field values (arbitrary user types);
// typed field kinds take the slot-direct formatFieldBytes path instead.
// Uses bytes.Buffer instead of strings.Builder for proper security clearing.
func formatFieldValueBytes(buf *bytes.Buffer, v any) {
	switch val := v.(type) {
	case string:
		formatStringValueBytes(buf, val)
	case int:
		appendInt(buf, int64(val))
	case int64:
		appendInt(buf, val)
	case int32:
		appendInt(buf, int64(val))
	case int16:
		appendInt(buf, int64(val))
	case int8:
		appendInt(buf, int64(val))
	case uint:
		appendUint(buf, uint64(val))
	case uint64:
		appendUint(buf, val)
	case uint32:
		appendUint(buf, uint64(val))
	case uint16:
		appendUint(buf, uint64(val))
	case uint8:
		appendUint(buf, uint64(val))
	case float64:
		appendFloat64(buf, val)
	case float32:
		appendFloat32(buf, val)
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case time.Duration:
		buf.WriteString(val.String())
	case time.Time:
		// RFC3339Nano matches the JSON path (and time.Time's MarshalJSON):
		// plain RFC3339 silently drops sub-second precision in text output.
		buf.WriteString(val.Format(time.RFC3339Nano))
	case nil:
		buf.WriteString("<nil>")
	default:
		if IsComplexValue(v) {
			// SEC-003: v is a raw user value; its MarshalJSON may panic.
			if jsonData, err := SafeJSONMarshal(v); err == nil {
				buf.Write(jsonData)
			} else {
				buf.WriteString(SanitizeControlChars(fmt.Sprint(v)))
			}
		} else {
			// SECURITY: this branch renders user-controlled values (fmt.Stringer,
			// error, and other non-complex types) via fmt. A newline or
			// ANSI/Unicode control in the rendered text would forge log lines in
			// text mode (JSON mode never reaches here — such values take the
			// encoding/json path). The message sanitization policy applies.
			buf.WriteString(SanitizeControlChars(fmt.Sprint(v)))
		}
	}
}

// needsQuotingTable classifies each byte for NeedsQuoting's fast-path scan:
// one table load replaces the four-comparison branch chain per byte.
// 0xE2/0xEF are marked as CANDIDATES only — a lone lead byte is ordinary
// multibyte text (CJK punctuation, fullwidth forms); the sequence checks in
// NeedsQuoting decide whether an actual message-classified control follows.
var needsQuotingTable = func() (t [256]bool) {
	for i := 0; i <= 0x20; i++ {
		t[i] = true
	}
	t['"'] = true
	t['\\'] = true
	t[0x7f] = true // DEL: escape logic lives in the quoted branch
	t[0xE2] = true // UTF-8 lead of U+2000-U+20FF (Unicode control candidates)
	t[0xEF] = true // UTF-8 lead of U+FEFF (BOM candidate)
	return t
}()

// NeedsQuoting checks if a string needs to be quoted in log output.
// Strings containing spaces, special characters, control characters,
// or message-classified Unicode control sequences (U+2028/U+2029 line
// separators, bidi marks, BOM) need quoting.
func NeedsQuoting(s string) bool {
	if len(s) == 0 {
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !needsQuotingTable[c] {
			continue
		}
		switch c {
		case 0xE2:
			// SECURITY: message-classified Unicode controls (the set
			// SanitizeControlChars removes from messages) force quoting so the
			// quoted branch renders them as visible \uXXXX escapes — a raw write
			// would let U+2028/U+2029 forge lines in consumers that split on
			// Unicode separators, and bidi marks spoof rendering.
			if i+2 < len(s) && isUnicodeControlSequence(s[i+1], s[i+2]) {
				return true
			}
		case 0xEF:
			if i+2 < len(s) && s[i+1] == 0xBB && s[i+2] == 0xBF {
				return true // BOM (U+FEFF)
			}
		default:
			return true
		}
	}
	return false
}
