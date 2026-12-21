package internal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

// appendJSONFloat64 and appendJSONFloat32 format floats exactly as encoding/json does:
// shortest 'f' form for magnitudes in [1e-6, 1e21), shortest 'e' form otherwise,
// with two-digit negative exponents squeezed ("e-09" -> "e-9").
// The previous 'g' formatting produced different text (1e+06 vs 1000000) for the same value,
// depending on whether sibling fields sent the entry down the fast or the standard path.
func appendJSONFloat64(buf *bytes.Buffer, v float64) {
	var scratch [32]byte
	b := strconv.AppendFloat(scratch[:0], v, jsonFloatFormat(math.Abs(v)), -1, 64)
	b = cleanJSONExponent(b)
	buf.Write(b)
}

func appendJSONFloat32(buf *bytes.Buffer, v float32) {
	var scratch [32]byte
	b := strconv.AppendFloat(scratch[:0], float64(v), jsonFloatFormat(math.Abs(float64(v))), -1, 32)
	b = cleanJSONExponent(b)
	buf.Write(b)
}

// jsonFloatFormat picks strconv's shortest-representation verb,
// matching encoding/json's floatEncoder thresholds.
func jsonFloatFormat(abs float64) byte {
	if abs != 0 && (abs < 1e-6 || abs >= 1e21) {
		return 'e'
	}
	return 'f'
}

// cleanJSONExponent rewrites a trailing e-0X exponent as e-X,
// matching encoding/json ("1e-07" -> "1e-7").
// It only inspects the last four bytes, so digits inside the mantissa can never match.
func cleanJSONExponent(b []byte) []byte {
	n := len(b)
	if n >= 4 && b[n-4] == 'e' && b[n-3] == '-' && b[n-2] == '0' {
		b[n-2] = b[n-1]
		b = b[:n-1]
	}
	return b
}

// jsonEncoderPool pools json.Encoder objects for JSON encoding.
// Each encoder is paired with a buffer and reused across calls.
var jsonEncoderPool = sync.Pool{
	New: func() any {
		buf := &bytes.Buffer{}
		buf.Grow(1024) // optimized for typical JSON entries
		enc := json.NewEncoder(buf)
		// SECURITY: Enable HTML escaping to prevent XSS attacks when logs are rendered in HTML contexts,
		// matching writeJSONString, which also escapes <, >, & characters.
		enc.SetEscapeHTML(true)
		return &pooledEncoder{buf: buf, enc: enc}
	},
}

// pooledEncoder holds a buffer and encoder pair for reuse.
type pooledEncoder struct {
	buf *bytes.Buffer
	enc *json.Encoder
}

// DefaultJSONFieldNames returns the standard JSON member names for a log entry:
// timestamp, level, caller, message, fields.
func DefaultJSONFieldNames() *JSONFieldNames {
	return &JSONFieldNames{
		Timestamp: "timestamp",
		Level:     "level",
		Caller:    "caller",
		Message:   "message",
		Fields:    "fields",
	}
}

// MergeWithDefaults replaces every empty member of f with its DefaultJSONFieldNames value;
// nil returns the defaults.
// CONCURRENCY: the result is ALWAYS a fresh copy, even when f is complete —
// the formatter caches the result for the logger's lifetime, so returning f
// itself would alias caller-owned memory and turn a post-New mutation of the
// caller's JSONFieldNames into a hot-path data race.
func MergeWithDefaults(f *JSONFieldNames) *JSONFieldNames {
	result := &JSONFieldNames{}
	if f != nil {
		*result = *f
	}

	defaults := DefaultJSONFieldNames()
	if result.Timestamp == "" {
		result.Timestamp = defaults.Timestamp
	}
	if result.Level == "" {
		result.Level = defaults.Level
	}
	if result.Caller == "" {
		result.Caller = defaults.Caller
	}
	if result.Message == "" {
		result.Message = defaults.Message
	}
	if result.Fields == "" {
		result.Fields = defaults.Fields
	}

	return result
}

// FormatJSON formats a map as JSON using a fast path for simple types,
// falling back to encoding/json for complex types.
func FormatJSON(entry map[string]any, opts *JSONOptions) string {
	var buf bytes.Buffer
	FormatJSONInto(&buf, entry, opts)
	return buf.String()
}

// FormatJSONInto writes the JSON encoding of entry into dst,
// taking the same fast/standard paths as FormatJSON but writing bytes straight into dst,
// so hot callers (the log formatter) avoid materializing an intermediate string per entry.
// On the standard-path encode error dst is reset and an error object is written instead.
func FormatJSONInto(dst *bytes.Buffer, entry map[string]any, opts *JSONOptions) {
	if opts == nil {
		opts = &JSONOptions{PrettyPrint: false, Indent: "  "}
	}

	// Use standard encoder for pretty print
	if opts.PrettyPrint {
		formatJSONStandardInto(dst, entry, opts)
		return
	}

	// Try fast path for simple entries
	if formatJSONFastInto(dst, entry) {
		return
	}

	// Fall back to standard encoder for complex entries
	formatJSONStandardInto(dst, entry, opts)
}

// formatJSONFastInto attempts to build compact JSON without reflection,
// writing directly into dst (which must be empty on entry).
// Returns true on success; on a complex type it resets dst and returns false,
// so the caller can retry via the standard encoder.
// SECURITY: Uses no pooled buffers, so there is nothing to clear on exit —
// dst's lifecycle (including zeroing) belongs to the caller.
func formatJSONFastInto(dst *bytes.Buffer, entry map[string]any) bool {
	// SECURITY: Handle nil map gracefully
	if entry == nil {
		dst.WriteString("{}")
		return true
	}

	dst.WriteByte('{')
	first := true

	for k, v := range entry {
		if !first {
			dst.WriteByte(',')
		}
		first = false

		// Write key
		writeJSONString(dst, k)
		dst.WriteByte(':')

		// Write value - fast path for common types
		if !writeJSONValueFast(dst, v) {
			dst.Reset()  // partial line: discard before the caller's fallback
			return false // Need fallback for complex type
		}
	}

	dst.WriteByte('}')
	return true
}

// writeJSONValueFast writes a JSON value without reflection for common types.
// Returns true if successful, false if the type needs standard encoding.
// SECURITY: Includes depth limit to prevent stack overflow from deeply nested structures.
func writeJSONValueFast(buf *bytes.Buffer, v any) bool {
	return writeJSONValueFastWithDepth(buf, v, 0)
}

// writeJSONFieldFast writes a Field's typed-union value without reflection.
// Typed kinds read their slots directly and never allocate;
// Any-kind fields defer to writeJSONValueFast,
// returning false when the boxed value needs the standard encoder.
func writeJSONFieldFast(buf *bytes.Buffer, f Field) bool {
	switch f.Type {
	case FieldTypeString:
		writeJSONString(buf, f.str)
		return true
	case FieldTypeInt:
		appendInt(buf, int64(f.num))
		return true
	case FieldTypeInt8:
		appendInt(buf, int64(int8(f.num)))
		return true
	case FieldTypeInt16:
		appendInt(buf, int64(int16(f.num)))
		return true
	case FieldTypeInt32:
		appendInt(buf, int64(int32(f.num)))
		return true
	case FieldTypeInt64:
		appendInt(buf, int64(f.num))
		return true
	case FieldTypeUint:
		appendUint(buf, f.num)
		return true
	case FieldTypeUint8:
		appendUint(buf, uint64(uint8(f.num)))
		return true
	case FieldTypeUint16:
		appendUint(buf, uint64(uint16(f.num)))
		return true
	case FieldTypeUint32:
		appendUint(buf, uint64(uint32(f.num)))
		return true
	case FieldTypeUint64:
		appendUint(buf, f.num)
		return true
	case FieldTypeFloat64:
		v := math.Float64frombits(f.num)
		if math.IsNaN(v) || math.IsInf(v, 0) {
			buf.WriteString("null")
			return true
		}
		appendJSONFloat64(buf, v)
		return true
	case FieldTypeFloat32:
		v := float32(math.Float64frombits(f.num))
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			buf.WriteString("null")
			return true
		}
		appendJSONFloat32(buf, v)
		return true
	case FieldTypeBool:
		if f.num != 0 {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return true
	case FieldTypeDuration:
		writeJSONString(buf, time.Duration(int64(f.num)).String())
		return true
	case FieldTypeTime:
		t, _ := f.anyV.(time.Time)
		writeJSONString(buf, t.Format(time.RFC3339Nano))
		return true
	default: // FieldTypeAny
		return writeJSONValueFast(buf, f.anyV)
	}
}

// maxJSONDepth limits the maximum nesting depth for JSON structures.
// SECURITY: Prevents stack overflow from deeply nested or malicious structures.
const maxJSONDepth = 100

// writeJSONValueFastWithDepth writes a JSON value with depth tracking.
// SECURITY: Returns false if depth exceeds maxJSONDepth to prevent stack overflow.
func writeJSONValueFastWithDepth(buf *bytes.Buffer, v any, depth int) bool {
	// SECURITY: Check depth limit to prevent stack overflow
	if depth > maxJSONDepth {
		return false // Fall back to the standard encoder; its error path degrades per field (see formatJSONStandardInto)
	}

	switch val := v.(type) {
	case string:
		writeJSONString(buf, val)
		return true
	case int:
		appendInt(buf, int64(val))
		return true
	case int64:
		appendInt(buf, val)
		return true
	case int32:
		appendInt(buf, int64(val))
		return true
	case int16:
		appendInt(buf, int64(val))
		return true
	case int8:
		appendInt(buf, int64(val))
		return true
	case uint:
		appendUint(buf, uint64(val))
		return true
	case uint64:
		appendUint(buf, val)
		return true
	case uint32:
		appendUint(buf, uint64(val))
		return true
	case uint16:
		appendUint(buf, uint64(val))
		return true
	case uint8:
		appendUint(buf, uint64(val))
		return true
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			// NaN/±Inf have no JSON number form, and strconv renders them as bare NaN/+Inf tokens,
			// corrupting the line for every strict parser.
			// null matches encoding/json's only lossless option.
			buf.WriteString("null")
			return true
		}
		appendJSONFloat64(buf, val)
		return true
	case float32:
		if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
			buf.WriteString("null")
			return true
		}
		appendJSONFloat32(buf, val)
		return true
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return true
	case nil:
		buf.WriteString("null")
		return true
	case time.Time:
		// RFC3339Nano matches time.Time's MarshalJSON:
		// plain RFC3339 silently drops sub-second precision whenever the fast path renders the value,
		// which the slow path encodes with fractional seconds.
		writeJSONString(buf, val.Format(time.RFC3339Nano))
		return true
	case time.Duration:
		writeJSONString(buf, val.String())
		return true
	case map[string]any:
		// Nested map - recurse with depth tracking
		buf.WriteByte('{')
		first := true
		for k2, v2 := range val {
			if !first {
				buf.WriteByte(',')
			}
			first = false
			writeJSONString(buf, k2)
			buf.WriteByte(':')
			if !writeJSONValueFastWithDepth(buf, v2, depth+1) {
				return false
			}
		}
		buf.WriteByte('}')
		return true
	case []string:
		// Fast path for string slices
		buf.WriteByte('[')
		for i, s := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, s)
		}
		buf.WriteByte(']')
		return true
	case []int:
		// Fast path for int slices
		buf.WriteByte('[')
		for i, n := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			appendInt(buf, int64(n))
		}
		buf.WriteByte(']')
		return true
	case []int64:
		// Fast path for int64 slices
		buf.WriteByte('[')
		for i, n := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			appendInt(buf, n)
		}
		buf.WriteByte(']')
		return true
	case []float64:
		// Fast path for float64 slices
		buf.WriteByte('[')
		for i, f := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if math.IsNaN(f) || math.IsInf(f, 0) {
				buf.WriteString("null")
				continue
			}
			appendJSONFloat64(buf, f)
		}
		buf.WriteByte(']')
		return true
	case []bool:
		// Fast path for bool slices
		buf.WriteByte('[')
		for i, b := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if b {
				buf.WriteString("true")
			} else {
				buf.WriteString("false")
			}
		}
		buf.WriteByte(']')
		return true
	case []any:
		// Fast path for generic slices
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if !writeJSONValueFastWithDepth(buf, elem, depth+1) {
				return false
			}
		}
		buf.WriteByte(']')
		return true
	default:
		// Complex type - need standard encoder
		return false
	}
}

// needsJSONEscape is the combined lookup table for writeJSONString's bulk scan.
// Characters requiring escape: 0x00-0x1F (control chars), '"', '\\', '<', '>', '&'.
// A single table halves the loads in the scan,
// which is the path every clean string takes.
// The scan additionally diverts any byte >= 0x80 to the slow path,
// where UTF-8 validity is decided.
var needsJSONEscape = func() (t [256]bool) {
	for i := range 0x20 {
		t[i] = true
	}
	t['"'] = true
	t['\\'] = true
	t['<'] = true
	t['>'] = true
	t['&'] = true
	return t
}()

// writeJSONString writes a JSON-escaped string.
// SECURITY: Also escapes HTML special characters (<, >, &),
// to prevent XSS attacks when logs are rendered in HTML contexts (e.g., log viewers).
func writeJSONString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	writeJSONStringBody(buf, s)
}

// writeJSONStringBody writes the escaped content of s plus the CLOSING quote,
// without the opening one — shared by writeJSONString and the compact-mode fused member writer,
// whose prefix already emitted the opening quote.
// SECURITY: Same HTML escaping as writeJSONString.
func writeJSONStringBody(buf *bytes.Buffer, s string) {
	// Fast path: bulk scan for bytes that need the slow path — the escape table,
	// plus ANY non-ASCII byte (its UTF-8 validity is only decided in the slow path).
	// Clean ASCII strings skip the per-byte switch.
	i := 0
	for ; i < len(s); i++ {
		if needsJSONEscape[s[i]] || s[i] >= 0x80 {
			break
		}
	}
	if i == len(s) {
		buf.WriteString(s)
		buf.WriteByte('"')
		return
	}
	if i > 0 {
		buf.WriteString(s[:i]) // clean ASCII prefix written in bulk
	}

	// Slow path: byte-by-byte escaping, rune-aware above 0x7F.
	// Invalid UTF-8 bytes become � (matching encoding/json)
	// so the line stays valid JSON for strict consumers;
	// valid multibyte runes pass through as-is.
	for i < len(s) {
		c := s[i]
		if c >= 0x80 {
			// U+2028 (line separator) / U+2029 (paragraph separator):
			// escaped unconditionally, byte-matching encoding/json (which always
			// escapes both for JS compatibility) so a value rendered by the fast
			// path and the standard map path stays byte-identical.
			if c == 0xE2 && i+2 < len(s) && s[i+1] == 0x80 && (s[i+2] == 0xA8 || s[i+2] == 0xA9) {
				buf.WriteString(`\u202`)
				buf.WriteByte(HexChars[s[i+2]&0x0f])
				i += 3
				continue
			}
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size == 1 {
				buf.WriteString("\\ufffd")
			} else {
				buf.WriteString(s[i : i+size])
			}
			i += size
			continue
		}
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		case '<':
			// SECURITY: Escape < to prevent XSS in HTML contexts
			buf.WriteString(`\u003c`)
		case '>':
			// SECURITY: Escape > to prevent XSS in HTML contexts
			buf.WriteString(`\u003e`)
		case '&':
			// SECURITY: Escape & to prevent HTML entity injection
			buf.WriteString(`\u0026`)
		default:
			if c < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(HexChars[c>>4])
				buf.WriteByte(HexChars[c&0xf])
			} else {
				buf.WriteByte(c)
			}
		}
		i++
	}
	buf.WriteByte('"')
}

// rebuildEncodableJSONValue converts one value that failed the standard entry
// encode into an encodable replacement. The value's own JSON rendering is
// preferred (custom MarshalJSON output survives); a marshal error or recovered
// panic degrades to an escaped reason string, so the degradation stays
// observable without breaking the line's JSON (the C-7 escape discipline).
// A plain container degrades per CHILD — visited-set guarded against cycles —
// so one bad leaf does not collapse healthy siblings in the same container.
func rebuildEncodableJSONValue(v any) any {
	return rebuildEncodableValue(v, make(map[uintptr]bool))
}

func rebuildEncodableValue(v any, visited map[uintptr]bool) any {
	data, err := SafeJSONMarshal(v)
	if err == nil {
		var out any
		if json.Unmarshal(data, &out) == nil {
			return out
		}
		return ConvertValue(v)
	}
	switch c := v.(type) {
	case map[string]any:
		ptr := reflect.ValueOf(c).Pointer()
		if visited[ptr] {
			return "[CIRCULAR_REFERENCE]"
		}
		// Path-scope the mark (unlike the filter walk's flat fail-safe set):
		// unmarking on backtrack keeps a healthy DAG branch — one map shared by
		// two siblings — rendering at every occurrence, while a true cycle still
		// meets its own ancestor's mark on the current path.
		visited[ptr] = true
		out := make(map[string]any, len(c))
		for k2, v2 := range c {
			out[k2] = rebuildEncodableValue(v2, visited)
		}
		delete(visited, ptr)
		return out
	case []any:
		ptr := reflect.ValueOf(c).Pointer()
		if visited[ptr] {
			return "[CIRCULAR_REFERENCE]"
		}
		visited[ptr] = true
		out := make([]any, len(c))
		for i2, v2 := range c {
			out[i2] = rebuildEncodableValue(v2, visited)
		}
		delete(visited, ptr)
		return out
	}
	return SanitizeControlChars(fmt.Sprintf("<unencodable: %v>", err))
}

// formatJSONStandardInto encodes entry with the standard library encoder,
// writing into dst (which must be empty on entry) via a pooled encoder+buffer pair,
// and copies the encoded bytes over — no intermediate string allocation.
func formatJSONStandardInto(dst *bytes.Buffer, entry map[string]any, opts *JSONOptions) {
	// Use pooled encoder (includes buffer) for better performance
	pe := jsonEncoderPool.Get().(*pooledEncoder)
	pe.buf.Reset()

	// SECURITY: Zero buffer contents before returning to pool.
	// Oversized gate at PUT time (in the defer): one huge entry (messages can
	// reach maxMessageSize) would otherwise park an equally large buffer in the
	// pool for the process lifetime — the package-wide oversized-buffer
	// retention gate. The gate must run at put time, not at entry: the cap seen
	// on Get reflects the buffer's previous life, and an oversized buffer
	// dropped here must never skip the encode itself.
	defer func() {
		if pe.buf.Cap() > MaxDebugBufferSize {
			return
		}
		b := pe.buf.Bytes()
		for i := range b {
			b[i] = 0
		}
		pe.buf.Reset()
		jsonEncoderPool.Put(pe)
	}()

	// Reset encoder settings (escape HTML is already true from pool init)
	if opts.PrettyPrint {
		pe.enc.SetIndent("", opts.Indent)
	} else {
		pe.enc.SetIndent("", "") // Reset indent for non-pretty mode
	}

	// SEC-003: a field value's MarshalJSON may panic;
	// encoding/json does not recover marshaler panics.
	// Contain it here so the entry degrades to the error fallback below,
	// instead of unwinding into logCoreWithDepth's recover —
	// which would drop the entry and, for a Fatal log, skip handleFatal,
	// so the process would not exit.
	encodeErr := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("json encode panic: %v", r)
			}
		}()
		return pe.enc.Encode(entry)
	}()
	if encodeErr != nil {
		// Field-local degradation: the standard encoder fails (or panics) on ONE
		// unmarshalable value — a cyclic map, a hostile MarshalJSON — and without
		// this rebuild the whole entry (message, level, timestamp, every other
		// field) would be replaced by the bare error object below. Happy-path
		// output is untouched: this runs only on the error path.
		for k, v := range entry {
			if IsComplexValue(v) {
				entry[k] = rebuildEncodableJSONValue(v)
			}
		}
		retryErr := func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("json encode panic: %v", r)
				}
			}()
			// Zero (not just Reset) before the retry: the failed first attempt
			// may have written partial entry bytes that outlive len() after a
			// shorter retry, and the deferred zero below only covers the current
			// length — the package-wide zero-on-return discipline requires
			// clearing the first attempt's residue too.
			zeroBuffer(pe.buf)
			return pe.enc.Encode(entry)
		}()
		if retryErr == nil {
			data := pe.buf.Bytes()
			if len(data) > 0 && data[len(data)-1] == '\n' {
				data = data[:len(data)-1]
			}
			dst.Write(data)
			return
		}
		dst.Reset()
		// The error text is attacker-influenced (a custom MarshalJSON can return quotes and newlines);
		// escape it so the fallback stays valid JSON and cannot forge extra log lines.
		dst.WriteString(`{"error":`)
		writeJSONString(dst, "json marshal failed: "+encodeErr.Error())
		dst.WriteByte('}')
		return
	}

	// json.Encoder adds a trailing newline, remove it
	data := pe.buf.Bytes()
	if len(data) > 0 && data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}

	dst.Write(data)
}
