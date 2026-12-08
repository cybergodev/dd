package dd

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/cybergodev/dd/internal"
)

// Field represents a structured log field with a key-value pair.
// Type alias to internal.Field for API compatibility.
//
// BREAKING (v2): Field stores its value in a typed union — scalar kinds (dd.Int, dd.Bool,
// ...) keep their bits in unexported slots and never allocate an interface box;
// only dd.Any fields hold a boxed any. Field values are read through methods, not field access:
//
//	field.Get()               // reconstructs the original Go value
//	dd.Any(k, v)              // replaces Field{Key: k, Value: v}
//	Fields[i] = dd.Any(k, v)  // replaces Fields[i].Value = v
type Field = internal.Field

// FieldType identifies which slot of a Field stores its value.
// Scalar kinds (Bool/Int*/Uint*/Float*/Duration) are box-free; String renders from its string slot;
// Any and Time carry a boxed value.
type FieldType = internal.FieldType

// Field type kinds, in slot order. See FieldType.
const (
	FieldTypeAny      = internal.FieldTypeAny
	FieldTypeString   = internal.FieldTypeString
	FieldTypeBool     = internal.FieldTypeBool
	FieldTypeInt      = internal.FieldTypeInt
	FieldTypeInt8     = internal.FieldTypeInt8
	FieldTypeInt16    = internal.FieldTypeInt16
	FieldTypeInt32    = internal.FieldTypeInt32
	FieldTypeInt64    = internal.FieldTypeInt64
	FieldTypeUint     = internal.FieldTypeUint
	FieldTypeUint8    = internal.FieldTypeUint8
	FieldTypeUint16   = internal.FieldTypeUint16
	FieldTypeUint32   = internal.FieldTypeUint32
	FieldTypeUint64   = internal.FieldTypeUint64
	FieldTypeFloat64  = internal.FieldTypeFloat64
	FieldTypeFloat32  = internal.FieldTypeFloat32
	FieldTypeDuration = internal.FieldTypeDuration
	FieldTypeTime     = internal.FieldTypeTime
)

// Any creates a field with any value.
// This is the fallback constructor for types without a dedicated kind (maps, slices, structs,
// pointers, ...); it stores the value boxed.
func Any(key string, value any) Field {
	return internal.NewAnyField(key, value)
}

// String creates a field with a string value.
func String(key, value string) Field {
	return internal.NewStringField(key, value)
}

// Int creates a field with an int value.
func Int(key string, value int) Field {
	return internal.NewIntField(key, value)
}

// Int8 creates a field with an int8 value.
func Int8(key string, value int8) Field {
	return internal.NewSizedIntField(key, internal.FieldTypeInt8, int64(value))
}

// Int16 creates a field with an int16 value.
func Int16(key string, value int16) Field {
	return internal.NewSizedIntField(key, internal.FieldTypeInt16, int64(value))
}

// Int32 creates a field with an int32 value.
func Int32(key string, value int32) Field {
	return internal.NewSizedIntField(key, internal.FieldTypeInt32, int64(value))
}

// Int64 creates a field with an int64 value.
func Int64(key string, value int64) Field {
	return internal.NewInt64Field(key, value)
}

// Uint creates a field with a uint value.
func Uint(key string, value uint) Field {
	return internal.NewUintField(key, value)
}

// Uint8 creates a field with a uint8 value.
func Uint8(key string, value uint8) Field {
	return internal.NewSizedUintField(key, internal.FieldTypeUint8, uint64(value))
}

// Uint16 creates a field with a uint16 value.
func Uint16(key string, value uint16) Field {
	return internal.NewSizedUintField(key, internal.FieldTypeUint16, uint64(value))
}

// Uint32 creates a field with a uint32 value.
func Uint32(key string, value uint32) Field {
	return internal.NewSizedUintField(key, internal.FieldTypeUint32, uint64(value))
}

// Uint64 creates a field with a uint64 value.
func Uint64(key string, value uint64) Field {
	return internal.NewUint64Field(key, value)
}

// Float32 creates a field with a float32 value.
func Float32(key string, value float32) Field {
	return internal.NewFloat32Field(key, value)
}

// Float64 creates a field with a float64 value.
func Float64(key string, value float64) Field {
	return internal.NewFloat64Field(key, value)
}

// Bool creates a field with a bool value.
func Bool(key string, value bool) Field {
	return internal.NewBoolField(key, value)
}

// Duration creates a field with a time.Duration value.
func Duration(key string, value time.Duration) Field {
	return internal.NewDurationField(key, value)
}

// Time creates a field with a time.Time value.
func Time(key string, value time.Time) Field {
	return internal.NewTimeField(key, value)
}

// Err creates a field from an error.
// A nil error produces a nil value; otherwise the value is the error's message string.
// A panic raised by the error's Error method is recovered into a placeholder —
// "%!v(PANIC=Error method: ...)" — instead of propagating.
func Err(err error) Field {
	if err == nil {
		return internal.NewAnyField("error", nil)
	}
	return internal.NewAnyField("error", internal.SafeErrorString(err))
}

// ErrWithKey creates a field from an error with a custom key.
// A panic raised by the error's Error method is recovered into a placeholder —
// "%!v(PANIC=Error method: ...)" — instead of propagating.
func ErrWithKey(key string, err error) Field {
	if err == nil {
		return internal.NewAnyField(key, nil)
	}
	return internal.NewAnyField(key, internal.SafeErrorString(err))
}

// ErrWithStack creates a field from an error including its stack trace.
// Stack trace capture has a small performance overhead.
func ErrWithStack(err error) Field {
	if err == nil {
		return internal.NewAnyField("error", nil)
	}

	const maxDepth = 32
	var pcs [maxDepth]uintptr
	// skip=2: skip runtime.Callers itself (0) and ErrWithStack (1),
	// so the captured stack starts at the caller of ErrWithStack —
	// the user code that created the field. (skip=3 dropped that frame:
	// the trace began one level too high, hiding the actual error site.)
	n := runtime.Callers(2, pcs[:])

	frames := runtime.CallersFrames(pcs[:n])
	var sb strings.Builder
	sb.WriteString(internal.SafeErrorString(err))
	sb.WriteString("\nStack:")

	// Skip runtime frames and this library's own frames.
	// Matching on frame.Function (which is prefixed with the module path) rather than frame.File:
	// the file path only contains the module path under GOPATH or vendoring —
	// in the module cache it is ".../dd@v1.0.0/..." and the prefix never matches,
	// leaking dd frames into traces taken from inside hooks/extractors.
	ddPrefix := internal.DDPackagePrefix() + "."
	for {
		frame, more := frames.Next()
		if !strings.Contains(frame.File, "runtime/") &&
			!strings.HasPrefix(frame.Function, ddPrefix) {
			fmt.Fprintf(&sb, "\n\t%s:%d: %s",
				frame.File, frame.Line, frame.Function)
		}
		if !more {
			break
		}
	}

	return internal.NewAnyField("error", sb.String())
}

// Package-level structured logging functions using the default logger.
//
// FRAME-SHAPE NOTE: these functions call logWithDispatch directly rather than (*Logger).LogWith,
// so the entry-caller capture sees exactly one entry-method frame (this function)
// between user code and the funnel — see the note on the package-level functions in logger.go.

// DebugWith logs a structured debug message with the default logger.
func DebugWith(msg string, fields ...Field) {
	Default().logWithDispatch(LevelDebug, msg, fields...)
}

// InfoWith logs a structured info message with the default logger.
func InfoWith(msg string, fields ...Field) {
	Default().logWithDispatch(LevelInfo, msg, fields...)
}

// WarnWith logs a structured warning message with the default logger.
func WarnWith(msg string, fields ...Field) {
	Default().logWithDispatch(LevelWarn, msg, fields...)
}

// ErrorWith logs a structured error message with the default logger.
func ErrorWith(msg string, fields ...Field) {
	Default().logWithDispatch(LevelError, msg, fields...)
}

// FatalWith logs a structured fatal message with the default logger and exits.
// WARNING: defer statements will NOT execute.
// For graceful shutdown, use ErrorWith() with custom logic.
func FatalWith(msg string, fields ...Field) {
	Default().logWithDispatch(LevelFatal, msg, fields...)
}
