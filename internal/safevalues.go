package internal

import (
	"encoding/json"
	"fmt"
)

// SEC-003: panic-safe renderers for user-supplied error and fmt.Stringer values.
//
// Error and String methods are third-party code invoked from dd's formatting paths.
// Some of those paths run BEFORE logCoreWithDepth's deferred recover —
// FormatArgsToString on the Log family, fmt.Sprintf on Logf —
// or outside it entirely (the debug Text/JSON helpers),
// so a panicking method would escape the public API and crash the caller.
// fmt recovers such panics itself ("%!v(PANIC=String method: ...)");
// these helpers give dd's direct .Error()/.String() calls the same guarantee.
// Only the user-controlled branches pay for the deferred recover —
// stdlib types like time.Duration keep their direct calls.

// SafeErrorString returns err.Error(),
// converting a panic from the Error method into an fmt-style placeholder (see package comment).
// err must be non-nil.
func SafeErrorString(err error) (s string) {
	defer func() {
		if r := recover(); r != nil {
			s = fmt.Sprintf("%%!v(PANIC=Error method: %v)", r)
		}
	}()
	return err.Error()
}

// SafeStringerString returns v.String(),
// converting a panic from the String method into an fmt-style placeholder (see package comment).
func SafeStringerString(v fmt.Stringer) (s string) {
	defer func() {
		if r := recover(); r != nil {
			s = fmt.Sprintf("%%!v(PANIC=String method: %v)", r)
		}
	}()
	return v.String()
}

// SafeJSONMarshal marshals v with encoding/json,
// converting a panic from the value's MarshalJSON/MarshalText method into an error.
// Unlike fmt, encoding/json does not recover marshaler panics,
// so every marshal of a user-supplied value must go through here;
// marshal-error fallbacks already exist at each call site.
func SafeJSONMarshal(v any) (data []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("json marshal panic: %v", r)
		}
	}()
	return json.Marshal(v)
}
