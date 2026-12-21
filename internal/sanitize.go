package internal

import (
	"bytes"
	"sync"
)

// HexChars is the shared hex-digit lookup table used by JSON string escaping (internal/json.go)
// and control-character sanitization (SanitizeControlChars).
const HexChars = "0123456789abcdef"

// zeroBuffer securely zeroes the contents of a bytes.Buffer.
// Used before returning buffers to sync.Pool to prevent sensitive data retention.
func zeroBuffer(buf *bytes.Buffer) {
	b := buf.Bytes()
	for i := range b {
		b[i] = 0
	}
	buf.Reset()
}

// zeroSlice securely zeroes the contents of a byte slice pointer.
// Used before returning slices to sync.Pool to prevent sensitive data retention.
func zeroSlice(ptr *[]byte) {
	for i := range *ptr {
		(*ptr)[i] = 0
	}
	*ptr = (*ptr)[:0]
}

// sanitizeBufferPool pools byte slices for sanitization to reduce allocations.
// Initial capacity of 256 bytes covers most common messages.
var sanitizeBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 0, 256)
		return &buf
	},
}

// sanitizeClass classifies each byte for SanitizeControlChars' fast-path scan:
// one table load replaces a four-comparison branch chain per byte,
// which matters for large messages (the scan is O(len)).
const (
	sanitizeClassClean byte = iota // plain byte, cannot start anything sanitized
	sanitizeClassCtrl              // control byte (<0x20 except \t) or DEL: always sanitized
	sanitizeClassLead              // 0xE2/0xEF: may lead a sanitized Unicode control sequence
)

// sanitizeClassTable maps every byte to its sanitizeClass.
// Non-clean bytes: ASCII control (excluding \t), DEL, and the two multibyte lead bytes.
var sanitizeClassTable = func() (t [256]byte) {
	for i := 0; i < 0x20; i++ {
		t[i] = sanitizeClassCtrl
	}
	t['\t'] = sanitizeClassClean // tab is allowed through
	t[0x7f] = sanitizeClassCtrl  // DEL
	t[0xE2] = sanitizeClassLead  // U+2000-U+20FF Unicode control range
	t[0xEF] = sanitizeClassLead  // U+FEFF BOM (and other 0xEF sequences)
	return t
}()

// SanitizeControlChars replaces dangerous control characters with visible escape sequences,
// preserving debugging information while preventing log injection attacks.
//
// Behavior per byte:
//   - \t (tab) passes through as-is.
//   - \n and \r become visible escapes (\n → \\n, \r → \\r), preventing CRLF injection.
//   - Null bytes (\x00) and DEL (127) are removed entirely.
//   - Other control characters (0x01-0x1F except \t) become \xNN escapes.
//   - ANSI escape sequences (from ESC \x1b) are removed entirely.
//   - Unicode control characters (ZWSP, directional markers, BOM) are removed.
func SanitizeControlChars(message string) string {
	msgLen := len(message)
	if msgLen == 0 {
		return message
	}

	// Fast path: check if sanitization is needed using string indexing.
	// Avoids []byte allocation when no sanitization is needed.
	//
	// The lead-byte class carries no length guarantee:
	// a 0xE2/0xEF byte at the very end of the message (fewer than 3 bytes remaining)
	// heads a truncated sequence the slow path keeps as-is,
	// so only a complete 3-byte window triggers sanitization.
	needsSanitization := false
scan:
	for i := 0; i < msgLen; i++ {
		switch sanitizeClassTable[message[i]] {
		case sanitizeClassCtrl:
			needsSanitization = true
			break scan
		case sanitizeClassLead:
			if i+2 < msgLen {
				needsSanitization = true
				break scan
			}
		}
	}

	if !needsSanitization {
		return message
	}

	// Slow path: single-pass replacement of control characters and removal of ANSI sequences.
	// Uses a pooled buffer that grows as needed, eliminating the two-pass approach.
	resultPtr := sanitizeBufferPool.Get().(*[]byte)
	result := (*resultPtr)[:0]

	for i := 0; i < msgLen; i++ {
		b := message[i]
		switch {
		case b == 0x00:
			// Null bytes are removed entirely for security (prevent log truncation)
			continue
		case b == 127:
			// DEL character is removed
			continue
		case b == 0x1b:
			// ESC character - skip the entire ANSI escape sequence
			i += skipAnsiSequenceString(message, i+1)
			continue
		// SECURITY: the 0xE2/0xEF cases below require two continuation bytes (0x80-0xBF).
		// A stray leading byte not followed by them is invalid UTF-8,
		// and must not swallow the next bytes as a 3-byte unit —
		// that would hide a control byte ("\xe2\n", "\xe2\x1b[31m") from its own sanitizing branch,
		// and re-enable CRLF/ANSI injection.
		// Such a byte simply falls through to the default branch (ordinary pass-through).
		case b == 0xEF && i+2 < msgLen &&
			message[i+1]&0xC0 == 0x80 && message[i+2]&0xC0 == 0x80:
			// Check for BOM: EF BB BF (U+FEFF)
			if message[i+1] == 0xBB && message[i+2] == 0xBF {
				i += 2
				continue
			}
			// Valid 3-byte sequence: keep all bytes as a unit
			result = append(result, b, message[i+1], message[i+2])
			i += 2
		case b == 0xE2 && i+2 < msgLen &&
			message[i+1]&0xC0 == 0x80 && message[i+2]&0xC0 == 0x80:
			// Check for Unicode control characters
			if isUnicodeControlSequence(message[i+1], message[i+2]) {
				i += 2
				continue
			}
			result = append(result, b, message[i+1], message[i+2])
			i += 2
		case b == '\n':
			// Escape newline as visible \n to prevent CRLF injection
			result = append(result, '\\', 'n')
		case b == '\r':
			// Escape carriage return as visible \r to prevent CRLF injection
			result = append(result, '\\', 'r')
		case b < 32 && b != '\t':
			// Replace other control characters with visible escape sequence \xNN
			result = append(result, '\\', 'x', HexChars[b>>4], HexChars[b&0x0f])
		default:
			result = append(result, b)
		}
	}

	// Convert to string before returning buffer to pool
	resultStr := string(result)

	// SECURITY: Zero buffer contents before returning to pool,
	// preventing sensitive data from remaining in pooled memory.
	zeroSlice(resultPtr)
	// Cap-gated return, matching the debug-buffer pool:
	// a message near MaxMessageSize would otherwise park an equally large buffer in the pool,
	// for the process lifetime (contents zeroed — a memory-retention issue, not a data-leak one).
	if cap(*resultPtr) <= MaxDebugBufferSize {
		sanitizeBufferPool.Put(resultPtr)
	}

	return resultStr
}

// stripClass classifies each byte for the hidden-control scan,
// finer than sanitizeClass because \t\n\r are regex \s members the value
// patterns already match and must pass through untouched.
const (
	stripClassPass  byte = iota // printable, \t, \n, \r, and multibyte non-lead bytes: never changed
	stripClassLead              // 0xE2/0xEF: may lead a hidden Unicode sequence (BOM, zero-width/bidi)
	stripClassDrop              // \x00, DEL, and ESC: removed (or spaced) as whole units
	stripClassSpace             // other C0 controls (except \t\n\r): always collapsed to one space
)

// stripClassTable maps every byte to its stripClass.
var stripClassTable = func() (t [256]byte) {
	for i := 0; i < 0x20; i++ {
		t[i] = stripClassSpace
	}
	t['\t'] = stripClassPass
	t['\n'] = stripClassPass
	t['\r'] = stripClassPass
	t[0x00] = stripClassDrop
	t[0x7f] = stripClassDrop
	t[0x1b] = stripClassDrop // ESC heads a whole ANSI sequence
	t[0xE2] = stripClassLead
	t[0xEF] = stripClassLead
	return t
}()

// HasHiddenControls reports whether s contains any byte the hidden-control
// strippers would change: null, DEL, ESC, non-\t\n\r C0 controls, BOM, or a
// zero-width/bidi sequence. Clean input costs one O(n) table scan, and a lead
// byte that begins an ordinary sequence (em dash, Euro sign, typographic quotes)
// is not a hit — those are far too common to pay the strip pass for.
func HasHiddenControls(message string) bool {
	msgLen := len(message)
	for i := 0; i < msgLen; i++ {
		switch stripClassTable[message[i]] {
		case stripClassDrop, stripClassSpace:
			return true
		case stripClassLead:
			if i+2 < msgLen && message[i+1]&0xC0 == 0x80 && message[i+2]&0xC0 == 0x80 {
				if message[i] == 0xEF && message[i+1] == 0xBB && message[i+2] == 0xBF {
					return true // BOM
				}
				if message[i] == 0xE2 && isUnicodeControlSequence(message[i+1], message[i+2]) {
					return true // zero-width/bidi control
				}
			}
		}
	}
	return false
}

// StripDeletedControls removes the characters SanitizeControlChars deletes outright
// (null, DEL, ANSI escape sequences, BOM, zero-width/bidi controls) and collapses
// the C0 controls it would render as \xNN (except \t\n\r) to a single space.
// This is the first normalization variant for the sensitive-data pattern scan:
// deletion REJOINS a keyword split by a hidden byte ("pass\x00word"), letting the
// pattern match the reformed keyword. \t\n\r pass through: they are \s members.
// The result is input itself when nothing needs changing — the clean case stays zero-cost.
func StripDeletedControls(message string) string {
	return stripHiddenControls(message, false)
}

// SpaceNeutralizedControls replaces every hidden control unit — null, DEL, ANSI
// escape sequences, BOM, zero-width/bidi controls, and non-\t\n\r C0 controls —
// with a single space. This is the second normalization variant for the
// sensitive-data pattern scan: a hidden byte that REPLACED a separator
// ("password\x00hunter2") must become a real separator, or deleting it would
// fuse keyword and value into one unmatchable word.
func SpaceNeutralizedControls(message string) string {
	return stripHiddenControls(message, true)
}

// stripHiddenControls applies the shared hidden-control rewrite.
// toSpace selects the variant: false deletes whole units, true replaces each
// with one space. The lead byte of an invalid/truncated 3-byte sequence passes
// through byte-wise, like SanitizeControlChars.
func stripHiddenControls(message string, toSpace bool) string {
	msgLen := len(message)
	if msgLen == 0 {
		return message
	}
	if !HasHiddenControls(message) {
		return message
	}

	resultPtr := sanitizeBufferPool.Get().(*[]byte)
	result := (*resultPtr)[:0]

	for i := 0; i < msgLen; i++ {
		b := message[i]
		switch stripClassTable[b] {
		case stripClassDrop:
			if b == 0x1b {
				// One space per ANSI sequence in space mode; the whole
				// sequence disappears in delete mode (mirroring the sanitizer).
				if toSpace {
					result = append(result, ' ')
				}
				i += skipAnsiSequenceString(message, i+1)
				continue
			}
			if toSpace {
				result = append(result, ' ')
			}
		case stripClassSpace:
			result = append(result, ' ')
		case stripClassLead:
			// The two continuation bytes must be valid; otherwise the lead is
			// invalid UTF-8 and passes through byte-wise like SanitizeControlChars.
			if i+2 < msgLen && message[i+1]&0xC0 == 0x80 && message[i+2]&0xC0 == 0x80 {
				if b == 0xEF && message[i+1] == 0xBB && message[i+2] == 0xBF {
					if toSpace {
						result = append(result, ' ')
					}
					i += 2 // BOM removed
					continue
				}
				if b == 0xE2 && isUnicodeControlSequence(message[i+1], message[i+2]) {
					if toSpace {
						result = append(result, ' ')
					}
					i += 2 // zero-width/bidi control removed
					continue
				}
				result = append(result, b, message[i+1], message[i+2])
				i += 2
				continue
			}
			result = append(result, b)
		default:
			result = append(result, b)
		}
	}

	resultStr := string(result)
	zeroSlice(resultPtr)
	if cap(*resultPtr) <= MaxDebugBufferSize {
		sanitizeBufferPool.Put(resultPtr)
	}
	return resultStr
}

// isUnicodeControlSequence checks if a UTF-8 sequence is a dangerous Unicode control character.
// The first byte (0xE2) is already checked, this checks bytes 2 and 3.
// Dangerous characters include:
//   - U+200B: Zero Width Space (ZWSP)
//   - U+200C: Zero Width Non-Joiner (ZWNJ)
//   - U+200D: Zero Width Joiner (ZWJ)
//   - U+200E: Left-to-Right Mark (LRM)
//   - U+200F: Right-to-Left Mark (RLM)
//   - U+2028: Line Separator
//   - U+2029: Paragraph Separator
//   - U+202A-E: Bidirectional formatting characters
//   - U+2060: Word Joiner (WJ)
//   - U+2061-64: Invisible operators
//   - U+2066-69: Isolate formatting characters
//   - U+206A-F: Deprecated formatting characters
func isUnicodeControlSequence(b2, b3 byte) bool {
	// E2 80 XX covers U+2000-U+20FF
	if b2 == 0x80 {
		switch b3 {
		case 0x8B: // U+200B Zero Width Space
			return true
		case 0x8C: // U+200C Zero Width Non-Joiner
			return true
		case 0x8D: // U+200D Zero Width Joiner
			return true
		case 0x8E: // U+200E Left-to-Right Mark
			return true
		case 0x8F: // U+200F Right-to-Left Mark
			return true
		case 0xA8: // U+2028 Line Separator (can cause log injection)
			return true
		case 0xA9: // U+2029 Paragraph Separator (can cause log injection)
			return true
		case 0xAA: // U+202A Left-to-Right Embedding
			return true
		case 0xAB: // U+202B Right-to-Left Embedding
			return true
		case 0xAC: // U+202C Pop Directional Formatting
			return true
		case 0xAD: // U+202D Left-to-Right Override
			return true
		case 0xAE: // U+202E Right-to-Left Override
			return true
		}
	}
	// E2 81 XX covers U+2040-U+207F
	if b2 == 0x81 {
		// U+2060-U+206F Word joiner and invisible formatting
		if b3 >= 0xA0 && b3 <= 0xAF {
			return true
		}
	}
	return false
}

// skipAnsiSequenceString skips an ANSI escape sequence in a string starting after the ESC character.
// It avoids the O(n) []byte(string) allocation by operating directly on the string.
func skipAnsiSequenceString(data string, start int) int {
	if start >= len(data) {
		return 0
	}

	const maxSequenceLen = 256

	b := data[start]

	// CSI (Control Sequence Introducer): ESC [
	if b == '[' {
		skip := 1
		for i := start + 1; i < len(data) && skip < maxSequenceLen; i++ {
			c := data[i]
			if c >= 0x40 && c <= 0x7E {
				return skip + 1
			}
			skip++
		}
		return skip
	}

	// OSC/DCS/APC/PM/SOS: terminated by BEL or ST (ESC \)
	if b == ']' || b == 'P' || b == '_' || b == '^' || b == 'X' {
		skip := 1
		for i := start + 1; i < len(data) && skip < maxSequenceLen; i++ {
			c := data[i]
			if c == 0x07 {
				return skip + 1
			}
			if c == 0x1b && i+1 < len(data) && data[i+1] == '\\' {
				return skip + 2
			}
			skip++
		}
		return skip
	}

	// Other single-character sequences: ESC followed by one byte in 0x20-0x5F (Fe/Fs per ECMA-48).
	// Anything else is consumed as a single byte too —
	// one ESC byte on its own is already inert once dropped.
	return 1
}
