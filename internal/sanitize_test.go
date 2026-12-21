package internal

import (
	"strings"
	"testing"
)

func TestSanitizeControlChars(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"empty", "", ""},
		{"normal", "hello world", "hello world"},
		{"newline", "hello\nworld", "hello\\nworld"},         // CRLF injection prevention: \n escaped to \\n
		{"tab", "hello\tworld", "hello\tworld"},              // Tab is allowed
		{"carriage return", "hello\rworld", "hello\\rworld"}, // CRLF injection prevention: \r escaped to \\r
		{"null byte", "hello\x00world", "helloworld"},
		{"del char", "hello\x7fworld", "helloworld"},
		{"control char", "hello\x01world", "hello\\x01world"},
		{"multiple control", "\x00\x01\x02", "\\x01\\x02"},
		{"CRLF injection", "info\nERROR: fake log", "info\\nERROR: fake log"},
		{"log forgery attempt", "user input\r\nERROR: system down", "user input\\r\\nERROR: system down"},
		// Truncated multi-byte sequence at end of input: nothing dangerous to
		// strip, the bytes pass through unchanged.
		{"truncated UTF-8 tail", "ab\xe2\x80", "ab\xe2\x80"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SanitizeControlChars(tt.input)
			if result != tt.expected {
				t.Errorf("SanitizeControlChars(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestSanitizeANSIEscape(t *testing.T) {
	// Exact-output table: the escape sequence is stripped whole - including
	// its payload for OSC/DCS/APC/PM/SOS sequences, which is by design (the
	// payload is attacker-controlled) - while text outside the sequence
	// survives byte-for-byte.
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		// CSI (Control Sequence Introducer): ESC [ ... final-byte
		{"CSI color red", "before\x1b[31mcolored\x1b[0mafter", "beforecoloredafter"},
		{"CSI bold", "\x1b[1mbold\x1b[0m", "bold"},
		{"CSI cursor", "\x1b[2J", ""},
		{"CSI complex", "cursor \x1b[?25hshown", "cursor shown"},
		// OSC (Operating System Command): ESC ] ... BEL or ST - payload removed
		{"OSC title BEL", "before\x1b]0;title\x07after", "beforeafter"},
		{"OSC title ST", "before\x1b]0;title\x1b\\after", "beforeafter"},
		{"OSC hyperlink", "\x1b]8;;http://example.com\x1b\\link\x1b]8;;\x1b\\", "link"},
		{"OSC unterminated", "before\x1b]0;unterminated", "before"},
		// DCS (Device Control String)
		{"DCS with ST", "before\x1bP0;0|1234\x1b\\after", "beforeafter"},
		{"DCS with BEL", "before\x1bPdata\x07after", "beforeafter"},
		// APC (Application Program Command)
		{"APC with ST", "before\x1b_Gi=1,a=q\x1b\\after", "beforeafter"},
		{"APC iTerm2", "\x1b]133;A\x1b\\prompt", "prompt"},
		// PM (Privacy Message)
		{"PM with ST", "before\x1b^privacy\x1b\\after", "beforeafter"},
		{"PM with BEL", "before\x1b^message\x07after", "beforeafter"},
		// SOS (Start of String)
		{"SOS with ST", "before\x1bXstring\x1b\\after", "beforeafter"},
		{"SOS with BEL", "before\x1bXalert\x07after", "beforeafter"},
		// Mixed
		{"mixed", "normal\x1b[31mred\x1b[0mnormal", "normalrednormal"},
		{"multiple sequences", "\x1b[31m\x1b]0;title\x07\x1b_APC\x1b\\visible", "visible"},
		// Truncated / degenerate sequences at end of input
		{"truncated CSI at end", "text\x1b[31", "text"},
		{"lone ESC at end", "text\x1b", "text"},
		{"ESC swallows next byte", "a\x1bb", "a"},
		// Sequence-length cap: a parameter run longer than maxSequenceLen is
		// cut at the cap and the overflow bytes are kept as plain text.
		{"CSI longer than cap", "\x1b[" + strings.Repeat("0", 300), strings.Repeat("0", 45)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SanitizeControlChars(tt.input)
			if result != tt.expected {
				t.Errorf("SanitizeControlChars(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

// cp returns the UTF-8 encoding of a code point. Unicode-control tests build
// their inputs this way to keep the source ASCII while making the tested
// code point explicit.
func cp(r rune) string { return string(r) }

func TestSanitizeControlChars_Unicode(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		// Zero Width characters
		{"ZWSP removed", "hello" + cp(0x200B) + "world", "helloworld"},
		{"ZWNJ removed", "hello" + cp(0x200C) + "world", "helloworld"},
		{"ZWJ removed", "hello" + cp(0x200D) + "world", "helloworld"},
		// Directional marks
		{"LRM removed", "hello" + cp(0x200E) + "world", "helloworld"},
		{"RLM removed", "hello" + cp(0x200F) + "world", "helloworld"},
		// Line/Paragraph separators
		{"Line separator removed", "hello" + cp(0x2028) + "world", "helloworld"},
		{"Paragraph separator removed", "hello" + cp(0x2029) + "world", "helloworld"},
		// Bidirectional formatting
		{"LRE removed", "hello" + cp(0x202A) + "world", "helloworld"},
		{"RLE removed", "hello" + cp(0x202B) + "world", "helloworld"},
		{"PDF removed", "hello" + cp(0x202C) + "world", "helloworld"},
		{"LRO removed", "hello" + cp(0x202D) + "world", "helloworld"},
		{"RLO removed", "hello" + cp(0x202E) + "world", "helloworld"},
		// Word joiner / invisible operators / isolates (U+2060-U+206F)
		{"Word joiner removed", "hello" + cp(0x2060) + "world", "helloworld"},
		{"Invisible operator removed", "hello" + cp(0x2061) + "world", "helloworld"},
		{"Isolate removed", "hello" + cp(0x2066) + "world", "helloworld"},
		// Same UTF-8 lead bytes (E2 81 xx) but outside the dangerous range:
		// normal punctuation must survive.
		{"Fraction slash kept", "1" + cp(0x2044) + "2", "1" + cp(0x2044) + "2"},
		// BOM
		{"BOM removed", cp(0xFEFF) + "hello world", "hello world"},
		{"BOM middle removed", "hello" + cp(0xFEFF) + "world", "helloworld"},
		// Multiple control chars
		{"multiple removed", cp(0x200B) + cp(0x200E) + cp(0x202E) + "hello" + cp(0xFEFF) + "world" + cp(0x200F), "helloworld"},
		// Normal text preserved
		{"normal text", "hello world", "hello world"},
		{"normal unicode", "日本語テスト", "日本語テスト"},
		{"emoji", "😀🎉", "😀🎉"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SanitizeControlChars(tt.input)
			if result != tt.expected {
				t.Errorf("SanitizeControlChars(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

// TestSanitizeCombinedAttack verifies that combining evasion techniques
// (ANSI + bidi marks + BOM + zero-width) is no more effective than any one
// of them: each component is removed and the visible text remains.
func TestSanitizeCombinedAttack(t *testing.T) {
	rlo := cp(0x202E)
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"ANSI + Unicode", "\x1b[31m" + rlo + "fake\x1b[0m", "fake"},
		{"CRLF + Unicode", "info\n" + rlo + "ERROR: fake", "info\\nERROR: fake"},
		{"BOM + ANSI", cp(0xFEFF) + "\x1b]0;title\x07log", "log"},
		{"Multiple zero-width", "a" + cp(0x200B) + "b" + cp(0x200C) + "c" + cp(0x200D) + "d" + cp(0x200E) + "e" + cp(0x200F) + "f", "abcdef"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := SanitizeControlChars(tt.input)
			if result != tt.expected {
				t.Errorf("SanitizeControlChars(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

// TestZeroSliceBoundaries pins the wipe helper used on release paths: a
// non-empty slice is zeroed through its whole capacity and truncated, while
// empty and nil slices stay untouched (no allocation, no nil-ness change).
func TestZeroSliceBoundaries(t *testing.T) {
	t.Run("non-empty slice is wiped and truncated", func(t *testing.T) {
		b := []byte("secret")
		zeroSlice(&b)
		if len(b) != 0 {
			t.Errorf("len = %d, want 0", len(b))
		}
		for i := 0; i < cap(b); i++ {
			if b[:cap(b)][i] != 0 {
				t.Errorf("byte %d not zeroed", i)
			}
		}
	})

	t.Run("empty and nil slices are no-ops", func(t *testing.T) {
		empty := make([]byte, 0, 8)
		zeroSlice(&empty)
		if len(empty) != 0 || cap(empty) != 8 {
			t.Errorf("empty: len = %d, cap = %d, want 0/8", len(empty), cap(empty))
		}

		var nilSlice []byte
		zeroSlice(&nilSlice)
		if nilSlice != nil {
			t.Error("nil slice became non-nil")
		}
	})
}

// TestStripDeletedControls pins the deletion variant used before the
// sensitive-data pattern scan: characters the render-time sanitizer deletes
// outright vanish here too (rejoining a split keyword), \t\n\r pass through
// (\s members), and other C0 controls collapse to a separator space.
func TestStripDeletedControls(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"empty", "", ""},
		{"clean passes through as-is", "hello world", "hello world"},
		{"tab passes through", "a\tb", "a\tb"},
		{"newline passes through", "a\nb", "a\nb"},
		{"carriage return passes through", "a\rb", "a\rb"},
		{"null removed", "pass\x00word", "password"},
		{"del removed", "pass\x7fword", "password"},
		{"ansi sequence removed", "pass\x1b[31mword", "password"},
		{"bom removed", "pass\xef\xbb\xbfword", "password"},
		{"zero-width space removed", "pass\xe2\x80\x8bword", "password"},
		{"bidi override removed", "pass\xe2\x80\x8eword", "password"},
		{"other control collapses to space", "pass\x01word", "pass word"},
		{"invalid utf-8 lead passes through", "pass\xe2word", "pass\xe2word"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := StripDeletedControls(tt.input); got != tt.want {
				t.Errorf("StripDeletedControls(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// TestSpaceNeutralizedControls pins the space variant: every hidden control
// unit becomes one separator space, so a hidden byte that REPLACED a separator
// still yields a pattern-matchable keyword/value boundary.
func TestSpaceNeutralizedControls(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"empty", "", ""},
		{"clean passes through as-is", "hello world", "hello world"},
		{"null becomes space", "password\x00hunter2", "password hunter2"},
		{"del becomes space", "password\x7fhunter2", "password hunter2"},
		{"ansi sequence becomes one space", "password\x1b[31mhunter2", "password hunter2"},
		{"bom becomes space", "password\xef\xbb\xbfhunter2", "password hunter2"},
		{"zero-width space becomes space", "password\xe2\x80\x8bhunter2", "password hunter2"},
		{"other control becomes space", "password\x01hunter2", "password hunter2"},
		{"adjacent controls collapse individually", "a\x00\x00b", "a  b"},
		{"tabs and newlines pass through", "a\tb\nc\rd", "a\tb\nc\rd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SpaceNeutralizedControls(tt.input); got != tt.want {
				t.Errorf("SpaceNeutralizedControls(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// TestHasHiddenControls pins the fast boolean gate shared by both strip
// variants; clean input must be cheap and exact.
func TestHasHiddenControls(t *testing.T) {
	hidden := []string{
		"a\x00b", "a\x7fb", "a\x1bb", "a\x01b",
		"a\xef\xbb\xbfb", "a\xe2\x80\x8bb", "a\xe2\x80\x8eb",
	}
	for _, s := range hidden {
		if !HasHiddenControls(s) {
			t.Errorf("HasHiddenControls(%q) = false, want true", s)
		}
	}
	clean := []string{"", "plain", "a\tb\nc\rd", "héllo wörld", "\xe2\x82\xac"} // Euro sign is a clean E2 sequence
	for _, s := range clean {
		if HasHiddenControls(s) {
			t.Errorf("HasHiddenControls(%q) = true, want false", s)
		}
	}
	// A truncated lead at the end of the string cannot form a sequence.
	if HasHiddenControls("tail\xe2") {
		t.Error("truncated lead byte flagged as hidden control")
	}
}
