package dd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// TestFieldConstructorBoundaryValues logs one boundary value per field
// constructor through a JSON logger and asserts the key reaches the output.
func TestFieldConstructorBoundaryValues(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Format = FormatJSON
	cfg.Level = LevelDebug
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	tests := []struct {
		name string
		log  func()
		want string // substring that must appear in the output
	}{
		{"zero int", func() { logger.InfoWith("test", Int("zero", 0)) }, "zero"},
		{"negative int", func() { logger.InfoWith("test", Int("neg", -42)) }, "-42"},
		{"max int64", func() { logger.InfoWith("test", Int64("max", int64(1<<62))) }, "max"},
		{"false bool", func() { logger.InfoWith("test", Bool("flag", false)) }, "flag"},
		{"empty string", func() { logger.InfoWith("test", String("empty", "")) }, "empty"},
		{"zero duration", func() { logger.InfoWith("test", Duration("dur", 0)) }, "dur"},
		{"nil error", func() { logger.InfoWith("test", Err(nil)) }, "test"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf.Reset()
			tt.log()
			if !strings.Contains(buf.String(), tt.want) {
				t.Errorf("field %s missing from output: %s", tt.name, buf.String())
			}
		})
	}
}

// TestMergeFieldSlicesBoundary pins mergeFieldSlices across empty sides,
// key override, the map fast path and the maxFieldCount security cap.
func TestMergeFieldSlicesBoundary(t *testing.T) {
	t.Run("no existing fields", func(t *testing.T) {
		result := mergeFieldSlices(nil, []Field{String("a", "1")})
		if len(result) != 1 || result[0].Key != "a" {
			t.Errorf("Expected [{a}], got %v", result)
		}
	})

	t.Run("no new fields", func(t *testing.T) {
		result := mergeFieldSlices([]Field{String("a", "1")}, nil)
		if len(result) != 1 || result[0].Key != "a" {
			t.Errorf("Expected [{a}], got %v", result)
		}
	})

	t.Run("override existing field", func(t *testing.T) {
		existing := []Field{String("a", "1"), String("b", "2")}
		result := mergeFieldSlices(existing, []Field{String("a", "override")})
		if len(result) != 2 {
			t.Fatalf("Expected 2 fields, got %d", len(result))
		}
		for _, f := range result {
			if f.Key == "a" && f.Get().(string) != "override" {
				t.Errorf("Field 'a' should be overridden, got %v", f.Get())
			}
		}
	})

	t.Run("large field count uses map path", func(t *testing.T) {
		existing := make([]Field, 20)
		for i := range existing {
			existing[i] = Int(fmt.Sprintf("e%d", i), i)
		}
		new := make([]Field, 10)
		for i := range new {
			new[i] = Int(fmt.Sprintf("n%d", i), i)
		}
		if result := mergeFieldSlices(existing, new); len(result) != 30 {
			t.Errorf("Merged %d fields, want 30", len(result))
		}
	})

	t.Run("over maxFieldCount truncates each side", func(t *testing.T) {
		// SECURITY: each input slice is capped at maxFieldCount, bounding the
		// merged result at 2*maxFieldCount regardless of caller input.
		existing := make([]Field, maxFieldCount+5)
		for i := range existing {
			existing[i] = Int(fmt.Sprintf("e%d", i), i)
		}
		new := make([]Field, maxFieldCount+3)
		for i := range new {
			new[i] = Int(fmt.Sprintf("n%d", i), i)
		}
		if result := mergeFieldSlices(existing, new); len(result) != 2*maxFieldCount {
			t.Errorf("Merged %d fields, want %d (each side truncated to %d)",
				len(result), 2*maxFieldCount, maxFieldCount)
		}
	})
}

// ============================================================================
// FIELD VALIDATION CONFIG
// ============================================================================

// TestFieldValidationRuntime pins the logger-driven validation paths: Warn
// mode emits a stderr warning while still logging the offending field, and
// SetFieldValidation can be reconfigured (and cleared) at runtime. Pure
// ValidateFieldKey rows live in TestValidateFieldKeyTable.
func TestFieldValidationRuntime(t *testing.T) {
	t.Run("warn mode emits warning but logs field", func(t *testing.T) {
		// Capture stderr
		oldStderr := os.Stderr
		r, w, _ := os.Pipe()
		os.Stderr = w

		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Format = FormatJSON
		cfg.FieldValidation = &FieldValidationConfig{
			Mode:                     FieldValidationWarn,
			Convention:               NamingConventionSnakeCase,
			AllowCommonAbbreviations: true,
		}
		logger, err := New(cfg)
		if err != nil {
			os.Stderr = oldStderr
			t.Fatalf("New() error: %v", err)
		}

		// Valid key - should not produce warning
		logger.InfoWith("test", String("user_id", "123"))
		// Invalid key - should produce warning on stderr
		logger.InfoWith("test", String("userId", "123"))

		_ = logger.Close()
		w.Close() //nolint:errcheck // pipe writer; read side is drained below
		os.Stderr = oldStderr

		var stderrBuf bytes.Buffer
		_, _ = io.Copy(&stderrBuf, r)
		stderrOutput := stderrBuf.String()

		if !strings.Contains(stderrOutput, "userId") {
			t.Errorf("Expected warning for 'userId' in stderr, got: %s", stderrOutput)
		}

		// Log output should still contain both fields
		output := buf.String()
		if !strings.Contains(output, "user_id") {
			t.Error("Expected user_id in output")
		}
		if !strings.Contains(output, "userId") {
			t.Error("Expected userId in output (validation doesn't block logging)")
		}
	})

	t.Run("SetFieldValidation at runtime", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		logger.InfoWith("test", String("userId", "123"))

		logger.SetFieldValidation(&FieldValidationConfig{
			Mode:       FieldValidationWarn,
			Convention: NamingConventionSnakeCase,
		})
		if logger.GetFieldValidation() == nil {
			t.Error("Expected field validation to be set")
		}

		logger.SetFieldValidation(nil)
		if logger.GetFieldValidation() != nil {
			t.Error("Expected field validation to be nil after clearing")
		}
	})
}

// TestFieldValidationMode_String and TestFieldNamingConvention_String pin the
// enum String() methods including the unknown-value fallback.
func TestFieldValidationMode_String(t *testing.T) {
	assertEnumStringer(t, "FieldValidationMode", []stringerCase[FieldValidationMode]{
		{FieldValidationNone, "none"},
		{FieldValidationWarn, "warn"},
		{FieldValidationStrict, "strict"},
		{FieldValidationMode(99), "unknown"},
	}, FieldValidationMode.String)
}

func TestFieldNamingConvention_String(t *testing.T) {
	assertEnumStringer(t, "FieldNamingConvention", []stringerCase[FieldNamingConvention]{
		{NamingConventionAny, "any"},
		{NamingConventionSnakeCase, "snake_case"},
		{NamingConventionCamelCase, "camelCase"},
		{NamingConventionPascalCase, "PascalCase"},
		{NamingConventionKebabCase, "kebab-case"},
		{FieldNamingConvention(99), "unknown"},
	}, FieldNamingConvention.String)
}

// TestFieldValidationConfigDefaults pins the three shipped validation presets.
func TestFieldValidationConfigDefaults(t *testing.T) {
	t.Run("DefaultFieldValidationConfig", func(t *testing.T) {
		cfg := DefaultFieldValidationConfig()
		if cfg.Mode != FieldValidationNone {
			t.Errorf("Expected Mode FieldValidationNone, got %v", cfg.Mode)
		}
		if cfg.Convention != NamingConventionAny {
			t.Errorf("Expected Convention NamingConventionAny, got %v", cfg.Convention)
		}
		if !cfg.AllowCommonAbbreviations {
			t.Error("Expected AllowCommonAbbreviations to be true")
		}
		if !cfg.EnableSecurityValidation {
			t.Error("Expected EnableSecurityValidation to be true")
		}
	})

	t.Run("StrictSnakeCaseConfig", func(t *testing.T) {
		cfg := StrictSnakeCaseConfig()
		if cfg.Mode != FieldValidationStrict {
			t.Errorf("Expected Mode FieldValidationStrict, got %v", cfg.Mode)
		}
		if cfg.Convention != NamingConventionSnakeCase {
			t.Errorf("Expected Convention NamingConventionSnakeCase, got %v", cfg.Convention)
		}
	})

	t.Run("StrictCamelCaseConfig", func(t *testing.T) {
		cfg := StrictCamelCaseConfig()
		if cfg.Mode != FieldValidationStrict {
			t.Errorf("Expected Mode FieldValidationStrict, got %v", cfg.Mode)
		}
		if cfg.Convention != NamingConventionCamelCase {
			t.Errorf("Expected Convention NamingConventionCamelCase, got %v", cfg.Convention)
		}
	})
}

// ============================================================================
// VALIDATE FIELD KEY
// ============================================================================

// TestValidateFieldKeyTable pins ValidateFieldKey across every mode,
// convention, abbreviation toggle and security toggle (merged from the
// former TestFieldValidation non-logger subtests, TestValidateFieldKey,
// TestValidateFieldKey_Conventions, TestValidateFieldKey_AbbreviationToggle,
// TestValidateFieldKey_AnyConvention and
// TestValidateFieldKey_SecurityValidation). Logger-driven paths live in
// TestFieldValidationRuntime.
func TestValidateFieldKeyTable(t *testing.T) {
	t.Run("nil config returns nil", func(t *testing.T) {
		var cfg *FieldValidationConfig
		if err := cfg.ValidateFieldKey("any_key"); err != nil {
			t.Errorf("Expected nil error for nil config, got: %v", err)
		}
	})

	type keyCase struct {
		mode           FieldValidationMode
		convention     FieldNamingConvention
		allowAbbrev    bool
		enableSecurity bool
		key            string
		wantErr        bool
		wantErrContain string // required substring of the error, when wantErr
	}

	var tests []keyCase
	add := func(mode FieldValidationMode, conv FieldNamingConvention, abbrev, security, wantErr bool, keys ...string) {
		for _, key := range keys {
			tests = append(tests, keyCase{
				mode: mode, convention: conv,
				allowAbbrev: abbrev, enableSecurity: security,
				key: key, wantErr: wantErr,
			})
		}
	}
	addOne := func(mode FieldValidationMode, conv FieldNamingConvention, abbrev, security bool, key string, wantErr bool, contain string) {
		tests = append(tests, keyCase{
			mode: mode, convention: conv,
			allowAbbrev: abbrev, enableSecurity: security,
			key: key, wantErr: wantErr, wantErrContain: contain,
		})
	}

	// Warn mode: convention mismatches are still reported by ValidateFieldKey;
	// only the log call treats them as warnings. Abbreviation whitelist on.
	add(FieldValidationWarn, NamingConventionSnakeCase, true, false, false,
		"user_id", "first_name", "created_at", "id", "url")
	add(FieldValidationWarn, NamingConventionSnakeCase, true, false, true,
		"userId", "UserID", "user-id", "user__id", "_user_id", "user_id_")
	add(FieldValidationWarn, NamingConventionCamelCase, true, false, false,
		"userId", "firstName", "createdAt", "id", "url")
	add(FieldValidationWarn, NamingConventionCamelCase, true, false, true,
		"UserID", "user-id", "user__id")
	// The _id suffix whitelist bypasses the convention check in every convention.
	add(FieldValidationWarn, NamingConventionCamelCase, true, false, false, "user_id")
	add(FieldValidationWarn, NamingConventionPascalCase, true, false, false,
		"UserId", "FirstName", "CreatedAt", "ID", "URL", "user_id")
	add(FieldValidationWarn, NamingConventionPascalCase, true, false, true,
		"userId", "user-id", "user__id")
	add(FieldValidationWarn, NamingConventionKebabCase, true, false, false,
		"user-id", "first-name", "created-at", "id", "url", "user_id")
	add(FieldValidationWarn, NamingConventionKebabCase, true, false, true,
		"userId", "UserID", "user--id", "-user-id", "user-id-")
	addOne(FieldValidationWarn, NamingConventionSnakeCase, true, false, "", true, "empty")

	// None mode short-circuits everything.
	add(FieldValidationNone, NamingConventionSnakeCase, false, false, false,
		"userId", "user_id", "user-id", "UserID")
	add(FieldValidationNone, NamingConventionAny, true, true, false, "any_key") // DefaultFieldValidationConfig values

	// Any convention skips the convention check entirely.
	add(FieldValidationWarn, NamingConventionAny, false, false, false,
		"userId", "user_id", "user-id", "UserID")
	add(FieldValidationStrict, NamingConventionAny, false, false, false,
		"user_id", "userId", "UserId", "user-id", "ID", "URL")

	// Strict snake_case with the abbreviation whitelist on (StrictSnakeCaseConfig values).
	add(FieldValidationStrict, NamingConventionSnakeCase, true, true, false,
		"id", "ID", "url", "URL", "api", "API", "http", "user_id", "request_url",
		"first_name", "created_at", "user_id_123")
	add(FieldValidationStrict, NamingConventionSnakeCase, true, true, true,
		"UserID", "userId", "user-id", "_user_id", "user_id_", "user__id", "123_user")
	addOne(FieldValidationStrict, NamingConventionSnakeCase, true, true, "", true, "empty")
	// SECURITY: the whitelist must relax nothing — a suffix match whose prefix
	// breaks the delimiter rules (empty/leading/trailing/consecutive
	// separators, wrong separator) stays rejected (field_validation.go).
	add(FieldValidationStrict, NamingConventionSnakeCase, true, true, true,
		"user__url", "bad-url_id")

	// Strict camelCase with the abbreviation whitelist on (StrictCamelCaseConfig values).
	add(FieldValidationStrict, NamingConventionCamelCase, true, true, false,
		"userId", "firstName", "createdAt", "userID123", "user_id")
	add(FieldValidationStrict, NamingConventionCamelCase, true, true, true,
		"UserId", "user-id", "123user")
	addOne(FieldValidationStrict, NamingConventionCamelCase, true, true, "", true, "empty")

	// Strict PascalCase / kebab-case with the whitelist and security off.
	add(FieldValidationStrict, NamingConventionPascalCase, false, false, false,
		"UserId", "FirstName", "CreatedAt", "UserID123")
	add(FieldValidationStrict, NamingConventionPascalCase, false, false, true,
		"userId", "user_id", "User-Id")
	addOne(FieldValidationStrict, NamingConventionPascalCase, false, false, "", true, "empty")
	add(FieldValidationStrict, NamingConventionKebabCase, false, false, false,
		"user-id", "first-name", "created-at", "user-id-123")
	add(FieldValidationStrict, NamingConventionKebabCase, false, false, true,
		"UserID", "userId", "user_id", "-user-id", "user-id-", "user--id", "123-user")
	addOne(FieldValidationStrict, NamingConventionKebabCase, false, false, "", true, "empty")

	// Whitelist off: even exact abbreviations fail the convention check.
	add(FieldValidationStrict, NamingConventionSnakeCase, false, false, true, "ID", "URL", "API")

	// Security validation is mode-independent: it runs for Warn too, since only
	// None short-circuits before it.
	add(FieldValidationStrict, NamingConventionAny, false, true, true,
		"${env:PASSWORD}", "jndi:ldap://evil") // Log4Shell style / JNDI injection
	add(FieldValidationWarn, NamingConventionAny, false, true, true, "jndi:ldap://evil")

	// Security off: normal keys pass regardless.
	add(FieldValidationStrict, NamingConventionAny, false, false, false, "normal_key")

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%s/abbrev=%t/security=%t: %q",
			tt.convention, tt.mode, tt.allowAbbrev, tt.enableSecurity, tt.key), func(t *testing.T) {
			cfg := &FieldValidationConfig{
				Mode:                     tt.mode,
				Convention:               tt.convention,
				AllowCommonAbbreviations: tt.allowAbbrev,
				EnableSecurityValidation: tt.enableSecurity,
			}
			err := cfg.ValidateFieldKey(tt.key)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateFieldKey(%q) error = %v, wantErr %v", tt.key, err, tt.wantErr)
			}
			if err != nil && tt.wantErrContain != "" && !strings.Contains(err.Error(), tt.wantErrContain) {
				t.Errorf("ValidateFieldKey(%q) error = %v, want it to mention %q", tt.key, err, tt.wantErrContain)
			}
		})
	}
}

// TestIsCommonAbbreviation pins the abbreviation whitelist: exact matches in
// both cases, suffix matches, and non-abbreviations.
func TestIsCommonAbbreviation(t *testing.T) {
	tests := []struct {
		key      string
		expected bool
	}{
		// Exact matches
		{"id", true}, {"ID", true},
		{"url", true}, {"URL", true},
		{"uri", true}, {"URI", true},
		{"http", true}, {"HTTP", true},
		{"https", true}, {"HTTPS", true},
		{"api", true}, {"API", true},
		{"json", true}, {"JSON", true},
		{"xml", true}, {"XML", true},
		{"html", true}, {"HTML", true},
		{"sql", true}, {"SQL", true},
		{"ip", true}, {"IP", true},
		{"tcp", true}, {"TCP", true},
		{"udp", true}, {"UDP", true},
		{"ssl", true}, {"SSL", true},
		{"tls", true}, {"TLS", true},
		{"jwt", true}, {"JWT", true},
		{"oauth", true}, {"OAuth", true},
		// Suffixes (case-insensitive check)
		{"user_id", true},
		{"request_url", true},
		{"redirect_uri", true},
		{"client_ip", true},
		{"apiKey", false}, // not a suffix match, ends with "ey" not "_api"
		// Non-abbreviations
		{"username", false},
		{"password", false},
		{"firstName", false},
		{"random_key", false},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			if result := isCommonAbbreviation(tt.key); result != tt.expected {
				t.Errorf("isCommonAbbreviation(%q) = %v, want %v", tt.key, result, tt.expected)
			}
		})
	}
}

// ============================================================================
// ERROR FIELD CONSTRUCTORS
// ============================================================================

// TestErrorFieldConstructors pins Err/ErrWithKey/ErrWithStack, including the
// nil-error and stack-filtering contracts.
func TestErrorFieldConstructors(t *testing.T) {
	t.Run("Err with error", func(t *testing.T) {
		field := Err(errors.New("test error"))
		if field.Key != "error" || field.Get() != "test error" {
			t.Errorf("Err(error) = %q/%v, want error/test error", field.Key, field.Get())
		}
	})

	t.Run("Err with nil", func(t *testing.T) {
		field := Err(nil)
		if field.Key != "error" || field.Get() != nil {
			t.Errorf("Err(nil) = %q/%v, want error/<nil>", field.Key, field.Get())
		}
	})

	t.Run("ErrWithKey with custom key", func(t *testing.T) {
		field := ErrWithKey("custom_error", errors.New("test error"))
		if field.Key != "custom_error" || field.Get() != "test error" {
			t.Errorf("ErrWithKey(error) = %q/%v, want custom_error/test error", field.Key, field.Get())
		}
	})

	t.Run("ErrWithKey with nil error", func(t *testing.T) {
		field := ErrWithKey("custom_error", nil)
		if field.Key != "custom_error" || field.Get() != nil {
			t.Errorf("ErrWithKey(nil) = %q/%v, want custom_error/<nil>", field.Key, field.Get())
		}
	})

	t.Run("ErrWithStack captures stack trace", func(t *testing.T) {
		field := ErrWithStack(errors.New("test error"))
		if field.Key != "error" {
			t.Errorf("Expected key 'error', got %q", field.Key)
		}
		value, ok := field.Get().(string)
		if !ok {
			t.Fatalf("Expected string value, got %T", field.Get())
		}
		if !strings.Contains(value, "test error") {
			t.Errorf("Expected 'test error' in value, got %s", value)
		}
		if !strings.Contains(value, "Stack:") {
			t.Errorf("Expected stack trace in value, got %s", value)
		}
		// The trace filters dd-module frames by FUNCTION name (module-path
		// prefix), which works in every deployment layout — the former
		// file-path match never fired from the module cache. dd library
		// frames (structured.go, one frame below the caller) must be absent;
		// in-module callers such as this test are dd frames themselves, so
		// the first visible frame is the test runner.
		if strings.Contains(value, "structured.go") {
			t.Errorf("dd library frame leaked into stack: %s", value)
		}
		if !strings.Contains(value, "testing.go") {
			t.Errorf("expected a non-dd caller frame in stack, got %s", value)
		}
	})

	t.Run("ErrWithStack with nil error", func(t *testing.T) {
		field := ErrWithStack(nil)
		if field.Key != "error" || field.Get() != nil {
			t.Errorf("ErrWithStack(nil) = %q/%v, want error/<nil>", field.Key, field.Get())
		}
	})
}

// ============================================================================
// FIELD CONSTRUCTORS
// ============================================================================

// TestFieldConstructors pins the default key of every typed constructor.
func TestFieldConstructors(t *testing.T) {
	tests := []struct {
		name  string
		field Field
		key   string
	}{
		// String and basic types
		{"String", String("k", "v"), "k"},
		{"Int", Int("k", 42), "k"},
		{"Int8", Int8("k", 8), "k"},
		{"Int16", Int16("k", 16), "k"},
		{"Int32", Int32("k", 32), "k"},
		{"Int64", Int64("k", 64), "k"},
		{"Uint", Uint("k", 42), "k"},
		{"Uint8", Uint8("k", 8), "k"},
		{"Uint16", Uint16("k", 16), "k"},
		{"Uint32", Uint32("k", 32), "k"},
		{"Uint64", Uint64("k", 64), "k"},
		{"Bool", Bool("k", true), "k"},
		{"Float32", Float32("k", 3.14), "k"},
		{"Float64", Float64("k", 3.14), "k"},
		// Time types
		{"Duration", Duration("k", 5*time.Second), "k"},
		{"Time", Time("k", time.Now()), "k"},
		// Special types
		{"Any", Any("k", nil), "k"},
		{"Err", Err(nil), "error"},
		{"ErrWithValue", Err(errors.New("test error")), "error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.field.Key != tt.key {
				t.Errorf("Field key = %q, want %q", tt.field.Key, tt.key)
			}
		})
	}
}

// TestFieldConstructorsRender logs every typed constructor's field through a
// JSON logger and asserts the exact rendered value, not merely that some
// output appeared (the former TestFieldConstructorsWithLogging only checked
// the buffer was non-empty).
func TestFieldConstructorsRender(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Format = FormatJSON
	cfg.Level = LevelDebug
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	fixed := time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC)
	tests := []struct {
		name  string
		field Field
		want  string // exact JSON rendering of key and value
	}{
		{"Int", Int("v", 42), `"v":42`},
		{"Int8", Int8("v", 8), `"v":8`},
		{"Int16", Int16("v", 16), `"v":16`},
		{"Int32", Int32("v", 32), `"v":32`},
		{"Int64", Int64("v", 64), `"v":64`},
		{"Uint", Uint("v", 42), `"v":42`},
		{"Uint8", Uint8("v", 8), `"v":8`},
		{"Uint16", Uint16("v", 16), `"v":16`},
		{"Uint32", Uint32("v", 32), `"v":32`},
		{"Uint64", Uint64("v", 64), `"v":64`},
		{"Float32", Float32("v", 3.14), `"v":3.14`},
		{"Float64", Float64("v", 3.14159), `"v":3.14159`},
		{"Bool true", Bool("v", true), `"v":true`},
		{"Bool false", Bool("v", false), `"v":false`},
		{"String", String("v", "value"), `"v":"value"`},
		{"Duration", Duration("v", 5*time.Second), `"v":"5s"`},
		{"Time", Time("v", fixed), `"v":"2024-01-15T10:30:00Z"`}, // RFC3339Nano, zero nanos trimmed
		{"Err", Err(errors.New("test")), `"error":"test"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf.Reset()
			logger.InfoWith("render", tt.field)
			if !strings.Contains(buf.String(), tt.want) {
				t.Errorf("%s rendered output %s, want substring %s", tt.name, buf.String(), tt.want)
			}
		})
	}
}

// TestEdgeShapedFields consolidates the edge-shaped-field cases that used to
// be several near-identical functions (nil value / empty key / no fields /
// 1000-char key / very large field count): each row must log its message and
// any well-formed companion field without derailing the pipeline.
func TestEdgeShapedFields(t *testing.T) {
	cases := []struct {
		name   string
		msg    string
		fields []Field
		extra  string // additional substring expected in the output, "" for none
	}{
		{"nil field value", "nil test",
			[]Field{Any("nil_value", nil), String("string_value", "test")},
			"string_value=test"},
		{"empty field key", "empty key test",
			[]Field{String("", "value_with_empty_key"), String("valid_key", "valid_value")},
			"valid_key=valid_value"},
		{"no fields", "message", nil, ""},
		{"very long field name", "message",
			[]Field{String(strings.Repeat("a", 1000), "value")},
			""},
		{"very large field count", "many fields",
			func() []Field {
				fields := make([]Field, 1000)
				for i := range fields {
					fields[i] = Int(fmt.Sprintf("field_%d", i), i)
				}
				return fields
			}(),
			"field_999"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			cfg := DefaultConfig()
			cfg.Targets = []OutputTarget{CustomOutput(&buf)}
			cfg.Level = LevelInfo
			logger, err := New(cfg)
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}
			defer func() { _ = logger.Close() }() // best-effort cleanup

			logger.InfoWith(tc.msg, tc.fields...)

			output := buf.String()
			if !strings.Contains(output, tc.msg) {
				t.Errorf("output %q should contain message %q", output, tc.msg)
			}
			if tc.extra != "" && !strings.Contains(output, tc.extra) {
				t.Errorf("output %q should contain %q", output, tc.extra)
			}
		})
	}
}

// ============================================================================
// COMPLEX TYPES IN FIELDS
// ============================================================================

// TestStructuredLoggingComplexTypes pins Any() fields holding slices, maps,
// structs and times rendering as JSON.
func TestStructuredLoggingComplexTypes(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	t.Run("SliceInField", func(t *testing.T) {
		buf.Reset()
		logger.InfoWith("Users", Any("names", []string{"alice", "bob"}))
		if !strings.Contains(buf.String(), `["alice","bob"]`) {
			t.Errorf("Field with slice should format as JSON, got: %s", buf.String())
		}
	})

	t.Run("MapInField", func(t *testing.T) {
		buf.Reset()
		logger.InfoWith("Config", Any("config", map[string]int{"port": 8080}))
		output := buf.String()
		if !strings.Contains(output, `{"port":8080}`) && !strings.Contains(output, `"port":8080`) {
			t.Errorf("Field with map should format as JSON, got: %s", output)
		}
	})

	t.Run("StructInField", func(t *testing.T) {
		buf.Reset()
		type User struct {
			Name string `json:"name"`
			Age  int    `json:"age"`
		}
		logger.InfoWith("User", Any("user", User{Name: "John", Age: 30}))
		output := buf.String()
		if !strings.Contains(output, `"name"`) && !strings.Contains(output, `"age"`) {
			t.Errorf("Field with struct should format as JSON, got: %s", output)
		}
	})

	t.Run("TimeInField", func(t *testing.T) {
		buf.Reset()
		logger.InfoWith("Timestamp", Any("time", time.Now()))
		if len(buf.String()) == 0 {
			t.Error("Time field should produce output")
		}
	})
}

// ============================================================================
// ENTRY FIELD MERGE
// ============================================================================

// TestFieldMergeLargePath pins the >20-field merge path through a real entry.
func TestFieldMergeLargePath(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	// Create enough fields to trigger mergeFieldSlicesLarge (>20 fields)
	existing := make([]Field, 25)
	for i := range existing {
		existing[i] = Int(fmt.Sprintf("existing_%d", i), i)
	}

	entry := logger.WithFields(existing...)
	newFields := make([]Field, 10)
	for i := range newFields {
		newFields[i] = String(fmt.Sprintf("new_%d", i), "value")
	}

	entry.InfoWith("large merge", newFields...)

	if !strings.Contains(buf.String(), "large merge") {
		t.Error("Should contain message")
	}
}

// TestFieldMergeOverride pins per-call fields overriding entry fields.
func TestFieldMergeOverride(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelInfo
	cfg.Format = FormatJSON
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	entry := logger.WithFields(String("key", "original"))
	entry.InfoWith("override test", String("key", "overridden"))

	output := buf.String()
	var data map[string]any
	if err := json.Unmarshal([]byte(output), &data); err != nil {
		t.Fatalf("Invalid JSON: %v", err)
	}

	if !strings.Contains(output, "overridden") {
		t.Error("Overridden value should appear in output")
	}
}
