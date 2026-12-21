package dd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

// TestOutputTypeConstructors pins the OutputTarget constructor defaults.
func TestOutputTypeConstructors(t *testing.T) {
	t.Run("ConsoleOutput", func(t *testing.T) {
		target := ConsoleOutput()
		if target.Type != OutputConsole {
			t.Errorf("ConsoleOutput().Type = %d, want %d", target.Type, OutputConsole)
		}
	})

	t.Run("FileOutput defaults", func(t *testing.T) {
		target := FileOutput("test.log")
		if target.Type != OutputFile {
			t.Errorf("FileOutput().Type = %d, want %d", target.Type, OutputFile)
		}
		if target.Path != "test.log" {
			t.Errorf("FileOutput().Path = %q, want %q", target.Path, "test.log")
		}
		if target.MaxSizeMB != DefaultMaxSizeMB {
			t.Errorf("FileOutput().MaxSizeMB = %d, want %d", target.MaxSizeMB, DefaultMaxSizeMB)
		}
		if target.MaxBackups != DefaultMaxBackups {
			t.Errorf("FileOutput().MaxBackups = %d, want %d", target.MaxBackups, DefaultMaxBackups)
		}
		if target.MaxAge != DefaultMaxAge {
			t.Errorf("FileOutput().MaxAge = %v, want %v", target.MaxAge, DefaultMaxAge)
		}
	})

	t.Run("CustomOutput", func(t *testing.T) {
		var buf bytes.Buffer
		target := CustomOutput(&buf)
		if target.Type != OutputCustom {
			t.Errorf("CustomOutput().Type = %d, want %d", target.Type, OutputCustom)
		}
		if target.Writer != &buf {
			t.Error("CustomOutput().Writer should be the provided writer")
		}
	})
}

// TestConfigValidationTable pins Config validation at New() across level,
// format and time-format boundaries (merged from the former
// TestTimeFormatValidation, TestLogLevelBoundaries and
// TestLogFormatBoundaries); the SetLevel parity subtest keeps the runtime
// level-boundary coverage.
func TestConfigValidationTable(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{"level debug", func(c *Config) { c.Level = LevelDebug }, false},
		{"level info", func(c *Config) { c.Level = LevelInfo }, false},
		{"level warn", func(c *Config) { c.Level = LevelWarn }, false},
		{"level error", func(c *Config) { c.Level = LevelError }, false},
		{"level fatal", func(c *Config) { c.Level = LevelFatal }, false},
		{"level below range", func(c *Config) { c.Level = LevelDebug - 1 }, true},
		{"level above range", func(c *Config) { c.Level = LevelFatal + 1 }, true},
		{"level far above", func(c *Config) { c.Level = LogLevel(99) }, true},
		{"format text", func(c *Config) { c.Format = FormatText }, false},
		{"format json", func(c *Config) { c.Format = FormatJSON }, false},
		{"format below range", func(c *Config) { c.Format = LogFormat(-1) }, true},
		{"format invalid", func(c *Config) { c.Format = LogFormat(99) }, true},
		// Any Go layout is accepted; validation happens at format time.
		{"time format empty", func(c *Config) { c.TimeFormat = "" }, false},
		{"time format RFC3339", func(c *Config) { c.TimeFormat = "2006-01-02T15:04:05Z07:00" }, false},
		{"time format date only", func(c *Config) { c.TimeFormat = "2006-01-02" }, false},
		{"time format kitchen", func(c *Config) { c.TimeFormat = "3:04PM" }, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.mutate(&cfg)
			logger, err := New(cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil {
				defer func() { _ = logger.Close() }() // best-effort cleanup
			}
		})
	}

	// SetLevel must reject exactly the levels New() rejects.
	t.Run("SetLevel boundaries", func(t *testing.T) {
		tests := []struct {
			name    string
			level   LogLevel
			wantErr bool
		}{
			{"min valid", LevelDebug, false},
			{"fatal", LevelFatal, false},
			{"below range", LevelDebug - 1, true},
			{"above range", LevelFatal + 1, true},
			{"far above", LogLevel(99), true},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				logger, err := New(DefaultConfig())
				if err != nil {
					t.Fatalf("New() error: %v", err)
				}
				defer func() { _ = logger.Close() }() // best-effort cleanup
				if err := logger.SetLevel(tt.level); (err != nil) != tt.wantErr {
					t.Errorf("SetLevel(%d) error = %v, wantErr %v", tt.level, err, tt.wantErr)
				}
			})
		}
	})
}

// TestConfigBuildWithMultipleOutputs pins multi-target fan-out through New().
func TestConfigBuildWithMultipleOutputs(t *testing.T) {
	var buf1, buf2 bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf1), CustomOutput(&buf2)}
	cfg.Level = LevelInfo

	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.Info("test")

	if buf1.Len() == 0 || buf2.Len() == 0 {
		t.Error("Message should be written to all outputs")
	}
}

// TestWriterConfigValidateTable pins FileWriterConfig.Validate and
// BufferedWriterConfig.Validate across defaults, custom values and the limit
// rejections (merged from the former TestFileWriterConfigValidation and
// TestBufferedWriterConfigValidation, plus the oversize rows that used to
// live only in writers_test.go).
func TestWriterConfigValidateTable(t *testing.T) {
	tests := []struct {
		name     string
		validate func() error
		wantErr  error // sentinel to match via errors.Is
		wantFail bool  // an error is expected but no sentinel exists
	}{
		{"file default", func() error { return DefaultFileWriterConfig().Validate() }, nil, false},
		{"file valid custom", func() error { return (FileWriterConfig{MaxSizeMB: 10, MaxBackups: 5}).Validate() }, nil, false},
		{"file max size too large", func() error { return (FileWriterConfig{MaxSizeMB: maxFileSizeMB + 1}).Validate() }, ErrMaxSizeExceeded, false},
		{"file max backups too large", func() error { return (FileWriterConfig{MaxBackups: maxBackupCount + 1}).Validate() }, ErrMaxBackupsExceeded, false},
		{"buffered default", func() error { return DefaultBufferedWriterConfig().Validate() }, nil, false},
		{"buffered valid custom", func() error { return (BufferedWriterConfig{BufferSize: 4096, FlushTime: time.Second}).Validate() }, nil, false},
		{"buffered negative buffer size", func() error { return (BufferedWriterConfig{BufferSize: -1}).Validate() }, nil, true},
		{"buffered negative flush time", func() error { return (BufferedWriterConfig{FlushTime: -1 * time.Second}).Validate() }, nil, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.validate()
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("Validate() error = %v, want %v", err, tt.wantErr)
				}
			case tt.wantFail:
				if err == nil {
					t.Error("Validate() = nil, want error")
				}
			default:
				if err != nil {
					t.Errorf("Validate() = %v, want nil", err)
				}
			}
		})
	}
}

// TestJSONOptionsCustomization pins custom JSON field names and pretty
// printing end to end.
func TestJSONOptionsCustomization(t *testing.T) {
	var buf bytes.Buffer
	config := DefaultConfig()
	config.Level = LevelInfo
	config.Format = FormatJSON
	config.Targets = []OutputTarget{CustomOutput(&buf)}
	config.JSON = &JSONOptions{
		PrettyPrint: true,
		Indent:      "  ",
		FieldNames: &JSONFieldNames{
			Timestamp: "time",
			Level:     "severity",
			Message:   "msg",
			Fields:    "data",
		},
	}
	logger, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.InfoWith("test", String("key", "value"))
	output := buf.String()

	var jsonData map[string]any
	if err := json.Unmarshal([]byte(output), &jsonData); err != nil {
		t.Fatalf("Output is not valid JSON: %v", err)
	}

	// Check for custom field names
	if jsonData["time"] == nil && jsonData["timestamp"] != nil {
		t.Error("Custom timestamp field name 'time' not applied")
	}
	if jsonData["severity"] == nil && jsonData["level"] != nil {
		t.Error("Custom level field name 'severity' not applied")
	}
	if jsonData["msg"] == nil && jsonData["message"] != nil {
		t.Error("Custom message field name 'msg' not applied")
	}

	// At least verify the message was logged
	if jsonData["message"] == nil && jsonData["msg"] == nil {
		t.Error("Should have some message field")
	}
}

// TestConfigClone pins Config.Clone in full: value preservation across a
// fully populated config, slice deep-copy independence in both directions,
// the shared-pointer contract for FieldValidation, and nil-receiver /
// nil-optional handling (merged from the former TestBuilderConfigClone and
// TestConfigCloneIndependence).
func TestConfigClone(t *testing.T) {
	t.Run("preserves populated fields", func(t *testing.T) {
		original := &Config{
			Level:         LevelDebug,
			Format:        FormatJSON,
			TimeFormat:    time.RFC3339Nano,
			IncludeTime:   false,
			IncludeLevel:  false,
			FullPath:      true,
			DynamicCaller: true,
			Targets: []OutputTarget{
				{
					Type:       OutputFile,
					Path:       "test.log",
					MaxSizeMB:  50,
					MaxBackups: 10,
					MaxAge:     24 * time.Hour,
					Compress:   true,
				},
				{Type: OutputCustom, Writer: io.Discard},
				{Type: OutputCustom, Writer: os.Stdout},
			},
			JSON: &JSONOptions{
				PrettyPrint: true,
				Indent:      "    ",
				FieldNames: &JSONFieldNames{
					Timestamp: "ts",
					Level:     "lvl",
					Caller:    "src",
					Message:   "msg",
					Fields:    "data",
				},
			},
			Security: &SecurityConfig{
				MaxMessageSize:  1000,
				MaxWriters:      50,
				SensitiveFilter: NewSensitiveDataFilter(),
			},
			FieldValidation: &FieldValidationConfig{
				Mode: FieldValidationStrict,
			},
			Sampling: &SamplingConfig{
				Enabled:    true,
				Initial:    100,
				Thereafter: 10,
				Tick:       time.Minute,
			},
			ContextExtractors: []ContextExtractor{
				func(_ context.Context) []Field { return nil },
			},
			Hooks: func() *HookRegistry {
				r := NewHookRegistry()
				r.Add(HookBeforeLog, func(_ context.Context, _ *HookContext) error { return nil })
				return r
			}(),
			Audit: &AuditConfig{Enabled: true, BufferSize: 100},
		}

		cloned := original.Clone()

		// Every scalar and nested struct must carry over.
		if cloned.Level != original.Level {
			t.Error("Level mismatch")
		}
		if cloned.Format != original.Format {
			t.Error("Format mismatch")
		}
		if cloned.TimeFormat != original.TimeFormat {
			t.Error("TimeFormat mismatch")
		}
		if cloned.IncludeTime != original.IncludeTime {
			t.Error("IncludeTime mismatch")
		}
		if cloned.IncludeLevel != original.IncludeLevel {
			t.Error("IncludeLevel mismatch")
		}
		if cloned.FullPath != original.FullPath {
			t.Error("FullPath mismatch")
		}
		if cloned.DynamicCaller != original.DynamicCaller {
			t.Error("DynamicCaller mismatch")
		}
		if len(cloned.Targets) != 3 || cloned.Targets[0].Path != "test.log" ||
			cloned.Targets[0].MaxSizeMB != 50 || cloned.Targets[0].MaxBackups != 10 {
			t.Error("Targets not cloned properly")
		}
		if cloned.JSON == nil || !cloned.JSON.PrettyPrint || cloned.JSON.Indent != "    " {
			t.Error("JSON config not cloned properly")
		}
		if cloned.JSON.FieldNames == nil || cloned.JSON.FieldNames.Timestamp != "ts" ||
			cloned.JSON.FieldNames.Caller != "src" {
			t.Error("JSON FieldNames not cloned properly")
		}
		if cloned.Security == nil || cloned.Security.MaxMessageSize != 1000 || cloned.Security.MaxWriters != 50 {
			t.Error("Security config not cloned properly")
		}
		if cloned.Sampling == nil || !cloned.Sampling.Enabled || cloned.Sampling.Thereafter != 10 {
			t.Error("Sampling config not cloned properly")
		}
		if len(cloned.ContextExtractors) != 1 {
			t.Error("ContextExtractors not cloned properly")
		}
		if cloned.Hooks == nil || cloned.Hooks.count() != 1 {
			t.Error("Hooks not cloned properly")
		}
		if cloned.Audit == nil || cloned.Audit.BufferSize != 100 || !cloned.Audit.Enabled {
			t.Error("Audit config not cloned properly")
		}
	})

	t.Run("independent from original", func(t *testing.T) {
		original := DefaultConfig()
		original.Targets = []OutputTarget{FileOutput("orig.log"), CustomOutput(&bytes.Buffer{})}
		original.JSON = &JSONOptions{
			PrettyPrint: true,
			Indent:      "\t",
			FieldNames:  &JSONFieldNames{Timestamp: "ts", Level: "lvl", Message: "msg", Fields: "data"},
		}
		original.Sampling = &SamplingConfig{Enabled: true, Initial: 1, Thereafter: 2, Tick: time.Second}
		original.ContextExtractors = []ContextExtractor{
			func(_ context.Context) []Field { return nil },
		}

		cloned := original.Clone()

		// Mutating the clone must not touch the original.
		cloned.Level = LevelFatal
		cloned.IncludeLevel = false
		cloned.Targets[0].Path = "clone.log"
		cloned.Targets = append(cloned.Targets, ConsoleOutput())
		cloned.JSON.FieldNames.Message = "mutated"
		cloned.JSON.Indent = "--"
		cloned.Sampling.Initial = 99
		cloned.ContextExtractors = append(cloned.ContextExtractors,
			func(_ context.Context) []Field { return nil })

		if original.Level != LevelInfo {
			t.Errorf("Clone shares Level with original: %v", original.Level)
		}
		if !original.IncludeLevel {
			t.Error("Clone shares IncludeLevel with original")
		}
		if original.Targets[0].Path != "orig.log" || len(original.Targets) != 2 {
			t.Errorf("Clone shares Targets with original: %v", original.Targets)
		}
		if original.JSON.FieldNames.Message != "msg" || original.JSON.Indent != "\t" {
			t.Errorf("Clone shares JSONOptions with original: %+v", original.JSON)
		}
		if original.Sampling.Initial != 1 {
			t.Error("Clone shares Sampling with original")
		}
		if len(original.ContextExtractors) != 1 {
			t.Errorf("Clone shares the ContextExtractors backing array: %d extractors", len(original.ContextExtractors))
		}

		// And the reverse direction: mutating the original leaves the clone unchanged.
		original.Level = LevelWarn
		original.Targets[0].MaxSizeMB = 1
		original.JSON.FieldNames.Timestamp = "orig-ts"
		if cloned.Level != LevelFatal {
			t.Errorf("Clone should keep its own Level %d, got %v", LevelFatal, cloned.Level)
		}
		if cloned.Targets[0].MaxSizeMB != DefaultMaxSizeMB {
			t.Errorf("Clone Targets[0].MaxSizeMB = %d, want %d (unchanged by the original's mutation)",
				cloned.Targets[0].MaxSizeMB, DefaultMaxSizeMB)
		}
		if cloned.JSON.FieldNames.Timestamp != "ts" {
			t.Errorf("Clone FieldNames.Timestamp = %q, want %q", cloned.JSON.FieldNames.Timestamp, "ts")
		}
	})

	t.Run("derive two configs", func(t *testing.T) {
		base := DefaultConfig()
		base.Format = FormatJSON

		appCfg := base.Clone()
		appTarget := FileOutput("logs/app.log")
		appTarget.MaxSizeMB = 100
		appCfg.Targets = []OutputTarget{appTarget}

		errCfg := base.Clone()
		errTarget := FileOutput("logs/error.log")
		errTarget.MaxSizeMB = 50
		errCfg.Targets = []OutputTarget{errTarget}
		errCfg.Level = LevelError

		if appCfg.Targets[0].MaxSizeMB != 100 {
			t.Error("App config MaxSizeMB should be 100")
		}
		if errCfg.Targets[0].MaxSizeMB != 50 {
			t.Error("Error config MaxSizeMB should be 50")
		}
		if errCfg.Level != LevelError {
			t.Error("Error config Level should be LevelError")
		}
	})

	t.Run("nil receiver returns zero config", func(t *testing.T) {
		var nilCfg *Config
		cloned := nilCfg.Clone()
		if cloned.Level != 0 || cloned.Format != 0 || cloned.Targets != nil {
			t.Errorf("(*Config)(nil).Clone() = %+v, want zero Config", cloned)
		}
	})

	t.Run("nil optional fields stay nil", func(t *testing.T) {
		original := &Config{
			Level:  LevelInfo,
			Format: FormatText,
		}

		cloned := original.Clone()

		if cloned.Targets != nil {
			t.Error("Cloned Targets should be nil")
		}
		if cloned.JSON != nil {
			t.Error("Cloned JSON should be nil")
		}
		if cloned.Security != nil {
			t.Error("Cloned Security should be nil")
		}
		if cloned.Sampling != nil {
			t.Error("Cloned Sampling should be nil")
		}
		if cloned.FieldValidation != nil {
			t.Error("Cloned FieldValidation should be nil")
		}
		if cloned.Hooks != nil {
			t.Error("Cloned Hooks should be nil")
		}
		if cloned.Audit != nil {
			t.Error("Cloned Audit should be nil")
		}
		if cloned.ContextExtractors != nil {
			t.Error("Cloned ContextExtractors should be nil")
		}
	})

	t.Run("field validation shared by contract", func(t *testing.T) {
		original := DefaultConfig()
		original.FieldValidation = &FieldValidationConfig{
			Mode:       FieldValidationStrict,
			Convention: NamingConventionSnakeCase,
		}

		cloned := original.Clone()

		// FieldValidationConfig is SHARED by pointer contract: Clone deep-copies
		// data slices, not the validation config pointer.
		if original.FieldValidation != cloned.FieldValidation {
			t.Error("Clone should share the FieldValidation pointer (contract), got separate copies")
		}
	})

	t.Run("hooks registry cloned", func(t *testing.T) {
		original := DefaultConfig()
		original.Hooks = NewHookRegistry()
		original.Hooks.Add(HookBeforeLog, func(_ context.Context, _ *HookContext) error { return nil })

		cloned := original.Clone()

		if cloned.Hooks == nil || cloned.Hooks.count() != 1 {
			t.Fatalf("Clone should carry its own registry with 1 hook, got %+v", cloned.Hooks)
		}

		// Removing the hook from the original must leave the clone's copy intact.
		original.Hooks.Remove(HookBeforeLog)
		if original.Hooks.count() != 0 {
			t.Errorf("Remove did not clear the original registry: %d hooks", original.Hooks.count())
		}
		if cloned.Hooks.count() != 1 {
			t.Error("Mutating the original registry leaked into the clone")
		}

		// Adding to the original afterwards must not leak into the clone either.
		original.Hooks.Add(HookOnFilter, func(_ context.Context, _ *HookContext) error { return nil })
		if cloned.Hooks.count() != 1 {
			t.Errorf("Clone registry saw the original's new hook: %d hooks", cloned.Hooks.count())
		}
	})

	t.Run("audit config cloned", func(t *testing.T) {
		original := DefaultConfig()
		original.Audit = &AuditConfig{Enabled: true, BufferSize: 100, JSONFormat: true}

		cloned := original.Clone()

		// Mutate the clone; the original must keep its values.
		cloned.Audit.BufferSize = 999
		cloned.Audit.Enabled = false
		if original.Audit.BufferSize != 100 || !original.Audit.Enabled {
			t.Errorf("Clone shares AuditConfig with original: %+v", original.Audit)
		}

		// And the reverse direction.
		original.Audit.BufferSize = 7
		if cloned.Audit.BufferSize != 999 {
			t.Errorf("Clone Audit.BufferSize = %d, want 999", cloned.Audit.BufferSize)
		}

		// A nil Audit stays nil.
		noneCfg := DefaultConfig()
		if none := noneCfg.Clone().Audit; none != nil {
			t.Error("Clone should keep a nil Audit nil")
		}
	})
}

// TestConfigRejectsDuplicateJSONFieldNames pins the JSON field-name collision
// validation: after default-filling, two members resolving to the same name
// would emit duplicate JSON keys — strict consumers reject the line and lenient
// ones silently drop one value — so the config must be rejected up front.
func TestConfigRejectsDuplicateJSONFieldNames(t *testing.T) {
	tests := []struct {
		name      string
		fieldName string
	}{
		{"message collides with fields", "fields"},
		{"timestamp collides with level", "level"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := JSONConfig()
			cfg.JSON.FieldNames.Message = tt.fieldName
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() accepted colliding JSON field name %q", tt.fieldName)
			}
			// The same collision must fail the full New() path, not just Validate.
			if _, err := New(cfg); err == nil {
				t.Fatalf("New() accepted colliding JSON field name %q", tt.fieldName)
			}
		})
	}

	t.Run("distinct custom names are accepted", func(t *testing.T) {
		cfg := JSONConfig()
		cfg.JSON.FieldNames.Message = "msg"
		cfg.JSON.FieldNames.Fields = "attrs"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() rejected distinct custom names: %v", err)
		}
	})
}
