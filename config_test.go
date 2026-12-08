package dd

import (
	"bytes"
	"encoding/json"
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

// TestTimeFormatValidation pins the Config-level rule that any Go layout is
// accepted (validation happens at format time, not construction).
func TestTimeFormatValidation(t *testing.T) {
	tests := []struct {
		name    string
		format  string
		wantErr bool
	}{
		{"empty format is valid", "", false},
		{"RFC3339", "2006-01-02T15:04:05Z07:00", false},
		{"date only", "2006-01-02", false},
		{"kitchen time", "3:04PM", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.TimeFormat = tt.format
			if _, err := New(cfg); (err != nil) != tt.wantErr {
				t.Errorf("New(TimeFormat=%q) error = %v, wantErr %v", tt.format, err, tt.wantErr)
			}
		})
	}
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

// ============================================================================
// LEVEL / FORMAT VALIDATION BOUNDARIES
// ============================================================================

// TestLogLevelBoundaries pins level validation at New() and SetLevel.
func TestLogLevelBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		level   LogLevel
		wantErr bool
	}{
		{"MinValid_LevelDebug", LevelDebug, false},
		{"LevelInfo", LevelInfo, false},
		{"LevelWarn", LevelWarn, false},
		{"LevelError", LevelError, false},
		{"LevelFatal", LevelFatal, false},
		{"NegativeOne", LogLevel(-1), true},
		{"TooHigh_99", LogLevel(99), true},
	}

	for _, tt := range tests {
		t.Run(tt.name+"_SetLevel", func(t *testing.T) {
			logger, err := New(DefaultConfig())
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}
			defer func() { _ = logger.Close() }() // best-effort cleanup
			if err := logger.SetLevel(tt.level); (err != nil) != tt.wantErr {
				t.Errorf("SetLevel(%d) error = %v, wantErr %v", tt.level, err, tt.wantErr)
			}
		})

		t.Run(tt.name+"_New", func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Level = tt.level
			if _, err := New(cfg); (err != nil) != tt.wantErr {
				t.Errorf("New(Level=%d) error = %v, wantErr %v", tt.level, err, tt.wantErr)
			}
		})
	}
}

// TestLogFormatBoundaries pins format validation at New().
func TestLogFormatBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		format  LogFormat
		wantErr bool
	}{
		{"FormatText", FormatText, false},
		{"FormatJSON", FormatJSON, false},
		{"Invalid_NegativeOne", LogFormat(-1), true},
		{"Invalid_99", LogFormat(99), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Format = tt.format
			if _, err := New(cfg); (err != nil) != tt.wantErr {
				t.Errorf("New(Format=%d) error = %v, wantErr %v", tt.format, err, tt.wantErr)
			}
		})
	}
}

// ============================================================================
// WRITER CONFIG VALIDATE
// ============================================================================

// TestFileWriterConfigValidation pins FileWriterConfig.Validate on default
// and custom values.
func TestFileWriterConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     FileWriterConfig
		wantErr bool
	}{
		{"Default", DefaultFileWriterConfig(), false},
		{"ValidCustom", FileWriterConfig{MaxSizeMB: 10, MaxBackups: 5}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Validate(); (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestBufferedWriterConfigValidation pins BufferedWriterConfig.Validate,
// including the negative-value rejections.
func TestBufferedWriterConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     BufferedWriterConfig
		wantErr bool
	}{
		{"Default", DefaultBufferedWriterConfig(), false},
		{"NegativeBufferSize", BufferedWriterConfig{BufferSize: -1}, true},
		{"NegativeFlushTime", BufferedWriterConfig{FlushTime: -1 * time.Second}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Validate(); (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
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

// TestConfigCloneIndependence pins Clone's deep copy: mutating the clone's
// slices/maps must not touch the original (and vice versa).
func TestConfigCloneIndependence(t *testing.T) {
	original := DefaultConfig()
	original.Targets = []OutputTarget{FileOutput("orig.log"), CustomOutput(&bytes.Buffer{})}
	original.JSON = &JSONOptions{
		PrettyPrint: true,
		Indent:      "\t",
		FieldNames:  &JSONFieldNames{Timestamp: "ts", Level: "lvl", Message: "msg", Fields: "data"},
	}
	original.FieldValidation = &FieldValidationConfig{
		Mode:       FieldValidationStrict,
		Convention: NamingConventionSnakeCase,
	}
	original.Sampling = &SamplingConfig{Enabled: true, Initial: 1, Thereafter: 2, Tick: time.Second}

	cloned := original.Clone()

	// Mutate the clone's reference-typed fields.
	cloned.Targets[0].Path = "clone.log"
	cloned.Targets = append(cloned.Targets, ConsoleOutput())
	cloned.JSON.FieldNames.Message = "mutated"
	cloned.JSON.Indent = "--"
	cloned.Sampling.Initial = 99

	if original.Targets[0].Path != "orig.log" || len(original.Targets) != 2 {
		t.Errorf("Clone shares Targets with original: %v", original.Targets)
	}
	if original.JSON.FieldNames.Message != "msg" || original.JSON.Indent != "\t" {
		t.Errorf("Clone shares JSONOptions with original: %+v", original.JSON)
	}
	if original.Sampling.Initial != 1 {
		t.Errorf("Clone shares Sampling with original")
	}

	// FieldValidationConfig and the callback fields are SHARED pointers by
	// contract: Clone deep-copies data slices (Targets/JSON/Sampling), not
	// function values or the validation config pointer.
	if original.FieldValidation != cloned.FieldValidation {
		t.Errorf("Clone should share the FieldValidation pointer (contract), got separate copies")
	}

	// Nil receiver returns the zero config.
	var nilCfg *Config
	if got := nilCfg.Clone(); got.Level != 0 || got.Targets != nil {
		t.Errorf("(*Config)(nil).Clone() = %+v, want zero Config", got)
	}
}
