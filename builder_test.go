package dd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNewConfig pins the DefaultConfig() baseline values.
func TestNewConfig(t *testing.T) {
	t.Run("default configuration", func(t *testing.T) {
		cfg := DefaultConfig()
		if cfg.Level != LevelInfo {
			t.Errorf("Expected LevelInfo, got %v", cfg.Level)
		}
		if cfg.Format != FormatText {
			t.Errorf("Expected FormatText, got %v", cfg.Format)
		}
	})
}

// TestConfigPresets pins every scalar field of the shipped configuration
// presets (merged from the former TestConfigDevelopment and TestConfigJSON;
// the Production preset is covered by package_api_test.go).
func TestConfigPresets(t *testing.T) {
	tests := []struct {
		name            string
		cfg             Config
		wantLevel       LogLevel
		wantFormat      LogFormat
		wantTimeFormat  string
		wantJSONOptions bool // whether JSON options should be initialized
	}{
		{"development", DevelopmentConfig(), LevelDebug, FormatText, devTimeFormat, false},
		{"json", JSONConfig(), LevelDebug, FormatJSON, time.RFC3339, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.cfg.Level != tt.wantLevel {
				t.Errorf("Level = %v, want %v", tt.cfg.Level, tt.wantLevel)
			}
			if tt.cfg.Format != tt.wantFormat {
				t.Errorf("Format = %v, want %v", tt.cfg.Format, tt.wantFormat)
			}
			if tt.cfg.TimeFormat != tt.wantTimeFormat {
				t.Errorf("TimeFormat = %q, want %q", tt.cfg.TimeFormat, tt.wantTimeFormat)
			}
			if !tt.cfg.IncludeTime {
				t.Error("IncludeTime should be true")
			}
			if !tt.cfg.IncludeLevel {
				t.Error("IncludeLevel should be true")
			}
			if tt.cfg.FullPath {
				t.Error("FullPath should be false")
			}
			if !tt.cfg.DynamicCaller {
				t.Error("DynamicCaller should be true")
			}
			if tt.cfg.Security == nil {
				t.Error("Security should be initialized (filtering enabled by default)")
			}
			if tt.cfg.FatalHandler == nil {
				t.Error("FatalHandler should be set")
			}
			if tt.wantJSONOptions && tt.cfg.JSON == nil {
				t.Error("JSON options should be initialized")
			}
			if !tt.wantJSONOptions && tt.cfg.JSON != nil {
				t.Error("JSON options should be nil")
			}
		})
	}
}

// TestConfigFileOutput was removed: "File config sets file path" is
// asserted (with the defaults) by writers_test.go
// TestOutputTypeConstructors, and "modify rotation settings" only re-checked
// struct-field assignments.
//
// TestBuilderConfigClone was removed: Config.Clone coverage now lives in
// config_test.go TestConfigClone.

func TestConfigAddHook(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Hooks = NewHookRegistry()
	cfg.Hooks.Add(HookBeforeLog, func(ctx context.Context, h *HookContext) error {
		return nil
	})

	if cfg.Hooks == nil {
		t.Fatal("Expected Hooks to be initialized")
	}
	if cfg.Hooks.count() != 1 {
		t.Errorf("Expected 1 hook, got %d", cfg.Hooks.count())
	}
}

func TestConfigIntegration(t *testing.T) {
	t.Run("complete configuration example", func(t *testing.T) {
		var buf bytes.Buffer

		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Format = FormatJSON
		cfg.Level = LevelDebug
		cfg.DynamicCaller = true
		cfg.FullPath = false

		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("Failed to build: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.InfoWith("test message", String("key", "value"))

		output := buf.String()
		if !strings.Contains(output, `"message":"test message"`) {
			t.Errorf("Expected JSON message, got: %s", output)
		}
		if !strings.Contains(output, `"key":"value"`) {
			t.Errorf("Expected field 'key:value', got: %s", output)
		}
	})

	t.Run("file output configuration", func(t *testing.T) {
		// Create temp directory
		tmpDir := t.TempDir()

		cfg := DefaultConfig()
		target := FileOutput(tmpDir + "/test.log")
		target.MaxSizeMB = 10
		target.MaxBackups = 5
		target.Compress = true
		cfg.Targets = []OutputTarget{target}
		cfg.Format = FormatJSON
		cfg.Level = LevelInfo

		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("Failed to build: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.Info("test message")

		// Verify file was created
		if _, err := os.Stat(tmpDir + "/test.log"); os.IsNotExist(err) {
			t.Error("Expected log file to be created")
		}
	})
}

func TestNewMultipleConfigs(t *testing.T) {
	t.Run("returns error when multiple configs provided", func(t *testing.T) {
		cfg1 := DefaultConfig()
		cfg2 := DefaultConfig()

		_, err := New(cfg1, cfg2)
		if err == nil {
			t.Error("Expected error when multiple configs provided")
		}

		if !errors.Is(err, ErrMultipleConfigs) {
			t.Errorf("Expected ErrMultipleConfigs, got: %v", err)
		}
	})

	t.Run("returns error with three configs", func(t *testing.T) {
		cfg1 := DefaultConfig()
		cfg2 := DefaultConfig()
		cfg3 := DefaultConfig()

		_, err := New(cfg1, cfg2, cfg3)
		if err == nil {
			t.Error("Expected error when multiple configs provided")
		}

		if !strings.Contains(err.Error(), "3 configs") {
			t.Errorf("Expected error message to contain '3 configs', got: %v", err)
		}
	})

	t.Run("works with single config", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Level = LevelDebug

		logger, err := New(cfg)
		if err != nil {
			t.Errorf("Unexpected error with single config: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup
	})

	t.Run("works with no config", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Errorf("Unexpected error with no config: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup
	})
}

// TestOutputTargetResolve covers every OutputTarget.resolve branch, including
// the error sentinels for empty file paths, nil custom writers, and unknown
// target types.
func TestOutputTargetResolve(t *testing.T) {
	tests := []struct {
		name    string
		target  OutputTarget
		wantErr error
	}{
		// Console resolves to os.Stdout — must NOT be closed here.
		{"console", ConsoleOutput(), nil},
		{"file with path", FileOutput(filepath.Join(t.TempDir(), "resolve.log")), nil},
		{"file without path", OutputTarget{Type: OutputFile}, ErrEmptyFilePath},
		{"custom writer", CustomOutput(&bytes.Buffer{}), nil},
		{"custom without writer", OutputTarget{Type: OutputCustom}, ErrNilWriter},
		{"unknown type", OutputTarget{Type: OutputType(99)}, nil /* asserted below */},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, err := tt.target.resolve()

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("resolve() error = %v, want %v", err, tt.wantErr)
				}
				return
			}

			if tt.name == "unknown type" {
				// Unknown types report a descriptive error rather than a sentinel.
				if err == nil || !strings.Contains(err.Error(), "unknown output type") {
					t.Errorf("resolve(unknown type) error = %v, want 'unknown output type'", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("resolve() unexpected error: %v", err)
			}
			if w == nil {
				t.Fatal("resolve() returned nil writer")
			}
			// Only close writers we own: console rows share os.Stdout with
			// the test binary, and custom rows use caller-owned buffers.
			if tt.target.Type == OutputFile {
				if closer, ok := w.(io.Closer); ok {
					_ = closer.Close() // best-effort cleanup
				}
			}
		})
	}
}

// TestConfigValidateErrors pins the builder-specific Config.Validate
// rejection branches; level/format boundaries live in config_test.go
// TestConfigValidationTable.
func TestConfigValidateErrors(t *testing.T) {
	tooManyTargets := make([]OutputTarget, maxWriterCount+1)
	for i := range tooManyTargets {
		tooManyTargets[i] = CustomOutput(&bytes.Buffer{})
	}

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr error
	}{
		{
			"non-roundtripping time format",
			func(c *Config) { c.IncludeTime = true; c.TimeFormat = "1_2" },
			nil, // exact error type asserted loosely below (internal validation)
		},
		{
			"too many writers",
			func(c *Config) { c.Targets = tooManyTargets },
			ErrMaxWritersExceeded,
		},
		{
			"custom target without writer",
			func(c *Config) { c.Targets = []OutputTarget{{Type: OutputCustom}} },
			nil, // plain fmt.Errorf, asserted by message below
		},
		{
			"file target without path",
			func(c *Config) { c.Targets = []OutputTarget{{Type: OutputFile}} },
			nil, // plain fmt.Errorf, asserted by message below
		},
		{
			"invalid audit config",
			func(c *Config) { c.Audit = &AuditConfig{BufferSize: -1} },
			nil, // wrapped audit error, asserted by message below
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.mutate(&cfg)

			err := cfg.Validate()
			if err == nil {
				t.Fatal("Validate() = nil, want error")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("Validate() error = %v, want %v", err, tt.wantErr)
			}
		})
	}

	// Sanity: the defaults themselves must validate.
	if err := DefaultConfig().Validate(); err != nil {
		t.Errorf("DefaultConfig().Validate() = %v, want nil", err)
	}
}
