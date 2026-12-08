package dd

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestSetDefaultNilIsNoOp verifies SetDefault(nil) leaves the current
// default logger untouched instead of wiping it.
func TestSetDefaultNilIsNoOp(t *testing.T) {
	before := Default()
	SetDefault(nil)
	if after := Default(); after != before {
		t.Error("SetDefault(nil) should not change the default logger")
	}
}

// TestPackageLevelIsLevelEnabled covers the package-level level predicate.
func TestPackageLevelIsLevelEnabled(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	if err := SetLevel(LevelInfo); err != nil {
		t.Fatalf("SetLevel(LevelInfo) error: %v", err)
	}
	if !IsLevelEnabled(LevelInfo) {
		t.Error("IsLevelEnabled(LevelInfo) should be true at level Info")
	}
	if IsLevelEnabled(LevelDebug - 1) {
		t.Error("IsLevelEnabled below LevelDebug should be false")
	}
}

// TestPackageLevelFatalExit drives the package-level Fatal/Fatalf/FatalWith
// wrappers through a default logger with a custom FatalHandler, so the full
// FATAL pipeline (including the handler) runs without exiting the test
// process. handleFatal closes the logger after the first call, so each
// variant installs a fresh default logger.
func TestPackageLevelFatalExit(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	for _, call := range []struct {
		name string
		fn   func()
	}{
		{"Fatal", func() { Fatal("fatal message") }},
		{"Fatalf", func() { Fatalf("fatal %s", "formatted") }},
		{"FatalWith", func() { FatalWith("fatal structured", Int("code", 500)) }},
	} {
		t.Run(call.name, func(t *testing.T) {
			var exited atomic.Bool
			cfg := DefaultConfig()
			cfg.Targets = []OutputTarget{CustomOutput(&bytes.Buffer{})}
			cfg.Level = LevelInfo
			cfg.FatalHandler = func() { exited.Store(true) }
			logger, err := New(cfg)
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}
			SetDefault(logger)

			call.fn()

			if !exited.Load() {
				t.Errorf("%s did not invoke the FatalHandler", call.name)
			}
		})
	}
}

// TestDefaultLoggerUsable verifies Default() returns a functional logger and
// DefaultInitError() is nil in normal operation.
func TestDefaultLoggerUsable(t *testing.T) {
	if logger := Default(); logger == nil {
		t.Fatal("Default() should return a logger")
	}

	var buf bytes.Buffer
	testLogger, err := New(NewTestConfigWithBuffer(&buf))
	if err != nil {
		t.Fatalf("Failed to create test logger: %v", err)
	}
	defer func() { _ = testLogger.Close() }()
	testLogger.Info("test message")

	if !strings.Contains(buf.String(), "test message") {
		t.Error("Test logger should log messages")
	}

	// Nil in normal operation; tolerated otherwise.
	if initErr := DefaultInitError(); initErr != nil {
		t.Logf("DefaultInitError returned: %v (may be expected in some environments)", initErr)
	}
}

// ============================================================================
// PACKAGE-LEVEL LOGGING FUNCTIONS
// ============================================================================

// TestGlobalFunctions consolidates the package-level level management and
// plain/formatted/structured logging functions into one table-driven test.
func TestGlobalFunctions(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelDebug
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }()
	SetDefault(logger)

	// Ensure level is reset before each subtest
	resetLevel := func() {
		_ = SetLevel(LevelDebug)
		buf.Reset()
	}

	t.Run("LevelManagement", func(t *testing.T) {
		tests := []LogLevel{LevelInfo, LevelDebug, LevelError}
		for _, level := range tests {
			t.Run(level.String(), func(t *testing.T) {
				if err := SetLevel(level); err != nil {
					t.Fatalf("SetLevel(%v) error: %v", level, err)
				}
				if got := GetLevel(); got != level {
					t.Errorf("GetLevel() = %v, want %v", got, level)
				}
			})
		}
	})

	t.Run("BasicLogging", func(t *testing.T) {
		resetLevel()
		tests := []struct {
			name    string
			method  func(...any)
			message string
		}{
			{"Debug", Debug, "debug msg"},
			{"Info", Info, "info msg"},
			{"Warn", Warn, "warn msg"},
			{"Error", Error, "error msg"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				buf.Reset()
				tt.method(tt.message)
				if !strings.Contains(buf.String(), tt.message) {
					t.Errorf("Global %s should log message", tt.name)
				}
			})
		}
	})

	t.Run("FormattedLogging", func(t *testing.T) {
		resetLevel()
		tests := []struct {
			name   string
			method func(string, ...any)
		}{
			{"Debugf", Debugf},
			{"Infof", Infof},
			{"Warnf", Warnf},
			{"Errorf", Errorf},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				buf.Reset()
				tt.method("test %s", "value")
				if !strings.Contains(buf.String(), "test value") {
					t.Errorf("Global %s should format message", tt.name)
				}
			})
		}
	})

	t.Run("StructuredLogging", func(t *testing.T) {
		resetLevel()
		tests := []struct {
			name   string
			method func(string, ...Field)
		}{
			{"DebugWith", DebugWith},
			{"InfoWith", InfoWith},
			{"WarnWith", WarnWith},
			{"ErrorWith", ErrorWith},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				buf.Reset()
				tt.method("structured", String("key", "value"))
				output := buf.String()
				if !strings.Contains(output, "structured") || !strings.Contains(output, "key=value") {
					t.Errorf("Global %s should log message and field, got: %s", tt.name, output)
				}
			})
		}
	})
}

// TestPackageLevelGenericLogFunctions pins Log/Logf/LogWith.
func TestPackageLevelGenericLogFunctions(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelDebug
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }()
	SetDefault(logger)

	tests := []struct {
		name     string
		fn       func()
		expected string
	}{
		{"Log", func() { Log(LevelInfo, "test log") }, "test log"},
		{"Logf", func() { Logf(LevelInfo, "test %s", "logf") }, "test logf"},
		{"LogWith", func() { LogWith(LevelInfo, "test logwith", String("key", "value")) }, "test logwith"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf.Reset()
			tt.fn()
			if output := buf.String(); !strings.Contains(output, tt.expected) {
				t.Errorf("%s() output = %q, want to contain %q", tt.name, output, tt.expected)
			}
		})
	}
}

// TestPackageLevelIsEnabledFunctions pins the package-level predicates.
func TestPackageLevelIsEnabledFunctions(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	cfg := DefaultConfig()
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }()
	SetDefault(logger)

	cases := []struct {
		level                           LogLevel
		debug, info, warn, lgErr, fatal bool
	}{
		{LevelInfo, false, true, true, true, true},
		{LevelError, false, false, false, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.level.String(), func(t *testing.T) {
			if err := SetLevel(tc.level); err != nil {
				t.Fatalf("SetLevel(%v) error: %v", tc.level, err)
			}
			if IsDebugEnabled() != tc.debug {
				t.Errorf("IsDebugEnabled() at %s = %v, want %v", tc.level, !tc.debug, tc.debug)
			}
			if IsInfoEnabled() != tc.info {
				t.Errorf("IsInfoEnabled() at %s = %v, want %v", tc.level, !tc.info, tc.info)
			}
			if IsWarnEnabled() != tc.warn {
				t.Errorf("IsWarnEnabled() at %s = %v, want %v", tc.level, !tc.warn, tc.warn)
			}
			if IsErrorEnabled() != tc.lgErr {
				t.Errorf("IsErrorEnabled() at %s = %v, want %v", tc.level, !tc.lgErr, tc.lgErr)
			}
			if IsFatalEnabled() != tc.fatal {
				t.Errorf("IsFatalEnabled() at %s = %v, want %v", tc.level, !tc.fatal, tc.fatal)
			}
		})
	}
}

// TestPackageLevelWithFields pins the package-level entry chaining.
func TestPackageLevelWithFields(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelDebug
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }()
	SetDefault(logger)

	t.Run("WithFields", func(t *testing.T) {
		buf.Reset()
		entry := WithFields(String("service", "api"), String("version", "1.0"))
		entry.Info("test message")
		output := buf.String()
		if !strings.Contains(output, "test message") {
			t.Error("WithFields entry should log message")
		}
		if !strings.Contains(output, "service") || !strings.Contains(output, "api") {
			t.Error("WithFields entry should contain fields")
		}
		if !strings.Contains(output, "version") || !strings.Contains(output, "1.0") {
			t.Error("WithFields entry should contain fields")
		}
	})

	t.Run("WithField", func(t *testing.T) {
		buf.Reset()
		entry := WithField("request_id", "abc123")
		entry.Info("test message")
		output := buf.String()
		if !strings.Contains(output, "test message") {
			t.Error("WithField entry should log message")
		}
		if !strings.Contains(output, "request_id") || !strings.Contains(output, "abc123") {
			t.Error("WithField entry should contain field")
		}
	})

	t.Run("Chained WithFields", func(t *testing.T) {
		buf.Reset()
		entry := WithFields(String("service", "api")).
			WithFields(String("version", "1.0")).
			WithField("request_id", "xyz789")
		entry.Info("chained message")
		output := buf.String()
		for _, want := range []string{"service", "version", "request_id"} {
			if !strings.Contains(output, want) {
				t.Errorf("Chained entry should contain %s", want)
			}
		}
	})
}

// ============================================================================
// PACKAGE-LEVEL LIFECYCLE / MANAGEMENT
// ============================================================================

// TestPackageLevelFlush pins the package-level Flush.
func TestPackageLevelFlush(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }()
	SetDefault(logger)

	Info("test message")

	if err := Flush(); err != nil {
		t.Errorf("Flush() returned error: %v", err)
	}
}

// TestPackageLevelWriterManagement pins the package-level writer management.
func TestPackageLevelWriterManagement(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	var buf1, buf2 bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf1)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }()
	SetDefault(logger)

	initialCount := WriterCount()
	if initialCount < 1 {
		t.Errorf("Initial WriterCount() = %d, want at least 1", initialCount)
	}

	if err := AddWriter(&buf2); err != nil {
		t.Errorf("AddWriter() returned error: %v", err)
	}
	if newCount := WriterCount(); newCount != initialCount+1 {
		t.Errorf("WriterCount() after AddWriter = %d, want %d", newCount, initialCount+1)
	}

	Info("test both writers")
	if buf1.String() == "" || buf2.String() == "" {
		t.Error("Both writers should have output")
	}

	if err := RemoveWriter(&buf2); err != nil {
		t.Errorf("RemoveWriter() returned error: %v", err)
	}
	if finalCount := WriterCount(); finalCount != initialCount {
		t.Errorf("WriterCount() after RemoveWriter = %d, want %d", finalCount, initialCount)
	}
}

// TestPackageLevelSampling pins the package-level sampling setter/getter.
func TestPackageLevelSampling(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	cfg := DefaultConfig()
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }()
	SetDefault(logger)

	if initialSampling := GetSampling(); initialSampling != nil {
		t.Error("Initial GetSampling() should be nil")
	}

	SetSampling(&SamplingConfig{Enabled: true, Initial: 2, Thereafter: 5})

	newSampling := GetSampling()
	if newSampling == nil {
		t.Fatal("GetSampling() after SetSampling should not be nil")
	}
	if !newSampling.Enabled || newSampling.Initial != 2 || newSampling.Thereafter != 5 {
		t.Errorf("GetSampling() = %+v, want Enabled Initial=2 Thereafter=5", newSampling)
	}
}

// TestDefaultLoggerCompareAndSwap pins SetDefault/Default swap semantics.
func TestDefaultLoggerCompareAndSwap(t *testing.T) {
	logger1, err := New(DefaultConfig())
	if err != nil {
		t.Fatalf("Failed to create logger1: %v", err)
	}
	defer func() { _ = logger1.Close() }() // best-effort cleanup

	logger2, err := New(DefaultConfig())
	if err != nil {
		t.Fatalf("Failed to create logger2: %v", err)
	}
	defer func() { _ = logger2.Close() }() // best-effort cleanup

	SetDefault(logger1)
	if Default() != logger1 {
		t.Error("Default() should return logger1")
	}

	SetDefault(logger2)
	if Default() != logger2 {
		t.Error("Default() should return logger2")
	}
}

// ============================================================================
// DEBUG VISUALIZATION (package-level)
// ============================================================================

// captureStdoutString runs fn with os.Stdout redirected to a pipe and returns
// what was written. Fails the test if reading the pipe errors.
func captureStdoutString(t *testing.T, fn func()) string {
	t.Helper()
	r, w, _ := os.Pipe()
	oldStdout := os.Stdout
	os.Stdout = w

	fn()

	w.Close() //nolint:errcheck // pipe writer; read side is drained below
	os.Stdout = oldStdout

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatalf("reading captured stdout: %v", err)
	}
	return buf.String()
}

// TestDebugVisualization pins the package-level Text/Textf/JSON/JSONF output.
func TestDebugVisualization(t *testing.T) {
	tests := []struct {
		name     string
		call     func()
		contains string
	}{
		{"Text", func() { Text("test data") }, "test data"},
		{"Textf", func() { Textf("test: %s", "formatted") }, "test: formatted"},
		{"JSON", func() { JSON(map[string]string{"key": "value"}) }, `"key"`},
		{"JSONF", func() { JSONF("test: %s", "formatted") }, "test: formatted"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if output := captureStdoutString(t, tt.call); !strings.Contains(output, tt.contains) {
				t.Errorf("%s output = %q, want to contain %q", tt.name, output, tt.contains)
			}
		})
	}
}

// TestTypeConverterComplexTypes pins JSON visualization of slices, maps and
// structs.
func TestTypeConverterComplexTypes(t *testing.T) {
	output := captureStdoutString(t, func() {
		JSON([]int{1, 2, 3})
		JSON(map[string]int{"one": 1, "two": 2})

		type TestStruct struct {
			Name string `json:"name"`
			Age  int    `json:"age"`
		}
		JSON(TestStruct{Name: "John", Age: 30})
	})

	// Should be valid JSON output
	if !strings.Contains(output, "[") && !strings.Contains(output, "{") {
		t.Error("Complex types should be converted to JSON")
	}
}

// ============================================================================
// EXIT / EXITF (subprocess)
// ============================================================================

// TestExit drives the package-level Exit through a subprocess and pins
// exit code 0 plus the flushed message.
func TestExit(t *testing.T) {
	if os.Getenv("TEST_EXIT") == "1" {
		Exit("test exit message")
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestExit")
	cmd.Env = append(os.Environ(), "TEST_EXIT=1")
	output, err := cmd.CombinedOutput()

	// Exit should call os.Exit(0), which causes the process to exit with code 0
	if e, ok := err.(*exec.ExitError); ok {
		if e.ExitCode() != 0 {
			t.Errorf("Exit should exit with code 0, got %d", e.ExitCode())
		}
	} else if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	if !strings.Contains(string(output), "test exit message") {
		t.Errorf("Exit output should contain message, got: %s", string(output))
	}
}

// TestExitf drives the package-level Exitf through a subprocess.
func TestExitf(t *testing.T) {
	if os.Getenv("TEST_EXITF") == "1" {
		Exitf("test %s message", "exitf")
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestExitf")
	cmd.Env = append(os.Environ(), "TEST_EXITF=1")
	output, err := cmd.CombinedOutput()

	if e, ok := err.(*exec.ExitError); ok {
		if e.ExitCode() != 0 {
			t.Errorf("Exitf should exit with code 0, got %d", e.ExitCode())
		}
	} else if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}

	if !strings.Contains(string(output), "test exitf message") {
		t.Errorf("Exitf output should contain formatted message, got: %s", string(output))
	}
}

// ============================================================================
// DEFAULT LOGGER INITIALIZATION
// ============================================================================

// TestDefaultWithErr pins the no-panic accessor pair: a logger is always
// returned and init errors surface via the error return.
func TestDefaultWithErr(t *testing.T) {
	logger, err := DefaultWithErr()
	if logger == nil {
		t.Fatal("DefaultWithErr() returned nil logger")
	}
	// Default initialization cannot fail with DefaultConfig; a non-nil error
	// here would mean the default logger is running in fallback mode.
	if err != nil {
		t.Errorf("DefaultWithErr() unexpected init error: %v", err)
	}
}

// TestInitDefault pins InitDefault success paths and the no-arg form.
func TestInitDefault(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	tests := []struct {
		name string
		cfg  Config
	}{
		{"info level", func() Config {
			cfg := DefaultConfig()
			cfg.Level = LevelInfo
			return cfg
		}()},
		{"debug level", func() Config {
			cfg := DefaultConfig()
			cfg.Level = LevelDebug
			return cfg
		}()},
		{"defaults", DefaultConfig()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := InitDefault(tt.cfg); err != nil {
				t.Fatalf("InitDefault error = %v", err)
			}
			if Default() == nil {
				t.Fatal("Default() should return non-nil after InitDefault")
			}
			if DefaultInitError() != nil {
				t.Errorf("DefaultInitError() = %v after successful InitDefault, want nil", DefaultInitError())
			}
		})
	}

	// The no-argument form is a separate call shape; verify it too.
	if err := InitDefault(); err != nil {
		t.Errorf("InitDefault() with no config error = %v", err)
	}
}

// TestInitDefaultRejectsMultipleConfigs pins InitDefault's misuse guard:
// more than one config is the same developer mistake New rejects with
// ErrMultipleConfigs, not something to resolve by silently keeping the first.
func TestInitDefaultRejectsMultipleConfigs(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	if err := InitDefault(DefaultConfig(), DefaultConfig()); !errors.Is(err, ErrMultipleConfigs) {
		t.Fatalf("InitDefault(cfg, cfg) error = %v, want ErrMultipleConfigs", err)
	}
}

// TestSetDefaultClearsStaleInitError pins SetDefault's contract: installing a
// caller-provided logger clears any initialization error recorded by a
// previous (fallback) default logger, mirroring InitDefault's clear-on-success.
// Otherwise DefaultInitError/DefaultWithErr keep reporting a stale error for a
// logger that is no longer installed.
func TestSetDefaultClearsStaleInitError(t *testing.T) {
	oldDefault := Default()
	defer SetDefault(oldDefault)

	// Simulate the state Default() leaves behind when its build fails and a
	// fallback logger is installed: an error recorded for later retrieval.
	stale := errors.New("stale init error")
	defaultInitErr.Store(&stale)
	t.Cleanup(func() { defaultInitErr.Store(nil) })

	if err := DefaultInitError(); err == nil {
		t.Fatal("precondition: DefaultInitError() should report the stored error")
	}

	logger, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	SetDefault(logger)

	if err := DefaultInitError(); err != nil {
		t.Errorf("DefaultInitError() = %v after SetDefault, want nil (stale error cleared)", err)
	}
}

// ============================================================================
// PACKAGE-LEVEL PRINT FAMILY
// ============================================================================

// TestPackageLevelPrintFunctions pins Print/Println/Printf on the default
// logger.
func TestPackageLevelPrintFunctions(t *testing.T) {
	tests := []struct {
		name     string
		logFunc  func()
		expected string
	}{
		{"Print", func() { Print("test", "print") }, "test print"},
		{"Println", func() { Println("test", "println") }, "test println"},
		{"Printf", func() { Printf("test %s", "formatted") }, "test formatted"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			cfg := DefaultConfig()
			cfg.Targets = []OutputTarget{CustomOutput(&buf)}
			cfg.Level = LevelDebug

			logger, err := New(cfg)
			if err != nil {
				t.Fatalf("Failed to create logger: %v", err)
			}
			defer func() { _ = logger.Close() }() // best-effort cleanup

			// Set as default logger
			oldDefault := Default()
			SetDefault(logger)
			defer SetDefault(oldDefault)

			tt.logFunc()

			if output := buf.String(); !strings.Contains(output, tt.expected) {
				t.Errorf("dd.%s() should contain %q, got: %s", tt.name, tt.expected, output)
			}
		})
	}
}

// TestPackageLevelPrintWithSecurityFilter pins that package-level Print
// still applies sensitive-data filtering.
func TestPackageLevelPrintWithSecurityFilter(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelDebug
	cfg.Security = &SecurityConfig{
		SensitiveFilter: newBasicSensitiveDataFilter(),
	}

	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create logger: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	// Set as default logger
	oldDefault := Default()
	SetDefault(logger)
	defer SetDefault(oldDefault)

	Print("password=secret123")

	output := buf.String()
	if strings.Contains(output, "secret123") {
		t.Error("Package-level Print should apply sensitive data filtering")
	}
	if !strings.Contains(output, "[REDACTED]") {
		t.Error("Package-level Print should redact sensitive data")
	}
}

// ============================================================================
// D-005 Phase 2: package-level API surface freeze
//
// The two-layer mirror policy (doc.go "Two API Layers", MIGRATION.md) froze
// the package-level function set: logging, level checks, writer management,
// sampling, and lifecycle are mirrored; runtime configuration is
// instance-only. This test pins the exported package-level function set so
// that adding or removing one fails CI with a pointer to the policy instead
// of drifting silently.
//
// To change this list intentionally: update the policy in doc.go and
// MIGRATION.md first, then edit goldenPackageLevelFuncs in the same commit.
// ============================================================================

// goldenPackageLevelFuncs is the frozen set of exported package-level
// functions (111 as of 2026-12-06), grouped by policy role.
var goldenPackageLevelFuncs = []string{
	// Logging (mirrored from *Logger)
	"Debug", "Debugf", "DebugWith",
	"Info", "Infof", "InfoWith",
	"Warn", "Warnf", "WarnWith",
	"Error", "Errorf", "ErrorWith",
	"Fatal", "Fatalf", "FatalWith",
	"Log", "Logf", "LogWith",
	"Print", "Printf", "Println",

	// Level checks and management (mirrored)
	"IsDebugEnabled", "IsErrorEnabled", "IsFatalEnabled", "IsInfoEnabled",
	"IsLevelEnabled", "IsWarnEnabled", "SetLevel", "GetLevel",

	// Global default-logger management
	"Default", "DefaultWithErr", "DefaultInitError", "InitDefault", "SetDefault",

	// Entry chaining (mirrored)
	"WithField", "WithFields",

	// Writer management (mirrored)
	"AddWriter", "RemoveWriter", "WriterCount",

	// Sampling (mirrored)
	"SetSampling", "GetSampling",

	// Lifecycle (mirrored)
	"Flush", "Close", "Shutdown",

	// Debug utilities (package-level only, no filter — see debug_visual.go)
	"Text", "Textf", "JSON", "JSONF", "Exit", "Exitf",

	// Field constructors
	"Any", "Bool", "Duration", "Err", "ErrWithKey", "ErrWithStack",
	"Float32", "Float64",
	"Int", "Int8", "Int16", "Int32", "Int64",
	"String", "Time",
	"Uint", "Uint8", "Uint16", "Uint32", "Uint64",

	// Context storage helpers
	"WithTraceID", "WithSpanID", "WithRequestID",
	"GetTraceID", "GetSpanID", "GetRequestID",

	// Config presets and Default*Config constructors
	"DefaultConfig", "DevelopmentConfig", "JSONConfig", "ProductionConfig",
	"DefaultSamplingConfig", "DefaultJSONOptions",
	"DefaultSecurityConfig",
	"DefaultRateLimitConfig", "DefaultFieldValidationConfig",
	"StrictSnakeCaseConfig", "StrictCamelCaseConfig",
	"DefaultAuditConfig", "DefaultFileWriterConfig",
	"DefaultBufferedWriterConfig", "DefaultIntegrityConfigSafe",

	// Security presets
	"SecurityConfigForLevel", "HealthcareConfig", "FinancialConfig", "GovernmentConfig",

	// Output target helpers
	"ConsoleOutput", "FileOutput", "CustomOutput",

	// Constructors
	"New", "NewAuditLogger", "NewBufferedWriter", "NewCustomSensitiveDataFilter",
	"NewEmptySensitiveDataFilter", "NewFileWriter", "NewHookRegistry",
	"NewHooksFromConfig", "NewIntegritySigner", "NewLoggerRecorder",
	"NewMultiWriter", "NewSensitiveDataFilter",

	// Verification
	"VerifyAuditEvent",
}

// TestPackageLevelAPISurface compares the exported package-level function
// set against goldenPackageLevelFuncs and reports additions/removals with a
// reference to the mirror policy.
func TestPackageLevelAPISurface(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source directory")
	}
	pkgDir := filepath.Dir(thisFile)

	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}

	fset := token.NewFileSet()
	got := make(map[string]bool)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(pkgDir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || !fd.Name.IsExported() {
				continue
			}
			got[fd.Name.Name] = true
		}
	}

	var added, removed []string
	for name := range got {
		if !slices.Contains(goldenPackageLevelFuncs, name) {
			added = append(added, name)
		}
	}
	for _, name := range goldenPackageLevelFuncs {
		if !got[name] {
			removed = append(removed, name)
		}
	}

	// Self-check: a duplicated golden entry is invisible to the set diff
	// below (it is neither added nor removed), so guard it explicitly.
	if len(goldenPackageLevelFuncs) != len(got) && len(added) == 0 && len(removed) == 0 {
		t.Errorf("golden list has %d entries but %d unique functions exist — check for duplicates in goldenPackageLevelFuncs",
			len(goldenPackageLevelFuncs), len(got))
	}

	if len(added) > 0 || len(removed) > 0 {
		t.Errorf(`package-level API surface drifted from the frozen snapshot (see doc.go "Two API Layers" and MIGRATION.md):
  added:   %v
  removed: %v
The mirror policy froze this set: new capabilities go on the instance layer
(*Logger methods), not the package layer. To change the set intentionally,
update the policy docs and goldenPackageLevelFuncs in the same commit.`,
			added, removed)
	}
}

// ============================================================================
// D-005 Phase 1: API unification tests
//
// Covers DefaultSamplingConfig, ProductionConfig, the Config.LevelResolver
// wiring, and the package-level lifecycle mirror (Close/Shutdown).
// ============================================================================

func TestDefaultSamplingConfig(t *testing.T) {
	s := DefaultSamplingConfig()
	if !s.Enabled {
		t.Error("DefaultSamplingConfig().Enabled = false, want true (attach = active, matching DefaultAuditConfig)")
	}
	if s.Initial != 100 {
		t.Errorf("DefaultSamplingConfig().Initial = %d, want 100", s.Initial)
	}
	if s.Thereafter != 100 {
		t.Errorf("DefaultSamplingConfig().Thereafter = %d, want 100", s.Thereafter)
	}
	if s.Tick != time.Second {
		t.Errorf("DefaultSamplingConfig().Tick = %v, want 1s (per-second burst window; a never-resetting counter would permanently drop 99%% of a low-traffic service's logs)", s.Tick)
	}

	// Wiring: assigning the default to Config.Sampling activates sampling.
	var buf bytes.Buffer
	cfg := NewTestConfigWithBuffer(&buf)
	cfg.Sampling = &s
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	got := logger.GetSampling()
	if got == nil {
		t.Fatal("GetSampling() = nil, want sampling enabled via DefaultSamplingConfig")
	}
	if got.Initial != 100 || got.Thereafter != 100 || got.Tick != time.Second {
		t.Errorf("GetSampling() = %+v, want Initial=100, Thereafter=100, Tick=1s", got)
	}

	// Disabled template: Enabled=false must not activate sampling.
	s2 := DefaultSamplingConfig()
	s2.Enabled = false
	cfg2 := NewTestConfigWithBuffer(&bytes.Buffer{})
	cfg2.Sampling = &s2
	logger2, err := New(cfg2)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger2.Close() }() // best-effort cleanup
	if got := logger2.GetSampling(); got != nil {
		t.Errorf("GetSampling() = %+v, want nil for Enabled=false template", got)
	}
}

func TestProductionConfig(t *testing.T) {
	cfg := ProductionConfig()
	if cfg.Level != LevelInfo {
		t.Errorf("ProductionConfig().Level = %v, want LevelInfo", cfg.Level)
	}
	if cfg.Format != FormatJSON {
		t.Errorf("ProductionConfig().Format = %v, want FormatJSON", cfg.Format)
	}
	if cfg.TimeFormat != time.RFC3339 {
		t.Errorf("ProductionConfig().TimeFormat = %q, want %q", cfg.TimeFormat, time.RFC3339)
	}
	if !cfg.IncludeTime || !cfg.IncludeLevel || !cfg.DynamicCaller {
		t.Errorf("ProductionConfig() decorations: IncludeTime=%v IncludeLevel=%v DynamicCaller=%v, want all true",
			cfg.IncludeTime, cfg.IncludeLevel, cfg.DynamicCaller)
	}
	if cfg.Security == nil {
		t.Error("ProductionConfig().Security = nil, want default security config")
	}
	if cfg.JSON == nil {
		t.Error("ProductionConfig().JSON = nil, want default JSON options")
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("ProductionConfig().Validate() = %v, want nil", err)
	}

	var buf bytes.Buffer
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New(ProductionConfig()) error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.Info("production-preset-works")
	if !strings.Contains(buf.String(), "production-preset-works") {
		t.Errorf("output %q does not contain Info message", buf.String())
	}
	logger.Debug("production-debug-hidden")
	if strings.Contains(buf.String(), "production-debug-hidden") {
		t.Error("Debug message passed the Info-level gate of ProductionConfig")
	}
}

func TestConfigLevelResolver(t *testing.T) {
	// Default: no resolver installed.
	base, err := New(NewTestConfigWithBuffer(&bytes.Buffer{}))
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if base.GetLevelResolver() != nil {
		t.Error("default config must not install a LevelResolver")
	}
	_ = base.Close() // best-effort cleanup

	// A single-goroutine test: the resolver reads `level` synchronously
	// from the logging call on the same goroutine.
	var buf bytes.Buffer
	level := LevelError
	cfg := NewTestConfigWithBuffer(&buf)
	cfg.Level = LevelDebug
	cfg.LevelResolver = func(ctx context.Context) LogLevel { return level }

	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	if got := logger.GetLevelResolver(); got == nil {
		t.Fatal("GetLevelResolver() = nil, want the Config-configured resolver")
	}
	if logger.IsLevelEnabled(LevelInfo) {
		t.Error("IsLevelEnabled(LevelInfo) = true, want false under an Error-level resolver")
	}

	logger.Info("resolver-dropped") // gated out by the resolver
	logger.Error("resolver-kept")
	out := buf.String()
	if strings.Contains(out, "resolver-dropped") {
		t.Error("Info message passed a resolver set to LevelError")
	}
	if !strings.Contains(out, "resolver-kept") {
		t.Error("Error message was dropped by a resolver set to LevelError")
	}

	// The resolver is consulted dynamically.
	level = LevelDebug
	logger.Info("resolver-flip")
	if !strings.Contains(buf.String(), "resolver-flip") {
		t.Error("Info message was dropped after the resolver flipped to LevelDebug")
	}

	// Clone preserves the resolver (shared function value, like FatalHandler).
	clone := cfg.Clone()
	if clone.LevelResolver == nil {
		t.Error("Clone() dropped LevelResolver")
	}
}

func TestPackageLevelLifecycleMirror(t *testing.T) {
	// Install a dedicated logger so the test never closes the process-wide
	// default that other tests may still reference.
	oldDefault := Default()
	t.Cleanup(func() { SetDefault(oldDefault) })

	var buf bytes.Buffer
	logger, err := New(NewTestConfigWithBuffer(&buf))
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	SetDefault(logger)

	if Default().IsClosed() {
		t.Fatal("freshly installed default logger should be open")
	}

	if err := Close(); err != nil {
		t.Errorf("dd.Close() = %v, want nil", err)
	}
	if !Default().IsClosed() {
		t.Error("dd.Close() did not close the default logger")
	}

	// Shutdown on an already-closed logger is a no-op returning nil.
	if err := Shutdown(context.Background()); err != nil {
		t.Errorf("dd.Shutdown() on closed logger = %v, want nil", err)
	}

	// An already-expired context fails fast without closing the logger
	// (Logger.Shutdown contract) — verify the mirror preserves it.
	logger2, err := New(NewTestConfigWithBuffer(&bytes.Buffer{}))
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	SetDefault(logger2)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Shutdown(canceled); err != context.Canceled {
		t.Errorf("dd.Shutdown(canceled ctx) = %v, want context.Canceled", err)
	}
	if Default().IsClosed() {
		t.Error("dd.Shutdown with an expired context must leave the logger open")
	}
}

// ============================================================================
// D-005 Phase 2: old→new API mapping regression tests
//
// The v1.0 fluent/Options API is long gone; these tests pin the BEHAVIOR of
// its replacements so the mappings documented in MIGRATION.md cannot drift.
// ============================================================================

// TestNilSecurityFallsBackToBasic pins the migration-table pitfall:
// cfg.Security = nil does NOT disable filtering — the constructor installs
// the basic filter (old API: DisableFiltering()).
func TestNilSecurityFallsBackToBasic(t *testing.T) {
	var buf bytes.Buffer
	cfg := NewTestConfigWithBuffer(&buf)
	cfg.Security = nil
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.Info("password=secret123")
	if !strings.Contains(buf.String(), "[REDACTED]") {
		t.Errorf("nil Security must fall back to basic filtering; output: %q", buf.String())
	}
}

// TestSecurityPresetStrengthEquivalence pins the strength equivalences
// asserted in MIGRATION.md:
//
//	DefaultSecurityConfig() == SecurityConfigForLevel(Basic)
//
// Discriminators: password is redacted at basic strength; email only at full
// strength (the email pattern is full-only, gated on '@' in the input).
func TestSecurityPresetStrengthEquivalence(t *testing.T) {
	const passwordInput = "password=secret123"
	const emailInput = "contact user@example.com now"

	basicFilters := map[string]*SensitiveDataFilter{
		"DefaultSecurityConfig":         DefaultSecurityConfig().SensitiveFilter,
		"SecurityConfigForLevel(Basic)": SecurityConfigForLevel(SecurityLevelBasic).SensitiveFilter,
	}
	fullFilters := map[string]*SensitiveDataFilter{
		"SecurityConfigForLevel(Standard)": SecurityConfigForLevel(SecurityLevelStandard).SensitiveFilter,
	}

	for name, filter := range basicFilters {
		if out := filter.Filter(passwordInput); !strings.Contains(out, "[REDACTED]") {
			t.Errorf("%s: basic strength must redact passwords; got %q", name, out)
		}
		if out := filter.Filter(emailInput); strings.Contains(out, "[REDACTED]") {
			t.Errorf("%s: basic strength must NOT redact emails; got %q", name, out)
		}
	}
	for name, filter := range fullFilters {
		if out := filter.Filter(passwordInput); !strings.Contains(out, "[REDACTED]") {
			t.Errorf("%s: full strength must redact passwords; got %q", name, out)
		}
		if out := filter.Filter(emailInput); !strings.Contains(out, "[REDACTED]") {
			t.Errorf("%s: full strength must redact emails; got %q", name, out)
		}
	}
}

// TestOutputTargetHelperDefaults pins FileOutput's documented rotation
// defaults (old API: passing FileWriterConfig to WithFile).
func TestOutputTargetHelperDefaults(t *testing.T) {
	target := FileOutput("app.log")
	if target.Type != OutputFile {
		t.Errorf("FileOutput().Type = %v, want OutputFile", target.Type)
	}
	if target.Path != "app.log" {
		t.Errorf("FileOutput().Path = %q, want %q", target.Path, "app.log")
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
	if target.Compress {
		t.Error("FileOutput().Compress = true, want false")
	}

	if c := ConsoleOutput(); c.Type != OutputConsole {
		t.Errorf("ConsoleOutput().Type = %v, want OutputConsole", c.Type)
	}
	var buf bytes.Buffer
	if c := CustomOutput(&buf); c.Type != OutputCustom || c.Writer == nil {
		t.Errorf("CustomOutput() = %+v, want Type=OutputCustom with non-nil Writer", c)
	}
}

// TestMultipleTargetsFanout pins the Targets replacement for the old
// Options.Console/Options.File/Options.AdditionalWriters flags: every target
// receives every entry (old API: ToAll).
func TestMultipleTargetsFanout(t *testing.T) {
	var buf1, buf2 bytes.Buffer
	logPath := filepath.Join(t.TempDir(), "fanout.log")

	cfg := DefaultConfig()
	cfg.Level = LevelDebug
	cfg.Targets = []OutputTarget{
		CustomOutput(&buf1),
		CustomOutput(&buf2),
		FileOutput(logPath),
	}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.Info("fanout-message")

	if !strings.Contains(buf1.String(), "fanout-message") {
		t.Errorf("custom target 1 output %q missing message", buf1.String())
	}
	if !strings.Contains(buf2.String(), "fanout-message") {
		t.Errorf("custom target 2 output %q missing message", buf2.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if !strings.Contains(string(data), "fanout-message") {
		t.Errorf("file target output %q missing message", string(data))
	}
}
