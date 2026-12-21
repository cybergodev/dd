package dd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLoggerFlushBoundary pins Flush as a safe no-op on closed loggers and
// on non-flushable writers.
func TestLoggerFlushBoundary(t *testing.T) {
	t.Run("Flush on closed logger", func(t *testing.T) {
		logger, err := New(DefaultConfig())
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		_ = logger.Close() // best-effort cleanup

		if err := logger.Flush(); err != nil {
			t.Errorf("Flush on closed logger should not error, got: %v", err)
		}
	})

	t.Run("Flush with no flushable writers", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		if err := logger.Flush(); err != nil {
			t.Errorf("Flush with non-flushable writer should not error, got: %v", err)
		}
	})
}

// TestLoggerWriterCountBoundary pins WriterCount dropping to zero after Close.
func TestLoggerWriterCountBoundary(t *testing.T) {
	logger, err := New(DefaultConfig())
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	before := logger.WriterCount()
	_ = logger.Close() // best-effort cleanup
	if after := logger.WriterCount(); after != 0 {
		t.Errorf("WriterCount() after close = %d, want 0 (was %d before)", after, before)
	}
}

// TestLoggerEntryNilSafety verifies a nil *LoggerEntry is a safe no-op for
// every logging shape instead of a panic.
func TestLoggerEntryNilSafety(t *testing.T) {
	var entry *LoggerEntry

	entry.Log(LevelInfo, "msg")
	entry.Logf(LevelInfo, "format %s", "msg")
	entry.LogWith(LevelInfo, "msg", String("k", "v"))
	entry.entryLogWithDispatch(LevelInfo, "msg")
	entry.Debug("msg")
	entry.Info("msg")
	entry.Warn("msg")
	entry.Error("msg")
	entry.Print("msg")
	entry.Println("msg")
	entry.Printf("format %s", "msg")
	entry.InfoWith("msg", String("k", "v"))
}

// TestLoggerEntryWithFieldsEmpty verifies WithFields with no fields returns
// the entry itself rather than allocating a copy.
func TestLoggerEntryWithFieldsEmpty(t *testing.T) {
	logger, err := New(Config{Targets: []OutputTarget{CustomOutput(io.Discard)}})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	entry := logger.WithFields(String("base", "value"))
	if got := entry.WithFields(); got != entry {
		t.Error("WithFields() with no arguments should return the entry itself")
	}
}

// TestNewLoggerVariations pins New() against degenerate configs.
func TestNewLoggerVariations(t *testing.T) {
	t.Run("zero value config", func(t *testing.T) {
		// Zero-value Config has Level=0 (LevelDebug), Format=0 (FormatText) and
		// no targets, so build() falls back to a stdout writer: logging through
		// this logger would write to the test process's stdout, so the
		// assertions below cover observable state instead of output.
		logger, err := New(Config{})
		if err != nil {
			t.Fatalf("New(zero Config) should not error: %v", err)
		}
		if logger == nil {
			t.Fatal("New(zero Config) = nil logger, want a usable logger")
		}
		if got := logger.GetLevel(); got != LevelDebug {
			t.Errorf("New(zero Config) level = %v, want LevelDebug (zero value)", got)
		}
		if got := logger.WriterCount(); got != 1 {
			t.Errorf("New(zero Config) WriterCount() = %d, want 1 (stdout fallback)", got)
		}
		if logger.IsClosed() {
			t.Error("New(zero Config) should return an open logger")
		}
		_ = logger.Close() // best-effort cleanup
	})

	t.Run("config with all targets nil", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Targets = nil
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New(nil targets) error: %v", err)
		}
		// Should log to stdout without panicking
		logger.Info("test")
		_ = logger.Close() // best-effort cleanup
	})

	t.Run("config with empty targets slice", func(t *testing.T) {
		// An empty Targets slice is not nil: New must accept it rather than
		// error, and logging must be a no-op without panicking.
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New(empty targets) error = %v, want nil", err)
		}
		if logger == nil {
			t.Fatal("New(empty targets) = nil logger")
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup
		logger.Info("test")
	})
}

// TestLoggerSecurityConfig pins Set/GetSecurityConfig: nil installs the
// default, and a custom config round-trips.
func TestLoggerSecurityConfig(t *testing.T) {
	t.Run("SetSecurityConfig(nil) uses default", func(t *testing.T) {
		logger, err := New(DefaultConfig())
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.SetSecurityConfig(nil)
		retrieved := logger.GetSecurityConfig()
		if retrieved == nil {
			t.Fatal("SetSecurityConfig(nil) should use default config")
		}
		if retrieved.MaxMessageSize <= 0 {
			t.Error("Default MaxMessageSize should be positive")
		}
	})

	t.Run("custom config round-trips", func(t *testing.T) {
		logger, err := New(DefaultConfig())
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		secConfig := &SecurityConfig{
			MaxMessageSize:  1000,
			MaxWriters:      10,
			SensitiveFilter: newBasicSensitiveDataFilter(),
		}
		logger.SetSecurityConfig(secConfig)

		retrieved := logger.GetSecurityConfig()
		if retrieved == nil {
			t.Fatal("GetSecurityConfig() should return config")
		}
		if retrieved.MaxMessageSize != 1000 {
			t.Errorf("MaxMessageSize = %d, want 1000", retrieved.MaxMessageSize)
		}
		if retrieved.SensitiveFilter == nil {
			t.Error("SensitiveFilter should be set")
		}
	})
}

// ============================================================================
// CORE LOGGING METHODS
// ============================================================================

// TestLoggerLogMethods drives every instance-level logging shape — plain,
// generic, formatted and structured — through one shared table over a single
// logger. Every row asserts its exact expectation unconditionally: either the
// exact substrings must appear, or (gated rows) nothing may be written.
func TestLoggerLogMethods(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	tests := []struct {
		name     string
		gate     LogLevel // level set on the shared logger before the call
		invoke   func(*Logger)
		want     []string // substrings required in the output when the call passes the gate
		gatedOut bool     // true when the gate must suppress the call entirely
	}{
		// Plain family
		{"Debug passes at Debug gate", LevelDebug, func(l *Logger) { l.Debug("debug plain msg") }, []string{"debug plain msg"}, false},
		{"Debug gated at Info gate", LevelInfo, func(l *Logger) { l.Debug("debug gated msg") }, nil, true},
		{"Info", LevelInfo, func(l *Logger) { l.Info("info plain msg") }, []string{"info plain msg"}, false},
		{"Log", LevelInfo, func(l *Logger) { l.Log(LevelInfo, "log generic msg") }, []string{"log generic msg"}, false},
		{"Warn", LevelInfo, func(l *Logger) { l.Warn("warn plain msg") }, []string{"warn plain msg"}, false},
		{"Error", LevelInfo, func(l *Logger) { l.Error("error plain msg") }, []string{"error plain msg"}, false},
		// Formatted family
		{"Infof", LevelInfo, func(l *Logger) { l.Infof("info %s", "formatted") }, []string{"info formatted"}, false},
		{"Logf", LevelInfo, func(l *Logger) { l.Logf(LevelInfo, "logf %d", 7) }, []string{"logf 7"}, false},
		{"Warnf", LevelInfo, func(l *Logger) { l.Warnf("warn %v", true) }, []string{"warn true"}, false},
		{"Errorf", LevelInfo, func(l *Logger) { l.Errorf("error %s", "formatted") }, []string{"error formatted"}, false},
		// Structured family: message and fields must both render
		{"DebugWith", LevelDebug, func(l *Logger) { l.DebugWith("debug structured", String("key", "value")) }, []string{"debug structured", "key=value"}, false},
		{"InfoWith", LevelInfo, func(l *Logger) { l.InfoWith("info structured", String("key", "value")) }, []string{"info structured", "key=value"}, false},
		{"LogWith", LevelInfo, func(l *Logger) { l.LogWith(LevelInfo, "logwith structured", String("key", "value")) }, []string{"logwith structured", "key=value"}, false},
		{"WarnWith", LevelInfo, func(l *Logger) { l.WarnWith("warn structured", String("key", "value")) }, []string{"warn structured", "key=value"}, false},
		{"ErrorWith", LevelInfo, func(l *Logger) { l.ErrorWith("error structured", String("key", "value")) }, []string{"error structured", "key=value"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := logger.SetLevel(tt.gate); err != nil {
				t.Fatalf("SetLevel(%v) error: %v", tt.gate, err)
			}
			buf.Reset()
			tt.invoke(logger)

			output := buf.String()
			if tt.gatedOut {
				if output != "" {
					t.Errorf("call below the %v gate must write nothing, got: %q", tt.gate, output)
				}
				return
			}
			for _, want := range tt.want {
				if !strings.Contains(output, want) {
					t.Errorf("output should contain %q, got: %q", want, output)
				}
			}
		})
	}
}

// TestFatalLogging drives the instance-level Fatal family through a
// FatalHandler so the pipeline runs without exiting the process.
func TestFatalLogging(t *testing.T) {
	tests := []struct {
		name     string
		logFunc  func(*Logger)
		expected string
	}{
		{"Fatal", func(l *Logger) { l.Fatal("fatal message") }, "fatal message"},
		{"Fatalf", func(l *Logger) { l.Fatalf("fatal %s", "message") }, "fatal message"},
		{"FatalWith", func(l *Logger) { l.FatalWith("fatal", String("key", "value")) }, "fatal"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			exited := false

			cfg := DefaultConfig()
			cfg.Targets = []OutputTarget{CustomOutput(&buf)}
			cfg.Level = LevelInfo
			cfg.FatalHandler = func() { exited = true }
			logger, err := New(cfg)
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}

			tt.logFunc(logger)

			if !exited {
				t.Error("Fatal handler should be called")
			}
			if !strings.Contains(buf.String(), tt.expected) {
				t.Errorf("Expected %q in output", tt.expected)
			}
		})
	}
}

// ============================================================================
// LEVEL MANAGEMENT
// ============================================================================

// TestLoggerLevelManagement pins level filtering, runtime level changes and
// the invalid-level rejection.
func TestLoggerLevelManagement(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.Debug("debug message")
	if buf.Len() != 0 {
		t.Error("Debug message should not be logged at Info level")
	}

	logger.Info("info message")
	if buf.Len() == 0 {
		t.Error("Info message should be logged at Info level")
	}

	buf.Reset()
	if err := logger.SetLevel(LevelDebug); err != nil {
		t.Fatalf("SetLevel(LevelDebug) error: %v", err)
	}
	logger.Debug("debug message")
	if buf.Len() == 0 {
		t.Error("Debug message should be logged after setting level to Debug")
	}

	if err := logger.SetLevel(LogLevel(99)); err == nil {
		t.Error("SetLevel() should return error for invalid level")
	}
}

// TestIsLevelEnabled pins the level predicates against the static level,
// including convenience-method truth tables and SetLevel/IsLevelEnabled
// thread safety.
func TestIsLevelEnabled(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create logger: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	t.Run("IsLevelEnabled general method", func(t *testing.T) {
		tests := []struct {
			level LogLevel
			want  bool
		}{
			{LevelDebug, false},
			{LevelInfo, true},
			{LevelWarn, true},
			{LevelError, true},
			{LevelFatal, true},
		}
		for _, tt := range tests {
			if got := logger.IsLevelEnabled(tt.level); got != tt.want {
				t.Errorf("IsLevelEnabled(%v) at Info = %v, want %v", tt.level, got, tt.want)
			}
		}
	})

	t.Run("convenience methods", func(t *testing.T) {
		cases := []struct {
			level                           LogLevel
			debug, info, warn, lgErr, fatal bool
		}{
			{LevelInfo, false, true, true, true, true},
			{LevelDebug, true, true, true, true, true},
			{LevelError, false, false, false, true, true},
		}
		for _, tc := range cases {
			t.Run(tc.level.String(), func(t *testing.T) {
				if err := logger.SetLevel(tc.level); err != nil {
					t.Fatalf("SetLevel(%v) error: %v", tc.level, err)
				}
				if logger.IsDebugEnabled() != tc.debug {
					t.Errorf("IsDebugEnabled() at %s = %v, want %v", tc.level, !tc.debug, tc.debug)
				}
				if logger.IsInfoEnabled() != tc.info {
					t.Errorf("IsInfoEnabled() at %s = %v, want %v", tc.level, !tc.info, tc.info)
				}
				if logger.IsWarnEnabled() != tc.warn {
					t.Errorf("IsWarnEnabled() at %s = %v, want %v", tc.level, !tc.warn, tc.warn)
				}
				if logger.IsErrorEnabled() != tc.lgErr {
					t.Errorf("IsErrorEnabled() at %s = %v, want %v", tc.level, !tc.lgErr, tc.lgErr)
				}
				if logger.IsFatalEnabled() != tc.fatal {
					t.Errorf("IsFatalEnabled() at %s = %v, want %v", tc.level, !tc.fatal, tc.fatal)
				}
			})
		}
	})

	t.Run("thread safety", func(t *testing.T) {
		var wg sync.WaitGroup
		for range 100 {
			wg.Add(2)
			go func() {
				defer wg.Done()
				logger.IsLevelEnabled(LevelInfo)
			}()
			go func() {
				defer wg.Done()
				_ = logger.SetLevel(LevelDebug)
			}()
		}
		wg.Wait()
	})
}

// TestNilLoggerLevelPredicates pins the nil-receiver branches of the level
// predicates: every Is*Enabled on a nil *Logger reports false without
// panicking, and the generic IsLevelEnabled agrees with them.
func TestNilLoggerLevelPredicates(t *testing.T) {
	var l *Logger

	if l.IsDebugEnabled() {
		t.Error("nil IsDebugEnabled() = true, want false")
	}
	if l.IsInfoEnabled() {
		t.Error("nil IsInfoEnabled() = true, want false")
	}
	if l.IsWarnEnabled() {
		t.Error("nil IsWarnEnabled() = true, want false")
	}
	if l.IsErrorEnabled() {
		t.Error("nil IsErrorEnabled() = true, want false")
	}
	if l.IsFatalEnabled() {
		t.Error("nil IsFatalEnabled() = true, want false")
	}
	if l.IsLevelEnabled(LevelFatal) {
		t.Error("nil IsLevelEnabled(LevelFatal) = true, want false")
	}
}

// TestLevelEnabledMatrix pins the full configured-level × predicate truth
// table with hard-coded expectations: predicate P at configured level L is
// enabled exactly when P >= L, IsLevelEnabled(LevelFatal) stays true for every
// valid gate, and IsLevelEnabled(LevelFatal+1) is false at every gate —
// matching the shouldLog level gate.
func TestLevelEnabledMatrix(t *testing.T) {
	logger, err := New(Config{Targets: []OutputTarget{CustomOutput(io.Discard)}})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	tests := []struct {
		name                            string
		setLevel                        LogLevel
		debug, info, warn, lgErr, fatal bool // convenience predicates
		fatalGeneric, aboveFatal        bool // IsLevelEnabled(LevelFatal), IsLevelEnabled(LevelFatal+1)
	}{
		{"debug", LevelDebug, true, true, true, true, true, true, false},
		{"info", LevelInfo, false, true, true, true, true, true, false},
		{"warn", LevelWarn, false, false, true, true, true, true, false},
		{"error", LevelError, false, false, false, true, true, true, false},
		{"fatal", LevelFatal, false, false, false, false, true, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := logger.SetLevel(tt.setLevel); err != nil {
				t.Fatalf("SetLevel(%v) error: %v", tt.setLevel, err)
			}
			checks := []struct {
				name string
				got  bool
				want bool
			}{
				{"IsDebugEnabled()", logger.IsDebugEnabled(), tt.debug},
				{"IsInfoEnabled()", logger.IsInfoEnabled(), tt.info},
				{"IsWarnEnabled()", logger.IsWarnEnabled(), tt.warn},
				{"IsErrorEnabled()", logger.IsErrorEnabled(), tt.lgErr},
				{"IsFatalEnabled()", logger.IsFatalEnabled(), tt.fatal},
				{"IsLevelEnabled(LevelFatal)", logger.IsLevelEnabled(LevelFatal), tt.fatalGeneric},
				{"IsLevelEnabled(LevelFatal+1)", logger.IsLevelEnabled(LevelFatal + 1), tt.aboveFatal},
			}
			for _, c := range checks {
				if c.got != c.want {
					t.Errorf("%s at %v = %v, want %v", c.name, tt.setLevel, c.got, c.want)
				}
			}
		})
	}
}

// ============================================================================
// LOGGER EDGE CASES
// ============================================================================

// TestLoggerEdgeCases pins degenerate-input behavior: nil writers, the
// MaxWriters cap, closed-logger calls, empty/nil inputs and huge messages.
func TestLoggerEdgeCases(t *testing.T) {
	t.Run("NilWriter", func(t *testing.T) {
		logger, err := New(DefaultConfig())
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		if err := logger.AddWriter(nil); err == nil {
			t.Error("AddWriter(nil) should return error")
		}
		if err := logger.RemoveWriter(nil); err == nil {
			t.Error("RemoveWriter(nil) should return error")
		}
	})

	t.Run("MaxWritersExceeded", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		writers := make([]io.Writer, 0, 100)
		for range 99 {
			var b bytes.Buffer
			writers = append(writers, &b)
		}
		logger.writersPtr.Store(&writers)

		var buf100 bytes.Buffer
		if err := logger.AddWriter(&buf100); err != nil {
			t.Errorf("Adding 100th writer should succeed, got %v", err)
		}

		var buf101 bytes.Buffer
		if err := logger.AddWriter(&buf101); err == nil {
			t.Error("Adding 101st writer should fail")
		}
	})

	t.Run("ClosedLogger", func(t *testing.T) {
		logger, err := New(DefaultConfig())
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		_ = logger.Close() // best-effort cleanup

		var buf bytes.Buffer
		if err := logger.AddWriter(&buf); err == nil {
			t.Error("AddWriter on closed logger should fail")
		}
		logger.Info("test") // Should not panic
	})

	t.Run("EmptyAndNilInputs", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.Info()
		logger.Info("")
		if buf.Len() == 0 {
			t.Error("Empty Info calls should still produce some output")
		}

		buf.Reset()
		logger.InfoWith("test")
		if buf.Len() == 0 {
			t.Error("InfoWith with no fields should produce output")
		}

		// An empty message must not drop the structured fields.
		buf.Reset()
		logger.InfoWith("", String("key", "value"))
		if !strings.Contains(buf.String(), "key=value") {
			t.Errorf("fields should survive an empty message, got: %q", buf.String())
		}
	})

	t.Run("LargeMessage", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.Info(strings.Repeat("test", 10000))
		if !strings.Contains(buf.String(), "test") {
			t.Error("Large message content should appear in output")
		}
	})
}

// ============================================================================
// LOGGING PIPELINES
// ============================================================================

// TestFullLoggingPipeline exercises the text pipeline against a real file:
// plain, formatted and structured calls must all land on disk.
func TestFullLoggingPipeline(t *testing.T) {
	tmpFile := t.TempDir() + "/test.log"

	fw, err := NewFileWriter(tmpFile, DefaultFileWriterConfig())
	if err != nil {
		t.Fatalf("NewFileWriter() error: %v", err)
	}
	defer func() { _ = fw.Close() }() // best-effort cleanup

	cfg := DefaultConfig()
	cfg.Level = LevelInfo
	cfg.IncludeTime = true
	cfg.IncludeLevel = true
	cfg.DynamicCaller = false
	cfg.Targets = []OutputTarget{CustomOutput(fw)}
	cfg.Security = DefaultSecurityConfig()
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.Info("simple message")
	logger.Infof("formatted %s", "message")
	logger.InfoWith("structured", String("key", "value"))

	data, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	content := string(data)
	for _, want := range []string{"simple message", "formatted message", "structured"} {
		if !strings.Contains(content, want) {
			t.Errorf("Log should contain %q", want)
		}
	}
}

// TestJSONLoggingPipeline pins the JSON pipeline shape: valid JSON carrying
// message and level keys.
func TestJSONLoggingPipeline(t *testing.T) {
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

	logger.InfoWith("test", String("key", "value"), Int("count", 42))

	var jsonData map[string]any
	if err := json.Unmarshal(buf.Bytes(), &jsonData); err != nil {
		t.Fatalf("Output is not valid JSON: %v (%q)", err, buf.String())
	}

	if jsonData["message"] == nil {
		t.Error("JSON should have message field")
	}
	if jsonData["level"] == nil {
		t.Error("JSON should have level field")
	}
}

// TestDefaultJSONOptions pins the default JSON option set.
func TestDefaultJSONOptions(t *testing.T) {
	opts := DefaultJSONOptions()

	if opts == nil {
		t.Fatal("DefaultJSONOptions() should not return nil")
	}
	if opts.PrettyPrint {
		t.Error("Default should not use pretty print")
	}
	if opts.Indent != defaultJSONIndent {
		t.Errorf("Default indent = %q, want %q", opts.Indent, defaultJSONIndent)
	}
	if opts.FieldNames == nil {
		t.Error("Default should have field names")
	}
}

// ============================================================================
// LOGGER CLOSE
// ============================================================================

// TestLoggerClose pins double-Close safety and that Close does not exit or
// panic on stdout-backed loggers.
func TestLoggerClose(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "test.log")

	fw, err := NewFileWriter(tmpFile, DefaultFileWriterConfig())
	if err != nil {
		t.Fatalf("NewFileWriter() error: %v", err)
	}
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(fw)}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	if err := logger.Close(); err != nil {
		t.Errorf("Close() error = %v", err)
	}
	// Double close should be safe
	if err := logger.Close(); err != nil {
		t.Errorf("Second Close() should not error, got %v", err)
	}

	// Should not close stdout/stderr
	stdoutCfg := DefaultConfig()
	stdoutCfg.Targets = []OutputTarget{CustomOutput(os.Stdout)}
	stdoutLogger, err := New(stdoutCfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	_ = stdoutLogger.Close() // Should not panic or exit (best-effort)
}

// TestTimeFormatConfiguration pins IncludeTime/TimeFormat combinations,
// including the layout edge case: a non-reference layout (no date elements)
// validates as a literal, so the stamp renders verbatim and the entry is
// neither dropped nor panicked on.
func TestTimeFormatConfiguration(t *testing.T) {
	tests := []struct {
		name        string
		includeTime bool
		timeFormat  string
		expected    []string
	}{
		{"CustomFormat", true, "2006-01-02", []string{"-", "test message"}},
		{"Disabled", false, "", []string{"test message"}},
		{"LiteralLayout", true, "invalid-format-string", []string{"invalid-format-string", "test message"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			cfg := DefaultConfig()
			cfg.Targets = []OutputTarget{CustomOutput(&buf)}
			cfg.Level = LevelInfo
			cfg.IncludeTime = tt.includeTime
			if tt.timeFormat != "" {
				cfg.TimeFormat = tt.timeFormat
			}
			logger, err := New(cfg)
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}
			defer func() { _ = logger.Close() }() // best-effort cleanup

			logger.Info("test message")

			output := buf.String()
			for _, expected := range tt.expected {
				if !strings.Contains(output, expected) {
					t.Errorf("%s output should contain %q, got: %s", tt.name, expected, output)
				}
			}
		})
	}
}

// ============================================================================
// SHUTDOWN
// ============================================================================

// TestLoggerShutdown pins the Shutdown lifecycle: clean completion, the
// already-closed no-op, and post-shutdown state.
// TestTimeFieldSubSecondPrecisionDefaultFormat pins the AD-002 M7 fix
// end-to-end: a Time field renders full sub-second precision under the
// default layout in both text and JSON formats (the internal formatter
// tests pin the rendering layer; this pins the logger pipeline).
func TestTimeFieldSubSecondPrecisionDefaultFormat(t *testing.T) {
	ts := time.Unix(1000000000, 123456789).UTC()
	want := "2001-09-09T01:46:40.123456789Z"

	for _, tc := range []struct {
		name   string
		format LogFormat
	}{
		{"text", FormatText},
		{"json", FormatJSON},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Targets = nil
			cfg.Format = tc.format
			cfg.IncludeTime = false
			cfg.IncludeLevel = false
			logger, err := New(cfg)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer func() { _ = logger.Close() }()

			var buf bytes.Buffer
			if err := logger.AddWriter(&buf); err != nil {
				t.Fatalf("AddWriter: %v", err)
			}
			logger.InfoWith("m", Time("t", ts))
			if !strings.Contains(buf.String(), want) {
				t.Fatalf("%s output missing sub-second time %s: %q", tc.name, want, buf.String())
			}
		})
	}
}
func TestLoggerShutdown(t *testing.T) {
	t.Run("Shutdown closes the logger", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}

		logger.Info("before shutdown")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := logger.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown error = %v", err)
		}
		if !logger.IsClosed() {
			t.Error("Logger should be closed after Shutdown")
		}
	})

	t.Run("Shutdown on already-closed logger", func(t *testing.T) {
		logger, err := New(DefaultConfig())
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		_ = logger.Close() // best-effort cleanup

		if err := logger.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown on already-closed logger error = %v", err)
		}
	})
}

// ============================================================================
// ENTRY METHODS (FULL TABLE)
// ============================================================================

// TestLoggerEntryMethods consolidates every LoggerEntry call shape: the
// per-level convenience methods, the generic level-parameterized methods,
// and the FATAL variants (which run a custom FatalHandler instead of
// exiting). Every row asserts both the message and that the entry's pre-set
// field survives into the output.
func TestLoggerEntryMethods(t *testing.T) {
	tests := []struct {
		name     string
		logFunc  func(*LoggerEntry)
		expected string
	}{
		// Per-level convenience methods
		{"Debug", func(e *LoggerEntry) { e.Debug("debug msg") }, "debug msg"},
		{"Info", func(e *LoggerEntry) { e.Info("info msg") }, "info msg"},
		{"Warn", func(e *LoggerEntry) { e.Warn("warn msg") }, "warn msg"},
		{"Error", func(e *LoggerEntry) { e.Error("error msg") }, "error msg"},
		{"Fatal", func(e *LoggerEntry) { e.Fatal("fatal msg") }, "fatal msg"},
		// Formatted variants
		{"Debugf", func(e *LoggerEntry) { e.Debugf("debug: %s", "formatted") }, "debug: formatted"},
		{"Infof", func(e *LoggerEntry) { e.Infof("info: %d", 42) }, "info: 42"},
		{"Warnf", func(e *LoggerEntry) { e.Warnf("warn: %v", true) }, "warn: true"},
		{"Errorf", func(e *LoggerEntry) { e.Errorf("error: %s", "test") }, "error: test"},
		{"Fatalf", func(e *LoggerEntry) { e.Fatalf("fatal: %s", "test") }, "fatal: test"},
		// Structured variants
		{"DebugWith", func(e *LoggerEntry) { e.DebugWith("debug msg", String("extra", "debug")) }, "debug msg"},
		{"InfoWith", func(e *LoggerEntry) { e.InfoWith("info msg", String("extra", "info")) }, "info msg"},
		{"WarnWith", func(e *LoggerEntry) { e.WarnWith("warn msg", String("extra", "warn")) }, "warn msg"},
		{"ErrorWith", func(e *LoggerEntry) { e.ErrorWith("error msg", String("extra", "error")) }, "error msg"},
		{"FatalWith", func(e *LoggerEntry) { e.FatalWith("fatal msg", String("extra", "fatal")) }, "fatal msg"},
		// Generic level-parameterized methods
		{"Log", func(e *LoggerEntry) { e.Log(LevelInfo, "info message") }, "info message"},
		{"Logf", func(e *LoggerEntry) { e.Logf(LevelWarn, "warning: %s", "test") }, "warning: test"},
		{"LogWith", func(e *LoggerEntry) { e.LogWith(LevelError, "error message", String("extra", "data")) }, "error message"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			cfg := DefaultConfig()
			cfg.Targets = []OutputTarget{CustomOutput(&buf)}
			cfg.Level = LevelDebug
			cfg.FatalHandler = func() {} // entry.Fatal* must not os.Exit
			logger, err := New(cfg)
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}
			defer func() { _ = logger.Close() }() // best-effort cleanup

			entry := logger.WithFields(String("service", "api"))
			tt.logFunc(entry)

			output := buf.String()
			if !strings.Contains(output, tt.expected) {
				t.Errorf("Entry.%s() should contain %q, got: %s", tt.name, tt.expected, output)
			}
			if !strings.Contains(output, "service=api") {
				t.Errorf("Entry.%s() should carry the entry's pre-set field, got: %s", tt.name, output)
			}
		})
	}
}

// ============================================================================
// PRINT / VISUALIZATION METHODS ON THE LOGGER
// ============================================================================

// TestLoggerPrintMethods pins Print/Println/Printf on the logger.
func TestLoggerPrintMethods(t *testing.T) {
	tests := []struct {
		name     string
		logFunc  func(*Logger)
		expected string
	}{
		{"Print", func(l *Logger) { l.Print("test", "print") }, "test print"},
		{"Println", func(l *Logger) { l.Println("test", "println") }, "test println"},
		{"Printf", func(l *Logger) { l.Printf("test %s", "formatted") }, "test formatted"},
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

			tt.logFunc(logger)

			if output := buf.String(); !strings.Contains(output, tt.expected) {
				t.Errorf("logger.%s() should contain %q, got: %s", tt.name, tt.expected, output)
			}
		})
	}
}

// TestLoggerVisualizationMethods pins instance-level Text/Textf/JSON/JSONF.
func TestLoggerVisualizationMethods(t *testing.T) {
	tests := []struct {
		name     string
		logFunc  func(*Logger)
		expected []string
	}{
		{"Text", func(l *Logger) { l.Text("test data") }, []string{"test data"}},
		{"Textf", func(l *Logger) { l.Textf("test %s", "formatted") }, []string{"test formatted"}},
		{"JSON", func(l *Logger) { l.JSON(map[string]string{"key": "value"}) }, []string{`"key"`, `"value"`}},
		{"JSONF", func(l *Logger) { l.JSONF("test: %s", "formatted") }, []string{"test: formatted"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger, err := New()
			if err != nil {
				t.Fatalf("Failed to create logger: %v", err)
			}
			defer func() { _ = logger.Close() }() // best-effort cleanup

			output := captureStdoutString(t, func() { tt.logFunc(logger) })

			for _, exp := range tt.expected {
				if !strings.Contains(output, exp) {
					t.Errorf("logger.%s() should contain %q, got: %s", tt.name, exp, output)
				}
			}
		})
	}
}

// ============================================================================
// COMPLEX TYPE FORMATTING
// ============================================================================

// TestComplexTypeFormatting pins how composite message arguments render.
func TestComplexTypeFormatting(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	tests := []struct {
		name     string
		log      func()
		contains string
	}{
		{"SliceFormatting", func() { logger.Info("Users:", []string{"alice", "bob"}) }, `["alice","bob"]`},
		{"MapFormatting", func() { logger.Info("Config:", map[string]int{"a": 1, "b": 2}) }, `{"`},
		{"NestedSliceFormatting", func() { logger.Info("Matrix:", [][]int{{1, 2}, {3, 4}}) }, `[[`},
		{"NilSliceFormatting", func() { logger.Info("Nil:", []string(nil)) }, `[]`},
		{"EmptySliceFormatting", func() { logger.Info("Empty:", []int{}) }, `[]`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf.Reset()
			tt.log()
			if !strings.Contains(buf.String(), tt.contains) {
				t.Errorf("%s: expected %q in output, got: %s", tt.name, tt.contains, buf.String())
			}
		})
	}
}

// ============================================================================
// JSON OUTPUT
// ============================================================================

// TestJSONWithSpecialCharacters pins valid-JSON output for unicode, control
// sequences, slashes and quotes.
func TestJSONWithSpecialCharacters(t *testing.T) {
	tests := []struct {
		name    string
		message string
	}{
		{"Unicode", "Hello 世界 🌍"},
		{"Newlines", "line1\nline2\ttab"},
		{"JSONSpecial", `path "C:\Users\test" with \slashes/`},
		{"Quotes", `He said "hello world"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			cfg := DefaultConfig()
			cfg.Targets = []OutputTarget{CustomOutput(&buf)}
			cfg.Level = LevelInfo
			cfg.Format = FormatJSON
			logger, err := New(cfg)
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}

			logger.Info(tt.message)

			var jsonData map[string]any
			if err := json.Unmarshal(buf.Bytes(), &jsonData); err != nil {
				t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, buf.String())
			}

			if msg, _ := jsonData["message"].(string); msg == "" {
				t.Error("Message should not be empty in JSON output")
			}
		})
	}
}

// TestSpecialCharactersInMessage pins control-character sanitization in text
// output while printable content survives.
func TestSpecialCharactersInMessage(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.Info("Test\n\x00\x1f\x1b\"message\"")

	output := buf.String()
	if strings.Contains(output, "\x00") || strings.Contains(output, "\x1f") {
		t.Error("Control characters should be sanitized")
	}
	if !strings.Contains(output, "Test") {
		t.Error("Printable content should remain")
	}
}

// ============================================================================
// CALLER REPORTING
// ============================================================================

// TestDynamicCallerDetection pins DynamicCaller file:line reporting and the
// FullPath variant's directory separators.
func TestDynamicCallerDetection(t *testing.T) {
	t.Run("DynamicCaller includes file:line", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		cfg.DynamicCaller = true
		cfg.FullPath = false
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.Info("test message")

		if !strings.Contains(buf.String(), ".go:") {
			t.Error("Dynamic caller should include file:line")
		}
	})

	t.Run("FullPath includes directory separators", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		cfg.DynamicCaller = true
		cfg.FullPath = true
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.Info("test message")

		output := buf.String()
		if !strings.Contains(output, "/") && !strings.Contains(output, "\\") {
			t.Error("FullPath should include directory separators")
		}
	})
}

// ============================================================================
// ENTRY CHAINING (WithFields / WithField)
// ============================================================================

// TestWithFields pins entry field propagation: add, single-field add, nested
// merge, key override, immutability of prior entries and LogWith merging.
func TestWithFields(t *testing.T) {
	newJSONLogger := func(t *testing.T, buf *bytes.Buffer) *Logger {
		t.Helper()
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(buf)}
		cfg.Format = FormatJSON
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		t.Cleanup(func() { _ = logger.Close() })
		return logger
	}

	t.Run("WithFields creates entry with fields", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newJSONLogger(t, &buf)

		logger.WithFields(String("service", "api")).Info("test message")

		output := buf.String()
		if !strings.Contains(output, `"service":"api"`) || !strings.Contains(output, `"message":"test message"`) {
			t.Errorf("Expected service/message in output, got: %s", output)
		}
	})

	t.Run("WithField creates entry with single field", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newJSONLogger(t, &buf)

		logger.WithField("request_id", "abc123").Info("test message")

		if !strings.Contains(buf.String(), `"request_id":"abc123"`) {
			t.Errorf("Expected request_id in output, got: %s", buf.String())
		}
	})

	t.Run("nested WithFields merges fields", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newJSONLogger(t, &buf)

		entry := logger.WithFields(String("service", "api"), String("version", "1.0"))
		entry.WithFields(String("user", "john")).Info("test message")

		output := buf.String()
		for _, want := range []string{`"service":"api"`, `"version":"1.0"`, `"user":"john"`} {
			if !strings.Contains(output, want) {
				t.Errorf("Expected %s in output, got: %s", want, output)
			}
		}
	})

	t.Run("WithFields override", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newJSONLogger(t, &buf)

		entry := logger.WithFields(String("service", "api"))
		entry.WithFields(String("service", "web")).Info("test message")

		output := buf.String()
		if !strings.Contains(output, `"service":"web"`) {
			t.Errorf("Expected field 'service:web' in output, got: %s", output)
		}
		// Should only appear once
		if count := strings.Count(output, `"service"`); count != 1 {
			t.Errorf("Expected 'service' to appear once, got %d times", count)
		}
	})

	t.Run("entry immutability", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newJSONLogger(t, &buf)

		entry1 := logger.WithFields(String("service", "api"))
		entry2 := entry1.WithFields(String("user", "john"))

		buf.Reset()
		entry1.Info("message1")
		if strings.Contains(buf.String(), `"user"`) {
			t.Errorf("entry1 should not have user field, got: %s", buf.String())
		}

		buf.Reset()
		entry2.Info("message2")
		output := buf.String()
		if !strings.Contains(output, `"service"`) || !strings.Contains(output, `"user"`) {
			t.Errorf("entry2 should have both fields, got: %s", output)
		}
	})

	t.Run("entry WithField method", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newJSONLogger(t, &buf)

		entry := logger.WithField("service", "api")
		entry.WithField("user", "john").Info("test message")

		output := buf.String()
		if !strings.Contains(output, `"service":"api"`) || !strings.Contains(output, `"user":"john"`) {
			t.Errorf("Expected both fields in output, got: %s", output)
		}
	})

	t.Run("entry LogWith merges fields", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newJSONLogger(t, &buf)

		logger.WithFields(String("service", "api")).InfoWith("test message", String("extra", "value"))

		output := buf.String()
		if !strings.Contains(output, `"service":"api"`) || !strings.Contains(output, `"extra":"value"`) {
			t.Errorf("Expected both fields in output, got: %s", output)
		}
	})
}

// ============================================================================
// ENTRY PRINT METHODS
// ============================================================================

// TestEntry_PrintMethods pins the Print/Println/Printf family on entries,
// including that entry fields reach the output.
func TestEntry_PrintMethods(t *testing.T) {
	newLogger := func(t *testing.T, buf *bytes.Buffer, format LogFormat) *Logger {
		t.Helper()
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(buf)}
		cfg.Format = format
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		t.Cleanup(func() { _ = logger.Close() })
		return logger
	}

	t.Run("Print/Println/Printf", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf, FormatText)
		entry := logger.WithFields(String("key", "value"))

		entry.Print("test", "print")
		entry.Println("test", "println")
		entry.Printf("formatted %s", "message")

		output := buf.String()
		for _, want := range []string{"test print", "test println", "formatted message"} {
			if !strings.Contains(output, want) {
				t.Errorf("Expected %q in output, got: %s", want, output)
			}
		}
	})

	t.Run("Entry carries fields to print methods", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf, FormatJSON)

		logger.WithFields(String("request_id", "abc123")).Print("test message")

		output := buf.String()
		if !strings.Contains(output, "request_id") || !strings.Contains(output, "abc123") {
			t.Errorf("Expected field in output, got: %s", output)
		}
	})
}

// countingStringer counts how many times its String method runs.
type countingStringer struct {
	calls *int32
}

func (c countingStringer) String() string {
	atomic.AddInt32(c.calls, 1)
	return "counted"
}

// TestLoggerEntrySkipsFormattingWhenLevelDisabled verifies that the entry
// layer formats its arguments only after the level gate passes — the same
// contract (*Logger).Log/Logf already honor — that a gate pass writes exactly
// once, and that nil entries and entries without a logger are safe no-ops.
// Absorbs the former errors_test.go TestEntryDispatchGate rows.
func TestLoggerEntrySkipsFormattingWhenLevelDisabled(t *testing.T) {
	t.Run("gate rejection skips argument formatting", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelError
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = logger.Close() }()

		var calls int32
		entry := logger.WithFields(String("request_id", "abc123"))

		// Below the configured level: neither Log's direct String() call nor
		// Logf's %v formatting (which also invokes String()) may run — through
		// the public wrappers and the dispatchers directly alike.
		entry.Info(countingStringer{calls: &calls})
		entry.Infof("value=%v", countingStringer{calls: &calls})
		entry.entryLogDispatch(LevelInfo, countingStringer{calls: &calls})
		entry.entryLogfDispatch(LevelInfo, "%v", countingStringer{calls: &calls})
		if calls != 0 {
			t.Errorf("String() ran %d times for a disabled level, want 0", calls)
		}
		if buf.Len() != 0 {
			t.Errorf("disabled-level calls wrote output: %q", buf.String())
		}
	})

	t.Run("gate pass formats the arguments and writes exactly once", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelWarn // Error and Warn both pass this gate
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = logger.Close() }()

		var calls int32
		entry := logger.WithField("k", "v")

		// At/above the configured level: formatting runs exactly once per call
		// and each call lands exactly one line.
		entry.Error(countingStringer{calls: &calls})
		entry.Errorf("value=%v", countingStringer{calls: &calls})
		if calls != 2 {
			t.Errorf("String() ran %d times for enabled levels, want 2", calls)
		}
		if lines := strings.Count(buf.String(), "\n"); lines != 2 {
			t.Errorf("two enabled calls wrote %d lines, want 2: %q", lines, buf.String())
		}

		buf.Reset()
		entry.entryLogDispatch(LevelWarn, "lazy-df21")
		if lines := strings.Count(buf.String(), "\n"); lines != 1 {
			t.Errorf("one dispatch wrote %d lines, want exactly 1: %q", lines, buf.String())
		}
		if !strings.Contains(buf.String(), "lazy-df21") {
			t.Errorf("output %q does not contain the dispatched message", buf.String())
		}

		buf.Reset()
		entry.entryLogfDispatch(LevelWarn, "formatted-%d", 42)
		if lines := strings.Count(buf.String(), "\n"); lines != 1 {
			t.Errorf("one formatted dispatch wrote %d lines, want exactly 1: %q", lines, buf.String())
		}
		if !strings.Contains(buf.String(), "formatted-42") {
			t.Errorf("output %q does not contain the formatted message", buf.String())
		}
	})

	t.Run("nil entry is a no-op", func(t *testing.T) {
		var e *LoggerEntry
		e.entryLogDispatch(LevelInfo, "boom")        // must not panic
		e.entryLogfDispatch(LevelInfo, "boom %v", 1) // must not panic
		e.entryLogWithDispatch(LevelInfo, "boom", String("k", "v"))
	})

	t.Run("entry with nil logger is a no-op", func(t *testing.T) {
		e := &LoggerEntry{}
		e.entryLogDispatch(LevelInfo, "boom")        // must not panic
		e.entryLogfDispatch(LevelInfo, "boom %v", 1) // must not panic
		e.entryLogWithDispatch(LevelInfo, "boom", String("k", "v"))
	})
}

// ============================================================================
// SAMPLING
// ============================================================================

// TestSampling pins the sampling state machine: disabled pass-through,
// Initial-only, Initial+Thereafter cadence, runtime reconfiguration, the
// getter and the nil-disables contract.
func TestSampling(t *testing.T) {
	newLogger := func(t *testing.T, buf *bytes.Buffer) *Logger {
		t.Helper()
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(buf)}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		t.Cleanup(func() { _ = logger.Close() })
		return logger
	}

	logLines := func(t *testing.T, logger *Logger, n int) int {
		t.Helper()
		for range n {
			logger.Info("test")
		}
		return n
	}

	t.Run("disabled sampling logs everything", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf)

		if lines := logLines(t, logger, 100); lines != 100 {
			t.Fatalf("setup wrote %d lines", lines)
		}
		if lines := strings.Count(buf.String(), "\n"); lines != 100 {
			t.Errorf("Expected 100 lines, got %d", lines)
		}
	})

	t.Run("sampling with Initial only", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf)
		logger.SetSampling(&SamplingConfig{Enabled: true, Initial: 10, Thereafter: 0})

		logLines(t, logger, 100)

		if lines := strings.Count(buf.String(), "\n"); lines != 10 {
			t.Errorf("Expected 10 lines (Initial only), got %d", lines)
		}
	})

	t.Run("sampling with Thereafter", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf)
		// Initial=5, Thereafter=5 means: first 5 always, then 1 out of every 5
		logger.SetSampling(&SamplingConfig{Enabled: true, Initial: 5, Thereafter: 5})

		logLines(t, logger, 25)

		// Expected: 5 (initial) + 4 (20/5 thereafter) = 9
		if lines := strings.Count(buf.String(), "\n"); lines != 9 {
			t.Errorf("Expected 9 lines (5 initial + 4 thereafter), got %d", lines)
		}
	})

	t.Run("GetSampling returns config", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Sampling = &SamplingConfig{Enabled: true, Initial: 10, Thereafter: 5, Tick: time.Minute}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		config := logger.GetSampling()
		if config == nil {
			t.Fatal("Expected sampling config, got nil")
		}
		if config.Initial != 10 || config.Thereafter != 5 || config.Tick != time.Minute {
			t.Errorf("GetSampling() = %+v, want Initial=10 Thereafter=5 Tick=1m", config)
		}
	})

	t.Run("SetSampling nil disables sampling", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf)
		logger.SetSampling(&SamplingConfig{Enabled: true, Initial: 1, Thereafter: 100})
		logger.SetSampling(nil)

		logLines(t, logger, 10)

		if lines := strings.Count(buf.String(), "\n"); lines != 10 {
			t.Errorf("Expected 10 lines after disabling sampling, got %d", lines)
		}
	})

	t.Run("sampling with Initial=0 starts immediately", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		cfg.Sampling = &SamplingConfig{Enabled: true, Initial: 0, Thereafter: 1, Tick: time.Minute}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		for range 10 {
			logger.Info("test message")
		}

		// With Initial=0, sampling starts immediately: some messages must
		// still be logged, not all of them silently dropped.
		if lines := strings.Count(buf.String(), "test message"); lines == 0 {
			t.Error("Sampling with Initial=0 should still log some messages")
		}
	})
}

// ============================================================================
// LEVEL RESOLVER
// ============================================================================

// TestLevelResolver pins the dynamic level resolver: storage, gating, the
// nil fallback to the static level, runtime toggling, predicate agreement
// and the panic fallback.
func TestLevelResolver(t *testing.T) {
	newLogger := func(t *testing.T, buf *bytes.Buffer) *Logger {
		t.Helper()
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(buf)}
		cfg.Level = LevelDebug
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		t.Cleanup(func() { _ = logger.Close() })
		return logger
	}

	t.Run("SetLevelResolver stores resolver", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf)

		logger.SetLevelResolver(func(context.Context) LogLevel { return LevelWarn })

		if logger.GetLevelResolver() == nil {
			t.Error("Expected resolver to be set")
		}
	})

	t.Run("resolver affects logging without context", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf)
		logger.SetLevelResolver(func(context.Context) LogLevel { return LevelWarn })

		logger.Debug("debug message") // Should be filtered
		logger.Info("info message")   // Should be filtered
		logger.Warn("warn message")   // Should appear
		logger.Error("error message") // Should appear

		output := buf.String()
		if strings.Contains(output, "debug message") || strings.Contains(output, "info message") {
			t.Error("Debug/Info should be filtered by resolver")
		}
		if !strings.Contains(output, "warn message") || !strings.Contains(output, "error message") {
			t.Error("Warn/Error should appear")
		}
	})

	t.Run("nil resolver uses static level", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		logger.SetLevelResolver(func(context.Context) LogLevel { return LevelWarn })
		logger.SetLevelResolver(nil)

		logger.Debug("debug message") // Should be filtered (static level is Info)
		logger.Info("info message")   // Should appear

		output := buf.String()
		if strings.Contains(output, "debug message") {
			t.Error("Debug should be filtered by static level")
		}
		if !strings.Contains(output, "info message") {
			t.Error("Info should appear")
		}
	})

	t.Run("dynamic level changes at runtime", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf)

		highLoad := false
		logger.SetLevelResolver(func(context.Context) LogLevel {
			if highLoad {
				return LevelWarn
			}
			return LevelDebug
		})

		logger.Debug("debug 1")
		if !strings.Contains(buf.String(), "debug 1") {
			t.Error("Debug should appear under normal load")
		}

		buf.Reset()

		highLoad = true
		logger.Debug("debug 2") // Should be filtered
		logger.Warn("warn 1")   // Should appear

		output := buf.String()
		if strings.Contains(output, "debug 2") {
			t.Error("Debug should be filtered under high load")
		}
		if !strings.Contains(output, "warn 1") {
			t.Error("Warn should appear under high load")
		}
	})

	t.Run("IsLevelEnabled honors resolver", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf) // static level Debug, resolver stricter
		logger.SetLevelResolver(func(context.Context) LogLevel { return LevelWarn })

		if logger.IsDebugEnabled() || logger.IsInfoEnabled() {
			t.Error("IsDebugEnabled/IsInfoEnabled must honor the resolver (Warn), not the static level (Debug)")
		}
		if !logger.IsWarnEnabled() || !logger.IsErrorEnabled() {
			t.Error("IsWarnEnabled/IsErrorEnabled must be true under a Warn resolver")
		}
		if !logger.IsLevelEnabled(LevelWarn) || logger.IsLevelEnabled(LevelInfo) {
			t.Error("IsLevelEnabled must reflect the resolver's effective level")
		}

		// The predicate must agree with actual gating.
		logger.Debug("debug should not appear")
		if strings.Contains(buf.String(), "debug should not appear") {
			t.Error("Debug filtered by the gate but reported enabled — predicate and gate disagree")
		}
	})

	t.Run("IsLevelEnabled falls back to static level on resolver panic", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		logger.SetLevelResolver(func(context.Context) LogLevel { panic("resolver boom") })

		if logger.IsDebugEnabled() {
			t.Error("panicking resolver must fall back to the static level (Info): Debug disabled")
		}
		if !logger.IsInfoEnabled() || !logger.IsFatalEnabled() {
			t.Error("panicking resolver must fall back to the static level (Info): Info/Fatal enabled")
		}
	})

	t.Run("IsLevelEnabled rejects levels above fatal", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newLogger(t, &buf)

		if logger.IsLevelEnabled(LevelFatal + 1) {
			t.Error("levels above LevelFatal must be reported disabled, matching the gate")
		}
	})

	// Migrated from package_api_test.go's TestConfigLevelResolver.
	t.Run("default config installs no resolver", func(t *testing.T) {
		if cfg := DefaultConfig(); cfg.LevelResolver != nil {
			t.Error("DefaultConfig().LevelResolver != nil, want nil (dynamic resolution is opt-in)")
		}

		var buf bytes.Buffer
		logger := newLogger(t, &buf)
		if logger.GetLevelResolver() != nil {
			t.Error("fresh logger from a default config must not carry a resolver")
		}
	})

	// Migrated from package_api_test.go's TestConfigLevelResolver.
	t.Run("Clone preserves LevelResolver", func(t *testing.T) {
		cfg := NewTestConfigWithBuffer(&bytes.Buffer{})
		cfg.LevelResolver = func(context.Context) LogLevel { return LevelError }

		clone := cfg.Clone()
		if clone.LevelResolver == nil {
			t.Fatal("Clone() dropped the LevelResolver, want the function value preserved")
		}
		// Function values are shared by Clone, not deep-copied — compare
		// behavior (same input, same level), not pointer identity.
		if got := clone.LevelResolver(context.Background()); got != LevelError {
			t.Errorf("cloned resolver returned %v, want LevelError", got)
		}

		var buf bytes.Buffer
		clone.Targets = []OutputTarget{CustomOutput(&buf)}
		logger, err := New(clone)
		if err != nil {
			t.Fatalf("New(cloned config) error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		if logger.GetLevelResolver() == nil {
			t.Fatal("logger built from the cloned config must carry the resolver")
		}
		if logger.IsLevelEnabled(LevelInfo) {
			t.Error("IsLevelEnabled(LevelInfo) = true under the cloned Error-level resolver, want false")
		}
	})

	// Migrated from package_api_test.go's TestConfigLevelResolver: the
	// constructor wiring pin — a resolver set on Config gates real entries.
	t.Run("constructor installs resolver from Config", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := NewTestConfigWithBuffer(&buf)
		cfg.LevelResolver = func(context.Context) LogLevel { return LevelError }

		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.Info("resolver-dropped") // gated out by the resolver
		logger.Error("resolver-kept")

		out := buf.String()
		if strings.Contains(out, "resolver-dropped") {
			t.Error("Info message passed a resolver set to LevelError")
		}
		if !strings.Contains(out, "resolver-kept") {
			t.Error("Error message was dropped by a resolver set to LevelError")
		}
	})
}

// ============================================================================
// FATAL LIFECYCLE
// ============================================================================

// interruptibleBlockingWriter is a writer that blocks on Write and Close but
// can be released via cancel().
type interruptibleBlockingWriter struct {
	cancelFunc context.CancelFunc
	ctx        context.Context
}

func newInterruptibleBlockingWriter() *interruptibleBlockingWriter {
	ctx, cancel := context.WithCancel(context.Background())
	return &interruptibleBlockingWriter{cancelFunc: cancel, ctx: ctx}
}

func (w *interruptibleBlockingWriter) Write(p []byte) (n int, err error) {
	select {
	case <-time.After(10 * time.Second):
		return len(p), nil
	case <-w.ctx.Done():
		return 0, w.ctx.Err()
	}
}

func (w *interruptibleBlockingWriter) Close() error {
	select {
	case <-time.After(10 * time.Second):
		return nil
	case <-w.ctx.Done():
		return w.ctx.Err()
	}
}

func (w *interruptibleBlockingWriter) cancel() {
	if w.cancelFunc != nil {
		w.cancelFunc()
	}
}

// TestFatalTimeout verifies handleFatal completes within the flush timeout and
// still calls the FatalHandler even when Close() blocks. Stderr capture is
// skipped under the race detector (inherent os.Stderr race).
func TestFatalTimeout(t *testing.T) {
	exited := false
	var mu sync.Mutex

	cfg := DefaultConfig()
	cfg.FatalHandler = func() {
		mu.Lock()
		exited = true
		mu.Unlock()
	}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	// Replace writers with an interruptible blocking writer
	blockingWriter := newInterruptibleBlockingWriter()
	logger.writersPtr.Store(&[]io.Writer{blockingWriter})

	// The DefaultFatalFlushTimeout is 5 seconds, so we wait up to 10 seconds
	handleFatalDone := make(chan struct{})
	go func() {
		defer close(handleFatalDone)
		logger.handleFatal()
	}()

	select {
	case <-handleFatalDone:
	case <-time.After(10 * time.Second):
		blockingWriter.cancel()
		t.Fatal("handleFatal should have completed within timeout")
	}

	mu.Lock()
	if !exited {
		t.Error("FatalHandler should have been called")
	}
	mu.Unlock()

	// Release the Close() goroutine so the test does not leak it into
	// subsequent tests.
	blockingWriter.cancel()
}

// TestShutdownWithCanceledContextLeavesLoggerUsable verifies the fail-fast
// contract for an already-expired context: Shutdown must return the context
// error WITHOUT marking the logger closed. Previously the closed flag was set
// first and closeWritersLocked then aborted immediately on the canceled
// context — zero writers closed, logger permanently unusable (a retry with a
// fresh context returned nil without doing anything).
func TestShutdownWithCanceledContextLeavesLoggerUsable(t *testing.T) {
	w := &closeTrackingWriter{}
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(w)}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // expire before the call

	if err := logger.Shutdown(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Shutdown(canceled ctx) error = %v, want context.Canceled", err)
	}
	if logger.IsClosed() {
		t.Fatal("logger marked closed by a failed Shutdown; want still open and retryable")
	}
	if w.isClosed() {
		t.Fatal("writer closed by a failed Shutdown; want untouched")
	}

	// The logger must remain usable after the failed shutdown attempt.
	logger.Info("still logging")
	if w.len() == 0 {
		t.Fatal("logger did not write after a failed Shutdown")
	}

	// A retry with a live context must complete the teardown.
	if err := logger.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown(retry) error = %v", err)
	}
	if !w.isClosed() {
		t.Fatal("writer not closed by successful Shutdown retry")
	}
}

// ============================================================================
// HOOK & EXTRACTOR MANAGEMENT GUARDS
// ============================================================================

// TestErrorHandling pins the unified error handling for hook/extractor
// management on Logger: nil arguments and post-Close calls.
func TestErrorHandling(t *testing.T) {
	t.Run("AddHook returns error for nil hook", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		if err := logger.AddHook(HookBeforeLog, nil); !errors.Is(err, ErrNilHook) {
			t.Errorf("Expected ErrNilHook, got: %v", err)
		}
	})

	t.Run("AddHook returns error when logger closed", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		_ = logger.Close() // best-effort cleanup
		err = logger.AddHook(HookBeforeLog, func(ctx context.Context, h *HookContext) error { return nil })
		if !errors.Is(err, ErrLoggerClosed) {
			t.Errorf("Expected ErrLoggerClosed, got: %v", err)
		}
	})

	t.Run("AddContextExtractor nil and closed", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		if err := logger.AddContextExtractor(nil); !errors.Is(err, ErrNilExtractor) {
			t.Errorf("Expected ErrNilExtractor, got: %v", err)
		}
	})

	t.Run("AddContextExtractor returns error when logger closed", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		_ = logger.Close() // best-effort cleanup
		err = logger.AddContextExtractor(func(ctx context.Context) []Field { return nil })
		if !errors.Is(err, ErrLoggerClosed) {
			t.Errorf("Expected ErrLoggerClosed, got: %v", err)
		}
	})

	t.Run("SetHooks returns error when logger closed", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		_ = logger.Close() // best-effort cleanup
		if err := logger.SetHooks(NewHookRegistry()); !errors.Is(err, ErrLoggerClosed) {
			t.Errorf("Expected ErrLoggerClosed, got: %v", err)
		}
	})

	t.Run("SetContextExtractors returns error when logger closed", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		_ = logger.Close() // best-effort cleanup
		err = logger.SetContextExtractors(func(ctx context.Context) []Field { return nil })
		if !errors.Is(err, ErrLoggerClosed) {
			t.Errorf("Expected ErrLoggerClosed, got: %v", err)
		}
	})
}

// TestLogger_GetHooks pins GetHooks returning a nil registry when empty and a
// defensive copy otherwise.
func TestLogger_GetHooks(t *testing.T) {
	t.Run("returns nil when no hooks", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		if hooks := logger.GetHooks(); hooks != nil {
			t.Error("Expected nil hooks for new logger")
		}
	})

	t.Run("returns copy of hooks", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		noop := func(ctx context.Context, h *HookContext) error { return nil }
		if err := logger.AddHook(HookBeforeLog, noop); err != nil {
			t.Fatalf("AddHook error: %v", err)
		}

		hooks := logger.GetHooks()
		if hooks == nil {
			t.Fatal("Expected non-nil hooks")
		}
		if hooks.countFor(HookBeforeLog) != 1 {
			t.Errorf("Expected 1 BeforeLog hook, got %d", hooks.countFor(HookBeforeLog))
		}

		// Verify it's a copy
		hooks.Add(HookBeforeLog, noop)
		if logger.GetHooks().countFor(HookBeforeLog) != 1 {
			t.Error("Modifying returned hooks should not affect logger")
		}
	})
}

// TestLogger_GetSetContextExtractors pins extractor getter/setter contracts:
// nil when empty, growth on add, replacement and multi-add on set.
func TestLogger_GetSetContextExtractors(t *testing.T) {
	t.Run("returns nil when no extractors", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		if extractors := logger.GetContextExtractors(); extractors != nil {
			t.Error("Expected nil extractors for new logger")
		}
	})

	t.Run("returns extractors after add", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		extractor := func(ctx context.Context) []Field { return []Field{String("key", "value")} }
		if err := logger.AddContextExtractor(extractor); err != nil {
			t.Fatalf("AddContextExtractor failed: %v", err)
		}

		extractors := logger.GetContextExtractors()
		if len(extractors) != 1 {
			t.Fatalf("Expected 1 extractor, got %d", len(extractors))
		}
	})

	t.Run("SetContextExtractors replaces existing extractors", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		_ = logger.AddContextExtractor(func(ctx context.Context) []Field {
			return []Field{String("first", "value")}
		})

		err = logger.SetContextExtractors(func(ctx context.Context) []Field {
			return []Field{String("second", "value")}
		})
		if err != nil {
			t.Fatalf("SetContextExtractors failed: %v", err)
		}

		if extractors := logger.GetContextExtractors(); len(extractors) != 1 {
			t.Errorf("Expected 1 extractor after replace, got %d", len(extractors))
		}
	})

	t.Run("sets multiple extractors at once", func(t *testing.T) {
		logger, err := New()
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		err = logger.SetContextExtractors(
			func(ctx context.Context) []Field { return []Field{String("first", "1")} },
			func(ctx context.Context) []Field { return []Field{String("second", "2")} },
		)
		if err != nil {
			t.Fatalf("SetContextExtractors failed: %v", err)
		}

		if extractors := logger.GetContextExtractors(); len(extractors) != 2 {
			t.Errorf("Expected 2 extractors, got %d", len(extractors))
		}
	})
}

// TestLogger_TriggerHooksViaLogging pins hook invocation through the logging
// path, including the abort-on-error contract.
func TestLogger_TriggerHooksViaLogging(t *testing.T) {
	t.Run("hooks are triggered during logging", func(t *testing.T) {
		var buf bytes.Buffer
		var hookCalled bool

		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Hooks = NewHookRegistry()
		cfg.Hooks.Add(HookBeforeLog, func(ctx context.Context, h *HookContext) error {
			hookCalled = true
			return nil
		})

		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		logger.Info("test message")

		if !hookCalled {
			t.Error("Expected hook to be called during logging")
		}
	})

	t.Run("hook error stops logging", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Hooks = NewHookRegistry()
		cfg.Hooks.Add(HookBeforeLog, func(ctx context.Context, h *HookContext) error {
			return errors.New("hook error")
		})

		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }()

		logger.Info("test message")

		// Message should not be logged when hook returns error
		if buf.Len() > 0 {
			t.Error("Expected no output when hook returns error")
		}
	})
}

// TestFatalNotHookSuppressed pins the Fatal exemption from BeforeLog aborts:
// a hook error must neither swallow the entry nor skip termination — the
// entry is written and the FatalHandler still runs ("a Fatal log always
// terminates the program").
func TestFatalNotHookSuppressed(t *testing.T) {
	var buf bytes.Buffer
	handlerRan := make(chan struct{})
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	cfg.FatalHandler = func() { close(handlerRan) }
	cfg.Hooks = NewHookRegistry()
	cfg.Hooks.Add(HookBeforeLog, func(ctx context.Context, h *HookContext) error {
		return errors.New("hook veto")
	})

	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup; Close is idempotent

	logger.Fatal("fatal despite hook veto")

	select {
	case <-handlerRan:
	case <-time.After(2 * time.Second):
		t.Fatal("Fatal aborted by a BeforeLog hook did not terminate: FatalHandler not called")
	}
	if !strings.Contains(buf.String(), "fatal despite hook veto") {
		t.Errorf("Fatal entry was suppressed by the hook veto: %q", buf.String())
	}
}

// TestLevelResolverClampsOutOfRange pins clampLevel: an out-of-range resolver
// value must not silently drop Fatal (or gate everything on), M-5. Each phase
// uses a fresh logger because the Fatal variant closes its logger.
func TestLevelResolverClampsOutOfRange(t *testing.T) {
	t.Run("above-range clamps to Fatal: entries still pass", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		cfg.FatalHandler = func() {} // must not os.Exit the test process
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.SetLevelResolver(func(context.Context) LogLevel { return LogLevel(99) })

		// Clamped to the max valid level: Fatal entries must still pass the gate.
		logger.FatalWith("clamped resolver fatal", String("k", "v"))

		if !strings.Contains(buf.String(), "clamped resolver fatal") {
			t.Errorf("out-of-range resolver silently dropped a Fatal entry: %q", buf.String())
		}
	})

	t.Run("below-range clamps to Debug: entries pass", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.SetLevelResolver(func(context.Context) LogLevel { return LogLevel(-7) })
		logger.Debug("clamped resolver debug")
		if !strings.Contains(buf.String(), "clamped resolver debug") {
			t.Errorf("below-range resolver did not clamp to Debug: %q", buf.String())
		}
	})
}

// TestEntryPresetFieldsPrefiltered pins the WithFields-time field filtering:
// with no hooks/audit/validation, a sensitive preset field is redacted on
// every entry log call and the redaction is stable across calls (the
// pre-filtered slice is reused, not recomputed per call).
func TestEntryPresetFieldsPrefiltered(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	entry := logger.WithFields(String("password", "secret123"), String("user", "alice"))
	entry.Info("first")
	out1 := buf.String()
	buf.Reset()
	entry.Info("second")
	out2 := buf.String()

	for name, out := range map[string]string{"first": out1, "second": out2} {
		if strings.Contains(out, "secret123") {
			t.Errorf("%s call: sensitive preset value leaked: %s", name, out)
		}
		if !strings.Contains(out, "alice") {
			t.Errorf("%s call: non-sensitive preset field missing: %s", name, out)
		}
	}
	if !strings.Contains(out1, "first") || !strings.Contains(out2, "second") {
		t.Errorf("unexpected output: %q / %q", out1, out2)
	}
}

// TestEntryPrefilterFallsBackOnSecurityConfigChange verifies the guard: a
// SetSecurityConfig swap between WithFields and the log call must not reuse
// the stale pre-filtered result — the fields are re-filtered per call.
func TestEntryPrefilterFallsBackOnSecurityConfigChange(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	entry := logger.WithFields(String("token", "abc123xyz"))
	logger.SetSecurityConfig(HealthcareConfig()) // different pointer, patterns active

	entry.Info("after swap")
	if strings.Contains(buf.String(), "abc123xyz") {
		t.Errorf("stale pre-filter reused after security config change: %s", buf.String())
	}
}

// TestEntryWithHooksKeepsPerCallFilterTiming pins the timing contract: with
// hooks registered, preset fields are NOT pre-filtered at WithFields time —
// HookOnFilter fires once per log call, exactly as it did before the
// pre-filter fast path existed.
func TestEntryWithHooksKeepsPerCallFilterTiming(t *testing.T) {
	var buf bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf)}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	var fired int
	_ = logger.AddHook(HookOnFilter, func(ctx context.Context, h *HookContext) error { // no meaningful recovery for a test call
		fired++
		return nil
	})

	entry := logger.WithFields(String("password", "secret123"))
	entry.Info("a")
	entry.Info("b")

	if fired != 2 {
		t.Errorf("HookOnFilter fired %d times, want 2 (per-call timing preserved)", fired)
	}
	if strings.Contains(buf.String(), "secret123") {
		t.Errorf("sensitive preset value leaked: %s", buf.String())
	}
}

// TestLogFilteredPrefilteredHooksWindowBackstop calls logFilteredPrefiltered
// directly to pin both branches. Hooks branch (the rare AddHook window between
// WithFields' pre-filter and the log call): fields are re-run through
// processFields, so the redaction still applies and HookOnFilter fires.
// No-hooks branch (the fast path): fields are trusted as pre-filtered and
// written verbatim — processFields is skipped, so no second redaction pass.
func TestLogFilteredPrefilteredHooksWindowBackstop(t *testing.T) {
	t.Run("hooks branch re-filters and fires HookOnFilter", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Format = FormatJSON
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		var firedFields []string
		if err := logger.AddHook(HookOnFilter, func(ctx context.Context, h *HookContext) error {
			if key, ok := h.Metadata["field"].(string); ok {
				firedFields = append(firedFields, key)
			}
			return nil
		}); err != nil {
			t.Fatalf("AddHook error: %v", err)
		}

		// Direct call, shaped as the entry dispatcher makes it in the window
		// where hooks appeared after WithFields already pre-filtered.
		logger.logFilteredPrefiltered(LevelInfo, "backstop msg", []Field{String("password", "secret123")}, "caller:1", 0)

		out := buf.String()
		if !strings.Contains(out, "backstop msg") {
			t.Errorf("entry did not render through the backstop: %q", out)
		}
		if strings.Contains(out, "secret123") {
			t.Errorf("sensitive field was not re-filtered by the backstop: %q", out)
		}
		if !strings.Contains(out, "password") || !strings.Contains(out, "[REDACTED]") {
			t.Errorf("redacted field missing from output: %q", out)
		}
		if len(firedFields) != 1 || firedFields[0] != "password" {
			t.Errorf("HookOnFilter fired for fields %v, want exactly once for password", firedFields)
		}
	})

	t.Run("no hooks: fast path writes prefiltered fields verbatim", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Format = FormatJSON
		cfg.Level = LevelInfo
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		logger.logFilteredPrefiltered(LevelInfo, "fastpath msg", []Field{String("password", "secret123")}, "caller:1", 0)

		out := buf.String()
		if !strings.Contains(out, "fastpath msg") {
			t.Errorf("entry did not render through the fast path: %q", out)
		}
		// Contract: the fast path trusts its caller. WithFields pre-filtered
		// the fields already, and processFields is skipped here so the
		// pre-filtered result is written verbatim.
		if !strings.Contains(out, "secret123") {
			t.Errorf("fast path re-filtered fields that should pass through verbatim: %q", out)
		}
		if !strings.Contains(out, "password") {
			t.Errorf("field missing from fast-path output: %q", out)
		}
	})
}

// TestLogCoreWithDepthRateLimitedAuditBranch drives both rate-limit drop
// branches with an audit logger attached: the post-format byte gate inside
// logCoreWithDepth and the pre-format message gate inside shouldLog must each
// emit a RATE_LIMIT_EXCEEDED audit event for every dropped entry.
func TestLogCoreWithDepthRateLimitedAuditBranch(t *testing.T) {
	// newAuditLogger builds a logger whose Security has only the given rate
	// limit active (no sensitive filter, so no other audit event types fire)
	// and an async audit trail writing JSON to a temp file.
	newAuditLogger := func(t *testing.T, rateLimit *RateLimitConfig) (*Logger, string) {
		t.Helper()
		auditPath := filepath.Join(t.TempDir(), "audit.log")
		f, err := os.Create(auditPath)
		if err != nil {
			t.Fatalf("create audit file: %v", err)
		}
		t.Cleanup(func() { _ = f.Close() }) // Output is caller-owned; audit teardown never closes it

		cfg := DefaultConfig()
		cfg.Level = LevelInfo
		cfg.Targets = []OutputTarget{CustomOutput(io.Discard)}
		cfg.Security = &SecurityConfig{RateLimitConfig: rateLimit}
		cfg.Audit = &AuditConfig{
			Enabled:         true,
			Output:          f,
			BufferSize:      100,
			JSONFormat:      true,
			MinimumSeverity: AuditSeverityInfo,
		}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		t.Cleanup(func() { _ = logger.Close() }) // best-effort; explicit Close below drains the audit trail
		return logger, auditPath
	}

	t.Run("byte gate drop emits audit event", func(t *testing.T) {
		logger, auditPath := newAuditLogger(t, &RateLimitConfig{
			MaxMessagesPerSecond: 0, // message gate off: only the byte gate fires
			MaxBytesPerSecond:    1, // every formatted line exceeds this, so every call is dropped
			BurstSize:            0,
			Strategy:             RateLimitStrategyDrop,
		})

		const calls = 20
		for range calls {
			logger.Info("byte gate audit probe")
		}

		stats := logger.auditLogger.Stats()
		if got := stats.ByType[AuditEventRateLimitExceeded]; got != calls {
			t.Errorf("RATE_LIMIT_EXCEEDED audit events = %d, want %d (every call trips the 1-byte budget), stats: %+v", got, calls, stats)
		}
		if stats.Dropped != 0 {
			t.Errorf("audit dropped %d events, want 0 (buffer holds %d)", stats.Dropped, stats.BufferSize)
		}

		// Close drains the async audit worker; only then is the file complete.
		if err := logger.Close(); err != nil {
			t.Errorf("Close() error: %v", err)
		}

		data, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("read audit file: %v", err)
		}
		if !strings.Contains(string(data), "log message byte-limited") {
			t.Errorf("audit trail missing the byte-gate event: %s", data)
		}
	})

	t.Run("message gate drop emits audit event", func(t *testing.T) {
		logger, auditPath := newAuditLogger(t, &RateLimitConfig{
			MaxMessagesPerSecond: 2, // the first two calls of the window pass, every later call trips
			MaxBytesPerSecond:    0, // byte gate off
			BurstSize:            0,
			Strategy:             RateLimitStrategyDrop,
		})

		const calls = 30
		for range calls {
			logger.Info("message gate audit probe")
		}

		stats := logger.auditLogger.Stats()
		if got := stats.ByType[AuditEventRateLimitExceeded]; got == 0 {
			t.Errorf("RATE_LIMIT_EXCEEDED audit events = 0, want >0 for %d calls against a 2-message budget, stats: %+v", calls, stats)
		}

		if err := logger.Close(); err != nil {
			t.Errorf("Close() error: %v", err)
		}

		data, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("read audit file: %v", err)
		}
		if !strings.Contains(string(data), "log message rate limited") {
			t.Errorf("audit trail missing the message-gate event: %s", data)
		}
	})
}

// TestEntryWithFamilyPrefilteredFastPath pins the With-family
// zero-extra-fields dispatch (the entry's prefiltered fast path): preset
// fields render exactly once — the sensitive key is redacted once, not
// re-processed — the fast path consumes exactly one sampling slot per call,
// and an entry below the logger level consumes nothing at all.
func TestEntryWithFamilyPrefilteredFastPath(t *testing.T) {
	newEntry := func(t *testing.T, logger *Logger) *LoggerEntry {
		t.Helper()
		return logger.WithFields(String("user", "alice"), String("password", "secret123"))
	}

	t.Run("zero extra fields render preset fields with single redaction", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		entry := newEntry(t, logger)
		entry.InfoWith("with-family fast path") // zero extra fields: the path under test

		out := buf.String()
		if !strings.Contains(out, "with-family fast path") {
			t.Errorf("message missing from output: %q", out)
		}
		if !strings.Contains(out, "alice") {
			t.Errorf("non-sensitive preset field missing from output: %q", out)
		}
		if strings.Contains(out, "secret123") {
			t.Errorf("sensitive preset value leaked: %q", out)
		}
		if n := strings.Count(out, "[REDACTED]"); n != 1 {
			t.Errorf("[REDACTED] appears %d times, want exactly 1 (no double processing)", n)
		}
	})

	t.Run("fast path consumes exactly one sampling slot per call", func(t *testing.T) {
		// Initial=4, Thereafter=0: the first 4 gated calls pass, then all are
		// dropped. A double-gated path would spend two slots per call and drop
		// the third message.
		rec := NewLoggerRecorder()
		logger, err := rec.NewLogger()
		if err != nil {
			t.Fatalf("NewLogger error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup
		logger.SetSampling(&SamplingConfig{Enabled: true, Initial: 4, Thereafter: 0})

		entry := newEntry(t, logger)
		for range 3 {
			entry.InfoWith("slot probe")
		}

		if got := rec.Count(); got != 3 {
			t.Errorf("3 fast-path calls recorded %d entries, want 3 (a second gate would have consumed the budget)", got)
		}
	})

	t.Run("gated-out With-family call consumes no sampling slot", func(t *testing.T) {
		// Initial=1, Thereafter=0: only the first gated call may pass. The
		// gated-out call must return before the sampling counter — if it
		// consumed a slot, the follow-up allowed call would be the second
		// consumer and be dropped.
		rec := NewLoggerRecorder()
		logger, err := rec.NewLogger()
		if err != nil {
			t.Fatalf("NewLogger error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup
		if err := logger.SetLevel(LevelError); err != nil {
			t.Fatalf("SetLevel(LevelError) error: %v", err)
		}
		logger.SetSampling(&SamplingConfig{Enabled: true, Initial: 1, Thereafter: 0})

		entry := newEntry(t, logger)
		entry.InfoWith("gated out") // below level: early return before any consumption
		if got := rec.Count(); got != 0 {
			t.Fatalf("entry below the logger level was recorded: %d entries", got)
		}

		if err := logger.SetLevel(LevelInfo); err != nil {
			t.Fatalf("SetLevel(LevelInfo) error: %v", err)
		}
		entry.InfoWith("passes the gate")
		if got := rec.Count(); got != 1 {
			t.Errorf("allowed call recorded %d entries total, want 1 (a gated-out call must not consume a sampling slot)", got)
		}
	})
}

// TestHookOnFilterReentrancySuppressed pins the reentrancy guard's pre-funnel
// coverage: a HookOnFilter hook whose own output triggers another redaction
// must be bounded, not recurse without limit. The filter-hook dispatch runs in
// the pre-funnel phase (processFields/applyMessageSecurity), so before the
// fireFilterHook frame was counted the detector saw zero counted frames on that
// stack and a logging audit hook redacting its own message ended in an
// unrecoverable goroutine stack overflow.
func TestHookOnFilterReentrancySuppressed(t *testing.T) {
	tests := []struct {
		name    string
		trigger func(l *Logger)
		hookMsg string
	}{
		{
			name: "field-key redaction chain",
			trigger: func(l *Logger) {
				l.InfoWith("login attempt", String("password", "secret123"))
			},
			hookMsg: "audit: password=hunter2 observed in field",
		},
		{
			name: "message redaction chain",
			trigger: func(l *Logger) {
				l.Info("connect failed with password=hunter2")
			},
			hookMsg: "audit: password=hunter2 observed in message",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			cfg := DefaultConfig()
			cfg.Level = LevelInfo
			cfg.Targets = []OutputTarget{CustomOutput(&buf)}
			cfg.Security = DefaultSecurityConfig()

			var fired atomic.Int64
			logger, err := New(cfg)
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}
			// no meaningful recovery for a test call
			if err := logger.AddHook(HookOnFilter, func(ctx context.Context, h *HookContext) error {
				fired.Add(1)
				// The hook logs a credential-shaped message: redacting it
				// re-enters HookOnFilter, and the guard must suppress the
				// nested dispatch instead of recursing.
				logger.Warn(tt.hookMsg)
				return nil
			}); err != nil {
				t.Fatalf("AddHook() error: %v", err)
			}

			tt.trigger(logger)
			_ = logger.Close() // best-effort cleanup

			if got := fired.Load(); got != 1 {
				t.Errorf("HookOnFilter fired %d time(s), want 1 (outer dispatch only; nested dispatch suppressed)", got)
			}
			if out := buf.String(); !strings.Contains(out, "[REDACTED]") {
				t.Errorf("redaction marker missing from output: %s", out)
			}
			// The hook's own entry must still be written (suppression means
			// write-without-hooks, not drop).
			if out := buf.String(); !strings.Contains(out, "audit:") {
				t.Errorf("hook's entry missing from output: %s", out)
			}
		})
	}
}
