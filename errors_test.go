package dd

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/dd/internal"
)

// TestWriterErrorBoundary pins the nil-safety and formatting contract of
// WriterError, the per-writer failure record inside MultiWriterError.
func TestWriterErrorBoundary(t *testing.T) {
	t.Run("nil WriterError Error", func(t *testing.T) {
		var e *WriterError
		if got := e.Error(); got != "<nil WriterError>" {
			t.Errorf("nil WriterError.Error() = %q, want %q", got, "<nil WriterError>")
		}
	})

	t.Run("nil WriterError Unwrap", func(t *testing.T) {
		var e *WriterError
		if got := e.Unwrap(); got != nil {
			t.Errorf("nil WriterError.Unwrap() = %v, want nil", got)
		}
	})

	t.Run("WriterError with nil Err", func(t *testing.T) {
		e := &WriterError{Index: 0, Writer: io.Discard, Err: nil}
		if got := e.Error(); !strings.Contains(got, "unknown error") {
			t.Errorf("WriterError with nil Err should contain 'unknown error', got: %s", got)
		}
	})

	t.Run("WriterError Unwrap returns the cause", func(t *testing.T) {
		cause := errors.New("disk full")
		e := &WriterError{Index: 2, Writer: io.Discard, Err: cause}
		if got := e.Unwrap(); !errors.Is(got, cause) {
			t.Errorf("WriterError.Unwrap() = %v, want %v", got, cause)
		}
	})
}

// TestMultiWriterErrorBoundary pins the aggregation contract of
// MultiWriterError for nil, empty, single and multiple failure sets.
func TestMultiWriterErrorBoundary(t *testing.T) {
	t.Run("nil receiver accessors", func(t *testing.T) {
		var e *MultiWriterError
		if got := e.Error(); got != "" {
			t.Errorf("nil MultiWriterError.Error() = %q, want empty", got)
		}
		if e.HasErrors() {
			t.Error("nil MultiWriterError.HasErrors() should be false")
		}
		if got := e.ErrorCount(); got != 0 {
			t.Errorf("nil MultiWriterError.ErrorCount() = %d, want 0", got)
		}
		if got := e.FirstError(); got != nil {
			t.Errorf("nil MultiWriterError.FirstError() = %v, want nil", got)
		}
		if got := e.Unwrap(); got != nil {
			t.Errorf("nil MultiWriterError.Unwrap() = %v, want nil", got)
		}
	})

	t.Run("empty", func(t *testing.T) {
		e := &MultiWriterError{Errors: nil}
		if e.HasErrors() || e.ErrorCount() != 0 || e.FirstError() != nil {
			t.Error("empty MultiWriterError should report no errors")
		}
	})

	t.Run("single error", func(t *testing.T) {
		e := &MultiWriterError{
			Errors: []WriterError{{Index: 0, Err: errors.New("write failed")}},
		}
		if !e.HasErrors() {
			t.Error("should have errors")
		}
		if e.ErrorCount() != 1 {
			t.Errorf("ErrorCount() = %d, want 1", e.ErrorCount())
		}
		if !strings.Contains(e.Error(), "write failed") {
			t.Errorf("Error() = %q, want to contain 'write failed'", e.Error())
		}
	})

	t.Run("multiple errors", func(t *testing.T) {
		e := &MultiWriterError{
			Errors: []WriterError{
				{Index: 0, Err: errors.New("error 0")},
				{Index: 1, Err: errors.New("error 1")},
			},
		}
		if e.ErrorCount() != 2 {
			t.Errorf("ErrorCount() = %d, want 2", e.ErrorCount())
		}
		if !strings.Contains(e.Error(), "multiple writer errors") {
			t.Errorf("Error() should contain 'multiple writer errors', got: %s", e.Error())
		}
		if unwrapped := e.Unwrap(); len(unwrapped) != 2 {
			t.Errorf("Unwrap() returned %d errors, want 2", len(unwrapped))
		}
	})

	t.Run("FirstError returns first", func(t *testing.T) {
		e := &MultiWriterError{
			Errors: []WriterError{
				{Index: 0, Err: errors.New("first")},
				{Index: 1, Err: errors.New("second")},
			},
		}
		first := e.FirstError()
		if first == nil {
			t.Fatal("FirstError() should not be nil")
		}
		if !strings.Contains(first.Error(), "first") {
			t.Errorf("FirstError() = %v, want to contain 'first'", first)
		}
	})
}

// TestErrorIsAllSentinels walks every sentinel/error-code pair so a new
// sentinel without a code mapping (or vice versa) fails here first.
func TestErrorIsAllSentinels(t *testing.T) {
	sentinels := []struct {
		name string
		err  error
		code string
	}{
		{"ErrNilConfig", ErrNilConfig, errCodeNilConfig},
		{"ErrNilWriter", ErrNilWriter, errCodeNilWriter},
		{"ErrNilFilter", ErrNilFilter, errCodeNilFilter},
		{"ErrNilHook", ErrNilHook, errCodeNilHook},
		{"ErrNilExtractor", ErrNilExtractor, errCodeNilExtractor},
		{"ErrLoggerClosed", ErrLoggerClosed, errCodeLoggerClosed},
		{"ErrWriterNotFound", ErrWriterNotFound, errCodeWriterNotFound},
		{"ErrInvalidLevel", ErrInvalidLevel, errCodeInvalidLevel},
		{"ErrInvalidFormat", ErrInvalidFormat, errCodeInvalidFormat},
		{"ErrMaxWritersExceeded", ErrMaxWritersExceeded, errCodeMaxWritersExceeded},
		{"ErrEmptyFilePath", ErrEmptyFilePath, errCodeEmptyFilePath},
		{"ErrPathTooLong", ErrPathTooLong, errCodePathTooLong},
		{"ErrPathTraversal", ErrPathTraversal, errCodePathTraversal},
		{"ErrNullByte", ErrNullByte, errCodeNullByte},
		{"ErrInvalidPath", ErrInvalidPath, errCodeInvalidPath},
		{"ErrSymlinkNotAllowed", ErrSymlinkNotAllowed, errCodeSymlinkNotAllowed},
		{"ErrMaxSizeExceeded", ErrMaxSizeExceeded, errCodeMaxSizeExceeded},
		{"ErrMaxBackupsExceeded", ErrMaxBackupsExceeded, errCodeMaxBackupsExceeded},
		{"ErrBufferSizeTooLarge", ErrBufferSizeTooLarge, errCodeBufferSizeTooLarge},
		{"ErrInvalidPattern", ErrInvalidPattern, errCodeInvalidPattern},
		{"ErrEmptyPattern", ErrEmptyPattern, errCodeEmptyPattern},
		{"ErrPatternTooLong", ErrPatternTooLong, errCodePatternTooLong},
		{"ErrReDoSPattern", ErrReDoSPattern, errCodeReDoSPattern},
		{"ErrPatternFailed", ErrPatternFailed, errCodePatternFailed},
		{"ErrConfigValidation", ErrConfigValidation, errCodeConfigValidation},
		{"ErrWriterAdd", ErrWriterAdd, errCodeWriterAdd},
		{"ErrMultipleConfigs", ErrMultipleConfigs, errCodeMultipleConfigs},
		{"ErrNilMultiWriter", ErrNilMultiWriter, errCodeNilMultiWriter},
	}

	for _, tt := range sentinels {
		t.Run(tt.name, func(t *testing.T) {
			err := &LoggerError{Code: tt.code, Message: "test"}
			if !errors.Is(err, tt.err) {
				t.Errorf("errors.Is(LoggerError{Code:%q}, %v) = false", tt.code, tt.name)
			}
		})
	}
}

// TestLoggerErrorIsUnmappedCode verifies a LoggerError whose code has no
// sentinel reports false for errors.Is rather than panicking or matching
// something unrelated.
func TestLoggerErrorIsUnmappedCode(t *testing.T) {
	err := newError("ERR_UNMAPPED", "synthetic error without sentinel")
	if errors.Is(err, ErrInvalidLevel) || errors.Is(err, ErrConfigValidation) {
		t.Error("unmapped LoggerError must not match an unrelated sentinel")
	}
}

// ============================================================================
// LOGGERERROR CONSTRUCTION KIT
// ============================================================================

// TestLoggerError_Error pins the Error() formatting for bare, caused and
// contextual errors.
func TestLoggerError_Error(t *testing.T) {
	tests := []struct {
		name     string
		err      *LoggerError
		expected string
	}{
		{
			name: "error without cause",
			err: &LoggerError{
				Code:    errCodeInvalidLevel,
				Message: "level must be between 0 and 4",
			},
			expected: "[INVALID_LEVEL] level must be between 0 and 4",
		},
		{
			name: "error with cause",
			err: &LoggerError{
				Code:    errCodeConfigValidation,
				Message: "configuration validation failed",
				Cause:   errors.New("underlying error"),
			},
			expected: "[CONFIG_VALIDATION] configuration validation failed: underlying error",
		},
		{
			name: "error with context",
			err: &LoggerError{
				Code:    errCodeInvalidLevel,
				Message: "invalid level",
				Context: map[string]any{"level": 10},
			},
			expected: "[INVALID_LEVEL] invalid level",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.expected {
				t.Errorf("Error() = %q, want %q", got, tt.expected)
			}
		})
	}
}

// TestLoggerError_Unwrap pins causal chaining and the nil-cause case.
func TestLoggerError_Unwrap(t *testing.T) {
	cause := errors.New("underlying error")
	err := &LoggerError{
		Code:    errCodeConfigValidation,
		Message: "validation failed",
		Cause:   cause,
	}

	if unwrapped := err.Unwrap(); unwrapped != cause {
		t.Errorf("Unwrap() = %v, want %v", unwrapped, cause)
	}

	errNoCause := &LoggerError{
		Code:    errCodeInvalidLevel,
		Message: "no cause",
	}
	if errNoCause.Unwrap() != nil {
		t.Error("Unwrap() for nil cause should return nil")
	}
}

// TestLoggerError_Is pins errors.Is matching through the code→sentinel map,
// including non-matching codes and non-sentinel targets.
func TestLoggerError_Is(t *testing.T) {
	tests := []struct {
		name        string
		err         *LoggerError
		target      error
		shouldMatch bool
	}{
		{
			name:        "match ErrInvalidLevel",
			err:         &LoggerError{Code: errCodeInvalidLevel, Message: "invalid level provided"},
			target:      ErrInvalidLevel,
			shouldMatch: true,
		},
		{
			name:        "match ErrLoggerClosed",
			err:         &LoggerError{Code: errCodeLoggerClosed, Message: "logger is closed"},
			target:      ErrLoggerClosed,
			shouldMatch: true,
		},
		{
			name:        "no match different code",
			err:         &LoggerError{Code: errCodeInvalidLevel, Message: "invalid level"},
			target:      ErrLoggerClosed,
			shouldMatch: false,
		},
		{
			name:        "no match non-sentinel error",
			err:         &LoggerError{Code: errCodeInvalidLevel, Message: "invalid level"},
			target:      errors.New("random error"),
			shouldMatch: false,
		},
		{
			name:        "match ErrNilConfig",
			err:         &LoggerError{Code: errCodeNilConfig, Message: "config is nil"},
			target:      ErrNilConfig,
			shouldMatch: true,
		},
		{
			name:        "match ErrNilWriter",
			err:         &LoggerError{Code: errCodeNilWriter, Message: "writer is nil"},
			target:      ErrNilWriter,
			shouldMatch: true,
		},
		{
			name:        "match ErrPatternTooLong",
			err:         &LoggerError{Code: errCodePatternTooLong, Message: "pattern exceeds maximum length"},
			target:      ErrPatternTooLong,
			shouldMatch: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if errors.Is(tt.err, tt.target) != tt.shouldMatch {
				t.Errorf("errors.Is(%v, %v) should be %v", tt.err, tt.target, tt.shouldMatch)
			}
		})
	}
}

// TestNewLoggerError pins the test-side constructor fields.
func TestNewLoggerError(t *testing.T) {
	err := newError(errCodeInvalidLevel, "invalid level value")

	if err.Code != errCodeInvalidLevel {
		t.Errorf("Code = %q, want %q", err.Code, errCodeInvalidLevel)
	}
	if err.Message != "invalid level value" {
		t.Errorf("Message = %q, want %q", err.Message, "invalid level value")
	}
	if err.Cause != nil {
		t.Error("Cause should be nil")
	}
	if err.Context != nil {
		t.Error("Context should be nil")
	}
}

// TestWrapError pins wrapping (and the nil-cause → nil contract).
func TestWrapError(t *testing.T) {
	cause := errors.New("underlying error")
	err := wrapError(errCodeConfigValidation, "validation failed", cause)

	if err.Code != errCodeConfigValidation {
		t.Errorf("Code = %q, want %q", err.Code, errCodeConfigValidation)
	}
	if err.Cause != cause {
		t.Errorf("Cause = %v, want %v", err.Cause, cause)
	}

	if nilErr := wrapError(errCodeInvalidLevel, "test", nil); nilErr != nil {
		t.Error("WrapError with nil cause should return nil")
	}
}

// TestLoggerError_WithContext pins WithContext immutability, chaining and
// the nil-receiver contract.
func TestLoggerError_WithContext(t *testing.T) {
	err := &LoggerError{
		Code:    errCodeInvalidLevel,
		Message: "invalid level",
	}

	errWithContext := err.WithContext("level", 10)
	if errWithContext == nil || errWithContext.Context == nil {
		t.Fatal("Context should not be nil")
	}
	if errWithContext.Context["level"] != 10 {
		t.Errorf("Context[level] = %v, want 10", errWithContext.Context["level"])
	}

	// Original error should not be modified
	if err.Context != nil {
		t.Error("Original error context should be nil")
	}

	// Test multiple context values
	errWithContext2 := errWithContext.WithContext("max", 4)
	if errWithContext2.Context["level"] != 10 {
		t.Error("Context[level] should still be 10")
	}
	if errWithContext2.Context["max"] != 4 {
		t.Errorf("Context[max] = %v, want 4", errWithContext2.Context["max"])
	}

	// Test nil receiver
	var nilErr *LoggerError
	if nilErr.WithContext("key", "value") != nil {
		t.Error("WithContext on nil should return nil")
	}
}

// TestErrorsIsWithWrappedError pins errors.Unwrap through the wrap chain.
func TestErrorsIsWithWrappedError(t *testing.T) {
	cause := errors.New("root cause")
	wrapped := wrapError(errCodeConfigValidation, "config error", cause)

	if unwrapped := errors.Unwrap(wrapped); unwrapped != cause {
		t.Errorf("Unwrap() = %v, want %v", unwrapped, cause)
	}
}

// TestErrorsAs pins errors.As matching LoggerError with its context intact.
func TestErrorsAs(t *testing.T) {
	err := &LoggerError{
		Code:    errCodeInvalidLevel,
		Message: "invalid level provided",
		Context: map[string]any{
			"provided": 10,
			"max":      4,
		},
	}

	var loggerErr *LoggerError
	if !errors.As(err, &loggerErr) {
		t.Fatal("errors.As should return true")
	}

	if loggerErr.Code != errCodeInvalidLevel {
		t.Errorf("Code = %q, want %q", loggerErr.Code, errCodeInvalidLevel)
	}
	if loggerErr.Context["provided"] != 10 {
		t.Errorf("Context[provided] = %v, want 10", loggerErr.Context["provided"])
	}
}

// TestMultiWriterErrorAddError pins the internal addError accumulation.
func TestMultiWriterErrorAddError(t *testing.T) {
	err := &MultiWriterError{}

	if err.ErrorCount() != 0 {
		t.Error("Initial error count should be 0")
	}

	err.addError(0, io.Discard, errors.New("error 1"))
	if err.ErrorCount() != 1 {
		t.Errorf("Error count should be 1, got %d", err.ErrorCount())
	}

	err.addError(1, io.Discard, errors.New("error 2"))
	if err.ErrorCount() != 2 {
		t.Errorf("Error count should be 2, got %d", err.ErrorCount())
	}
}

// This file targets error paths and boundary conditions the main suites
// leave unexercised: rotation failure recovery, legacy integrity
// verification, lazy-message gating, constructor failure cleanup, and the
// nil/empty edges of small dispatch helpers.

// closeSpyWriter records Close calls so tests can assert that
// newFromInternalConfig does not leak writers added before a failure.
type closeSpyWriter struct {
	closed bool
}

func (w *closeSpyWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *closeSpyWriter) Close() error                { w.closed = true; return nil }

func TestVerifyLegacySignatures(t *testing.T) {
	signer, err := NewIntegritySigner(IntegrityConfig{
		SecretKey:       []byte("errorpath-boundary-key-0123456789a"),
		HashAlgorithm:   HashAlgorithmSHA256,
		SignaturePrefix: "[SIG:",
	})
	if err != nil {
		t.Fatalf("NewIntegritySigner() error = %v", err)
	}

	legacySig := func(msg string) string {
		return base64.RawURLEncoding.EncodeToString(signer.expectedSignature(msg, "", ""))
	}

	cases := []struct {
		name      string
		message   string
		sig       string
		wantValid bool
		wantMsg   string
	}{
		{
			name:      "undecodable signature is unverified, not an error",
			message:   "hello",
			sig:       "!!!not-base64!!!",
			wantValid: false,
			wantMsg:   "hello",
		},
		{
			name:      "valid legacy signature",
			message:   "hello",
			sig:       legacySig("hello"),
			wantValid: true,
			wantMsg:   "hello",
		},
		{
			name:      "separator space stripped before re-check",
			message:   "hello ",
			sig:       legacySig("hello"),
			wantValid: true,
			wantMsg:   "hello",
		},
		{
			name:      "signature over different message stays invalid",
			message:   "hello",
			sig:       legacySig("tampered"),
			wantValid: false,
			wantMsg:   "hello",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := signer.verifyLegacy(tc.message, tc.sig)
			if err != nil {
				t.Fatalf("verifyLegacy() error = %v", err)
			}
			if got.Valid != tc.wantValid {
				t.Errorf("Valid = %v, want %v", got.Valid, tc.wantValid)
			}
			if got.Message != tc.wantMsg {
				t.Errorf("Message = %q, want %q", got.Message, tc.wantMsg)
			}
		})
	}

	// End-to-end: Verify dispatches metadata-less signatures to the legacy
	// path. The one-space separator before [SIG: must not break verification.
	t.Run("Verify dispatches legacy format", func(t *testing.T) {
		entry := "hello [SIG:" + legacySig("hello") + "]"
		got, err := signer.Verify(entry)
		if err != nil {
			t.Fatalf("Verify() error = %v", err)
		}
		if !got.Valid {
			t.Errorf("Verify(legacy entry) Valid = false, want true")
		}
		if got.Message != "hello" {
			t.Errorf("Message = %q, want %q", got.Message, "hello")
		}
	})
}

// TestEntryDispatchGate pins the gate semantics of the LoggerEntry arg-family
// dispatchers: message formatting (user String()/Error() methods included)
// must not run for entries the level gate rejects, and a passing gate must
// format and write the message. Formerly exercised via the logWithLazyMessage
// closure; the direct shouldLog in the dispatchers carries the same contract.
// countingStringer is defined in logger_test.go.
func TestEntryDispatchGate(t *testing.T) {
	t.Run("nil entry is a no-op", func(t *testing.T) {
		var e *LoggerEntry
		e.entryLogDispatch(LevelInfo, "boom")        // must not panic
		e.entryLogfDispatch(LevelInfo, "boom %v", 1) // must not panic
	})

	t.Run("nil logger is a no-op", func(t *testing.T) {
		e := &LoggerEntry{}
		e.entryLogDispatch(LevelInfo, "boom")        // must not panic
		e.entryLogfDispatch(LevelInfo, "boom %v", 1) // must not panic
	})

	t.Run("gate rejection skips argument formatting", func(t *testing.T) {
		l, err := New(Config{Level: LevelWarn})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = l.Close() }() // best-effort cleanup
		e := l.WithField("k", "v")

		var count int32
		arg := countingStringer{calls: &count}
		e.entryLogDispatch(LevelInfo, arg)
		e.entryLogfDispatch(LevelInfo, "%v", arg)
		if count != 0 {
			t.Errorf("argument formatted %d times although the level gate rejects Info", count)
		}
	})

	t.Run("gate pass formats the arguments and writes the message", func(t *testing.T) {
		var buf bytes.Buffer
		l, err := New(Config{
			Level:   LevelDebug,
			Targets: []OutputTarget{CustomOutput(&buf)},
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = l.Close() }() // best-effort cleanup
		e := l.WithField("k", "v")

		e.entryLogDispatch(LevelWarn, "lazy-df21")
		e.entryLogfDispatch(LevelWarn, "formatted-%d", 42)
		out := buf.String()
		if !strings.Contains(out, "lazy-df21") {
			t.Errorf("output %q does not contain the dispatched message", out)
		}
		if !strings.Contains(out, "formatted-42") {
			t.Errorf("output %q does not contain the formatted message", out)
		}
	})
}

func TestNewFromInternalConfigErrorPaths(t *testing.T) {
	t.Run("invalid audit config fails with wrapped error", func(t *testing.T) {
		cfg := DefaultConfig().toInternalConfig()
		cfg.auditConfig = &AuditConfig{Enabled: true, BufferSize: -1}
		spy := &closeSpyWriter{}
		cfg.writers = []io.Writer{spy}

		_, err := newFromInternalConfig(cfg)
		if err == nil {
			t.Fatal("newFromInternalConfig(invalid audit) = nil error, want error")
		}
		if !strings.Contains(err.Error(), "failed to initialize audit logger") {
			t.Errorf("error = %v, want it to mention the audit logger failure", err)
		}
		if !spy.closed {
			t.Error("resolved writer was not closed on the audit-failure path (leak)")
		}
	})

	t.Run("nil writer fails and closes writers added before it", func(t *testing.T) {
		spy := &closeSpyWriter{}
		trailing := &closeSpyWriter{}
		cfg := DefaultConfig().toInternalConfig()
		cfg.writers = []io.Writer{spy, nil, trailing}

		_, err := newFromInternalConfig(cfg)
		if !errors.Is(err, ErrNilWriter) {
			t.Fatalf("error = %v, want ErrNilWriter (wrapped)", err)
		}
		if !strings.Contains(err.Error(), "failed to add writer") {
			t.Errorf("error = %v, want it to mention the add-writer failure", err)
		}
		if !spy.closed {
			t.Error("writer added before the failure was not closed (leak)")
		}
		if !trailing.closed {
			t.Error("writer never attempted after the failure was not closed (leak)")
		}
	})
}

func TestFileWriterRotateRenameFailure(t *testing.T) {
	// A directory at the next backup path makes os.Rename fail on every
	// platform: POSIX refuses EISDIR, Windows refuses to replace a directory.
	blockBackup := func(t *testing.T, path string) string {
		backup := internal.GetBackupPath(path, 1, false)
		if err := os.Mkdir(backup, 0o750); err != nil {
			t.Fatalf("block backup path: %v", err)
		}
		return backup
	}

	newWriter := func(t *testing.T, path string) *FileWriter {
		fw, err := NewFileWriter(path, FileWriterConfig{MaxSizeMB: 1})
		if err != nil {
			t.Fatalf("NewFileWriter() error = %v", err)
		}
		if _, err := fw.Write([]byte("seed")); err != nil {
			t.Fatalf("seed write: %v", err)
		}
		return fw
	}

	t.Run("rename blocked, original reopened", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "app.log")
		fw := newWriter(t, path)
		defer func() { _ = fw.Close() }() // best-effort cleanup
		blockBackup(t, path)

		err := fw.rotate()
		if err == nil || !strings.Contains(err.Error(), "rename to backup") {
			t.Fatalf("rotate() error = %v, want rename-to-backup failure", err)
		}
		// The writer must stay usable: it reopened the original file.
		if _, err := fw.Write([]byte("after")); err != nil {
			t.Errorf("post-failure Write() error = %v, want reopened file to accept writes", err)
		}
	})

	t.Run("rename blocked and reopen denied", func(t *testing.T) {
		if runtime.GOOS != "windows" && os.Geteuid() == 0 {
			t.Skip("root bypasses file permissions; read-only file cannot block reopen")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "app.log")
		fw := newWriter(t, path)
		defer func() { _ = fw.Close() }() // best-effort cleanup
		blockBackup(t, path)
		if err := os.Chmod(path, 0o444); err != nil {
			t.Fatalf("chmod read-only: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(path, 0o666) })

		err := fw.rotate()
		if err == nil || !strings.Contains(err.Error(), "cannot reopen file") {
			t.Fatalf("rotate() error = %v, want reopen-denied failure", err)
		}
		// fw.file is nil after the failed reopen; Close must tolerate that.
		if err := fw.Close(); err != nil {
			t.Errorf("Close() after failed reopen error = %v", err)
		}
	})
}

func TestFileWriterCompressBackupMissingFile(t *testing.T) {
	dir := t.TempDir()
	fw, err := NewFileWriter(filepath.Join(dir, "app.log"), FileWriterConfig{MaxSizeMB: 1})
	if err != nil {
		t.Fatalf("NewFileWriter() error = %v", err)
	}
	defer func() { _ = fw.Close() }() // best-effort cleanup

	// compressBackup is normally launched via wg.Add(1); mirror that when
	// calling it directly so its deferred Done does not underflow.
	fw.wg.Add(1)
	fw.compressBackup(filepath.Join(dir, "missing.log")) // must not panic
}

func TestIntegrityConfigMarshalJSONNilReceiver(t *testing.T) {
	var cfg *IntegrityConfig
	b, err := cfg.MarshalJSON()
	if err != nil {
		t.Fatalf("(*IntegrityConfig)(nil).MarshalJSON() error = %v", err)
	}
	if string(b) != "null" {
		t.Errorf("MarshalJSON() = %s, want null", b)
	}
}

func TestHandleWriteErrorHookDispatch(t *testing.T) {
	t.Run("no hooks registered", func(t *testing.T) {
		l, err := New()
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = l.Close() }() // best-effort cleanup
		l.handleWriteError(&bytes.Buffer{}, errors.New("write failed"))
	})

	t.Run("OnError hook receives error and writer", func(t *testing.T) {
		sentinel := errors.New("disk on fire")
		var gotErr error
		var gotWriter io.Writer

		registry := NewHookRegistry()
		registry.Add(HookOnError, func(_ context.Context, hc *HookContext) error {
			gotErr, gotWriter = hc.Error, hc.Writer
			return nil
		})
		l, err := New(Config{Hooks: registry})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		defer func() { _ = l.Close() }() // best-effort cleanup

		wantWriter := &bytes.Buffer{}
		l.handleWriteError(wantWriter, sentinel)
		if !errors.Is(gotErr, sentinel) {
			t.Errorf("hook error = %v, want %v", gotErr, sentinel)
		}
		if gotWriter != wantWriter {
			t.Errorf("hook writer = %v, want the failing writer", gotWriter)
		}
	})
}

func TestContextExtractorRegistryCount(t *testing.T) {
	var nilReg *contextExtractorRegistry
	if got := nilReg.count(); got != 0 {
		t.Errorf("nil registry count() = %d, want 0", got)
	}

	extractor := func(context.Context) []Field { return nil }
	reg := newContextExtractorRegistry()
	if got := reg.count(); got != 0 {
		t.Errorf("empty registry count() = %d, want 0", got)
	}
	reg.Add(extractor)
	reg.Add(nil) // ignored, not stored
	reg.Add(extractor)
	if got := reg.count(); got != 2 {
		t.Errorf("count() = %d, want 2 (nil extractor must not count)", got)
	}
}

func TestShouldLogLevelBounds(t *testing.T) {
	l, err := New()
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = l.Close() }() // best-effort cleanup

	if l.shouldLog(LevelFatal + 1) {
		t.Error("shouldLog(above LevelFatal) = true, want false")
	}
}

func TestGetSecurityConfigZeroValueLogger(t *testing.T) {
	// A zero-value Logger carries no stored config; the getter must still
	// answer with defaults instead of nil.
	var l Logger
	if got := l.GetSecurityConfig(); got == nil {
		t.Error("GetSecurityConfig() on zero-value Logger = nil, want defaults")
	}
}

func TestAuditLoggerWriteEventNilOutput(t *testing.T) {
	al := &AuditLogger{config: &AuditConfig{}}
	al.writeEvent(AuditEvent{Type: AuditEventSecurityViolation}) // nil Output: no-op, no panic
}

func TestReplaceWithPatternCancelledContext(t *testing.T) {
	f := newSensitiveDataFilterWithPatterns(
		[]*regexp.Regexp{regexp.MustCompile(`secret`)}, nil, time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	const input = "secret value"
	if got := f.replaceWithPatternWithContext(ctx, input, regexp.MustCompile(`secret`)); got != input {
		t.Errorf("replaceWithPatternWithContext(cancelled) = %q, want input unchanged", got)
	}
}

// TestNewErrorFields pins WithField building the context map without
// mutating the receiver.
func TestNewErrorFields(t *testing.T) {
	err := newError(errCodeInvalidLevel, "test message")
	if err == nil {
		t.Fatal("newError returned nil")
	}
	withField := err.WithField("key", "value")
	if withField.Context == nil {
		t.Error("WithField should create context")
	}
	if withField.Context["key"] != "value" {
		t.Errorf("Context[key] = %v, want 'value'", withField.Context["key"])
	}
	// Original must stay untouched.
	if err.Context != nil {
		t.Error("original error context should remain nil")
	}
}
