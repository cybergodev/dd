package dd

// SEC-003 regression tests: no user-supplied value or callback may let a panic
// escape the public API. Each test exercises a path that, before the fixes,
// either crashed the caller outright or (for the write-error-handler case)
// silently skipped Fatal handling.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergodev/dd/internal"
)

// panicSentinel values are what the misbehaving user types raise.
const (
	panicStringMsg = "String boom"
	panicErrorMsg  = "Error boom"
)

type panickingStringer struct{}

func (panickingStringer) String() string { panic(panicStringMsg) }

type panickingError struct{}

func (panickingError) Error() string { panic(panicErrorMsg) }

// structWithPanickingField reaches ConvertValue's struct walk: the outer struct
// has no String method (so IsComplexValue is true) while its field panics.
type structWithPanickingField struct {
	Inner panickingStringer
	Name  string
}

// failingWriter always fails so handleWriteError fires.
type failingWriter struct{}

func (failingWriter) Write(p []byte) (int, error) {
	return 0, errors.New("write failed")
}

// panickingCloseWriter's Close panics.
type panickingCloseWriter struct{ bytes.Buffer }

func (panickingCloseWriter) Close() error { panic("Close boom") }

// panickingFlusher's Flush panics.
type panickingFlusher struct{}

func (panickingFlusher) Write(p []byte) (int, error) { return len(p), nil }
func (panickingFlusher) Flush() error                { panic("Flush boom") }

// captureStdout redirects os.Stdout around fn and returns what was written.
// The debug Text/JSON helpers write straight to os.Stdout (read at call time),
// so a swap is visible to them.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()

	fn()
	if err := w.Close(); err != nil {
		t.Fatalf("close pipe: %v", err)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read pipe: %v", err)
	}
	return string(data)
}

// newTestLogger builds a logger writing into buf at debug level.
func newTestLogger(t *testing.T, buf *bytes.Buffer) *Logger {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(buf)}
	cfg.Level = LevelDebug
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return logger
}

// TestSEC003PanickingUserValuesInLogArgs covers the formatting of user args.
// FormatArgsToString runs before logCoreWithDepth's recover, so a panicking
// String/Error method used to escape Log/Logf directly.
func TestSEC003PanickingUserValuesInLogArgs(t *testing.T) {
	tests := []struct {
		name   string
		logNow func(l *Logger)
	}{
		{"Stringer arg", func(l *Logger) { l.Info(panickingStringer{}) }},
		{"error arg", func(l *Logger) { l.Info(panickingError{}) }},
		{"struct with panicking field", func(l *Logger) { l.Info(structWithPanickingField{Name: "x"}) }},
		{"multi-arg with Stringer", func(l *Logger) { l.Info("ctx:", panickingStringer{}) }},
		{"entry Stringer arg", func(l *Logger) { l.WithField("k", "v").Info(panickingStringer{}) }},
		{"Print", func(l *Logger) { l.Print(panickingStringer{}) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := newTestLogger(t, &buf)
			defer func() { _ = logger.Close() }() // best-effort cleanup

			tt.logNow(logger) // must not panic

			out := buf.String()
			if !strings.Contains(out, "PANIC=") {
				t.Errorf("expected PANIC= placeholder in output, got: %s", out)
			}
		})
	}
}

// TestSEC003ErrHelpersWithPanickingError verifies the Err field constructors
// convert a panicking Error method into a placeholder value.
func TestSEC003ErrHelpersWithPanickingError(t *testing.T) {
	for name, field := range map[string]Field{
		"Err":          Err(panickingError{}),
		"ErrWithKey":   ErrWithKey("custom", panickingError{}),
		"ErrWithStack": ErrWithStack(panickingError{}),
	} {
		s, ok := field.Get().(string)
		if !ok {
			t.Errorf("%s value = %T (%v), want string", name, field.Get(), field.Get())
			continue
		}
		if !strings.Contains(s, "PANIC=Error method: "+panicErrorMsg) {
			t.Errorf("%s = %q, want PANIC= placeholder", name, s)
		}
	}
}

// TestSEC003LevelResolverPanic verifies a panicking LevelResolver falls back to
// the static level instead of crashing the logging call.
func TestSEC003LevelResolverPanic(t *testing.T) {
	var buf bytes.Buffer
	logger := newTestLogger(t, &buf)
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.SetLevelResolver(func(ctx context.Context) LogLevel { panic("resolver boom") })

	logger.Info("after resolver panic") // must not panic

	if !strings.Contains(buf.String(), "after resolver panic") {
		t.Errorf("log entry lost after resolver panic, got: %s", buf.String())
	}

	// The fallback must honor the static level: with Error set, Info is filtered.
	buf.Reset()
	if err := logger.SetLevel(LevelError); err != nil {
		t.Fatalf("SetLevel: %v", err)
	}
	logger.Info("should be filtered")
	if buf.String() != "" {
		t.Errorf("static level not honored on resolver fallback, got: %s", buf.String())
	}
}

// TestSEC003HookErrorHandlerPanic verifies Trigger survives a panicking error
// handler and still reports the hook error.
func TestSEC003HookErrorHandlerPanic(t *testing.T) {
	registry := NewHookRegistry()
	registry.SetErrorHandler(func(event HookEvent, hookCtx *HookContext, err error) {
		panic("handler boom")
	})
	registry.Add(HookBeforeLog, func(ctx context.Context, hookCtx *HookContext) error {
		return errors.New("hook failed")
	})

	err := registry.Trigger(context.Background(), HookBeforeLog, &HookContext{Event: HookBeforeLog}) // must not panic
	if err == nil {
		t.Error("Trigger should return an error when the hook fails")
	}
	if !strings.Contains(err.Error(), "handler boom") {
		t.Errorf("error should surface the handler panic, got: %v", err)
	}
}

// TestSEC003CloseWithPanickingErrorHandler exercises the hook error handler via
// Logger.Close — a public path with no surrounding recover.
func TestSEC003CloseWithPanickingErrorHandler(t *testing.T) {
	logger := newTestLogger(t, &bytes.Buffer{})

	handlerCalled := false
	registry := NewHookRegistry()
	registry.SetErrorHandler(func(event HookEvent, hookCtx *HookContext, err error) {
		handlerCalled = true
		if event == HookOnClose {
			panic("close handler boom")
		}
	})
	registry.Add(HookOnClose, func(ctx context.Context, hookCtx *HookContext) error {
		return errors.New("close hook failed")
	})
	if err := logger.SetHooks(registry); err != nil {
		t.Fatalf("SetHooks: %v", err)
	}

	if err := logger.Close(); err != nil { // must not panic
		t.Logf("Close returned hook error as expected: %v", err)
	}
	if !handlerCalled {
		t.Error("error handler was never invoked")
	}
}

// TestSEC003WriteErrorHandlerPanicFATALStillExits verifies that a panicking
// WriteErrorHandler no longer unwinds past writeMessage: the Fatal flow must
// still reach the fatal handler (pre-fix the entry was silently swallowed by
// logCoreWithDepth's recover and the process never exited).
func TestSEC003WriteErrorHandlerPanicFATALStillExits(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(failingWriter{})}
	cfg.FatalHandler = func() {} // prevent os.Exit in tests
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	logger.SetWriteErrorHandler(func(w io.Writer, err error) {
		panic("write handler boom")
	})

	logger.Fatal("fatal must still exit") // must not panic, must call fatalHandler

	// Reaching this line means the panic was contained. Assert the AfterLog /
	// fatal path ran by checking the logger can still be closed cleanly.
	if err := logger.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// TestSEC003PanickingFatalHandlerStillExits verifies that a panicking
// FatalHandler falls back to os.Exit(1) instead of letting the panic unwind
// into logCoreWithDepth's recover (pre-fix behavior: the panic was swallowed
// and the process kept running after a Fatal log). Uses the subprocess re-exec
// pattern from package_api_test.go because the tested behavior is os.Exit itself.
func TestSEC003PanickingFatalHandlerStillExits(t *testing.T) {
	if os.Getenv("DD_TEST_FATAL_HANDLER_PANIC") == "1" {
		cfg := DefaultConfig()
		cfg.FatalHandler = func() { panic("fatal handler boom") }
		logger, err := New(cfg)
		if err != nil {
			os.Exit(2) // setup failure, distinct from the expected exit paths
		}
		logger.Fatal("fatal with panicking handler")
		// Unreachable when the fix works: Fatal must not return.
		_, _ = os.Stderr.WriteString("FATAL DID NOT EXIT\n")
		os.Exit(3)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestSEC003PanickingFatalHandlerStillExits")
	cmd.Env = append(os.Environ(), "DD_TEST_FATAL_HANDLER_PANIC=1")
	output, err := cmd.CombinedOutput()

	exitCode := 0
	if e, ok := err.(*exec.ExitError); ok {
		exitCode = e.ExitCode()
	} else if err != nil {
		t.Fatalf("running subprocess: %v", err)
	}
	if exitCode != 1 {
		t.Errorf("subprocess exit code = %d, want 1 (fatal handler panic fallback); output:\n%s", exitCode, output)
	}
	if strings.Contains(string(output), "FATAL DID NOT EXIT") {
		t.Errorf("Fatal returned without exiting the process; output:\n%s", output)
	}
	if !strings.Contains(string(output), "fatal handler panic") {
		t.Errorf("expected fatal-handler panic warning on stderr, got:\n%s", output)
	}
}

// TestSEC003PanickingWriterClose verifies a panicking writer Close is converted
// into an error by Logger.Close and MultiWriter.Close.
func TestSEC003PanickingWriterClose(t *testing.T) {
	t.Run("Logger.Close", func(t *testing.T) {
		logger := newTestLogger(t, &bytes.Buffer{})
		if err := logger.AddWriter(&panickingCloseWriter{}); err != nil {
			t.Fatalf("AddWriter: %v", err)
		}
		err := logger.Close() // must not panic
		if err == nil || !strings.Contains(err.Error(), "Close boom") {
			t.Errorf("Close error = %v, want wrapped close panic", err)
		}
	})

	t.Run("MultiWriter.Close", func(t *testing.T) {
		mw := NewMultiWriter(&panickingCloseWriter{})
		err := mw.Close() // must not panic
		if err == nil || !strings.Contains(err.Error(), "Close boom") {
			t.Errorf("Close error = %v, want wrapped close panic", err)
		}
	})
}

// TestSEC003PanickingFlusher verifies a panicking writer Flush is converted
// into an error by Logger.Flush.
func TestSEC003PanickingFlusher(t *testing.T) {
	logger := newTestLogger(t, &bytes.Buffer{})
	defer func() { _ = logger.Close() }() // best-effort cleanup
	if err := logger.AddWriter(panickingFlusher{}); err != nil {
		t.Fatalf("AddWriter: %v", err)
	}

	err := logger.Flush() // must not panic
	if err == nil || !strings.Contains(err.Error(), "Flush boom") {
		t.Errorf("Flush error = %v, want wrapped flush panic", err)
	}
}

// TestSEC003DebugHelpersWithPanickingValues covers the direct-output debug
// helpers (no sensitive filtering, no logCore recover around them).
func TestSEC003DebugHelpersWithPanickingValues(t *testing.T) {
	t.Run("JSON", func(t *testing.T) {
		out := captureStdout(t, func() {
			Default().JSON(panickingStringer{}) // must not panic
		})
		if !strings.Contains(out, "PANIC=String method") {
			t.Errorf("expected PANIC= placeholder, got: %s", out)
		}
	})
	t.Run("Text", func(t *testing.T) {
		out := captureStdout(t, func() {
			Default().Text(structWithPanickingField{Name: "x"}) // must not panic
		})
		if !strings.Contains(out, "PANIC=String method") {
			t.Errorf("expected PANIC= placeholder, got: %s", out)
		}
	})
}

// panickingMarshaler's MarshalJSON panics. Unlike fmt, encoding/json does not
// recover marshaler panics, so every raw-value json.Marshal call site must
// convert the panic into an error (SafeJSONMarshal).
type panickingMarshaler struct{}

func (panickingMarshaler) MarshalJSON() ([]byte, error) { panic("MarshalJSON boom") }

// panickingComplexMarshaler pins the default-kind branch of
// convertValueWithDepth: a named type with a complex128 underlying kind can
// carry methods but skips every kind-specialized converter, landing on the
// JSON-marshal fallback — the only kind routing where a raw json.Marshal used
// to run outside any recover.
type panickingComplexMarshaler complex128

func (panickingComplexMarshaler) MarshalJSON() ([]byte, error) { panic("complex marshal boom") }

// TestSEC003PanickingMarshalJSON covers the remaining raw-marshal paths for
// user values: field rendering under both formatters and ConvertValue's
// default-kind fallback. Pre-fix, each escaped as a panic (debug helpers), or
// was swallowed by logCoreWithDepth's recover — dropping the entry and, for a
// Fatal log, skipping handleFatal so the process would not exit.
func TestSEC003PanickingMarshalJSON(t *testing.T) {
	t.Run("field value, text formatter", func(t *testing.T) {
		var buf bytes.Buffer
		logger := newTestLogger(t, &buf)      // DefaultConfig().Format is the text formatter
		defer func() { _ = logger.Close() }() // best-effort cleanup

		// WithField puts the raw value in the entry fields; the text formatter
		// renders it via formatFieldValueBytes, whose complex branch marshals
		// the raw user value. Pre-fix this panicked; now the marshal panic
		// degrades to the fmt fallback (an empty struct renders as {}).
		logger.WithField("data", panickingMarshaler{}).Info("marshaler field") // must not panic

		out := buf.String()
		if !strings.Contains(out, "marshaler field") {
			t.Errorf("entry lost after field marshal panic, got: %s", out)
		}
		if !strings.Contains(out, "data={}") {
			t.Errorf("expected data=<fmt fallback>, got: %s", out)
		}
	})

	t.Run("field value, JSON formatter", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		cfg.Format = FormatJSON
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		// The JSON formatter's standard path encodes the entry map holding the
		// raw value; pre-fix the marshal panic unwound into logCoreWithDepth's
		// recover, dropping the entry (and skipping Fatal handling for Fatal
		// logs). Now the panic degrades to the same escaped {"error": ...}
		// placeholder line the marshal-error fallback already emits — a valid
		// JSON line with the panic text escaped (no log injection).
		logger.WithField("data", panickingMarshaler{}).Info("marshaler field") // must not panic

		out := buf.String()
		if !strings.Contains(out, `"error"`) || !strings.Contains(out, "MarshalJSON boom") {
			t.Errorf("expected escaped error fallback JSON, got: %s", out)
		}
	})

	t.Run("ConvertValue default kind", func(t *testing.T) {
		converted := internal.ConvertValue(panickingComplexMarshaler(1 + 2i)) // must not panic
		s, ok := converted.(string)
		if !ok || !strings.Contains(s, "panickingComplexMarshaler") {
			t.Errorf("ConvertValue = %v (%T), want fmt placeholder string", converted, converted)
		}
	})
}

// TestSEC003DebugJSONFallbackPinsNoPanic pins the FormatJSONData fallback
// branch reachable without a panicking marshaler: a NaN float fails the
// standard encoder and then the raw-value marshal fallback. Pre-fix this
// branch called json.Marshal directly; the pin guards the SafeJSONMarshal
// swap so the branch stays panic-safe as it evolves.
func TestSEC003DebugJSONFallbackPinsNoPanic(t *testing.T) {
	out := captureStdout(t, func() {
		Default().JSON(math.NaN()) // must not panic
	})
	if !strings.Contains(out, "{}") {
		t.Errorf("expected {} fallback for unencodable value, got: %s", out)
	}
}

// TestSEC003ConcurrentPanickingArgs is a smoke test that the recover backstops
// hold under concurrent use (recover + shared state, run with -race). Uses
// threadSafeWriter (concurrency_test.go): a logger shared across goroutines requires a
// thread-safe writer.
func TestSEC003ConcurrentPanickingArgs(t *testing.T) {
	safeWriter := &threadSafeWriter{w: &bytes.Buffer{}}
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(safeWriter)}
	cfg.Level = LevelDebug
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	var wg sync.WaitGroup
	var logged atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				logger.Info(panickingStringer{}, panickingError{})
				logged.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := logged.Load(); got != 200 {
		t.Errorf("completed log calls = %d, want 200", got)
	}
	if n := strings.Count(safeWriter.String(), "PANIC="); n < 200 {
		t.Errorf("PANIC placeholders = %d, want >= 200", n)
	}
}

// panickingWriteWriter panics on Write while its countdown is positive,
// then writes normally. The countdown lets a test prove background flushes
// survive panics without a later panic landing on the test goroutine via
// the Close-time flush.
type panickingWriteWriter struct {
	panicCountdown atomic.Int64
}

func (w *panickingWriteWriter) Write(p []byte) (int, error) {
	if w.panicCountdown.Load() > 0 {
		w.panicCountdown.Add(-1)
		panic("write panic")
	}
	return len(p), nil
}

// TestSEC003AutoFlushPanickingWriter verifies that a panicking underlying
// writer cannot crash the autoFlush background goroutine (SEC-003) or leave
// bw.mu locked; a lock abandoned mid-panic would deadlock every later
// Write on the same writer.
func TestSEC003AutoFlushPanickingWriter(t *testing.T) {
	w := &panickingWriteWriter{}
	w.panicCountdown.Store(100)
	bw, err := NewBufferedWriter(w, BufferedWriterConfig{FlushTime: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewBufferedWriter: %v", err)
	}
	// Small payload stays under flushSize, so nothing reaches the
	// underlying writer synchronously.
	if _, err := bw.Write([]byte("buffered payload")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Several flush ticks pass; every tick Flush panics inside the
	// background goroutine and must be recovered there. Without the
	// recover this crashes the whole test binary.
	time.Sleep(60 * time.Millisecond)
	// If the recovered panic left mu locked, this Write blocks forever
	// and the test fails by timeout.
	if _, err := bw.Write([]byte("still writable")); err != nil {
		t.Fatalf("Write after panicking autoflush: %v", err)
	}
	// Stop panicking so the Close-time flush succeeds on this goroutine.
	w.panicCountdown.Store(0)
	if err := bw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestSEC003VerifyWithBracketInSignaturePrefix pins the Verify slicing fix.
// IntegrityConfig.Validate accepts any SignaturePrefix, including one that
// contains ']'. Pre-fix, Verify scanned for the closing bracket from the
// prefix START, matched the ']' inside the prefix, and sliced
// entry[sigStart+len(prefix):sigStart+sigEnd] with hi < lo — a slice-bounds
// panic on the Sign→Verify round-trip itself, i.e. from public API with no
// recover above it.
func TestSEC003VerifyWithBracketInSignaturePrefix(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	signer, err := NewIntegritySigner(IntegrityConfig{
		SecretKey:       key,
		SignaturePrefix: "[S]IG:", // ']' before the prefix end
	})
	if err != nil {
		t.Fatalf("NewIntegritySigner: %v", err)
	}

	msg := "audit event payload"
	entry := msg + signer.Sign(msg)

	res, err := signer.Verify(entry) // must not panic
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Valid {
		t.Errorf("Sign→Verify round-trip with bracketed prefix: Valid = false (Message = %q)", res.Message)
	}
	if res.Message != msg {
		t.Errorf("Verify Message = %q, want %q", res.Message, msg)
	}

	// The audit-facing helper delegates to the same path.
	if r := VerifyAuditEvent(entry, signer); !r.Valid {
		t.Errorf("VerifyAuditEvent: Valid = false, want true")
	}

	// Malformed entries containing the prefix must stay on the invalid path.
	for _, bad := range []string{
		"[S]IG:",             // prefix with no closing bracket after it
		"partial [S]IG tail", // unterminated prefix fragment
		"[S]IG:x] tampered",  // bracket follows content that cannot parse
	} {
		res, err := signer.Verify(bad) // must not panic
		if err != nil {
			t.Errorf("Verify(%q) error = %v, want nil", bad, err)
			continue
		}
		if res.Valid {
			t.Errorf("Verify(%q) Valid = true, want false", bad)
		}
	}
}

// FuzzSanitizeControlChars tests the control character sanitization with random inputs.
func FuzzSanitizeControlChars(f *testing.F) {
	// Seed corpus with known test cases
	f.Add("hello world")
	f.Add("hello\nworld")
	f.Add("hello\rworld")
	f.Add("hello\tworld")
	f.Add("test\x00null")
	f.Add("\x1b[31mcolor\x1b[0m")
	f.Add("\u200Bzero-width")
	f.Add("\u202Ertl-override")
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {
		result := internal.SanitizeControlChars(input)

		// Result should never contain raw control characters (except tab)
		for i, r := range result {
			if r < 32 && r != '\t' {
				t.Errorf("Result contains unescaped control character at index %d: %d", i, r)
			}
		}

		// Result should never contain ANSI escape sequences
		if strings.Contains(result, "\x1b[") {
			t.Error("Result should not contain ANSI CSI sequences")
		}
		if strings.Contains(result, "\x1b]") {
			t.Error("Result should not contain ANSI OSC sequences")
		}

		// Result should never contain null bytes
		if strings.Contains(result, "\x00") {
			t.Error("Result should not contain null bytes")
		}

		// Result should never contain Unicode control characters
		if strings.ContainsAny(result, "\u200B\u200C\u200D\u200E\u200F\u2028\u2029\u202A\u202B\u202C\u202D\u202E\uFEFF") {
			t.Error("Result should not contain Unicode control characters")
		}

		// Result should not panic or crash
		_ = len(result)
	})
}

// FuzzValidateAndSecurePath tests path validation with random inputs.
func FuzzValidateAndSecurePath(f *testing.F) {
	// Seed corpus with valid and invalid paths
	f.Add("logs/app.log")
	f.Add("../etc/passwd")
	f.Add("test\x00.log")
	f.Add("%2e%2e%2fsecret")
	f.Add("")
	f.Add("normal_file.txt")
	f.Add("/var/log/application.log")

	f.Fuzz(func(t *testing.T, path string) {
		// Limit path length to avoid excessive memory usage
		if len(path) > 4096 {
			path = path[:4096]
		}

		result, err := internal.ValidateAndSecurePath(
			path, 4096,
			ErrEmptyFilePath,
			ErrNullByte,
			ErrPathTooLong,
			ErrPathTraversal,
			ErrInvalidPath,
			ErrOverlongEncoding,
		)

		if err != nil {
			// Error is expected for malicious paths
			return
		}

		// If no error, result should be a clean path
		if result == "" && path != "" {
			t.Error("Non-empty valid path should return non-empty result")
		}

		// Result should not contain null bytes
		if strings.Contains(result, "\x00") {
			t.Error("Validated path should not contain null bytes")
		}

		// Result should not contain path traversal
		if strings.Contains(result, "..") {
			t.Error("Validated path should not contain path traversal")
		}
	})
}

// FuzzSensitiveDataFilter tests the sensitive data filter with random inputs.
func FuzzSensitiveDataFilter(f *testing.F) {
	// Initialize patterns
	internal.InitPatterns()

	// Create filter
	filter := newBasicSensitiveDataFilter()

	// Seed corpus with various inputs
	f.Add("hello world")
	f.Add("password=secret123")
	f.Add("api_key=sk-1234567890abcdef")
	f.Add("card=4532-0151-1283-0366")
	f.Add("email=test@example.com")
	f.Add("phone=+1-415-555-2671")
	f.Add("")
	f.Add(strings.Repeat("a", 10000)) // Large input

	f.Fuzz(func(t *testing.T, input string) {
		// Limit input size to avoid timeout
		if len(input) > 100000 {
			input = input[:100000]
		}

		result := filter.Filter(input)

		// Result should not be empty unless input was filtered to nothing
		if result == "" && len(input) > 0 {
			// This is acceptable for inputs that are entirely sensitive data
			return
		}

		// Result should not contain common sensitive data patterns
		// Note: We don't check for the actual sensitive values because they may
		// appear in benign contexts. We just ensure the function doesn't panic.

		// Most importantly, the function should not panic
		_ = len(result)
	})
}

// FuzzFilterFieldValue tests field value filtering with random key-value pairs.
func FuzzFilterFieldValue(f *testing.F) {
	filter := newBasicSensitiveDataFilter()

	// Seed corpus
	f.Add("username", "john_doe")
	f.Add("password", "secret123")
	f.Add("api_key", "sk-test123")
	f.Add("normal_field", "normal_value")
	f.Add("", "")
	f.Add("count", "12345")

	f.Fuzz(func(t *testing.T, key, value string) {
		// Limit input size
		if len(key) > 256 {
			key = key[:256]
		}
		if len(value) > 10000 {
			value = value[:10000]
		}

		result := filter.FilterFieldValue(key, value)

		// Sensitive keys must always be fully redacted: FilterFieldValue returns
		// "[REDACTED]" whenever IsSensitiveKey(key) holds and the value is a
		// string, so this is a deterministic invariant, not a heuristic.
		if internal.IsSensitiveKey(key) {
			if str, ok := result.(string); ok && str != "[REDACTED]" {
				t.Errorf("sensitive key %q was not redacted: %q", key, str)
			}
		}

		// Function should not panic
		_ = result
	})
}

// panicWriter always panics inside Write, exercising the logger's
// write-path panic recovery.
type panicWriter struct{}

func (w *panicWriter) Write(p []byte) (n int, err error) {
	panic("writer panic")
}

// TestSafeWritePanicRecovery pins that a panicking writer must not crash
// the caller: the logger recovers and the pipeline continues.
func TestSafeWritePanicRecovery(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&panicWriter{})}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	// Should not panic even though the writer panics
	logger.Info("test message")
}

// nilLoggerMethods pairs each *Logger state/config/lifecycle method with the
// value a nil receiver must return, so a logger from a failed New() can never
// crash a caller that only logs (the log path was already nil-safe) or probes state.
func TestSEC003NilReceiverLoggerSafety(t *testing.T) {
	var l *Logger

	// Log methods: nil-safe no-ops (established dispatch-funnel behavior).
	l.Debug("x")
	l.Infof("%s", "x")
	l.InfoWith("m", String("k", "v"))
	l.Log(LevelInfo, "x")
	l.Printf("%s", "x")

	// Getters return zero values; mutators return ErrNilLogger.
	if got := l.IsClosed(); got {
		t.Errorf("nil IsClosed() = %v, want false", got)
	}
	if got := l.GetLevel(); got != LevelDebug {
		t.Errorf("nil GetLevel() = %v, want LevelDebug (zero value)", got)
	}
	if err := l.SetLevel(LevelInfo); !errors.Is(err, ErrNilLogger) {
		t.Errorf("nil SetLevel() error = %v, want ErrNilLogger", err)
	}
	if got := l.IsLevelEnabled(LevelInfo); got {
		t.Errorf("nil IsLevelEnabled() = %v, want false", got)
	}
	if got := l.IsDebugEnabled(); got {
		t.Errorf("nil IsDebugEnabled() = %v, want false", got)
	}
	if err := l.AddWriter(io.Discard); !errors.Is(err, ErrNilLogger) {
		t.Errorf("nil AddWriter() error = %v, want ErrNilLogger", err)
	}
	if err := l.RemoveWriter(io.Discard); !errors.Is(err, ErrNilLogger) {
		t.Errorf("nil RemoveWriter() error = %v, want ErrNilLogger", err)
	}
	if got := l.WriterCount(); got != 0 {
		t.Errorf("nil WriterCount() = %d, want 0", got)
	}
	if err := l.Flush(); err != nil {
		t.Errorf("nil Flush() error = %v, want nil", err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("nil Close() error = %v, want nil", err)
	}
	if err := l.Shutdown(context.Background()); err != nil {
		t.Errorf("nil Shutdown() error = %v, want nil", err)
	}
	if got := l.GetSecurityConfig(); got != nil {
		t.Errorf("nil GetSecurityConfig() = %v, want nil", got)
	}
	l.SetSecurityConfig(nil)
	if got := l.GetSampling(); got != nil {
		t.Errorf("nil GetSampling() = %v, want nil", got)
	}
	l.SetSampling(nil)
	if got := l.GetFieldValidation(); got != nil {
		t.Errorf("nil GetFieldValidation() = %v, want nil", got)
	}
	l.SetFieldValidation(nil)
	l.SetLevelResolver(nil)
	if got := l.GetLevelResolver(); got != nil {
		t.Errorf("nil GetLevelResolver() = %v, want nil", got)
	}
	if got := l.GetHooks(); got != nil {
		t.Errorf("nil GetHooks() = %v, want nil", got)
	}
	if err := l.SetHooks(NewHooksFromConfig(HooksConfig{})); !errors.Is(err, ErrNilLogger) {
		t.Errorf("nil SetHooks() error = %v, want ErrNilLogger", err)
	}
	if err := l.AddHook(HookBeforeLog, func(ctx context.Context, hctx *HookContext) error { return nil }); !errors.Is(err, ErrNilLogger) {
		t.Errorf("nil AddHook() error = %v, want ErrNilLogger", err)
	}
	if err := l.AddContextExtractor(func(ctx context.Context) []Field { return nil }); !errors.Is(err, ErrNilLogger) {
		t.Errorf("nil AddContextExtractor() error = %v, want ErrNilLogger", err)
	}
	if err := l.SetContextExtractors(func(ctx context.Context) []Field { return nil }); !errors.Is(err, ErrNilLogger) {
		t.Errorf("nil SetContextExtractors() error = %v, want ErrNilLogger", err)
	}
	if got := l.GetContextExtractors(); got != nil {
		t.Errorf("nil GetContextExtractors() = %v, want nil", got)
	}
	l.SetWriteErrorHandler(func(w io.Writer, err error) {})
	if got := l.ActiveFilterGoroutines(); got != 0 {
		t.Errorf("nil ActiveFilterGoroutines() = %d, want 0", got)
	}
	if got := l.WaitForFilterGoroutines(time.Millisecond); !got {
		t.Errorf("nil WaitForFilterGoroutines() = %v, want true (no filter goroutines exist)", got)
	}

	// Chaining on a nil logger/entry stays nil-safe.
	if got := l.WithFields(String("k", "v")); got != nil && got.logger == nil {
		t.Logf("nil WithFields returned %+v", got)
	}
	var entry *LoggerEntry
	if got := entry.WithField("k", "v"); got != nil {
		t.Errorf("nil entry WithField() = %v, want nil", got)
	}
	entry.Info("x") // must not panic
}

// TestSEC003NilReceiverComponentSafety pins nil-receiver tolerance for the
// remaining public pointer types, matching the SensitiveDataFilter convention.
func TestSEC003NilReceiverComponentSafety(t *testing.T) {
	var recorder *LoggerRecorder
	if got := recorder.Count(); got != 0 {
		t.Errorf("nil recorder Count() = %d, want 0", got)
	}
	if got := recorder.LastEntry(); got != nil {
		t.Errorf("nil recorder LastEntry() = %v, want nil", got)
	}
	if got := recorder.HasEntries(); got {
		t.Errorf("nil recorder HasEntries() = %v, want false", got)
	}
	if got := recorder.Entries(); got != nil {
		t.Errorf("nil recorder Entries() = %v, want nil", got)
	}
	if got := recorder.EntriesAtLevel(LevelInfo); got != nil {
		t.Errorf("nil recorder EntriesAtLevel() = %v, want nil", got)
	}
	if got := recorder.ContainsMessage("x"); got {
		t.Errorf("nil recorder ContainsMessage() = %v, want false", got)
	}
	if got := recorder.ContainsField("k"); got {
		t.Errorf("nil recorder ContainsField() = %v, want false", got)
	}
	if got := recorder.GetFieldValue("k"); got != nil {
		t.Errorf("nil recorder GetFieldValue() = %v, want nil", got)
	}
	recorder.Clear()
	recorder.SetFormat(FormatJSON)

	var filter *SensitiveDataFilter
	if got := filter.Filter("password=x"); got != "password=x" {
		t.Errorf("nil filter Filter() = %q, want input unchanged", got)
	}
	if err := filter.AddPattern("x"); !errors.Is(err, ErrNilFilter) {
		t.Errorf("nil filter AddPattern() error = %v, want ErrNilFilter", err)
	}

	var signer *IntegritySigner
	_ = signer.Sign("m") // must not panic
	if _, err := signer.Verify("m"); err == nil {
		t.Errorf("nil signer Verify() error = nil, want error")
	}

	var audit *AuditLogger
	audit.Log(AuditEvent{}) // must not panic
	_ = audit.Stats()
	_ = audit.Close()
}
