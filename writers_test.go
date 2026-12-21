package dd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergodev/dd/internal"
)

// TestMultiWriterBoundary pins the nil-receiver, closed-writer and error
// aggregation contracts of MultiWriter.
func TestMultiWriterBoundary(t *testing.T) {
	t.Run("AddWriter nil MultiWriter", func(t *testing.T) {
		var mw *MultiWriter
		if err := mw.AddWriter(io.Discard); !errors.Is(err, ErrNilMultiWriter) {
			t.Errorf("nil AddWriter() = %v, want ErrNilMultiWriter", err)
		}
	})

	t.Run("AddWriter nil writer", func(t *testing.T) {
		mw := NewMultiWriter()
		if err := mw.AddWriter(nil); !errors.Is(err, ErrNilWriter) {
			t.Errorf("AddWriter(nil) = %v, want ErrNilWriter", err)
		}
	})

	t.Run("Write after Close returns os.ErrClosed", func(t *testing.T) {
		// A bytes.Buffer implements neither Closer nor errors on reuse, so
		// before the closed check this write silently SUCCEEDED on a closed
		// MultiWriter — diverging from FileWriter/BufferedWriter semantics.
		var buf bytes.Buffer
		mw := NewMultiWriter(&buf)
		if err := mw.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		n, err := mw.Write([]byte("test"))
		if !errors.Is(err, os.ErrClosed) {
			t.Errorf("Write after Close() = (%d, %v), want os.ErrClosed", n, err)
		}
		if buf.Len() != 0 {
			t.Errorf("write after close reached the underlying writer: %q", buf.String())
		}
	})

	t.Run("RemoveWriter nil writer returns not found", func(t *testing.T) {
		mw := NewMultiWriter()
		if err := mw.RemoveWriter(nil); !errors.Is(err, ErrWriterNotFound) {
			t.Errorf("RemoveWriter(nil) = %v, want ErrWriterNotFound", err)
		}
	})

	t.Run("RemoveWriter nil MultiWriter", func(t *testing.T) {
		var mw *MultiWriter
		if err := mw.RemoveWriter(io.Discard); !errors.Is(err, ErrNilMultiWriter) {
			t.Errorf("nil RemoveWriter() = %v, want ErrNilMultiWriter", err)
		}
	})

	t.Run("Write to nil MultiWriter returns ErrNilMultiWriter", func(t *testing.T) {
		// SEC-003 round 2: Write/Close join the type's other methods in
		// nil-receiver tolerance — they now return ErrNilMultiWriter instead of
		// panicking (the old pins protected the panic itself).
		var mw *MultiWriter
		n, err := mw.Write([]byte("test"))
		if !errors.Is(err, ErrNilMultiWriter) {
			t.Errorf("nil MultiWriter.Write() = (%d, %v), want ErrNilMultiWriter", n, err)
		}
	})

	t.Run("AddWriter duplicate", func(t *testing.T) {
		mw := NewMultiWriter()
		var buf bytes.Buffer
		if err := mw.AddWriter(&buf); err != nil {
			t.Fatalf("First AddWriter: %v", err)
		}
		if err := mw.AddWriter(&buf); err != nil {
			t.Errorf("Duplicate AddWriter should not error: %v", err)
		}
	})

	t.Run("Write with failing writer collects error", func(t *testing.T) {
		var buf bytes.Buffer
		mw := NewMultiWriter(&buf, &errorWriter{err: errors.New("fail")})

		_, err := mw.Write([]byte("test"))
		if err == nil {
			t.Error("Write with failing writer should return error")
		}
		var mwe *MultiWriterError
		if !errors.As(err, &mwe) {
			t.Errorf("Error should be MultiWriterError, got: %T", err)
		}
	})

	t.Run("Close nil MultiWriter returns ErrNilMultiWriter", func(t *testing.T) {
		var mw *MultiWriter
		if err := mw.Close(); !errors.Is(err, ErrNilMultiWriter) {
			t.Errorf("nil MultiWriter.Close() = %v, want ErrNilMultiWriter", err)
		}
	})
}

// ============================================================================
// WRITER ERROR CONTRACT
// ============================================================================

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

// TestNewFileWriterRejections merges the constructor-validation rows of the
// former TestFileWriterValidation and TestNewFileWriterInvalidPaths: every
// rejected path/config combination must fail with its documented sentinel.
func TestNewFileWriterRejections(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		config FileWriterConfig
		want   error
	}{
		{
			name:   "MaxSizeMB too large",
			path:   filepath.Join(t.TempDir(), "test.log"),
			config: FileWriterConfig{MaxSizeMB: 200000, MaxBackups: 5}, // exceeds maxFileSizeMB
			want:   ErrMaxSizeExceeded,
		},
		{
			name:   "MaxBackups too large",
			path:   filepath.Join(t.TempDir(), "test.log"),
			config: FileWriterConfig{MaxSizeMB: 100, MaxBackups: 2000}, // exceeds maxBackupCount
			want:   ErrMaxBackupsExceeded,
		},
		{name: "EmptyPath", path: "", config: DefaultFileWriterConfig(), want: ErrEmptyFilePath},
		{name: "NullByte", path: "test\x00.log", config: DefaultFileWriterConfig(), want: ErrNullByte},
		{name: "PathTraversal", path: "../../../etc/passwd", config: DefaultFileWriterConfig(), want: ErrPathTraversal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewFileWriter(tt.path, tt.config)
			if !errors.Is(err, tt.want) {
				t.Errorf("NewFileWriter(%q) error = %v, want %v", tt.path, err, tt.want)
			}
		})
	}
}

// TestFileWriterWriteGuards pins the closed-writer and empty-payload write
// behavior of FileWriter (re-homed from the former TestFileWriterValidation).
func TestFileWriterWriteGuards(t *testing.T) {
	t.Run("Write to closed FileWriter", func(t *testing.T) {
		tmpDir := t.TempDir()
		fw, err := NewFileWriter(tmpDir+"/test.log", DefaultFileWriterConfig())
		if err != nil {
			t.Fatalf("NewFileWriter() error: %v", err)
		}
		_ = fw.Close() // best-effort cleanup

		if _, err = fw.Write([]byte("test")); err == nil {
			t.Error("Write to closed FileWriter should fail")
		}
	})

	t.Run("Write empty data", func(t *testing.T) {
		tmpDir := t.TempDir()
		fw, err := NewFileWriter(tmpDir+"/test.log", DefaultFileWriterConfig())
		if err != nil {
			t.Fatalf("NewFileWriter() error: %v", err)
		}
		defer func() { _ = fw.Close() }() // best-effort cleanup

		n, err := fw.Write([]byte{})
		if err != nil {
			t.Errorf("Write empty: %v", err)
		}
		if n != 0 {
			t.Errorf("Write empty returned %d, want 0", n)
		}
	})
}

// failingCloseWriter accepts writes but fails on Close.
type failingCloseWriter struct{}

func (w *failingCloseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *failingCloseWriter) Close() error                { return errors.New("close failed") }

// TestNewBufferedWriterValidation merges the constructor rows of the former
// TestBufferedWriterBoundary and TestBufferedWriterSizeClamping: nil-writer
// and out-of-range BufferSize rejections, plus clamp behavior verified via
// the derived flush threshold (flushSize = BufferSize/2 after clamping).
func TestNewBufferedWriterValidation(t *testing.T) {
	tests := []struct {
		name          string
		writer        io.Writer
		bufferSize    int
		wantErr       error // sentinel matched with errors.Is; nil = expect success (or plain failure when wantFailure)
		wantFailure   bool  // expect a plain (non-sentinel) error
		wantFlushSize int   // flushSize after clamping; 0 = construction must fail
	}{
		{name: "nil writer", writer: nil, bufferSize: 1024, wantErr: ErrNilWriter},
		{
			name:       "BufferSize too large",
			writer:     &bytes.Buffer{},
			bufferSize: 20 * 1024 * 1024, // 20MB > max 10MB
			wantErr:    ErrBufferSizeTooLarge,
		},
		{
			// Negative BufferSize is a plain (non-sentinel) Validate error.
			name:        "negative BufferSize rejected",
			writer:      &bytes.Buffer{},
			bufferSize:  -1,
			wantFailure: true,
		},
		{
			name:          "zero BufferSize clamps to default",
			writer:        &bytes.Buffer{},
			bufferSize:    0,
			wantFlushSize: defaultBufferSizeKB * 1024 / autoFlushThreshold,
		},
		{
			name:          "below-default BufferSize clamps to default",
			writer:        &bytes.Buffer{},
			bufferSize:    512,
			wantFlushSize: defaultBufferSizeKB * 1024 / autoFlushThreshold,
		},
		{
			name:          "above-default BufferSize kept",
			writer:        &bytes.Buffer{},
			bufferSize:    4096,
			wantFlushSize: 4096 / autoFlushThreshold,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bw, err := NewBufferedWriter(tt.writer, BufferedWriterConfig{BufferSize: tt.bufferSize})
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("NewBufferedWriter() error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if tt.wantFailure {
				if err == nil {
					t.Error("NewBufferedWriter() = nil error, want a plain validation failure")
				}
				return
			}
			if err != nil {
				t.Fatalf("NewBufferedWriter() error: %v", err)
			}
			defer func() { _ = bw.Close() }() // best-effort cleanup
			// flushSize is set once at construction and never mutated, so a
			// plain read cannot race the auto-flush goroutine.
			if got := bw.flushSize; got != tt.wantFlushSize {
				t.Errorf("flushSize = %d, want %d", got, tt.wantFlushSize)
			}
		})
	}
}

// TestBufferedWriterBoundary pins the write-state and flush contracts of a
// constructed BufferedWriter (constructor validation lives in
// TestNewBufferedWriterValidation).
func TestBufferedWriterBoundary(t *testing.T) {
	t.Run("Write empty data", func(t *testing.T) {
		var buf bytes.Buffer
		bw, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 4096})
		if err != nil {
			t.Fatalf("NewBufferedWriter() error: %v", err)
		}
		defer func() { _ = bw.Close() }() // best-effort cleanup

		n, err := bw.Write([]byte{})
		if err != nil || n != 0 {
			t.Errorf("Write empty = (%d, %v), want (0, nil)", n, err)
		}
	})

	t.Run("Write after Close returns os.ErrClosed", func(t *testing.T) {
		var buf bytes.Buffer
		bw, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 4096})
		if err != nil {
			t.Fatalf("NewBufferedWriter() error: %v", err)
		}
		if err := bw.Close(); err != nil {
			t.Fatalf("Close() error: %v", err)
		}

		if _, err := bw.Write([]byte("late")); !errors.Is(err, os.ErrClosed) {
			t.Errorf("Write after Close = %v, want os.ErrClosed", err)
		}
		// Second Close is a no-op, not an error.
		if err := bw.Close(); err != nil {
			t.Errorf("double Close() = %v, want nil", err)
		}
	})

	t.Run("Close flushes buffered data and reports writer errors", func(t *testing.T) {
		var fail failingCloseWriter
		bw, err := NewBufferedWriter(&fail, BufferedWriterConfig{BufferSize: 4096})
		if err != nil {
			t.Fatalf("NewBufferedWriter() error: %v", err)
		}
		if _, err := bw.Write([]byte("pending")); err != nil {
			t.Fatalf("Write() error: %v", err)
		}
		if err := bw.Close(); err == nil {
			t.Error("Close() should surface the underlying writer's error")
		}
	})

	t.Run("explicit Flush delivers buffered data", func(t *testing.T) {
		var buf bytes.Buffer
		bw, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 4096})
		if err != nil {
			t.Fatalf("NewBufferedWriter() error: %v", err)
		}
		defer func() { _ = bw.Close() }() // best-effort cleanup

		if _, err := bw.Write([]byte("test message\n")); err != nil {
			t.Fatalf("Write() error: %v", err)
		}
		if buf.Len() != 0 {
			t.Fatalf("data reached the target before Flush: %q", buf.String())
		}
		if err := bw.Flush(); err != nil {
			t.Errorf("Flush() error: %v", err)
		}
		if buf.Len() == 0 {
			t.Error("BufferedWriter should have written data after flush")
		}
	})
}

// TestApplyFileWriterDefaults pins the zero/negative-value normalization of
// FileWriterConfig.
func TestApplyFileWriterDefaults(t *testing.T) {
	tests := []struct {
		name           string
		config         FileWriterConfig
		wantMaxSizeMB  int
		wantMaxBackups int
		wantMaxAge     time.Duration
	}{
		{
			name:           "zero values use full defaults",
			config:         FileWriterConfig{},
			wantMaxSizeMB:  DefaultMaxSizeMB,
			wantMaxBackups: DefaultMaxBackups,
			wantMaxAge:     DefaultMaxAge,
		},
		{
			name:           "negative MaxSizeMB uses default",
			config:         FileWriterConfig{MaxSizeMB: -1},
			wantMaxSizeMB:  DefaultMaxSizeMB,
			wantMaxBackups: DefaultMaxBackups,
			wantMaxAge:     DefaultMaxAge,
		},
		{
			name: "only MaxAge set uses default MaxBackups",
			config: FileWriterConfig{
				MaxSizeMB: 50,
				MaxAge:    7 * 24 * time.Hour,
			},
			wantMaxSizeMB:  50,
			wantMaxBackups: DefaultMaxBackups,
			wantMaxAge:     7 * 24 * time.Hour,
		},
		{
			name: "only MaxBackups set keeps MaxAge zero",
			config: FileWriterConfig{
				MaxSizeMB:  50,
				MaxBackups: 5,
			},
			wantMaxSizeMB:  50,
			wantMaxBackups: 5,
			wantMaxAge:     0,
		},
		{
			// Negative values must not silently disable retention: they are
			// normalized to zero and then pick up the documented defaults,
			// instead of accumulating rotated backups without bound.
			name: "negative MaxBackups and MaxAge fall back to defaults",
			config: FileWriterConfig{
				MaxSizeMB:  50,
				MaxBackups: -5,
				MaxAge:     -time.Hour,
			},
			wantMaxSizeMB:  50,
			wantMaxBackups: DefaultMaxBackups,
			wantMaxAge:     DefaultMaxAge,
		},
		{
			name: "negative MaxBackups with MaxAge set uses default backups",
			config: FileWriterConfig{
				MaxSizeMB:  50,
				MaxBackups: -1,
				MaxAge:     7 * 24 * time.Hour,
			},
			wantMaxSizeMB:  50,
			wantMaxBackups: DefaultMaxBackups,
			wantMaxAge:     7 * 24 * time.Hour,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := applyFileWriterDefaults(tt.config)
			if result.MaxSizeMB != tt.wantMaxSizeMB {
				t.Errorf("MaxSizeMB = %d, want %d", result.MaxSizeMB, tt.wantMaxSizeMB)
			}
			if result.MaxBackups != tt.wantMaxBackups {
				t.Errorf("MaxBackups = %d, want %d", result.MaxBackups, tt.wantMaxBackups)
			}
			if result.MaxAge != tt.wantMaxAge {
				t.Errorf("MaxAge = %v, want %v", result.MaxAge, tt.wantMaxAge)
			}
		})
	}
}

// TestNewFileWriterRejectsSymlink pins the documented ErrSymlinkNotAllowed
// contract with a real symlink. The underlying open-time check was previously
// dead code (fstat on a descriptor that followed a symlink reports the
// target's mode), so a symlinked log path was silently accepted and log
// output appended to the symlink's target. Windows requires developer mode
// or admin to create symlinks; skip when unavailable.
func TestNewFileWriterRejectsSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "target.log")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatalf("create target file: %v", err)
	}
	link := filepath.Join(tmpDir, "link.log")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink (OS support/privilege required): %v", err)
	}

	fw, err := NewFileWriter(link, DefaultFileWriterConfig())
	if fw != nil {
		_ = fw.Close() // best-effort cleanup of the rejected constructor's handle
	}
	if !errors.Is(err, ErrSymlinkNotAllowed) {
		t.Fatalf("NewFileWriter(symlink) error = %v, want ErrSymlinkNotAllowed", err)
	}

	// The symlink's target must be untouched by the rejected open.
	data, rerr := os.ReadFile(target)
	if rerr != nil {
		t.Fatalf("read target file: %v", rerr)
	}
	if string(data) != "original" {
		t.Errorf("target file content = %q, want %q", data, "original")
	}
}

// countWriter counts Write calls (test helper).
type countWriter struct {
	n atomic.Int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	c.n.Add(1)
	return len(p), nil
}

// TestWriterListAddDedupSemantics pins the one behavioral difference the
// shared writer-list helpers parameterize: Logger accepts duplicate writers,
// while MultiWriter treats re-adding an existing writer as a no-op.
func TestWriterListAddDedupSemantics(t *testing.T) {
	// Logger: the same writer may be added twice.
	logger, err := New(DefaultConfig())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = logger.Close() }()

	lw := &countWriter{}
	base := logger.WriterCount() // DefaultConfig() installs a stdout writer
	for range 2 {
		if err := logger.AddWriter(lw); err != nil {
			t.Fatalf("Logger.AddWriter error = %v", err)
		}
	}
	if got := logger.WriterCount(); got != base+2 {
		t.Errorf("Logger.WriterCount() = %d after adding the same writer twice, want %d (duplicates allowed)", got, base+2)
	}

	// MultiWriter: re-adding an existing writer must not grow the list.
	cw := &countWriter{}
	mw := NewMultiWriter(cw)
	if err := mw.AddWriter(cw); err != nil {
		t.Fatalf("MultiWriter.AddWriter(existing) error = %v, want nil", err)
	}
	if _, err := mw.Write([]byte("x")); err != nil {
		t.Fatalf("MultiWriter.Write error = %v", err)
	}
	if got := cw.n.Load(); got != 1 {
		t.Errorf("writer called %d times, want 1 (AddWriter must dedupe)", got)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("MultiWriter.Close error = %v", err)
	}
}

// ============================================================================
// WRITER MANAGEMENT ON LOGGER
// ============================================================================

// TestWriterManagement pins AddWriter/RemoveWriter fan-out semantics.
func TestWriterManagement(t *testing.T) {
	var buf1, buf2 bytes.Buffer
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&buf1)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	if err := logger.AddWriter(&buf2); err != nil {
		t.Fatalf("AddWriter() error = %v", err)
	}

	logger.Info("test")
	if buf1.Len() == 0 || buf2.Len() == 0 {
		t.Error("Message should be written to both writers")
	}

	if err := logger.RemoveWriter(&buf2); err != nil {
		t.Fatalf("RemoveWriter() error = %v", err)
	}

	buf1.Reset()
	buf2.Reset()
	logger.Info("test 2")
	if buf2.Len() != 0 {
		t.Error("Message should not be written to removed writer")
	}
}

// ============================================================================
// FILE / BUFFERED / MULTI WRITERS
// ============================================================================

// TestMultiWriterFanout merges the former TestMultiWriter,
// TestMultiWriterZeroWriters and TestMultiWriterManagement: fan-out to every
// registered writer across construction sizes (0/1/N), plus the
// AddWriter/RemoveWriter/Close lifecycle.
func TestMultiWriterFanout(t *testing.T) {
	t.Run("zero writers write is a no-op success", func(t *testing.T) {
		mw := NewMultiWriter()
		if mw == nil {
			t.Fatal("NewMultiWriter() with no args should return non-nil")
		}
		data := []byte("test\n")
		n, err := mw.Write(data)
		if err != nil {
			t.Errorf("Write to empty MultiWriter error = %v", err)
		}
		if n != len(data) {
			t.Errorf("Write returned %d, want %d", n, len(data))
		}
	})

	t.Run("single writer receives the payload", func(t *testing.T) {
		var buf bytes.Buffer
		mw := NewMultiWriter(&buf)
		data := []byte("test message\n")
		n, err := mw.Write(data)
		if err != nil {
			t.Errorf("Write() error = %v", err)
		}
		if n != len(data) {
			t.Errorf("Write() wrote %d bytes, want %d", n, len(data))
		}
		if buf.Len() == 0 {
			t.Error("MultiWriter should write to the single writer")
		}
	})

	t.Run("fanout to all writers", func(t *testing.T) {
		var buf1, buf2, buf3 bytes.Buffer
		mw := NewMultiWriter(&buf1, &buf2, &buf3)

		data := []byte("test message\n")
		n, err := mw.Write(data)
		if err != nil {
			t.Errorf("Write() error = %v", err)
		}
		if n != len(data) {
			t.Errorf("Write() wrote %d bytes, want %d", n, len(data))
		}

		if buf1.Len() == 0 || buf2.Len() == 0 || buf3.Len() == 0 {
			t.Error("MultiWriter should write to all writers")
		}
	})

	t.Run("add/remove/close sequence", func(t *testing.T) {
		var buf1, buf2, buf3 bytes.Buffer
		mw := NewMultiWriter(&buf1, &buf2)

		if err := mw.AddWriter(&buf3); err != nil {
			t.Errorf("AddWriter failed: %v", err)
		}
		data := []byte("test\n")
		if _, err := mw.Write(data); err != nil {
			t.Errorf("Write failed: %v", err)
		}

		if buf3.Len() == 0 {
			t.Error("AddWriter should add writer to MultiWriter")
		}

		buf1.Reset()
		buf2.Reset()
		buf3.Reset()
		if err := mw.RemoveWriter(&buf2); err != nil {
			t.Errorf("RemoveWriter failed: %v", err)
		}
		if _, err := mw.Write(data); err != nil {
			t.Errorf("Write failed: %v", err)
		}

		if buf2.Len() != 0 {
			t.Error("RemoveWriter should remove writer from MultiWriter")
		}
		if buf1.Len() == 0 || buf3.Len() == 0 {
			t.Error("Remaining writers should still work")
		}

		if err := mw.Close(); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	})
}

// TestMultiWriterClose pins that MultiWriter.Close closes child writers
// (FileWriter becomes unusable afterwards).
func TestMultiWriterClose(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "test.log")
	fw, err := NewFileWriter(tmpFile, DefaultFileWriterConfig())
	if err != nil {
		t.Fatalf("NewFileWriter() error = %v", err)
	}

	var buf bytes.Buffer
	mw := NewMultiWriter(&buf, fw)

	if err := mw.Close(); err != nil {
		t.Errorf("Close() error = %v", err)
	}

	// File should be closed
	if _, err = fw.Write([]byte("test")); err == nil {
		t.Error("FileWriter should be closed after MultiWriter.Close()")
	}
}

// ============================================================================
// WRITE ERROR HANDLING
// ============================================================================

// errorWriter is a writer that always returns an error
type errorWriter struct {
	err error
}

func (w *errorWriter) Write(p []byte) (n int, err error) {
	return 0, w.err
}

// partialWriter writes only half the data. Write is io.Writer-conformant: a
// short write is reported with an error, as the io.Writer contract requires.
type partialWriter struct{}

func (w *partialWriter) Write(p []byte) (n int, err error) {
	return len(p) / 2, io.ErrShortWrite
}

// TestPartialWriteHandled pins the short-write contract: a writer that
// reports a short write with io.ErrShortWrite must surface that error to
// the write error handler.
func TestPartialWriteHandled(t *testing.T) {
	var captured error
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&partialWriter{})}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.SetWriteErrorHandler(func(w io.Writer, err error) { captured = err })
	logger.Info("test message that is longer than the buffer")

	if !errors.Is(captured, io.ErrShortWrite) {
		t.Errorf("write error handler captured %v, want io.ErrShortWrite", captured)
	}
}

// shortWriter reports a short write with a nil error — a violation of the
// io.Writer contract that the writer layer must detect, not pass on. It
// records the byte count it returned so tests can pin the reported n.
type shortWriter struct{ n int }

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.n = len(p) - 1
	return w.n, nil
}

// TestShortWriteHandling pins every consumer of the short-write-without-error
// contract violation: MultiWriter's single-child fast path reports
// io.ErrShortWrite, its multi-child path records a "short write (n/m bytes)"
// failure while healthy children keep the entry, and BufferedWriter's
// writeChunk/flushPrefix path reports io.ErrShortWrite through Flush and
// wraps it as "auto-flush failed" on the threshold path.
func TestShortWriteHandling(t *testing.T) {
	t.Run("MultiWriter single child surfaces io.ErrShortWrite", func(t *testing.T) {
		sw := &shortWriter{}
		mw := NewMultiWriter(sw)

		n, err := mw.Write([]byte("hello")) // 5 bytes in, child reports 4
		if n != 4 {
			t.Errorf("Write() = %d bytes, want the child's short count 4", n)
		}
		if !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("Write() error = %v, want io.ErrShortWrite", err)
		}
	})

	t.Run("MultiWriter multi-child records the short write, healthy children keep the entry", func(t *testing.T) {
		sw := &shortWriter{}
		var healthy bytes.Buffer
		mw := NewMultiWriter(sw, &healthy)

		// Partial success: one child failed, one wrote whole, so the call
		// reports the requested length plus a MultiWriterError.
		n, err := mw.Write([]byte("hello"))
		if n != len("hello") {
			t.Errorf("Write() = %d bytes, want %d (partial success reports the request)", n, len("hello"))
		}
		var mwe *MultiWriterError
		if !errors.As(err, &mwe) {
			t.Fatalf("error = %T (%v), want *MultiWriterError", err, err)
		}
		if mwe.ErrorCount() != 1 {
			t.Errorf("ErrorCount() = %d, want 1 (only the short writer failed)", mwe.ErrorCount())
		}
		if !strings.Contains(mwe.Error(), "short write (4/5 bytes)") {
			t.Errorf("error = %q, want the short-write record", mwe.Error())
		}
		if healthy.String() != "hello" {
			t.Errorf("healthy child received %q, want the full payload", healthy.String())
		}
	})

	t.Run("BufferedWriter flush path reports io.ErrShortWrite", func(t *testing.T) {
		sw := &shortWriter{}
		bw, err := NewBufferedWriter(sw, BufferedWriterConfig{BufferSize: 4096})
		if err != nil {
			t.Fatalf("NewBufferedWriter() error: %v", err)
		}
		defer func() { _ = bw.Close() }() // best-effort cleanup

		// Below the flush threshold the payload only buffers: Write succeeds.
		if n, err := bw.Write([]byte("hello")); err != nil || n != 5 {
			t.Fatalf("Write() = (%d, %v), want (5, nil)", n, err)
		}
		// Flush drives writeChunk, which converts the contract violation
		// (n < len(chunk), err == nil) into io.ErrShortWrite.
		if err := bw.Flush(); !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("Flush() error = %v, want io.ErrShortWrite", err)
		}
		// F-A: a failed flush now RETAINS the data for retry instead of
		// dropping the chunk, so the retry re-encounters the same violation
		// and reports io.ErrShortWrite again; nothing exceeded the retention
		// cap, so no line was dropped.
		if err := bw.Flush(); !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("retry Flush() error = %v, want io.ErrShortWrite (failed data is retained for retry)", err)
		}
		if got := bw.DroppedLines(); got != 0 {
			t.Errorf("DroppedLines() = %d, want 0 (retained data is below the buffer cap)", got)
		}
	})

	t.Run("BufferedWriter threshold write wraps io.ErrShortWrite", func(t *testing.T) {
		sw := &shortWriter{}
		bw, err := NewBufferedWriter(sw, BufferedWriterConfig{BufferSize: 4096})
		if err != nil {
			t.Fatalf("NewBufferedWriter() error: %v", err)
		}
		defer func() { _ = bw.Close() }() // best-effort cleanup

		// 4096 bytes > flushSize (2048), no newline: Write itself triggers the
		// whole-buffer flush and reports the requested length with the
		// wrapped flush error.
		payload := make([]byte, 4096)
		n, err := bw.Write(payload)
		if n != len(payload) {
			t.Errorf("Write() = %d bytes, want %d (the failed chunk is reported through the error)", n, len(payload))
		}
		if !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("Write() error = %v, want it to wrap io.ErrShortWrite", err)
		}
		if err == nil || !strings.Contains(err.Error(), "auto-flush failed") {
			t.Errorf("Write() error = %v, want the auto-flush wrap", err)
		}
	})
}

// TestWriterErrorWithHandler pins the write error handler: capture of the
// failing writer and error, plus the nil-handler clear path.
func TestWriterErrorWithHandler(t *testing.T) {
	var capturedErr error
	var capturedWriter io.Writer

	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(&errorWriter{err: errors.New("custom write error")})}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.SetWriteErrorHandler(func(w io.Writer, err error) {
		capturedWriter = w
		capturedErr = err
	})

	logger.Info("trigger error")

	if capturedErr == nil {
		t.Error("Error handler should have captured write error")
	}
	if !strings.Contains(capturedErr.Error(), "custom write error") {
		t.Errorf("Captured error = %v, want to contain 'custom write error'", capturedErr)
	}
	if capturedWriter == nil {
		t.Error("Captured writer should not be nil")
	}

	// Clearing the handler must be safe: the nil branch of
	// handleWriteError runs on the next failing write.
	logger.SetWriteErrorHandler(nil)
	logger.Info("trigger error again") // must not panic with nil handler
}

// TestRemoveNonExistentWriter pins the not-found error.
func TestRemoveNonExistentWriter(t *testing.T) {
	logger, err := New(DefaultConfig())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	var buf bytes.Buffer
	if err := logger.RemoveWriter(&buf); err == nil {
		t.Error("RemoveWriter for non-existent writer should return error")
	}
}

// ============================================================================
// FILE WRITER ROTATION / COMPRESSION / CONTENT
// ============================================================================

// TestFileRotationTrigger pins synchronous rotation: writing 3MB into a 1MB
// cap must leave non-empty backup files on disk.
func TestFileRotationTrigger(t *testing.T) {
	tmpDir := t.TempDir()
	logFile := filepath.Join(tmpDir, "test.log")

	fw, err := NewFileWriter(logFile, FileWriterConfig{
		MaxSizeMB:  1,
		MaxBackups: 3,
		MaxAge:     24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewFileWriter() error = %v", err)
	}

	largeData := make([]byte, 1024*1024) // 1MB of zeros
	for i := range 3 {                   // 3MB total into a 1MB cap
		if n, err := fw.Write(largeData); err != nil || n != len(largeData) {
			t.Fatalf("Write %d = %d bytes, err %v", i, n, err)
		}
	}
	_ = fw.Close() // best-effort cleanup

	// Rotation happens synchronously inside Write once the cap is exceeded:
	// after 3MB into a 1MB cap at least one backup must exist, and backups
	// hold real data (they are renamed originals, never empty).
	matches, _ := filepath.Glob(filepath.Join(tmpDir, "test_log_*.log"))
	if len(matches) == 0 {
		entries, _ := os.ReadDir(tmpDir)
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("no backup files after 3MB into a 1MB cap; directory: %v", names)
	}
	for _, backup := range matches {
		info, err := os.Stat(backup)
		if err != nil {
			t.Errorf("stat backup %s: %v", backup, err)
		} else if info.Size() == 0 {
			t.Errorf("backup %s is empty", filepath.Base(backup))
		}
	}
}

// TestFileWriterWriteRotationFailurePropagates drives a failing rotation
// through FileWriter.Write (not fw.rotate() directly). A directory parked at
// the next backup path makes os.Rename fail deterministically on every
// platform (Windows refuses to replace a directory; POSIX refuses EISDIR);
// directory removal was rejected as a setup because Windows cannot delete a
// directory holding an open log handle. Write must surface the
// "rotation failed" wrap and keep currentSize sane.
func TestFileWriterWriteRotationFailurePropagates(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "app.log")
	fw, err := NewFileWriter(path, FileWriterConfig{MaxSizeMB: 1, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewFileWriter() error = %v", err)
	}
	defer func() { _ = fw.Close() }() // best-effort cleanup

	if _, err := fw.Write([]byte("seed")); err != nil {
		t.Fatalf("seed write: %v", err)
	}

	// FindNextBackupIndex skips directories, so the next index is 1 and this
	// path is exactly where the rotation rename will aim.
	backup := internal.GetBackupPath(path, 1, false)
	if err := os.Mkdir(backup, 0o750); err != nil {
		t.Fatalf("block backup path: %v", err)
	}

	// One 2MB write into a 1MB cap: NeedsRotation fires before the write and
	// the blocked rename fails the whole Write — the payload is never written.
	big := make([]byte, 2*1024*1024)
	n, err := fw.Write(big)
	if err == nil {
		t.Fatal("Write() with blocked rotation = nil error, want rotation failure")
	}
	if n != 0 {
		t.Errorf("Write() = %d bytes, want 0 (payload must not be written on a failed rotation)", n)
	}
	// The exact wrap chain: Write wraps with "rotation failed:", rotate
	// reports "rename to backup:" beneath it.
	if !strings.Contains(err.Error(), "rotation failed") || !strings.Contains(err.Error(), "rename to backup") {
		t.Errorf("Write() error = %v, want the rotation-failed wrap around the rename failure", err)
	}

	// currentSize must reflect the reopened original ("seed" = 4 bytes),
	// never the unwritten payload: no negative or inflated size.
	if got := fw.currentSize.Load(); got != int64(len("seed")) {
		t.Errorf("currentSize after failed rotation = %d, want %d (reopened original)", got, int64(len("seed")))
	}

	// The writer must stay usable: rotate() recovered the original file.
	if _, err := fw.Write([]byte("after")); err != nil {
		t.Errorf("post-failure Write() error = %v, want reopened file to accept writes", err)
	}
}

// TestFileCompressionTrigger pins gzip backups when Compress=true; Close
// waits for the compression goroutine, so the .gz files must exist and be
// smaller than the raw data.
func TestFileCompressionTrigger(t *testing.T) {
	tmpDir := t.TempDir()
	logFile := filepath.Join(tmpDir, "compress.log")

	fw, err := NewFileWriter(logFile, FileWriterConfig{
		MaxSizeMB:  1,
		MaxBackups: 3,
		MaxAge:     24 * time.Hour,
		Compress:   true,
	})
	if err != nil {
		t.Fatalf("NewFileWriter() error = %v", err)
	}

	largeData := make([]byte, 1024*1024) // 1MB of zeros
	for i := range 3 {
		if _, err := fw.Write(largeData); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	if err := fw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	matches, _ := filepath.Glob(filepath.Join(tmpDir, "compress_log_*.log.gz"))
	if len(matches) == 0 {
		entries, _ := os.ReadDir(tmpDir)
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("no compressed backups after rotation with Compress=true; directory: %v", names)
	}
	for _, gzFile := range matches {
		gzInfo, err := os.Stat(gzFile)
		if err != nil {
			t.Errorf("stat %s: %v", gzFile, err)
			continue
		}
		// A 1MB run of zeros must compress to well under its original size.
		if gzInfo.Size() >= int64(len(largeData)) {
			t.Errorf("compressed %s is %d bytes, want < %d", filepath.Base(gzFile), gzInfo.Size(), len(largeData))
		}
	}
}

// TestFileWriterWriteAndClose pins disk persistence across Close.
func TestFileWriterWriteAndClose(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "test.log")
	fw, err := NewFileWriter(tmpFile, DefaultFileWriterConfig())
	if err != nil {
		t.Fatalf("NewFileWriter error = %v", err)
	}

	data := []byte("hello file writer\n")
	n, err := fw.Write(data)
	if err != nil {
		t.Errorf("Write error = %v", err)
	}
	if n != len(data) {
		t.Errorf("Write returned %d, want %d", n, len(data))
	}

	if err = fw.Close(); err != nil {
		t.Errorf("Close error = %v", err)
	}

	content, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("ReadFile error = %v", err)
	}
	if !strings.Contains(string(content), "hello file writer") {
		t.Error("File should contain written data")
	}
}

// TestFileWriterWriteRecoversFromDeadRotationState pins the F-F recovery: a
// rotation that left file == nil with the writer still open (open-new-file AND
// rename-back both failed) no longer bricks the writer — the next Write
// attempts a recovery open, failing only with a wrapped (never bare)
// os.ErrClosed while recovery is impossible, and resuming normally once it is.
func TestFileWriterWriteRecoversFromDeadRotationState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	fw, err := NewFileWriter(path, FileWriterConfig{MaxSizeMB: 1, MaxBackups: 3})
	if err != nil {
		t.Fatalf("NewFileWriter() error = %v", err)
	}
	defer func() { _ = fw.Close() }() // best-effort cleanup

	if _, err := fw.Write([]byte("seed")); err != nil {
		t.Fatalf("seed write: %v", err)
	}

	// White-box: emulate the documented double-failure end state — rotate()
	// released the old handle, then failed to open a new file AND to rename
	// the backup back, leaving file == nil with closed == false.
	fw.mu.Lock()
	handle := fw.file
	fw.file = nil
	fw.mu.Unlock()
	_ = handle.Close() // release the OS handle so the path can be replaced below

	// Park a directory at fw.path so the recovery open fails deterministically
	// on every platform (a plain open of a directory fails; O_CREATE refuses
	// to create through it).
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove log file: %v", err)
	}
	if err := os.Mkdir(path, 0o750); err != nil {
		t.Fatalf("park directory at log path: %v", err)
	}

	n, err := fw.Write([]byte("blocked"))
	if err == nil {
		t.Fatal("Write() with a failed recovery = nil error, want an os.ErrClosed wrap")
	}
	if n != 0 {
		t.Errorf("Write() = %d bytes, want 0 (payload must not be written)", n)
	}
	if !errors.Is(err, os.ErrClosed) {
		t.Errorf("Write() error = %v, want errors.Is(err, os.ErrClosed) for existing callers", err)
	}
	if err.Error() == os.ErrClosed.Error() {
		t.Errorf("Write() error is the bare os.ErrClosed, want the recovery-attempted wrap")
	}
	if !strings.Contains(err.Error(), "recovery") {
		t.Errorf("Write() error = %v, want the message to name the recovery attempt", err)
	}

	// Clear the blocker: the next Write must recover and land on disk.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove parked directory: %v", err)
	}
	if n, err := fw.Write([]byte("after")); err != nil || n != len("after") {
		t.Fatalf("post-recovery Write() = (%d, %v), want (%d, nil)", n, err, len("after"))
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(content) != "after" {
		t.Errorf("file content = %q, want %q (the recovered write)", content, "after")
	}

	// After a true Close the bare os.ErrClosed fast path is unchanged.
	if err := fw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if _, err := fw.Write([]byte("y")); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Write() after Close error = %v, want os.ErrClosed", err)
	}
}

// TestFileWriterCleanupSkipsInFlightCompression pins the F-H guard at the
// writer level: a backup registered as in-flight survives maxBackups=1
// cleanup, and is reclaimed once its compression registration is removed.
func TestFileWriterCleanupSkipsInFlightCompression(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	fw, err := NewFileWriter(path, FileWriterConfig{MaxSizeMB: 1, MaxBackups: 1})
	if err != nil {
		t.Fatalf("NewFileWriter() error = %v", err)
	}
	defer func() { _ = fw.Close() }() // best-effort cleanup

	backup1 := internal.GetBackupPath(path, 1, false)
	backup2 := internal.GetBackupPath(path, 2, false)
	backup3 := internal.GetBackupPath(path, 3, false)
	for _, p := range []string{backup1, backup2, backup3} {
		if err := os.WriteFile(p, []byte("backup"), 0o600); err != nil {
			t.Fatalf("create %s: %v", p, err)
		}
	}

	// White-box: register backup1 as in-flight, as rotate() does BEFORE
	// spawning the compressor goroutine. Cap 1, three backups: excess is two,
	// so the oldest non-in-flight backup2 is removed while backup1 (in
	// flight) and backup3 (within cap) survive.
	fw.compressing.Store(backup1, struct{}{})
	fw.cleanupBackups()

	if _, err := os.Stat(backup1); err != nil {
		t.Errorf("in-flight backup was deleted by cleanup: %v", err)
	}
	if _, err := os.Stat(backup2); !os.IsNotExist(err) {
		t.Errorf("non-in-flight backup beyond the cap should be removed, stat err = %v", err)
	}
	if _, err := os.Stat(backup3); err != nil {
		t.Errorf("newest backup should survive: %v", err)
	}

	// Compressor finished (guaranteed removal ran): the next cleanup reclaims
	// the previously skipped backup.
	fw.compressing.Delete(backup1)
	fw.cleanupBackups()
	if _, err := os.Stat(backup1); !os.IsNotExist(err) {
		t.Errorf("finished backup should be reclaimed by the next cleanup, stat err = %v", err)
	}
	if _, err := os.Stat(backup3); err != nil {
		t.Errorf("newest backup should still survive: %v", err)
	}
}

// TestFileWriterSyncDurability pins the F-I durability surface honestly: with
// Sync=true the writer must complete writes, a rotation and Close with every
// fsync in place, leaving on-disk content byte-identical to the Sync=false
// run (fsync changes durability, never the bytes).
func TestFileWriterSyncDurability(t *testing.T) {
	writeRun := func(t *testing.T, sync bool) string {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "app.log")
		fw, err := NewFileWriter(path, FileWriterConfig{MaxSizeMB: 1, MaxBackups: 5, Sync: sync})
		if err != nil {
			t.Fatalf("NewFileWriter(Sync=%v) error = %v", sync, err)
		}
		t.Cleanup(func() { _ = fw.Close() }) // keep TempDir cleanup working on fatal paths
		const lineLen = 512                  // "SYNC-nnnn|" (10) + body (501) + '\n'
		const lineCount = 2560               // 1.25MB across a 1MB cap: a rotation fires
		for i := range lineCount {
			line := fmt.Sprintf("SYNC-%04d|", i) + strings.Repeat("d", lineLen-11) + "\n"
			if n, err := fw.Write([]byte(line)); err != nil || n != lineLen {
				t.Fatalf("Write(line %d) = (%d, %v)", i, n, err)
			}
		}
		if err := fw.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}

		// Reassemble the run's bytes: rotated backups in index order, then
		// the live file.
		var sb strings.Builder
		matches, _ := filepath.Glob(filepath.Join(dir, "app_log_*.log"))
		if len(matches) == 0 {
			t.Errorf("Sync=%v run never rotated", sync)
		}
		for i := 1; ; i++ {
			p := internal.GetBackupPath(path, i, false)
			if _, err := os.Stat(p); err != nil {
				break
			}
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read %s: %v", p, err)
			}
			sb.Write(data)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read live file: %v", err)
		}
		sb.Write(data)
		return sb.String()
	}

	plain := writeRun(t, false)
	fsynced := writeRun(t, true)
	if plain != fsynced {
		t.Error("Sync=true output differs from the Sync=false run; fsync must never change bytes")
	}
}

// TestNewFileWriterInvalidPaths rows moved into TestNewFileWriterRejections
// (now pins the per-row sentinel, not just any error).

// TestMultiWriterZeroWriters and TestBufferedWriterSizeClamping were folded
// into TestMultiWriterFanout and TestNewBufferedWriterValidation.

// TestDefaultFileWriterConfig pins the FileWriter default preset.
func TestDefaultFileWriterConfig(t *testing.T) {
	config := DefaultFileWriterConfig()

	if config.MaxSizeMB != DefaultMaxSizeMB {
		t.Errorf("MaxSizeMB = %d, want %d", config.MaxSizeMB, DefaultMaxSizeMB)
	}
	if config.MaxBackups != DefaultMaxBackups {
		t.Errorf("MaxBackups = %d, want %d", config.MaxBackups, DefaultMaxBackups)
	}
	if config.MaxAge != DefaultMaxAge {
		t.Errorf("MaxAge = %v, want %v", config.MaxAge, DefaultMaxAge)
	}
	if config.Compress {
		t.Error("Compress should be false by default")
	}
}

// BenchmarkFileWriterWriteLine measures the FileWriter.Write hot path
// (non-rotating steady state). Added during the P-002 concurrency audit to
// verify the rotation-callback fix has no measurable write overhead.

func BenchmarkFileWriterWriteLine(b *testing.B) {
	fw, err := NewFileWriter(filepath.Join(b.TempDir(), "bench.log"), FileWriterConfig{MaxSizeMB: 100})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = fw.Close() }() // best-effort cleanup

	data := []byte("[2026-08-30T12:00:00.000+08:00  INFO] bench_test.go:20 benchmark log line user=abc123 request_id=def456")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := fw.Write(data); err != nil {
			b.Fatal(err)
		}
	}
}

// ============================================================================
// FLUSH PROPAGATION
// ============================================================================

// TestMultiWriterFlushToNestedFlusher pins MultiWriter.Flush reaching Flusher
// children, and logger.Flush() reaching a buffered writer nested inside a
// MultiWriter (M-10).
func TestMultiWriterFlushToNestedFlusher(t *testing.T) {
	var buf bytes.Buffer
	bw, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 4096})
	if err != nil {
		t.Fatalf("NewBufferedWriter() error: %v", err)
	}
	defer func() { _ = bw.Close() }() // best-effort cleanup

	mw := NewMultiWriter(io.Discard, bw)
	if _, err := mw.Write([]byte("pending flush\n")); err != nil {
		t.Fatalf("Write() error: %v", err)
	}

	// Data is buffered: nothing on the target yet.
	if buf.Len() != 0 {
		t.Fatalf("buffered data reached the target before Flush: %q", buf.String())
	}

	if err := mw.Flush(); err != nil {
		t.Fatalf("MultiWriter.Flush() error: %v", err)
	}
	if !strings.Contains(buf.String(), "pending flush") {
		t.Errorf("Flush did not reach the nested buffered writer: %q", buf.String())
	}

	// logger.Flush() must reach the same nested writer through the logger's
	// writer list.
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(mw)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	logger.Info("nested flush via logger")
	buf.Reset()
	if err := logger.Flush(); err != nil {
		t.Fatalf("logger.Flush() error: %v", err)
	}
	if !strings.Contains(buf.String(), "nested flush via logger") {
		t.Errorf("logger.Flush() did not reach the nested buffered writer: %q", buf.String())
	}
}

// TestMultiWriterFlushNilReceiverAndPostClose pins Flush's nil-receiver and
// post-Close branches: a nil *MultiWriter reports ErrNilMultiWriter without
// panicking, and Flush after Close returns nil because Close took the writer
// list (writersPtr swapped to nil).
func TestMultiWriterFlushNilReceiverAndPostClose(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		var mw *MultiWriter
		err := mw.Flush() // must not panic
		if !errors.Is(err, ErrNilMultiWriter) {
			t.Errorf("nil MultiWriter.Flush() = %v, want ErrNilMultiWriter", err)
		}
	})

	t.Run("flush after close returns cleanly", func(t *testing.T) {
		var buf bytes.Buffer
		bw, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 4096})
		if err != nil {
			t.Fatalf("NewBufferedWriter() error: %v", err)
		}

		mw := NewMultiWriter(bw)
		if _, err := mw.Write([]byte("pending")); err != nil {
			t.Fatalf("Write() error: %v", err)
		}
		// Close flushes and closes the nested writer, then swaps the list out.
		if err := mw.Close(); err != nil {
			t.Fatalf("Close() error: %v", err)
		}

		err = mw.Flush() // must not panic; writersPtr is nil after Close
		if err != nil {
			t.Errorf("Flush after Close = %v, want nil", err)
		}
		if !strings.Contains(buf.String(), "pending") {
			t.Errorf("Close did not flush the nested writer: %q", buf.String())
		}
	})
}

// TestMultiWriterIsolatesPanickingChild pins the writeChild recover: one
// panicking child must not drop the entry for the children queued after it
// (G-m5), and the failure must surface through the write error handler
// rather than crash the caller.
func TestMultiWriterIsolatesPanickingChild(t *testing.T) {
	var healthy bytes.Buffer
	mw := NewMultiWriter(&panicWriter{}, &healthy)

	_, err := mw.Write([]byte("survivor entry"))
	if err == nil {
		t.Error("expected an error from the panicking child")
	}
	var mwe *MultiWriterError
	if !errors.As(err, &mwe) {
		t.Errorf("error should be MultiWriterError, got %T", err)
	}
	if !strings.Contains(healthy.String(), "survivor entry") {
		t.Errorf("panicking child dropped the entry for later children: %q", healthy.String())
	}
}

// chunkRecorder records every chunk the underlying writer receives, so tests
// can assert on write boundaries (where rotation could fire between chunks).
type chunkRecorder struct {
	mu     sync.Mutex
	chunks [][]byte
}

func (w *chunkRecorder) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	chunk := make([]byte, len(p))
	copy(chunk, p)
	w.chunks = append(w.chunks, chunk)
	return len(p), nil
}

// TestBufferedWriterLineIntegrity pins the line-safe threshold flush: a
// newline-terminated write larger than the flush threshold must reach the
// underlying writer whole — every chunk received during automatic flushing
// ends at a line boundary, and the reassembled stream is byte-identical.
// The previous bufio-based implementation split such payloads at buffer
// capacity, and rotation firing between chunks could place one line's halves
// in two different files.
func TestBufferedWriterLineIntegrity(t *testing.T) {
	rw := &chunkRecorder{}
	bw, err := NewBufferedWriter(rw, BufferedWriterConfig{BufferSize: 4096})
	if err != nil {
		t.Fatalf("NewBufferedWriter() error: %v", err)
	}
	defer func() { _ = bw.Close() }() // best-effort cleanup

	var want strings.Builder
	for i := range 50 {
		// 3KB line > flushSize (4096/2): the old implementation split it here.
		line := fmt.Sprintf("LINE-%03d|%s\n", i, strings.Repeat("x", 3000))
		want.WriteString(line)
		if _, err := bw.Write([]byte(line)); err != nil {
			t.Fatalf("Write() line %d error: %v", i, err)
		}
	}

	bw.mu.Lock()
	remaining := len(bw.buf)
	bw.mu.Unlock()
	if remaining != 0 {
		t.Errorf("threshold flushes left %d unflushed bytes; complete lines must flush at the threshold", remaining)
	}

	for i, chunk := range rw.chunks {
		if !strings.HasSuffix(string(chunk), "\n") {
			t.Errorf("chunk %d ends mid-line (no trailing newline): %q", i, tailForMessage(chunk, 40))
		}
	}
	if got := strings.Join(chunkStrings(rw), ""); got != want.String() {
		t.Error("reassembled chunks differ from the written stream")
	}
}

// TestBufferedWriterRotationKeepsLinesWhole is the end-to-end B1 pin: lines
// larger than the BufferedWriter's buffer, streamed through size-based
// rotation, must appear complete in exactly one file — never split across a
// rotation boundary.
func TestBufferedWriterRotationKeepsLinesWhole(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "app.log")

	fw, err := NewFileWriter(logPath, FileWriterConfig{MaxSizeMB: 1, MaxBackups: 10})
	if err != nil {
		t.Fatalf("NewFileWriter() error: %v", err)
	}
	bw, err := NewBufferedWriter(fw, BufferedWriterConfig{BufferSize: 1024})
	if err != nil {
		t.Fatalf("NewBufferedWriter() error: %v", err)
	}

	const lineLen = 2048 // 2× the buffer: the old implementation split every line here
	const totalLines = 1500
	line := []byte("LINE-" + strings.Repeat("a", lineLen-6) + "\n")
	if len(line) != lineLen {
		t.Fatalf("test line is %d bytes, want %d", len(line), lineLen)
	}

	for i := range totalLines {
		if _, err := bw.Write(line); err != nil {
			t.Fatalf("Write() line %d error: %v", i, err)
		}
	}
	if err := bw.Close(); err != nil {
		t.Fatalf("BufferedWriter.Close() error: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("FileWriter.Close() error: %v", err)
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("ReadDir() error: %v", err)
	}
	files := 0
	found := 0
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(tmpDir, e.Name()))
		if err != nil {
			t.Fatalf("ReadFile(%s) error: %v", e.Name(), err)
		}
		if len(data) == 0 {
			continue
		}
		files++
		lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		for j, ln := range lines {
			if len(ln) != lineLen-1 || !strings.HasPrefix(ln, "LINE-") {
				t.Errorf("%s line %d is not a whole line (len=%d, head=%q): a line was split across a rotation boundary",
					e.Name(), j, len(ln), tailForMessage([]byte(ln), 30))
			}
			found++
		}
	}
	if files < 2 {
		t.Errorf("expected several rotated files, got %d — rotation never fired", files)
	}
	if found != totalLines {
		t.Errorf("recovered %d lines across all files, want %d", found, totalLines)
	}
}

// failOnceWriter fails the FIRST write, then delegates to an inner buffer
// forever — the transient-failure model (brief ENOSPC, an antivirus lock).
type failOnceWriter struct {
	inner  bytes.Buffer
	failed atomic.Bool
}

func (w *failOnceWriter) Write(p []byte) (int, error) {
	if !w.failed.Swap(true) {
		return 0, errors.New("transient failure")
	}
	return w.inner.Write(p)
}

// healWriter fails every write until healed, modeling a persistently failing
// underlying writer that later recovers.
type healWriter struct {
	mu   sync.Mutex
	fail bool
	buf  bytes.Buffer
}

func (w *healWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fail {
		return 0, errors.New("persistent failure")
	}
	return w.buf.Write(p)
}

func (w *healWriter) setFail(fail bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.fail = fail
}

func (w *healWriter) written() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// TestBufferedWriterRetainsAcknowledgedLines pins the F-A transient-failure
// contract: lines from earlier Write calls that already returned success must
// survive a failed threshold flush and be delivered whole by the next
// successful flush.
func TestBufferedWriterRetainsAcknowledgedLines(t *testing.T) {
	fw := &failOnceWriter{}
	// 1024 is the effective minimum (values below are clamped up to the
	// default), so flushSize = 512 and capacity = 1024 here.
	bw, err := NewBufferedWriter(fw, BufferedWriterConfig{BufferSize: 1024, FlushTime: time.Hour})
	if err != nil {
		t.Fatalf("NewBufferedWriter() error: %v", err)
	}
	defer func() { _ = bw.Close() }() // best-effort cleanup

	line1 := "first acknowledged line\n"
	line2 := "second acknowledged line\n"
	line3 := strings.Repeat("trigger", 80) + "\n" // pushes the buffer past flushSize (512)

	if n, err := bw.Write([]byte(line1)); err != nil || n != len(line1) {
		t.Fatalf("Write(line1) = (%d, %v), want (%d, nil)", n, err, len(line1))
	}
	if n, err := bw.Write([]byte(line2)); err != nil || n != len(line2) {
		t.Fatalf("Write(line2) = (%d, %v), want (%d, nil)", n, err, len(line2))
	}
	if n, err := bw.Write([]byte(line3)); err == nil || n != len(line3) {
		t.Fatalf("Write(line3) = (%d, %v), want (%d, <failed flush>)", n, err, len(line3))
	}

	// The triggering caller saw the error, but the earlier acknowledged lines
	// and the failed chunk must all still be buffered for retry.
	if got := bw.DroppedLines(); got != 0 {
		t.Errorf("DroppedLines() after one failed flush = %d, want 0", got)
	}

	// The underlying writer has healed (fail-once spent): the next flush
	// delivers everything in order, nothing lost.
	if err := bw.Flush(); err != nil {
		t.Fatalf("Flush() after recovery error = %v, want nil", err)
	}
	want := line1 + line2 + line3
	if got := fw.inner.String(); got != want {
		t.Errorf("delivered %q, want the full acknowledged stream %q", got, want)
	}
}

// TestBufferedWriterRetentionCap pins the F-A bounded-retention contract:
// persistent flush failures retain at most BufferSize bytes, dropping oldest
// whole lines (counted in DroppedLines), and the writer recovers fully once
// the underlying writer heals.
func TestBufferedWriterRetentionCap(t *testing.T) {
	hw := &healWriter{fail: true}
	// 1024 is the effective minimum (values below are clamped up to the
	// default), so flushSize = 512 and capacity = 1024 here.
	bw, err := NewBufferedWriter(hw, BufferedWriterConfig{BufferSize: 1024, FlushTime: time.Hour})
	if err != nil {
		t.Fatalf("NewBufferedWriter() error: %v", err)
	}
	defer func() { _ = bw.Close() }() // best-effort cleanup

	const lineBody = 33 // "LINE-nn-" (8) + body (33) + '\n' = 42 bytes per line
	makeLine := func(i int) string {
		return fmt.Sprintf("LINE-%02d-", i) + strings.Repeat("x", lineBody) + "\n"
	}
	const totalLines = 30 // 30*42 = 1260 bytes of retained traffic against a 1024 cap
	const ackedLines = 12 // 12*42 = 504 < flushSize 512: writes 13.. trigger the failing flush
	lines := make([]string, totalLines)
	for i := range lines {
		lines[i] = makeLine(i)
		_, err := bw.Write([]byte(lines[i]))
		if i < ackedLines && err != nil {
			t.Fatalf("Write(line %d) error = %v, want nil (below the flush threshold)", i, err)
		}
		if i >= ackedLines && err == nil {
			t.Fatalf("Write(line %d) = nil error, want the failed-flush report", i)
		}
		bw.mu.Lock()
		retained := len(bw.buf)
		bw.mu.Unlock()
		if retained > bw.capacity {
			t.Fatalf("retained %d bytes after line %d, want <= capacity %d", retained, i, bw.capacity)
		}
	}

	// With 42-byte lines, writes 13..30 cross flushSize (512) and their
	// threshold flushes all fail; retention passes the 1024 cap on write 25
	// and each later write drops exactly one oldest whole line.
	const wantDropped = 6
	if got := bw.DroppedLines(); got != wantDropped {
		t.Errorf("DroppedLines() = %d, want %d (one oldest line per cap-breaking write)", got, wantDropped)
	}

	// Recovery: once the underlying writer heals, the retained newest lines
	// are delivered whole and in order.
	hw.setFail(false)
	if err := bw.Flush(); err != nil {
		t.Fatalf("Flush() after recovery error = %v, want nil", err)
	}
	var want strings.Builder
	for i := wantDropped; i < totalLines; i++ { // retained = the 24 newest lines (6..29)
		want.WriteString(lines[i])
	}
	if got := hw.written(); got != want.String() {
		t.Errorf("recovered output %q, want the retained newest lines %q", got, want.String())
	}

	// A healthy writer drops nothing further: the counter must be unchanged.
	if got := bw.DroppedLines(); got != wantDropped {
		t.Errorf("DroppedLines() after recovery = %d, want %d", got, wantDropped)
	}
}

// TestBufferedWriterAutoFlushRetriesAfterFailure pins the F-A tick contract:
// a failed auto-flush must NOT advance lastFlush, so the retained data is
// retried on the very next tick instead of after another full interval.
func TestBufferedWriterAutoFlushRetriesAfterFailure(t *testing.T) {
	hw := &healWriter{fail: true}
	// FlushTime one hour: the background ticker never fires during the test;
	// autoFlushTick is driven manually for determinism.
	bw, err := NewBufferedWriter(hw, BufferedWriterConfig{BufferSize: 256, FlushTime: time.Hour})
	if err != nil {
		t.Fatalf("NewBufferedWriter() error: %v", err)
	}
	defer func() { _ = bw.Close() }() // best-effort cleanup

	line := "tick-retried line\n"
	if n, err := bw.Write([]byte(line)); err != nil || n != len(line) {
		t.Fatalf("Write() = (%d, %v), want (%d, nil)", n, err, len(line))
	}

	bw.mu.Lock()
	bw.lastFlush = time.Now().Add(-time.Hour)
	stale := bw.lastFlush
	bw.mu.Unlock()

	// Failing tick: data stays buffered, lastFlush stays stale.
	if stop := bw.autoFlushTick(); stop {
		t.Fatal("autoFlushTick() reported stop on a healthy open writer")
	}
	bw.mu.Lock()
	advanced := bw.lastFlush.After(stale)
	bw.mu.Unlock()
	if advanced {
		t.Error("lastFlush advanced on a failed auto-flush; the retry would wait a full extra interval")
	}

	// Healed tick: the retained data is delivered.
	hw.setFail(false)
	if stop := bw.autoFlushTick(); stop {
		t.Fatal("autoFlushTick() reported stop on a healthy open writer")
	}
	if got := hw.written(); got != line {
		t.Errorf("recovered auto-flush output = %q, want %q", got, line)
	}
}

// tailForMessage renders the last n bytes of b for error messages.
func tailForMessage(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

// chunkStrings snapshots the recorded chunks as strings.
func chunkStrings(rw *chunkRecorder) []string {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	out := make([]string, len(rw.chunks))
	for i, c := range rw.chunks {
		out[i] = string(c)
	}
	return out
}
