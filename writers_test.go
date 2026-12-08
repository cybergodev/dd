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

	t.Run("Write to nil MultiWriter panics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Error("nil MultiWriter.Write() should panic")
			}
		}()
		var mw *MultiWriter
		_, _ = mw.Write([]byte("test")) // panics on the nil receiver; returns are meaningless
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

	t.Run("Close nil MultiWriter panics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Error("nil MultiWriter.Close() should panic")
			}
		}()
		var mw *MultiWriter
		_ = mw.Close() // best-effort cleanup
	})
}

// TestFileWriterValidation pins the FileWriterConfig range checks and
// closed/empty write behavior.
func TestFileWriterValidation(t *testing.T) {
	t.Run("MaxSizeMB too large", func(t *testing.T) {
		tmpDir := t.TempDir()
		_, err := NewFileWriter(tmpDir+"/test.log", FileWriterConfig{
			MaxSizeMB:  200000, // exceeds maxFileSizeMB
			MaxBackups: 5,
		})
		if !errors.Is(err, ErrMaxSizeExceeded) {
			t.Errorf("Error = %v, want ErrMaxSizeExceeded", err)
		}
	})

	t.Run("MaxBackups too large", func(t *testing.T) {
		tmpDir := t.TempDir()
		_, err := NewFileWriter(tmpDir+"/test.log", FileWriterConfig{
			MaxSizeMB:  100,
			MaxBackups: 2000, // exceeds maxBackupCount
		})
		if !errors.Is(err, ErrMaxBackupsExceeded) {
			t.Errorf("Error = %v, want ErrMaxBackupsExceeded", err)
		}
	})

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

// TestBufferedWriterBoundary pins construction validation and the
// closed-write / flush-on-close contracts of BufferedWriter.
func TestBufferedWriterBoundary(t *testing.T) {
	t.Run("NewBufferedWriter nil writer", func(t *testing.T) {
		if _, err := NewBufferedWriter(nil, BufferedWriterConfig{BufferSize: 1024}); err == nil {
			t.Error("Should reject nil writer")
		}
	})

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

	t.Run("BufferSize too large", func(t *testing.T) {
		var buf bytes.Buffer
		_, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 20 * 1024 * 1024}) // 20MB > max 10MB
		if !errors.Is(err, ErrBufferSizeTooLarge) {
			t.Errorf("Error = %v, want ErrBufferSizeTooLarge", err)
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

// TestWriterTypes pins the basic write contracts of FileWriter and
// BufferedWriter (explicit flush and auto-flush).
func TestWriterTypes(t *testing.T) {
	t.Run("FileWriter", func(t *testing.T) {
		tmpFile := filepath.Join(t.TempDir(), "test.log")
		fw, err := NewFileWriter(tmpFile, FileWriterConfig{
			MaxSizeMB:  1,
			MaxBackups: 3,
			MaxAge:     24 * time.Hour,
			Compress:   false,
		})
		if err != nil {
			t.Fatalf("NewFileWriter() error = %v", err)
		}
		defer func() { _ = fw.Close() }() // best-effort cleanup

		data := []byte("test log message\n")
		n, err := fw.Write(data)
		if err != nil {
			t.Errorf("Write() error = %v", err)
		}
		if n != len(data) {
			t.Errorf("Write() wrote %d bytes, want %d", n, len(data))
		}
	})

	t.Run("BufferedWriter", func(t *testing.T) {
		var buf bytes.Buffer
		bw, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 4096})
		if err != nil {
			t.Fatalf("NewBufferedWriter() error = %v", err)
		}
		defer func() { _ = bw.Close() }() // best-effort cleanup

		data := []byte("test message\n")
		n, err := bw.Write(data)
		if err != nil {
			t.Errorf("Write() error = %v", err)
		}
		if n != len(data) {
			t.Errorf("Write() wrote %d bytes, want %d", n, len(data))
		}

		_ = bw.Flush() // no meaningful recovery for a test call
		if buf.Len() == 0 {
			t.Error("BufferedWriter should have written data after flush")
		}
	})

	t.Run("BufferedWriterAutoFlush", func(t *testing.T) {
		var buf bytes.Buffer
		bw, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 4096})
		if err != nil {
			t.Fatalf("NewBufferedWriter() error = %v", err)
		}
		defer func() { _ = bw.Close() }() // best-effort cleanup

		largeData := make([]byte, 2048)
		for range 10 {
			if _, err := bw.Write(largeData); err != nil {
				t.Fatalf("Write() error = %v", err)
			}
		}
		time.Sleep(100 * time.Millisecond)

		if buf.Len() == 0 {
			t.Error("Auto-flush should have written some data")
		}
	})
}

// TestMultiWriter pins fan-out to all writers.
func TestMultiWriter(t *testing.T) {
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
}

// TestMultiWriterManagement pins AddWriter/RemoveWriter/Close on MultiWriter.
func TestMultiWriterManagement(t *testing.T) {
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

// TestNewFileWriterInvalidPaths pins path validation rejections.
func TestNewFileWriterInvalidPaths(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"NullByte", "test\x00.log"},
		{"PathTraversal", "../../../etc/passwd"},
		{"EmptyPath", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewFileWriter(tt.path, DefaultFileWriterConfig()); err == nil {
				t.Errorf("NewFileWriter(%q) should return error", tt.path)
			}
		})
	}
}

// TestMultiWriterZeroWriters pins the zero-writer MultiWriter as a writable
// no-op.
func TestMultiWriterZeroWriters(t *testing.T) {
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
}

// TestBufferedWriterSizeClamping pins BufferSize normalization: 0 clamps to
// the default, negative values are rejected.
func TestBufferedWriterSizeClamping(t *testing.T) {
	t.Run("zero size clamps to default", func(t *testing.T) {
		var buf bytes.Buffer
		if _, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 0}); err != nil {
			t.Errorf("NewBufferedWriter with zero size should work (clamped), got: %v", err)
		}
	})

	t.Run("negative size rejected", func(t *testing.T) {
		var buf bytes.Buffer
		if _, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: -1}); err == nil {
			t.Error("NewBufferedWriter with negative size should return error")
		}
	})
}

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
