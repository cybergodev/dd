package dd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybergodev/dd/internal"
)

// standardStreams caches the original standard stream pointers at init time.
// This avoids reading the global os.Stdout/os.Stderr/os.Stdin variables in background goroutines,
// which would race with tests that modify those globals.
var standardStreams = struct {
	stdin  *os.File
	stdout *os.File
	stderr *os.File
}{
	stdin:  os.Stdin,
	stdout: os.Stdout,
	stderr: os.Stderr,
}

// closeWriter safely closes a writer if it implements io.Closer.
// The standard streams captured at package init (the os.Stdout/os.Stderr/os.Stdin
// of that moment) are never closed; a process that re-points os.Stdout later
// (daemonizing) owns the protection of the new stream itself.
// Uses cached stream pointers to avoid data races with tests that modify os.Stdout.
// Returns the error from Close() if one occurs, nil otherwise.
// A panic raised by the writer's Close method is recovered and returned as an error.
func closeWriter(w io.Writer) error {
	if w == nil {
		return nil
	}
	// Never close standard streams (use cached pointers to avoid reading globals)
	if w == standardStreams.stdin || w == standardStreams.stdout || w == standardStreams.stderr {
		return nil
	}
	if closer, ok := w.(io.Closer); ok {
		return safeClose(closer)
	}
	return nil
}

// safeClose calls a writer's Close with panic recovery. SEC-003:
// closeWriter is reached from Logger.Close/MultiWriter.Close,
// public entry points with no surrounding recover,
// so a panicking writer must not crash the caller —
// it becomes a regular close error instead (mirrors Logger.safeWrite).
func safeClose(c io.Closer) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("close panic: %v", r)
		}
	}()
	return c.Close()
}

// flushAndCloseWriter flushes a Flusher writer, then closes a Closer writer,
// joining both errors. Shared by Logger.closeWritersLocked and MultiWriter.Close
// so the flush-before-close teardown discipline and its error wrapping exist in
// one place and cannot drift apart.
// Flush comes BEFORE close: a writer that implements Flusher but not io.Closer —
// e.g. a bare *bufio.Writer registered via AddWriter — has no Close of its own
// to flush through, and its buffered data would otherwise be silently lost at
// teardown. The flush is redundant (and harmless) for writers whose Close
// already flushes.
func flushAndCloseWriter(w io.Writer) error {
	var errs []error
	if flusher, ok := w.(Flusher); ok {
		if err := safeFlush(flusher); err != nil {
			errs = append(errs, fmt.Errorf("failed to flush writer: %w", err))
		}
	}
	if err := closeWriter(w); err != nil {
		errs = append(errs, fmt.Errorf("failed to close writer: %w", err))
	}
	return errors.Join(errs...)
}

// FileWriter provides thread-safe file writing with log rotation support.
// It supports size-based rotation, compression, and age-based cleanup of old log files.
type FileWriter struct {
	path       string
	maxSize    int64
	maxAge     time.Duration
	maxBackups int
	compress   bool
	doSync     bool

	mu          sync.Mutex
	file        *os.File
	currentSize atomic.Int64
	closed      atomic.Bool

	// compressing tracks backup paths whose compression is in flight, so
	// backup cleanup never deletes a file the compressor has not finished
	// reading (keyed by backup path; values are struct{} placeholders).
	compressing sync.Map

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// onRotate is called after successful file rotation.
	// Used to trigger HookOnRotate in the Logger.
	onRotate func(path string)
}

// FileWriterConfig configures file writer behavior including rotation settings.
// Use DefaultFileWriterConfig() to obtain a Config with sensible defaults.
type FileWriterConfig struct {
	// MaxSizeMB is the rotation threshold in megabytes (0 or negative: default 100).
	// Rotation is checked BEFORE each write, so a single line larger than this
	// threshold is written whole into the fresh file — which then exceeds it,
	// and repeated oversized lines rotate once per write. Keep the threshold
	// well above the largest expected single log line (formatted lines can
	// reach ~5MB via maxMessageSize) to avoid that backup inflation.
	MaxSizeMB  int
	MaxAge     time.Duration
	MaxBackups int
	Compress   bool
	// Sync enables SyncOnWrite-style durability: fsync the file after each
	// write and before rotation/close. Substantial throughput cost; off by default.
	Sync bool
}

// DefaultFileWriterConfig returns FileWriterConfig with sensible defaults.
// Default values: MaxSizeMB=100, MaxAge=30 days, MaxBackups=10, Compress=false.
func DefaultFileWriterConfig() FileWriterConfig {
	return FileWriterConfig{
		MaxSizeMB:  DefaultMaxSizeMB,
		MaxAge:     DefaultMaxAge,
		MaxBackups: DefaultMaxBackups,
		Compress:   false,
	}
}

// Validate checks the FileWriterConfig for invalid values.
// Returns an error if MaxSizeMB or MaxBackups exceed their limits.
func (c FileWriterConfig) Validate() error {
	return validateFileWriterConfig(&c)
}

// BufferedWriterConfig configures a BufferedWriter.
// Use DefaultBufferedWriterConfig() for sensible defaults.
type BufferedWriterConfig struct {
	// BufferSize in bytes. Default: 1024 (1KB). Maximum: 10MB.
	// Values below the default are clamped to the default.
	// This is the flush threshold, not a hard capacity: the buffer grows to
	// hold each write whole, so newline-terminated entries are never split.
	BufferSize int
	// FlushTime is the auto-flush interval. Default: 100ms.
	// The writer flushes newline-terminated entries at line boundaries when
	// the buffer is half full, and all buffered data after this interval.
	FlushTime time.Duration
}

// DefaultBufferedWriterConfig returns BufferedWriterConfig with sensible defaults.
// Default values: BufferSize=1KB, FlushTime=100ms.
func DefaultBufferedWriterConfig() BufferedWriterConfig {
	return BufferedWriterConfig{
		BufferSize: defaultBufferSizeKB * 1024,
		FlushTime:  autoFlushInterval,
	}
}

// Validate checks the BufferedWriterConfig for invalid values.
// Returns an error if BufferSize is negative or exceeds the maximum (10MB),
// or if FlushTime is negative.
func (c BufferedWriterConfig) Validate() error {
	if c.BufferSize < 0 {
		return fmt.Errorf("buffer size must be non-negative, got %d", c.BufferSize)
	}
	if c.BufferSize > maxBufferSizeKB*1024 {
		return fmt.Errorf("%w: maximum %dMB", ErrBufferSizeTooLarge, maxBufferSizeKB/1024)
	}
	if c.FlushTime < 0 {
		return fmt.Errorf("flush time must be non-negative, got %v", c.FlushTime)
	}
	return nil
}

// NewFileWriter creates a thread-safe file writer with rotation support.
// The file is validated for security (path traversal, null bytes, symlinks).
// Use DefaultFileWriterConfig() to obtain a Config with sensible defaults.
//
// Returns errors:
//   - ErrEmptyFilePath: when path is empty
//   - ErrNullByte: when path contains null bytes
//   - ErrPathTooLong: when path exceeds 4096 bytes
//   - ErrPathTraversal: when path contains directory traversal sequences
//   - ErrInvalidPath: when path is otherwise invalid
//   - ErrSymlinkNotAllowed: when path points to a symlink
//   - ErrHardlinkNotAllowed: when path points to a hardlink
//   - ErrOverlongEncoding: when path contains overlong UTF-8 encoding
//   - ErrMaxSizeExceeded: when MaxSizeMB exceeds 10240
//   - ErrMaxBackupsExceeded: when MaxBackups exceeds 1000
//
// Example:
//
//	cfg := dd.DefaultFileWriterConfig()
//	cfg.MaxSizeMB = 50
//	fw, err := dd.NewFileWriter("logs/app.log", cfg)
func NewFileWriter(path string, cfg FileWriterConfig) (*FileWriter, error) {
	return newFileWriterWithConfig(path, cfg)
}

func newFileWriterWithConfig(path string, config FileWriterConfig) (*FileWriter, error) {
	securePath, err := internal.ValidateAndSecurePath(path, maxPathLength, ErrEmptyFilePath, ErrNullByte, ErrPathTooLong, ErrPathTraversal, ErrInvalidPath, ErrOverlongEncoding)
	if err != nil {
		return nil, err
	}

	// Validate configuration (does not modify input)
	if err := validateFileWriterConfig(&config); err != nil {
		return nil, err
	}

	// Apply defaults to a local copy (preserves original config)
	effectiveConfig := applyFileWriterDefaults(config)

	ctx, cancel := context.WithCancel(context.Background())

	fw := &FileWriter{
		path:       securePath,
		maxSize:    int64(effectiveConfig.MaxSizeMB) * 1024 * 1024,
		maxAge:     effectiveConfig.MaxAge,
		maxBackups: effectiveConfig.MaxBackups,
		compress:   effectiveConfig.Compress,
		doSync:     effectiveConfig.Sync,
		ctx:        ctx,
		cancel:     cancel,
	}

	dir := filepath.Dir(securePath)
	if err := os.MkdirAll(dir, dirPermissions); err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create directory: %w", err)
	}

	file, size, err := internal.OpenFile(securePath, ErrSymlinkNotAllowed, ErrHardlinkNotAllowed)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to open file %s: %w", securePath, err)
	}
	if err := fw.setFile(file, size); err != nil {
		_ = file.Close() // best-effort cleanup on error path
		cancel()
		return nil, err
	}

	if fw.maxAge > 0 && fw.maxBackups > 0 {
		fw.wg.Add(1)
		go fw.cleanupRoutine()
	}

	return fw, nil
}

// validateFileWriterConfig validates the configuration without modifying it.
// Returns an error if the configuration contains invalid values.
func validateFileWriterConfig(config *FileWriterConfig) error {
	// Validate limits (negative values are allowed and will use defaults)
	if config.MaxSizeMB > maxFileSizeMB {
		return fmt.Errorf("%w: maximum %dMB", ErrMaxSizeExceeded, maxFileSizeMB)
	}
	if config.MaxBackups > maxBackupCount {
		return fmt.Errorf("%w: maximum %d", ErrMaxBackupsExceeded, maxBackupCount)
	}

	return nil
}

// applyFileWriterDefaults applies default values to a copy of the configuration,
// leaving the original config unmodified.
func applyFileWriterDefaults(config FileWriterConfig) FileWriterConfig {
	// Apply defaults for zero/negative MaxSizeMB
	if config.MaxSizeMB <= 0 {
		config.MaxSizeMB = DefaultMaxSizeMB
	}

	// Normalize negative cleanup parameters to zero BEFORE the default matrix below:
	// a negative value that fell through untouched would disable both retention policies,
	// since cleanup needs MaxAge > 0 && MaxBackups > 0;
	// rotated backups would accumulate without bound —
	// the disk exhaustion the maxBackupCount limit exists to prevent.
	// Zeroed values pick up the documented defaults instead.
	if config.MaxAge < 0 {
		config.MaxAge = 0
	}
	if config.MaxBackups < 0 {
		config.MaxBackups = 0
	}

	// Cleanup is enabled only when at least one cleanup parameter is configured.
	// Apply defaults based on what the user has specified:
	// - Both zero: use full defaults (MaxAge + MaxBackups)
	// - Only MaxBackups set: use count-based cleanup only (MaxAge = 0)
	// - Only MaxAge set: use time-based cleanup with default MaxBackups
	if config.MaxAge == 0 && config.MaxBackups == 0 {
		config.MaxAge = DefaultMaxAge
		config.MaxBackups = DefaultMaxBackups
	} else if config.MaxAge > 0 && config.MaxBackups == 0 {
		// User set MaxAge but not MaxBackups - use default MaxBackups
		config.MaxBackups = DefaultMaxBackups
	}
	// When MaxBackups > 0 and MaxAge == 0: count-based cleanup only (no change needed)

	return config
}

// Write writes data to the log file. Triggers rotation if the file exceeds MaxSizeMB.
// Returns os.ErrClosed if the writer has been closed.
//
// If a rotation happens, the onRotate callback is invoked AFTER fw.mu is released:
// the callback runs user hooks (HookOnRotate),
// and a hook that logs to the same logger or manages its writers would otherwise re-enter Write —
// fw.mu is not reentrant — or contend Logger.writersMu while a concurrent Logger.Close holds it,
// waiting on fw.mu — either way a deadlock.
func (fw *FileWriter) Write(p []byte) (int, error) {
	if fw == nil {
		// Nil-receiver tolerance: a typed-nil *FileWriter can pass AddWriter's
		// untyped-nil check; fail the write instead of panicking per entry.
		return 0, os.ErrClosed
	}
	if fw.closed.Load() {
		return 0, os.ErrClosed
	}

	pLen := len(p)
	if pLen == 0 {
		return 0, nil
	}

	fw.mu.Lock()

	if fw.file == nil {
		// The unlocked closed check above passed, but Close may have started
		// since; a closed writer keeps the bare os.ErrClosed contract, while a
		// nil file with closed == false is the dead rotation state below.
		if fw.closed.Load() {
			fw.mu.Unlock()
			return 0, os.ErrClosed
		}
		// A rotation that failed to open the new file AND to rename the backup
		// back leaves file == nil with the writer still open; attempt one
		// recovery open of fw.path (the same hardened open used at construction)
		// instead of reporting os.ErrClosed forever.
		if err := fw.recoverFile(); err != nil {
			fw.mu.Unlock()
			// Still wrap os.ErrClosed so errors.Is keeps matching for existing
			// callers, while the message names the failed recovery attempt.
			return 0, fmt.Errorf("write without an open file (recovery attempted): %w: %w", os.ErrClosed, err)
		}
	}

	rotated := false
	if internal.NeedsRotation(fw.currentSize.Load(), int64(pLen), fw.maxSize) {
		if err := fw.rotate(); err != nil {
			fw.mu.Unlock()
			return 0, fmt.Errorf("rotation failed: %w", err)
		}
		rotated = true
	}

	n, err := fw.file.Write(p)
	// Count partial writes too: on err != nil with n > 0 those bytes ARE on disk,
	// and skipping them made currentSize lag reality, delaying rotation.
	fw.currentSize.Add(int64(n))

	// Sync-on-write durability: propagate the fsync error like a write error.
	if err == nil && fw.doSync {
		if serr := fw.file.Sync(); serr != nil {
			err = fmt.Errorf("sync after write: %w", serr)
		}
	}

	// Snapshot the callback and path under the lock, fire after unlocking.
	onRotate, rotatedPath := fw.onRotate, fw.path
	fw.mu.Unlock()

	if rotated && onRotate != nil {
		onRotate(rotatedPath)
	}

	if err != nil {
		return n, fmt.Errorf("write failed: %w", err)
	}
	return n, nil
}

// Close stops cleanup goroutines and closes the underlying file.
// A repeated Close returns nil (idempotent;
// pinned by the double-close assertion in concurrency_test.go).
func (fw *FileWriter) Close() error {
	if fw == nil {
		return nil // nothing to close, matching Logger/AuditLogger.Close
	}
	if !fw.closed.CompareAndSwap(false, true) {
		return nil
	}

	// Zero-value &FileWriter{} has no cancel function; guard so teardown of a
	// mis-constructed writer returns cleanly instead of panicking.
	if fw.cancel != nil {
		fw.cancel()
	}

	// Hold mu across wg.Wait() so that no concurrent Write can enter rotate()
	// (which calls wg.Add to launch a compress goroutine) after Wait returns.
	// Without this, a Write that raced past the unlocked closed.Load() check could wg.Add after Wait —
	// an Add-after-Wait, which the sync docs define as incorrect —
	// and leave a compress goroutine running past Close. This is deadlock-free:
	// every goroutine that calls wg.Done() (compressBackup,
	// cleanupRoutine) does so without acquiring fw.mu.
	fw.mu.Lock()
	defer fw.mu.Unlock()

	fw.wg.Wait()

	if fw.file != nil {
		var errs []error
		if fw.doSync {
			if err := fw.file.Sync(); err != nil {
				errs = append(errs, fmt.Errorf("sync on close: %w", err))
			}
		}
		if err := fw.file.Close(); err != nil {
			errs = append(errs, err)
		}
		fw.file = nil
		return errors.Join(errs...)
	}
	return nil
}

// setFile installs an opened file handle and its size, syncing the file once
// when Sync is enabled so a freshly created or reopened file is durable.
// Called with fw.mu held.
func (fw *FileWriter) setFile(file *os.File, size int64) error {
	fw.file = file
	fw.currentSize.Store(size)
	if !fw.doSync {
		return nil
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync file %s: %w", fw.path, err)
	}
	return nil
}

// recoverFile reopens fw.path through the same hardened open used at
// construction, after a rotation failure left the writer without a handle.
// Called with fw.mu held.
func (fw *FileWriter) recoverFile() error {
	file, size, err := internal.OpenFile(fw.path, ErrSymlinkNotAllowed, ErrHardlinkNotAllowed)
	if err != nil {
		return err
	}
	return fw.setFile(file, size)
}

// cleanupBackups runs backup retention, skipping in-flight compression targets:
// a backup the compressor has not finished reading must survive index shifts.
func (fw *FileWriter) cleanupBackups() {
	internal.RotateBackupsWithSkip(fw.path, fw.maxBackups, fw.isCompressing)
}

// isCompressing reports whether path is a backup whose compression goroutine
// has not finished yet.
func (fw *FileWriter) isCompressing(path string) bool {
	_, busy := fw.compressing.Load(path)
	return busy
}

// SetOnRotateCallback sets a callback that is called after successful file rotation.
// Used internally by Logger to trigger HookOnRotate events.
// The callback is stored under the writer mutex because rotate() reads it under the same mutex;
// setting it without the lock would race active rotations.
func (fw *FileWriter) SetOnRotateCallback(fn func(path string)) {
	if fw == nil {
		return
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	fw.onRotate = fn
}

func (fw *FileWriter) rotate() error {
	if fw.file != nil {
		// Sync-on-write durability: the live file must be fsynced before the
		// close+rename, so a crash between rename and the next file sync
		// cannot lose acknowledged bytes from the rotated-out file.
		if fw.doSync {
			if err := fw.file.Sync(); err != nil {
				return fmt.Errorf("sync before rotation: %w", err)
			}
		}
		// Close releases the handle whether or not it reports an error.
		// Returning here with fw.file still set made every later rotation re-Close the dead handle —
		// os.ErrClosed forever, a permanent write-failure loop. Nil the field first; on error,
		// report and continue (data is already written, the handle is already released,
		// so a close error must not block the rename).
		old := fw.file
		fw.file = nil
		if err := old.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "dd: close during rotation failed (continuing rotation): %v\n", err)
		}
	}

	nextIndex, scanErr := internal.FindNextBackupIndex(fw.path)
	if scanErr != nil {
		// Cannot rank existing backups;
		// renaming onto a guessed index would silently overwrite the oldest backup.
		// Recover the current file (the handle was already released above) so logging continues;
		// rotation retries on the next triggering write.
		file, size, reopenErr := internal.OpenFile(fw.path, ErrSymlinkNotAllowed, ErrHardlinkNotAllowed)
		if reopenErr != nil {
			return fmt.Errorf("backup scan failed and cannot reopen file: scan=%w, reopen=%w", scanErr, reopenErr)
		}
		if err := fw.setFile(file, size); err != nil {
			_ = file.Close() // best-effort cleanup on error path
			return fmt.Errorf("backup scan failed and reopened file could not be synced: scan=%w, sync=%w", scanErr, err)
		}
		return fmt.Errorf("backup scan failed (rotation deferred): %w", scanErr)
	}
	backupPath := internal.GetBackupPath(fw.path, nextIndex, false)

	if err := os.Rename(fw.path, backupPath); err != nil {
		// Rename failed, try to reopen the original file
		file, size, reopenErr := internal.OpenFile(fw.path, ErrSymlinkNotAllowed, ErrHardlinkNotAllowed)
		if reopenErr != nil {
			return fmt.Errorf("rename to backup failed and cannot reopen file: rename=%w, reopen=%w", err, reopenErr)
		}
		if syncErr := fw.setFile(file, size); syncErr != nil {
			_ = file.Close() // best-effort cleanup on error path
			return fmt.Errorf("rename to backup failed and reopened file could not be synced: rename=%w, sync=%w", err, syncErr)
		}
		return fmt.Errorf("rename to backup: %w", err)
	}

	// Rename succeeded, now open new file using O_EXCL to prevent symlink TOCTOU attacks
	// If this fails, we need to handle it carefully to avoid data loss
	file, size, err := internal.OpenFileExclusive(fw.path, ErrSymlinkNotAllowed, ErrHardlinkNotAllowed)
	if err != nil {
		// Try to recover by renaming backup back to original
		if renameBackErr := os.Rename(backupPath, fw.path); renameBackErr != nil {
			// Recovery failed - this is a critical error
			// Log to stderr as we cannot return this error without losing the rotation error
			fmt.Fprintf(os.Stderr, "dd: CRITICAL - failed to open new log file and failed to recover backup: open=%v, recover=%v\n", err, renameBackErr)
			return fmt.Errorf("open new file failed and recovery failed: open=%w, recovery=%w", err, renameBackErr)
		}
		// Recovery succeeded, try to reopen the original file
		file, size, reopenErr := internal.OpenFile(fw.path, ErrSymlinkNotAllowed, ErrHardlinkNotAllowed)
		if reopenErr != nil {
			return fmt.Errorf("open new file failed, recovery succeeded but reopen failed: open=%w, reopen=%w", err, reopenErr)
		}
		if syncErr := fw.setFile(file, size); syncErr != nil {
			_ = file.Close() // best-effort cleanup on error path
			return fmt.Errorf("open new file failed (recovered), reopened file could not be synced: open=%w, sync=%w", err, syncErr)
		}
		return fmt.Errorf("open new file failed (recovered): %w", err)
	}
	if err := fw.setFile(file, size); err != nil {
		_ = file.Close() // best-effort cleanup on error path
		fw.file = nil    // dead state: the next Write attempts a recovery open
		return fmt.Errorf("open new file could not be synced: %w", err)
	}

	// Only perform cleanup and compression after successful file open.
	// The compression target is registered BEFORE the goroutine spawns, so
	// this and any concurrent cleanup skip it until compression finishes.
	fw.cleanupBackups()

	if fw.compress {
		fw.compressing.Store(backupPath, struct{}{})
		fw.wg.Add(1)
		go fw.compressBackup(backupPath)
	}

	if fw.doSync {
		// POSIX-only directory fsync: non-fatal to the completed rotation —
		// the wrapped error reports partial durability without undoing anything.
		if err := internal.SyncDir(filepath.Dir(fw.path)); err != nil {
			return fmt.Errorf("sync directory after rotation: %w", err)
		}
	}

	// The onRotate callback is NOT invoked here: rotate() runs under fw.mu,
	// and the callback must fire outside it (see Write).
	return nil
}

func (fw *FileWriter) compressBackup(path string) {
	// Registered by rotate() before this goroutine spawned; removed on every
	// exit path (panics included) so backup cleanup always sees a current set.
	defer fw.compressing.Delete(path)
	defer fw.wg.Done()
	// SEC-003: background goroutine with no caller that could recover a panic;
	// a compression failure here must not crash the host process.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: compress panic %s: %v\n", path, r)
		}
	}()
	if err := internal.CompressFile(path); err != nil {
		fmt.Fprintf(os.Stderr, "dd: compress backup %s: %v\n", path, err)
	}
}

func (fw *FileWriter) cleanupRoutine() {
	defer fw.wg.Done()
	// SEC-003: background goroutine with no caller that could recover a panic;
	// an internal failure here must not crash the host process.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: cleanup panic %s: %v\n", fw.path, r)
		}
	}()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-fw.ctx.Done():
			return
		case <-ticker.C:
			if err := internal.CleanupOldFiles(fw.path, fw.maxAge); err != nil {
				// Log to stderr as fallback - cleanup errors should not be silent
				fmt.Fprintf(os.Stderr, "dd: cleanup old files %s: %v\n", fw.path, err)
			}
		}
	}
}

// BufferedWriter wraps an io.Writer with buffering capabilities.
// It automatically flushes when the buffer reaches a certain size or after a timeout.
//
// LINE INTEGRITY: the buffer grows to hold each write whole — there is no
// internal capacity flush. bufio.Writer (the previous implementation) split
// every payload larger than the buffer into multiple underlying writes at
// capacity boundaries, and a rotation firing between those chunks could place
// one log line's halves in two different files.
// Threshold flushes emit only data up to the last buffered newline, so
// newline-terminated entries (the logger's one Write per log line) always
// reach the underlying writer intact.
// Two documented exceptions flush mid-stream data: data containing no newline
// at all is flushed whole at the threshold (bounded memory for
// non-line-oriented streams), and the flush timer flushes everything including
// an incomplete trailing line (bounded latency; the logger never produces one).
//
// IMPORTANT: Always call Close() when done to ensure all buffered data is flushed.
// Failure to call Close() may result in data loss.
type BufferedWriter struct {
	writer    io.Writer
	buf       []byte // grows to hold each write; threshold flushes stop at the last newline
	flushSize int
	flushTime time.Duration
	// capacity is the configured BufferSize: the ceiling for data retained
	// across failed flushes (see enforceRetentionCap).
	capacity     int
	droppedLines atomic.Uint64 // lines dropped once retention exceeded capacity

	mu        sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	lastFlush time.Time
	wg        sync.WaitGroup
	closed    atomic.Bool
}

// NewBufferedWriter creates a new BufferedWriter with the specified configuration.
// The writer automatically flushes newline-terminated entries at line boundaries
// when the buffer is half full, and all buffered data at the configured interval.
// Remember to call Close() to ensure all buffered data is written to the underlying writer.
// Use DefaultBufferedWriterConfig() to obtain a Config with sensible defaults.
//
// Returns errors:
//   - ErrNilWriter: when the underlying writer is nil
//   - ErrBufferSizeTooLarge: when BufferSize exceeds 10MB
//
// A negative BufferSize or FlushTime is rejected by Validate with a plain (non-sentinel) error.
//
// Example:
//
//	cfg := dd.DefaultBufferedWriterConfig()
//	cfg.BufferSize = 4096
//	bw, err := dd.NewBufferedWriter(fileWriter, cfg)
func NewBufferedWriter(w io.Writer, cfg BufferedWriterConfig) (*BufferedWriter, error) {
	return newBufferedWriterWithConfig(w, cfg)
}

func newBufferedWriterWithConfig(w io.Writer, cfg BufferedWriterConfig) (*BufferedWriter, error) {
	if w == nil {
		return nil, ErrNilWriter
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	bufferSize := cfg.BufferSize
	if bufferSize < defaultBufferSizeKB*1024 {
		bufferSize = defaultBufferSizeKB * 1024
	}

	flushTime := cfg.FlushTime
	if flushTime <= 0 {
		flushTime = autoFlushInterval
	}

	ctx, cancel := context.WithCancel(context.Background())

	bw := &BufferedWriter{
		writer:    w,
		buf:       make([]byte, 0, bufferSize),
		flushSize: bufferSize / autoFlushThreshold,
		flushTime: flushTime,
		capacity:  bufferSize,
		ctx:       ctx,
		cancel:    cancel,
		lastFlush: time.Now(),
	}

	bw.wg.Add(1)
	go bw.autoFlushRoutine()

	return bw, nil
}

// Write buffers p and flushes once the buffered size crosses the flush threshold;
// returns os.ErrClosed after Close.
// The threshold flush emits data up to the last buffered newline — a trailing
// partial line stays buffered for the next write — or the whole buffer when it
// contains no newline at all (bounded memory for non-line-oriented streams).
func (bw *BufferedWriter) Write(p []byte) (int, error) {
	if bw == nil {
		return 0, os.ErrClosed
	}
	if bw.closed.Load() {
		return 0, os.ErrClosed
	}
	pLen := len(p)
	if pLen == 0 {
		return 0, nil
	}
	// Zero-value &BufferedWriter{} has no destination; buffer into it would
	// panic at flush time, so fail the write up front.
	if bw.writer == nil {
		return 0, ErrNilWriter
	}

	bw.mu.Lock()
	defer bw.mu.Unlock()

	// Re-check under the lock:
	// Close() flushes and closes the underlying writer between lock acquisitions,
	// so a Write that raced past the unlocked check above would otherwise buffer data silently,
	// with no one left to ever flush it.
	// Failing cleanly here mirrors FileWriter.Write.
	if bw.closed.Load() {
		return 0, os.ErrClosed
	}

	bw.buf = append(bw.buf, p...)

	if len(bw.buf) >= bw.flushSize {
		if err := bw.flushAtThreshold(); err != nil {
			// The buffered bytes are RETAINED for the next tick/threshold flush
			// (see flushPrefix): earlier Write calls returned (pLen, nil) for
			// them, so dropping would destroy acknowledged data on one transient
			// underlying error (brief ENOSPC, an antivirus lock). The error
			// reports the failed flush to this caller; lines are dropped only
			// when persistent failures outgrow the retention cap (DroppedLines).
			return pLen, fmt.Errorf("auto-flush failed: %w", err)
		}
	}

	return pLen, nil
}

// flushAtThreshold flushes buffered data once the threshold is crossed.
// With a newline present only data up to it is flushed, keeping a trailing
// partial line buffered so no line is split across two underlying writes
// (a rotation firing between them would place its halves in two files);
// data without any newline is flushed whole.
func (bw *BufferedWriter) flushAtThreshold() error {
	if i := bytes.LastIndexByte(bw.buf, '\n'); i >= 0 {
		return bw.flushPrefix(i + 1)
	}
	return bw.flushPrefix(len(bw.buf))
}

// flushPrefix writes the first n buffered bytes to the underlying writer.
// On success the remainder is compacted and lastFlush advances.
// On error nothing is compacted: the buffered bytes — including lines from
// earlier Write calls that already reported success — are retained so the next
// tick or threshold flush retries them. Retention is bounded by the configured
// buffer size via enforceRetentionCap, which counts every line it drops.
func (bw *BufferedWriter) flushPrefix(n int) error {
	err := bw.writeChunk(bw.buf[:n])
	if err != nil {
		bw.enforceRetentionCap()
		return err
	}
	rest := copy(bw.buf, bw.buf[n:])
	bw.buf = bw.buf[:rest]
	bw.lastFlush = time.Now()
	return nil
}

// enforceRetentionCap bounds data retained across failed flushes at the
// configured buffer size, dropping whole OLDEST lines first (up to and
// including their '\n') and counting each in droppedLines. Retained data with
// no newline at all is truncated to the cap from the front and counts as one
// dropped line. Called with bw.mu held.
func (bw *BufferedWriter) enforceRetentionCap() {
	for len(bw.buf) > bw.capacity {
		if i := bytes.IndexByte(bw.buf, '\n'); i >= 0 {
			bw.buf = bw.buf[i+1:]
			bw.droppedLines.Add(1)
			continue
		}
		bw.buf = bw.buf[len(bw.buf)-bw.capacity:]
		bw.droppedLines.Add(1)
		return
	}
}

// DroppedLines reports how many buffered lines have been dropped because a
// persistently failing underlying writer let retained data exceed the
// configured buffer size. Lines whose Write call already returned success are
// only ever dropped here — after the retention cap is exhausted — and every
// drop is counted. A truncated newline-free remainder counts as one line.
func (bw *BufferedWriter) DroppedLines() uint64 {
	if bw == nil {
		return 0
	}
	return bw.droppedLines.Load()
}

// writeChunk writes one buffered chunk to the underlying writer.
// A short write without an error violates the io.Writer contract
// and is reported as io.ErrShortWrite.
func (bw *BufferedWriter) writeChunk(chunk []byte) error {
	n, err := bw.writer.Write(chunk)
	if err == nil && n != len(chunk) {
		err = io.ErrShortWrite
	}
	return err
}

// Flush writes any buffered data to the underlying writer and returns its error.
// It flushes the WHOLE buffer, including a trailing partial line:
// callers that rotate the underlying file must not rely on Flush for
// line integrity — the automatic threshold flushes are the line-boundary-safe path.
func (bw *BufferedWriter) Flush() error {
	if bw == nil {
		return nil // nothing buffered anywhere
	}
	bw.mu.Lock()
	defer bw.mu.Unlock()

	if len(bw.buf) == 0 {
		bw.lastFlush = time.Now()
		return nil
	}
	return bw.flushPrefix(len(bw.buf))
}

// Close flushes the buffer, stops the auto-flush goroutine, and closes the underlying io.Closer.
// The returned error joins any flush error with any error from closing the underlying writer;
// repeated calls after the first return nil.
// A failed final flush retains the unflushed bytes under the same retention cap
// as any other failed flush (DroppedLines counts what the cap drops); when
// nothing is dropped, the returned flush error is the loss signal.
func (bw *BufferedWriter) Close() error {
	if bw == nil {
		return nil
	}
	if !bw.closed.CompareAndSwap(false, true) {
		return nil
	}

	// Pre-allocate error slice: max 2 errors (flush + close writer)
	errs := make([]error, 0, 2)

	// Flush buffer BEFORE canceling context and stopping goroutine,
	// so no data is lost if the goroutine was about to flush.
	bw.mu.Lock()
	if len(bw.buf) > 0 {
		if err := bw.flushPrefix(len(bw.buf)); err != nil {
			errs = append(errs, fmt.Errorf("flush: %w", err))
		}
	}
	bw.mu.Unlock()

	// Now stop the background goroutine
	if bw.cancel != nil {
		bw.cancel()
	}
	bw.wg.Wait()

	// Close the underlying writer
	bw.mu.Lock()
	defer bw.mu.Unlock()

	if bw.writer != nil {
		if closer, ok := bw.writer.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close writer: %w", err))
			}
		}
	}

	return errors.Join(errs...)
}

func (bw *BufferedWriter) autoFlushRoutine() {
	defer bw.wg.Done()
	ticker := time.NewTicker(bw.flushTime)
	defer ticker.Stop()
	for {
		select {
		case <-bw.ctx.Done():
			return
		case <-ticker.C:
			if bw.autoFlushTick() {
				return
			}
		}
	}
}

// autoFlushTick flushes the buffer when the flush interval has elapsed,
// reporting whether the routine should stop (writer closed).
// It flushes the whole buffer, including any trailing partial line or
// newline-free data: the timer is the bounded-latency path for streams that
// do not terminate their entries with newlines.
// It runs on the autoFlush goroutine with no caller that could recover a panic:
// the underlying writer is caller-supplied,
// and a panicking Write there must neither crash the host process (SEC-003) nor leave mu locked;
// a lock abandoned mid-panic would deadlock every later Write on this writer.
// The deferred unlock pairs with the recover below for that reason;
// a panic is logged and flushing continues on the next tick.
func (bw *BufferedWriter) autoFlushTick() (stop bool) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: autoflush panic: %v\n", r)
		}
	}()
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.closed.Load() {
		return true
	}
	if len(bw.buf) > 0 && time.Since(bw.lastFlush) >= bw.flushTime {
		if err := bw.flushPrefix(len(bw.buf)); err != nil {
			// lastFlush stays stale on failure, so the next tick retries the
			// retained data after one interval instead of waiting a full extra
			// one; flushPrefix advances it only on success.
			fmt.Fprintf(os.Stderr, "dd: autoflush error: %v\n", err)
		}
	}
	return false
}

// MultiWriter distributes writes across multiple writers.
// It uses atomic pointer for lock-free reads on the write hot path.
type MultiWriter struct {
	// writersPtr stores an immutable slice of writers using atomic pointer.
	// This eliminates slice copying during write operations (hot path).
	// The slice is replaced atomically when writers are added/removed.
	writersPtr atomic.Pointer[[]io.Writer]
	mu         sync.Mutex // protects AddWriter/RemoveWriter operations
	closed     atomic.Bool
}

// errWriterListClosed is returned by writer-list helpers when the list's atomic pointer is nil —
// the state Logger's close path leaves behind after swapping the writers out for closing.
// Owners map it to their own closed-state sentinel so public error contracts stay unchanged.
var errWriterListClosed = errors.New("writer list closed")

// addToWriterList appends w to the copy-on-write writer list at ptr with an atomic pointer swap.
// The caller MUST hold the mutex serializing list mutations (Logger.writersMu / MultiWriter.mu):
// loads and stores are atomic individually,
// but the read-modify-write is only race-free under that lock.
// dedupe makes an already-present writer a no-op (MultiWriter semantics; Logger allows duplicates).
// Returns ErrMaxWritersExceeded at maxWriterCount,
// or errWriterListClosed when the list has been taken.
//
// Shared by Logger.AddWriter and MultiWriter.AddWriter so the slice surgery exists in one place.
func addToWriterList(ptr *atomic.Pointer[[]io.Writer], w io.Writer, dedupe bool) error {
	current := ptr.Load()
	if current == nil {
		return errWriterListClosed
	}
	writers := *current
	if dedupe && slices.Contains(writers, w) {
		return nil // already present, not an error
	}
	if len(writers) >= maxWriterCount {
		return ErrMaxWritersExceeded
	}
	next := make([]io.Writer, len(writers)+1)
	copy(next, writers)
	next[len(writers)] = w
	ptr.Store(&next)
	return nil
}

// removeFromWriterList deletes the first occurrence of w from the list at ptr,
// with an atomic pointer swap. The caller MUST hold the mutation lock (see addToWriterList).
// Returns ErrWriterNotFound when w is absent, or errWriterListClosed when the list has been taken.
//
// Shared by Logger.RemoveWriter and MultiWriter.RemoveWriter.
func removeFromWriterList(ptr *atomic.Pointer[[]io.Writer], w io.Writer) error {
	current := ptr.Load()
	if current == nil {
		return errWriterListClosed
	}
	writers := *current
	for i := range len(writers) {
		if writers[i] == w {
			next := make([]io.Writer, len(writers)-1)
			copy(next, writers[:i])
			copy(next[i:], writers[i+1:])
			ptr.Store(&next)
			return nil
		}
	}
	return ErrWriterNotFound
}

// NewMultiWriter creates a new MultiWriter. Nil writers are silently ignored.
func NewMultiWriter(writers ...io.Writer) *MultiWriter {
	validWriters := make([]io.Writer, 0, len(writers))
	for _, w := range writers {
		if w != nil {
			validWriters = append(validWriters, w)
		}
	}

	mw := &MultiWriter{}
	mw.writersPtr.Store(&validWriters)
	return mw
}

// Write writes data to all registered writers. Collects errors from failed writers.
// Returns an error wrapping os.ErrClosed after Close, mirroring FileWriter and BufferedWriter:
// closed writes must fail fast instead of being silently discarded,
// even for writers that never implemented io.Closer (e.g. bytes.Buffer).
func (mw *MultiWriter) Write(p []byte) (int, error) {
	if mw == nil {
		return 0, ErrNilMultiWriter
	}
	if mw.closed.Load() {
		return 0, fmt.Errorf("cannot write to closed MultiWriter: %w", os.ErrClosed)
	}

	pLen := len(p)
	if pLen == 0 {
		return 0, nil
	}

	// Fast path: atomic load of writers pointer (lock-free read)
	writersPtr := mw.writersPtr.Load()
	if writersPtr == nil {
		// nil is stored only by Close (its Swap(nil) runs after the closed CAS),
		// and atomics are sequentially consistent: observing nil implies the closed
		// store is visible. Re-check and fail fast — reporting success here would
		// drop the entry after every child writer has already been closed,
		// exactly what this method's contract forbids.
		if mw.closed.Load() {
			return 0, fmt.Errorf("cannot write to closed MultiWriter: %w", os.ErrClosed)
		}
		return pLen, nil
	}
	if len(*writersPtr) == 0 {
		return pLen, nil // empty list: nothing to write, success no-op
	}

	writers := *writersPtr
	writerCount := len(writers)

	// Fast path: single writer optimization
	if writerCount == 1 {
		n, err := mw.writeChild(writers[0], p)
		if err == nil && n != pLen {
			// Mirror the multi-writer path (and the io.Writer contract):
			// a short write without an error is reported, not silently passed on.
			return n, io.ErrShortWrite
		}
		return n, err
	}

	// Iterate directly over the immutable slice - no copy needed
	var allErrors MultiWriterError
	successCount := 0

	for i := range writerCount {
		n, err := mw.writeChild(writers[i], p)
		if err != nil {
			allErrors.addError(i, writers[i], err)
			continue
		}
		if n != pLen {
			allErrors.addError(i, writers[i], fmt.Errorf("short write (%d/%d bytes)", n, pLen))
			continue
		}
		successCount++
	}

	// If all writers failed, return error
	if successCount == 0 {
		return 0, &allErrors
	}

	// If partial success, return bytes written but include error info
	if allErrors.HasErrors() {
		return pLen, &allErrors
	}

	return pLen, nil
}

// writeChild writes p to one child writer with panic isolation,
// matching the Logger's own fan-out (safeWrite):
// a panicking child must not abort the remaining children of this MultiWriter —
// the panic unwinds to the Logger's single safeWrite for the MultiWriter as a whole,
// which would silently drop the entry for every child queued after the panicking one.
func (mw *MultiWriter) writeChild(w io.Writer, p []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: recovered from panic in MultiWriter child write: %v\n", r)
			n, err = 0, fmt.Errorf("writer panicked: %v", r)
		}
	}()
	return w.Write(p)
}

// AddWriter adds a writer to the MultiWriter.
// Adding a writer that is already registered is a no-op.
// MultiWriter deduplicates; Logger.AddWriter, by contrast, accepts duplicates —
// pinned by TestWriterListAddDedupSemantics.
// Returns an error wrapping os.ErrClosed if the MultiWriter has been closed:
// a writer accepted after Close would never be closed itself (resource leak).
func (mw *MultiWriter) AddWriter(w io.Writer) error {
	if mw == nil {
		return ErrNilMultiWriter
	}
	if w == nil {
		return ErrNilWriter
	}

	mw.mu.Lock()
	defer mw.mu.Unlock()

	if mw.closed.Load() {
		return fmt.Errorf("cannot add writer to closed MultiWriter: %w", os.ErrClosed)
	}

	if err := addToWriterList(&mw.writersPtr, w, true); err != nil {
		if errors.Is(err, errWriterListClosed) {
			// After Close swapped the list to nil, adds are rejected here.
			// The doc contract promises an error wrapping os.ErrClosed —
			// matching Write-after-Close on this type — not ErrNilWriter,
			// which would wrongly claim the writer argument was nil.
			return fmt.Errorf("cannot add writer to closed MultiWriter: %w", os.ErrClosed)
		}
		return err
	}
	return nil
}

// RemoveWriter removes a writer from the MultiWriter; returns ErrWriterNotFound when w is absent.
func (mw *MultiWriter) RemoveWriter(w io.Writer) error {
	if mw == nil {
		return ErrNilMultiWriter
	}

	mw.mu.Lock()
	defer mw.mu.Unlock()

	if err := removeFromWriterList(&mw.writersPtr, w); err != nil {
		if errors.Is(err, errWriterListClosed) {
			// After Close swapped the list to nil, nothing can be removed.
			return ErrWriterNotFound
		}
		return err
	}
	return nil
}

// Flush flushes every registered writer that implements Flusher, returning the joined errors.
// Without it a BufferedWriter nested inside a MultiWriter would stay unflushed until Close —
// a logger-level Flush() silently reached nothing behind the MultiWriter.
func (mw *MultiWriter) Flush() error {
	if mw == nil {
		return ErrNilMultiWriter
	}
	writersPtr := mw.writersPtr.Load()
	if writersPtr == nil {
		return nil
	}
	var errs []error
	for _, w := range *writersPtr {
		if flusher, ok := w.(Flusher); ok {
			if err := safeFlush(flusher); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Close closes all registered writers that implement io.Closer, flushing Flusher writers first;
// errors are joined and returned.
func (mw *MultiWriter) Close() error {
	if mw == nil {
		return ErrNilMultiWriter
	}
	if !mw.closed.CompareAndSwap(false, true) {
		return nil // Already closed
	}

	// Take the writers out of the list under mu (Swap, not Load):
	// this both serializes with AddWriter (whose closed check runs under the same lock,
	// so a writer accepted past it is still in the swapped snapshot and gets closed) and races correctly with RemoveWriter —
	// a writer removed after the swap is NOT in the snapshot,
	// honoring the ownership convention that a removed writer belongs to its caller again.
	mw.mu.Lock()
	writersPtr := mw.writersPtr.Swap(nil)
	mw.mu.Unlock()
	if writersPtr == nil {
		return nil
	}
	writers := *writersPtr

	errs := make([]error, 0, len(writers))
	for _, w := range writers {
		if err := flushAndCloseWriter(w); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}
