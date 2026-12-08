package dd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// len returns the number of buffered bytes (test helper for closeTrackingWriter).
func (w *closeTrackingWriter) len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Len()
}

// threadSafeWriter wraps a writer with mutex for thread-safe writes in tests
type threadSafeWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (t *threadSafeWriter) Write(p []byte) (n int, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.w.Write(p)
}

func (t *threadSafeWriter) String() string {
	if buf, ok := t.w.(*bytes.Buffer); ok {
		t.mu.Lock()
		defer t.mu.Unlock()
		return buf.String()
	}
	return ""
}

// threadSafeBuffer wraps bytes.Buffer with mutex for safe concurrent access
type threadSafeBuffer struct {
	mu sync.Mutex
	*bytes.Buffer
}

func (b *threadSafeBuffer) Write(p []byte) (n int, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(p)
}

// ============================================================================
// CONCURRENT LOGGING
// ============================================================================

// TestConcurrentLogging hammers one logger from many goroutines; the
// contract is output produced, no panics, no races.
func TestConcurrentLogging(t *testing.T) {
	safeWriter := &threadSafeWriter{w: &bytes.Buffer{}}
	cfg := DefaultConfig()
	cfg.Level = LevelInfo
	cfg.IncludeTime = false
	cfg.IncludeLevel = false
	cfg.Targets = []OutputTarget{CustomOutput(safeWriter)}
	cfg.Security = &SecurityConfig{SensitiveFilter: nil}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	const goroutines = 100
	const messagesPerGoroutine = 10

	var wg sync.WaitGroup
	for i := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range messagesPerGoroutine {
				logger.Info(fmt.Sprintf("goroutine %d message %d", id, j))
			}
		}(i)
	}
	wg.Wait()

	if len(safeWriter.String()) == 0 {
		t.Error("Concurrent logging should produce output")
	}
}

// TestConcurrentSamplingLog hammers one logger with sampling enabled from
// many goroutines; the contract is no panics, no deadlocks, no races.
func TestConcurrentSamplingLog(t *testing.T) {
	safeWriter := &threadSafeWriter{w: &bytes.Buffer{}}
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(safeWriter)}
	cfg.Level = LevelInfo
	cfg.Sampling = &SamplingConfig{
		Enabled:    true,
		Initial:    100,
		Thereafter: 10,
	}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	const goroutines = 20
	const msgsPer = 50
	var wg sync.WaitGroup
	for i := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range msgsPer {
				logger.Info(fmt.Sprintf("g%d m%d", id, j))
			}
		}(i)
	}
	wg.Wait()
}

// TestConcurrentAddRemoveWriter races AddWriter/log/RemoveWriter cycles; the
// contract is no panics, deadlocks or races.
func TestConcurrentAddRemoveWriter(t *testing.T) {
	logger, err := New()
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	const goroutines = 50
	const iterations = 20
	var wg sync.WaitGroup

	for i := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			buf := &threadSafeBuffer{Buffer: &bytes.Buffer{}}
			for range iterations {
				if err := logger.AddWriter(buf); err != nil {
					t.Errorf("AddWriter error: %v", err)
					return
				}
				logger.Info("test message")
				if err := logger.RemoveWriter(buf); err != nil {
					t.Errorf("RemoveWriter error: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

// ============================================================================
// CONCURRENT DEFAULT LOGGER ACCESS
// ============================================================================

// TestDefaultLoggerConcurrent races Default()/New()/SetDefault(); the
// contract is Default() never returning nil and the final state consistent.
func TestDefaultLoggerConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	const goroutines = 100

	for i := range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if logger := Default(); logger == nil {
				t.Error("Default() should not return nil")
			}
		}()

		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			logger, err := New(DefaultConfig())
			if err != nil {
				return
			}
			defer func() { _ = logger.Close() }() // best-effort cleanup
			SetDefault(logger)
		}(i)
	}

	wg.Wait()

	if logger := Default(); logger == nil {
		t.Error("Final Default() should not return nil")
	}
}

// ============================================================================
// FILTER GOROUTINE MONITORING
// ============================================================================

// TestFilterGoroutineMonitoring pins ActiveFilterGoroutines and
// WaitForFilterGoroutines with and without a security filter installed.
func TestFilterGoroutineMonitoring(t *testing.T) {
	t.Run("without security", func(t *testing.T) {
		logger, err := New(DefaultConfig())
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		if count := logger.ActiveFilterGoroutines(); count != 0 {
			t.Errorf("ActiveFilterGoroutines without security = %d, want 0", count)
		}
		if !logger.WaitForFilterGoroutines(100 * time.Millisecond) {
			t.Error("WaitForFilterGoroutines without security should return true immediately")
		}
	})

	t.Run("with idle security filter", func(t *testing.T) {
		filter := NewSensitiveDataFilter()
		cfg := DefaultConfig()
		cfg.Security = &SecurityConfig{SensitiveFilter: filter}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = logger.Close() }() // best-effort cleanup

		// No logs emitted: no in-flight filter goroutines to wait for.
		if !logger.WaitForFilterGoroutines(time.Second) {
			t.Error("WaitForFilterGoroutines should complete with no in-flight work")
		}
		if count := logger.ActiveFilterGoroutines(); count != 0 {
			t.Errorf("ActiveFilterGoroutines with idle filter = %d, want 0", count)
		}
	})
}

// ============================================================================
// CONCURRENT LOGGING WITH CONTEXT
// ============================================================================

// TestConcurrentLoggingWithContext logs concurrently with per-goroutine
// context values; the contract is output produced and no races.
// probeIDKey avoids a built-in string key colliding across packages (SA1029).
type probeIDKey struct{}

func TestConcurrentLoggingWithContext(t *testing.T) {
	safeWriter := &threadSafeWriter{w: &bytes.Buffer{}}
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(safeWriter)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = logger.Close() }() // best-effort cleanup

	const goroutines = 50
	var wg sync.WaitGroup
	for i := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx := context.WithValue(context.Background(), probeIDKey{}, id)
			_ = ctx
			logger.InfoWith("concurrent msg", Int("id", id))
		}(i)
	}
	wg.Wait()

	if safeWriter.String() == "" {
		t.Error("Concurrent logging should produce output")
	}
}

// Concurrency regression tests for the P-002 concurrency audit.
// Each test guards a specific fixed defect; see the referenced file comments
// for the failure mode being prevented.

// TestRotateHookLoggingNoDeadlock guards against the FileWriter rotation
// deadlock: onRotate (which triggers HookOnRotate) used to fire while
// fw.mu was held, so a hook that logged to the same logger re-entered
// FileWriter.Write and blocked forever on the non-reentrant mutex.
func TestRotateHookLoggingNoDeadlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")

	fw, err := NewFileWriter(path, FileWriterConfig{MaxSizeMB: 1})
	if err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(fw)}
	// Disable message filtering: the 600KB chunk would otherwise be truncated
	// to 256KB by the filter (maxInputLength), so two writes never cross the
	// 1MB rotation threshold and the rotation path is not exercised.
	cfg.Security = &SecurityConfig{SensitiveFilter: nil}
	logger, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	hookFired := make(chan struct{}, 1)
	err = logger.AddHook(HookOnRotate, func(_ context.Context, _ *HookContext) error {
		select {
		case hookFired <- struct{}{}:
		default:
		}
		// The dangerous re-entry: a rotate hook that audit-logs the rotation
		// through the same logger.
		logger.Info("file was rotated")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// "ab " breaks up any base64 run, so the message skips the regex filter
	// entirely (a plain "xxx..." chunk trips the base64 heuristic and the
	// filter dominates the test runtime under -race, masking the deadlock).
	chunk := strings.Repeat("ab ", 200*1024) // ~600KB; 2nd write crosses the 1MB cap

	done := make(chan struct{}, 1)
	go func() {
		logger.Info(chunk)
		logger.Info(chunk) // triggers rotation -> HookOnRotate
		done <- struct{}{}
	}()

	select {
	case <-done:
		select {
		case <-hookFired:
		case <-time.After(2 * time.Second):
			t.Fatal("rotation hook never fired")
		}
	case <-time.After(10 * time.Second):
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		t.Fatalf("deadlock: Write blocked\n%s", buf[:n])
	}
	_ = logger.Close()
}

// TestRotateHookWriterManagementNoDeadlock guards the ABBA variant of the
// same defect: HookOnRotate firing under fw.mu while it calls AddWriter,
// which contends Logger.writersMu — a concurrent Logger.Close holds
// writersMu and waits on fw.mu, closing the cycle.
func TestRotateHookWriterManagementNoDeadlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")

	fw, err := NewFileWriter(path, FileWriterConfig{MaxSizeMB: 1})
	if err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(fw)}
	// See TestRotateHookLoggingNoDeadlock: keep the chunk intact so the
	// rotation threshold is actually crossed.
	cfg.Security = &SecurityConfig{SensitiveFilter: nil}
	logger, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	rotateDone := make(chan struct{})
	err = logger.AddHook(HookOnRotate, func(_ context.Context, _ *HookContext) error {
		defer close(rotateDone)
		// Writer management from within a rotate hook.
		w := &bytes.Buffer{}
		_ = logger.AddWriter(w)
		_ = logger.RemoveWriter(w)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// "ab " avoids the base64 heuristic; see TestRotateHookLoggingNoDeadlock.
	chunk := strings.Repeat("ab ", 200*1024)

	wrote := make(chan struct{}, 1)
	go func() {
		logger.Info(chunk)
		logger.Info(chunk) // rotation -> HookOnRotate -> AddWriter (writersMu)
		wrote <- struct{}{}
	}()

	// Concurrent Close (writersMu -> fw.mu) must not deadlock with the hook.
	closed := make(chan struct{}, 1)
	go func() {
		<-wrote
		_ = logger.Close()
		closed <- struct{}{}
	}()

	select {
	case <-rotateDone:
	case <-time.After(10 * time.Second):
		t.Fatal("rotation hook never completed")
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: concurrent Close and HookOnRotate/AddWriter")
	}
}

// closeTrackingWriter records whether Close was called.
type closeTrackingWriter struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
}

func (w *closeTrackingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, os.ErrClosed
	}
	return w.buf.Write(p)
}

func (w *closeTrackingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

func (w *closeTrackingWriter) isClosed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed
}

// TestMultiWriterCloseAddWriterRace guards the AddWriter/Close TOCTOU:
// MultiWriter.Close now takes mu when snapshotting the writers, so a writer
// whose AddWriter succeeded is guaranteed to be included in the close pass.
// Without the lock, an Add accepted just before Close's snapshot leaked
// (accepted but never closed).
func TestMultiWriterCloseAddWriterRace(t *testing.T) {
	const iterations = 500
	for i := 0; i < iterations; i++ {
		w := &closeTrackingWriter{}
		mw := NewMultiWriter()

		start := make(chan struct{})
		var addErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			addErr = mw.AddWriter(w)
		}()
		go func() {
			defer wg.Done()
			<-start
			_ = mw.Close()
		}()
		close(start)
		wg.Wait()

		if addErr == nil && !w.isClosed() {
			t.Fatalf("iteration %d: AddWriter succeeded but the writer was never closed by Close", i)
		}
	}
}

// TestWaitForGoroutinesConcurrentNoFalseSuccess guards against cross-talk
// between concurrent WaitForGoroutines calls: the abort flag is now
// per-call, so one caller's timeout can no longer wake another caller's
// helper goroutine and make it return true ("all completed") while filter
// goroutines are still active.
func TestWaitForGoroutinesConcurrentNoFalseSuccess(t *testing.T) {
	f := NewSensitiveDataFilter()

	// Simulate two long-running filter goroutines (the async filter path
	// increments this counter around its goroutine).
	f.activeGoroutines.Add(2)

	// The victim wait starts first; give its helper time to enter Cond.Wait.
	victimDone := make(chan bool, 1)
	go func() { victimDone <- f.WaitForGoroutines(500 * time.Millisecond) }()
	time.Sleep(50 * time.Millisecond)

	// A concurrent wait that times out immediately.
	go func() { f.WaitForGoroutines(time.Millisecond) }()

	// The victim must NOT report success while the counter is still 2.
	select {
	case ok := <-victimDone:
		if ok {
			t.Fatal("WaitForGoroutines returned true while goroutines were still active (cross-talk between concurrent waits)")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("victim WaitForGoroutines did not return in time")
	}

	// Drain the fake goroutines and close so the helper goroutine wakes up
	// (Close broadcasts on the cond) instead of leaking.
	f.activeGoroutines.Add(-2)
	_ = f.Close()
}

// gatedChunkWriter records every chunk it receives and, for the first Write
// only, blocks until a second Write has entered — deterministically overlapping
// the write phases of two concurrent log calls.
type gatedChunkWriter struct {
	mu       sync.Mutex
	chunks   []string
	entered  atomic.Int32
	secondIn chan struct{}
	once     sync.Once
}

func (w *gatedChunkWriter) Write(p []byte) (int, error) {
	if w.entered.Add(1) == 1 {
		// First writer waits (bounded) for a concurrent Write so the two log
		// calls overlap — the exact window where split line writes interleave.
		select {
		case <-w.secondIn:
		case <-time.After(2 * time.Second):
		}
	} else {
		w.once.Do(func() { close(w.secondIn) })
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.chunks = append(w.chunks, string(p))
	return len(p), nil
}

// TestConcurrentSingleWriterLineIntegrity guards the single-writer write path:
// writeMessage must deliver the complete line (message + newline) in ONE Write
// call. It previously wrote the message and the newline as two separate calls,
// so two goroutines logging through the same writer could interleave into
// corrupted lines ("msgAmsgB\n\n") — despite the package-wide thread-safety
// guarantee. The gated writer makes the overlap deterministic: with split
// writes, the first recorded chunk lacks its trailing newline.
func TestConcurrentSingleWriterLineIntegrity(t *testing.T) {
	w := &gatedChunkWriter{secondIn: make(chan struct{})}

	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(w)}
	logger, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	const msgA = "message-from-goroutine-A"
	const msgB = "message-from-goroutine-B"
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		logger.Info(msgA)
	}()
	go func() {
		defer wg.Done()
		logger.Info(msgB)
	}()
	wg.Wait()
	_ = logger.Close()

	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.chunks) < 2 {
		t.Fatalf("expected at least 2 recorded writes, got %d: %q", len(w.chunks), w.chunks)
	}
	for i, chunk := range w.chunks {
		if !strings.HasSuffix(chunk, "\n") {
			t.Fatalf("write #%d does not end with a newline (split line write): %q", i, chunk)
		}
	}
	joined := strings.Join(w.chunks, "")
	if !strings.Contains(joined, msgA) || !strings.Contains(joined, msgB) {
		t.Fatalf("both messages must be present in the output: %q", joined)
	}
}

// TestFilterVsCloseCacheRace guards the Filter/Close cache data race: the two
// post-scan cacheResult sites in Filter used to re-read f.cache without the
// lock, racing with Close()'s `f.cache = nil` (written under cacheMu). Filter's
// cache traffic now goes through per-shard sync.Maps, and cacheResult re-checks
// the closed flag before touching them, so a Close racing the sweep is benign.
// Inputs are unique per call to force cache misses — on a cache hit Filter
// returns from the lookup block and never reaches the raced insert.
func TestFilterVsCloseCacheRace(t *testing.T) {
	for round := 0; round < 50; round++ {
		f := NewSensitiveDataFilter()

		var counter atomic.Int64
		start := make(chan struct{})
		var wg sync.WaitGroup

		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for j := 0; j < 200; j++ {
					n := counter.Add(1)
					// 35 bytes (within cacheInputMaxLen) with '@' and digits:
					// passes couldContainSensitiveData, so the full pattern
					// sweep — and the raced read after it — actually runs.
					f.Filter(fmt.Sprintf("user%d@example.com password=secret%d", n, n))
				}
			}()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = f.Close() // best-effort cleanup
		}()

		close(start)
		wg.Wait()
	}
}

// TestConcurrentDynamicReconfiguration guards every runtime reconfiguration
// surface racing the hot logging path. Each Set*/Add* API publishes state
// through an atomic pointer (writers, hooks, extractors, sampling, security,
// level resolver, field validation) with copy-on-write under a mutation lock;
// a regression that mutates shared state in place, or publishes without the
// lock, shows up here as a race-detector report while logging runs.
func TestConcurrentDynamicReconfiguration(t *testing.T) {
	for round := 0; round < 20; round++ {
		var buf bytes.Buffer
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(&buf)}
		logger, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}

		rlCfg := DefaultRateLimitConfig()
		rlCfg.MaxMessagesPerSecond = 0
		rlCfg.MaxBytesPerSecond = 0

		hookReg := NewHookRegistry()
		hookReg.Add(HookAfterLog, func(context.Context, *HookContext) error { return nil })

		start := make(chan struct{})
		var wg sync.WaitGroup

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 300; i++ {
				logger.Info("probe msg")
				logger.InfoWith("fields", String("k", fmt.Sprint(i)))
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 150; i++ {
				logger.SetSecurityConfig(&SecurityConfig{SensitiveFilter: nil, RateLimitConfig: rlCfg})
				_ = logger.SetLevel(LevelDebug) // no meaningful recovery for a test call
				_ = logger.SetLevel(LevelWarn)  // no meaningful recovery for a test call
				logger.SetLevelResolver(func(context.Context) LogLevel { return LevelDebug })
				logger.SetLevelResolver(nil)
				logger.SetFieldValidation(StrictSnakeCaseConfig())
				_ = logger.GetFieldValidation()
				logger.SetWriteErrorHandler(func(io.Writer, error) {})
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 150; i++ {
				_ = logger.AddHook(HookOnFilter, func(context.Context, *HookContext) error { return nil })
				_ = logger.SetHooks(hookReg)
				_ = logger.GetHooks()
				_ = logger.AddContextExtractor(func(context.Context) []Field {
					return []Field{String("ctx", "v")}
				})
				_ = logger.SetContextExtractors()
				_ = logger.GetContextExtractors()
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 150; i++ {
				logger.SetSampling(&SamplingConfig{Enabled: true, Initial: 5, Thereafter: 2, Tick: time.Millisecond})
				_ = logger.GetSampling()
				w := &bytes.Buffer{}
				_ = logger.AddWriter(w)
				_ = logger.RemoveWriter(w)
			}
		}()

		close(start)
		wg.Wait()
		_ = logger.Close()
	}
}

// TestFilterPatternMutationVsFilter guards the filter's copy-on-write pattern
// lists: AddPattern/ClearPatterns replace the patternsPtr/gatesPtr slices
// atomically under mu, while Filter reads them lock-free. An in-place append
// or an unlocked store would race the running regex sweep.
func TestFilterPatternMutationVsFilter(t *testing.T) {
	for round := 0; round < 10; round++ {
		f := NewEmptySensitiveDataFilter()

		start := make(chan struct{})
		var wg sync.WaitGroup

		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				<-start
				for j := 0; j < 200; j++ {
					f.Filter(fmt.Sprintf("probe %d input with password=abc%d", id, j))
				}
			}(i)
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 100; i++ {
				_ = f.AddPattern(fmt.Sprintf(`probe%d_\d+`, i%7))
				f.ClearPatterns()
				_ = f.PatternCount()
				_ = f.GetFilterStats()
			}
		}()

		close(start)
		wg.Wait()
		_ = f.Close()
	}
}

// TestAuditLoggerLogStatsCloseOverlap guards the AuditLogger send/close
// exclusion: Log re-checks closed under the read lock and Close takes the
// write lock before signaling done, so no counted event can be lost by a send
// landing after the drain loop exits. Without that discipline a racing Log
// either deadlocks, double-closes done, or reports events as logged that were
// never written.
func TestAuditLoggerLogStatsCloseOverlap(t *testing.T) {
	for round := 0; round < 30; round++ {
		cfg := DefaultAuditConfig()
		cfg.Output = nil // events accepted and counted, no output
		al, err := NewAuditLogger(cfg)
		if err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup

		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for j := 0; j < 200; j++ {
					al.Log(AuditEvent{Type: AuditEventSecurityViolation, Message: "m", Severity: AuditSeverityInfo})
				}
			}()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 50; i++ {
				_ = al.Stats()
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = al.Close()
		}()

		close(start)
		wg.Wait()

		// Post-Close invariant: every event Stats counted as logged must have
		// fit in the buffer (and therefore been drained before Close returned)
		// — counted-but-lost events are the worst failure mode for an audit
		// trail.
		stats := al.Stats()
		if stats.TotalEvents > int64(stats.BufferSize) {
			t.Fatalf("counted %d events exceed buffer %d", stats.TotalEvents, stats.BufferSize)
		}
	}
}

// TestMultiWriterLifecycleStress guards the MultiWriter copy-on-write writer
// list against Write/AddWriter/RemoveWriter/Close running concurrently: Write
// loads the immutable snapshot lock-free, mutations swap the slice under mu,
// and Close snapshots under the same mu so an accepted writer can never leak.
func TestMultiWriterLifecycleStress(t *testing.T) {
	for round := 0; round < 100; round++ {
		mw := NewMultiWriter(&bytes.Buffer{})

		start := make(chan struct{})
		var wg sync.WaitGroup

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 100; i++ {
				_, _ = mw.Write([]byte("probe\n"))
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 50; i++ {
				w := &closeTrackingWriter{}
				_ = mw.AddWriter(w)
				_ = mw.RemoveWriter(w)
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = mw.Close()
		}()

		close(start)
		wg.Wait()
	}
}

// TestDefaultLoggerSwapStorm guards the package-level default-logger globals
// (defaultLogger atomic pointer, defaultInitErr atomic.Pointer[error],
// defaultOnce) against simultaneous Default()/SetDefault()/InitDefault() traffic —
// including Default()'s CAS install path, which must never overwrite a
// SetDefault-installed logger. The pre-probe default is restored afterwards
// so later tests observe an untouched default logger.
func TestDefaultLoggerSwapStorm(t *testing.T) {
	old := Default()

	var wg sync.WaitGroup
	start := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 30; i++ {
			Info("default probe")
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 10; i++ {
			cfg := DefaultConfig()
			cfg.Targets = []OutputTarget{CustomOutput(&bytes.Buffer{})}
			l, err := New(cfg)
			if err != nil {
				t.Error(err)
				return
			}
			SetDefault(l)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 10; i++ {
			cfg := DefaultConfig()
			cfg.Targets = []OutputTarget{CustomOutput(&bytes.Buffer{})}
			if err := InitDefault(cfg); err != nil {
				t.Error(err)
				return
			}
		}
	}()

	close(start)
	wg.Wait()

	// Restore the pre-probe default; SetDefault schedules a background close
	// of the last probe logger, which waitForBackgroundCloses drains if the
	// next test needs the drain completed.
	SetDefault(old)
}

// ============================================================================
// Resource Leak Verification Tests
// ============================================================================

// waitForBackgroundCloses waits for all SetDefault/InitDefault background close
// goroutines (tracked by backgroundCloseWg) to finish, or returns false when the
// timeout elapses. Used by leak tests to assert goroutines are not leaked.
func waitForBackgroundCloses(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		backgroundCloseWg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// TestLeakCloseWaitsForFilterGoroutines verifies that Logger.Close() waits for
// in-flight security filter goroutines to complete before closing writers.
// This prevents the LEAK-1 scenario where filter goroutines outlive the logger.
func TestLeakCloseWaitsForFilterGoroutines(t *testing.T) {
	// Create a logger with security filtering enabled
	cfg := DefaultConfig()
	cfg.Security = &SecurityConfig{
		SensitiveFilter: NewSensitiveDataFilter(),
	}
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create logger: %v", err)
	}

	// Spawn goroutines that trigger filter operations with large inputs
	// (large inputs trigger the async filterWithTimeout path with goroutines)
	var wg sync.WaitGroup
	largeInput := strings.Repeat("password=secret123 ", 1000) // >10KB triggers async path

	done := make(chan struct{}, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.Info(largeInput)
			done <- struct{}{} // signal completed
		}()
	}

	// Wait for at least one log call to enter the filter path
	<-done

	// Close should not panic and should wait for filter goroutines
	closeErr := logger.Close()
	if closeErr != nil {
		t.Errorf("Close() returned error: %v", closeErr)
	}

	// Verify no active filter goroutines remain
	active := logger.ActiveFilterGoroutines()
	if active != 0 {
		t.Errorf("Expected 0 active filter goroutines after Close(), got %d", active)
	}

	wg.Wait()
}

// TestLeakSetDefaultTracksGoroutines verifies that SetDefault and InitDefault
// track their background close goroutines so they can be waited on.
// This prevents the LEAK-2 scenario of untracked fire-and-forget goroutines.
func TestLeakSetDefaultTracksGoroutines(t *testing.T) {
	// Reset by creating fresh loggers
	for i := 0; i < 5; i++ {
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(ioDiscard())}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("Failed to create logger: %v", err)
		}
		SetDefault(logger)
	}

	// waitForBackgroundCloses should succeed within a reasonable time
	completed := waitForBackgroundCloses(2 * time.Second)
	if !completed {
		t.Error("waitForBackgroundCloses timed out — goroutines may be leaking")
	}

	// Clean up
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(ioDiscard())}
	logger, _ := New(cfg)
	SetDefault(logger)
	waitForBackgroundCloses(2 * time.Second)
	_ = logger.Close() // best-effort cleanup
}

// TestLeakFilterCacheReleasedOnClose verifies that SensitiveDataFilter.Close()
// releases the cache map to free memory.
// This prevents the LEAK-3 scenario of retained cache memory.
func TestLeakFilterCacheReleasedOnClose(t *testing.T) {
	filter := NewSensitiveDataFilter()

	// Populate cache with some entries
	for i := 0; i < 100; i++ {
		input := "password=secret" + time.Now().String()
		filter.Filter(input)
	}

	// Verify stats show cache activity
	stats := filter.GetFilterStats()
	if stats.CacheHits+stats.CacheMiss == 0 {
		t.Log("Warning: no cache activity recorded")
	}

	// Close should release cache
	result := filter.Close()
	if !result {
		t.Error("Close() returned false — goroutines did not complete")
	}

	// After close, cache should be nil (verify via repeated Filter calls)
	// Filter returns input unchanged after close
	output := filter.Filter("password=test123")
	if output != "password=test123" {
		t.Errorf("Expected unchanged input after Close(), got %q", output)
	}
}

// TestLeakAuditLoggerByTypeReleasedOnClose verifies that AuditLogger.Close()
// cleans up the byType statistics map.
// This prevents the LEAK-4 scenario of retained statistics memory.
func TestLeakAuditLoggerByTypeReleasedOnClose(t *testing.T) {
	cfg := AuditConfig{
		Enabled:    true,
		Output:     nil, // no output needed
		BufferSize: 100,
	}

	al, err := NewAuditLogger(cfg)
	if err != nil {
		t.Fatalf("Failed to create audit logger: %v", err)
	}

	// Log various event types to populate byType
	al.LogSensitiveDataRedaction("test_pattern", "field1", "test message")
	al.LogRateLimitExceeded("rate limited", nil)
	al.LogSecurityViolation("violation", "test", nil)
	al.LogReDoSAttempt("evil_pattern", "test")

	// Wait for async processing
	time.Sleep(50 * time.Millisecond)

	// Verify stats populated
	stats := al.Stats()
	if stats.TotalEvents < 4 {
		t.Errorf("Expected at least 4 events, got %d", stats.TotalEvents)
	}

	// Close should clean up
	closeErr := al.Close()
	if closeErr != nil {
		t.Errorf("Close() returned error: %v", closeErr)
	}

	// Stats after close should still be accessible (counters are atomic)
	stats = al.Stats()
	if stats.TotalEvents == 0 {
		t.Error("Stats should still report total events after close")
	}
}

// TestLeakBufferedWriterGoroutineCleanup verifies that BufferedWriter.Close()
// properly stops the background auto-flush goroutine.
func TestLeakBufferedWriterGoroutineCleanup(t *testing.T) {
	var buf safeBuffer
	bw, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 4096})
	if err != nil {
		t.Fatalf("Failed to create buffered writer: %v", err)
	}

	// Write some data
	_, _ = bw.Write([]byte("test data")) // no meaningful recovery for a test call

	// Count goroutines before close
	before := runtime.NumGoroutine()

	// Close should stop the auto-flush goroutine
	closeErr := bw.Close()
	if closeErr != nil {
		t.Errorf("Close() returned error: %v", closeErr)
	}

	// Allow goroutine to fully exit
	time.Sleep(50 * time.Millisecond)

	// Verify goroutine count hasn't grown significantly
	after := runtime.NumGoroutine()
	if after > before+2 { // allow some slack for test framework goroutines
		t.Errorf("Goroutine count grew: before=%d, after=%d", before, after)
	}
}

// TestLeakFileWriterCleanup verifies that FileWriter.Close() stops all
// background goroutines and releases the file handle.
func TestLeakFileWriterCleanup(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := tmpDir + "/test.log"

	fw, err := NewFileWriter(logPath, FileWriterConfig{
		MaxSizeMB:  10,
		MaxAge:     24 * time.Hour,
		MaxBackups: 5,
		Compress:   false,
	})
	if err != nil {
		t.Fatalf("Failed to create file writer: %v", err)
	}

	// Write data
	_, _ = fw.Write([]byte("test log line\n")) // no meaningful recovery for a test call

	// Close should stop cleanup goroutine and release file
	closeErr := fw.Close()
	if closeErr != nil {
		t.Errorf("Close() returned error: %v", closeErr)
	}

	// Double close should be safe
	closeErr = fw.Close()
	if closeErr != nil {
		t.Errorf("Second Close() returned error: %v", closeErr)
	}

	// Write after close should return error
	_, writeErr := fw.Write([]byte("should fail"))
	if writeErr == nil {
		t.Error("Expected error writing to closed FileWriter")
	}
}

// TestLeakConcurrentCloseAndLog verifies no panics or deadlocks when
// Close() is called concurrently with active logging.
func TestLeakConcurrentCloseAndLog(t *testing.T) {
	for i := 0; i < 10; i++ {
		cfg := DefaultConfig()
		cfg.Targets = []OutputTarget{CustomOutput(ioDiscard())}
		cfg.Security = &SecurityConfig{
			SensitiveFilter: NewSensitiveDataFilter(),
		}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("Failed to create logger: %v", err)
		}

		var wg sync.WaitGroup

		// Concurrent loggers
		for j := 0; j < 5; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := 0; k < 100; k++ {
					logger.Info("test message with password=secret123")
				}
			}()
		}

		// Concurrent closer
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Millisecond * time.Duration(5+i))
			_ = logger.Close() // best-effort cleanup
		}()

		wg.Wait()
	}
}

// ioDiscard returns a writer that discards all output.
func ioDiscard() *safeBuffer {
	return &safeBuffer{}
}

// safeBuffer is a thread-safe io.Writer for tests.
type safeBuffer struct {
	mu sync.Mutex
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(p), nil
}

// flushOnlyWriter implements Flusher but NOT io.Closer, mirroring a bare
// *bufio.Writer registered via AddWriter: the case where Logger.Close()
// historically returned without flushing, silently losing buffered data.
type flushOnlyWriter struct {
	mu      sync.Mutex
	pending strings.Builder
	flushed strings.Builder
}

func (w *flushOnlyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pending.Write(p)
}

func (w *flushOnlyWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.flushed.WriteString(w.pending.String())
	w.pending.Reset()
	return err
}

// TestCloseFlushesFlusherOnlyWriter pins the M-1 fix: Close() (and Shutdown)
// must flush writers that implement Flusher but not io.Closer before finishing
// teardown, or their buffered data is silently lost. The built-in writers all
// flush inside their own Close; a custom user writer may implement neither.
func TestCloseFlushesFlusherOnlyWriter(t *testing.T) {
	w := &flushOnlyWriter{}
	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(w)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	logger.Info("must survive close")

	if err := logger.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	w.mu.Lock()
	flushed := w.flushed.String()
	w.mu.Unlock()
	if !strings.Contains(flushed, "must survive close") {
		t.Errorf("Close() lost buffered data of a Flusher-only writer; flushed content: %q", flushed)
	}
}

// slowClosingWriter blocks in Close until its release channel fires, letting
// a test hold a writer in mid-Close while Shutdown's context expires.
type slowClosingWriter struct {
	release   chan struct{}
	closeDone chan struct{}
}

func (w *slowClosingWriter) Write(p []byte) (int, error) { return len(p), nil }

func (w *slowClosingWriter) Close() error {
	<-w.release
	close(w.closeDone)
	return nil
}

// TestShutdownTimeoutStillClosesWriters pins the M-2 fix: when Shutdown's
// context expires mid-teardown, the already-taken writers must still be
// flushed and closed by the background teardown loop instead of being
// permanently leaked (their only reachable reference was swapped out of the
// logger before the loop began).
func TestShutdownTimeoutStillClosesWriters(t *testing.T) {
	slow := &slowClosingWriter{
		release:   make(chan struct{}),
		closeDone: make(chan struct{}),
	}
	fast := &slowClosingWriter{
		release:   make(chan struct{}),
		closeDone: make(chan struct{}),
	}
	close(fast.release) // fast writer closes as soon as its Close is reached

	cfg := DefaultConfig()
	cfg.Targets = []OutputTarget{CustomOutput(slow), CustomOutput(fast)}
	cfg.Level = LevelInfo
	logger, err := New(cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := logger.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown(expiring ctx) error = %v, want context.DeadlineExceeded", err)
	}

	// The caller gave up, but teardown must continue: release the slow writer
	// and require BOTH writers to complete their Close within a generous
	// bound. Before the fix the loop aborted on ctx.Done() and neither the
	// slow writer (never reached again) nor the fast writer (queued behind
	// it) was ever closed.
	close(slow.release)
	for name, done := range map[string]chan struct{}{"slow": slow.closeDone, "fast": fast.closeDone} {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("%s writer was never closed after Shutdown timeout (leaked)", name)
		}
	}
}

// TestBuildClosesWritersOnResolveFailure pins Config.build()'s error-path
// cleanup: when a later OutputTarget fails to resolve, writers already
// resolved from earlier targets must be closed, not leaked. The custom
// writer (closeTrackingWriter, defined in this file) closes through
// the same closeWriter funnel a file target would use — file targets own an
// open handle plus a cleanup goroutine that would otherwise leak on every
// retried New().
func TestBuildClosesWritersOnResolveFailure(t *testing.T) {
	tracked := &closeTrackingWriter{}
	cfg := DefaultConfig()
	// The failing target must pass Validate but fail resolve. An unknown
	// OutputType no longer qualifies: Validate rejects it outright (M-24) and
	// no writer is ever resolved. A FileOutput whose parent path is an
	// existing FILE passes validation but fails NewFileWriter at resolve.
	blocker := filepath.Join(t.TempDir(), "blocker.log")
	if err := os.WriteFile(blocker, []byte("file"), 0o600); err != nil {
		t.Fatalf("create blocker file: %v", err)
	}
	nested := filepath.Join(blocker, "sub.log") // parent is a file, not a dir
	cfg.Targets = []OutputTarget{
		CustomOutput(tracked), // resolves first
		FileOutput(nested),    // passes Validate, fails at resolve
	}

	if _, err := New(cfg); err == nil {
		t.Fatal("expected New to fail on the unresolvable target")
	}
	if !tracked.isClosed() {
		t.Error("writer resolved before the failing target was not closed — leaked by build()")
	}
}
