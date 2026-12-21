package internal

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestRateLimiterAllowance merges the allowance scenarios: message-cap drop,
// byte-budget pass/drop, the oversized-message probe, sampling, burst-only and
// a never-binding rate. Every row asserts a closed [minAllowed, maxAllowed]
// window that a never-limiting limiter violates wherever the budget should
// bind — the old one-sided `allowed < N` checks could not fail "broken open".
// Window values are exact where the loop is deterministic; the sampling row
// tolerates counting jitter but still fails a 2x-off sampler.
func TestRateLimiterAllowance(t *testing.T) {
	tests := []struct {
		name         string
		msgLimit     int
		byteLimit    int
		burst        int
		strategy     RateLimitStrategy
		samplingRate int
		probeSize    int // leading oversized probe; 0 = none
		size         int // per-message size for the counted loop
		calls        int
		minAllowed   int
		maxAllowed   int
	}{
		// 10/sec + 5 burst of a 20-message burst: exactly 15 admitted.
		{"message drop at cap", 10, 0, 5, RateLimitStrategyDrop, 0, 0, 100, 20, 15, 15},
		// 20 x 5 bytes = 100-byte budget exactly: all pass (old check was a
		// one-sided `>= 15` that even a fully broken limiter satisfied).
		{"bytes within budget all pass", 0, 100, 10, RateLimitStrategyDrop, 0, 0, 5, 20, 20, 20},
		// 20 x 15 bytes over a 100-byte budget: 6 via the counter + 6 via
		// byte tokens, the rest dropped. A never-limiting limiter admits 20.
		{"bytes over budget drop surplus", 0, 100, 0, RateLimitStrategyDrop, 0, 0, 15, 20, 12, 12},
		// A 10000-byte message cannot fit budget or tokens; the rejection must
		// not consume the byte budget for the 5-byte messages that follow.
		{"oversized probe rejected small still pass", 0, 100, 10, RateLimitStrategyDrop, 0, 10000, 5, 20, 20, 20},
		// 5/sec + 2 burst guaranteed, then 1-in-2 sampling of 93 over-limit
		// messages ≈ 53 admitted. 1-in-4 (≈30) or keep-all (100) both fail.
		{"sampling keeps about half", 5, 0, 2, RateLimitStrategySample, 2, 0, 100, 100, 45, 60},
		// 1/sec + 50 burst: exactly 51 of 100 admitted.
		{"burst only without sustained rate", 1, 0, 50, RateLimitStrategyDrop, 0, 0, 100, 100, 51, 51},
		// A rate far above the call count must admit everything.
		{"very high rate allows all", 1000000, 0, 100000, RateLimitStrategyDrop, 0, 0, 100, 10000, 10000, 10000},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rl := NewRateLimiter(&RateLimitConfig{
				MaxMessagesPerSecond: tt.msgLimit,
				MaxBytesPerSecond:    int64(tt.byteLimit),
				BurstSize:            tt.burst,
				Strategy:             tt.strategy,
				SamplingRate:         tt.samplingRate,
			})

			if tt.probeSize != 0 && !rl.ShouldRateLimit(tt.probeSize) {
				t.Errorf("oversized probe of %d bytes should be rate limited", tt.probeSize)
			}

			allowed := 0
			for i := 0; i < tt.calls; i++ {
				if !rl.ShouldRateLimit(tt.size) {
					allowed++
				}
			}

			if allowed < tt.minAllowed || allowed > tt.maxAllowed {
				t.Errorf("allowed = %d, want [%d, %d]", allowed, tt.minAllowed, tt.maxAllowed)
			}
		})
	}
}

// TestRateLimiter_LimitsDisabled consolidates the "limits off ⇒ everything
// passes" family: zero and negative message/byte limits both disable
// limiting regardless of burst settings.
func TestRateLimiter_LimitsDisabled(t *testing.T) {
	tests := []struct {
		name   string
		config *RateLimitConfig
		calls  int
	}{
		{"zero limits with burst", &RateLimitConfig{
			MaxMessagesPerSecond: 0, MaxBytesPerSecond: 0, BurstSize: 5,
			Strategy: RateLimitStrategyDrop,
		}, 100},
		{"all zero", &RateLimitConfig{
			MaxMessagesPerSecond: 0, MaxBytesPerSecond: 0, BurstSize: 0,
			Strategy: RateLimitStrategyDrop,
		}, 1000},
		{"negative values", &RateLimitConfig{
			MaxMessagesPerSecond: -1, MaxBytesPerSecond: -1, BurstSize: -1,
			Strategy: RateLimitStrategyDrop,
		}, 100},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rl := NewRateLimiter(tt.config)
			for i := 0; i < tt.calls; i++ {
				if rl.ShouldRateLimit(100) {
					t.Fatalf("message %d limited despite disabled limits", i)
				}
			}
		})
	}
}

// TestAllowBytesBoundaries covers the post-format byte gate directly: nil
// limiter, disabled limits, and zero/negative message sizes are no-ops.
func TestAllowBytesBoundaries(t *testing.T) {
	var nilLimiter *RateLimiter
	if !nilLimiter.AllowBytes(100) {
		t.Error("nil limiter should allow")
	}
	if !nilLimiter.AllowBytes(0) {
		t.Error("nil limiter should allow empty messages")
	}

	rl := NewRateLimiter(&RateLimitConfig{Strategy: RateLimitStrategyDrop})
	if !rl.AllowBytes(0) {
		t.Error("msgSize=0 should be allowed (nothing to account)")
	}
	if !rl.AllowBytes(-5) {
		t.Error("negative msgSize should be allowed")
	}
}

func TestRateLimiter_Concurrency(t *testing.T) {
	config := &RateLimitConfig{
		MaxMessagesPerSecond: 100, // 100 messages/sec
		MaxBytesPerSecond:    0,
		BurstSize:            10, // +10 burst
		Strategy:             RateLimitStrategyDrop,
	}

	rl := NewRateLimiter(config)

	var wg sync.WaitGroup
	var allowed atomic.Int64

	// Run 10 goroutines, each trying to send 100 messages (1000 total)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if !rl.ShouldRateLimit(100) {
					allowed.Add(1)
				}
			}
		}()
	}

	wg.Wait()

	// Should allow MaxMessagesPerSecond (100) + BurstSize (10) = 110
	// From 1000 total messages, expect at least 800 rate-limited
	stats := rl.Stats()
	if stats.RateLimitedCount < 800 {
		t.Errorf("Expected many rate-limited messages, got %d (allowed=%d)", stats.RateLimitedCount, allowed.Load())
	}
}

func TestRateLimiter_Reset(t *testing.T) {
	config := &RateLimitConfig{
		MaxMessagesPerSecond: 10,
		MaxBytesPerSecond:    0,
		BurstSize:            5,
		Strategy:             RateLimitStrategyDrop,
	}

	rl := NewRateLimiter(config)

	// Exhaust the rate limit
	for i := 0; i < 20; i++ {
		rl.ShouldRateLimit(100)
	}

	stats := rl.Stats()
	if stats.RateLimitedCount == 0 {
		t.Error("Expected some rate-limited messages")
	}

	// Reset
	rl.Reset()

	stats = rl.Stats()
	if stats.RateLimitedCount != 0 {
		t.Errorf("Expected rate-limited count to be 0 after reset, got %d", stats.RateLimitedCount)
	}
	if stats.Tokens != int64(config.BurstSize) {
		t.Errorf("Expected tokens to be %d after reset, got %d", config.BurstSize, stats.Tokens)
	}
}

func TestRateLimiter_Stats(t *testing.T) {
	config := &RateLimitConfig{
		MaxMessagesPerSecond: 100,
		MaxBytesPerSecond:    1000,
		BurstSize:            10,
		Strategy:             RateLimitStrategyDrop,
	}

	rl := NewRateLimiter(config)

	stats := rl.Stats()
	if stats.MaxMessagesPerSec != 100 {
		t.Errorf("Expected MaxMessagesPerSec=100, got %d", stats.MaxMessagesPerSec)
	}
	if stats.MaxBytesPerSec != 1000 {
		t.Errorf("Expected MaxBytesPerSec=1000, got %d", stats.MaxBytesPerSec)
	}
	if stats.Tokens != 10 {
		t.Errorf("Expected initial tokens=10, got %d", stats.Tokens)
	}
}

func TestRateLimiter_NilSafety(t *testing.T) {
	var rl *RateLimiter

	// Should not panic
	if rl.ShouldRateLimit(100) {
		t.Error("Nil rate limiter should not rate limit")
	}

	stats := rl.Stats()
	if stats.MaxMessagesPerSec != 0 || stats.MaxBytesPerSec != 0 {
		t.Error("Nil rate limiter should return zero stats")
	}

	rl.Reset() // Should not panic
}

func TestDefaultRateLimitConfig(t *testing.T) {
	config := DefaultRateLimitConfig()

	if config.MaxMessagesPerSecond != 10000 {
		t.Errorf("Expected default MaxMessagesPerSecond=10000, got %d", config.MaxMessagesPerSecond)
	}
	if config.MaxBytesPerSecond != 10*1024*1024 {
		t.Errorf("Expected default MaxBytesPerSecond=10MB, got %d", config.MaxBytesPerSecond)
	}
	if config.BurstSize != 1000 {
		t.Errorf("Expected default BurstSize=1000, got %d", config.BurstSize)
	}
	if config.Strategy != RateLimitStrategyDrop {
		t.Errorf("Expected default Strategy=Drop, got %d", config.Strategy)
	}
}

func TestRateLimitConfig_Clone(t *testing.T) {
	original := &RateLimitConfig{
		MaxMessagesPerSecond: 500,
		MaxBytesPerSecond:    1024,
		BurstSize:            50,
		Strategy:             RateLimitStrategySample,
		SamplingRate:         10,
	}

	cloned := original.Clone()

	if cloned == original {
		t.Error("Clone should return a new instance")
	}

	if cloned.MaxMessagesPerSecond != original.MaxMessagesPerSecond {
		t.Error("MaxMessagesPerSecond should be copied")
	}
	if cloned.MaxBytesPerSecond != original.MaxBytesPerSecond {
		t.Error("MaxBytesPerSecond should be copied")
	}
	if cloned.Strategy != original.Strategy {
		t.Error("Strategy should be copied")
	}

	// Modify original, ensure clone is unaffected
	original.MaxMessagesPerSecond = 999
	if cloned.MaxMessagesPerSecond == 999 {
		t.Error("Clone should not be affected by original modifications")
	}
}

func TestRateLimitConfig_CloneNil(t *testing.T) {
	var config *RateLimitConfig
	cloned := config.Clone()
	if cloned != nil {
		t.Error("Cloning nil should return nil")
	}
}

func TestNewRateLimiter_NilConfig(t *testing.T) {
	rl := NewRateLimiter(nil)

	if rl == nil {
		t.Fatal("NewRateLimiter should not return nil")
	}
	// The exact default values are pinned by TestDefaultRateLimitConfig;
	// here it is enough that a real config was installed.
	if rl.config == nil {
		t.Error("Nil config should be replaced with defaults, not stay nil")
	}
}

func TestRateLimiter_NewSecondReset(t *testing.T) {
	config := &RateLimitConfig{
		MaxMessagesPerSecond: 5,
		MaxBytesPerSecond:    0,
		BurstSize:            2,
		Strategy:             RateLimitStrategyDrop,
	}

	rl := NewRateLimiter(config)

	// Exhaust rate limit
	for i := 0; i < 20; i++ {
		rl.ShouldRateLimit(100)
	}

	// Simulate moving to next second
	rl.currentSecond.Store(time.Now().Unix() - 1)

	// Should reset and allow messages again
	if rl.ShouldRateLimit(100) {
		t.Error("Message should be allowed after second reset")
	}
}

// ============================================================================
// RATE LIMITER BOUNDARY TESTS
// ============================================================================

// TestRateLimiter_AllowBytesRollbackNeverNegative pins the byte-gate rollback
// floor. AllowBytes' messageCount rollback assumed a prior AllowMessage had
// incremented the same limiter in the same window, but the logger loads its
// rate limiter twice on the log path and SetSecurityConfig can swap the
// instance between the two gates (or maybeResetSecond can zero the counter in
// between). Standalone AllowBytes rejections model that shape: without the
// floor, each rejection drives messageCount further negative and the window
// admits more than MaxMessagesPerSecond messages until the next reset.
func TestRateLimiter_AllowBytesRollbackNeverNegative(t *testing.T) {
	config := &RateLimitConfig{
		MaxMessagesPerSecond: 5,
		MaxBytesPerSecond:    100, // tiny byte budget: every call below is rejected
		BurstSize:            0,
		Strategy:             RateLimitStrategyDrop,
	}
	rl := NewRateLimiter(config)

	// Byte-gate rejections without any matching AllowMessage increment.
	for i := 0; i < 100; i++ {
		if rl.AllowBytes(1000) {
			t.Fatal("oversized message should be rejected by the byte gate")
		}
	}

	if stats := rl.Stats(); stats.MessageCount < 0 {
		t.Fatalf("messageCount went negative (%d); the rollback must floor at zero", stats.MessageCount)
	}

	// The floored counter must still roll back a real AllowMessage increment
	// (same instance, same window): 5 fully-allowed messages, then a 6th that
	// passes the message gate but is rejected by the byte gate, leaves exactly
	// 5 counted — not 6 (no rollback) and not 4 (over-rollback).
	rl2 := NewRateLimiter(&RateLimitConfig{
		MaxMessagesPerSecond: 10,
		MaxBytesPerSecond:    100,
		BurstSize:            0,
		Strategy:             RateLimitStrategyDrop,
	})
	for i := 0; i < 5; i++ {
		if !rl2.AllowMessage() {
			t.Fatal("messages within budget must be allowed")
		}
		if !rl2.AllowBytes(10) {
			t.Fatal("small messages within the byte budget must be allowed")
		}
	}
	// The 6th message passes the message gate, then is rejected by the byte gate.
	if !rl2.AllowMessage() {
		t.Fatal("message within budget must be allowed")
	}
	if rl2.AllowBytes(1000) {
		t.Fatal("oversized message should be rejected by the byte gate")
	}
	if got := rl2.Stats().MessageCount; got != 5 {
		t.Fatalf("messageCount = %d after rollback, want 5", got)
	}
}

// TestRateLimiter_BurstRestoreClamp pins the spend/reset race fix (F-E,
// white-box): the compensating restore must clamp at BurstSize, because a
// second-boundary reset (tokens.Store(BurstSize)) can interleave between the
// spend and the restore (spend to −1 → Store → Add(1) = BurstSize+1).
func TestRateLimiter_BurstRestoreClamp(t *testing.T) {
	rl := NewRateLimiter(&RateLimitConfig{
		MaxMessagesPerSecond: 1,
		MaxBytesPerSecond:    0,
		BurstSize:            5,
		Strategy:             RateLimitStrategyDrop,
	})

	tests := []struct {
		name   string
		stored int64 // token value as left by an interleaving reset
		want   int64
	}{
		{"normal restore under the cap", 0, 1},
		{"restore at the cap stays capped", 5, 5},
		{"overshoot from an interleaved reset is clamped", 8, 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rl.tokens.Store(tt.stored)
			rl.restoreBurstToken()
			if got := rl.tokens.Load(); got != tt.want {
				t.Errorf("tokens after restore = %d, want %d", got, tt.want)
			}
		})
	}
}

// TestRateLimiter_BurstNeverExceedsCapUnderResets stresses the same
// interleaving under concurrency: workers hammer AllowMessage (whose
// restores are the clamp subjects) while the window is forced to reset,
// sampling tokens with a tolerance for restores still in flight and an exact
// cap once quiescent.
func TestRateLimiter_BurstNeverExceedsCapUnderResets(t *testing.T) {
	const burst = 8
	const workers = 4
	rl := NewRateLimiter(&RateLimitConfig{
		MaxMessagesPerSecond: 1, // every call past the first spends a burst token
		MaxBytesPerSecond:    0,
		BurstSize:            burst,
		Strategy:             RateLimitStrategyDrop,
	})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					rl.AllowMessage()
				}
			}
		}()
	}

	// A sampled token count may transiently exceed the cap only while a
	// restore's clamp CAS is still in flight: at most one Add(1) per worker.
	const tolerance = int64(burst + workers)
	for range 200 {
		rl.currentSecond.Store(rl.currentSecond.Load() - 1) // force a window reset
		if got := rl.tokens.Load(); got > tolerance {
			wg.Wait() // avoid leaking workers past a Fatal
			close(stop)
			t.Fatalf("tokens reached %d, want <= %d (BurstSize %d + in-flight restores)", got, tolerance, burst)
		}
	}

	close(stop)
	wg.Wait()
	if got := rl.tokens.Load(); got > burst {
		t.Errorf("tokens after quiescence = %d, want <= BurstSize %d", got, burst)
	}
}
