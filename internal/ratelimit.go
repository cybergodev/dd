package internal

import (
	"sync"
	"sync/atomic"
	"time"
)

// RateLimitStrategy defines the strategy for rate limiting log messages.
type RateLimitStrategy int

const (
	// RateLimitStrategyDrop drops messages when rate limit is exceeded.
	RateLimitStrategyDrop RateLimitStrategy = iota
	// RateLimitStrategySample samples messages when rate limit is exceeded (1 in N).
	RateLimitStrategySample
	// RateLimitStrategyThrottle throttles messages to the configured rate.
	// NOTE: in this non-blocking implementation it behaves like RateLimitStrategyDrop —
	// over-limit messages are dropped, not delayed.
	// Retained for API completeness; do not rely on it for backpressure today.
	RateLimitStrategyThrottle
)

// RateLimitConfig configures the rate limiter for preventing log flooding,
// which protects against DoS via excessive logging and keeps the system stable.
type RateLimitConfig struct {
	// MaxMessagesPerSecond is the maximum number of messages allowed per second.
	// Set to 0 to disable message rate limiting.
	// Default: 10000 messages/second
	MaxMessagesPerSecond int

	// MaxBytesPerSecond is the maximum bytes allowed per second.
	// Set to 0 to disable byte rate limiting.
	// Default: 10MB/second
	MaxBytesPerSecond int64

	// BurstSize allows temporary bursts above the rate limit,
	// handling sudden spikes in log volume.
	// Default: 1000 messages
	BurstSize int

	// Strategy determines how to handle rate-limited messages.
	// Default: RateLimitStrategyDrop
	Strategy RateLimitStrategy

	// SamplingRate is used when Strategy is RateLimitStrategySample.
	// It determines 1 in N messages to keep when rate limited.
	// Default: 100 (keep 1 in 100 messages)
	SamplingRate int
}

// DefaultRateLimitConfig returns a RateLimitConfig with sensible defaults.
// Defaults: 10000 messages/sec, 10MB/sec, burst of 1000, drop strategy.
func DefaultRateLimitConfig() *RateLimitConfig {
	return &RateLimitConfig{
		MaxMessagesPerSecond: 10000,
		MaxBytesPerSecond:    10 * 1024 * 1024, // 10MB
		BurstSize:            1000,
		Strategy:             RateLimitStrategyDrop,
		SamplingRate:         100,
	}
}

// RateLimiter implements per-second rate limiting for log messages:
// fixed per-second budgets (messages, bytes) refilled once per wall-clock second,
// plus a burst allowance on top of the message budget.
// Atomic everywhere except second-boundary transitions, guarded by a mutex to avoid TOCTOU races.
type RateLimiter struct {
	config *RateLimitConfig

	// Mutex for second boundary transitions
	secondMu sync.Mutex

	// Token bucket state (atomic)
	tokens           atomic.Int64 // Current number of tokens
	byteTokens       atomic.Int64 // Current byte tokens
	messageCount     atomic.Int64 // Messages in current second
	byteCount        atomic.Int64 // Bytes in current second
	currentSecond    atomic.Int64 // Current second (Unix timestamp)
	rateLimitedCount atomic.Int64 // Total rate-limited messages

	// Sampling state
	sampleCounter atomic.Int64
}

// NewRateLimiter creates a new RateLimiter with the given configuration.
// If config is nil, defaults are used.
// The config is cloned before being stored: the limiter reads it on the hot
// path, so a caller mutating their RateLimitConfig after construction must not
// race those reads (Logger.SetSecurityConfig already clones; this makes the
// guarantee local to the limiter).
func NewRateLimiter(config *RateLimitConfig) *RateLimiter {
	if config == nil {
		config = DefaultRateLimitConfig()
	} else {
		config = config.Clone()
	}

	rl := &RateLimiter{
		config: config,
	}

	// Initialize token buckets
	rl.tokens.Store(int64(config.BurstSize))
	rl.byteTokens.Store(config.MaxBytesPerSecond)
	rl.currentSecond.Store(time.Now().Unix())

	return rl
}

// maybeResetSecond advances the per-second accounting window when the wall-clock second changes.
// It uses a mutex with double-checked locking,
// so second-boundary resets are safe under concurrency (preventing TOCTOU races on the per-second counters and token buckets).
// Within a second it is a lock-free atomic load, keeping the hot path cheap.
func (rl *RateLimiter) maybeResetSecond(now time.Time) {
	nowSec := now.Unix()
	if nowSec == rl.currentSecond.Load() {
		return
	}
	rl.secondMu.Lock()
	defer rl.secondMu.Unlock()
	// Double-check after acquiring the lock:
	// another goroutine may have already advanced the window while we were waiting.
	if nowSec == rl.currentSecond.Load() {
		return
	}
	// SECURITY: only advance the window FORWARD. A backwards wall-clock step (NTP correction,
	// VM snapshot resume, manual change) must not reset the window:
	// doing so would refill the budgets on every observed second transition,
	// refreshing the flood-protection budget many times per actual second.
	// Treat a backwards step as "still the same window".
	if nowSec < rl.currentSecond.Load() {
		return
	}
	rl.currentSecond.Store(nowSec)
	rl.messageCount.Store(0)
	rl.byteCount.Store(0)
	if rl.config.MaxMessagesPerSecond > 0 {
		rl.tokens.Store(int64(rl.config.BurstSize))
	}
	if rl.config.MaxBytesPerSecond > 0 {
		rl.byteTokens.Store(rl.config.MaxBytesPerSecond)
	}
}

// AllowMessage applies only the per-message rate limit (message count plus the burst token bucket).
// It is the cheap pre-format gate on the logger hot path (the formatted size is not yet known).
//
// Returns true if the message is allowed to proceed,
// false if it should be dropped or sampled per the configured Strategy.
func (rl *RateLimiter) AllowMessage() bool {
	if rl == nil || rl.config == nil || rl.config.MaxMessagesPerSecond <= 0 {
		return true
	}
	rl.maybeResetSecond(time.Now())
	if rl.messageCount.Add(1) <= int64(rl.config.MaxMessagesPerSecond) {
		return true
	}
	// Over the per-second budget: try to spend a burst token.
	if rl.tokens.Add(-1) < 0 {
		rl.restoreBurstToken()
		return !rl.handleRateLimited()
	}
	return true
}

// restoreBurstToken returns one spent burst token, clamped at BurstSize.
// The clamp closes the spend/reset race: a second-boundary reset (Store(BurstSize))
// interleaving between the spend and this restore (spend to −1 → Store →
// Add(1)) would otherwise leave BurstSize+1 tokens.
func (rl *RateLimiter) restoreBurstToken() {
	current := rl.tokens.Add(1)
	for current > int64(rl.config.BurstSize) {
		if rl.tokens.CompareAndSwap(current, current-1) {
			current-- // clamped by one; recheck against the cap
			continue
		}
		current = rl.tokens.Load()
	}
}

// AllowBytes applies only the byte rate limit (byte count plus the byte token bucket)
// for a message of the given size.
// It is the post-format gate, where the formatted message length is known.
//
// Returns true if the message is allowed to proceed,
// false if it should be dropped or sampled per the configured Strategy.
func (rl *RateLimiter) AllowBytes(msgSize int) bool {
	if rl == nil || rl.config == nil || rl.config.MaxBytesPerSecond <= 0 || msgSize <= 0 {
		return true
	}
	rl.maybeResetSecond(time.Now())
	if rl.byteCount.Add(int64(msgSize)) <= rl.config.MaxBytesPerSecond {
		return true
	}
	// Over the per-second byte budget: try to spend byte tokens.
	if rl.byteTokens.Add(-int64(msgSize)) < 0 {
		rl.restoreByteTokens(int64(msgSize))
		subFloored(&rl.byteCount, int64(msgSize)) // don't count rejected bytes
		// The message already passed AllowMessage, which incremented messageCount;
		// since it is now rejected by the byte gate,
		// roll back that count so the per-message budget isn't consumed by dropped messages.
		// AllowMessage is a no-op (no increment) when MaxMessagesPerSecond <= 0,
		// so only roll back when it is active.
		if rl.config.MaxMessagesPerSecond > 0 {
			decrementFloored(&rl.messageCount)
		}
		return !rl.handleRateLimited()
	}
	return true
}

// restoreByteTokens returns spent byte tokens, clamped at MaxBytesPerSecond.
// The same spend/reset race restoreBurstToken closes applies to the byte bucket:
// a second-boundary reset (Store(MaxBytesPerSecond)) interleaving between the
// spend and this restore would otherwise leave MaxBytesPerSecond+msgSize tokens.
// The clamp steps straight to the cap — a single CAS instead of msgSize
// single-token decrements.
func (rl *RateLimiter) restoreByteTokens(n int64) {
	current := rl.byteTokens.Add(n)
	for current > rl.config.MaxBytesPerSecond {
		if rl.byteTokens.CompareAndSwap(current, rl.config.MaxBytesPerSecond) {
			return
		}
		current = rl.byteTokens.Load()
	}
}

// decrementFloored decrements v by one, never below zero.
// The messageCount rollback cannot assume the increment came from this limiter instance and window:
// the logger loads its rate limiter twice (AllowMessage in shouldLog,
// AllowBytes in logCoreWithDepth); SetSecurityConfig can swap the instance between the calls;
// maybeResetSecond can zero the counter in between.
// A plain Add(-1) would then drive messageCount negative,
// letting the window admit more than MaxMessagesPerSecond messages until the next reset.
// Flooring keeps "messageCount >= 0"; a missing increment skips the rollback (fail-closed).
// Off the happy path: runs only when the byte gate rejects a message.
func decrementFloored(v *atomic.Int64) {
	for {
		current := v.Load()
		if current <= 0 {
			return
		}
		if v.CompareAndSwap(current, current-1) {
			return
		}
	}
}

// subFloored subtracts n from v, clamped at zero —
// the by-n analogue of decrementFloored for the byteCount rollback.
// The same interleaving applies:
// maybeResetSecond or a concurrent Reset can zero byteCount between the Add(+n) and the rollback,
// and a plain Add(-n) would then leave a negative count,
// letting the window admit up to MaxBytesPerSecond + n bytes.
// Clamping keeps "byteCount >= 0"; a missing increment is skipped (fail-closed).
func subFloored(v *atomic.Int64, n int64) {
	for {
		current := v.Load()
		if current <= 0 {
			return
		}
		next := current - n
		if next < 0 {
			next = 0
		}
		if v.CompareAndSwap(current, next) {
			return
		}
	}
}

// ShouldRateLimit checks whether a message of the given size should be rate limited,
// applying both the message-count and byte limits in a single call.
// Returns true if the message should be dropped/throttled, false if it should be processed.
//
// Convenience for callers that already know the message size.
// The logger hot path instead calls AllowMessage (pre-format, cheap),
// then AllowBytes (post-format, once the size is known), so byte limiting takes effect;
// ShouldRateLimit(0) leaves the byte limit inert.
func (rl *RateLimiter) ShouldRateLimit(msgSize int) bool {
	if rl == nil || rl.config == nil {
		return false
	}
	if rl.config.MaxMessagesPerSecond <= 0 && rl.config.MaxBytesPerSecond <= 0 {
		return false
	}
	// Message gate first;
	// a dropped message short-circuits before the byte gate (matching the original ordering).
	return !rl.AllowMessage() || !rl.AllowBytes(msgSize)
}

// handleRateLimited handles the rate limit strategy.
func (rl *RateLimiter) handleRateLimited() bool {
	rl.rateLimitedCount.Add(1)

	switch rl.config.Strategy {
	case RateLimitStrategySample:
		// Keep 1 in N messages
		samplingRate := rl.config.SamplingRate
		if samplingRate <= 0 {
			return true // Invalid sampling rate, drop to be safe
		}
		counter := rl.sampleCounter.Add(1)
		return counter%int64(samplingRate) != 0

	case RateLimitStrategyThrottle:
		// For throttle, we'd need blocking behavior which isn't suitable for the hot path.
		// Fall through to drop behavior.
		fallthrough

	default:
		// RateLimitStrategyDrop and any unknown strategy: drop the message
		return true
	}
}

// RateLimitStats holds a snapshot of the rate limiter's current state for monitoring.
type RateLimitStats struct {
	Tokens            int64 // Current message tokens
	ByteTokens        int64 // Current byte tokens
	MessageCount      int64 // Messages in current second
	ByteCount         int64 // Bytes in current second
	RateLimitedCount  int64 // Total rate-limited messages
	CurrentSecond     int64 // Current second (Unix timestamp)
	MaxMessagesPerSec int   // Configured max messages/sec
	MaxBytesPerSec    int64 // Configured max bytes/sec
}

// Stats returns current rate limiter statistics for monitoring.
func (rl *RateLimiter) Stats() RateLimitStats {
	// Same nil-config guard as AllowMessage/AllowBytes: only reachable for a
	// zero-value RateLimiter today (NewRateLimiter always sets config), kept
	// consistent so a future construction path cannot nil-panic here.
	if rl == nil || rl.config == nil {
		return RateLimitStats{}
	}

	return RateLimitStats{
		Tokens:            rl.tokens.Load(),
		ByteTokens:        rl.byteTokens.Load(),
		MessageCount:      rl.messageCount.Load(),
		ByteCount:         rl.byteCount.Load(),
		RateLimitedCount:  rl.rateLimitedCount.Load(),
		CurrentSecond:     rl.currentSecond.Load(),
		MaxMessagesPerSec: rl.config.MaxMessagesPerSecond,
		MaxBytesPerSec:    rl.config.MaxBytesPerSecond,
	}
}

// Reset resets the rate limiter state.
// Same nil-config guard as Stats: consistent with the gate methods so a future
// construction path cannot nil-panic here.
func (rl *RateLimiter) Reset() {
	if rl == nil || rl.config == nil {
		return
	}

	rl.tokens.Store(int64(rl.config.BurstSize))
	rl.byteTokens.Store(rl.config.MaxBytesPerSecond)
	rl.messageCount.Store(0)
	rl.byteCount.Store(0)
	rl.rateLimitedCount.Store(0)
	rl.sampleCounter.Store(0)
	rl.currentSecond.Store(time.Now().Unix())
}

// Clone creates a copy of the RateLimitConfig.
func (c *RateLimitConfig) Clone() *RateLimitConfig {
	if c == nil {
		return nil
	}

	return &RateLimitConfig{
		MaxMessagesPerSecond: c.MaxMessagesPerSecond,
		MaxBytesPerSecond:    c.MaxBytesPerSecond,
		BurstSize:            c.BurstSize,
		Strategy:             c.Strategy,
		SamplingRate:         c.SamplingRate,
	}
}
