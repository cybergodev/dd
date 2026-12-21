package dd

import (
	"context"
	"encoding/base64"
	"fmt"
	"hash/maphash"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/cybergodev/dd/internal"
)

// cacheTTLSeconds defines how long cache entries are valid (5 minutes)
const cacheTTLSeconds = 300

// visitedMapPool pools visited maps for FilterValueRecursive,
// reducing hot-path allocations when filtering complex nested structures.
var visitedMapPool = sync.Pool{
	New: func() any {
		return make(map[uintptr]bool, 8) // typical visited capacity
	},
}

// filterCacheShards is the count of independent counter shards;
// the filter's per-operation metrics are split across them.
// A power of two, so shard selection is a bitmask.
const filterCacheShards = 16

// filterCacheSlots is the number of slots in the direct-mapped filter result cache:
// 1024 slots bound the cached-result count while keeping slot selection a bitmask,
// so repeated identical inputs (the common case in logging) skip the regex sweep entirely.
// See SensitiveDataFilter.slotsPtr.
const filterCacheSlots = 1024

// Cache TTL constants. cacheTTLDuration is the wall-clock validity of a cached filter result;
// cacheTTLMargin shaves 1ms off it at insert time,
// so an entry is only ever reported valid strictly within its TTL;
// validity is precomputed as an absolute expiry (see filterCacheEntry.expiresAt).
const (
	cacheTTLDuration = cacheTTLSeconds * time.Second
	cacheTTLMargin   = time.Millisecond
)

// coarseClockRefreshEvery is the interval, in Filter calls,
// at which the filter's coarse clock is re-synchronized with time.Now (see coarseNow).
const coarseClockRefreshEvery = 1024

// filterCacheShard holds the metrics counters bumped on every filter operation:
// hits/misses/filtered/latency. Shard membership is a fixed function of the input hash,
// so a given input always bumps the same shard.
//
// Cache ENTRIES live in the filter's direct-mapped slot table (see SensitiveDataFilter.slotsPtr),
// not here: reads are single atomic loads on read-only lines,
// so there is no lock and no shared-memory write on the hit path to shard.
// Only the counter RMWs remain,
// and keeping them sharded (vs. one global set) spreads that atomic traffic across 16 cache lines;
// the public totals in GetFilterStats are exact sums of the shards.
// The struct is padded to 64 bytes so counters of adjacent shards never share a cache line.
// (That prevents false sharing between independent shards.)
type filterCacheShard struct {
	hits      atomic.Int64 // cache hits accounted to this shard
	misses    atomic.Int64 // lookups that missed on this shard
	filtered  atomic.Int64 // filter operations accounted to this shard
	latencyNs atomic.Int64 // summed filter latency (ns) accounted to this shard
	_         [32]byte     // pad to one cache line
}

// filterSlotTable is the direct-mapped cache storage: one slot per input hash&1023.
// Allocated lazily on the first cacheable insert (see SensitiveDataFilter.slotsPtr)
// so filters that never cache — disabled filters or short-lived logger-per-operation patterns —
// never pay the 8KB.
type filterSlotTable [filterCacheSlots]atomic.Pointer[filterCacheEntry]

// filterSeenTable stages one hash per cache slot: 0 means "never staged".
// A staged hash records only that an input with this hash was filtered once; the full entry (input,
// result, TTL) is inserted on the SECOND sighting, when caching can actually pay off.
// Hash-only staging is safe:
// it never short-circuits filtering (the pipeline always runs on a miss),
// and entry hits still verify the full input string.
type filterSeenTable [filterCacheSlots]atomic.Uint64

// shardFor returns the cache shard for a cache key (the input hash).
// For non-cacheable inputs (over cacheInputMaxLen, no hash computed) callers pass 0,
// so all such metrics land on shard 0 — the choice only spreads counter load,
// and every operation increments exactly one shard exactly once.
func (f *SensitiveDataFilter) shardFor(hash uint64) *filterCacheShard {
	return &f.shards[hash&(filterCacheShards-1)]
}

// Pre-compiled additional patterns for security levels.
// Compiled at init time to eliminate runtime panics in public API functions.
// These are extra patterns added on top of the base sensitive data filter.
var (
	strictExtraCompiled     []*regexp.Regexp
	paranoidExtraCompiled   []*regexp.Regexp
	healthcareExtraCompiled []*regexp.Regexp
	financialExtraCompiled  []*regexp.Regexp
	governmentExtraCompiled []*regexp.Regexp
)

func init() {
	// Strict mode extra patterns — context-aware confidentiality and internal IDs.
	// Separator classes include quotes so JSON/YAML pairs ({"user_id": "x"})
	// redact like their unquoted forms.
	strictExtraCompiled = compileExtraPatterns([]string{
		`(?i)(?:confidential|classified|secret|private)[\s:="'=]+[^\s"']{1,256}\b`,
		`(?i)(?:internal[_-]?id|employee[_-]?id|user[_-]?id)[\s:="'=]+[A-Za-z0-9]{4,50}\b`,
	})

	// Paranoid mode extra patterns — broad coverage for IDs, financial amounts, UUIDs
	paranoidExtraCompiled = compileExtraPatterns([]string{
		`(?i)(?:confidential|classified|secret|private|restricted)[\s:="'=]+[^\s"']{1,256}\b`,
		`(?i)(?:internal[_-]?id|employee[_-]?id|user[_-]?id|session[_-]?id|transaction[_-]?id|reference[_-]?id|tracking[_-]?id)[\s:="'=]+[A-Za-z0-9]{4,50}\b`,
		`(?i)(?:amount|balance|deposit|withdrawal|transfer|payment)[\s:="'=]+[0-9.,]{1,20}\b`,
		`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`,
	})

	// Healthcare extra patterns — HIPAA/PHI identifiers
	healthcareExtraCompiled = compileExtraPatterns([]string{
		`(?i)(?:icd[-_]?10?|diagnosis|diag|dx|diagnostic[_-]?code|clinical[_-]?code)[\s:="'=]+[A-Z][0-9]{2}(?:\.[0-9A-Z]{1,4})?\b`,
		`(?i)(?:mrn|medical[_-]?record[_-]?number|patient[_-]?id|health[_-]?record)[\s:="'=]+[A-Za-z0-9]{6,20}\b`,
		`\b[0-9]{9}[A-Z]{1,2}\b`,
		`(?i)(?:patient[_-]?identifier|patient[_-]?code)[\s:="'=]+[A-Za-z0-9]{6,20}\b`,
	})

	// Financial extra patterns — PCI-DSS identifiers
	financialExtraCompiled = compileExtraPatterns([]string{
		`(?i)(?:swift|bic|bank[_-]?code|iban)[\s:="'=]+[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b`,
		`\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7,30}\b`,
		`(?i)(?:cvv|cvc|cv2|security[_-]?code|card[_-]?verification)[\s:="'=]+[0-9]{3,4}\b`,
		`(?i)(?:account[_-]?number|bank[_-]?account|acct[_-]?no)[\s:="'=]+[0-9]{8,17}\b`,
		`(?i)(?:routing[_-]?number|aba|aba[_-]?rn|routing)[\s:="'=]+[0-9]{9}\b`,
	})

	// Government extra patterns — identity and case identifiers
	governmentExtraCompiled = compileExtraPatterns([]string{
		`(?i)(?:passport[_-]?number|passport[_-]?no|passport[_-]?id)[\s:="'=]+[0-9]{8,9}\b`,
		`(?i)(?:driver[_-]?license|dl[_-]?number|license[_-]?number|drivers[_-]?license)[\s:="'=]+[A-Za-z0-9]{5,20}\b`,
		`\b[0-9]{2}-[0-9]{7}\b`,
		`\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][0-9]{6}[A-D]\b`,
		`\b[0-9]{3}[- ]?[0-9]{3}[- ]?[0-9]{3}\b`,
		`(?i)(?:case[_-]?number|file[_-]?number|docket)[\s:="'=]+[A-Za-z0-9]{5,20}\b`,
	})
}

// compileExtraPatterns compiles a list of regex patterns for use in security levels.
// Called only at init time — panics here indicate a developer error in hardcoded patterns,
// not a user-triggerable condition. This keeps panics out of public API functions.
func compileExtraPatterns(patterns []string) []*regexp.Regexp {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			panic(fmt.Sprintf("dd: internal error: invalid hardcoded pattern %q: %v", p, err))
		}
		compiled = append(compiled, re)
	}
	return compiled
}

// newSensitiveDataFilterWithExtras combines base patterns with additional pre-compiled patterns.
// This avoids the AddPatterns() error path in public API functions, eliminating potential panics.
func newSensitiveDataFilterWithExtras(extras []*regexp.Regexp) *SensitiveDataFilter {
	internal.InitPatterns()
	base := internal.CompiledFullPatterns
	combined := make([]*regexp.Regexp, 0, len(base)+len(extras))
	combined = append(combined, base...)
	combined = append(combined, extras...)
	// Gate slice mirrors the combined pattern slice: built-in gates first,
	// zero gates ("always run") for the caller-supplied extras.
	// The length MUST be len(base)+len(extras) —
	// Filter only applies gating when the two slices are index-aligned,
	// so a shorter slice silently disables gating for every pattern, not just the extras.
	combinedGates := make([]internal.PatternGate, len(base)+len(extras))
	copy(combinedGates, internal.FullPatternGates)
	return newSensitiveDataFilterWithPatterns(combined, combinedGates, defaultFilterTimeout)
}

// SensitiveDataFilter filters sensitive data from log messages using configurable regex patterns.
// It provides thread-safe filtering with caching, timeout protection, and concurrency limiting.
type SensitiveDataFilter struct {
	// patternsPtr stores an immutable slice of patterns using atomic pointer.
	// This eliminates slice copying during filter operations (hot path).
	// The slice is replaced atomically when patterns are added/removed.
	patternsPtr atomic.Pointer[[]*regexp.Regexp]
	// gatesPtr stores a slice of per-pattern gates (see internal.ScanMessageFeatures),
	// index-aligned with the slice in patternsPtr.
	// Custom patterns added via AddPattern carry a zero gate ("always run"),
	// so alignment is maintained by appending one gate per appended pattern.
	gatesPtr       atomic.Pointer[[]internal.PatternGate]
	mu             sync.RWMutex // protects pattern modifications
	maxInputLength int
	timeout        time.Duration
	enabled        atomic.Bool
	closed         atomic.Bool // prevents new goroutines when true
	// semaphore limits concurrent regex filtering goroutines to prevent resource exhaustion
	semaphore chan struct{}
	// activeGoroutines tracks the number of currently running filter goroutines
	activeGoroutines atomic.Int32
	// patternCount caches the number of patterns for O(1) access
	patternCount atomic.Int32

	// Performance monitoring counters for cold paths, kept global:
	// they are bumped only on redaction/timeout events, not per operation —
	// the per-operation counters live in the cache shards to avoid a shared cache-line bottleneck.
	// See filterCacheShard.
	totalRedactions atomic.Int64 // Total number of redactions performed
	totalTimeouts   atomic.Int64 // Total number of timeout events

	// Filter result cache for repeated messages: a direct-mapped table of filterCacheSlots slots,
	// indexed by hash&1023 and allocated on first insert (see filterSlotTable).
	// A lookup is one atomic pointer load plus one atomic slot load on a read-only line:
	// no lock, no RMW, scaling across cores.
	// A lock- or trie-based design spends ~17-18% of concurrent-logging CPU on readerCount writes and map walks instead;
	// an insert is one atomic store whose overwrite IS the eviction,
	// so there is no capacity bookkeeping at all.
	// Slot collisions between two hot inputs make both take the uncached slow path,
	// which bounds the damage to those two inputs instead of the whole cache.
	// Retained entries are bounded by the slot count.
	slotsPtr atomic.Pointer[filterSlotTable]

	// seenPtr stages first-sighting input hashes until a full cache entry is built (see stageOrCacheResult).
	// Unique messages — which never produce a cache hit — stop here,
	// paying no per-insert filterCacheEntry allocation on their misses.
	// Lazily allocated alongside the slot table; a filter that never caches never pays the 8KB.
	seenPtr atomic.Pointer[filterSeenTable]

	// Per-operation metrics counters, sharded by hash to spread atomic RMW traffic.
	// See filterCacheShard.
	shards [filterCacheShards]filterCacheShard

	// Coarse clock for TTL checks on the cache-hit path (see coarseNow):
	// a cached time.Now reading refreshed every coarseClockRefreshEvery calls,
	// so serving a cache hit costs no wall-clock read.
	// time.Now measured at ~37ns on Windows — the single largest component of the hit path.
	coarseNano  atomic.Int64
	coarseTicks atomic.Int64

	// hashSeed is used for maphash-based hashing of cache keys.
	// Initialized during filter creation for better collision resistance.
	hashSeed maphash.Seed

	// goroutineCond is used to signal when activeGoroutines reaches zero,
	// allowing WaitForGoroutines to wait efficiently without busy-waiting.
	goroutineCond sync.Cond
}

// filterCacheEntry stores a cached filter result.
// Stored by pointer so the slot table's atomic hit-path load returns the entry without copying.
type filterCacheEntry struct {
	input     string
	result    string
	expiresAt int64 // absolute unix nanoseconds: insert time + TTL - margin
}

// hashString computes a hash of the input string using maphash,
// which resists collisions better than FNV-1a while remaining fast.
// Each filter instance uses a unique seed for security.
// maphash.String is the zero-setup form of the Hash/SetSeed/WriteString/Sum64 sequence,
// which profiling showed paid measurable setup cost on every cacheable filter call.
func (f *SensitiveDataFilter) hashString(s string) uint64 {
	return maphash.String(f.hashSeed, s)
}

// newSensitiveDataFilterWithPatterns is the internal constructor for SensitiveDataFilter.
// It creates a filter with the specified patterns and timeout.
// gates must be index-aligned with patterns (built-in lists) or nil/empty;
// nil/empty means no gating, so every pattern always runs.
func newSensitiveDataFilterWithPatterns(patterns []*regexp.Regexp, gates []internal.PatternGate, timeout time.Duration) *SensitiveDataFilter {
	filter := &SensitiveDataFilter{
		maxInputLength: maxInputLength,
		timeout:        timeout,
		semaphore:      make(chan struct{}, maxConcurrentFilters),
		hashSeed:       maphash.MakeSeed(),
	}
	// The slot table and counter shards are zero values — ready for use as-is.
	// Seed the coarse clock so pre-refresh TTL checks see a sane baseline.
	filter.coarseNano.Store(time.Now().UnixNano())
	// Initialize the condition variable with a new mutex
	filter.goroutineCond = *sync.NewCond(&sync.Mutex{})
	filter.enabled.Store(true)

	if patterns != nil {
		copiedPatterns := make([]*regexp.Regexp, len(patterns))
		copy(copiedPatterns, patterns)
		filter.patternsPtr.Store(&copiedPatterns)
		filter.patternCount.Store(int32(len(copiedPatterns)))
	} else {
		emptyPatterns := make([]*regexp.Regexp, 0)
		filter.patternsPtr.Store(&emptyPatterns)
		filter.patternCount.Store(0)
	}

	if gates != nil {
		copiedGates := make([]internal.PatternGate, len(gates))
		copy(copiedGates, gates)
		filter.gatesPtr.Store(&copiedGates)
	} else {
		emptyGates := make([]internal.PatternGate, 0)
		filter.gatesPtr.Store(&emptyGates)
	}

	return filter
}

// NewSensitiveDataFilter creates a sensitive data filter with all built-in patterns.
// This includes patterns for passwords, API keys, credit cards, SSN, emails, and more.
func NewSensitiveDataFilter() *SensitiveDataFilter {
	internal.InitPatterns()
	return newSensitiveDataFilterWithPatterns(internal.CompiledFullPatterns, internal.FullPatternGates, defaultFilterTimeout)
}

// NewEmptySensitiveDataFilter creates a sensitive data filter with no patterns.
// Use AddPattern() to add custom patterns.
func NewEmptySensitiveDataFilter() *SensitiveDataFilter {
	return newSensitiveDataFilterWithPatterns(nil, nil, emptyFilterTimeout)
}

// NewCustomSensitiveDataFilter creates a sensitive data filter with custom regex patterns.
// Patterns are validated for ReDoS safety before being added.
//
// Returns errors:
//   - ErrEmptyPattern: when a pattern is empty
//   - ErrPatternTooLong: when a pattern exceeds 1000 characters
//   - ErrInvalidPattern: when a pattern fails to compile
//   - ErrReDoSPattern: when a pattern contains dangerous nested quantifiers
func NewCustomSensitiveDataFilter(patterns ...string) (*SensitiveDataFilter, error) {
	filter := NewEmptySensitiveDataFilter()

	for _, pattern := range patterns {
		if err := filter.AddPattern(pattern); err != nil {
			return nil, err
		}
	}

	return filter, nil
}

func (f *SensitiveDataFilter) addPattern(pattern string) error {
	if len(pattern) > maxPatternLength {
		return fmt.Errorf("%w: %d exceeds maximum %d", ErrPatternTooLong, len(pattern), maxPatternLength)
	}

	if internal.HasNestedQuantifiers(pattern, maxQuantifierRange) {
		return ErrReDoSPattern
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPattern, err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	currentPatterns := f.patternsPtr.Load()
	newPatterns := make([]*regexp.Regexp, len(*currentPatterns)+1)
	copy(newPatterns, *currentPatterns)
	newPatterns[len(*currentPatterns)] = re
	f.patternsPtr.Store(&newPatterns)
	f.patternCount.Store(int32(len(newPatterns)))

	// Keep the gate slice index-aligned: custom patterns get a zero gate (always run),
	// since gates are only derived for built-in patterns.
	currentGates := f.gatesPtr.Load()
	newGates := make([]internal.PatternGate, len(*currentGates)+1)
	copy(newGates, *currentGates)
	f.gatesPtr.Store(&newGates)

	// Cached results were computed under the old pattern set —
	// drop them so the new pattern applies to already-seen inputs immediately, not at TTL expiry.
	f.invalidateCache()

	return nil
}

// AddPattern adds a regex pattern to the filter. Returns ErrNilFilter if receiver is nil,
// ErrEmptyPattern if pattern is empty, ErrReDoSPattern if the pattern is potentially dangerous,
// ErrPatternTooLong if the pattern exceeds the maximum length (1000 characters),
// or ErrInvalidPattern if it fails to compile.
func (f *SensitiveDataFilter) AddPattern(pattern string) error {
	if f == nil {
		return ErrNilFilter
	}
	if pattern == "" {
		return ErrEmptyPattern
	}
	return f.addPattern(pattern)
}

// AddPatterns adds multiple regex patterns to the filter and stops at the first one that fails.
// Empty patterns are skipped; the returned error wraps ErrPatternFailed.
func (f *SensitiveDataFilter) AddPatterns(patterns ...string) error {
	if f == nil {
		return ErrNilFilter
	}
	for _, pattern := range patterns {
		if pattern == "" {
			continue
		}
		if err := f.addPattern(pattern); err != nil {
			return fmt.Errorf("%w: %q: %w", ErrPatternFailed, pattern, err)
		}
	}
	return nil
}

// ClearPatterns removes all patterns from the filter.
func (f *SensitiveDataFilter) ClearPatterns() {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	emptyPatterns := make([]*regexp.Regexp, 0)
	f.patternsPtr.Store(&emptyPatterns)
	f.patternCount.Store(0)
	emptyGates := make([]internal.PatternGate, 0)
	f.gatesPtr.Store(&emptyGates)
	// Every cached result was computed under the removed patterns — drop them.
	f.invalidateCache()
}

// PatternCount returns the number of registered patterns.
func (f *SensitiveDataFilter) PatternCount() int {
	if f == nil {
		return 0
	}
	return int(f.patternCount.Load())
}

// Enable enables the filter.
func (f *SensitiveDataFilter) Enable() {
	if f != nil {
		f.enabled.Store(true)
	}
}

// Disable disables the filter. Filter calls will return input unchanged.
func (f *SensitiveDataFilter) Disable() {
	if f != nil {
		f.enabled.Store(false)
	}
}

// IsEnabled returns whether the filter is currently enabled.
func (f *SensitiveDataFilter) IsEnabled() bool {
	if f == nil {
		return false
	}
	return f.enabled.Load()
}

// ActiveGoroutineCount returns the number of currently active filter goroutines.
// Useful for monitoring and detecting potential goroutine leaks;
// a consistently high count may indicate that filter operations are timing out frequently.
func (f *SensitiveDataFilter) ActiveGoroutineCount() int32 {
	if f == nil {
		return 0
	}
	return f.activeGoroutines.Load()
}

// FilterStats is a snapshot of filter statistics for monitoring, health checks, and observability.
type FilterStats struct {
	ActiveGoroutines  int32 // Number of currently running filter goroutines
	PatternCount      int32 // Number of registered sensitive data patterns
	SemaphoreCapacity int   // Maximum concurrent filter operations
	MaxInputLength    int   // Maximum input length before truncation
	Enabled           bool  // Whether filtering is enabled
	TotalFiltered     int64 // Total number of filter operations
	TotalRedactions   int64 // Total number of redactions performed
	TotalTimeouts     int64 // Total number of timeout events
	// AverageLatency is total latency over ALL filter operations (TotalFiltered,
	// which counts hits too; each hit contributes a fixed 1ns),
	// so a hot cache pulls the metric far below the true per-call cost — treat it as a lower bound.
	AverageLatency time.Duration
	CacheHits      int64 // Number of cache hits
	CacheMiss      int64 // Number of cache misses
}

// GetFilterStats returns current filter statistics for monitoring.
// Useful for health checks, metrics collection, and debugging.
//
// Example:
//
//	stats := filter.GetFilterStats()
//	fmt.Printf("Active goroutines: %d\n", stats.ActiveGoroutines)
//	fmt.Printf("Patterns: %d\n", stats.PatternCount)
//	fmt.Printf("Enabled: %v\n", stats.Enabled)
//	fmt.Printf("Total filtered: %d\n", stats.TotalFiltered)
//	fmt.Printf("Average latency: %v\n", stats.AverageLatency)
func (f *SensitiveDataFilter) GetFilterStats() FilterStats {
	if f == nil {
		return FilterStats{
			SemaphoreCapacity: 0,
			MaxInputLength:    0,
			Enabled:           false,
		}
	}

	// Per-operation counters are sharded with the cache (see filterCacheShard);
	// the stats snapshot sums them back into exact totals.
	var totalFiltered, totalLatencyNs, cacheHits, cacheMiss int64
	for i := range f.shards {
		sh := &f.shards[i]
		cacheHits += sh.hits.Load()
		cacheMiss += sh.misses.Load()
		totalFiltered += sh.filtered.Load()
		totalLatencyNs += sh.latencyNs.Load()
	}

	var avgLatency time.Duration
	if totalFiltered > 0 {
		avgLatency = time.Duration(totalLatencyNs / totalFiltered)
	}

	return FilterStats{
		ActiveGoroutines:  f.activeGoroutines.Load(),
		PatternCount:      f.patternCount.Load(),
		SemaphoreCapacity: cap(f.semaphore),
		MaxInputLength:    f.maxInputLength,
		Enabled:           f.enabled.Load(),
		TotalFiltered:     totalFiltered,
		TotalRedactions:   f.totalRedactions.Load(),
		TotalTimeouts:     f.totalTimeouts.Load(),
		AverageLatency:    avgLatency,
		CacheHits:         cacheHits,
		CacheMiss:         cacheMiss,
	}
}

// WaitForGoroutines waits for all active filter goroutines to complete or until timeout.
//
// IMPORTANT: Call this method before program exit to prevent goroutine leaks.
// In high-concurrency scenarios with large inputs,
// filter operations may spawn background goroutines for regex processing.
// Failing to wait for these goroutines can result in resource leaks and incomplete log filtering.
//
// Recommended usage in shutdown sequence:
//
//	// 1. Stop accepting new log messages
//	// 2. Wait for filter goroutines to complete
//	logger.WaitForFilterGoroutines(5 * time.Second)
//	// 3. Close the logger
//	logger.Close()
//
// A timeout does NOT disable the filter: subsequent Filter calls continue to redact as normal.
//
// Returns true if all goroutines completed, false if timeout was reached.
func (f *SensitiveDataFilter) WaitForGoroutines(timeout time.Duration) bool {
	if f == nil {
		return true
	}

	// Fast path: no active goroutines
	if f.activeGoroutines.Load() == 0 {
		return true
	}

	// Per-call abort flag: a timed-out wait must abort only its OWN helper goroutine.
	// A shared flag would let one caller's timeout prematurely wake another concurrent caller's helper,
	// making that caller return true ("all completed") while filter goroutines are still running.
	abort := &atomic.Bool{}

	// Use a channel to implement timeout on Cond.Wait
	done := make(chan struct{})

	go func() {
		f.goroutineCond.L.Lock()
		defer f.goroutineCond.L.Unlock()
		for f.activeGoroutines.Load() > 0 && !f.closed.Load() && !abort.Load() {
			f.goroutineCond.Wait()
		}
		close(done)
	}()

	select {
	case <-done:
		return true
	case <-time.After(timeout):
		// Timeout reached: wake the helper goroutine via the per-call abort flag — NOT via closed.
		// Setting closed here would permanently disable filtering for every subsequent Filter call;
		// a transient timeout must never turn into a security off-switch.
		// WaitForGoroutines is documented for use BEFORE Close(), i.e. while logging is still active.
		// Mutate abort under the cond's lock (same discipline as the goroutine-exit path):
		// a helper between its condition check and Cond.Wait would otherwise miss the broadcast and sleep forever —
		// a leaked goroutine, not just a delayed wakeup.
		f.goroutineCond.L.Lock()
		abort.Store(true)
		f.goroutineCond.Broadcast()
		f.goroutineCond.L.Unlock()
		return f.activeGoroutines.Load() == 0
	}
}

// Close marks the filter as closed and waits for active goroutines to complete.
// After Close, Filter returns input unchanged without spawning new goroutines,
// preventing goroutine leaks during shutdown. The filter cache needs no explicit release;
// its retained entries are reclaimed with the filter struct itself.
//
// IMPORTANT: Always call Close (or WaitForGoroutines)
// before program exit to ensure all background goroutines complete gracefully.
//
// Returns true if all goroutines completed within the timeout, false otherwise.
func (f *SensitiveDataFilter) Close() bool {
	if f == nil {
		return true
	}

	// Mutate closed under the cond's lock and broadcast:
	// a WaitForGoroutines helper between its condition check and Cond.Wait must observe the flag and exit,
	// not sleep until the wait timeout below.
	f.goroutineCond.L.Lock()
	f.closed.Store(true)
	f.goroutineCond.Broadcast()
	f.goroutineCond.L.Unlock()

	result := f.WaitForGoroutines(defaultFilterTimeout * 2)

	// The cache needs no explicit release here: the closed flag stops every Filter call at entry,
	// and its retained entries (bounded by the slot table,
	// ≤ filterCacheSlots × ~64B) are reclaimed together with the filter struct itself.

	return result
}

// Clone creates a copy of the SensitiveDataFilter.
//
// Shared (immutable):
//   - patterns slice pointer (shared for better performance, patterns are immutable after creation)
//   - hashSeed (shared for consistent hashing)
//
// IMPORTANT: The patterns slice is shared between original and clone.
// This is safe because patterns are immutable after creation.
// DO NOT modify the underlying patterns slice directly.
// Always use AddPattern() method which creates a new slice.
//
// New instances (not shared):
//   - semaphore channel (new channel with same capacity)
//   - cache (new empty cache)
//   - counters (reset to 0)
//
// Returns nil if the receiver is nil.
func (f *SensitiveDataFilter) clone() *SensitiveDataFilter {
	if f == nil {
		return nil
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	clone := &SensitiveDataFilter{
		maxInputLength: f.maxInputLength,
		timeout:        f.timeout,
		semaphore:      make(chan struct{}, maxConcurrentFilters),
		// Fresh per-instance cache (zero-value slot table):
		// the cache is intentionally NOT shared with the source filter — each logger owns its own,
		// warmed from its own log traffic.
		hashSeed:      f.hashSeed, // Share the same seed (read-only after initialization)
		goroutineCond: *sync.NewCond(&sync.Mutex{}),
	}
	// Seed the coarse clock so the clone's TTL checks start from real time.
	clone.coarseNano.Store(time.Now().UnixNano())
	clone.enabled.Store(f.enabled.Load())

	// Share the patterns pointer directly (immutable after creation)
	// This avoids allocation when cloning
	clone.patternsPtr.Store(f.patternsPtr.Load())
	clone.patternCount.Store(f.patternCount.Load())
	// Share the gates pointer the same way (immutable, index-aligned)
	clone.gatesPtr.Store(f.gatesPtr.Load())

	return clone
}

// truncateAtRuneBoundary retreats cut to a UTF-8 rune start so a truncated
// prefix never ends in a dangling multibyte sequence (the same discipline as
// Logger.applySizeLimitBuffer). Byte-identical for ASCII and aligned cuts.
func truncateAtRuneBoundary(input string, cut int) string {
	for cut > 0 && cut < len(input) && !utf8.RuneStart(input[cut]) {
		cut--
	}
	return input[:cut]
}

// Filter applies all registered patterns to the input string and returns the filtered result.
// Sensitive data is replaced with [REDACTED]. Returns input unchanged if filter is nil or disabled.
// Before scanning, hidden control bytes are normalized away (see internal.StripHiddenControls):
// a null, zero-width, or ANSI byte inserted between a credential keyword and its value would
// otherwise defeat the patterns' separator class and survive as a clean unredacted secret once
// the render-time sanitizer deletes it. A no-match result returns the ORIGINAL input byte-for-byte,
// so the filtered != input contract of callers stays an exact redaction signal; normalization
// only shapes the text of a result that actually redacted something. Cache lookups and stores
// are disabled for normalized inputs, so a stripped variant can never serve a different original.
func (f *SensitiveDataFilter) Filter(input string) string {
	if f == nil || !f.enabled.Load() || f.closed.Load() {
		return input
	}

	inputLen := len(input)
	if inputLen == 0 {
		return input
	}

	original := input
	inputWasNormalized := false
	if normalized := internal.StripDeletedControls(input); normalized != input {
		// The scan runs on normalized text; results built from it may only be
		// returned when a redaction actually happened (see the no-match paths).
		input = normalized
		inputLen = len(input)
		inputWasNormalized = true
	}

	// Fast path: atomic load of patterns pointer (lock-free read)
	patternsPtr := f.patternsPtr.Load()
	if patternsPtr == nil || len(*patternsPtr) == 0 {
		return original
	}

	// Track if input was truncated for cache decision
	// SECURITY: a truncated input's content has changed,
	// so caching must be disabled to prevent cache pollution with stale results.
	inputWasTruncated := false

	// Pre-compute hash for cache operations (avoid redundant hash calculations)
	// This hash is for the original input; will recompute if input is truncated
	// SECURITY: Only cache inputs <= cacheInputMaxLen (64 bytes) to prevent hash collision attacks.
	// See cacheResult for details.
	var inputHash uint64
	useCache := inputLen <= cacheInputMaxLen

	// Check cache for repeated messages (only for small inputs to avoid memory bloat).
	//
	// The lookup runs BEFORE the quick-rejection scan:
	// repeated identical messages (the common case the cache exists for) return in one hash + two atomic loads,
	// without re-scanning the input at all.
	// Reads take no locks and write no shared memory (see SensitiveDataFilter.slotsPtr).
	if useCache {
		inputHash = f.hashString(input)
		if table := f.slotsPtr.Load(); table != nil {
			// SECURITY:
			// Verify hash AND input length AND the full input for collision resistance:
			// different inputs will be rejected.
			if e := table[inputHash&(filterCacheSlots-1)].Load(); e != nil &&
				len(e.input) == inputLen && e.input == input &&
				f.coarseNow() < e.expiresAt {
				shard := f.shardFor(inputHash)
				shard.hits.Add(1)
				shard.filtered.Add(1)
				// Record minimal latency for cache hit
				shard.latencyNs.Add(1)
				return e.result
			}
		}
		// Miss, expired entry, or slot collision: full filter below refreshes it.
		f.shardFor(inputHash).misses.Add(1)
	}

	startTime := time.Now()

	patterns := *patternsPtr

	// Handle truncation with boundary-aware sensitive data detection FIRST.
	// This prevents sensitive data patterns that span the truncation boundary from being leaked,
	// regardless of couldContainSensitiveData result. IMPORTANT:
	// Boundary check must happen before early exit to prevent sensitive data leakage at truncation boundaries.
	if f.maxInputLength > 0 && inputLen > f.maxInputLength {
		// Check the boundary region for sensitive data before truncating.
		// The region spans boundaryCheckSize before the cut through at most boundaryLookahead past it —
		// enough to see any built-in pattern straddling the cut (the longest, a PEM block, matches ~4KB)
		// while keeping the scan bounded.
		// The historical behavior scanned input[boundaryStart:] to the end,
		// running every pattern over the entire discarded tail:
		// unbounded, timeout-free CPU on the logging hot path for oversized messages.
		// When the tail matched, the whole filtered tail was appended to the "truncated" output,
		// defeating the size limit.
		// Custom patterns able to match farther than boundaryLookahead past the cut are partially retained;
		// keep the lookahead >= the longest registered pattern if that matters.
		boundaryStart := max(f.maxInputLength-boundaryCheckSize, 0)
		boundaryEnd := min(inputLen, f.maxInputLength+boundaryLookahead)
		boundaryRegion := input[boundaryStart:boundaryEnd]

		// Check if boundary region contains any sensitive patterns
		boundaryHasSensitive := false
		for _, pattern := range patterns {
			if pattern.MatchString(boundaryRegion) {
				boundaryHasSensitive = true
				break
			}
		}

		if boundaryHasSensitive {
			// Filter the boundary region separately
			filteredBoundary := boundaryRegion
			for i := range patterns {
				filteredBoundary = f.replaceWithPattern(filteredBoundary, patterns[i])
				if filteredBoundary == "" || filteredBoundary == "[REDACTED]" {
					break
				}
			}
			// Reconstruct: keep the non-boundary part + filtered boundary + truncation marker
			input = truncateAtRuneBoundary(input, boundaryStart) + filteredBoundary + "... [TRUNCATED FOR SECURITY]"
		} else {
			// No sensitive data in boundary, safe to truncate directly
			input = truncateAtRuneBoundary(input, f.maxInputLength) + "... [TRUNCATED FOR SECURITY]"
		}

		inputWasTruncated = true // Track for cache decision
	}

	// SECURITY: Disable caching when input was truncated or hidden-control normalized.
	// The content has changed,
	// so caching with the new hash would pollute the cache with results for modified inputs
	// (a stripped variant must never serve a different original — the no-match
	// contract returns the caller's exact bytes).
	// Also explicitly zero the hash to prevent accidental cache pollution.
	if inputWasTruncated || inputWasNormalized {
		useCache = false
		inputHash = 0 // SECURITY: Invalidate hash to prevent any cache access
	}

	// Quick rejection: check if input could possibly contain sensitive data
	// This avoids running all regex patterns on obviously safe input
	// Note: Truncation is already handled above
	if !f.couldContainSensitiveData(input) {
		// Still track metrics for monitoring
		// Ensure at least 1ns to avoid zero average latency for very fast operations
		latencyNs := time.Since(startTime).Nanoseconds()
		if latencyNs == 0 {
			latencyNs = 1
		}
		mshard := f.shardFor(inputHash)
		mshard.filtered.Add(1)
		mshard.latencyNs.Add(latencyNs)

		// Cache the result for small inputs (use pre-computed hash)
		// so repeated safe messages short-circuit at the cache lookup above.
		if useCache {
			f.stageOrCacheResult(inputHash, input, input, startTime)
		}
		// A truncated input must return the built truncation output, not the
		// caller's original oversized text; only the unmodified original
		// satisfies the byte-identity no-match contract.
		if inputWasTruncated {
			return input
		}
		return original
	}

	result, redactionCount := f.sweepPatterns(input)

	// Update metrics
	mshard := f.shardFor(inputHash)
	mshard.filtered.Add(1)
	if redactionCount > 0 {
		f.totalRedactions.Add(redactionCount)
	}
	latencyNs := time.Since(startTime).Nanoseconds()
	mshard.latencyNs.Add(latencyNs)

	// Cache the result for small inputs (use pre-computed hash)
	if useCache {
		f.stageOrCacheResult(inputHash, input, result, startTime)
	}

	// Second-chance variant for normalized inputs: deletion REJOINS keyword and
	// value when a hidden byte REPLACED the separator ("password\x00hunter2" ->
	// "passwordhunter2"), which no pattern can match. One space-substituted
	// sweep over the original closes that vector. Cost is paid only by inputs
	// that actually carry hidden controls AND survived the first sweep unredacted.
	if inputWasNormalized && redactionCount == 0 {
		spacedSource := original
		if f.maxInputLength > 0 && len(spacedSource) > f.maxInputLength {
			spacedSource = truncateAtRuneBoundary(spacedSource, f.maxInputLength)
		}
		if spaced := internal.SpaceNeutralizedControls(spacedSource); spaced != input {
			if f.couldContainSensitiveData(spaced) {
				if r2, c2 := f.sweepPatterns(spaced); c2 > 0 {
					return r2
				}
			}
		}
		return original
	}

	return result
}

// sweepPatterns runs the gated pattern loop over input and reports the redacted
// result plus how many patterns changed it. Extracted from Filter so the
// second-chance space-variant sweep reuses the identical gating and ordering.
func (f *SensitiveDataFilter) sweepPatterns(input string) (result string, redactionCount int64) {
	// Fast path: atomic load of patterns pointer (lock-free read)
	patternsPtr := f.patternsPtr.Load()
	if patternsPtr == nil || len(*patternsPtr) == 0 {
		return input, 0
	}
	patterns := *patternsPtr
	timeout := f.timeout

	// Pattern gating: extract structural features once;
	// skip patterns whose necessary conditions rule out a match before running any regex.
	// SECURITY: gates only skip patterns that provably cannot match (see internal.ScanMessageFeatures).
	// The length check guards against a gate slice that is out of alignment with patterns;
	// on mismatch, no gate is applied and every pattern runs.
	var gates []internal.PatternGate
	if gatesPtr := f.gatesPtr.Load(); gatesPtr != nil && len(*gatesPtr) == len(patterns) {
		gates = *gatesPtr
	}
	var features internal.MessageFeatures
	if len(gates) > 0 {
		features = internal.ScanMessageFeatures(input)
	}

	result = input
	for i := range patterns {
		if len(gates) > 0 && !gates[i].Allows(features) {
			continue
		}
		beforeFilter := result
		result = f.filterWithTimeout(result, patterns[i], timeout)
		// Track redactions (result changed by this pattern)
		if result != beforeFilter {
			redactionCount++
		}
		// Early exit if result becomes empty or redacted
		// Note: redactionCount already incremented above when result changed
		if result == "" || result == "[REDACTED]" {
			break
		}
	}
	return result, redactionCount
}

// cacheInputMaxLen limits the maximum input string length for caching. SECURITY:
// Only inputs <= this length are cached to prevent hash collision attacks.
// Longer inputs bypass the cache entirely, ensuring all sensitive data is filtered.
// This value balances security (collision resistance) with performance (cache hit rate)
// for typical short log messages.
const cacheInputMaxLen = 64

// stageOrCacheResult decides whether a filter result becomes a full cache entry.
// The first sighting of a hash only stages the hash (one atomic store, no allocation);
// the full entry is inserted on the SECOND sighting, when a cache hit is actually likely.
// High-cardinality streams — every message unique — stop after staging,
// paying no filterCacheEntry allocation.
//
// Staging never affects filtering: the pipeline has run to produce result before this is called,
// and entry hits still verify the full input,
// so a staged hash can only cause one extra miss-and-insert, never a wrong or skipped filter.
// The coarse clock is fed here on every cacheable miss (inserts are now rare),
// preserving the TTL-freshness property cacheResult provided when every miss inserted.
func (f *SensitiveDataFilter) stageOrCacheResult(hash uint64, input, result string, now time.Time) {
	if f.closed.Load() || len(input) > cacheInputMaxLen {
		return
	}

	table := f.seenTable()
	slot := &table[hash&(filterCacheSlots-1)]
	if slot.Load() != hash {
		// First sighting (or a colliding hash displaced it): stage and defer.
		slot.Store(hash)
		f.coarseNano.Store(now.UnixNano())
		return
	}

	// Second sighting: promote to a full cache entry.
	f.cacheResult(hash, input, result, now)
}

// cacheResult stores a filter result in the direct-mapped slot table selected by hash&1023,
// stamping the entry with now (the filter call's start time —
// close enough for the TTL check and one time.Now call cheaper than taking a fresh reading here).
//
// SECURITY: For inputs longer than cacheInputMaxLen,
// caching is skipped entirely to prevent hash collision attacks that could bypass sensitive data filtering.
func (f *SensitiveDataFilter) cacheResult(hash uint64, input, result string, now time.Time) {
	// SECURITY: Don't cache long inputs to prevent hash collision attacks.
	// Without storing the full input, we cannot verify collision on cache hit,
	// which could allow an attacker to bypass filtering by crafting collisions.
	// Checked before any cache traffic: it is a pure function of the input length.
	if f.closed.Load() || len(input) > cacheInputMaxLen {
		return
	}

	// Direct-mapped insert: the store's overwrite of the slot's previous occupant (a colliding hash,
	// an expired entry, or nothing) IS the eviction — no capacity bookkeeping, no locks,
	// and exactly one small allocation per cached input (plus the lazily shared slot table itself).
	f.slotTable()[hash&(filterCacheSlots-1)].Store(&filterCacheEntry{
		input:     input, // Always store input for collision detection (already checked length)
		result:    result,
		expiresAt: now.UnixNano() + int64(cacheTTLDuration-cacheTTLMargin),
	})

	// The insert path already holds a wall-clock reading — feed the coarse clock for free.
	// High-cardinality workloads insert constantly,
	// keeping TTL checks fresh without waiting for the periodic hit-path refresh.
	f.coarseNano.Store(now.UnixNano())
}

// slotTable returns the (lazily allocated) direct-mapped slot table.
// Racing first-inserts resolve through the CAS: one table wins, the loser is garbage-collected,
// and every subsequent access shares the winner.
func (f *SensitiveDataFilter) slotTable() *filterSlotTable {
	if table := f.slotsPtr.Load(); table != nil {
		return table
	}
	fresh := &filterSlotTable{}
	if !f.slotsPtr.CompareAndSwap(nil, fresh) {
		return f.slotsPtr.Load() // another inserter won the race
	}
	return fresh
}

// seenTable returns the (lazily allocated) hash-staging table,
// mirroring slotTable's CAS-on-first-use pattern.
func (f *SensitiveDataFilter) seenTable() *filterSeenTable {
	if table := f.seenPtr.Load(); table != nil {
		return table
	}
	fresh := &filterSeenTable{}
	if !f.seenPtr.CompareAndSwap(nil, fresh) {
		return f.seenPtr.Load() // another stager won the race
	}
	return fresh
}

// invalidateCache drops every cached filter result.
// A pattern mutation is the only change that can alter the result for an already-cached input,
// so AddPattern/AddPatterns/ClearPatterns invalidate immediately instead of waiting out the TTL.
//
// Racing readers see either the old entry or nothing — both safe:
// the old entry predates the mutation by at most the race window.
// Residual window: a Filter call already in flight when the mutation lands
// snapshots the OLD pattern set and may still insert its result, which then
// serves until the TTL expires. The in-flight call returned old-set semantics
// regardless, so the cache only extends that lifetime, it does not widen it.
func (f *SensitiveDataFilter) invalidateCache() {
	if table := f.slotsPtr.Load(); table != nil {
		for i := range table {
			table[i].Store(nil)
		}
	}
	// Drop staged hashes too: not required for correctness (staging only defers inserts;
	// results are always recomputed),
	// but it keeps the two cache structures consistent after a pattern mutation.
	if seen := f.seenPtr.Load(); seen != nil {
		for i := range seen {
			seen[i].Store(0)
		}
	}
}

// coarseNow returns a cached reading of time.Now().UnixNano(),
// refreshed at most every coarseClockRefreshEvery calls for TTL checks on the cache-hit path —
// removing the per-hit wall-clock read (time.Now measured at ~37ns on Windows,
// the largest single component of the hit path).
//
// Correctness: the reading never runs ahead of real time (it is only ever seeded from time.Now;
// a delayed refresh store can only move it backwards,
// which expires entries early — the safe direction).
// At worst an entry is served for up to coarseClockRefreshEvery calls past its wall-clock expiry.
// Cached results are a pure function of (input, pattern set),
// and every pattern mutation invalidates the cache (see invalidateCache),
// so a stale-valid entry is indistinguishable from a recomputation; the TTL is memory hygiene,
// not a correctness bound.
func (f *SensitiveDataFilter) coarseNow() int64 {
	if f.coarseTicks.Add(1)&(coarseClockRefreshEvery-1) == 0 {
		f.coarseNano.Store(time.Now().UnixNano())
	}
	return f.coarseNano.Load()
}

// Pre-computed lowercase credential keywords for fast case-insensitive matching
// These are the most common credential keywords that appear in sensitive data patterns.
//
// SECURITY: when a built-in keyword-gated pattern's value shape contains no other pre-gate signal,
// meaning no digits, '@', "://", API-key prefix, or >=16-char base64 run,
// this list must stay a SUPERSET of every keyword the pattern can require.
// The password/token patterns match digit-less values ("pwd: x"),
// as do the swift/mrn/license/connection-string/biometric context patterns ("swift: DEUTDEFF",
// "mrn: ABCDEF12").
// This list is the ONLY way the couldContainSensitiveData hard pre-gate lets the regex sweep run.
// A missing keyword here silently disables the pattern's redaction.
// (Pinned by TestKeywordGatedPatternsReachableThroughPreGate.)
//
// Keyword groups deliberately NOT added,
// because their patterns would false-positive on ordinary digit-free prose (e.g. "host the party",
// "confidential information shared"): kwServerHost (server/host/data source/oracle/tns/sid),
// and the strict/paranoid confidential|classified|private extras.
// See the "known limitations" note on couldContainSensitiveData.
var credentialKeywords = []string{
	"password",
	"passwd",
	"pwd",
	"secret",
	"token",
	"api_key",
	"apikey",
	"api-key",
	"bearer",
	"auth",
	"credential",
	"private_key",
	"session",
	// kwSwift (context SWIFT/BIC/IBAN patterns match letter-only values)
	"swift",
	"bic",
	"iban",
	"bank",
	// kwMrn (medical record / patient identifiers can be letter-only)
	"mrn",
	"medical",
	"patient",
	"health",
	// kwLicense (driver's license values can be letter-only)
	"driver",
	"license",
	"dl",
	// kwConn (azure connection-string values are letter-only secrets)
	"connstr",
	"connection",
	"azure",
	// kwBio (biometric template identifiers can be letter-only)
	"fingerprint",
	"fp",
	"face",
	"biometric",
	"bio",
	// Preset ID patterns: strict/paranoid/government extras match letter-only values ("user_id: alice");
	// full compound forms; ordinary prose ("the user logged in") then does not pay the regex-scan cost.
	"user_id",
	"user-id",
	"internal_id",
	"internal-id",
	"employee_id",
	"employee-id",
	"transaction_id",
	"transaction-id",
	"reference_id",
	"reference-id",
	"tracking_id",
	"tracking-id",
	"case_number",
	"case-number",
	"file_number",
	"file-number",
	"docket",
}

// credentialKeywordIndex indexes credentialKeywords,
// enabling single-pass scanning with two-byte pre-rejection (see internal.SecondByteIndex):
// containsCredentialKeyword compares only candidates whose first two bytes can continue there,
// instead of re-scanning the whole input once per keyword.
var credentialKeywordIndex = internal.NewSecondByteIndex(credentialKeywords, true)

// couldContainSensitiveData performs fast pre-checks for possible sensitive data in the input.
// It avoids expensive regex matching on obviously safe input,
// providing significant performance improvement.
//
// Checks performed:
//   - Has digits: required for credit cards, SSN, phone numbers, many API keys
//   - Has special prefixes: required for API keys (sk-, ghp_, AKIA, AIza, etc.)
//   - Has credential keywords: required for password/token/secret patterns
//   - Has @ symbol: required for email patterns
//   - Has protocol indicators: required for connection strings
//
// SECURITY NOTE: This pre-check IS a hard gate, not merely an optimization: when it returns false,
// Filter skips all regex patterns and returns the input unchanged.
// Every AddPattern pattern must be detectable through at least one characteristic here —
// ASCII or fullwidth digits, '@', "://", a known API-key prefix, a credential keyword,
// or a >=16-char base64 run.
// A custom pattern matching input with none of these characteristics will NOT be redacted.
// The fullwidth-digit check below exists precisely to keep this invariant from becoming a bypass.
//
// KNOWN LIMITATIONS (built-ins whose only trigger keyword is not in credentialKeywords,
// because their arbitrary-token values would false-positive on ordinary digit-free prose):
// server/data source/host (and oracle/tns/sid) connection patterns,
// and the strict/paranoid confidential|classified|private extras.
// Letter-only values for those shapes pass through unredacted;
// the patterns still redact any input that carries another signal (digits, scheme, ...).
//
// Returns true if any sensitive data pattern could potentially match.
func (f *SensitiveDataFilter) couldContainSensitiveData(input string) bool {
	inputLen := len(input)

	// Track what characteristics the input has
	hasDigits := false
	hasAtSign := false
	hasProtocol := false

	// Quick scan for key characteristics
	// Use byte-by-byte scanning for efficiency
	for i := range inputLen {
		c := input[i]

		// Check for ASCII digits
		if c >= '0' && c <= '9' {
			hasDigits = true
		}

		// Check for @ (email)
		if c == '@' {
			hasAtSign = true
		}

		// Check for protocol indicators (:)
		if c == ':' && i+2 < inputLen && input[i+1] == '/' && input[i+2] == '/' {
			hasProtocol = true
		}

		// Early exit on the first characteristic found: the result is an OR of the three,
		// so one hit already decides the outcome and the rest of the scan is wasted work.
		// (Relevant for long messages that start with a digit.)
		if hasDigits || hasAtSign || hasProtocol {
			break
		}
	}

	// SECURITY: Also check for encoded digits that might bypass the ASCII check,
	// so encoded data doesn't get a free pass through the pre-check.
	// Fullwidth digits (U+FF10-U+FF19) are encoded as EF BC 90 to EF BC 99
	if !hasDigits && inputLen >= 3 {
		for i := 0; i < inputLen-2; i++ {
			// Check for UTF-8 encoded fullwidth digits: EF BC 9X
			if input[i] == 0xEF && input[i+1] == 0xBC &&
				input[i+2] >= 0x90 && input[i+2] <= 0x99 {
				hasDigits = true
				break
			}
		}
	}

	// Fast return: if byte scan already found a positive indicator, skip expensive checks.
	// The result is OR-ed, so finding any indicator is sufficient.
	if hasDigits || hasAtSign || hasProtocol {
		return true
	}

	// Check for API key prefixes (case-sensitive for efficiency).
	// Fast return on a hit: the result is OR-ed, so no further checks are needed.
	if strings.HasPrefix(input, "sk-") ||
		strings.HasPrefix(input, "ghp_") ||
		strings.HasPrefix(input, "gho_") ||
		strings.HasPrefix(input, "ghu_") ||
		strings.HasPrefix(input, "ghs_") ||
		strings.HasPrefix(input, "ghr_") ||
		strings.HasPrefix(input, "glpat-") ||
		strings.HasPrefix(input, "xox") ||
		strings.Contains(input, "AKIA") ||
		strings.Contains(input, "ASIA") ||
		strings.Contains(input, "AIza") ||
		strings.Contains(input, "ya29.") ||
		strings.Contains(input, "1//") {
		return true
	}

	// Check for credential keywords using case-insensitive byte comparison
	// This avoids strings.ToLower allocation
	if inputLen >= 4 && containsCredentialKeyword(input) {
		return true
	}

	// Check for base64-like patterns (common for tokens, keys, certificates)
	// Look for sequences of base64 characters (A-Z, a-z, 0-9, +, /, =)
	hasBase64Pattern := false
	if inputLen >= 20 {
		// Look for a sequence of at least 16 consecutive base64 chars
		base64Run := 0
		for i := range inputLen {
			c := input[i]
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
				(c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
				base64Run++
				if base64Run >= 16 {
					hasBase64Pattern = true
					break
				}
			} else {
				base64Run = 0
			}
		}
	}

	// If input has none of the characteristics, it's very unlikely to contain sensitive data.
	// The early returns above have already ruled out digits, '@', protocols, and API-key prefixes,
	// so at this point only the base64-pattern signal can still be true.
	return hasBase64Pattern
}

// containsCredentialKeyword checks if input contains any credential keyword.
// Single pass over the input;
// at each position only keywords whose first two bytes can continue there (via credentialKeywordIndex) are compared,
// instead of scanning the whole input once per keyword.
func containsCredentialKeyword(input string) bool {
	inputLen := len(input)
	if inputLen < 4 {
		return false
	}

	// Every keyword is at least two bytes, so the last byte can never start one.
	for i := 0; i+1 < inputLen; i++ {
		cands := credentialKeywordIndex.Candidates(input[i], input[i+1])
		for _, ci := range cands {
			keyword := credentialKeywords[ci]
			end := i + len(keyword)
			if end > inputLen {
				continue
			}
			// Candidates returns every word sharing the FIRST byte;
			// the index only guarantees that SOME word starts with (first, second).
			// The second byte onward is therefore compared here,
			// case-insensitively (keyword bytes are lowercase).
			// Starting at j=1 (not j=2) is what keeps two-byte keywords ("fp", "dl") honest:
			// with j=2 the loop body never ran,
			// so the pre-gate would spuriously pass an input whose first bytes matched a keyword's prefix:
			// e.g. "fish" matching "fingerprint".
			match := true
			for j := 1; j < len(keyword); j++ {
				c := input[i+j]
				if c >= 'A' && c <= 'Z' {
					c += 32
				}
				if c != keyword[j] {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

// Filter deadline scaling for large inputs.
//
// Rationale: Go's regexp engine is linear in input size, so scan time grows with the message.
// A FIXED wall-clock budget disproportionately punishes large-but-legitimate inputs:
// measured, one built-in pattern takes ~13ms on a 68KB input in production —
// the 10-keyword database-URL alternation — i.e. ~50ms at the 256KB truncation cap,
// exactly the old base timeout — and ~250ms under the race detector.
// A false-positive timeout silently replaces the ENTIRE message with [REDACTED],
// destroying the content and every prior redaction, and makes Filter's output timing-dependent.
// Scaling the deadline with input length keeps a hard ceiling for pathological inputs,
// while removing that cliff.
const (
	// filterTimeoutScaleBytes is the input-size increment;
	// each one adds filterTimeoutScaleFactor base timeouts to the effective deadline.
	filterTimeoutScaleBytes = filterDirectProcessThreshold // 32KB
	// filterTimeoutScaleFactor multiplies the per-increment allowance.
	// The 4x headroom absorbs detector/compiler/machine variance,
	// while still bounding a single pattern's runtime.
	// On the slowest pattern, the race detector alone measured ~19x slowdown.
	filterTimeoutScaleFactor = 4
)

// scaledFilterTimeout returns the effective timeout for an input of the given length:
// the base timeout for inputs within the direct-process threshold,
// then filterTimeoutScaleFactor additional base timeouts per filterTimeoutScaleBytes of input.
func scaledFilterTimeout(base time.Duration, inputLen int) time.Duration {
	if inputLen <= filterTimeoutScaleBytes {
		return base
	}
	extra := base * filterTimeoutScaleFactor * time.Duration(inputLen/filterTimeoutScaleBytes)
	return base + extra
}

// filterWithTimeout applies regex filtering with timeout protection for large inputs.
//
// The function uses a tiered approach based on input size:
//   - Small inputs (< fastPathThreshold): Direct synchronous processing
//   - Medium inputs (< filterMediumInputThreshold): Synchronous processing with
//     a cancellation-aware match walk
//   - Large inputs: Async processing with timeout and semaphore-based concurrency limiting
//
// For large inputs, a goroutine is spawned for regex processing.
// The context bounds how long the CALLER waits:
// on deadline the caller abandons the scan and returns "[REDACTED]",
// but the goroutine runs to completion — Go's regexp engine cannot be interrupted mid-scan.
// Patterns are validated against catastrophic backtracking (ReDoS) at AddPattern time,
// so an abandoned scan is wasted CPU, not an unbounded one.
// The semaphore limits concurrent scan goroutines to prevent resource exhaustion.
func (f *SensitiveDataFilter) filterWithTimeout(input string, pattern *regexp.Regexp, timeout time.Duration) string {
	inputLen := len(input)

	// Fast path for small inputs
	if inputLen < fastPathThreshold {
		return f.replaceWithPattern(input, pattern)
	}

	// For medium inputs, run synchronously with a timeout (no goroutine overhead)
	if inputLen < filterMediumInputThreshold {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		result := f.filterWithContext(ctx, input, pattern)
		// Check if context timed out
		if ctx.Err() == context.DeadlineExceeded {
			f.totalTimeouts.Add(1)
		}
		return result
	}

	// Large inputs get a deadline scaled to their length (see scaledFilterTimeout):
	// the regex scan is linear in input size,
	// so the base timeout alone would false-positive on big legitimate messages.
	timeout = scaledFilterTimeout(timeout, inputLen)

	// Try to acquire semaphore with timeout to limit concurrent goroutines
	select {
	case f.semaphore <- struct{}{}:
	case <-time.After(timeout / 2):
		// Could not acquire semaphore within half the timeout, return [REDACTED] for safety
		f.totalTimeouts.Add(1)
		return "[REDACTED]"
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	type result struct {
		output string
	}
	done := make(chan result, 1)

	f.activeGoroutines.Add(1)
	go func() {
		// SECURITY: the semaphore slot is released HERE, when the regex work actually finishes —
		// not when filterWithTimeout returns. On timeout the caller abandons the wait,
		// but this goroutine keeps scanning to completion (Go regexp cannot be interrupted);
		// a caller-side release would hand the slot to a new worker while this one still burns CPU,
		// letting the worker population grow unboundedly past maxConcurrentFilters,
		// under sustained slow inputs — exactly the resource exhaustion the semaphore exists to prevent.
		defer func() { <-f.semaphore }()
		defer func() {
			if f.activeGoroutines.Add(-1) == 0 {
				// Signal any waiting goroutines that count reached zero.
				// Broadcast under the cond's lock: without it,
				// a waiter that has checked activeGoroutines but not yet entered Cond.Wait —
				// would miss the signal and sleep until the wait timeout (right result, needless delay).
				f.goroutineCond.L.Lock()
				f.goroutineCond.Broadcast()
				f.goroutineCond.L.Unlock()
			}
		}()
		defer func() {
			if r := recover(); r != nil {
				select {
				case done <- result{output: "[REDACTED]"}:
				default:
				}
			}
		}()

		output := f.filterWithContext(ctx, input, pattern)
		select {
		case done <- result{output: output}:
		case <-ctx.Done():
		}
	}()

	select {
	case res := <-done:
		return res.output
	case <-ctx.Done():
		f.totalTimeouts.Add(1)
		if os.Getenv("DD_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "dd: filter timeout after %v on %d-byte input, pattern %q\n", timeout, inputLen, pattern.String())
		}
		return "[REDACTED]"
	}
}

// filterWithContext redacts all matches of pattern in input,
// staying responsive to ctx cancellation.
//
// Chunked processing with reassembly by fixed byte offset is incorrect when redaction changes the output length,
// ([REDACTED] differs in length from the matched text):
// slicing a redacted chunk at a fixed offset does not align to the original byte boundaries,
// dropping or duplicating bytes around chunk edges.
//
// Instead we locate every match in a single scan and rebuild the string match by match.
// The result is identical to pattern.ReplaceAllString (correct by construction),
// with a periodic ctx check so very large inputs still respect the filter timeout.
// A single bounded scan is acceptable,
// because patterns are validated against catastrophic backtracking (ReDoS) at AddPattern time,
// the same assumption the direct-process path relies on for smaller inputs.
//
// SECURITY: cancellation is fail-closed — it returns "[REDACTED]" for the WHOLE input.
// The walk previously appended the unprocessed tail (input after the last completed match,
// containing any matches beyond the cancellation probe) verbatim, silently publishing
// unredacted sensitive data as a successful result. Fail-closed also matches the caller's
// own timeout contract in filterWithTimeout, which redacts the whole message on deadline.
func (f *SensitiveDataFilter) filterWithContext(ctx context.Context, input string, pattern *regexp.Regexp) string {
	// Inputs at or below the threshold skip the match-walk setup.
	if len(input) <= filterDirectProcessThreshold {
		return f.replaceWithPatternWithContext(ctx, input, pattern)
	}

	matches := pattern.FindAllStringSubmatchIndex(input, -1)
	if len(matches) == 0 {
		return input
	}

	hasSubexp := pattern.NumSubexp() > 0
	var b strings.Builder
	b.Grow(len(input))

	prev := 0
	for i, m := range matches {
		// FindAllStringSubmatchIndex returns ordered, non-overlapping spans,
		// so m[0] >= prev and this copy is always valid. m[0],m[1] is the full match;
		// m[2],m[3] is capture group 1 (when the pattern has one).
		b.WriteString(input[prev:m[0]])
		// "$1[REDACTED]" — keep group 1 when the pattern has one and it participated in this match;
		// otherwise emit just "[REDACTED]".
		if hasSubexp && len(m) >= 4 && m[2] >= 0 {
			b.WriteString(input[m[2]:m[3]])
		}
		b.WriteString("[REDACTED]")
		prev = m[1]

		// Yield to cancellation periodically: huge inputs then respect the filter timeout;
		// they never run unbounded to completion.
		// SECURITY: fail closed — matches located but not yet rebuilt are never published;
		// see the function's SECURITY note.
		if i&0x3FF == 0x3FF {
			select {
			case <-ctx.Done():
				return "[REDACTED]"
			default:
			}
		}
	}
	b.WriteString(input[prev:])
	return b.String()
}

// replaceWithPatternWithContext applies regex replacement for the medium-size path.
// The cancellation probe below is defense-in-depth, not a live path:
// the medium path creates a fresh base-timeout context immediately before each call,
// so Done() can never already be fired here (inputs are also bounded by filterMediumInputThreshold,
// well inside the base timeout).
// It exists for future callers passing a longer-lived context: cancellation is then honored,
// instead of filtering past it. SECURITY: fail-closed like every other timeout path —
// a canceled filter returns "[REDACTED]" for the whole input, never the unfiltered input.
func (f *SensitiveDataFilter) replaceWithPatternWithContext(ctx context.Context, input string, pattern *regexp.Regexp) string {
	select {
	case <-ctx.Done():
		return "[REDACTED]"
	default:
	}
	return f.replaceWithPattern(input, pattern)
}

func (f *SensitiveDataFilter) replaceWithPattern(input string, pattern *regexp.Regexp) string {
	// Match gate: skip the allocation-heavy ReplaceAllString when the pattern cannot match.
	// ReplaceAllString allocates a result buffer on every call, even when no match is found;
	// MatchString performs the same single regex scan without that allocation.
	// When MatchString reports no match, the replacement would return input unchanged anyway,
	// so the output is identical — this is purely an allocation/CPU win on the common non-matching path,
	// i.e. most log traffic. On messages that merely "could contain" sensitive data,
	// the replacement is the dominant allocation source: any message containing digits triggers all 69 patterns,
	// each allocating even when nothing matches.
	if !pattern.MatchString(input) {
		return input
	}
	if pattern.NumSubexp() > 0 {
		return pattern.ReplaceAllString(input, "$1[REDACTED]")
	}
	return pattern.ReplaceAllString(input, "[REDACTED]")
}

// FilterFieldValue filters a single field value. If the key is sensitive,
// the value is redacted regardless of its type (matching FilterValueRecursive);
// otherwise string values — plain or named string types — go through the
// message-level pattern filter, while non-string values are returned unchanged.
func (f *SensitiveDataFilter) FilterFieldValue(key string, value any) any {
	if f == nil || !f.enabled.Load() {
		return value
	}

	// Key check first: a sensitive key redacts any value shape,
	// including []byte and other non-string secrets.
	if internal.IsSensitiveKey(key) {
		return "[REDACTED]"
	}

	if str, ok := value.(string); ok {
		return f.Filter(str)
	}
	// Named string types render as their underlying text, so they sweep the same way.
	if rv := reflect.ValueOf(value); rv.IsValid() && rv.Kind() == reflect.String {
		return f.Filter(rv.String())
	}

	return value
}

// FilterString filters a single string field value:
// it redacts the value entirely when the key is sensitive,
// otherwise it applies the message-level pattern filter.
// Same as FilterValueRecursive's string branch, so the per-field hot path can take plain strings.
// (An `any` return would box the result into a fresh interface allocation per field per log call.)
// The returned string is identical to value when no redaction occurred,
// so a cheap != comparison detects the no-op case.
func (f *SensitiveDataFilter) FilterString(key, value string) string {
	if f == nil || !f.enabled.Load() {
		return value
	}
	if internal.IsSensitiveKey(key) {
		return "[REDACTED]"
	}
	return f.Filter(value)
}

// FilterValueRecursive recursively filters sensitive data from nested structures,
// processing maps, slices, arrays, and structs.
// Strings (plain and named), error/Stringer renderings, and []byte content
// (raw text and base64 form) are all swept by the value patterns;
// map keys are swept too, so a secret used as a key is redacted like a value.
// A reference cycle is replaced with "[CIRCULAR_REFERENCE]".
// The visited-set is not unwound on backtrack.
// A DAG whose branches share one sub-value therefore gets the placeholder on its second visit.
// (Fail-safe: the shared value never leaks, at the cost of degrading that branch.)
// Maximum recursion depth is limited to maxRecursionDepth to prevent stack overflow.
// Total elements are bounded to prevent resource exhaustion from large structures:
// a container wider than the remaining budget degrades whole ("[FILTER_LIMIT_EXCEEDED]")
// instead of partially walking, which also avoids allocating for discarded elements.
// Residual limits: bytes produced by a custom MarshalJSON/MarshalText that the
// reflection walk cannot decompose, and top-level field keys, are not swept.
func (f *SensitiveDataFilter) FilterValueRecursive(key string, value any) (result any) {
	result, _ = f.filterValueRecursiveTracking(key, value)
	return result
}

// filterValueRecursiveTracking is FilterValueRecursive plus a changed flag:
// it reports whether a real redaction or a placeholder substitution occurred anywhere in the value.
// The logger's per-field path uses it so a clean container is kept as the ORIGINAL value —
// rebuilding it into []any / map[string]any must not be reported as a redaction,
// which would fire HookOnFilter and audit events for content that was never touched.
func (f *SensitiveDataFilter) filterValueRecursiveTracking(key string, value any) (result any, changed bool) {
	// Scalar fast path: numeric and boolean values can never match a value pattern.
	// Patterns match text shapes, so only the key check applies.
	// Returning them directly skips the visited-map pool round-trip and the reflection dispatch below,
	// which pprof showed was pure overhead for scalar fields on the structured-logging hot path.
	// Behavior is identical to the slow path,
	// which also returns these types unchanged unless the key itself is sensitive.
	switch value.(type) {
	case int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64, bool:
		if f == nil || !f.enabled.Load() {
			return value, false
		}
		if internal.IsSensitiveKey(key) {
			return "[REDACTED]", true
		}
		return value, false
	}

	// SEC-003: Recover from panics in reflection-based recursive filtering.
	// Logging continues without disruption. The fallback is fail-closed for
	// sensitive keys: a panic after the key check must not hand back the raw
	// value it was about to redact.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dd: recovered from panic in FilterValueRecursive: %v\n", r)
			if internal.IsSensitiveKey(key) {
				result, changed = "[REDACTED]", true
			} else {
				result, changed = value, false
			}
		}
	}()

	// Get pooled visited map to reduce allocations
	visited := visitedMapPool.Get().(map[uintptr]bool)
	defer func() {
		// Return to the pool only below the retention cap: Go maps never shrink,
		// so one walk over a maxFilterElements-wide structure would otherwise park
		// a pointer-set of that size in the pool for the process lifetime
		// (the same oversized-buffer gate every other pool in this package applies).
		const maxVisitedMapSize = 1024
		retain := len(visited) <= maxVisitedMapSize
		clear(visited)
		if retain {
			visitedMapPool.Put(visited)
		}
	}()
	remaining := maxFilterElements
	return f.filterValueRecursiveInternal(key, value, visited, 0, &remaining)
}

// filterValueRecursiveInternal is the internal implementation with circular reference detection.
// Its second return value propagates the "value was redacted or replaced" flag of filterValueRecursiveTracking.
func (f *SensitiveDataFilter) filterValueRecursiveInternal(key string, value any, visited map[uintptr]bool, depth int, remaining *int) (any, bool) {
	if f == nil || !f.enabled.Load() {
		return value, false
	}

	// Check recursion depth to prevent stack overflow on deeply nested structures
	if depth > maxRecursionDepth {
		return "[MAX_DEPTH_EXCEEDED]", true
	}

	// Check total element count to prevent resource exhaustion
	*remaining--
	if *remaining <= 0 {
		return "[FILTER_LIMIT_EXCEEDED]", true
	}

	// Handle nil values
	if value == nil {
		return nil, false
	}

	// Check if the key itself is sensitive
	if internal.IsSensitiveKey(key) {
		return "[REDACTED]", true
	}

	// Handle string values directly via the shared string semantics (the key was already checked above,
	// so FilterString's key check is redundant here,
	// but keeps one implementation of the string-branch behavior).
	if str, ok := value.(string); ok {
		filtered := f.FilterString(key, str)
		return filtered, filtered != str
	}

	// Use reflection for complex types
	val := reflect.ValueOf(value)
	if !val.IsValid() {
		return value, false
	}

	kind := val.Kind()

	// Handle pointers - check for circular references
	if kind == reflect.Pointer {
		if val.IsNil() {
			return nil, false
		}
		// A pointer implementing error/Stringer renders through its method
		// (errors.New yields *errorString, whose VALUE type implements neither),
		// so sweep the rendering here — the dereference below loses the method set
		// and would decompose the struct into its unexported fields instead.
		if val.CanInterface() {
			switch v := val.Interface().(type) {
			case fmt.Stringer:
				s := internal.SafeStringerString(v)
				filtered := f.FilterString(key, s)
				return filtered, filtered != s
			case error:
				if v != nil {
					s := internal.SafeErrorString(v)
					filtered := f.FilterString(key, s)
					return filtered, filtered != s
				}
				return nil, false
			}
		}
		ptr := val.Pointer()
		if visited[ptr] {
			return "[CIRCULAR_REFERENCE]", true
		}
		visited[ptr] = true
		return f.filterValueRecursiveInternal(key, val.Elem().Interface(), visited, depth+1, remaining)
	}

	// Handle interfaces
	if kind == reflect.Interface {
		if val.IsNil() {
			return nil, false
		}
		return f.filterValueRecursiveInternal(key, val.Elem().Interface(), visited, depth+1, remaining)
	}

	// Handle byte slices specially: rendering emits base64 (encoding/json's
	// canonical form), so the raw bytes never touch a value pattern. Scan both
	// the raw text and the base64 rendering; on detection the field degrades to
	// the filtered string, consistent with the other string-rendering shapes.
	if kind == reflect.Slice && val.Type().Elem().Kind() == reflect.Uint8 && val.CanInterface() {
		if b, ok := val.Interface().([]byte); ok && len(b) > 0 {
			if filtered := f.FilterString(key, string(b)); filtered != string(b) {
				return filtered, true
			}
			encoded := base64.StdEncoding.EncodeToString(b)
			if filtered := f.FilterString(key, encoded); filtered != encoded {
				return filtered, true
			}
			return value, false
		}
	}

	// Handle slices and arrays
	if kind == reflect.Slice || kind == reflect.Array {
		if val.Len() == 0 {
			if kind == reflect.Slice {
				return []any{}, false
			}
			return value, false
		}
		// Preflight the element budget before allocating: a slice far wider
		// than the remaining budget must not pay make() for elements that would
		// only be replaced by the placeholder below.
		if val.Len() > *remaining {
			return "[FILTER_LIMIT_EXCEEDED]", true
		}
		// Check for circular reference in slice pointer
		if kind == reflect.Slice {
			ptr := val.Pointer()
			if visited[ptr] {
				return "[CIRCULAR_REFERENCE]", true
			}
			visited[ptr] = true
		}
		result := make([]any, val.Len())
		changed := false
		for i := 0; i < val.Len(); i++ {
			filtered, ch := f.filterValueRecursiveInternal("", val.Index(i).Interface(), visited, depth+1, remaining)
			result[i] = filtered
			changed = changed || ch
		}
		// An untouched container keeps its original representation:
		// the caller uses the flag to skip substitution,
		// so a clean []T stays []T instead of being rebuilt into []any.
		return result, changed
	}

	// Handle named string types: they render as their underlying text in both
	// output formats, and only the exact `string` type hit the branch above.
	if kind == reflect.String {
		s := val.String()
		filtered := f.FilterString(key, s)
		return filtered, filtered != s
	}

	// Handle maps
	if kind == reflect.Map {
		if val.IsNil() {
			return nil, false
		}
		// Preflight the element budget before allocating, same as the slice path.
		if val.Len() > *remaining {
			return "[FILTER_LIMIT_EXCEEDED]", true
		}
		// Check for circular reference in map pointer
		ptr := val.Pointer()
		if visited[ptr] {
			return "[CIRCULAR_REFERENCE]", true
		}
		visited[ptr] = true
		result := make(map[string]any, val.Len())
		changed := false
		for _, mapKey := range val.MapKeys() {
			keyStr := internal.MapKeyToString(mapKey)
			// The key itself is emitted verbatim as a JSON member name, so a
			// secret used as a map key must be swept like any value. Clean keys
			// return unchanged and cost only the pre-gate scan.
			if ks := f.FilterString("", keyStr); ks != keyStr {
				keyStr = ks
				changed = true
			}
			mapValue := val.MapIndex(mapKey).Interface()
			filtered, ch := f.filterValueRecursiveInternal(keyStr, mapValue, visited, depth+1, remaining)
			result[keyStr] = filtered
			changed = changed || ch
		}
		return result, changed
	}

	// Handle structs
	if kind == reflect.Struct {
		// Fast path: return well-known types as-is before decomposing into fields. Without this,
		// time.Time (all unexported fields) becomes map[string]any{},
		// and types implementing fmt.Stringer/error get decomposed instead of using their canonical string representation.
		if val.CanInterface() {
			iface := val.Interface()
			switch v := iface.(type) {
			case time.Time:
				return v, false
			case time.Duration:
				return v, false
			case fmt.Stringer:
				// SEC-003: user String() method — called through the panic-safe helper.
				// A bare call that panicked would unwind to FilterValueRecursive's coarse recover,
				// whose fallback returns the ENTIRE structure unfiltered (fail-open:
				// even password-keyed fields would bypass redaction).
				// The helper degrades to a placeholder instead.
				//
				// The rendered string is pattern-filtered like a plain string field:
				// String()/Error() output can carry exactly the shapes the value
				// patterns match (a DSN-bearing error, a Stringer config dump), and
				// this fast path was the one value shape that skipped the sweep.
				// changed mirrors the string branch (copy-on-write: an untouched
				// rendering must not fire HookOnFilter/audit as a redaction).
				s := internal.SafeStringerString(v)
				filtered := f.FilterString(key, s)
				return filtered, filtered != s
			case error:
				if v != nil {
					s := internal.SafeErrorString(v)
					filtered := f.FilterString(key, s)
					return filtered, filtered != s
				}
				return nil, false
			}
		}

		result := make(map[string]any)
		changed := false
		typ := val.Type()
		for i := 0; i < val.NumField(); i++ {
			field := val.Field(i)
			fieldType := typ.Field(i)

			// Skip unexported fields and json-tag drop markers ("-," form),
			// keeping walked output aligned with what encoding/json emits.
			if !field.CanInterface() || internal.JSONFieldDropped(fieldType) {
				continue
			}

			fieldName := internal.JSONFieldName(fieldType)

			filtered, ch := f.filterValueRecursiveInternal(fieldName, field.Interface(), visited, depth+1, remaining)
			result[fieldName] = filtered
			changed = changed || ch
		}
		return result, changed
	}

	// Non-container kinds reached here are named scalar types (int/float/bool/
	// complex kind under a defined type). When they carry a String() method,
	// rendering goes through it, so sweep that rendering like any other text.
	if _, ok := value.(fmt.Stringer); ok {
		if val.CanInterface() {
			s := internal.SafeStringerString(value.(fmt.Stringer))
			filtered := f.FilterString(key, s)
			return filtered, filtered != s
		}
	}

	// For other types, return as-is
	return value, false
}

// ============================================================================
// Rate Limiting (public configuration)
// ============================================================================

// RateLimitConfig configures rate limiting for the logger (flood protection):
// a fixed per-second budget for messages and bytes, plus a burst allowance,
// refilled once per wall-clock second. Zero values disable the corresponding limit.
// It is an alias of the internal configuration type so callers can construct it directly,
// matching the JSONOptions alias pattern in config.go.
//
// Example:
//
//	cfg := dd.DefaultConfig()
//	cfg.Security.RateLimitConfig = dd.DefaultRateLimitConfig()
//	cfg.Security.RateLimitConfig.MaxMessagesPerSecond = 1000
type RateLimitConfig = internal.RateLimitConfig

// RateLimitStrategy defines how over-limit log messages are handled.
type RateLimitStrategy = internal.RateLimitStrategy

const (
	// RateLimitStrategyDrop drops messages when the rate limit is exceeded (default).
	RateLimitStrategyDrop = internal.RateLimitStrategyDrop
	// RateLimitStrategySample keeps 1 in SamplingRate messages when rate limited.
	RateLimitStrategySample = internal.RateLimitStrategySample
	// RateLimitStrategyThrottle is accepted for API completeness; the logger never blocks,
	// so it currently behaves like RateLimitStrategyDrop.
	RateLimitStrategyThrottle = internal.RateLimitStrategyThrottle
)

// DefaultRateLimitConfig returns a RateLimitConfig with sensible defaults:
// 10,000 messages/second, 10MB/second, a burst allowance of 1,000 messages,
// drop strategy, and a 1-in-100 sampling rate (used by the Sample strategy).
func DefaultRateLimitConfig() *RateLimitConfig {
	return internal.DefaultRateLimitConfig()
}

// SecurityConfig configures security features for the logger.
type SecurityConfig struct {
	// MaxMessageSize is the maximum allowed log message size in bytes.
	// Messages exceeding this limit are truncated. Zero means no limit.
	MaxMessageSize int
	// MaxWriters is the maximum number of output writers allowed.
	// NOTE: this field is currently informational —
	// writer limits are enforced against the fixed package cap of 100, not against this value.
	// Configuring a lower MaxWriters does NOT cause AddWriter to fail earlier.
	// See ErrMaxWritersExceeded on Logger.AddWriter.
	MaxWriters int
	// SensitiveFilter is the filter used to redact sensitive data from log output.
	// A nil filter disables sensitive data filtering.
	SensitiveFilter *SensitiveDataFilter
	// RateLimitConfig configures rate limiting to prevent log flooding.
	// A nil value disables rate limiting. Start from DefaultRateLimitConfig()
	// and adjust the fields:
	//
	//	cfg.Security.RateLimitConfig = dd.DefaultRateLimitConfig()
	//	cfg.Security.RateLimitConfig.MaxMessagesPerSecond = 1000
	//
	// When set, over-limit messages are dropped (or sampled) on the log path,
	// and a RATE_LIMIT_EXCEEDED audit event is emitted if audit logging is configured (Config.Audit).
	RateLimitConfig *RateLimitConfig
}

// SecurityLevel defines the security level for the logger.
// Higher levels provide more protection but may impact performance.
type SecurityLevel int

const (
	// SecurityLevelDevelopment provides minimal security for development.
	// SecurityConfigForLevel returns a config with no sensitive data filtering.
	// Use only in local development environments.
	SecurityLevelDevelopment SecurityLevel = iota

	// SecurityLevelBasic provides basic security for non-production environments.
	// SecurityConfigForLevel returns basic sensitive data filtering (passwords,
	// API keys, credit cards). Suitable for staging and testing environments.
	SecurityLevelBasic

	// SecurityLevelStandard provides standard security for production.
	// SecurityConfigForLevel returns the full built-in sensitive data filter (all standard patterns:
	// credentials, keys, cards, emails, IPs, ...).
	//
	// NOTE: the level only selects the sensitive data filter.
	// Rate limiting (SecurityConfig.RateLimitConfig), audit logging (Config.Audit),
	// and log integrity (Config.Audit.IntegritySigner) are separate settings —
	// none are enabled by this preset; configure them explicitly when needed.
	SecurityLevelStandard

	// SecurityLevelStrict provides enhanced security for sensitive environments.
	// SecurityConfigForLevel returns the full filter plus confidential/internal-identifier patterns.
	// Rate limiting, audit logging, and integrity signing are separate (see SecurityLevelStandard NOTE).
	SecurityLevelStrict

	// SecurityLevelParanoid provides maximum security for high-risk environments.
	// SecurityConfigForLevel returns the full filter plus broad extra patterns:
	// IDs, financial amounts, UUIDs.
	// Rate limiting, audit logging, and integrity signing are separate (see SecurityLevelStandard NOTE).
	// For healthcare (HIPAA), financial (PCI-DSS), or government systems,
	// consider the HealthcareConfig/FinancialConfig/GovernmentConfig presets.
	SecurityLevelParanoid
)

// String returns the string representation of the security level.
func (l SecurityLevel) String() string {
	switch l {
	case SecurityLevelDevelopment:
		return "Development"
	case SecurityLevelBasic:
		return "Basic"
	case SecurityLevelStandard:
		return "Standard"
	case SecurityLevelStrict:
		return "Strict"
	case SecurityLevelParanoid:
		return "Paranoid"
	default:
		return "Unknown"
	}
}

// SecurityConfigForLevel returns a SecurityConfig configured for the specified security level,
// chosen for the deployment environment.
func SecurityConfigForLevel(level SecurityLevel) *SecurityConfig {
	switch level {
	case SecurityLevelDevelopment:
		return &SecurityConfig{
			MaxMessageSize:  maxMessageSize,
			MaxWriters:      maxWriterCount,
			SensitiveFilter: nil, // No filtering
		}

	case SecurityLevelBasic:
		return &SecurityConfig{
			MaxMessageSize:  maxMessageSize,
			MaxWriters:      maxWriterCount,
			SensitiveFilter: newBasicSensitiveDataFilter(),
		}

	case SecurityLevelStandard:
		return &SecurityConfig{
			MaxMessageSize:  maxMessageSize,
			MaxWriters:      maxWriterCount,
			SensitiveFilter: NewSensitiveDataFilter(),
		}

	case SecurityLevelStrict:
		filter := newSensitiveDataFilterWithExtras(strictExtraCompiled)
		return &SecurityConfig{
			MaxMessageSize:  maxMessageSize,
			MaxWriters:      maxWriterCount,
			SensitiveFilter: filter,
		}

	case SecurityLevelParanoid:
		filter := newSensitiveDataFilterWithExtras(paranoidExtraCompiled)
		return &SecurityConfig{
			MaxMessageSize:  maxMessageSize,
			MaxWriters:      maxWriterCount,
			SensitiveFilter: filter,
		}

	default:
		return DefaultSecurityConfig()
	}
}

// Clone creates a copy of the SecurityConfig.
//
// Deep copy:
//   - SensitiveFilter (via SensitiveDataFilter.clone(), unexported)
//
// Returns nil if the receiver is nil.
func (sc *SecurityConfig) Clone() *SecurityConfig {
	if sc == nil {
		return nil
	}

	clone := &SecurityConfig{
		MaxMessageSize: sc.MaxMessageSize,
		MaxWriters:     sc.MaxWriters,
	}
	if sc.SensitiveFilter != nil {
		clone.SensitiveFilter = sc.SensitiveFilter.clone()
	}
	if sc.RateLimitConfig != nil {
		clone.RateLimitConfig = sc.RateLimitConfig.Clone()
	}
	return clone
}

func newBasicSensitiveDataFilter() *SensitiveDataFilter {
	internal.InitPatterns()
	return newSensitiveDataFilterWithPatterns(internal.CompiledBasicPatterns, internal.BasicPatternGates, defaultFilterTimeout)
}

// DefaultSecurityConfig returns a security config with basic sensitive data filtering enabled:
// out-of-the-box protection for common sensitive data like passwords, API keys,
// credit cards, and phone numbers.
//
// This is the same filter SecurityConfigForLevel(SecurityLevelBasic) selects:
// a floor for production use, though SecurityLevelStandard (or higher) is
// recommended where credentials beyond the basic set matter.
// For development environments where performance is critical and data sensitivity is low,
// consider using SecurityConfigForLevel(SecurityLevelDevelopment) instead.
func DefaultSecurityConfig() *SecurityConfig {
	return &SecurityConfig{
		MaxMessageSize:  maxMessageSize,
		MaxWriters:      maxWriterCount,
		SensitiveFilter: newBasicSensitiveDataFilter(),
	}
}

// HealthcareConfig returns a security config optimized for HIPAA compliance:
// all SecurityConfigForLevel(SecurityLevelStandard) patterns plus healthcare-specific patterns:
//   - ICD-10 diagnosis codes (with medical context)
//   - Medical Record Numbers (MRN), patient IDs, health records (context-keyed)
//   - Health Insurance Claim Numbers (HICN: 9 digits + 1-2 trailing letters)
//   - patient_identifier / patient_code fields (context-keyed)
//
// Use this configuration for applications handling Protected Health Information (PHI)
// in healthcare, medical, and insurance environments.
func HealthcareConfig() *SecurityConfig {
	filter := newSensitiveDataFilterWithExtras(healthcareExtraCompiled)
	return &SecurityConfig{
		MaxMessageSize:  maxMessageSize,
		MaxWriters:      maxWriterCount,
		SensitiveFilter: filter,
	}
}

// FinancialConfig returns a security config optimized for PCI-DSS compliance:
// all SecurityConfigForLevel(SecurityLevelStandard) patterns plus financial-specific patterns:
//   - SWIFT/BIC codes
//   - IBAN (International Bank Account Numbers)
//   - CVV/CVC security codes
//   - Bank account numbers (8-17 digits, context-keyed)
//   - ABA routing numbers (9 digits, context-keyed)
//
// Use this configuration for applications in banking, payment processing,
// fintech, and other financial services environments.
func FinancialConfig() *SecurityConfig {
	filter := newSensitiveDataFilterWithExtras(financialExtraCompiled)
	return &SecurityConfig{
		MaxMessageSize:  maxMessageSize,
		MaxWriters:      maxWriterCount,
		SensitiveFilter: filter,
	}
}

// GovernmentConfig returns a security config optimized for government and public sector:
// all SecurityConfigForLevel(SecurityLevelStandard) patterns plus government-specific patterns:
//   - US Passport numbers
//   - US Driver's License numbers
//   - US Tax ID / EIN
//   - UK National Insurance Numbers
//   - Canadian Social Insurance Numbers
//
// Use this configuration for applications in government, public sector,
// defense, and regulated identity management environments.
func GovernmentConfig() *SecurityConfig {
	filter := newSensitiveDataFilterWithExtras(governmentExtraCompiled)
	return &SecurityConfig{
		MaxMessageSize:  maxMessageSize,
		MaxWriters:      maxWriterCount,
		SensitiveFilter: filter,
	}
}
