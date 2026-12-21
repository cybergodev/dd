package internal

import (
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
)

// callerCache is a direct-mapped slot table of caller information, indexed by
// a Fibonacci hash of the frame PC with exact-PC verification on the hit path.
// Reads are a single atomic pointer load plus a uintptr compare — pprof showed
// the previous sync.Map probe at ~4% of the logging hot path, and each hit
// still replaces a per-entry runtime.Callers frame resolution. A collision
// overwrites the slot (the eviction), bounding memory at the slot count and
// keeping every lookup correct: a wrong slot never matches its stored PC.
const callerCacheSlots = 1024

var callerCacheTable [callerCacheSlots]atomic.Pointer[callerCacheEntry]

// callerCacheEntry stores cached caller information for one frame PC.
type callerCacheEntry struct {
	pc        uintptr // owning frame PC; the hit-path verification key
	file      string
	line      int
	formatted string // pre-formatted "file:line" string
	isFunnel  bool   // frame is dd's own entry funnel (entry-capture validation)
}

// callerCacheSlot returns the slot for a frame PC (Fibonacci hashing: return
// PCs cluster on small alignments, so the product's high bits are the index).
func callerCacheSlot(pc uintptr) *atomic.Pointer[callerCacheEntry] {
	idx := (uint64(pc) * 0x9E3779B97F4A7C15 >> 54) & (callerCacheSlots - 1)
	return &callerCacheTable[idx]
}

// callerPCPool pools []uintptr slices for GetCaller to reduce allocations.
// Each slice is size 1 since we only need a single PC.
var callerPCPool = sync.Pool{
	New: func() any {
		pcs := make([]uintptr, 1)
		return &pcs
	},
}

// GetCaller retrieves the caller information at the specified depth.
// Uses a cache to reduce runtime.Caller calls for repeated call sites.
func GetCaller(callerDepth int, fullPath bool) string {
	if callerDepth < 0 {
		callerDepth = 0
	}

	// Get pooled []uintptr slice (size 1)
	pcsPtr := callerPCPool.Get().(*[]uintptr)
	pcs := *pcsPtr
	defer callerPCPool.Put(pcsPtr)

	// Use runtime.Callers to get the PC for caching
	n := runtime.Callers(callerDepth+1, pcs) // +1 to skip GetCaller itself
	if n == 0 {
		return ""
	}

	return callerForPC(pcs[0], fullPath)
}

// callerForPC returns the formatted caller string for a single return program counter,
// resolving file:line through callerCacheTable.
// On a cache hit it is a single map lookup plus an allocation-free format (line numbers < 100 use smallInts).
// On a miss it resolves the frame via runtime.CallersFrames and caches the result.
//
// Shared by GetCaller and the formatter's caller resolvers so all reuse one cache with identical formatting.
func callerForPC(pc uintptr, fullPath bool) string {
	caller, _ := callerForPCLookup(pc, fullPath, false)
	return caller
}

// callerForPCValidated is callerForPC that additionally reports whether the frame is acceptable as an entry-captured caller:
// anything except dd's own entry funnel (see isFunnelSourceFile).
// The flag rides on the same cache entry, so validation is free on the (hot) cache-hit path.
func callerForPCValidated(pc uintptr, fullPath bool) (string, bool) {
	return callerForPCLookup(pc, fullPath, true)
}

// callerForPCLookup implements callerForPC and callerForPCValidated.
func callerForPCLookup(pc uintptr, fullPath, validate bool) (string, bool) {
	// Check cache first (fast path - no allocation needed):
	// one atomic load plus an exact-PC compare (see callerCacheSlot).
	slot := callerCacheSlot(pc)
	if entry := slot.Load(); entry != nil && entry.pc == pc {
		if validate && entry.isFunnel {
			return "", false
		}
		if fullPath {
			// Re-format from cached full path
			return formatCallerDirect(entry.file, entry.line), true
		}
		return entry.formatted, true
	}

	// Cache miss - resolve the single frame for this PC.
	frames := runtime.CallersFrames([]uintptr{pc})
	frame, _ := frames.Next()
	if frame.PC == 0 {
		return "", validate
	}

	// Classify the frame: dd's entry funnel or acceptable caller.
	// Used by the entry-caller capture to reject capture-shape violations,
	// (a frame from the funnel itself means the fixed skip landed too shallow);
	// harmless for plain lookups. Module-internal test and example files are NOT funnel files,
	// so in-module callers keep the fast path.
	frameIsFunnel := isFunnelSourceFile(frame.File)

	// Get base name for short path version (always cache short path)
	baseName := getBaseName(frame.File)

	// Create cache entry with pre-formatted short path and store it.
	// A concurrent writer overwrites the slot's previous occupant — that
	// overwrite IS the eviction, so there is no capacity bookkeeping at all;
	// racing inserts resolve to whichever entry lands last (both are correct
	// resolutions of the same PC).
	entry := &callerCacheEntry{
		pc:        pc,         // Hit-path verification key
		file:      frame.File, // Store full path
		line:      frame.Line,
		formatted: formatCallerDirect(baseName, frame.Line), // Pre-formatted short path
		isFunnel:  frameIsFunnel,
	}
	slot.Store(entry)

	// Return based on fullPath setting
	if validate && frameIsFunnel {
		return "", false
	}
	if fullPath {
		return formatCallerDirect(frame.File, frame.Line), true
	}
	return entry.formatted, true
}

// formatCallerDirect renders the full-path caller form (file:line). It concatenates per call —
// the pre-formatted cache entry only stores the short base-name form,
// so FullPath callers pay one allocation per line.
func formatCallerDirect(file string, line int) string {
	// Direct string concatenation is faster than builder for short strings
	return file + ":" + FormatInt(line)
}

// getBaseName extracts the base filename from a path without allocating.
// This is faster than filepath.Base for the common case.
func getBaseName(path string) string {
	// Find the last separator
	// Handle both forward and back slashes for cross-platform support
	lastSep := -1
	for i := len(path) - 1; i >= 0; i-- {
		c := path[i]
		if c == '/' || c == '\\' {
			lastSep = i
			break
		}
	}
	if lastSep >= 0 {
		return path[lastSep+1:]
	}
	return path
}

// smallInts caches string representations of small integers (0-99)
// to avoid repeated strconv.FormatInt calls for line numbers.
var smallInts = [100]string{
	"0", "1", "2", "3", "4", "5", "6", "7", "8", "9",
	"10", "11", "12", "13", "14", "15", "16", "17", "18", "19",
	"20", "21", "22", "23", "24", "25", "26", "27", "28", "29",
	"30", "31", "32", "33", "34", "35", "36", "37", "38", "39",
	"40", "41", "42", "43", "44", "45", "46", "47", "48", "49",
	"50", "51", "52", "53", "54", "55", "56", "57", "58", "59",
	"60", "61", "62", "63", "64", "65", "66", "67", "68", "69",
	"70", "71", "72", "73", "74", "75", "76", "77", "78", "79",
	"80", "81", "82", "83", "84", "85", "86", "87", "88", "89",
	"90", "91", "92", "93", "94", "95", "96", "97", "98", "99",
}

// FormatInt formats an integer to string using cached values for small integers.
func FormatInt(n int) string {
	if n >= 0 && n < 100 {
		return smallInts[n]
	}
	return strconv.FormatInt(int64(n), 10)
}
