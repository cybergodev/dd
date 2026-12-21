package dd

import (
	"time"

	"github.com/cybergodev/dd/internal"
)

// LogFormat defines the output format for log messages.
type LogFormat = internal.LogFormat

const (
	// FormatText outputs log messages in human-readable text format.
	FormatText LogFormat = internal.LogFormatText
	// FormatJSON outputs log messages as structured JSON objects.
	FormatJSON LogFormat = internal.LogFormatJSON
)

const (
	// defaultCallerDepth is the base caller depth handed to the formatter's fallback resolver,
	// which is the ResolveCaller -> GetCaller pair.
	// The hot path uses internal.EntryCaller at entry dispatch with fixed skip and no depth arithmetic;
	// it only matters for depth-based fallback recovery from a violated capture frame shape.
	defaultCallerDepth = 3

	// entryCallerDepth is the extra caller depth LoggerEntry paths add on top of defaultCallerDepth.
	// It serves the formatter's fallback resolver —
	// the entry funnel (entry dispatch -> logFiltered -> logCoreWithDepth)
	// carries more stack layers than the (*Logger) funnels.
	// The entry-site capture itself uses the same fixed skip for both layers.
	entryCallerDepth = 2
)

const (
	// maxPathLength limits file paths to 4096 bytes (POSIX PATH_MAX).
	// Prevents path traversal attacks and memory exhaustion from malicious paths.
	maxPathLength = 4096

	// maxMessageSize limits formatted log messages to 5MB,
	// preventing memory exhaustion while allowing substantial content,
	// such as stack traces with context.
	maxMessageSize = 5 * 1024 * 1024

	// maxInputLength limits input for sensitive data filtering to 256KB.
	// Beyond this size, filtering becomes CPU-intensive.
	// The boundary-aware truncation ensures sensitive data is still detected at the edges.
	maxInputLength = 256 * 1024

	// maxWriterCount limits concurrent writers to 100,
	// preventing resource exhaustion from misconfigured loggers,
	// while allowing reasonable multi-output scenarios (file + stdout + network).
	maxWriterCount = 100

	// maxPatternLength limits regex patterns to 1000 characters.
	// Longer patterns are rarely needed and may indicate ReDoS attempts.
	maxPatternLength = 1000

	// maxQuantifierRange limits regex quantifier ranges (e.g., {1,1000}).
	// Prevents ReDoS attacks with patterns like (a{1,1000000})+.
	maxQuantifierRange = 1000

	// maxRecursionDepth limits recursive filtering of nested structures.
	// Prevents stack overflow from deeply nested or circular data.
	maxRecursionDepth = 100

	// maxFilterElements limits total elements processed during recursive filtering.
	// Prevents resource exhaustion from structures with many fields/slice elements.
	maxFilterElements = 10000
)

const (
	// maxBackupCount limits the number of backup files to retain.
	// This prevents disk exhaustion from excessive log file accumulation.
	maxBackupCount = 1000

	// maxFileSizeMB limits the maximum size of a single log file to 10GB.
	// Files larger than this will trigger rotation.
	maxFileSizeMB = 10240
)

const (
	// DefaultMaxSizeMB is the default maximum log file size in megabytes before rotation.
	DefaultMaxSizeMB = 100
	// DefaultMaxBackups is the default maximum number of rotated backup files to retain.
	DefaultMaxBackups = 10
	// DefaultMaxAge is the default maximum age for backup files before cleanup.
	DefaultMaxAge       = 30 * 24 * time.Hour
	defaultBufferSizeKB = 1
	maxBufferSizeKB     = 10 * 1024
	autoFlushThreshold  = 2
	autoFlushInterval   = 100 * time.Millisecond
)

// File system permission constants.
const (
	// dirPermissions is the permission mode for creating directories (rwx------).
	dirPermissions = 0700
)

// FilePermissions (0600) for log files is defined in internal/rotation.go.

const (
	// defaultFilterTimeout is the maximum time for sensitive data filtering.
	// This timeout protects against ReDoS attacks — Regular Expression Denial of Service —
	// on malicious input with complex regex patterns.
	// 50ms provides reasonable protection while allowing thorough filtering.
	defaultFilterTimeout = 50 * time.Millisecond

	// emptyFilterTimeout is used for filters with no patterns.
	// Shorter timeout since minimal processing is needed.
	emptyFilterTimeout = 10 * time.Millisecond

	// maxConcurrentFilters limits concurrent regex filtering goroutines.
	// Prevents resource exhaustion in high-concurrency scenarios.
	maxConcurrentFilters = 100

	// filterMediumInputThreshold is the input size threshold for synchronous chunked processing.
	// Inputs between fastPathThreshold and this value use synchronous chunked processing.
	// Inputs larger than this use async processing with timeout protection.
	filterMediumInputThreshold = 100 * fastPathThreshold // 10KB

	// filterDirectProcessThreshold is the maximum input size for direct processing,
	// without match-walking during timeout-protected filtering.
	filterDirectProcessThreshold = 32 * 1024 // 32KB
)

const (
	// DefaultTimeFormat is the default timestamp format (ISO 8601 with timezone).
	DefaultTimeFormat = "2006-01-02T15:04:05Z07:00"
	devTimeFormat     = "15:04:05.000"
)

const (
	// defaultFatalFlushTimeout is the maximum time to wait for logger flush during fatal log handling,
	// so the program can exit even if the underlying writer is blocked or unresponsive.
	defaultFatalFlushTimeout = 5 * time.Second

	// defaultLoggerCloseDelay is the delay before closing an old logger,
	// when SetDefault() is called with a new logger,
	// letting in-flight log operations complete before the old logger is closed.
	defaultLoggerCloseDelay = 100 * time.Millisecond
)

const (
	defaultJSONIndent = "  "
	// fastPathThreshold is the input length threshold (bytes)
	// below which regex filtering skips chunking and timeout protection.
	// Small inputs are processed directly for better performance.
	fastPathThreshold = 100

	// boundaryCheckSize is the boundary region size checked for sensitive data during truncation,
	// so patterns spanning the truncation boundary are still detected and redacted.
	// Set to 512 to cover most sensitive data patterns (credit cards, SSNs, API keys, etc.)
	boundaryCheckSize = 512

	// boundaryLookahead caps how far past the truncation point the boundary scan may read.
	// It must cover the longest single-pattern match straddling the cut (a PEM key block is ~4KB),
	// while bounding the truncation-time regex scan to a fixed-size window.
	boundaryLookahead = 4096
)

const (
	// debugVisualizationDepth is the caller depth for debug visualization functions.
	// Units follow GetCaller, not raw runtime frames: N = the Nth frame ABOVE
	// GetCaller itself (1 = GetCaller's direct caller). With 2, the reported
	// caller is the visualization helper's caller — i.e. user code.
	debugVisualizationDepth = 2
)

// DefaultLogPath is a conventional log file path ("logs/app.log"),
// provided as a convenience constant for callers configuring file output:
//
//	cfg.Targets = []dd.OutputTarget{dd.FileOutput(dd.DefaultLogPath)}
//
// No configuration uses it implicitly — file targets always require an explicit path.
const DefaultLogPath = "logs/app.log"
