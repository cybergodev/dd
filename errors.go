package dd

import (
	"errors"
	"fmt"
	"io"
)

// Error codes for structured error handling.
// These exist for callers that CONSTRUCT LoggerError themselves; see LoggerError for details.
const (
	errCodeNilConfig          = "NIL_CONFIG"
	errCodeNilWriter          = "NIL_WRITER"
	errCodeNilFilter          = "NIL_FILTER"
	errCodeNilHook            = "NIL_HOOK"
	errCodeNilExtractor       = "NIL_EXTRACTOR"
	errCodeLoggerClosed       = "LOGGER_CLOSED"
	errCodeWriterNotFound     = "WRITER_NOT_FOUND"
	errCodeInvalidLevel       = "INVALID_LEVEL"
	errCodeInvalidFormat      = "INVALID_FORMAT"
	errCodeMaxWritersExceeded = "MAX_WRITERS_EXCEEDED"
	errCodeEmptyFilePath      = "EMPTY_FILE_PATH"
	errCodePathTooLong        = "PATH_TOO_LONG"
	errCodePathTraversal      = "PATH_TRAVERSAL"
	errCodeNullByte           = "NULL_BYTE"
	errCodeInvalidPath        = "INVALID_PATH"
	errCodeSymlinkNotAllowed  = "SYMLINK_NOT_ALLOWED"
	errCodeHardlinkNotAllowed = "HARDLINK_NOT_ALLOWED"
	errCodeOverlongEncoding   = "OVERLONG_ENCODING"
	errCodeMaxSizeExceeded    = "MAX_SIZE_EXCEEDED"
	errCodeMaxBackupsExceeded = "MAX_BACKUPS_EXCEEDED"
	errCodeBufferSizeTooLarge = "BUFFER_SIZE_TOO_LARGE"
	errCodeInvalidPattern     = "INVALID_PATTERN"
	errCodeEmptyPattern       = "EMPTY_PATTERN"
	errCodePatternTooLong     = "PATTERN_TOO_LONG"
	errCodeReDoSPattern       = "REDOS_PATTERN"
	errCodePatternFailed      = "PATTERN_FAILED"
	errCodeConfigValidation   = "CONFIG_VALIDATION"
	errCodeWriterAdd          = "WRITER_ADD"
	errCodeMultipleConfigs    = "MULTIPLE_CONFIGS"
	errCodeNilMultiWriter     = "NIL_MULTIWRITER"
)

// LoggerError represents a structured error with additional context.
// It implements error, Unwrap(), and Is() interfaces for fine-grained error matching.
//
// LoggerError is a caller-facing construction kit, not the library's error format:
// errors returned by New() and the runtime methods are plain sentinel-wrapped errors,
// so errors.As against *LoggerError will not match them — use errors.Is(err, dd.ErrXxx) for those.
//
// Example usage (for errors your own wrappers produce):
//
//	err := &dd.LoggerError{Code: "CUSTOM_CODE", Message: "widget failed", Cause: cause}
//	var loggerErr *dd.LoggerError
//	if errors.As(err, &loggerErr) {
//	    fmt.Printf("Error code: %s\n", loggerErr.Code)
//	    fmt.Printf("Context: %v\n", loggerErr.Context)
//	}
type LoggerError struct {
	Code    string         // Machine-readable error code (e.g., "INVALID_LEVEL")
	Message string         // Human-readable message
	Cause   error          // Underlying error (for wrapping)
	Context map[string]any // Additional context for debugging
}

// Error implements the error interface.
func (e *LoggerError) Error() string {
	if e == nil {
		return "<nil LoggerError>"
	}
	if e.Cause != nil {
		return fmt.Sprintf("[%s] %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

// Unwrap returns the underlying cause for use with errors.Is() and errors.As().
func (e *LoggerError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// errorCodeToSentinel maps error codes to their corresponding sentinel errors.
var errorCodeToSentinel = map[string]error{
	errCodeNilConfig:          ErrNilConfig,
	errCodeNilWriter:          ErrNilWriter,
	errCodeNilFilter:          ErrNilFilter,
	errCodeNilHook:            ErrNilHook,
	errCodeNilExtractor:       ErrNilExtractor,
	errCodeLoggerClosed:       ErrLoggerClosed,
	errCodeWriterNotFound:     ErrWriterNotFound,
	errCodeInvalidLevel:       ErrInvalidLevel,
	errCodeInvalidFormat:      ErrInvalidFormat,
	errCodeMaxWritersExceeded: ErrMaxWritersExceeded,
	errCodeEmptyFilePath:      ErrEmptyFilePath,
	errCodePathTooLong:        ErrPathTooLong,
	errCodePathTraversal:      ErrPathTraversal,
	errCodeNullByte:           ErrNullByte,
	errCodeInvalidPath:        ErrInvalidPath,
	errCodeSymlinkNotAllowed:  ErrSymlinkNotAllowed,
	errCodeHardlinkNotAllowed: ErrHardlinkNotAllowed,
	errCodeOverlongEncoding:   ErrOverlongEncoding,
	errCodeMaxSizeExceeded:    ErrMaxSizeExceeded,
	errCodeMaxBackupsExceeded: ErrMaxBackupsExceeded,
	errCodeBufferSizeTooLarge: ErrBufferSizeTooLarge,
	errCodeInvalidPattern:     ErrInvalidPattern,
	errCodeEmptyPattern:       ErrEmptyPattern,
	errCodePatternTooLong:     ErrPatternTooLong,
	errCodeReDoSPattern:       ErrReDoSPattern,
	errCodePatternFailed:      ErrPatternFailed,
	errCodeConfigValidation:   ErrConfigValidation,
	errCodeWriterAdd:          ErrWriterAdd,
	errCodeMultipleConfigs:    ErrMultipleConfigs,
	errCodeNilMultiWriter:     ErrNilMultiWriter,
}

// Is enables a LoggerError to match its corresponding sentinel error via errors.Is().
func (e *LoggerError) Is(target error) bool {
	if e == nil {
		return false
	}
	if sentinel, ok := errorCodeToSentinel[e.Code]; ok {
		return target == sentinel
	}
	return false
}

// WithContext returns a new LoggerError with the given key-value pair added to the context.
// A nil receiver returns nil.
func (e *LoggerError) WithContext(key string, value any) *LoggerError {
	if e == nil {
		return nil
	}
	newContext := make(map[string]any, len(e.Context)+1)
	for k, v := range e.Context {
		newContext[k] = v
	}
	newContext[key] = value
	return &LoggerError{
		Code:    e.Code,
		Message: e.Message,
		Cause:   e.Cause,
		Context: newContext,
	}
}

// WithField is an alias for WithContext that adds a field to the LoggerError context.
func (e *LoggerError) WithField(key string, value any) *LoggerError {
	return e.WithContext(key, value)
}

// Sentinel errors for backward compatibility; match with errors.Is.
var (
	// ErrNilConfig is a legacy sentinel retained for compatibility; current APIs do not return it.
	// It still matches LoggerError values carrying the NIL_CONFIG code via errors.Is.
	ErrNilConfig = errors.New("config cannot be nil")
	// ErrNilWriter is returned when a nil io.Writer is added or used to construct a writer.
	ErrNilWriter = errors.New("writer cannot be nil")
	// ErrNilFilter is returned by SensitiveDataFilter methods called on a nil filter.
	ErrNilFilter = errors.New("filter cannot be nil")
	// ErrNilLogger is returned by Logger configuration methods called on a nil logger.
	ErrNilLogger = errors.New("logger cannot be nil")
	// ErrNilHook is returned by AddHook when the hook is nil.
	ErrNilHook = errors.New("hook cannot be nil")
	// ErrNilExtractor is returned by AddContextExtractor when the extractor is nil.
	ErrNilExtractor = errors.New("context extractor cannot be nil")
	// ErrLoggerClosed is returned by Logger methods called after the logger has been closed.
	ErrLoggerClosed = errors.New("logger is closed")
	// ErrWriterNotFound is returned by RemoveWriter when the writer is not registered.
	ErrWriterNotFound = errors.New("writer not found")
	// ErrInvalidLevel is returned when a level is outside the valid range [LevelDebug, LevelFatal].
	ErrInvalidLevel = errors.New("invalid log level")
	// ErrInvalidFormat is returned when Config.Format is not FormatText or FormatJSON.
	ErrInvalidFormat = errors.New("invalid log format")
	// ErrMaxWritersExceeded is returned when the writer count exceeds the 100-writer cap.
	ErrMaxWritersExceeded = errors.New("maximum writer count exceeded")
	// ErrEmptyFilePath is returned when a file output target has an empty path.
	ErrEmptyFilePath = errors.New("file path cannot be empty")
	// ErrPathTooLong is returned when a file path exceeds 4096 bytes.
	ErrPathTooLong = errors.New("file path too long")
	// ErrPathTraversal is returned when a file path contains directory traversal sequences.
	ErrPathTraversal = errors.New("path traversal detected")
	// ErrNullByte is returned when a file path contains a null byte.
	ErrNullByte = errors.New("null byte in input")
	// ErrInvalidPath is returned when a file path is otherwise invalid.
	ErrInvalidPath = errors.New("invalid file path")
	// ErrSymlinkNotAllowed is returned when a log file path points to a symlink.
	ErrSymlinkNotAllowed = errors.New("symlinks not allowed")
	// ErrHardlinkNotAllowed is returned when a log file path points to a hardlink.
	ErrHardlinkNotAllowed = errors.New("hardlinks not allowed")
	// ErrOverlongEncoding is returned when a file path contains an overlong UTF-8 encoding.
	ErrOverlongEncoding = errors.New("UTF-8 overlong encoding detected")
	// ErrMaxSizeExceeded is returned when MaxSizeMB exceeds the 10240 MB cap.
	ErrMaxSizeExceeded = errors.New("maximum size exceeded")
	// ErrMaxBackupsExceeded is returned when MaxBackups exceeds the 1000 backup cap.
	ErrMaxBackupsExceeded = errors.New("maximum backup count exceeded")
	// ErrBufferSizeTooLarge is returned when a writer buffer size exceeds 10MB.
	ErrBufferSizeTooLarge = errors.New("buffer size too large")
	// ErrInvalidPattern is returned when a filter pattern fails to compile.
	ErrInvalidPattern = errors.New("invalid regex pattern")
	// ErrEmptyPattern is returned when a filter pattern is empty.
	ErrEmptyPattern = errors.New("pattern cannot be empty")
	// ErrPatternTooLong is returned when a filter pattern exceeds 1000 characters.
	ErrPatternTooLong = errors.New("pattern length exceeds maximum")
	// ErrReDoSPattern is returned when a filter pattern has dangerous nested quantifiers (ReDoS risk).
	ErrReDoSPattern = errors.New("pattern contains dangerous nested quantifiers that may cause ReDoS")
	// ErrPatternFailed is returned when a pattern cannot be added to a SensitiveDataFilter.
	ErrPatternFailed = errors.New("failed to add pattern")
	// ErrConfigValidation is returned when configuration validation fails.
	ErrConfigValidation = errors.New("configuration validation failed")
	// ErrWriterAdd is a legacy sentinel retained for compatibility; current APIs do not return it.
	// It still matches LoggerError values carrying the WRITER_ADD code via errors.Is.
	ErrWriterAdd = errors.New("failed to add writer")
	// ErrMultipleConfigs is returned when more than one Config is passed to New or InitDefault.
	ErrMultipleConfigs = errors.New("multiple configs provided, expected 0 or 1")
	// ErrNilMultiWriter is returned by MultiWriter methods called on a nil *MultiWriter.
	ErrNilMultiWriter = errors.New("multiwriter is nil")
)

// WriterError represents an error from a single writer in a MultiWriter.
type WriterError struct {
	Index  int       // Index of the writer in the MultiWriter
	Writer io.Writer // The writer that encountered the error
	Err    error     // The error that occurred
}

// Error implements the error interface.
func (e *WriterError) Error() string {
	if e == nil {
		return "<nil WriterError>"
	}
	if e.Err != nil {
		return fmt.Sprintf("writer[%d]: %v", e.Index, e.Err)
	}
	return fmt.Sprintf("writer[%d]: unknown error", e.Index)
}

// Unwrap returns the underlying error.
func (e *WriterError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// MultiWriterError collects errors from multiple writers.
// Returned by MultiWriter.Write() when one or more writers fail.
type MultiWriterError struct {
	Errors []WriterError // Collection of writer errors
}

// Error implements the error interface.
func (e *MultiWriterError) Error() string {
	if e == nil || len(e.Errors) == 0 {
		return ""
	}

	if len(e.Errors) == 1 {
		return e.Errors[0].Error()
	}

	msgs := make([]string, 0, len(e.Errors))
	for _, err := range e.Errors {
		msgs = append(msgs, err.Error())
	}
	return fmt.Sprintf("multiple writer errors: %v", msgs)
}

// Unwrap returns all underlying errors for use with errors.As().
// errors.Is() checks against each wrapped error.
func (e *MultiWriterError) Unwrap() []error {
	if e == nil || len(e.Errors) == 0 {
		return nil
	}

	errs := make([]error, len(e.Errors))
	for i, we := range e.Errors {
		errs[i] = we.Err
	}
	return errs
}

// HasErrors returns true if any errors were collected.
func (e *MultiWriterError) HasErrors() bool {
	return e != nil && len(e.Errors) > 0
}

// ErrorCount returns the number of errors collected.
func (e *MultiWriterError) ErrorCount() int {
	if e == nil {
		return 0
	}
	return len(e.Errors)
}

// FirstError returns the first error that occurred.
func (e *MultiWriterError) FirstError() error {
	if e == nil || len(e.Errors) == 0 {
		return nil
	}
	return &e.Errors[0]
}

// addError adds a writer error to the collection.
func (e *MultiWriterError) addError(index int, writer io.Writer, err error) {
	e.Errors = append(e.Errors, WriterError{
		Index:  index,
		Writer: writer,
		Err:    err,
	})
}
