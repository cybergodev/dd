package dd

import (
	"fmt"
	"io"
	"os"

	"github.com/cybergodev/dd/internal"
)

// internalConfig is used internally to create a logger.
// It holds processed configuration ready for logger initialization.
type internalConfig struct {
	level             LogLevel
	format            LogFormat
	timeFormat        string
	includeTime       bool
	includeLevel      bool
	fullPath          bool
	dynamicCaller     bool
	writers           []io.Writer
	json              *JSONOptions
	securityConfig    *SecurityConfig
	fieldValidation   *FieldValidationConfig
	fatalHandler      FatalHandler
	writeErrorHandler WriteErrorHandler
	levelResolver     LevelResolver
	contextExtractors []ContextExtractor
	hooks             *HookRegistry
	sampling          *SamplingConfig
	auditConfig       *AuditConfig
}

// build creates a new Logger from the configuration.
// This is an internal method used by dd.New().
func (c Config) build() (*Logger, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}

	// Build internal config from the shared mapping.
	// Every Config field is carried over in lock-step with Default()'s fallback path.
	loggerConfig := c.toInternalConfig()

	// Collect writers from Targets
	var writers []io.Writer
	if len(c.Targets) > 0 {
		for _, t := range c.Targets {
			w, err := t.resolve()
			if err != nil {
				// Close writers already resolved before failing:
				// file targets own real resources (open file handles,
				// cleanup/compression goroutines) that would otherwise leak for the lifetime of the process —
				// and a failed New() is exactly the kind of error a config-driven caller retries in a loop.
				// Best-effort: teardown cannot act on individual close errors.
				// Mirrors the AddWriter-failure cleanup in newFromInternalConfig.
				for _, resolved := range writers {
					_ = closeWriter(resolved) // best-effort cleanup
				}
				return nil, err
			}
			if w != nil {
				writers = append(writers, w)
			}
		}
	}

	// Default to stdout if no writers configured
	if len(writers) == 0 {
		writers = []io.Writer{defaultOutput}
	}

	loggerConfig.writers = writers

	return newFromInternalConfig(loggerConfig)
}

// toInternalConfig maps the public Config onto the internalConfig struct for newFromInternalConfig.
// It performs only the non-failing field copy and JSON option normalization;
// validation and writer resolution stay in build().
//
// Centralizing this mapping in one place keeps the field sets identical:
// Default()'s fallback logger is built through the same copy as the normal path,
// so a newly added internalConfig field can never be silently dropped by one path and not the other.
// Callers that need a specific writer set (e.g. the stderr fallback)
// override .writers after calling this.
func (c Config) toInternalConfig() *internalConfig {
	timeFormat := c.TimeFormat
	if c.IncludeTime && timeFormat == "" {
		// time.Format("") yields an empty string,
		// so IncludeTime with no TimeFormat would silently emit a blank timestamp (plus separator);
		// default it instead. The zero Config is unaffected (IncludeTime false there).
		timeFormat = DefaultTimeFormat
	}
	ic := &internalConfig{
		level:             c.Level,
		format:            c.Format,
		timeFormat:        timeFormat,
		includeTime:       c.IncludeTime,
		includeLevel:      c.IncludeLevel,
		fullPath:          c.FullPath,
		dynamicCaller:     c.DynamicCaller,
		securityConfig:    c.Security,
		fieldValidation:   c.FieldValidation,
		fatalHandler:      c.FatalHandler,
		writeErrorHandler: c.WriteErrorHandler,
		levelResolver:     c.LevelResolver,
		contextExtractors: c.ContextExtractors,
		hooks:             c.Hooks,
		sampling:          c.Sampling,
		auditConfig:       c.Audit,
	}

	// Handle JSON options
	if c.Format == FormatJSON && c.JSON != nil {
		ic.json = c.JSON
	} else if c.Format == FormatJSON {
		ic.json = DefaultJSONOptions()
	}

	return ic
}

// resolve converts an OutputTarget to an io.Writer.
func (t OutputTarget) resolve() (io.Writer, error) {
	switch t.Type {
	case OutputConsole:
		return os.Stdout, nil
	case OutputFile:
		if t.Path == "" {
			return nil, ErrEmptyFilePath
		}
		return NewFileWriter(t.Path, FileWriterConfig{
			MaxSizeMB:  t.MaxSizeMB,
			MaxBackups: t.MaxBackups,
			MaxAge:     t.MaxAge,
			Compress:   t.Compress,
			Sync:       t.Sync,
		})
	case OutputCustom:
		if t.Writer == nil {
			return nil, ErrNilWriter
		}
		return t.Writer, nil
	default:
		return nil, fmt.Errorf("%w: unknown output type: %d", ErrConfigValidation, t.Type)
	}
}

// Validate validates the configuration and returns an error if any field is invalid.
// Call this before passing a Config to New() to catch configuration errors early.
func (c Config) Validate() error {
	// Validate log level
	if c.Level < LevelDebug || c.Level > LevelFatal {
		return fmt.Errorf("%w: %d (valid range: %d-%d)", ErrInvalidLevel, c.Level, LevelDebug, LevelFatal)
	}

	// Validate format
	if c.Format != FormatText && c.Format != FormatJSON {
		return fmt.Errorf("%w: %d (valid: %d=Text, %d=JSON)", ErrInvalidFormat, c.Format, FormatText, FormatJSON)
	}

	// Validate time format
	if c.IncludeTime && c.TimeFormat != "" {
		if err := internal.ValidateTimeFormat(c.TimeFormat); err != nil {
			return err
		}
	}

	// Count total writers
	writerCount := len(c.Targets)

	// Validate writer count
	if writerCount > maxWriterCount {
		return fmt.Errorf("%w: %d writers configured, maximum is %d", ErrMaxWritersExceeded, writerCount, maxWriterCount)
	}

	// Validate Targets
	for _, t := range c.Targets {
		// Unknown types must fail here, not only in New():
		// Validate promises to catch configuration errors early,
		// before New() has opened any output resources.
		if t.Type != OutputConsole && t.Type != OutputFile && t.Type != OutputCustom {
			return fmt.Errorf("%w: unknown output type %d (valid: %d=Console, %d=File, %d=Custom)",
				ErrConfigValidation, t.Type, OutputConsole, OutputFile, OutputCustom)
		}
		if t.Type == OutputCustom && t.Writer == nil {
			// Wrapped with the sentinel so Validate and resolve() report the same matchable error for this misuse.
			return fmt.Errorf("OutputTarget with OutputCustom type: %w", ErrNilWriter)
		}
		if t.Type == OutputFile && t.Path == "" {
			return fmt.Errorf("OutputTarget with OutputFile type: %w", ErrEmptyFilePath)
		}
	}

	// Validate audit configuration so an invalid Audit config fails at New()
	// instead of being silently dropped when the audit logger is created.
	if c.Audit != nil {
		if err := c.Audit.Validate(); err != nil {
			return fmt.Errorf("invalid audit config: %w", err)
		}
	}

	// Validate JSON field-name uniqueness after default-filling: two members
	// resolving to the same name emit duplicate JSON keys — strict consumers
	// reject the line and lenient ones drop one of the values silently.
	if c.JSON != nil {
		names := internal.MergeWithDefaults(c.JSON.FieldNames)
		values := []string{names.Timestamp, names.Level, names.Caller, names.Message, names.Fields}
		seen := make(map[string]struct{}, len(values))
		for _, n := range values {
			if _, dup := seen[n]; dup {
				return fmt.Errorf("%w: duplicate JSON field name %q", ErrConfigValidation, n)
			}
			seen[n] = struct{}{}
		}
	}

	return nil
}
