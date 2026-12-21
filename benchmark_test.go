package dd

// Performance benchmarks, consolidated by scenario family: each family is one
// table-driven benchmark whose dimensions replace the previously duplicated
// standalone benchmarks (Info baseline, parallel logging, JSON output,
// writer fanout, field kinds). TestAllocsPerLog is the regression gate for
// the allocation contracts; the benchmarks exist for measurement, not gating.

import (
	"bytes"
	"io"
	"testing"
	"time"
)

// newBenchLogger builds a benchmark logger writing to io.Discard unless the
// mutate hook changes targets; Close is scheduled via b.Cleanup.
func newBenchLogger(b *testing.B, mutate func(*Config)) *Logger {
	b.Helper()
	cfg := DefaultConfig()
	if mutate != nil {
		mutate(&cfg)
	}
	logger, err := New(cfg)
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	b.Cleanup(func() { _ = logger.Close() })
	return logger
}

func discardTargets(n int) []OutputTarget {
	targets := make([]OutputTarget, n)
	for i := range targets {
		targets[i] = CustomOutput(io.Discard)
	}
	return targets
}

// ============================================================================
// CORE
// ============================================================================

func BenchmarkLoggerCreation(b *testing.B) {
	cfg := DefaultConfig()
	cfg.Targets = discardTargets(1)

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		logger, err := New(cfg)
		if err != nil {
			b.Fatalf("New: %v", err)
		}
		_ = logger.Close() // best-effort cleanup
	}
}

// BenchmarkInfoBaseline is the canonical "log one Info line" measurement.
// filter=default exercises the built-in sensitive-data filter; filter=none
// isolates the filter's share of the cost.
func BenchmarkInfoBaseline(b *testing.B) {
	for _, tc := range []struct {
		name   string
		filter bool
	}{
		{"DefaultFilter", true},
		{"NoFilter", false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			logger := newBenchLogger(b, func(cfg *Config) {
				cfg.Targets = discardTargets(1)
				if !tc.filter {
					cfg.Security = &SecurityConfig{SensitiveFilter: nil}
				}
			})
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				logger.Info("test message")
			}
		})
	}
}

func BenchmarkFormattedLogging(b *testing.B) {
	logger := newBenchLogger(b, func(cfg *Config) { cfg.Targets = discardTargets(1) })

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		logger.Infof("User %s performed action %d", "john", i)
	}
}

func BenchmarkStructuredLogging(b *testing.B) {
	logger := newBenchLogger(b, func(cfg *Config) { cfg.Targets = discardTargets(1) })

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		logger.InfoWith("User action",
			String("user", "john"),
			Int("action_id", i),
			Bool("success", true),
		)
	}
}

// BenchmarkLevelCheck measures the cost of a filtered-out call: the message
// is below the logger's level, so only the gate runs.
func BenchmarkLevelCheck(b *testing.B) {
	logger := newBenchLogger(b, func(cfg *Config) {
		cfg.Targets = discardTargets(1)
		cfg.Level = LevelWarn
	})

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		logger.Debug("debug message")
	}
}

// BenchmarkParallelLogging measures contention under RunParallel across
// format and field dimensions.
func BenchmarkParallelLogging(b *testing.B) {
	type row struct {
		name   string
		json   bool
		fields bool
	}
	for _, tc := range []row{
		{"Text/NoFields", false, false},
		{"Text/TypedFields", false, true},
		{"JSON/NoFields", true, false},
		{"JSON/TypedFields", true, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			logger := newBenchLogger(b, func(cfg *Config) {
				cfg.Targets = discardTargets(1)
				cfg.Security = &SecurityConfig{SensitiveFilter: nil}
				if tc.json {
					applyJSONFormat(cfg)
				}
			})
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if tc.fields {
						logger.InfoWith("concurrent", String("key", "value"), Int("num", 42))
					} else {
						logger.Info("concurrent message")
					}
				}
			})
		})
	}
}

// BenchmarkEntryLogging covers the LoggerEntry layer (WithFields + entry
// methods): the arg-family dispatchers format after the level gate without
// allocating a lazy-message closure per call.
func BenchmarkEntryLogging(b *testing.B) {
	logger := newBenchLogger(b, func(cfg *Config) { cfg.Targets = discardTargets(1) })
	entry := logger.WithFields(String("service", "api"), Int("port", 8080))

	for _, tc := range []struct {
		name   string
		invoke func(i int)
	}{
		{"Info", func(i int) { entry.Info("entry message") }},
		{"Infof", func(i int) { entry.Infof("entry %d", i) }},
		{"InfoWith", func(i int) { entry.InfoWith("message", String("user", "john")) }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				tc.invoke(i)
			}
		})
	}
}

// ============================================================================
// JSON OUTPUT
// ============================================================================

// applyJSONFormat switches a Config to compact JSON output.
func applyJSONFormat(cfg *Config) {
	jsonCfg := JSONConfig()
	cfg.Format = jsonCfg.Format
	cfg.JSON = jsonCfg.JSON
}

// BenchmarkJSONOutput replaces the previous JSONFormat/JSONCompact/JSONPretty/
// JSONOptions/JSONMapAllocation/EndToEndJSON/FieldNameCaching overlap.
// layout=custom uses non-default JSON member names.
func BenchmarkJSONOutput(b *testing.B) {
	fields2 := func(i int) []Field {
		return []Field{String("k1", "v1"), Int("k2", 42)}
	}
	fields7 := func(i int) []Field {
		return []Field{
			String("key1", "value1"), Int("key2", 42), Bool("key3", true),
			Float64("key4", 3.14), String("key5", "value5"), Int("key6", 100),
			String("key7", "value7"),
		}
	}
	type row struct {
		name       string
		pretty     bool
		customName bool
		fieldCount int
	}
	for _, tc := range []row{
		{"Compact/NoFields", false, false, 0},
		{"Compact/TwoFields", false, false, 2},
		{"Compact/SevenFields", false, false, 7},
		{"Pretty/NoFields", true, false, 0},
		{"Pretty/TwoFields", true, false, 2},
		{"Pretty/SevenFields", true, false, 7},
		{"CustomNames/NoFields", false, true, 0},
		{"CustomNames/TwoFields", false, true, 2},
		{"CustomNames/SevenFields", false, true, 7},
	} {
		b.Run(tc.name, func(b *testing.B) {
			logger := newBenchLogger(b, func(cfg *Config) {
				cfg.Targets = discardTargets(1)
				cfg.Security = &SecurityConfig{SensitiveFilter: nil}
				applyJSONFormat(cfg)
				cfg.JSON.PrettyPrint = tc.pretty
				if tc.pretty {
					cfg.JSON.Indent = "  "
				}
				if tc.customName {
					cfg.JSON.FieldNames = &JSONFieldNames{
						Timestamp: "@timestamp",
						Level:     "severity",
						Caller:    "source",
						Message:   "msg",
						Fields:    "data",
					}
				}
			})
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				switch tc.fieldCount {
				case 0:
					logger.Info("test message")
				case 2:
					logger.InfoWith("test", fields2(i)...)
				case 7:
					logger.InfoWith("test", fields7(i)...)
				}
			}
		})
	}
}

// ============================================================================
// FIELDS
// ============================================================================

func BenchmarkFieldCreation(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = String("key", "value")
		_ = Int("num", 42)
		_ = Bool("flag", true)
		_ = Float64("pi", 3.14)
	}
}

// BenchmarkFieldKinds measures per-kind field logging cost, including the
// Any-kind values that leave the typed-union fast path.
func BenchmarkFieldKinds(b *testing.B) {
	logger := newBenchLogger(b, func(cfg *Config) {
		cfg.Targets = discardTargets(1)
		cfg.Security = &SecurityConfig{SensitiveFilter: nil}
	})
	now := time.Now()
	structValue := struct {
		Name  string
		Value int
	}{"test", 42}

	for _, tc := range []struct {
		name   string
		create func() Field
	}{
		{"String", func() Field { return String("key", "value") }},
		{"Int", func() Field { return Int("key", 42) }},
		{"Int64", func() Field { return Int64("key", int64(1234567890)) }},
		{"Float64", func() Field { return Float64("key", 3.14159) }},
		{"Bool", func() Field { return Bool("key", true) }},
		{"AnySlice", func() Field { return Any("key", []int{1, 2, 3}) }},
		{"AnyTime", func() Field { return Any("time", now) }},
		{"AnyStruct", func() Field { return Any("data", structValue) }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				logger.InfoWith("test", tc.create())
			}
		})
	}
}

func BenchmarkMultipleFields(b *testing.B) {
	logger := newBenchLogger(b, func(cfg *Config) { cfg.Targets = discardTargets(1) })

	fieldSets := map[int]func() []Field{
		1: func() []Field { return []Field{String("k1", "v1")} },
		3: func() []Field {
			return []Field{String("k1", "v1"), Int("k2", 42), Bool("k3", true)}
		},
		5: func() []Field {
			return []Field{
				String("k1", "v1"), Int("k2", 42), Bool("k3", true),
				Float64("k4", 3.14), String("k5", "v5"),
			}
		},
		10: func() []Field {
			return []Field{
				String("k1", "v1"), Int("k2", 42), Bool("k3", true),
				Float64("k4", 3.14), String("k5", "v5"), Int("k6", 6),
				String("k7", "v7"), Bool("k8", false), Int64("k9", 999),
				String("k10", "v10"),
			}
		},
	}

	for _, tc := range []struct {
		name  string
		count int
	}{
		{"1Field", 1},
		{"3Fields", 3},
		{"5Fields", 5},
		{"10Fields", 10},
	} {
		b.Run(tc.name, func(b *testing.B) {
			fields := fieldSets[tc.count]()
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				logger.InfoWith("test", fields...)
			}
		})
	}
}

// ============================================================================
// WRITERS
// ============================================================================

// BenchmarkWriterFanout replaces the previous WriterCount /
// MultiWriterThroughput / MultipleWriters / BufferedVsUnbuffered overlap:
// one matrix over writer count and per-writer buffering.
func BenchmarkWriterFanout(b *testing.B) {
	for _, n := range []int{1, 2, 5, 10} {
		for _, buffered := range []bool{false, true} {
			name := []string{"", "1Writer", "2Writers", "", "5Writers", "", "", "", "", "", "10Writers"}[n]
			if buffered {
				name += "/Buffered"
			} else {
				name += "/Unbuffered"
			}
			b.Run(name, func(b *testing.B) {
				var bufferedWriters []*BufferedWriter
				targets := make([]OutputTarget, n)
				for i := range targets {
					w := io.Discard
					if buffered {
						bw, err := NewBufferedWriter(w, BufferedWriterConfig{BufferSize: 4096})
						if err != nil {
							b.Fatalf("NewBufferedWriter: %v", err)
						}
						bufferedWriters = append(bufferedWriters, bw)
						w = bw
					}
					targets[i] = CustomOutput(w)
				}
				b.Cleanup(func() {
					for _, bw := range bufferedWriters {
						_ = bw.Close()
					}
				})

				logger := newBenchLogger(b, func(cfg *Config) {
					cfg.Targets = targets
					// 10 writers exceed the default cap; raise it for the matrix.
					cfg.Security = &SecurityConfig{SensitiveFilter: nil, MaxWriters: 20}
				})

				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					logger.Info("test message")
				}
			})
		}
	}
}

func BenchmarkBufferedWriter(b *testing.B) {
	var buf bytes.Buffer
	bw, err := NewBufferedWriter(&buf, BufferedWriterConfig{BufferSize: 4096})
	if err != nil {
		b.Fatalf("NewBufferedWriter: %v", err)
	}
	defer func() { _ = bw.Close() }() // best-effort cleanup

	data := []byte("test message\n")

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = bw.Write(data) // no meaningful recovery for a test call
	}
}

func BenchmarkMultiWriter(b *testing.B) {
	var buf1, buf2, buf3 bytes.Buffer
	mw := NewMultiWriter(&buf1, &buf2, &buf3)

	data := []byte("test message\n")

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_, _ = mw.Write(data) // no meaningful recovery for a test call
	}
}

// BenchmarkWriterModification measures the AddWriter/RemoveWriter pair cost.
// The previous version spawned two goroutines per iteration, measuring
// scheduler overhead rather than writer-list operations.
func BenchmarkWriterModification(b *testing.B) {
	logger := newBenchLogger(b, func(cfg *Config) { cfg.Targets = discardTargets(1) })

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := logger.AddWriter(io.Discard); err != nil {
			b.Fatalf("AddWriter: %v", err)
		}
		if err := logger.RemoveWriter(io.Discard); err != nil {
			b.Fatalf("RemoveWriter: %v", err)
		}
	}
}

// ============================================================================
// SECURITY FILTER
// ============================================================================

const benchFilterMessage = "User password: secret123 and card 4532015112830366"

// BenchmarkFilterComparison measures the sensitive-data filter's share of
// message logging: no filter vs basic vs secure pattern set.
func BenchmarkFilterComparison(b *testing.B) {
	for _, tc := range []struct {
		name   string
		filter func() *SensitiveDataFilter
	}{
		{"NoFilter", nil},
		{"BasicFilter", newBasicSensitiveDataFilter},
		{"SecureFilter", NewSensitiveDataFilter},
	} {
		b.Run(tc.name, func(b *testing.B) {
			logger := newBenchLogger(b, func(cfg *Config) {
				cfg.Targets = discardTargets(1)
				if tc.filter == nil {
					cfg.Security = &SecurityConfig{SensitiveFilter: nil}
				} else {
					cfg.Security = &SecurityConfig{SensitiveFilter: tc.filter()}
				}
			})
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				logger.Info(benchFilterMessage)
			}
		})
	}
}

// BenchmarkFilterDirect isolates SensitiveDataFilter.Filter from the logger
// pipeline (the logger-level cost lives in BenchmarkFilterComparison).
func BenchmarkFilterDirect(b *testing.B) {
	for _, tc := range []struct {
		name   string
		filter func() *SensitiveDataFilter
	}{
		{"BasicFilter", newBasicSensitiveDataFilter},
		{"SecureFilter", NewSensitiveDataFilter},
	} {
		b.Run(tc.name, func(b *testing.B) {
			filter := tc.filter()
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = filter.Filter(benchFilterMessage)
			}
		})
	}
}

func BenchmarkMessageSizes(b *testing.B) {
	logger := newBenchLogger(b, func(cfg *Config) {
		cfg.Targets = discardTargets(1)
		cfg.Security = &SecurityConfig{SensitiveFilter: nil}
	})

	for _, tc := range []struct {
		name string
		size int
	}{
		{"Small_10B", 10},
		{"Medium_100B", 100},
		{"Large_1KB", 1024},
		{"VeryLarge_10KB", 10 * 1024},
	} {
		b.Run(tc.name, func(b *testing.B) {
			msg := string(make([]byte, tc.size))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				logger.Info(msg)
			}
		})
	}
}

// ============================================================================
// CONFIG
// ============================================================================

func BenchmarkConfigClone(b *testing.B) {
	cfg := DefaultConfig()
	cfg.Security = &SecurityConfig{SensitiveFilter: NewSensitiveDataFilter()}

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = cfg.Clone()
	}
}

// BenchmarkConfigValidation measures Config.Validate alone; constructing a
// full logger per iteration is BenchmarkLoggerCreation.
func BenchmarkConfigValidation(b *testing.B) {
	cfg := DefaultConfig()

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := cfg.Validate(); err != nil {
			b.Fatalf("Validate: %v", err)
		}
	}
}

// ============================================================================
// TEXT RENDERING (builder pool)
// ============================================================================

// BenchmarkBuilderPool exercises the line-buffer pool with messages of
// growing size; the small-message cost is BenchmarkInfoBaseline.
func BenchmarkBuilderPool(b *testing.B) {
	logger := newBenchLogger(b, func(cfg *Config) {
		cfg.Targets = discardTargets(1)
		cfg.Security = &SecurityConfig{SensitiveFilter: nil}
	})

	for _, tc := range []struct {
		name string
		msg  string
	}{
		{"MediumMessage", "This is a medium length message for testing the builder pool optimization"},
		{"LongMessage", "This is a longer message that will require more buffer space in the strings.Builder and will test the pool's ability to handle varying message sizes efficiently."},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				logger.Info(tc.msg)
			}
		})
	}
}

// ============================================================================
// ALLOCATION CONTRACT GATE
// ============================================================================

// TestAllocsPerLog pins the per-log allocation budgets as a real regression
// gate: exceeding a budget fails the test, unlike the previous Logf-only
// variant which could never fail.
func TestAllocsPerLog(t *testing.T) {
	newTestLogger := func(t *testing.T, mutate func(*Config)) *Logger {
		t.Helper()
		cfg := DefaultConfig()
		cfg.Targets = discardTargets(1)
		cfg.Security = &SecurityConfig{SensitiveFilter: nil}
		if mutate != nil {
			mutate(&cfg)
		}
		logger, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() { _ = logger.Close() })
		return logger
	}

	t.Run("SimpleTextLog", func(t *testing.T) {
		logger := newTestLogger(t, nil)
		allocs := testing.AllocsPerRun(1000, func() {
			logger.Info("test message")
		})
		if allocs > 5 {
			t.Errorf("simple text log allocated %.1f times, budget < 5", allocs)
		}
	})

	t.Run("JSONLogNoFields", func(t *testing.T) {
		logger := newTestLogger(t, func(cfg *Config) { applyJSONFormat(cfg) })
		allocs := testing.AllocsPerRun(1000, func() {
			logger.Info("test message")
		})
		if allocs > 8 {
			t.Errorf("JSON log (no fields) allocated %.1f times, budget < 8", allocs)
		}
	})

	t.Run("JSONLogWithFields", func(t *testing.T) {
		logger := newTestLogger(t, func(cfg *Config) { applyJSONFormat(cfg) })
		allocs := testing.AllocsPerRun(1000, func() {
			logger.InfoWith("test message", String("user", "john"), Int("id", 123))
		})
		if allocs > 12 {
			t.Errorf("JSON log (with fields) allocated %.1f times, budget < 12", allocs)
		}
	})

	t.Run("MultiWriterLog", func(t *testing.T) {
		logger := newTestLogger(t, func(cfg *Config) { cfg.Targets = discardTargets(3) })
		allocs := testing.AllocsPerRun(1000, func() {
			logger.Info("test message")
		})
		if allocs > 6 {
			t.Errorf("multi-writer log allocated %.1f times, budget < 6", allocs)
		}
	})
}
