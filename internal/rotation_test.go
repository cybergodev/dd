package internal

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var (
	errTestSymlinkNotAllowed  = errors.New("symlinks not allowed")
	errTestHardlinkNotAllowed = errors.New("hardlinks not allowed")
)

func TestOpenFile(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "test.log")

	// Test opening new file
	file, size, err := OpenFile(testFile, errTestSymlinkNotAllowed, errTestHardlinkNotAllowed)
	if err != nil {
		t.Fatalf("OpenFile() error = %v", err)
	}
	defer func() { _ = file.Close() }() // best-effort cleanup

	if size != 0 {
		t.Errorf("New file size = %d, want 0", size)
	}

	// Write some data
	data := []byte("test data")
	n, err := file.Write(data)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	_ = file.Close() // best-effort cleanup

	// Test opening existing file
	file2, size2, err := OpenFile(testFile, errTestSymlinkNotAllowed, errTestHardlinkNotAllowed)
	if err != nil {
		t.Fatalf("OpenFile() existing file error = %v", err)
	}
	defer func() { _ = file2.Close() }() // best-effort cleanup

	if size2 != int64(n) {
		t.Errorf("Existing file size = %d, want %d", size2, n)
	}
}

func TestOpenFileMissingDirectory(t *testing.T) {
	// Opening a path in a non-existent directory must fail cleanly rather
	// than creating the directory.
	path := filepath.Join(t.TempDir(), "missing", "test.log")
	file, _, err := OpenFile(path, errTestSymlinkNotAllowed, errTestHardlinkNotAllowed)
	if file != nil {
		_ = file.Close() // best-effort cleanup
	}
	if err == nil {
		t.Error("OpenFile() should fail for a path in a missing directory")
	}
}

// TestSymlinkDetection pins symlink rejection of both secure open paths with
// REAL symlinks. The historical ModeSymlink-on-file.Stat() check could never
// fire (fstat on a descriptor that followed a symlink reports the target's
// regular-file mode), so both scenarios below previously opened — and for the
// dangling case, created — the attacker's target. Creating symlinks requires
// OS support and privilege (Windows needs developer mode or admin), so each
// subtest skips when os.Symlink fails.
func TestSymlinkDetection(t *testing.T) {
	tmpDir := t.TempDir()
	targetFile := filepath.Join(tmpDir, "target.log")
	if err := os.WriteFile(targetFile, []byte("target data"), 0o644); err != nil {
		t.Fatalf("create target file: %v", err)
	}
	missingTarget := filepath.Join(tmpDir, "does-not-exist.log")

	openers := []struct {
		name string
		open func(path string) (*os.File, int64, error)
	}{
		{"OpenFile", func(p string) (*os.File, int64, error) {
			return OpenFile(p, errTestSymlinkNotAllowed, errTestHardlinkNotAllowed)
		}},
		{"OpenFileExclusive", func(p string) (*os.File, int64, error) {
			return OpenFileExclusive(p, errTestSymlinkNotAllowed, errTestHardlinkNotAllowed)
		}},
	}

	scenarios := []struct {
		name   string
		target string
	}{
		{"existing target", targetFile},
		{"dangling target", missingTarget},
	}

	for _, opener := range openers {
		for _, scenario := range scenarios {
			t.Run(opener.name+" "+scenario.name, func(t *testing.T) {
				linkPath := filepath.Join(tmpDir,
					"link_"+opener.name+"_"+scenario.name+".log")
				if err := os.Symlink(scenario.target, linkPath); err != nil {
					t.Skipf("cannot create symlink (OS support/privilege required): %v", err)
				}

				file, _, err := opener.open(linkPath)
				if file != nil {
					_ = file.Close() // best-effort cleanup
				}
				if !errors.Is(err, errTestSymlinkNotAllowed) {
					t.Fatalf("%s(symlink) error = %v, want errTestSymlinkNotAllowed", opener.name, err)
				}

				// The dangling case must not create the symlink's target as a
				// side effect of the (rejected) open attempt.
				if _, serr := os.Lstat(missingTarget); scenario.target == missingTarget && serr == nil {
					t.Error("open through dangling symlink created the target file")
				}
			})
		}
	}

	// The existing-target scenario must also leave the target's content
	// untouched (rejection happens before any write).
	data, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatalf("read target file: %v", err)
	}
	if string(data) != "target data" {
		t.Errorf("target file content = %q, want %q", data, "target data")
	}
}

// TestHardlinkDetection consolidates the hardlink scenarios: a normal file
// opens cleanly through both secure open paths, a hardlinked file is
// rejected by both, and the underlying isHardlink check agrees. Creating
// hard links requires OS support (not always available on Windows), so the
// hardlink half is skipped when os.Link fails.
func TestHardlinkDetection(t *testing.T) {
	tmpDir := t.TempDir()
	originalFile := filepath.Join(tmpDir, "original.log")
	if err := os.WriteFile(originalFile, []byte("test data"), 0o644); err != nil {
		t.Fatalf("create original file: %v", err)
	}

	openers := []struct {
		name string
		open func(path string) (*os.File, int64, error)
	}{
		{"OpenFile", func(p string) (*os.File, int64, error) {
			return OpenFile(p, errTestSymlinkNotAllowed, errTestHardlinkNotAllowed)
		}},
		{"OpenFileExclusive", func(p string) (*os.File, int64, error) {
			return OpenFileExclusive(p, errTestSymlinkNotAllowed, errTestHardlinkNotAllowed)
		}},
	}

	for _, opener := range openers {
		t.Run(opener.name+" normal file", func(t *testing.T) {
			normalFile := filepath.Join(tmpDir, "normal_"+opener.name+".log")
			if err := os.WriteFile(normalFile, []byte("12345"), 0o644); err != nil {
				t.Fatalf("create normal file: %v", err)
			}

			file, size, err := opener.open(normalFile)
			if err != nil {
				t.Fatalf("open normal file: %v", err)
			}
			_ = file.Close() // best-effort cleanup
			if size != 5 {
				t.Errorf("normal file size = %d, want 5", size)
			}
		})
	}

	// Unit level: a normal file must NOT be flagged.
	normalHandle, err := os.Open(originalFile)
	if err != nil {
		t.Fatalf("open original file: %v", err)
	}
	isHardlinked, err := isHardlink(normalHandle)
	_ = normalHandle.Close() // best-effort cleanup
	if err != nil {
		t.Fatalf("isHardlink() error = %v", err)
	}
	if isHardlinked {
		t.Error("Normal file should not be detected as hardlinked")
	}

	hardlinkFile := filepath.Join(tmpDir, "hardlink.log")
	if err := os.Link(originalFile, hardlinkFile); err != nil {
		t.Skipf("cannot create hard link (not supported on this system): %v", err)
	}

	// Unit level: Nlink > 1 is detected.
	linkHandle, err := os.Open(hardlinkFile)
	if err != nil {
		t.Fatalf("open hardlinked file: %v", err)
	}
	defer func() { _ = linkHandle.Close() }() // best-effort cleanup
	isHardlinked, err = isHardlink(linkHandle)
	if err != nil {
		t.Fatalf("isHardlink() error = %v", err)
	}
	if !isHardlinked {
		t.Error("Hardlinked file should be detected as having multiple links")
	}

	for _, opener := range openers {
		t.Run(opener.name+" rejects hardlink", func(t *testing.T) {
			file, _, err := opener.open(hardlinkFile)
			if file != nil {
				_ = file.Close() // best-effort cleanup
			}
			if !errors.Is(err, errTestHardlinkNotAllowed) {
				t.Errorf("open hardlinked file error = %v, want %v", err, errTestHardlinkNotAllowed)
			}
		})
	}
}

func TestNeedsRotation(t *testing.T) {
	tests := []struct {
		name        string
		currentSize int64
		writeSize   int64
		maxSize     int64
		want        bool
	}{
		{
			name:        "no rotation needed",
			currentSize: 100,
			writeSize:   50,
			maxSize:     200,
			want:        false,
		},
		{
			name:        "rotation needed",
			currentSize: 100,
			writeSize:   150,
			maxSize:     200,
			want:        true,
		},
		{
			name:        "max size zero",
			currentSize: 100,
			writeSize:   150,
			maxSize:     0,
			want:        false,
		},
		{
			name:        "exact limit",
			currentSize: 100,
			writeSize:   100,
			maxSize:     200,
			want:        false,
		},
		{
			name:        "exceed by one",
			currentSize: 100,
			writeSize:   101,
			maxSize:     200,
			want:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NeedsRotation(tt.currentSize, tt.writeSize, tt.maxSize)
			if got != tt.want {
				t.Errorf("NeedsRotation() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetBackupPath(t *testing.T) {
	tests := []struct {
		name     string
		basePath string
		index    int
		compress bool
		want     string
	}{
		{
			name:     "simple file",
			basePath: "test.log",
			index:    1,
			compress: false,
			want:     "test_log_1.log",
		},
		{
			name:     "compressed file",
			basePath: "test.log",
			index:    2,
			compress: true,
			want:     "test_log_2.log.gz",
		},
		{
			// Conscious pin of current behavior, not a guarantee: an
			// extension-less base yields prefix "<base>_" and empty ext,
			// so the index separator doubles the underscore ("test__3").
			name:     "no extension",
			basePath: "test",
			index:    3,
			compress: false,
			want:     "test__3",
		},
		{
			name:     "path with directory",
			basePath: filepath.Join("var", "log", "app.log"),
			index:    1,
			compress: false,
			want:     filepath.Join("var", "log", "app_log_1.log"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GetBackupPath(tt.basePath, tt.index, tt.compress)
			if got != tt.want {
				t.Errorf("GetBackupPath() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestOpenFileExclusive covers the rotation-reopen path: a fresh path is
// created exclusively (O_EXCL, size 0), while a pre-existing path falls back
// to OpenFile and reports the existing size.
func TestOpenFileExclusive(t *testing.T) {
	tmpDir := t.TempDir()
	fresh := filepath.Join(tmpDir, "fresh.log")

	// Fresh path: exclusive create succeeds, reports a new (size-0) file.
	file, size, err := OpenFileExclusive(fresh, errTestSymlinkNotAllowed, errTestHardlinkNotAllowed)
	if err != nil {
		t.Fatalf("OpenFileExclusive(fresh) error = %v", err)
	}
	if size != 0 {
		t.Errorf("fresh file size = %d, want 0", size)
	}
	if _, err := file.Write([]byte("payload")); err != nil {
		t.Fatalf("write error = %v", err)
	}
	_ = file.Close() // best-effort cleanup

	// Pre-existing file: O_EXCL fails, falls back to OpenFile, which reports
	// the existing size.
	file2, size2, err := OpenFileExclusive(fresh, errTestSymlinkNotAllowed, errTestHardlinkNotAllowed)
	if err != nil {
		t.Fatalf("OpenFileExclusive(existing) error = %v", err)
	}
	_ = file2.Close() // best-effort cleanup
	if size2 != 7 {
		t.Errorf("existing file size = %d, want 7", size2)
	}
}

// TestBackupExcessCleanup drives the excess-backup retention through both
// entry points (the cleanupExcessBackups implementation and the RotateBackups
// wrapper) over the maxBackups axis, plus compression and non-backup files.
// maxBackups=0 is the deliberate divergence between the two entries: the raw
// helper treats it as an empty retention set (removes all), while RotateBackups
// guards it to a no-op; both no-op on an unreadable backup directory.
func TestBackupExcessCleanup(t *testing.T) {
	tests := []struct {
		name        string
		entry       string // "cleanupExcessBackups" or "RotateBackups"
		createCount int    // backups to create before cleanup
		maxBackups  int    // retention limit passed to the entry point
		compress    bool
		extraDirs   []int    // backup-named directories (must be skipped)
		extraFiles  []string // malformed/unrelated names (must survive)
		wantRemoved int      // number of oldest backups that must be gone; the rest must remain
	}{
		{"cleanup zero limit removes all", "cleanupExcessBackups", 2, 0, false, nil, nil, 2},
		{"rotate zero limit is a no-op", "RotateBackups", 2, 0, false, nil, nil, 0},
		{"cleanup under limit keeps all", "cleanupExcessBackups", 2, 3, false, nil, nil, 0},
		{"rotate under limit keeps all", "RotateBackups", 2, 3, false, nil, nil, 0},
		{"cleanup over limit removes oldest", "cleanupExcessBackups", 4, 2, false, nil, nil, 2},
		{"rotate over limit removes oldest", "RotateBackups", 4, 2, false, nil, nil, 2},
		{"rotate compressed over limit", "RotateBackups", 5, 3, true, nil, nil, 2},
		{"cleanup compressed shrunk cap", "cleanupExcessBackups", 10, 5, true, nil, nil, 5},
		{"rotate compressed shrunk cap", "RotateBackups", 10, 5, true, nil, nil, 5},
		{"backup-named directories are skipped", "cleanupExcessBackups", 2, 1, false, []int{9}, nil, 1},
		{"malformed and unrelated names survive", "cleanupExcessBackups", 2, 1, false, nil, []string{"app_log_abc.log", "unrelated.log"}, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "app.log")

			for i := 1; i <= tt.createCount; i++ {
				if err := os.WriteFile(GetBackupPath(base, i, tt.compress), []byte("backup"), 0o600); err != nil {
					t.Fatalf("create backup %d: %v", i, err)
				}
			}
			for _, i := range tt.extraDirs {
				if err := os.Mkdir(GetBackupPath(base, i, false), 0o750); err != nil {
					t.Fatalf("create backup dir %d: %v", i, err)
				}
			}
			for _, name := range tt.extraFiles {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("keep"), 0o600); err != nil {
					t.Fatalf("create %s: %v", name, err)
				}
			}

			if tt.entry == "cleanupExcessBackups" {
				cleanupExcessBackups(base, tt.maxBackups, nil)
			} else {
				RotateBackups(base, tt.maxBackups)
			}

			for i := 1; i <= tt.wantRemoved; i++ {
				if _, err := os.Stat(GetBackupPath(base, i, tt.compress)); !os.IsNotExist(err) {
					t.Errorf("backup %d should be removed (oldest beyond maxBackups), stat err = %v", i, err)
				}
			}
			for i := tt.wantRemoved + 1; i <= tt.createCount; i++ {
				if _, err := os.Stat(GetBackupPath(base, i, tt.compress)); err != nil {
					t.Errorf("backup %d should survive, stat: %v", i, err)
				}
			}
			for _, i := range tt.extraDirs {
				if _, err := os.Stat(GetBackupPath(base, i, false)); err != nil {
					t.Errorf("backup-named dir %d should be skipped, stat: %v", i, err)
				}
			}
			for _, name := range tt.extraFiles {
				if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
					t.Errorf("%s should survive, stat: %v", name, err)
				}
			}
		})
	}

	t.Run("missing directory is a no-op", func(t *testing.T) {
		base := filepath.Join(t.TempDir(), "missing", "app.log")
		cleanupExcessBackups(base, 2, nil) // must not panic
		RotateBackups(base, 2)
	})
}

func TestCompressFile(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "test.log")
	testData := []byte("test data for compression")

	// Create test file
	err := os.WriteFile(testFile, testData, 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	// Compress it
	err = CompressFile(testFile)
	if err != nil {
		t.Fatalf("CompressFile() error = %v", err)
	}

	// Check that compressed file exists
	compressedFile := testFile + ".gz"
	if _, err := os.Stat(compressedFile); err != nil {
		t.Errorf("Compressed file should exist: %v", err)
	}

	// Check that original file is removed
	if _, err := os.Stat(testFile); !os.IsNotExist(err) {
		t.Errorf("Original file should be removed after compression")
	}

	// Verify compressed file is valid by trying to read it
	err = verifyGzipFile(compressedFile)
	if err != nil {
		t.Errorf("Compressed file verification failed: %v", err)
	}
}

func TestCompressFileErrors(t *testing.T) {
	tmpDir := t.TempDir()

	// Test with non-existent file
	err := CompressFile(filepath.Join(tmpDir, "nonexistent.log"))
	if err == nil {
		t.Error("CompressFile() should fail with non-existent file")
	}

	// Test with directory instead of file
	err = CompressFile(tmpDir)
	if err == nil {
		t.Error("CompressFile() should fail with directory")
	}
}

// TestCompressFileOutputGolden pins the F-G determinism requirement: the .gz
// output bytes must stay identical to the pre-hardening implementation, which
// is exactly what a default-configured gzip.Writer over the same input emits
// (no name, no modtime in the header — the temp file name must not leak in).
func TestCompressFileOutputGolden(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "golden.log")
	testData := bytes.Repeat([]byte("golden compression payload - "), 500)

	if err := os.WriteFile(testFile, testData, 0o600); err != nil {
		t.Fatalf("create source: %v", err)
	}
	if err := CompressFile(testFile); err != nil {
		t.Fatalf("CompressFile() error = %v", err)
	}

	got, err := os.ReadFile(testFile + ".gz")
	if err != nil {
		t.Fatalf("read compressed output: %v", err)
	}

	var want bytes.Buffer
	gw := gzip.NewWriter(&want)
	if _, err := gw.Write(testData); err != nil {
		t.Fatalf("golden gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("golden gzip close: %v", err)
	}

	if !bytes.Equal(got, want.Bytes()) {
		t.Errorf("compressed output changed: got %d bytes, want the byte-identical default-gzip encoding (%d bytes)", len(got), want.Len())
	}

	// No temp leftovers on the success path.
	matches, _ := filepath.Glob(filepath.Join(tmpDir, "golden.log.gz.tmp*"))
	if len(matches) != 0 {
		t.Errorf("temp files survived a successful compression: %v", matches)
	}
}

// TestCompressFileSkipsPrePlacedSymlink pins the F-G temp-file defense: a
// symlink pre-placed at the historically predictable ".gz.tmp" path must not
// be written through — compression succeeds under an unpredictable name and
// the victim file keeps its content.
func TestCompressFileSkipsPrePlacedSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "victim.log")
	victim := filepath.Join(tmpDir, "victim-target.txt")

	if err := os.WriteFile(testFile, []byte("compress me"), 0o600); err != nil {
		t.Fatalf("create source: %v", err)
	}
	if err := os.WriteFile(victim, []byte("do not truncate me"), 0o600); err != nil {
		t.Fatalf("create victim: %v", err)
	}
	// The old predictable temp path, now a pre-placed symlink.
	if err := os.Symlink(victim, testFile+".gz.tmp"); err != nil {
		t.Skipf("cannot create symlink (OS support/privilege required): %v", err)
	}

	if err := CompressFile(testFile); err != nil {
		t.Fatalf("CompressFile() error = %v, want success under an unpredictable temp name", err)
	}

	data, err := os.ReadFile(victim)
	if err != nil {
		t.Fatalf("read victim: %v", err)
	}
	if string(data) != "do not truncate me" {
		t.Errorf("victim file was written through the symlink: %q", data)
	}
	if err := verifyGzipFile(testFile + ".gz"); err != nil {
		t.Errorf("compressed output invalid: %v", err)
	}
}

// TestCompressSourceSymlinkRejected pins the F-G source defense: a backup
// swapped for a symlink is rejected instead of read through.
func TestCompressSourceSymlinkRejected(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "secret.txt")
	backup := filepath.Join(tmpDir, "app_log_1.log")

	if err := os.WriteFile(target, []byte("attacker-chosen content"), 0o600); err != nil {
		t.Fatalf("create target: %v", err)
	}
	if err := os.Symlink(target, backup); err != nil {
		t.Skipf("cannot create symlink (OS support/privilege required): %v", err)
	}

	if err := CompressFile(backup); err == nil {
		t.Error("CompressFile() over a symlinked source = nil error, want rejection")
	}
}

// TestRotateBackupsWithSkip pins the F-H guard: a registered in-flight
// compression target survives retention cleanup, and the next cleanup after
// its registration is removed reclaims it.
func TestRotateBackupsWithSkip(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "app.log")
	backups := make([]string, 0, 4)
	for i := 1; i <= 4; i++ {
		p := GetBackupPath(base, i, false)
		if err := os.WriteFile(p, []byte("backup"), 0o600); err != nil {
			t.Fatalf("create backup %d: %v", i, err)
		}
		backups = append(backups, p)
	}

	// Cap 2, four backups: the two OLDEST (indexes 1 and 2) are excess.
	// Index 1 is registered as in-flight (compressor has not finished it),
	// so only index 2 is removed this round; 3 and 4 stay within the cap.
	inFlight := backups[0]
	RotateBackupsWithSkip(base, 2, func(path string) bool { return path == inFlight })

	if _, err := os.Stat(inFlight); err != nil {
		t.Errorf("in-flight backup was deleted by cleanup: %v", err)
	}
	if _, err := os.Stat(backups[1]); !os.IsNotExist(err) {
		t.Errorf("backup %s should be removed (oldest not in flight), stat err = %v", backups[1], err)
	}
	for _, p := range backups[2:] {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("backup %s should survive (within cap or skipped): %v", p, err)
		}
	}

	// Once the compressor finished (registration removed), the next cleanup
	// reclaims the skipped backup.
	RotateBackupsWithSkip(base, 2, func(path string) bool { return path == inFlight })
	// Still skipped: the predicate decides, not history.
	if _, err := os.Stat(inFlight); err != nil {
		t.Errorf("in-flight backup deleted while the predicate still vouches for it: %v", err)
	}

	RotateBackupsWithSkip(base, 2, nil)
	if _, err := os.Stat(inFlight); !os.IsNotExist(err) {
		t.Errorf("skipped backup should be reclaimed once no longer in flight, stat err = %v", err)
	}
}

// cleanupFile is one entry of a TestCleanupOldFilesMatrix file set.
type cleanupFile struct {
	name string
	aged bool // backdate the mtime beyond any realistic cutoff
}

// TestCleanupOldFilesMatrix drives age-based retention over the maxAge axis
// and the backup-identity filter in one table: only library-produced backup
// names (the strict parseBackupIndex identity, compressed form included) may
// be removed, user files sharing the prefix and the live log must survive, and
// maxAge<=0 disables the sweep entirely.
func TestCleanupOldFilesMatrix(t *testing.T) {
	tests := []struct {
		name     string
		maxAge   time.Duration
		files    []cleanupFile
		wantGone []string
		wantKept []string
	}{
		{
			name:   "expired library backups removed, fresh kept",
			maxAge: time.Hour,
			files: []cleanupFile{
				{"app_log_1.log", true},
				{"app_log_2.log", true},
				{"app_log_3.log", false},
			},
			wantGone: []string{"app_log_1.log", "app_log_2.log"},
			wantKept: []string{"app_log_3.log"},
		},
		{
			name:   "user files sharing the prefix survive",
			maxAge: time.Hour,
			files: []cleanupFile{
				{"app_log_3.log", true},      // library-produced, expired
				{"app_log_notes.txt", true},  // user file sharing the prefix
				{"app_log_backup.zip", true}, // user archive
				{"app.log", true},            // live log
			},
			wantGone: []string{"app_log_3.log"},
			wantKept: []string{"app_log_notes.txt", "app_log_backup.zip", "app.log"},
		},
		{
			name:   "expired compressed backup removed",
			maxAge: time.Hour,
			files: []cleanupFile{
				{"app_log_4.log.gz", true},
			},
			wantGone: []string{"app_log_4.log.gz"},
		},
		{
			name:   "zero maxAge disables cleanup",
			maxAge: 0,
			files: []cleanupFile{
				{"app_log_1.log", true}, // would match any real cutoff
			},
			wantKept: []string{"app_log_1.log"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "app.log")
			old := time.Now().Add(-24 * time.Hour)

			for _, f := range tt.files {
				p := filepath.Join(dir, f.name)
				if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
					t.Fatalf("write %s: %v", f.name, err)
				}
				if f.aged {
					if err := os.Chtimes(p, old, old); err != nil {
						t.Fatalf("age %s: %v", f.name, err)
					}
				}
			}

			if err := CleanupOldFiles(base, tt.maxAge); err != nil {
				t.Fatalf("CleanupOldFiles: %v", err)
			}

			for _, name := range tt.wantGone {
				if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
					t.Errorf("%s should be removed, stat err = %v", name, err)
				}
			}
			for _, name := range tt.wantKept {
				if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
					t.Errorf("%s should survive, stat: %v", name, err)
				}
			}
		})
	}
}

func TestVerifyGzipFile(t *testing.T) {
	tmpDir := t.TempDir()

	// Test with non-existent file
	err := verifyGzipFile(filepath.Join(tmpDir, "nonexistent.gz"))
	if err == nil {
		t.Error("verifyGzipFile() should fail with non-existent file")
	}

	// Test with invalid gzip file
	invalidFile := filepath.Join(tmpDir, "invalid.gz")
	err = os.WriteFile(invalidFile, []byte("not gzip"), 0644)
	if err != nil {
		t.Fatalf("Failed to create invalid file: %v", err)
	}

	err = verifyGzipFile(invalidFile)
	if err == nil {
		t.Error("verifyGzipFile() should fail with invalid gzip file")
	}
}

func TestFindNextBackupIndex(t *testing.T) {
	tmpDir := t.TempDir()
	basePath := filepath.Join(tmpDir, "test.log")

	// Test with no existing backups
	index, err := FindNextBackupIndex(basePath)
	if err != nil {
		t.Fatalf("FindNextBackupIndex() with no backups: %v", err)
	}
	if index != 1 {
		t.Errorf("FindNextBackupIndex() with no backups = %d, want 1", index)
	}

	// Create some backup files
	backup1 := GetBackupPath(basePath, 1, false)
	backup2 := GetBackupPath(basePath, 2, false)
	backup5 := GetBackupPath(basePath, 5, false)

	err = os.WriteFile(backup1, []byte("backup1"), 0644)
	if err != nil {
		t.Fatalf("Failed to create backup1: %v", err)
	}

	err = os.WriteFile(backup2, []byte("backup2"), 0644)
	if err != nil {
		t.Fatalf("Failed to create backup2: %v", err)
	}

	err = os.WriteFile(backup5, []byte("backup5"), 0644)
	if err != nil {
		t.Fatalf("Failed to create backup5: %v", err)
	}

	// Test with existing backups (should return 6, next after highest)
	index, err = FindNextBackupIndex(basePath)
	if err != nil {
		t.Fatalf("FindNextBackupIndex() with backups 1,2,5: %v", err)
	}
	if index != 6 {
		t.Errorf("FindNextBackupIndex() with backups 1,2,5 = %d, want 6", index)
	}

	// A settled .gz backup alongside the uncompressed ones must not lower the
	// answer: the uncompressed pattern also matches ".gz" names, so index 5
	// stays the highest live index (never reuse a live index).
	backup1gz := GetBackupPath(basePath, 1, true)
	err = os.WriteFile(backup1gz, []byte("backup1gz"), 0644)
	if err != nil {
		t.Fatalf("Failed to create backup1gz: %v", err)
	}

	index, err = FindNextBackupIndex(basePath)
	if err != nil {
		t.Fatalf("FindNextBackupIndex() with mixed backups: %v", err)
	}
	if index != 6 {
		t.Errorf("FindNextBackupIndex() with mixed .log and .gz backups = %d, want 6", index)
	}

	// Compressed-only directory: .gz backups alone are also counted.
	tmpDir2 := t.TempDir()
	basePath2 := filepath.Join(tmpDir2, "test.log")
	onlyGz := GetBackupPath(basePath2, 1, true)
	if err := os.WriteFile(onlyGz, []byte("backup1gz"), 0644); err != nil {
		t.Fatalf("Failed to create onlyGz: %v", err)
	}

	if index, err = FindNextBackupIndex(basePath2); err != nil || index != 2 {
		t.Errorf("FindNextBackupIndex() with compressed backup 1 = %d, %v; want 2, nil", index, err)
	}

	// Regression for the compress-mode index-reuse race: settled .gz backups
	// (1, 2) plus an IN-FLIGHT uncompressed backup (3, still being compressed).
	// Scanning with the .gz pattern alone returned 3, so the next rotation
	// renamed onto test_log_3.log — clobbering the file the compression
	// goroutine was about to read. The highest live index must win.
	tmpDir3 := t.TempDir()
	basePath3 := filepath.Join(tmpDir3, "test.log")
	for _, i := range []int{1, 2} {
		gz := GetBackupPath(basePath3, i, true)
		if err := os.WriteFile(gz, []byte("gz"), 0644); err != nil {
			t.Fatalf("Failed to create gz backup %d: %v", i, err)
		}
	}
	inFlight := GetBackupPath(basePath3, 3, false)
	if err := os.WriteFile(inFlight, []byte("in-flight"), 0644); err != nil {
		t.Fatalf("Failed to create in-flight backup: %v", err)
	}

	if index, err = FindNextBackupIndex(basePath3); err != nil || index != 4 {
		t.Errorf("FindNextBackupIndex() with in-flight uncompressed backup = %d, %v; want 4, nil", index, err)
	}
	// ReadDir failure must surface as an error, not a guessed index: the old
	// "return 1" silently renamed onto the oldest backup.
	if _, err = FindNextBackupIndex(filepath.Join(tmpDir, "no_such_subdir", "x.log")); err == nil {
		t.Error("FindNextBackupIndex() with unreadable directory = nil error, want error")
	}
}

// TestVerifyGzipFileFullStream pins the full-stream verification fix: the
// gzip CRC32/ISIZE trailer is only checked when the reader reaches EOF, so
// verification must decompress past the historical 100MB LimitReader cap.
// A backup expanding beyond that cap used to "verify" successfully even with
// a corrupted or truncated tail.
func TestVerifyGzipFileFullStream(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "big.log.gz")

	// Highly compressible payload expanding well past the old 100MB cap.
	const chunkLen = 1 << 20
	const chunks = 130 // 130MB decompressed
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	gw := gzip.NewWriter(f)
	chunk := make([]byte, chunkLen)
	for range chunks {
		if _, err := gw.Write(chunk); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	if err := verifyGzipFile(path); err != nil {
		t.Fatalf("verifyGzipFile(valid %dMB stream) error = %v", chunks, err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}

	t.Run("corrupted CRC trailer", func(t *testing.T) {
		corrupt := make([]byte, len(data))
		copy(corrupt, data)
		for i := 1; i <= 8; i++ {
			corrupt[len(corrupt)-i] ^= 0xFF
		}
		p := filepath.Join(tmpDir, "corrupt-trailer.gz")
		if err := os.WriteFile(p, corrupt, 0600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := verifyGzipFile(p); err == nil {
			t.Error("verifyGzipFile(corrupted trailer) should fail")
		}
	})

	t.Run("truncated trailer", func(t *testing.T) {
		p := filepath.Join(tmpDir, "truncated.gz")
		if err := os.WriteFile(p, data[:len(data)-4], 0600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := verifyGzipFile(p); err == nil {
			t.Error("verifyGzipFile(truncated trailer) should fail")
		}
	})
}
