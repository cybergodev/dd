package internal

import (
	"math/rand"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// TestAllPatternsCompile asserts that every built-in pattern compiles and that
// the compiled registries keep their documented invariants. InitPatterns only
// warns when a pattern fails to compile — the pattern is then silently absent
// from every filter (weakening redaction with no other signal), so the strict
// equality below is the hard tripwire for a typo introduced into AllPatterns.
// It replaces the old TestInitPatterns, which reset PatternsOnce and the
// Compiled* globals (making the suite order-dependent); InitPatterns is
// sync.Once-guarded, so calling it here again is a pure no-op.
func TestAllPatternsCompile(t *testing.T) {
	InitPatterns()

	if len(CompiledFullPatterns) != len(AllPatterns) {
		t.Errorf("len(CompiledFullPatterns) = %d, want %d — built-in patterns failed to compile (see stderr warnings)", len(CompiledFullPatterns), len(AllPatterns))
	}
	if len(CompiledFullPatterns) == 0 {
		t.Error("CompiledFullPatterns must not be empty")
	}
	if len(CompiledBasicPatterns) == 0 {
		t.Error("CompiledBasicPatterns must not be empty")
	}
	if len(CompiledFullPatterns) < len(CompiledBasicPatterns) {
		t.Errorf("full patterns %d < basic patterns %d, but basic is a subset of full", len(CompiledFullPatterns), len(CompiledBasicPatterns))
	}

	count := len(CompiledFullPatterns)
	InitPatterns()
	if len(CompiledFullPatterns) != count {
		t.Errorf("redundant InitPatterns recompiled: %d patterns before, %d after", count, len(CompiledFullPatterns))
	}
}

// gateCorpus holds inputs exercising every built-in pattern family, including
// true positives (a too-strict gate would wrongly skip them) and near-miss
// negatives. Every entry must satisfy: for each pattern, if its gate rejects
// the input's features, the pattern must not match the input.
var gateCorpus = []string{
	// Cards / SSN / financial identifiers
	"card 4532015112830366 was charged",
	"4532015112830366",
	"4532 0151 1283 0366",
	"4532-0151-1283-0366",
	"credit_card=4111111111111111",
	"ssn 123-45-6789",
	"123-45-6789",
	"ein 12-3456789",
	"12-3456789",
	"iban DE89370400440532013000",
	"GB29 NWBK 6016 1331 9268 19",
	"swift: DEUTDEFF500",
	"bic DEUTDEFF",
	"bank_code: MIDLGB22",
	"cvv: 123",
	"cvc=4567",
	"security_code 999",
	"card_verification 1234",
	// Credentials / secrets / tokens
	"password: hunter2",
	"passwd=hunter2",
	"pwd: x",
	"secret: abc",
	"token: abcdefghijklmnopqrstuvwxyz",
	"api_key=abcdefgh12345678",
	"bearer somecredentialvalue",
	"refresh_token=abcdefghijklmnopqrstuvwxyz",
	"access_token: abcdefghijklmnopqrstuv",
	"auth_token abcdefghijklmnop",
	"sk-abcdefghijklmnopqrstuvwxyz",
	"sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
	"sk-proj-abcdefghijklmnopqrstuv",
	"AKIAIOSFODNN7EXAMPLE",
	"ASIAIOSFODNN7EXAMPLE",
	"AIzaSyA1234567890abcdefghijklmnopqrstuv",
	"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
	"gho_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
	// Fake tokens; prefixes split so GitHub push protection doesn't
	// flag these literals in source.
	"xox" + "b-123456789012-123456789012-abcdefghijklmnopqrstuvwx",
	"sk_" + "live_abcdefghijklmnopqrstuvwxyz012345",
	"rk_" + "live_abcdefghijklmnopqrstuvwxyz012345",
	"glpat-abcdefghijklmnopqrst",
	"ya29.a0AfH6SMBabcdefghijklmno",
	"1//0abcdefghij-abcdefghijklmnopqrstuvwx",
	"FwoGZXIvYXdzEAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
	"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
	`{"private_key": "-----BEGIN RSA PRIVATE KEY-----MIIE-----END-----"}`,
	"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
	// Emails / hosts / connection strings
	"email foo.bar@example.com",
	"user@host",
	"root:toor@127.0.0.1:5432/db",
	"mysql://user:pass@localhost:3306/db",
	"postgresql://u:p@h/db",
	"jdbc:postgresql://host:5432/db",
	"server=db-primary;user=app",
	"data source=myserver;uid=x",
	"host=10.0.0.1 port=5432",
	"oracle: orclpdb1",
	"tns:_listener = xyz",
	"sid: ORCL",
	"amqp://guest:guest@localhost:5672/",
	"amqps://user:pass@mq.example.com:5671/vhost",
	"nats://nats.io:4222",
	"kafka broker-1:9092",
	"bootstrap_server=broker:9092",
	"connection_string=abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrst",
	"connstr: abcdefghijklmnopqrstuvwxyzabcdefghijklmnop",
	"azure_connection blahblah",
	"ldap://evil.com/a",
	"ldaps://evil.com",
	"rmi://host:1099/obj",
	"dns://resolver/8.8.8.8",
	// Phones
	"phone: 415-555-2671",
	"mobile=+14155552671",
	"tel (415) 555-2671",
	"telephone 415.555.2671",
	"+14155552671",
	"+44 20 7946 0958",
	"0044 20 7946 0958",
	"00442079460958",
	"415-555-2671",
	"555 1234",
	"0800 123 4567",
	// IPs
	"ip 192.168.1.100 blocked",
	"10.0.0.1",
	"2001:0db8:85a3:0000:0000:8a2e:0370:7334",
	"2001:db8::8a2e:370:7334",
	"::1",
	"fe80::",
	"::ffff:192.168.1.1",
	"2001:db8:85a3::8a2e:370:7334",
	// JNDI / Log4Shell
	"${jndi:ldap://evil.com/a}",
	"${jndi:rmi://evil.com}",
	"${lower:j}",
	"${upper:J}ndi",
	"${${lower:j}ndi:ldap://evil.com}",
	// Healthcare / identity
	"diagnosis: A12.3",
	"icd10: S72.0",
	"dx A12",
	"clinical_code B24.9",
	"npi: 1234567890",
	"provider_id 1234567893",
	"mrn: ABC123456",
	"patient_id=XY987654",
	"health_record Z098765",
	"123456789A",
	"passport_number 123456789",
	"passport: 12345678",
	"driver_license D1234567",
	"dl_number X1234567",
	"license_number AB123456",
	"QQ123456C",
	"sin 123-456-789",
	"canadian_sin 123456789",
	"social_insurance_number 123 456 789",
	// Separator-less / hyphenated keyword forms: the pattern alternations use
	// [_-]? separators, so the hyphen and no-separator spellings must also pass
	// the keyword gates (they contain none of the underscore-only keywords).
	"social-insurance-number: 123-456-789",
	"socialinsurancenumber=123 456 789",
	"dlnumber: X1234567",
	"dl-number Y1234567",
	"fpid: ABCDEFGHIJ12",
	// International identifiers
	"51 824 753 556",
	"12.345.678-5",
	"123.456.789-09",
	"ABC123456XYZ",
	"&ABC123456XXX",
	// Biometrics
	"fingerprint_template: abcdefghijklmno",
	"fp_id=abcdefghijkl",
	"face_template abcdefghijklmno",
	"face_id: abcdefghijkl",
	"biometric_data abcdefghijklmnopqrst",
	"bio_hash=abcdefghijklmnopqr",
	// Benign traffic (no gate should be needed, but they must still filter correctly)
	"User john performed action 42",
	"request 200 OK in 34ms",
	"2026-08-30T15:04:05Z startup complete",
	"iteration count 1000000 exceeded threshold 5",
	"",
	"a",
	"1",
	"no digits here at all",
	"mixed Case TEXT with 12 and 34 numbers",
	"customer id 4711 ordered 2 items, total 99",
	"version 1.2.3 build 456",
	"error rate 0.25% over 300 seconds",
	"EEEE WWWW CCCC 1234",
	"ABC-DEF-GHIJ",
}

// TestPatternGateEquivalence is the SECURITY proof for pattern gating:
// for every pattern and every corpus input, a gate rejection must imply the
// pattern does not match. A failure means a gate is too strict and would
// silently disable redaction for that input class.
func TestPatternGateEquivalence(t *testing.T) {
	InitPatterns()

	for i, pd := range AllPatterns {
		re, err := regexp.Compile(pd.Pattern)
		if err != nil {
			continue
		}
		gate := pd.Gate
		for _, input := range gateCorpus {
			if gate.Allows(ScanMessageFeatures(input)) {
				continue
			}
			if re.MatchString(input) {
				t.Errorf("pattern %d %q: gate rejected input %q which the pattern matches — gate is unsound", i, pd.Pattern, input)
			}
		}
	}
}

// TestPatternGateEquivalenceFuzz repeats the soundness invariant on
// deterministic pseudo-random strings over an alphabet biased toward pattern
// structure (digits, separators, keyword fragments).
func TestPatternGateEquivalenceFuzz(t *testing.T) {
	InitPatterns()

	rng := rand.New(rand.NewSource(42)) //nolint:gosec // deterministic test data, not security use
	letters := []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:@+/()$ {}=&%")
	keywords := []string{"password", "card", "phone", "swift", "cvv", "npi", "mrn", "passport", "host", "jndi", "sk-", "AKIA", "eyJ", "xox", "_live_", "BEGIN", "token", "bearer", "sin", "kafka", "face"}

	// Compile once outside the loop; skip uncompilable patterns entirely.
	type gatedPattern struct {
		index int
		re    *regexp.Regexp
		gate  PatternGate
	}
	compiled := make([]gatedPattern, 0, len(AllPatterns))
	for i, pd := range AllPatterns {
		re, err := regexp.Compile(pd.Pattern)
		if err != nil {
			continue
		}
		compiled = append(compiled, gatedPattern{index: i, re: re, gate: pd.Gate})
	}

	gen := func() string {
		var sb strings.Builder
		n := rng.Intn(60)
		for range n {
			if rng.Intn(6) == 0 {
				sb.WriteString(keywords[rng.Intn(len(keywords))])
			} else {
				sb.WriteByte(letters[rng.Intn(len(letters))])
			}
		}
		return sb.String()
	}

	for range 20000 {
		input := gen()
		features := ScanMessageFeatures(input)
		for _, gp := range compiled {
			if gp.gate.Allows(features) {
				continue
			}
			if gp.re.MatchString(input) {
				t.Fatalf("fuzz: pattern %d %q: gate rejected input %q which the pattern matches — gate is unsound", gp.index, AllPatterns[gp.index].Pattern, input)
			}
		}
	}
}

func TestIsSensitiveKey(t *testing.T) {
	tests := []struct {
		key       string
		sensitive bool
	}{
		// Empty and non-sensitive
		{"", false},
		{"name", false},
		{"id", false},
		{"description", false},
		{"title", false},

		// Exact match sensitive keywords
		{"password", true},
		{"PASSWORD", true},
		{"passwd", true},
		{"pwd", true},
		{"secret", true},
		{"token", true},
		{"bearer", true},
		{"auth", true},
		{"authorization", true},
		{"credential", true},
		{"credentials", true},

		// API keys
		{"api_key", true},
		{"apikey", true},
		{"api-key", true},
		{"access_key", true},
		{"accesskey", true},
		{"client_id", true},
		{"client_secret", true},

		// Secrets
		{"secret_key", true},
		{"private_key", true},
		{"private_key_id", true},

		// Session and tokens
		{"session_id", true},
		{"session_token", true},
		{"refresh_token", true},
		{"access_token", true},
		{"oauth_token", true},

		// PII
		{"credit_card", true},
		{"ssn", true},
		{"social_security", true},

		// Contact info
		{"phone", true},
		{"telephone", true},
		{"mobile", true},

		// Exact match only keywords
		{"db", true},
		{"url", true},
		{"uri", true},
		{"host", true},
		{"conn", true},
		{"dsn", true},

		// Substring matches (compound keys)
		{"user_password", true},
		{"admin_password_hash", true},
		{"api_key_secret", true},
		{"my_token_value", true},
		{"user_secret_data", true},
		{"db_password", true},
		{"redis_auth", true},

		// Case insensitive
		{"Secret_Key", true},
		{"API_KEY", true},
		{"UserToken", true},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			result := IsSensitiveKey(tt.key)
			if result != tt.sensitive {
				t.Errorf("IsSensitiveKey(%q) = %v, want %v", tt.key, result, tt.sensitive)
			}
		})
	}
}

func TestHasNestedQuantifiers(t *testing.T) {
	tests := []struct {
		name      string
		pattern   string
		maxRange  int
		dangerous bool
	}{
		// Safe patterns
		{"simple literal", "hello", 10000, false},
		{"simple alternation", "a|b", 10000, false},
		{"simple quantifier", "a+", 10000, false},
		{"simple range", "a{1,10}", 10000, false},
		{"optional quantifier", "a?", 10000, false},
		{"character class", "[a-z]+", 10000, false},
		{"group without repetition", "(abc)", 10000, false},

		// Dangerous patterns - nested quantifiers
		{"nested plus on quantified group", "(a+)+", 10000, true},
		{"nested star on quantified group", "(a*)*", 10000, true},
		{"consecutive quantifiers", "a++", 10000, true},
		// "a+?" is the LAZY form of "a+", not a nested quantifier: RE2
		// compiles and executes it linearly. It (and the other non-greedy
		// idioms below) were historically misrejected as ReDoS.
		{"lazy quantifier plus", "a+?", 10000, false},
		{"lazy quantifier star", "a*?", 10000, false},
		{"lazy quantifier on group", "(?:ab)+?c", 10000, false},
		{"lazy quoted pair", `".*?"`, 10000, false},
		{"lazy bounded range", "a{1,3}?", 10000, false},
		{"lazy double question rejected by compile only", "a*??", 10000, false},
		{"quantified quantifier", "a{1,2}+", 10000, true},
		{"nested quantifier with alternation", "(a+|b+)+", 10000, true},

		// Character classes are literal: braces and quantifiers inside them
		// are members, not operators.
		{"braces inside class", "[{}]", 10000, false},
		{"quantifiers inside class", "[+*?]", 10000, false},
		{"escaped closing bracket in class", `[\]]+`, 10000, false},

		// Literal (non-quantifier) braces outside classes
		{"literal brace content", "x{a}y", 10000, false},
		{"unterminated brace", "a{2", 10000, false},
		{"empty brace", "a{}", 10000, false},

		// Open-ended ranges on groups
		{"open range on quantified group", "(a+){1,}", 10000, true},
		{"open range on alternation group", "(a+|b){0,}", 10000, true},

		// Excessive quantifier range
		{"excessive range", "a{1,20000}", 10000, true},
		{"excessive range upper", "a{5000,20000}", 10000, true},

		// Safe patterns with reasonable ranges
		{"reasonable range", "a{1,100}", 10000, false},
		{"reasonable range in group", "(abc){1,50}", 10000, false},
		{"escaped atom after quantifier", `a*\d+`, 10000, false},

		// Edge cases
		{"empty pattern", "", 10000, false},
		{"single char", "a", 10000, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := HasNestedQuantifiers(tt.pattern, tt.maxRange)
			if result != tt.dangerous {
				t.Errorf("HasNestedQuantifiers(%q) = %v, want %v", tt.pattern, result, tt.dangerous)
			}
		})
	}
}

func TestValidateQuantifierRange(t *testing.T) {
	tests := []struct {
		name     string
		rangeStr string
		maxRange int
		hasError bool
	}{
		// Valid ranges
		{"exact count", "5", 100, false},
		{"range", "1,10", 100, false},
		{"open ended", "5,", 100, false},
		{"at max", "100", 100, false},
		{"zero start", "0,50", 100, false},

		// Invalid ranges
		{"exceeds max", "200", 100, true},
		{"exceeds max in range", "50,200", 100, true},
		{"invalid format", "a,b", 100, true},
		{"empty", "", 100, true},
		{"too many parts", "1,2,3", 100, true},
		{"non-numeric", "abc", 100, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateQuantifierRange(tt.rangeStr, tt.maxRange)
			if tt.hasError && err == nil {
				t.Errorf("ValidateQuantifierRange(%q) expected error, got nil", tt.rangeStr)
			}
			if !tt.hasError && err != nil {
				t.Errorf("ValidateQuantifierRange(%q) unexpected error: %v", tt.rangeStr, err)
			}
		})
	}
}

func TestParseCount(t *testing.T) {
	tests := []struct {
		input    string
		expected int
		hasError bool
	}{
		{"0", 0, false},
		{"1", 1, false},
		{"123", 123, false},
		{"  456  ", 456, false}, // with whitespace
		{"", 0, true},
		{"abc", 0, true},
		{"12.5", 0, true},
		{"-10", -10, false},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result, err := parseCount(tt.input)
			if tt.hasError {
				if err == nil {
					t.Errorf("ParseInt(%q) expected error, got nil", tt.input)
				}
			} else {
				if err != nil {
					t.Errorf("ParseInt(%q) unexpected error: %v", tt.input, err)
				}
				if result != tt.expected {
					t.Errorf("ParseInt(%q) = %d, want %d", tt.input, result, tt.expected)
				}
			}
		})
	}
}

// TestFoldKeyToASCII pins the Unicode key folding used by IsSensitiveKey's
// security fallback: fullwidth forms fold to ASCII, accented Latin-1 letters
// fold to their base letters, invalid bytes and non-Latin scripts pass through.
func TestFoldKeyToASCII(t *testing.T) {
	tests := []struct {
		in  string
		out string
	}{
		{"ｐassword", "password"}, // fullwidth lowercase U+FF50 → p
		{"ｕｓｅｒ_ｉｄ", "user_id"},   // fullwidth compound key
		{"ＡＢＣ", "ABC"},           // fullwidth fold is width-only: case is preserved
		{"pássword", "password"}, // Latin-1 á folds after lowercase
		{"ünïcode", "unicode"},   // multiple accented letters
		{"Àbc", "abc"},           // uppercase Latin-1 À (U+00C0) folds via the table
		{"ß", "ss"},              // ß special-cases to the "ss" expansion
		{"á\xff", "a\xff"},       // invalid UTF-8 byte preserved next to a fold
		{"á×", "a×"},             // × (U+00D7) has no fold target, kept via utf8.AppendRune
		{"á÷", "a÷"},             // ÷ (U+00F7) kept
		{"áþ", "aþ"},             // þ (U+00FE) kept: no single-letter ASCII equivalent
		{"пароль", "пароль"},     // non-Latin script hits the default branch, unchanged
		{"plain", "plain"},       // pure ASCII returned unchanged
		{"", ""},                 // empty unchanged
	}
	for _, tt := range tests {
		if got := foldKeyToASCII(tt.in); got != tt.out {
			t.Errorf("foldKeyToASCII(%q) = %q, want %q", tt.in, got, tt.out)
		}
	}
}

// TestUpperASCIIBoundaries pins the ASCII-case conversion used by the token
// scans: only 'a'..'z' convert; bytes just outside the range and non-ASCII
// bytes pass through unchanged.
func TestUpperASCIIBoundaries(t *testing.T) {
	cases := []struct{ in, want byte }{
		{'a', 'A'}, {'z', 'Z'}, {'m', 'M'}, // lowercase converts
		{'A', 'A'}, {'Z', 'Z'}, // already uppercase
		{'`', '`'}, {'{', '{'}, // just outside 'a'..'z'
		{'0', '0'}, {' ', ' '}, // non-letters
		{0x00, 0x00}, {0xFF, 0xFF}, // non-ASCII bytes untouched
	}
	for _, tc := range cases {
		if got := upperASCII(tc.in); got != tc.want {
			t.Errorf("upperASCII(%#02x) = %#02x, want %#02x", tc.in, got, tc.want)
		}
	}
}

// TestSensitiveKeyCacheCollisionStress pins SSP/SP round-2 review correctness:
// heavy concurrent Store/Load churn over the direct-mapped table (keys colliding
// in the same slots) must never cross-contaminate verdicts — every caller gets
// the uncached semantics for ITS OWN key, even when its slot entry was evicted
// between hashing and loading.
func TestSensitiveKeyCacheCollisionStress(t *testing.T) {
	keys := make([]string, 64)
	for i := range keys {
		if i%2 == 0 {
			keys[i] = "user_password_" + strconv.Itoa(i) // sensitive
		} else {
			keys[i] = "paint_color_" + strconv.Itoa(i) // benign
		}
	}

	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 20000 {
				key := keys[(i+worker)%len(keys)]
				if got := IsSensitiveKey(key); got != isSensitiveKeyUncached(key) {
					t.Errorf("cache verdict diverged from uncached semantics for %q: %v", key, got)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

// TestSensitiveKeyCacheGiantKeyNotRetained pins the store gate: a pathological
// (oversized) key is computed but never cached, so the table's hard memory
// bound cannot be defeated by feeding it huge strings. Bounded keys still cache.
func TestSensitiveKeyCacheGiantKeyNotRetained(t *testing.T) {
	big := strings.Repeat("password", 128*1024) // 1MB, sensitive by substring
	if !IsSensitiveKey(big) {
		t.Fatal("oversized sensitive key must still be detected")
	}
	if entry := sensitiveKeySlot(big).Load(); entry != nil && entry.key == big {
		t.Fatal("oversized key was cached — store gate missing")
	}

	const bounded = "password_cached"
	if !IsSensitiveKey(bounded) {
		t.Fatal("bounded sensitive key must be detected")
	}
	if entry := sensitiveKeySlot(bounded).Load(); entry == nil || entry.key != bounded {
		t.Fatal("bounded key was not cached")
	}
}

// startsWithPrefix reports whether s starts with prefix, compared
// case-insensitively when fold is set. s may be shorter than prefix.
func startsWithPrefix(s, prefix string, fold bool) bool {
	if len(s) < len(prefix) {
		return false
	}
	if fold {
		return strings.EqualFold(s[:len(prefix)], prefix)
	}
	return s[:len(prefix)] == prefix
}

// TestSecondByteIndexEquivalence checks the two properties the token scans
// rely on: Candidates never rejects a position where an indexed word starts
// (soundness), and every candidate it returns shares the two-byte prefix at
// that position (no spurious candidates). Verified over fixed and random
// inputs against direct prefix comparisons.
func TestSecondByteIndexEquivalence(t *testing.T) {
	words := []string{
		"password", "card", "cv2", "api_key", "dl", "bank", "xox",
		"AKIA", "AIza", "sk-", "_live_", "BEGIN", "FwoGZXIvYXdz",
	}
	inputs := []string{
		"", "a", "ab", "password", "PASSWORD", "PassWord",
		"my_password_here", "credit CARD: 1234", "cv2=123",
		"AKIAIOSFODNN7EXAMPLE", "AIzaSyA1234", "sk-abcdefgh",
		"sk_live_key", "-----BEGIN PRIVATE", "fingerprint fp_id",
		"FwoGZXIvYXdzEAabc", "begin at start", "z",
	}

	rng := rand.New(rand.NewSource(1)) //nolint:gosec // deterministic test data, not security use
	alphabet := []byte("abcdeklprstvwzAKXZ_-.2@9")
	for range 2000 {
		b := make([]byte, rng.Intn(24))
		for j := range b {
			b[j] = alphabet[rng.Intn(len(alphabet))]
		}
		inputs = append(inputs, string(b))
	}

	for _, fold := range []bool{true, false} {
		idx := NewSecondByteIndex(words, fold)
		for _, input := range inputs {
			// The scan loop never tests the final position (every indexed
			// word needs at least two bytes), mirroring the production scans.
			for i := 0; i+1 < len(input); i++ {
				cands := idx.Candidates(input[i], input[i+1])

				// Candidates is non-nil exactly when some word's two-byte
				// prefix occurs at offset i.
				prefixMatches := 0
				for _, w := range words {
					if startsWithPrefix(input[i:], w[:2], fold) {
						prefixMatches++
					}
				}
				if prefixMatches == 0 && cands != nil {
					t.Fatalf("fold=%v: Candidates(%q,%q)=%v at offset %d of %q, want nil (no two-byte prefix matches)",
						fold, input[i], input[i+1], cands, i, input)
				}
				if prefixMatches > 0 && cands == nil {
					t.Fatalf("fold=%v: Candidates(%q,%q)=nil at offset %d of %q, but a two-byte prefix matches",
						fold, input[i], input[i+1], i, input)
				}

				// Any word starting at i (full match) must be among the candidates.
				for wi, w := range words {
					if startsWithPrefix(input[i:], w, fold) && !slices.Contains(cands, wi) {
						t.Fatalf("fold=%v: word %q starts at offset %d of %q but is not a candidate",
							fold, w, i, input)
					}
				}
			}
		}
	}
}

// TestSecondByteIndexRejectsShortWords pins the constructor contract: the
// production scan loops assume every word needs two bytes, so a shorter word
// must fail loudly at build time rather than silently never matching.
func TestSecondByteIndexRejectsShortWords(t *testing.T) {
	for _, w := range []string{"", "a"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("NewSecondByteIndex accepted word %q, want panic", w)
				}
			}()
			NewSecondByteIndex([]string{w}, false)
		}()
	}
}

// TestSecondByteIndexLookup pins the mask behavior directly: a mask hit
// returns the whole first-byte candidate list and folds case; a mask miss
// rejects the position entirely.
func TestSecondByteIndexLookup(t *testing.T) {
	idx := NewSecondByteIndex([]string{"ab", "ac"}, true)
	// A mask hit returns the whole first-byte candidate list ("ab" and "ac"
	// both start with 'a'); the caller's comparison picks the real match.
	if c := idx.Candidates('a', 'b'); !slices.Equal(c, []int{0, 1}) {
		t.Fatalf("Candidates('a','b') = %v, want [0 1]", c)
	}
	if c := idx.Candidates('A', 'C'); !slices.Equal(c, []int{0, 1}) {
		t.Fatalf("Candidates('A','C') = %v, want [0 1] (case-folded)", c)
	}
	// A mask miss rejects the position entirely.
	if c := idx.Candidates('a', 'z'); c != nil {
		t.Fatalf("Candidates('a','z') = %v, want nil", c)
	}
	if c := idx.Candidates('z', 'z'); c != nil {
		t.Fatalf("Candidates('z','z') = %v, want nil", c)
	}
}
