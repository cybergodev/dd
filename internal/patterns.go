package internal

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// PatternDefinition represents a regex pattern for sensitive data detection.
type PatternDefinition struct {
	Pattern string
	Basic   bool // Included in basic filter
	// Gate is a cheap necessary condition for this pattern to match,
	// checked against ScanMessageFeatures output before the regex runs.
	// The zero value means "always run".
	// SECURITY: a gate may only reject inputs the pattern provably cannot match —
	// see features.go.
	Gate PatternGate
}

// Named gate values for AllPatterns below.
// Thresholds are lower bounds implied by each pattern's match structure (digit counts,
// contiguous digit runs,
// separators, keywords, literal tokens); see features.go for the semantics.
var (
	gateCardDigits    = PatternGate{MinDigits: 13, MinDigitRun: 4}
	gateCardContig    = PatternGate{MinDigits: 13, MinDigitRun: 13, Keywords: kwCard}
	gateSSN           = PatternGate{MinDigits: 9, MinDigitRun: 4}
	gateIPv4          = PatternGate{MinDigits: 4, MinDots: 3}
	gateIPv6Full      = PatternGate{MinColons: 7}
	gateIPv6Shortest  = PatternGate{MinColons: 2}
	gateIPv6Mixed     = PatternGate{MinColons: 3}
	gateIPv6WithIPv4  = PatternGate{MinColons: 6, MinDots: 3}
	gatePhoneIntlPlus = PatternGate{MinDigits: 7, MinDigitRun: 6, NeedPlus: true}
	gatePhoneIntl00   = PatternGate{MinDigits: 9, MinDigitRun: 9}
	gatePhoneNANP     = PatternGate{MinDigits: 10, MinDigitRun: 4}
	gatePhoneSep      = PatternGate{MinDigits: 7, MinDigitRun: 4}
	gatePhone0Prefix  = PatternGate{MinDigits: 8, MinDigitRun: 4}
	gateIBAN          = PatternGate{MinDigits: 9, MinDigitRun: 7}
	gateCvv           = PatternGate{MinDigits: 3, MinDigitRun: 3, Keywords: kwCvv}
	gateIcd           = PatternGate{MinDigits: 2, MinDigitRun: 2, Keywords: kwIcd}
	gateNPI           = PatternGate{MinDigits: 10, MinDigitRun: 10, Keywords: kwNpi}
	gateHICN          = PatternGate{MinDigits: 9, MinDigitRun: 9}
	gatePassport      = PatternGate{MinDigits: 8, MinDigitRun: 8, Keywords: kwPassport}
	gateEIN           = PatternGate{MinDigits: 9, MinDigitRun: 7}
	gateUKNI          = PatternGate{MinDigits: 6, MinDigitRun: 6}
	gateSIN           = PatternGate{MinDigits: 9, MinDigitRun: 3, Keywords: kwSin}
	gateSlack         = PatternGate{MinDigits: 20, MinDigitRun: 10, Literals: litXox}
	gateABN           = PatternGate{MinDigits: 11, MinDigitRun: 3}
	gateNZIRD         = PatternGate{MinDigits: 8, MinDigitRun: 8}
	gateRUT           = PatternGate{MinDigits: 7, MinDots: 2}
	gateCPF           = PatternGate{MinDigits: 11, MinDigitRun: 3, MinDots: 2}
	gateRFC           = PatternGate{MinDigits: 6, MinDigitRun: 6}
)

// AllPatterns is the centralized registry of all security patterns.
var AllPatterns = []PatternDefinition{
	// Credit card and SSN patterns
	{`\b[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{3,7}\b`, true, gateCardDigits},
	{`\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b`, true, gateSSN},
	{`(?i)((?:credit[_-]?card|card)[\s:=]+)[0-9]{13,19}\b`, true, gateCardContig},
	// Credentials and secrets
	// Separator class includes quotes so JSON/YAML pairs ("password": "x",
	// 'token': 'y') redact;
	// the value class excludes them so the match ends at the closing quote instead of swallowing it.
	{`(?i)((?:password|passwd|pwd|secret)[\s:="'=]+)[^\s"']{1,128}\b`, true, PatternGate{Keywords: kwCredentials}},
	{`(?i)((?:token|api[_-]?key|bearer)[\s:="'=]+)[^\s"']{1,256}\b`, true, PatternGate{Keywords: kwCredentials}},
	{`\beyJ[A-Za-z0-9_-]{10,100}\.eyJ[A-Za-z0-9_-]{10,100}\.[A-Za-z0-9_-]{10,100}\b`, false, PatternGate{Literals: litEyJ}},
	// PEM body uses an unbounded class: {1,4000} exceeded Go regexp's max repeat count (1000),
	// so this pattern NEVER compiled — PEM private keys silently bypassed redaction.
	// The class excludes '-',
	// so the body run ends deterministically at the terminating dashes (linear, no backtracking);
	// real key bodies are 1.6-3.8KB and any ≤1000 bound would miss most of them.
	{`-----BEGIN[^-]{1,20}PRIVATE\s+KEY-----[A-Za-z0-9+/=\s]+-----END[^-]{1,20}PRIVATE\s+KEY-----`, true, PatternGate{Literals: litPem}},
	// API keys
	// Merged AWS Access Key patterns (AKIA for permanent, ASIA for temporary)
	{`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`, true, PatternGate{Literals: litAKIA}},
	{`\bAIza[A-Za-z0-9_-]{35}\b`, false, PatternGate{Literals: litAIza}},
	{`\bsk-[A-Za-z0-9]{16,48}\b`, true, PatternGate{Literals: litSk}},
	// Email - only in full filter mode to avoid false positives on user@host format
	{`\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,6}\b`, false, PatternGate{NeedAt: true}},
	// IP addresses
	{`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`, false, gateIPv4},
	// IPv6 addresses (full and compressed formats)
	{`\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b`, false, gateIPv6Full},                                // Full IPv6
	{`\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b`, false, gateIPv6Shortest},                                         // Trailing ::
	{`\b::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b`, false, gateIPv6Shortest},                        // Leading ::
	{`\b(?:[0-9a-fA-F]{1,4}:){1,4}::(?:[0-9a-fA-F]{1,4}:){0,3}[0-9a-fA-F]{1,4}\b`, false, gateIPv6Mixed}, // Mixed :: in middle
	{`\b(?:[0-9a-fA-F]{1,4}:){1,5}::[0-9a-fA-F]{1,4}\b`, false, gateIPv6Mixed},                           // :: with 5 groups before
	{`\b(?:[0-9a-fA-F]{1,4}:){1,6}::\b`, false, gateIPv6Mixed},                                           // :: with 6 groups before
	{`\b::(?:[0-9a-fA-F]{1,4}:){1,6}[0-9a-fA-F]{1,4}\b`, false, gateIPv6Mixed},                           // :: with groups after
	{`\b(?:[0-9a-fA-F]{1,4}:){6}(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`, false, gateIPv6WithIPv4},               // IPv6 with IPv4 suffix
	// Database connection strings - preserve protocol name
	{`(?i)((?:mysql|postgresql|mongodb|redis|sqlite|cassandra|influx|cockroach|timescale|postgres)://)[^\s]{1,200}\b`, true, PatternGate{NeedScheme: true}},
	// JDBC connection strings - preserve jdbc:prefix
	{`(?i)((?:jdbc:)(?:mysql|postgresql|sqlserver|oracle|mongodb|redis|cassandra)://)[^\s]{1,200}\b`, false, PatternGate{NeedScheme: true}},
	{`(?i)((?:server|data source|host)[\s=:]+)[^\s;]{1,200}(?:;|\s|$)`, false, PatternGate{Keywords: kwServerHost}},
	{`(?i)((?:oracle|tns|sid)[\s=:]+)[^\s]{1,100}\b`, false, PatternGate{Keywords: kwServerHost}},
	{`(?i)(?:[\w.-]+:[\w.-]+@)(?:[\w.-]+|\([^\)]+\))(?::\d+)?(?:/[\w.-]+)?`, false, PatternGate{NeedAt: true}},
	// Phone numbers - global patterns
	{`(?i)((?:phone|mobile|tel|telephone|cell|cellular|fax|contact|number)[\s:=]+)[\+]?[(]?\d{1,4}[)]?[-\s.]?\(?\d{1,4}\)?[-\s.]?\d{1,9}[-\s.]?\d{0,9}\b`, true, PatternGate{Keywords: kwPhone}},
	{`\+\d{1,3}[- ]?\d{6,14}\b`, true, gatePhoneIntlPlus},                      // International: +XXXXXXXXXXXX (7-17 digits after +)
	{`\+[\d\s\-\(\)]{7,20}\b`, true, PatternGate{NeedPlus: true}},              // International phone with + and formatting (7-20 chars total, bounded)
	{`\b00[1-9]\d{6,14}\b`, true, gatePhoneIntl00},                             // 00 prefix international (9-17 digits total)
	{`\b(?:\(\d{3}\)\s?|\d{3}[-.\s])\d{3}[-.\s]?\d{4}\b`, true, gatePhoneNANP}, // NANP with required separator: (415) 555-2671 or 415-555-2671
	// Phone numbers with separators (7-13 digits total); full filter only,
	// to avoid false positives on dates.
	{`\b\d{3,5}[- ]\d{4,8}\b`, false, gatePhoneSep},
	{`\b0\d{3,5}[- ]?\d{4,8}\b`, true, gatePhone0Prefix}, // Starting with 0 and separators (8-14 digits total)

	// ===== Enterprise Patterns =====

	// Financial Services (PCI-DSS compliance) SWIFT/BIC codes (8 or 11 characters:
	// BBBBCCLLbbb) BBBB = bank code (4 letters), CC = country code (2 letters),
	// LL = location code (2 alphanumeric), bbb = branch code (optional 3 alphanumeric).
	// Context-aware pattern to reduce false positives: requires context keywords like "swift", "bic",
	// "bank". Only the KEYWORD alternation is case-insensitive;
	// the code value stays case-sensitive ([A-Z] only). Real SWIFT/BIC codes are uppercase,
	// and with a fully (?i) pattern any 8+ letter word after the keyword matched ("swift delivery",
	// "iban covered"). Root cause:
	// once "swift"/"iban"/... joined the couldContainSensitiveData pre-gate keyword list,
	// those benign digit-free phrases became reachable —
	// so the value shape must reject lowercase words.
	{`(?i:(?:swift|bic|bank[_-]?code|iban))[\s:=]+[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b`, true, PatternGate{Keywords: kwSwift}},
	// IBAN (International Bank Account Number) - generic pattern
	{`\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7,30}\b`, false, gateIBAN},
	// CVV/CVC codes with context
	{`(?i)(?:cvv|cvc|cv2|security[_-]?code|card[_-]?verification)[\s:=]+[0-9]{3,4}\b`, true, gateCvv},

	// Healthcare (HIPAA compliance)
	// ICD-10 Diagnosis codes with medical context (e.g., "diagnosis: A12.3", "icd10: S72.0")
	// Requires context keywords to reduce false positives from generic codes
	{`(?i)(?:icd[-_]?10?|diagnosis|diag|dx|diagnostic[_-]?code|clinical[_-]?code)[\s:=]+[A-Z][0-9]{2}(?:\.[0-9A-Z]{1,4})?\b`, true, gateIcd},
	// US National Provider Identifier (NPI) - 10 digits starting with 1 or 2
	// Context-aware pattern to reduce false positives from random 10-digit numbers
	{`(?i)(?:npi|national[_-]?provider[_-]?identifier|provider[_-]?id)[\s:=]+[12][0-9]{9}\b`, true, gateNPI},
	// Medical Record Numbers (MRN) with context
	{`(?i)(?:mrn|medical[_-]?record[_-]?number|patient[_-]?id|health[_-]?record)[\s:=]+[A-Za-z0-9]{6,20}\b`, true, PatternGate{Keywords: kwMrn}},
	// Health Insurance Claim Number (HICN) - Medicare format
	{`\b[0-9]{9}[A-Z]{1,2}\b`, false, gateHICN},

	// Government/Identity
	// US Passport numbers (9 digits, or 8 digits for older)
	{`(?i)(?:passport[_-]?number|passport[_-]?no|passport[_-]?id)[\s:=]+[0-9]{8,9}\b`, true, gatePassport},
	// US Driver's License with context (state-specific, generic)
	{`(?i)(?:driver[_-]?license|dl[_-]?number|license[_-]?number|drivers[_-]?license)[\s:=]+[A-Za-z0-9]{5,20}\b`, true, PatternGate{Keywords: kwLicense}},
	// US Tax ID / Employer Identification Number (EIN)
	{`\b[0-9]{2}-[0-9]{7}\b`, false, gateEIN},
	// UK National Insurance Number
	{`\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][0-9]{6}[A-D]\b`, false, gateUKNI},
	// Canadian Social Insurance Number (SIN) - with context to avoid false positives on phone numbers
	{`(?i)(?:sin|social[_-]?insurance[_-]?number|canadian[_-]?sin)[\s:=]+[0-9]{3}[- ]?[0-9]{3}[- ]?[0-9]{3}\b`, true, gateSIN},

	// Cloud Provider Tokens
	// GitHub tokens (merged: p=personal, o=oauth, u=user-to-server, s=server-to-server, r=refresh)
	{`\b(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{36}\b`, true, PatternGate{Literals: litGHP}},
	// Slack tokens
	{`\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}\b`, true, gateSlack},
	// Stripe keys (merged: sk=secret, rk=restricted, stk=connect token)
	{`\b(?:sk|rk|stk)_live_[0-9a-zA-Z]{24,64}\b`, true, PatternGate{Literals: litLive}},
	// GCP Service Account (JSON key structure indicator)
	// {100,4000} exceeded Go regexp's max repeat count (1000) —
	// this pattern never compiled and GCP service-account keys were not redacted.
	// The open-ended max is linear:
	// [^"] cannot match the closing quote, so the scan is a single deterministic run.
	{`"private_key"\s*:\s*"[^"]{100,}"`, true, PatternGate{Literals: litPrivKey}},
	// Azure Connection String
	{`(?i)(?:connection[_-]?string|connstr|azure[_-]?connection)[\s:=]+[^\s]{50,500}`, true, PatternGate{Keywords: kwConn}},
	// Generic OAuth/Refresh tokens with context
	{`(?i)(?:refresh[_-]?token|access[_-]?token|auth[_-]?token|bearer)[\s:=]+[A-Za-z0-9_\-\.]{20,256}\b`, true, PatternGate{Keywords: kwCredentials}}, // Bounded max

	// ===== Log4Shell and JNDI Injection Patterns =====
	// CVE-2021-44228 - Log4Shell vulnerability patterns
	{`\$\{jndi:[^}]{0,200}\}`, true, PatternGate{NeedDollarBrk: true, Literals: litJndi}},           // Basic JNDI lookup (bounded)
	{`\$\{(?:lower|upper) *: *j[a-z]{0,10}\}`, false, PatternGate{NeedDollarBrk: true}},             // Obfuscated JNDI (bounded)
	{`\$\{[^}]{0,100}jndi[^}]{0,100}\}`, true, PatternGate{NeedDollarBrk: true, Literals: litJndi}}, // Any JNDI in expression (bounded)
	// Suspicious protocols in logs (potential JNDI/RMI/LDAP injection)
	{`(?i)(?:ldap|ldaps|rmi|dns|iiop|corba)://[^\s]{1,200}`, false, PatternGate{NeedScheme: true}},

	// ===== Modern Authentication Tokens =====
	// Anthropic and OpenAI API keys (merged: sk-ant, sk-proj)
	{`\bsk-(?:ant|proj)-[A-Za-z0-9_-]{32,128}\b`, true, PatternGate{Literals: litSk}},
	// GitLab Personal Access Tokens
	{`\bglpat-[A-Za-z0-9_-]{20,128}\b`, true, PatternGate{Literals: litGlpat}}, // Bounded max
	// Google OAuth tokens
	{`\b(?:ya29\.|1//)[A-Za-z0-9_\-\.]{20,256}\b`, true, PatternGate{Literals: litYa29}}, // Bounded max
	// AWS STS Session Tokens
	{`\bFwoGZXIvYXdz[ A-Za-z0-9/+=]{40,256}\b`, false, PatternGate{Literals: litFwo}}, // Bounded max

	// ===== Message Queue and Streaming =====
	// RabbitMQ connection strings
	{`(?i)(?:amqp|amqps)://[^\s]{1,200}\b`, true, PatternGate{NeedScheme: true}},
	// NATS connection strings
	{`(?i)nats://[^\s]{1,200}\b`, false, PatternGate{NeedScheme: true}},
	// Kafka connection strings (bootstrap servers)
	{`(?i)(?:kafka|bootstrap[_-]?server)[\s:=]+[a-z0-9._-]+:\d{1,5}`, false, PatternGate{Keywords: kwKafka}},

	// ===== International Identifiers =====
	// Australia ABN (Australian Business Number) —
	// requires a separator to avoid matching generic 11-digit numbers.
	{`\b\d{2}[- ]\d{3}[- ]?\d{3}[- ]\d{3}\b`, false, gateABN},
	// New Zealand IRD (Inland Revenue Department) Number
	{`\b\d{8,9}\b`, false, gateNZIRD},
	// Chile RUT (Rol Único Tributario)
	{`\b\d{1,2}\.\d{3}\.\d{3}-[\dKk]\b`, false, gateRUT},
	// Brazil CPF
	{`\b\d{3}\.\d{3}\.\d{3}-\d{2}\b`, false, gateCPF},
	// Mexico RFC (Registro Federal de Contribuyentes)
	{`\b[A-ZÑ&]{3,4}\d{6}[A-Z0-9]{3}\b`, false, gateRFC},

	// ===== Biometric and Identity =====
	// Fingerprint template identifiers
	{`(?i)(?:fingerprint[_-]?template|fp[_-]?id)[\s:=]+[A-Za-z0-9_-]{10,128}\b`, true, PatternGate{Keywords: kwBio}}, // Bounded max
	// Face recognition template identifiers
	{`(?i)(?:face[_-]?template|face[_-]?id)[\s:=]+[A-Za-z0-9_-]{10,128}\b`, true, PatternGate{Keywords: kwBio}}, // Bounded max
	// Biometric data indicators
	{`(?i)(?:biometric[_-]?data|bio[_-]?hash)[\s:=]+[A-Za-z0-9+/=]{20,256}\b`, true, PatternGate{Keywords: kwBio}}, // Bounded max
}

var (
	// CompiledFullPatterns holds every AllPatterns pattern compiled for the full filter.
	CompiledFullPatterns []*regexp.Regexp
	// CompiledBasicPatterns holds the AllPatterns patterns flagged Basic (basic filter).
	CompiledBasicPatterns []*regexp.Regexp
	// FullPatternGates holds each pattern's gate, index-aligned with CompiledFullPatterns.
	FullPatternGates []PatternGate
	// BasicPatternGates holds each pattern's gate, index-aligned with CompiledBasicPatterns.
	BasicPatternGates []PatternGate
	// PatternsOnce guards InitPatterns' one-time compilation.
	PatternsOnce sync.Once
)

// InitPatterns initializes the pre-compiled regex patterns, once on first use.
func InitPatterns() {
	PatternsOnce.Do(func() {
		CompiledFullPatterns = make([]*regexp.Regexp, 0, len(AllPatterns))
		CompiledBasicPatterns = make([]*regexp.Regexp, 0, len(AllPatterns))
		FullPatternGates = make([]PatternGate, 0, len(AllPatterns))
		BasicPatternGates = make([]PatternGate, 0, len(AllPatterns))

		for _, pd := range AllPatterns {
			// Skip ReDoS check for built-in patterns (already validated)
			re, err := regexp.Compile(pd.Pattern)
			if err != nil {
				// SECURITY: a built-in pattern that fails to compile is silently absent from every filter,
				// weakening redaction with no other signal (gates stay aligned, so nothing detects the loss).
				// The warning is therefore unconditional — compare compileExtraPatterns in the root package,
				// which panics for the same reason on hardcoded patterns.
				fmt.Fprintf(os.Stderr, "dd: warning: failed to compile pattern %q: %v\n", pd.Pattern, err)
				continue
			}
			// Gate slices stay index-aligned with the compiled pattern slices.
			CompiledFullPatterns = append(CompiledFullPatterns, re)
			FullPatternGates = append(FullPatternGates, pd.Gate)
			if pd.Basic {
				CompiledBasicPatterns = append(CompiledBasicPatterns, re)
				BasicPatternGates = append(BasicPatternGates, pd.Gate)
			}
		}
	})
}

// HasNestedQuantifiers checks a regex pattern for nested quantifiers,
// which cause exponential backtracking (ReDoS).
// It returns true for dangerous shapes like (a+)+, a++, or a{1,10000}.
func HasNestedQuantifiers(pattern string, maxQuantifierRange int) bool {
	// Track consecutive quantifiers
	prevWasQuantifier := false
	// Inside an un-closed [...] class (classes are literal:
	// no quantifier semantics apply to their contents).
	inClass := false

	// Track if the content inside a group ends with a quantifier
	// This helps detect (a+)+ patterns
	groupEndsWithQuantifier := make(map[int]bool)
	// Track if a group contains alternation with quantified parts
	groupHasQuantifiedAlternation := make(map[int]bool)
	depth := 0

	for i := 0; i < len(pattern); i++ {
		c := pattern[i]

		// Inside a character class everything is literal — no quantifiers,
		// no groups.
		// A ']' as the first member (optionally after '^') is itself a literal member (RE2 semantics).
		// Skipping the class body here is what keeps "[{}]" and "[+]" from being parsed as quantifiers.
		if inClass {
			switch c {
			case '\\':
				i++ // skip the escaped member byte
			case ']':
				inClass = false
			}
			continue
		}

		switch c {
		case '\\':
			i++ // consume the escaped atom's second byte
			prevWasQuantifier = false
		case '[':
			inClass = true
			prevWasQuantifier = false
			if i+1 < len(pattern) && pattern[i+1] == '^' {
				i++
			}
			if i+1 < len(pattern) && pattern[i+1] == ']' {
				i++
			}
		case '(':
			depth++
			prevWasQuantifier = false
			groupEndsWithQuantifier[depth] = false
			groupHasQuantifiedAlternation[depth] = false
		case ')':
			if depth > 0 {
				// Check if this group is followed by a repeating quantifier (+, *, {n,})
				// AND the group content ends with a quantifier or has quantified alternation
				if i+1 < len(pattern) && (groupEndsWithQuantifier[depth] || groupHasQuantifiedAlternation[depth]) {
					next := pattern[i+1]
					// Only + and * are dangerous when applied to a quantified group
					// ? is safe because it's optional (no repetition)
					if next == '+' || next == '*' {
						return true
					}
					if next == '{' {
						// An open-ended range {n,} on a quantified group is equivalent to an unbounded quantifier:
						// (a+){1,} ~ (a+)+ — which causes catastrophic backtracking.
						// ValidateQuantifierRange intentionally accepts {n,} (it only bounds the upper value),
						// so detect it explicitly here. Bounded ranges {n,m} are acceptable;
						// excessively large ones are caught separately when the '{' case is processed below.
						end := strings.Index(pattern[i+1:], "}")
						if end != -1 {
							rangeContent := pattern[i+2 : i+1+end]
							if isOpenEndedRange(rangeContent) {
								return true
							}
						}
					}
				}
				delete(groupEndsWithQuantifier, depth)
				delete(groupHasQuantifiedAlternation, depth)
				depth--
			}
			prevWasQuantifier = false
		case '|':
			// Alternation - if we have a quantifier before this, mark the group
			if depth > 0 && prevWasQuantifier {
				groupHasQuantifiedAlternation[depth] = true
			}
			prevWasQuantifier = false
		case '+', '*', '?':
			// '?' directly after '(' is a group construct marker ((?:, (?i),
			// (?P<name>)), not a quantifier.
			if c == '?' && i > 0 && pattern[i-1] == '(' {
				prevWasQuantifier = false
				continue
			}
			// '+' or '*' directly after another quantifier is a nested quantifier ("a++", "a*+").
			// '?' after one is the LAZY modifier ("a*?", "a{1,3}?", "(?:ab)+?") —
			// the standard non-greedy idiom, safe in RE2 and rejected here for years.
			// Genuinely invalid doubles ("a*??") are rejected by regexp.Compile.
			if prevWasQuantifier && c != '?' {
				return true
			}
			// Mark that current depth ends with a quantifier
			if depth > 0 {
				groupEndsWithQuantifier[depth] = true
			}
			prevWasQuantifier = true
		case '{':
			end := strings.Index(pattern[i:], "}")
			if end == -1 {
				prevWasQuantifier = false // unterminated brace: literal text
				continue
			}
			rangeContent := pattern[i+1 : i+end]
			if !isQuantifierRangeShape(rangeContent) {
				// Literal braces ("x{a}y", "{2digits}" absent):
				// not a quantifier, so neither the range bound nor the consecutive-quantifier checks apply.
				prevWasQuantifier = false
				continue
			}
			// Check for consecutive quantifier like a{1,2}+
			if prevWasQuantifier {
				return true
			}

			// Check for excessive quantifier range
			if err := ValidateQuantifierRange(rangeContent, maxQuantifierRange); err != nil {
				return true
			}

			// Mark that current depth ends with a quantifier
			if depth > 0 {
				groupEndsWithQuantifier[depth] = true
			}
			prevWasQuantifier = true
			i += end
		default:
			// Reset for ordinary characters. |, ^, $, . keep the state:
			// they can combine with adjacent quantifiers in ways the checks above must still observe.
			if c != '|' && c != '^' && c != '$' && c != '.' {
				prevWasQuantifier = false
			}
		}
	}

	return false
}

// isQuantifierRangeShape reports whether s is the body of a repetition quantifier:
// "n", "n,", or "n,m" with digits.
// Anything else ("a", "", ",5") makes the surrounding braces literal text in RE2.
func isQuantifierRangeShape(s string) bool {
	comma := strings.IndexByte(s, ',')
	if comma == -1 {
		return isAllDigits(s)
	}
	lo, hi := s[:comma], s[comma+1:]
	if lo == "" || !isAllDigits(lo) {
		return false
	}
	return hi == "" || isAllDigits(hi)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ValidateQuantifierRange checks if a quantifier range is within safe limits.
func ValidateQuantifierRange(rangeStr string, maxQuantifierRange int) error {
	parts := strings.Split(rangeStr, ",")

	// Parse the maximum value
	var maxVal int
	var err error

	if len(parts) == 1 {
		// Exact count: {n}
		maxVal, err = parseCount(parts[0])
	} else if len(parts) == 2 {
		// Range: {n,m} or {n,}
		if parts[1] == "" {
			// Open-ended range {n,} - dangerous, but handled elsewhere
			return nil
		}
		maxVal, err = parseCount(parts[1])
	} else {
		return fmt.Errorf("invalid quantifier range")
	}

	if err != nil {
		return err
	}

	if maxVal > maxQuantifierRange {
		return fmt.Errorf("quantifier range %d exceeds maximum %d", maxVal, maxQuantifierRange)
	}

	return nil
}

// isOpenEndedRange reports whether a quantifier range body (the text between '{' and '}') is open-ended,
// i.e. of the form {n,} with no upper bound.
// Such a quantifier applied to a quantified group behaves like an unbounded repetition,
// and can trigger catastrophic backtracking.
// ValidateQuantifierRange accepts {n,} (it only bounds the upper value),
// so callers that must reject unbounded repetition use this helper instead.
func isOpenEndedRange(rangeStr string) bool {
	parts := strings.Split(rangeStr, ",")
	return len(parts) == 2 && parts[1] == ""
}

// parseCount parses a trimmed base-10 count (quantifier bounds);
// it is strconv.Atoi with whitespace tolerance,
// not a general ParseInt.
func parseCount(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty number")
	}
	return strconv.Atoi(s)
}

// SensitiveKeywords contains field names that indicate sensitive data.
// These keywords support both exact match and substring matching.
// For short keywords that may cause false positives (e.g., "db", "url"),
// use ExactMatchOnlyKeywords instead.
//
// Categories:
//   - Credentials: password, passwd, pwd, secret, token, bearer, auth, authorization, credential, credentials
//   - API Keys: api_key, apikey, api-key, access_key, accesskey, access-key, client_id, clientid, client_secret
//   - Secrets: secret_key, secretkey, secret-key, private_key, privatekey, private-key, private_key_id
//   - Session and Tokens: session_id, sessionid, session_token, refresh_token, refreshtoken,
//     access_token, accesstoken, oauth_token, auth_token, authtoken
//   - OAuth: consumer_key, consumer_secret
//   - PII: credit_card, creditcard, ssn, social_security
//   - Contact: phone, telephone, mobile, cell, cellular, tel, fax, contact, phonenumber, phone_number
//   - Database/Connection Strings: connection, database, hostname, endpoint
var SensitiveKeywords = map[string]struct{}{
	// Credentials
	"password":      {},
	"passwd":        {},
	"pwd":           {},
	"secret":        {},
	"token":         {},
	"bearer":        {},
	"auth":          {},
	"authorization": {},
	"credential":    {},
	"credentials":   {},

	// API Keys
	"api_key":       {},
	"apikey":        {},
	"api-key":       {},
	"access_key":    {},
	"accesskey":     {},
	"access-key":    {},
	"client_id":     {},
	"clientid":      {},
	"client_secret": {},

	// Secrets
	"secret_key":     {},
	"secretkey":      {},
	"secret-key":     {},
	"private_key":    {},
	"privatekey":     {},
	"private-key":    {},
	"private_key_id": {},

	// Session and Tokens
	"session_id":    {},
	"sessionid":     {},
	"session_token": {},
	"refresh_token": {},
	"refreshtoken":  {},
	"access_token":  {},
	"accesstoken":   {},
	"oauth_token":   {},
	"auth_token":    {},
	"authtoken":     {},

	// OAuth Consumer
	"consumer_key":    {},
	"consumer_secret": {},

	// Personal Identifiable Information (PII)
	"credit_card":     {},
	"creditcard":      {},
	"ssn":             {},
	"social_security": {},

	// Contact Information
	"phone":        {},
	"telephone":    {},
	"mobile":       {},
	"cell":         {},
	"cellular":     {},
	"tel":          {},
	"fax":          {},
	"contact":      {},
	"phonenumber":  {},
	"phone_number": {},

	// Database/Connection Strings (longer forms that are less likely to cause false positives)
	"connection": {},
	"database":   {},
	"hostname":   {},
	"endpoint":   {},
}

// ExactMatchOnlyKeywords contains keywords that should only match exactly.
// These are typically short words that could cause false positives with substring matching.
// For example, "db" should not match "mongodb", and "url" should not match "curl".
var ExactMatchOnlyKeywords = map[string]struct{}{
	// Short words that need exact matching to avoid false positives
	"conn": {},
	"dsn":  {},
	"db":   {},
	"host": {},
	"uri":  {},
	"url":  {},
}

// Pre-computed keyword lookup structures
var (
	// substringCheckKeywords contains the sensitive keywords for substring matching
	substringCheckKeywords []string
	// substringKeywordIndex maps a first byte to indices in substringCheckKeywords,
	// for keywords starting with that byte.
	// It lets IsSensitiveKey's substring pass compare only candidates that can begin at the current position,
	// instead of running strings.Contains for every keyword (measured at ~29% of structured-logging CPU).
	// Only lowercase bytes are registered:
	// the scan runs over the already-lowercased key (unlike features.go's keywordIndex,
	// which scans raw mixed-case input and therefore needs both cases).
	substringKeywordIndex [256][]int
	// keywordInitOnce ensures keyword slices are initialized only once
	keywordInitOnce sync.Once
)

// initKeywordSlices initializes the substring keyword index for compound-key matching.
// This is called once on first use.
func initKeywordSlices() {
	keywordInitOnce.Do(func() {
		// Exact matching reads SensitiveKeywords / ExactMatchOnlyKeywords directly (map lookups);
		// only the substring pass needs an index.
		substringCheckKeywords = make([]string, 0, len(SensitiveKeywords))
		for k := range SensitiveKeywords {
			substringCheckKeywords = append(substringCheckKeywords, k)
		}
		for i, kw := range substringCheckKeywords {
			substringKeywordIndex[kw[0]] = append(substringKeywordIndex[kw[0]], i)
		}
	})
}

// sensitiveKeyCacheTable is a direct-mapped slot table caching IsSensitiveKey
// results (key → bool) so repeated field keys — the common case in structured
// logging, where the same keys are logged on every entry — skip the lowercase
// pass, both exact-map probes, and the indexed substring scan.
// Reads are a single atomic pointer load plus a full string compare; the
// keyword tables are populated at init and never mutated (IsSensitiveKey is a
// pure function of its input), so entries cannot go stale.
// A collision overwrites the slot (the eviction), bounding memory at the slot
// count: hostile key floods degrade to recompute-per-miss, never to growth.
// The previous sync.Map probe showed at ~6% of the structured-logging hot path.
const (
	sensitiveKeyCacheSlots = 2048
	// maxCachedSensitiveKeyLen matches the field-key validation limit; longer
	// keys are computed but never cached (see the store gate in IsSensitiveKey).
	maxCachedSensitiveKeyLen = 256
)

var sensitiveKeyCacheTable [sensitiveKeyCacheSlots]atomic.Pointer[sensitiveKeyCacheEntry]

// sensitiveKeyCacheEntry stores one cached (key, verdict) pair.
type sensitiveKeyCacheEntry struct {
	key   string
	value bool
}

// sensitiveKeySlot returns the slot for a key (FNV-1a; field keys are short,
// so the few-byte hash beats the previous sync.Map traversal on every hit).
func sensitiveKeySlot(key string) *atomic.Pointer[sensitiveKeyCacheEntry] {
	h := uint64(14695981039346656037)
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= 1099511628211
	}
	return &sensitiveKeyCacheTable[(h>>40)&(sensitiveKeyCacheSlots-1)]
}

// IsSensitiveKey reports whether a key indicates sensitive data,
// via exact map lookups plus an indexed substring scan for compound keys.
// Exact matching probes the maps directly:
// profiling showed the old binary searches' log(n) comparisons were most of this function's cost.
func IsSensitiveKey(key string) bool {
	if key == "" {
		return false
	}

	// Result cache:
	// one lock-free probe replaces the scans below for every key repeat (the dominant hot-path case).
	slot := sensitiveKeySlot(key)
	if entry := slot.Load(); entry != nil && entry.key == key {
		return entry.value
	}
	result := isSensitiveKeyUncached(key)
	// Store only bounded keys: field keys validate at 256 bytes, so anything
	// longer is pathological (distinct huge keys collide in the same slot
	// anyway) and retaining it would defeat the table's hard memory bound.
	if len(key) <= maxCachedSensitiveKeyLen {
		slot.Store(&sensitiveKeyCacheEntry{key: key, value: result})
	}
	return result
}

// isSensitiveKeyUncached computes IsSensitiveKey from the keyword tables.
func isSensitiveKeyUncached(key string) bool {
	// Ensure keyword slices are initialized
	initKeywordSlices()

	// Convert key to lowercase inline to avoid allocation
	keyLen := len(key)
	var lowerKey string

	if keyLen <= 64 {
		// Single scan: lowercase A-Z in place;
		// if the key has no uppercase byte (the common case for snake_case/camelCase-lower keys),
		// reuse the original string instead of materializing a copy.
		var lowerBuf [64]byte
		hasUpper := false
		for i := 0; i < keyLen; i++ {
			c := key[i]
			if c >= 'A' && c <= 'Z' {
				c += 32 // ASCII lowercase conversion
				hasUpper = true
			}
			lowerBuf[i] = c
		}
		if hasUpper {
			lowerKey = string(lowerBuf[:keyLen])
		} else {
			lowerKey = key
		}
	} else {
		// Use strings.ToLower for long keys
		lowerKey = strings.ToLower(key)
	}

	// Fast path: direct map lookups for exact match
	if _, ok := SensitiveKeywords[lowerKey]; ok {
		return true
	}
	if _, ok := ExactMatchOnlyKeywords[lowerKey]; ok {
		return true
	}

	// Substring match for compound keys like "user_password", "api_key_secret", etc.
	// Walk the key once;
	// at each position only compare keywords that begin with that byte (via substringKeywordIndex).
	// A keyword longer than the remaining key cannot start here,
	// so long keywords are skipped without a scan.
	if sensitiveKeyLookup(lowerKey) {
		return true
	}

	// SECURITY: fold Unicode look-alikes before giving up.
	// Fullwidth forms ("ｐassword", U+FF01–U+FF5E) and Latin-1 accented letters ("Pássword")
	// otherwise bypass every table and the ASCII-only substring index.
	for i := 0; i < keyLen; i++ {
		if lowerKey[i] >= 0x80 {
			if folded := foldKeyToASCII(lowerKey); folded != lowerKey {
				return sensitiveKeyLookup(folded)
			}
			break
		}
	}

	return false
}

// sensitiveKeyLookup probes the exact-match tables and the indexed substring scan for an already-lowercased key.
func sensitiveKeyLookup(lowerKey string) bool {
	if _, ok := SensitiveKeywords[lowerKey]; ok {
		return true
	}
	if _, ok := ExactMatchOnlyKeywords[lowerKey]; ok {
		return true
	}
	keyLen := len(lowerKey)
	for i := 0; i < keyLen; i++ {
		for _, ki := range substringKeywordIndex[lowerKey[i]] {
			kw := substringCheckKeywords[ki]
			if i+len(kw) > keyLen {
				continue
			}
			if matchKeywordAt(lowerKey, i, kw) {
				return true
			}
		}
	}
	return false
}

// latin1AccentFold maps U+00C0–U+00FF onto base ASCII letters (0 = no fold:
// ×, ÷, þ have no single-letter ASCII equivalent). ß is special-cased to "ss" in foldKeyToASCII.
var latin1AccentFold = [64]byte{
	'a', 'a', 'a', 'a', 'a', 'a', 'a', 'c', // C0-C7
	'e', 'e', 'e', 'e', 'i', 'i', 'i', 'i', // C8-CF
	'd', 'n', 'o', 'o', 'o', 'o', 'o', 0, // D0-D7
	'o', 'u', 'u', 'u', 'u', 'y', 0, 0, // D8-DF
	'a', 'a', 'a', 'a', 'a', 'a', 'a', 'c', // E0-E7
	'e', 'e', 'e', 'e', 'i', 'i', 'i', 'i', // E8-EF
	'd', 'n', 'o', 'o', 'o', 'o', 'o', 0, // F0-F7
	'o', 'u', 'u', 'u', 'u', 'y', 0, 'y', // F8-FF
}

// foldKeyToASCII maps fullwidth (U+FF01–U+FF5E)
// and Latin-1 accented runes of an already-lowercased key,
// onto their base ASCII forms. Invalid UTF-8 bytes are preserved (lookups simply miss).
// Returns the input unchanged when nothing folds.
func foldKeyToASCII(s string) string {
	var b []byte
	folded := false
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			b = append(b, c)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b = append(b, c)
			i++
			continue
		}
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			b = append(b, byte(r-0xFF00+0x20))
			folded = true
		case r == 'ß':
			b = append(b, 's', 's')
			folded = true
		case r >= 0xC0 && r <= 0xFF:
			if f := latin1AccentFold[r-0xC0]; f != 0 {
				b = append(b, f)
				folded = true
			} else {
				b = utf8.AppendRune(b, r)
			}
		default:
			b = utf8.AppendRune(b, r)
		}
		i += size
	}
	if !folded {
		return s
	}
	return string(b)
}
