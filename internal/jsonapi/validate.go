package jsonapi

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/gopasspw/gopass/pkg/passkey"
	"golang.org/x/net/publicsuffix"
)

const (
	// maxGeneratedPasswordLength caps generated password length to prevent
	// CPU/memory exhaustion from untrusted requests.
	maxGeneratedPasswordLength = 1024
	// maxHostLength is the maximum length of a DNS hostname (RFC 1035).
	maxHostLength = 253
	// maxOriginLength caps WebAuthn origin/top_origin strings before URL/IDNA parsing.
	maxOriginLength = 2048
	// maxRPIDLength caps raw RP ID input before IDNA conversion (matching gopass).
	maxRPIDLength = 1024
)

// reservedSecretComponents lists VCS and gopass store metadata filenames that
// must never be addressed as secret names.
var reservedSecretComponents = map[string]struct{}{
	".git":                 {},
	".jj":                  {},
	".fslckout":            {},
	"_fossil_":             {},
	".public-keys":         {},
	".gpg-keys":            {},
	".gpg-id":              {},
	".age-recipients":      {},
	".age-ids":             {},
	".plain-id":            {},
	".gopass-mapping":      {},
	".gitattributes":       {},
	".gitignore":           {},
	".pass-template":       {},
	".gopass-audit-ignore": {},
	"config":               {},
	"config.worktree":      {},
}

var windowsReservedDevices = map[string]struct{}{
	"con":  {},
	"prn":  {},
	"aux":  {},
	"nul":  {},
	"com0": {}, "com1": {}, "com2": {}, "com3": {}, "com4": {},
	"com5": {}, "com6": {}, "com7": {}, "com8": {}, "com9": {},
	"lpt0": {}, "lpt1": {}, "lpt2": {}, "lpt3": {}, "lpt4": {},
	"lpt5": {}, "lpt6": {}, "lpt7": {}, "lpt8": {}, "lpt9": {},
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// isReservedShortVCSName checks NTFS 8.3 short aliases for .git and .jj
// (GIT~1..GIT~9, hashed GI<hex>~1..9, JJ~1..JJ~9).
func isReservedShortVCSName(lower string) bool {
	n := len(lower)
	if n < 4 || lower[n-2] != '~' || lower[n-1] < '1' || lower[n-1] > '9' {
		return false
	}

	if lower[:n-2] == "git" || lower[:n-2] == "jj" {
		return true
	}

	if n >= 5 && n <= 8 && strings.HasPrefix(lower, "gi") {
		for i := 2; i < n-2; i++ {
			if !isASCIIHex(lower[i]) {
				return false
			}
		}

		return true
	}

	return false
}

func isWindowsReservedDevice(base string) bool {
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}

	_, ok := windowsReservedDevices[base]

	return ok
}

// validateSecretName checks that a secret name is safe to pass to the store.
// It mirrors gopass's internal/store.ValidateSecretName to provide defense in
// depth at the native messaging boundary.
func validateSecretName(name string) error {
	if name == "" {
		return fmt.Errorf("invalid secret name: must not be empty")
	}

	if strings.ContainsRune(name, '\\') {
		return fmt.Errorf("invalid secret name: must not contain backslashes")
	}

	for _, r := range name {
		if unicode.IsControl(r) {
			return fmt.Errorf("invalid secret name: must not contain control characters")
		}
	}

	if strings.Contains(name, "//") {
		return fmt.Errorf("invalid secret name: must not contain consecutive slashes")
	}

	if strings.HasPrefix(name, "/") {
		return fmt.Errorf("invalid secret name: must not start with a slash")
	}

	if filepath.IsAbs(name) || (len(name) >= 2 && isASCIIAlpha(name[0]) && name[1] == ':') {
		return fmt.Errorf("invalid secret name: must not be an absolute or drive-relative path")
	}

	if strings.HasSuffix(name, "/") {
		return fmt.Errorf("invalid secret name: must not end with a slash")
	}

	for part := range strings.SplitSeq(name, "/") {
		if err := validateSecretPathPart(part); err != nil {
			return err
		}
	}

	return nil
}

func validateSecretPathPart(part string) error {
	if part == ".." {
		return fmt.Errorf("invalid secret name: must not contain path traversal")
	}

	if part == "." {
		return fmt.Errorf("invalid secret name: must not contain current directory component")
	}

	if strings.HasPrefix(part, "-") {
		return fmt.Errorf("invalid secret name: path component must not start with '-'")
	}

	if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
		return fmt.Errorf("invalid secret name: path component must not end with a dot or space")
	}

	norm := part
	if i := strings.IndexByte(norm, ':'); i >= 0 {
		norm = norm[:i]
	}
	norm = strings.ToLower(strings.TrimRight(norm, ". "))

	if _, reserved := reservedSecretComponents[norm]; reserved || isReservedShortVCSName(norm) {
		return fmt.Errorf("invalid secret name: path component is reserved")
	}

	if isWindowsReservedDevice(norm) {
		return fmt.Errorf("invalid secret name: path component is a reserved device name")
	}

	return nil
}

// isPasskeyField reports whether a key or YAML/JSON path expression addresses
// a passkey entry (including backslash-escaped, quoted, slash-delimited, or
// bracket-wrapped forms).
func isPasskeyField(key string) bool {
	unescaped := unescapeBackslashes(key)
	for tok := range strings.FieldsFuncSeq(unescaped, isPathDelimiter) {
		if strings.EqualFold(tok, passkey.SecretKey) {
			return true
		}
	}

	return false
}

func unescapeBackslashes(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))

	escaped := false
	for _, r := range s {
		if escaped {
			b.WriteRune(r)
			escaped = false

			continue
		}

		if r == '\\' {
			escaped = true

			continue
		}

		b.WriteRune(r)
	}

	return b.String()
}

func isPathDelimiter(r rune) bool {
	if unicode.IsSpace(r) {
		return true
	}

	switch r {
	case '.', '/', '[', ']', '\'', '"', '$', '=', '^', '%':
		return true
	default:
		return false
	}
}

// isSafeNestedKeyPath reports whether key is a plain dot-separated nested YAML
// key path without yamlpath metacharacters, root-map dumps, backslash escapes,
// quotes, or key-search operators.
func isSafeNestedKeyPath(key string) bool {
	if key == "" || strings.TrimSpace(key) != key {
		return false
	}

	if strings.ContainsAny(key, "\\/'\"[]$") {
		return false
	}

	for _, r := range key {
		if unicode.IsControl(r) {
			return false
		}
	}

	for seg := range strings.SplitSeq(key, ".") {
		if seg == "" || strings.EqualFold(seg, passkey.SecretKey) {
			return false
		}
	}

	return true
}

// normalizeHost normalizes a queryHost hostname for case-insensitive matching
// and Public Suffix List lookups. It rejects empty, overly long, or malformed
// hostnames containing path separators, empty labels, or control characters.
func normalizeHost(host string) (string, bool) {
	for _, r := range host {
		if unicode.IsControl(r) {
			return "", false
		}
	}

	h := strings.ToLower(strings.Trim(host, " "))
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > maxHostLength {
		return "", false
	}

	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") || strings.ContainsAny(h, "/\\") {
		return "", false
	}

	for _, r := range h {
		if unicode.IsSpace(r) {
			return "", false
		}
	}

	return h, true
}

// isPublicSuffix returns true if host is empty, malformed, or a public suffix
// under which users can directly register names.
func isPublicSuffix(host string) bool {
	h, ok := normalizeHost(host)
	if !ok {
		return true
	}

	suffix, _ := publicsuffix.PublicSuffix(h)

	return h == suffix
}

// matchesHost reports whether any path component of entry equals host
// case-insensitively.
func matchesHost(entry, host string) bool {
	for seg := range strings.SplitSeq(entry, "/") {
		if strings.EqualFold(seg, host) {
			return true
		}
	}

	return false
}

// validatePasskeyOriginBounds rejects oversized origin or RP ID inputs before
// URL or IDNA processing.
func validatePasskeyOriginBounds(origin passkey.Origin, rpID string) error {
	if len(origin.Origin) > maxOriginLength {
		return &passkey.Error{
			Name: passkey.SecurityError,
			Err:  fmt.Errorf("origin exceeds maximum length (%d bytes)", maxOriginLength),
		}
	}

	if len(origin.TopOrigin) > maxOriginLength {
		return &passkey.Error{
			Name: passkey.SecurityError,
			Err:  fmt.Errorf("top_origin exceeds maximum length (%d bytes)", maxOriginLength),
		}
	}

	if len(rpID) > maxRPIDLength {
		return &passkey.Error{
			Name: passkey.SecurityError,
			Err:  fmt.Errorf("rpId exceeds maximum length (%d bytes)", maxRPIDLength),
		}
	}

	return nil
}
