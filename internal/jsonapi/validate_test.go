package jsonapi

import (
	"strings"
	"testing"

	"github.com/gopasspw/gopass/pkg/passkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateSecretName(t *testing.T) {
	t.Parallel()

	valid := []string{
		"foo",
		"foo/bar",
		"websites/example.com/alice",
		"passkeys/example.com/alice",
		"team/Passkeys/login.example.com/shared",
		"a.b/c_d/e-f",
	}
	for _, name := range valid {
		require.NoError(t, validateSecretName(name), "expected valid: %q", name)
	}

	invalid := []string{
		"",
		"/",
		"/etc/passwd",
		"foo/",
		"foo//bar",
		"foo\\bar",
		"..",
		"../secret",
		"foo/../bar",
		".",
		"./foo",
		"foo/./bar",
		"-flag",
		"foo/-flag",
		"foo.",
		"foo ",
		"foo\x00bar",
		"foo\nbar",
		"foo\rbar",
		"foo\x1bbar",
		"C:foo",
		"C:/foo",
		".git",
		"team/.git/config",
		".jj/store",
		".gpg-id",
		"team/.gpg-id",
		".age-recipients",
		".public-keys/key",
		"config",
		"team/config",
		"config.worktree",
		"GIT~1/config",
		"gi1a2b~1/config",
		"JJ~1/foo",
		"con",
		"team/NUL.txt",
		"com1",
		"lpt9",
	}
	for _, name := range invalid {
		require.Error(t, validateSecretName(name), "expected invalid: %q", name)
	}
}

func TestIsPasskeyField(t *testing.T) {
	t.Parallel()

	passkeyKeys := []string{
		"passkey",
		"Passkey",
		"PASSKEY",
		" passkey ",
		"$.passkey",
		".passkey",
		"/passkey",
		"..passkey",
		"$..passkey",
		"passkey.key",
		"passkey/key",
		"passkey[0]",
		`"passkey"`,
		`'passkey'`,
		`["passkey"]`,
		`['passkey']`,
		`p\asskey`,
		`\passkey`,
		`foo.passkey`,
		`foo/passkey`,
		`[.=passkey]`,
		`[.%"passkey"]`,
	}
	for _, k := range passkeyKeys {
		assert.True(t, isPasskeyField(k), "expected passkey field: %q", k)
	}

	safeKeys := []string{
		"",
		"login",
		"username",
		"user",
		"url",
		"sub.subentry",
		"passkeys",
		"passkey_id",
	}
	for _, k := range safeKeys {
		assert.False(t, isPasskeyField(k), "expected non-passkey field: %q", k)
	}
}

func TestIsSafeNestedKeyPath(t *testing.T) {
	t.Parallel()

	for _, k := range []string{"login", "sub.subentry", "a.b.c", "my-key.value_1"} {
		assert.True(t, isSafeNestedKeyPath(k), "expected safe: %q", k)
	}

	for _, k := range []string{
		"",
		" ",
		" login",
		"login ",
		".",
		"/",
		"..",
		"...",
		"/login",
		".login",
		"login.",
		"a..b",
		"foo\\",
		"\\",
		`"login"`,
		`'login'`,
		"[.^p]",
		"[.%ask]",
		"[.$key]",
		"[.=login]",
		"$.login",
		"sub.passkey",
		"passkey.sub",
		"foo\nbar",
	} {
		assert.False(t, isSafeNestedKeyPath(k), "expected unsafe: %q", k)
	}
}

func TestIsPublicSuffixAndNormalizeHost(t *testing.T) {
	t.Parallel()

	assert.True(t, isPublicSuffix("co.uk"))
	assert.True(t, isPublicSuffix("CO.UK"))
	assert.True(t, isPublicSuffix("co.uk."))
	assert.True(t, isPublicSuffix("com."))
	assert.True(t, isPublicSuffix("dyndns.org"))
	assert.True(t, isPublicSuffix("GITHUB.IO"))
	assert.True(t, isPublicSuffix(""))
	assert.True(t, isPublicSuffix("."))
	assert.True(t, isPublicSuffix(".."))
	assert.True(t, isPublicSuffix("127.0.0.1"))

	assert.False(t, isPublicSuffix("amazon.co.uk"))
	assert.False(t, isPublicSuffix("AMAZON.CO.UK"))
	assert.False(t, isPublicSuffix("amazon.co.uk."))
	assert.False(t, isPublicSuffix("foo.dyndns.org"))

	h, ok := normalizeHost("  Example.COM.  ")
	assert.True(t, ok)
	assert.Equal(t, "example.com", h)

	for _, bad := range []string{
		"",
		".",
		".example.com",
		"example..com",
		"example.com..",
		"foo/bar.com",
		"foo\\bar.com",
		"example.com\n",
		"example .com",
		strings.Repeat("a", maxHostLength+1),
	} {
		_, ok := normalizeHost(bad)
		assert.False(t, ok, "expected invalid host: %q", bad)
	}
}

func TestMatchesHost(t *testing.T) {
	t.Parallel()

	assert.True(t, matchesHost("awesomePrefix/b/some.other.host", "some.other.host"))
	assert.True(t, matchesHost("awesomePrefix/SOME.OTHER.HOST/other", "some.other.host"))
	assert.True(t, matchesHost("somename/github.com", "github.com"))
	assert.False(t, matchesHost("awesomePrefix/evilsome.other.host", "some.other.host"))
	assert.False(t, matchesHost("evilsome.other.host/something", "some.other.host"))
}

func TestValidatePasskeyOriginBounds(t *testing.T) {
	t.Parallel()

	require.NoError(t, validatePasskeyOriginBounds(passkey.Origin{
		Origin:    "https://example.com",
		TopOrigin: "https://top.example.com",
	}, "example.com"))

	err := validatePasskeyOriginBounds(passkey.Origin{
		Origin: "https://" + strings.Repeat("a", maxOriginLength),
	}, "example.com")
	require.Error(t, err)
	var pe *passkey.Error
	require.ErrorAs(t, err, &pe)
	assert.Equal(t, passkey.SecurityError, pe.Name)

	err = validatePasskeyOriginBounds(passkey.Origin{
		Origin:    "https://example.com",
		TopOrigin: "https://" + strings.Repeat("a", maxOriginLength),
	}, "example.com")
	require.Error(t, err)

	err = validatePasskeyOriginBounds(passkey.Origin{
		Origin: "https://example.com",
	}, strings.Repeat("a", maxRPIDLength+1))
	require.Error(t, err)
}
