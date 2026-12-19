package jsonapi

import (
	"bytes"
	"strings"
	"testing"

	"github.com/gopasspw/gopass/pkg/passkey"
)

func FuzzReadRequest(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte(" "))
	f.Add([]byte("\x00\x00\x00\x00"))
	f.Add([]byte("\x02\x00\x00\x00{}"))
	f.Add([]byte("\xff\xff\xff\xff{}"))
	f.Add([]byte("\x00\x00\x00\x01"))
	f.Add([]byte(writeMessageWithLength(`{"type":"query","query":"test"}`)))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = readRequest(bytes.NewReader(data))
	})
}

func FuzzValidateSecretName(f *testing.F) {
	f.Add("")
	f.Add("foo/bar")
	f.Add("../etc/passwd")
	f.Add(".git/config")
	f.Add("team/.gpg-id")
	f.Add("C:foo\\bar")
	f.Add("foo\x00bar")
	f.Add("GIT~1/x")

	f.Fuzz(func(_ *testing.T, name string) {
		_ = validateSecretName(name)
	})
}

func FuzzIsPasskeyPath(f *testing.F) {
	f.Add("passkeys/example.com/alice")
	f.Add("team/Passkeys/example.com/bob")
	f.Add("custom/keys/example.com/alice")
	f.Add("websites/example.com/password")
	f.Add("passkeys/example.com/")
	f.Add("team/passkeys//bob")

	f.Fuzz(func(t *testing.T, name string) {
		parts := strings.Split(name, "/")
		n := len(parts)
		want := n >= 3 && parts[n-1] != "" && parts[n-2] != "" &&
			(strings.EqualFold(parts[n-3], "passkeys") || strings.EqualFold(strings.Join(parts[:n-2], "/"), "custom/keys"))
		if isPasskeyPath(name, "custom/keys") != want {
			t.Fatalf("unexpected passkey path classification for %q: want %t", name, want)
		}
	})
}

func FuzzIsPasskeyField(f *testing.F) {
	f.Add("passkey")
	f.Add("/passkey")
	f.Add(`p\asskey`)
	f.Add(`[.%ask]`)
	f.Add(`"passkey"`)
	f.Add(`foo\`)
	f.Add(".")
	f.Add("/")

	f.Fuzz(func(t *testing.T, key string) {
		isPK := isPasskeyField(key)
		safeNested := isSafeNestedKeyPath(key)
		if isPK && safeNested {
			t.Fatalf("key %q was classified as both passkey field and safe nested key path", key)
		}
	})
}

func FuzzNormalizeHost(f *testing.F) {
	f.Add("")
	f.Add("example.com")
	f.Add("SUB.CO.UK.")
	f.Add("foo/bar")
	f.Add("127.0.0.1")
	f.Add("..example.com..")

	f.Fuzz(func(t *testing.T, host string) {
		norm, ok := normalizeHost(host)
		_ = isPublicSuffix(host)
		if ok {
			if len(norm) > maxHostLength {
				t.Fatalf("normalized host exceeded max length: %d", len(norm))
			}
			if strings.ContainsAny(norm, "/\\\r\n\x00") {
				t.Fatalf("normalized host contains forbidden characters: %q", norm)
			}
		}
	})
}

func FuzzConsentQuestion(f *testing.F) {
	f.Add("example.com", "https://example.com", "https://top.example", "alice", "Alice", "passkeys/example.com/alice")
	f.Add("example.com\nfake", "https://example.com\x00evil", "", "bob\x1b[31m\u202e", "", "passkeys/example.com/bob\n")

	f.Fuzz(func(t *testing.T, rpID, origin, topOrigin, userName, userDisplay, entry string) {
		for _, op := range []passkey.Operation{
			passkey.OperationRegister,
			passkey.OperationAuthenticate,
			passkey.OperationDisclose,
		} {
			q, err := consentQuestion(passkey.ConsentRequest{
				Operation:       op,
				RPID:            rpID,
				Origin:          origin,
				TopOrigin:       topOrigin,
				UserName:        userName,
				UserDisplayName: userDisplay,
				Entry:           entry,
				Destination:     entry,
			})
			if err != nil {
				t.Fatalf("unexpected error for valid operation %v: %v", op, err)
			}
			if strings.ContainsRune(q, '\x00') || strings.ContainsRune(q, '\r') || strings.ContainsRune(q, '\x1b') {
				t.Fatalf("consent question leaked control character: %q", q)
			}
		}
	})
}
