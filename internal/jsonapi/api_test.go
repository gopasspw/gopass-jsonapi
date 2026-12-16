package jsonapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blang/semver/v4"
	"github.com/gopasspw/gopass/pkg/debug"
	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/apimock"
	"github.com/gopasspw/gopass/pkg/gopass/secrets/secparse"
	"github.com/gopasspw/gopass/pkg/otp"
	potp "github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type storedSecret struct {
	Name   []string
	Secret gopass.Secret
}

func TestRespondMessageBrokenInput(t *testing.T) {
	t.Parallel()

	// Garbage input whose 4-byte header exceeds maxMessageSize
	runRespondRawMessage(t, "1234Xabcd", "", "is too large", []storedSecret{})

	// Valid length prefix followed by truncated payload
	truncated := writeMessageWithLength(`{"type":"query","query":"test"}`)
	runRespondRawMessage(t, truncated[:len(truncated)-3], "", "incomplete message read", []storedSecret{})

	// Too short to determine message size
	runRespondRawMessage(t, " ", "", "not enough bytes read to determine message size", []storedSecret{})

	// Empty message
	runRespondMessage(t, "", "", "failed to unmarshal JSON message: unexpected end of JSON input", []storedSecret{})

	// Empty object
	runRespondMessage(t, "{}", "", `unknown message of type ""`, []storedSecret{})
}

func TestRespondGetVersion(t *testing.T) {
	t.Parallel()

	runRespondMessage(t,
		`{"type": "getVersion"}`,
		`{"version":"1.2.3-test","major":1,"minor":2,"patch":3}`,
		"",
		nil)
}

func newSec(t *testing.T, in string) gopass.Secret {
	t.Helper()

	debug.Log("in: %s", in)
	sec, err := secparse.Parse([]byte(in))
	require.NoError(t, err)

	return sec
}

func TestRespondMessageQuery(t *testing.T) {
	t.Parallel()

	secrets := []storedSecret{
		{[]string{"awesomePrefix", "foo", "bar"}, newSec(t, "20\n")},
		{[]string{"awesomePrefix", "fixed", "secret"}, newSec(t, "moar\n")},
		{[]string{"awesomePrefix", "fixed", "yamllogin"}, newSec(t, "thesecret\n---\nlogin: muh")},
		{[]string{"awesomePrefix", "fixed", "yamlother"}, newSec(t, "thesecret\n---\nother: meh")},
		{[]string{"awesomePrefix", "some.other.host", "other"}, newSec(t, "thesecret\n---\nother: meh")},
		{[]string{"awesomePrefix", "b", "some.other.host"}, newSec(t, "thesecret\n---\nother: meh")},
		{[]string{"awesomePrefix", "evilsome.other.host"}, newSec(t, "thesecret\n---\nother: meh")},
		{[]string{"evilsome.other.host", "something"}, newSec(t, "thesecret\n---\nother: meh")},
		{[]string{"awesomePrefix", "other.host", "other"}, newSec(t, "thesecret\n---\nother: meh")},
		{[]string{"somename", "github.com"}, newSec(t, "thesecret\n---\nother: meh")},
		{[]string{"somename", "co.uk"}, newSec(t, "shouldnotmatch\n")},
		{[]string{"somename", "github.io"}, newSec(t, "shouldnotmatch\n")},
		{[]string{"somename", "com."}, newSec(t, "shouldnotmatch\n")},
		{[]string{"login_entry"}, newSec(t, `thepass
---
login: thelogin
ignore: me
login_fields:
  first: 42
  second: ok
nologin_fields:
  subentry: 123`)},
		{[]string{"invalid_login_entry"}, newSec(t, `thepass
---
login: thelogin
ignore: me
login_fields: "invalid"`)},
	}

	for _, tc := range []struct {
		desc string
		in   string
		out  string
	}{
		{
			desc: "query for keys without any matches",
			in:   `{"type":"query","query":"notfound"}`,
			out:  `^\[\]$`,
		},
		{
			desc: "query for keys with matching one",
			in:   `{"type":"query","query":"foo"}`,
			out:  `^\["awesomePrefix/foo/bar"\]$`,
		},
		{
			desc: "query for keys with matching multiple",
			in:   `{"type":"query","query":"yaml"}`,
			out:  `^\["awesomePrefix/fixed/yamllogin","awesomePrefix/fixed/yamlother"\]$`,
		},
		{
			desc: "query for host",
			in:   `{"type":"queryHost","host":"find.some.other.host"}`,
			out:  `^\["awesomePrefix/b/some.other.host","awesomePrefix/some.other.host/other"\]$`,
		},
		{
			desc: "query for host not matches parent domain",
			in:   `{"type":"queryHost","host":"other.host"}`,
			out:  `^\["awesomePrefix/other.host/other"\]$`,
		},
		{
			desc: "query for host with different domain appended does not return partial match",
			in:   `{"type":"queryHost","host":"some.other.host.different.domain"}`,
			out:  `^\[\]$`,
		},
		{
			desc: "query returns result with public suffix at the end",
			in:   `{"type":"queryHost","host":"github.com"}`,
			out:  `^\["somename/github.com"\]$`,
		},
		{
			desc: "queryHost with uppercase public suffix stops before public suffix",
			in:   `{"type":"queryHost","host":"SUB.CO.UK"}`,
			out:  `^\[\]$`,
		},
		{
			desc: "queryHost with uppercase private public suffix stops before suffix",
			in:   `{"type":"queryHost","host":"EVIL.GITHUB.IO"}`,
			out:  `^\[\]$`,
		},
		{
			desc: "queryHost with trailing dot normalizes FQDN and respects PSL",
			in:   `{"type":"queryHost","host":"sub.github.com."}`,
			out:  `^\["somename/github.com"\]$`,
		},
		{
			desc: "queryHost rejects trailing dot on public suffix",
			in:   `{"type":"queryHost","host":"com."}`,
			out:  `^\[\]$`,
		},
		{
			desc: "queryHost rejects path separators in host",
			in:   `{"type":"queryHost","host":"awesomePrefix/foo"}`,
			out:  `^\[\]$`,
		},
		{
			desc: "get username and password for key without value in yaml",
			in:   `{"type":"getLogin","entry":"awesomePrefix/fixed/secret"}`,
			out:  `^{"username":"secret","password":"moar"}$`,
		},
		{
			desc: "get username and password for key with login in yaml",
			in:   `{"type":"getLogin","entry":"awesomePrefix/fixed/yamllogin"}`,
			out:  `^{"username":"muh","password":"thesecret"}$`,
		},
		{
			desc: "get username and password for key with no login in yaml (fallback)",
			in:   `{"type":"getLogin","entry":"awesomePrefix/fixed/yamlother"}`,
			out:  `^{"username":"yamlother","password":"thesecret"}$`,
		},
		{
			desc: "get entry with invalid login fields",
			in:   `{"type":"getLogin","entry":"invalid_login_entry"}`,
			out:  `^{"username":"thelogin","password":"thepass"}$`,
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			t.Parallel()

			runRespondMessage(t, tc.in, tc.out, "", secrets)
		})
	}
}

func TestRespondMessageGetData(t *testing.T) { //nolint:paralleltest
	origNow := nowFunc
	t.Cleanup(func() { nowFunc = origNow })
	nowFunc = func() time.Time {
		return time.Date(2022, 1, 1, 2, 1, 1, 1, time.UTC)
	}

	totpURL := "otpauth://totp/github-fake-account?secret=rpna55555qyho42j"
	totpSecret := newSec(t, "totp_are_cool\ntotp: "+totpURL)
	totpSHA256URL := "otpauth://totp/example:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=30"
	totpSHA256Secret := newSec(t, "pass\notpauth: "+totpSHA256URL)

	secrets := []storedSecret{
		{[]string{"totp"}, totpSecret},
		{[]string{"totp-sha256"}, totpSHA256Secret},
		{[]string{"upper-otpauth"}, newSec(t, "pass\nOTPAUTH: "+totpURL+"\nuser: alice")},
		{[]string{"base32-password"}, newSec(t, "JBSWY3DPEHPK3PXP\nuser: alice")},
		{[]string{"foo"}, newSec(t, "20\nhallo: welt")},
		{[]string{"bar"}, newSec(t, "20\n---\nlogin: muh")},
		{[]string{"complex"}, newSec(t, `20
---
login: hallo
number: 42
sub:
  subentry: 123
`)},
	}

	two, err := otp.Calculate("_", totpSecret)
	require.NoError(t, err)
	expectedTotp, err := totp.GenerateCodeCustom(two.Secret(), nowFunc(), totp.ValidateOpts{
		Period:    uint(two.Period()),
		Skew:      1,
		Digits:    potp.DigitsSix,
		Algorithm: potp.AlgorithmSHA1,
	})
	require.NoError(t, err)

	expectedSHA256, err := totp.GenerateCodeCustom("JBSWY3DPEHPK3PXP", nowFunc(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    potp.DigitsEight,
		Algorithm: potp.AlgorithmSHA256,
	})
	require.NoError(t, err)

	runRespondMessage(t,
		`{"type":"getData","entry":"foo"}`,
		`^{"hallo":"welt"}$`,
		"", secrets)

	runRespondMessage(t,
		`{"type":"getData","entry":"bar"}`,
		`^{"login":"muh"}$`,
		"", secrets)

	runRespondMessage(t,
		`{"type":"getData","entry":"complex"}`,
		`^{"login":"hallo","number":"42","sub":"map.subentry:123."}$`,
		"", secrets)

	runRespondMessage(t,
		`{"type":"getData","entry":"totp"}`,
		fmt.Sprintf(`^{"current_totp":"%s","totp":".*"}$`, expectedTotp),
		"", secrets)

	// Respects secret's configured algorithm (SHA256) and digits (8) and omits otpauth.
	runRespondMessage(t,
		`{"type":"getData","entry":"totp-sha256"}`,
		fmt.Sprintf(`^{"current_totp":"%s"}$`, expectedSHA256),
		"", secrets)

	// Filters otpauth case-insensitively and computes TOTP from OTPAUTH (not password).
	runRespondMessage(t,
		`{"type":"getData","entry":"upper-otpauth"}`,
		fmt.Sprintf(`^{"current_totp":"%s","user":"alice"}$`, expectedTotp),
		"", secrets)

	// Does NOT fall back to treating a regular Base32 password as a TOTP seed.
	runRespondMessage(t,
		`{"type":"getData","entry":"base32-password"}`,
		`^{"user":"alice"}$`,
		"", secrets)
}

type unreadableExistingStore struct {
	*apimock.MockAPI
	existingName string
}

func (s unreadableExistingStore) Exists(ctx context.Context, name string) bool {
	if name == s.existingName {
		return true
	}

	return s.MockAPI.Exists(ctx, name)
}

func (s unreadableExistingStore) Get(ctx context.Context, name, rev string) (gopass.Secret, error) {
	if name == s.existingName {
		return nil, errors.New("decryption failed")
	}

	return s.MockAPI.Get(ctx, name, rev)
}

func TestRespondMessageCreate(t *testing.T) {
	t.Parallel()

	secrets := []storedSecret{
		{[]string{"awesomePrefix", "overwrite", "me"}, newSec(t, "20\n")},
	}

	// store new secret with given password
	runRespondMessages(t, []verifiedRequest{
		{
			`{"type":"create","entry_name":"prefix/stored","login":"myname","password":"mypass","length":16,"generate":false,"use_symbols":true}`,
			`^{"username":"myname","password":"mypass"}$`,
			"",
		},
		{
			`{"type":"getLogin","entry":"prefix/stored"}`,
			`^{"username":"myname","password":"mypass"}$`,
			"",
		},
	}, secrets)

	// generate new secret with given length and without symbols
	runRespondMessages(t, []verifiedRequest{
		{
			`{"type":"create","entry_name":"prefix/generated","login":"myname","password":"","length":12,"generate":true,"use_symbols":false}`,
			`^{"username":"myname","password":"[A-Za-z0-9]{12}"}$`,
			"",
		},
		{
			`{"type":"getLogin","entry":"prefix/generated"}`,
			`^{"username":"myname","password":"[A-Za-z0-9]{12}"}$`,
			"",
		},
	}, secrets)

	// generate new secret with given length and with symbols
	runRespondMessages(t, []verifiedRequest{
		{
			`{"type":"create","entry_name":"prefix/generated-sym","login":"myname","password":"","length":12,"generate":true,"use_symbols":true}`,
			`^{"username":"myname","password":".{12,}"}$`,
			"",
		},
		{
			`{"type":"getLogin","entry":"prefix/generated-sym"}`,
			`^{"username":"myname","password":".{12,}"}$`,
			"",
		},
	}, secrets)

	// store already existing secret
	runRespondMessage(t,
		`{"type":"create","entry_name":"awesomePrefix/overwrite/me","login":"myname","password":"mypass","length":16,"generate":false,"use_symbols":true}`,
		"",
		"secret awesomePrefix/overwrite/me already exists",
		secrets)

	// reject unbounded or negative generated password length
	runRespondMessage(t,
		`{"type":"create","entry_name":"prefix/huge","login":"myname","length":1000000,"generate":true}`,
		"",
		"invalid password length",
		secrets)
	runRespondMessage(t,
		`{"type":"create","entry_name":"prefix/neg","login":"myname","length":-1,"generate":true}`,
		"",
		"invalid password length",
		secrets)

	// reject newline injection in password and login
	runRespondMessage(t,
		`{"type":"create","entry_name":"prefix/nlpw","login":"myname","password":"foo\npasskey: evil","generate":false}`,
		"",
		"invalid password: must not contain newlines",
		secrets)
	runRespondMessage(t,
		`{"type":"create","entry_name":"prefix/nllogin","login":"myname\n---\nevil: true","password":"secret","generate":false}`,
		"",
		"invalid login: must not contain newlines",
		secrets)

	// reject invalid secret names
	for _, badName := range []string{"", "../escape", ".git/config", "team/.gpg-id", "-flag"} {
		runRespondMessage(t,
			fmt.Sprintf(`{"type":"create","entry_name":%q,"login":"myname","password":"secret","generate":false}`, badName),
			"",
			"invalid secret name",
			secrets)
	}

	// Refuse to overwrite an existing secret even when Get() fails (e.g. locked key).
	t.Run("does not overwrite unreadable existing secret", func(t *testing.T) {
		t.Parallel()

		store := unreadableExistingStore{
			MockAPI:      apimock.New(),
			existingName: "existing/locked",
		}
		req := `{"type":"create","entry_name":"existing/locked","login":"alice","password":"new","generate":false}`
		var outbuf bytes.Buffer
		api := New(store, bytes.NewBufferString(writeMessageWithLength(req)), &outbuf, semver.MustParse("1.2.3-test"))

		err := api.ServeMessage(t.Context())
		require.ErrorContains(t, err, "secret existing/locked already exists")
		assert.Empty(t, outbuf.Bytes())
		assert.False(t, store.MockAPI.Exists(t.Context(), "existing/locked"), "must not write over unreadable existing secret")
	})
}

func TestCopyToClipboard(t *testing.T) {
	t.Parallel()

	secrets := []storedSecret{
		{[]string{"foo", "bar"}, newSec(t, "20\n")},
		{[]string{"yamllogin"}, newSec(t, "thesecret\n---\nlogin: muh\nsub:\n  subentry: nested-val\npasskey: '{\"key\":\"SUPERSECRET\"}'\n")},
	}

	// copy nonexisting entry returns error
	runRespondMessage(t,
		`{"type": "copyToClipboard","entry":"doesnotexist"}`,
		``,
		"failed to get secret",
		secrets)

	// copy existing entry
	runRespondMessage(t,
		`{"type": "copyToClipboard","entry":"foo/bar"}`,
		`^{"status":"ok"}$`,
		"",
		secrets)

	// copy nonexisting subkey
	runRespondMessage(t,
		`{"type": "copyToClipboard","entry":"foo/bar","key":"baz"}`,
		``,
		"entry not found",
		secrets)

	// copy existing subkey
	runRespondMessage(t,
		`{"type": "copyToClipboard","entry":"yamllogin","key":"login"}`,
		`^{"status":"ok"}$`,
		"",
		secrets)

	// copy legitimate nested YAML dotted path
	t.Run("copies nested yaml value without touching host clipboard", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		require.NoError(t, populateStore(t.Context(), store, secrets))

		var copiedName, copiedVal string
		var copiedTimeout int

		var outbuf bytes.Buffer
		in := bytes.NewBufferString(writeMessageWithLength(`{"type":"copyToClipboard","entry":"yamllogin","key":"sub.subentry"}`))
		api := New(store, in, &outbuf, semver.MustParse("1.2.3-test"))
		api.CopyToClipboard = func(_ context.Context, name string, content []byte, timeout int) error {
			copiedName = name
			copiedVal = string(content)
			copiedTimeout = timeout

			return nil
		}

		require.NoError(t, api.ServeMessage(t.Context()))
		assert.JSONEq(t, `{"status":"ok"}`, readAndVerifyMessageLength(t, outbuf.Bytes()))
		assert.Equal(t, "yamllogin", copiedName)
		assert.Equal(t, "nested-val", copiedVal)
		assert.Equal(t, clipboardTimeoutSeconds, copiedTimeout)
	})

	// Reject YAML-path passkey bypasses, root dumps, search operators, and trailing-backslash panics.
	t.Run("blocks yamlpath passkey bypasses, root dumps, and panics", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		require.NoError(t, populateStore(t.Context(), store, secrets))

		for _, tc := range []struct {
			key     string
			wantErr string
		}{
			{key: "/passkey", wantErr: "passkeys can not be copied"},
			{key: "passkey/key", wantErr: "passkeys can not be copied"},
			{key: "..passkey", wantErr: "passkeys can not be copied"},
			{key: "$..passkey", wantErr: "passkeys can not be copied"},
			{key: `"passkey"`, wantErr: "passkeys can not be copied"},
			{key: `'passkey'`, wantErr: "passkeys can not be copied"},
			{key: `p\asskey`, wantErr: "passkeys can not be copied"},
			{key: `[.=passkey]`, wantErr: "passkeys can not be copied"},
			{key: "/", wantErr: "invalid key"},
			{key: ".", wantErr: "invalid key"},
			{key: "..", wantErr: "invalid key"},
			{key: `foo\`, wantErr: "invalid key"},
			{key: `\`, wantErr: "invalid key"},
			{key: "[.^p]", wantErr: "invalid key"},
			{key: "[.%ask]", wantErr: "invalid key"},
			{key: "[.$key]", wantErr: "invalid key"},
		} {
			var copied bool
			var outbuf bytes.Buffer
			msg := fmt.Sprintf(`{"type":"copyToClipboard","entry":"yamllogin","key":%q}`, tc.key)
			api := New(store, bytes.NewBufferString(writeMessageWithLength(msg)), &outbuf, semver.MustParse("1.2.3-test"))
			api.CopyToClipboard = func(context.Context, string, []byte, int) error {
				copied = true

				return nil
			}

			err := api.ServeMessage(t.Context())
			require.ErrorContains(t, err, tc.wantErr, "key=%q", tc.key)
			assert.False(t, copied, "must never copy for key=%q", tc.key)
			assert.Empty(t, outbuf.Bytes(), "key=%q", tc.key)
		}
	})
}

func writeMessageWithLength(message string) string {
	buffer := bytes.NewBuffer([]byte{})
	_ = binary.Write(buffer, binary.NativeEndian, uint32(len(message)))
	_, _ = buffer.WriteString(message)

	return buffer.String()
}

func runRespondMessage(t *testing.T, inputStr, outputRegexpStr, errorStr string, secrets []storedSecret) {
	t.Helper()
	inputMessageStr := writeMessageWithLength(inputStr)
	runRespondRawMessage(t, inputMessageStr, outputRegexpStr, errorStr, secrets)
}

func runRespondRawMessage(t *testing.T, inputStr, outputRegexpStr, errorStr string, secrets []storedSecret) {
	t.Helper()

	runRespondRawMessages(t, []verifiedRequest{{inputStr, outputRegexpStr, errorStr}}, secrets)
}

type verifiedRequest struct {
	InputStr        string
	OutputRegexpStr string
	ErrorStr        string
}

func runRespondMessages(t *testing.T, requests []verifiedRequest, secrets []storedSecret) {
	t.Helper()
	for i, request := range requests {
		requests[i].InputStr = writeMessageWithLength(request.InputStr)
	}
	runRespondRawMessages(t, requests, secrets)
}

func runRespondRawMessages(t *testing.T, requests []verifiedRequest, secrets []storedSecret) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	store := apimock.New()
	require.NotNil(t, store)
	require.NoError(t, populateStore(ctx, store, secrets))

	v, err := semver.Parse("1.2.3-test")
	require.NoError(t, err)

	for _, request := range requests {
		var inbuf bytes.Buffer
		var outbuf bytes.Buffer

		api := New(store, &inbuf, &outbuf, v)
		api.CopyToClipboard = func(context.Context, string, []byte, int) error {
			return nil
		}

		_, err := inbuf.WriteString(request.InputStr)
		require.NoError(t, err)

		err = api.ServeMessage(ctx)
		if len(request.ErrorStr) > 0 {
			require.Error(t, err)
			assert.Contains(t, err.Error(), request.ErrorStr)
			assert.Empty(t, outbuf.String())

			continue
		}

		require.NoError(t, err)
		outputMessage := readAndVerifyMessageLength(t, outbuf.Bytes())
		assert.NotEmpty(t, request.OutputRegexpStr, "Empty string would match any output")
		assert.Regexp(t, request.OutputRegexpStr, outputMessage)
	}
}

func populateStore(ctx context.Context, s gopass.Store, secrets []storedSecret) error {
	for _, sec := range secrets {
		if err := s.Set(ctx, strings.Join(sec.Name, "/"), sec.Secret); err != nil {
			return err
		}
	}

	return nil
}

func readAndVerifyMessageLength(t *testing.T, rawMessage []byte) string {
	t.Helper()

	input := bytes.NewReader(rawMessage)
	lenBytes := make([]byte, 4)

	_, err := input.Read(lenBytes)
	require.NoError(t, err)

	length, err := getMessageLength(lenBytes)
	require.NoError(t, err)
	assert.Equal(t, uint32(len(rawMessage)-4), length)

	msgBytes := make([]byte, length)
	_, err = input.Read(msgBytes)
	require.NoError(t, err)

	return string(msgBytes)
}
