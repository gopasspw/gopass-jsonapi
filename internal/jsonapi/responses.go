package jsonapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/gopasspw/gopass/pkg/debug"
	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/secrets"
	"github.com/gopasspw/gopass/pkg/passkey"
	"github.com/gopasspw/gopass/pkg/pwgen"
	potp "github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const (
	clipboardTimeoutSeconds = 30
	maxRefDepth             = 10
	maxTOTPPeriodSeconds    = 86400
	minTOTPDigits           = 1
	maxTOTPDigits           = 10
)

var nowFunc = time.Now

// recipientScoper is an optional store interface for checking whether two
// secret paths share the same mount and recipient file.
type recipientScoper interface {
	SameRecipientScope(ctx context.Context, a, b string) bool
}

// secretExister is an optional store interface for checking secret existence
// without decrypting the secret.
type secretExister interface {
	Exists(ctx context.Context, name string) bool
}

// sendResponse unmarshals the payload twice. First into a generic struct to
// determine the exact request type and then again into the proper request
// struct with all the necessary fields.
func (api *API) sendResponse(ctx context.Context, buf []byte) error {
	msg := &messageType{}
	if err := json.Unmarshal(buf, msg); err != nil {
		return fmt.Errorf("failed to unmarshal JSON message: %w", err)
	}

	switch msg.Type {
	case "query":
		return api.respondQuery(ctx, buf)
	case "queryHost":
		return api.respondHostQuery(ctx, buf)
	case "getLogin":
		return api.respondGetLogin(ctx, buf)
	case "getData":
		return api.respondGetData(ctx, buf)
	case "create":
		return api.respondCreateEntry(ctx, buf)
	case "copyToClipboard":
		return api.respondCopyToClipboard(ctx, buf)
	case "getVersion":
		return api.respondGetVersion()
	case "passkeyCreate":
		return api.respondPasskeyCreate(ctx, buf)
	case "passkeyQuery":
		return api.respondPasskeyQuery(ctx, buf)
	case "passkeyGet":
		return api.respondPasskeyGet(ctx, buf)
	default:
		return fmt.Errorf("unknown message of type %q", msg.Type)
	}
}

// Password suggestions must omit passkey paths even when WebAuthn discovery
// outside the configured prefix is disabled (the default since gopass 1.18).
func isPasskeyPath(name, prefix string) bool {
	dir, account, ok := strings.CutLast(name, "/")
	if !ok || account == "" {
		return false
	}

	parent, rpID, ok := strings.CutLast(dir, "/")
	if !ok || rpID == "" {
		return false
	}

	_, folder := path.Split(parent)

	return strings.EqualFold(parent, prefix) || strings.EqualFold(folder, passkey.Folder)
}

func (api *API) respondHostQuery(ctx context.Context, msgBytes []byte) error {
	var message queryHostMessage
	if err := json.Unmarshal(msgBytes, &message); err != nil {
		return fmt.Errorf("failed to unmarshal JSON message: %w", err)
	}

	if err := api.requireStore(); err != nil {
		return err
	}

	l, err := api.Store.List(ctx)
	if err != nil {
		return fmt.Errorf("failed to list store: %w", err)
	}

	// Passkey entries normally have no password. Filter them before
	// deciding whether to try the parent domain for password suggestions.
	prefix := passkey.NewStore(ctx, api.Store).Prefix()
	l = slices.DeleteFunc(slices.Clone(l), func(name string) bool {
		return isPasskeyPath(name, prefix)
	})

	choices := make([]string, 0, 10)
	host, ok := normalizeHost(message.Host)
	for ok && !isPublicSuffix(host) {
		for _, value := range l {
			if matchesHost(value, host) {
				choices = append(choices, value)
			}
		}

		if len(choices) > 0 {
			break
		}

		_, parent, hasDot := strings.Cut(host, ".")
		if !hasDot {
			break
		}

		host = parent
	}

	return sendResponse(choices, api.Writer)
}

func (api *API) respondQuery(ctx context.Context, msgBytes []byte) error {
	var message queryMessage
	if err := json.Unmarshal(msgBytes, &message); err != nil {
		return fmt.Errorf("failed to unmarshal JSON message: %w", err)
	}

	if err := api.requireStore(); err != nil {
		return err
	}

	l, err := api.Store.List(ctx)
	if err != nil {
		return fmt.Errorf("failed to list store: %w", err)
	}

	query := strings.ToLower(message.Query)
	choices := make([]string, 0, 10)
	for _, value := range l {
		if strings.Contains(strings.ToLower(value), query) {
			choices = append(choices, value)
		}
	}

	return sendResponse(choices, api.Writer)
}

func (api *API) respondGetLogin(ctx context.Context, msgBytes []byte) error {
	var message getLoginMessage
	if err := json.Unmarshal(msgBytes, &message); err != nil {
		return fmt.Errorf("failed to unmarshal JSON message: %w", err)
	}

	if err := validateSecretName(message.Entry); err != nil {
		return err
	}

	if err := api.requireStore(); err != nil {
		return err
	}

	sec, err := api.Store.Get(ctx, message.Entry, "latest")
	if err != nil {
		return fmt.Errorf("failed to get secret: %w", err)
	}

	pass, err := api.getPassword(ctx, message.Entry, sec)
	if err != nil {
		return fmt.Errorf("failed to read the password: %w", err)
	}

	return sendResponse(loginResponse{
		Username: api.getUsername(message.Entry, sec),
		Password: pass,
	}, api.Writer)
}

func (api *API) respondGetData(ctx context.Context, msgBytes []byte) error {
	var message getDataMessage
	if err := json.Unmarshal(msgBytes, &message); err != nil {
		return fmt.Errorf("failed to unmarshal JSON message: %w", err)
	}

	if err := validateSecretName(message.Entry); err != nil {
		return err
	}

	if err := api.requireStore(); err != nil {
		return err
	}

	sec, err := api.Store.Get(ctx, message.Entry, "latest")
	if err != nil {
		return fmt.Errorf("failed to get secret: %w", err)
	}

	keys := sec.Keys()
	responseData := make(map[string]string, len(keys))
	for _, k := range keys {
		// Never expose raw otpauth URIs directly in metadata responses.
		if strings.EqualFold(k, "otpauth") {
			continue
		}
		// The private key of a passkey never leaves the store. Passkeys are
		// only used through the passkey requests, with the consent of the
		// user.
		if isPasskeyField(k) {
			continue
		}

		v, ok := sec.Get(k)
		if !ok {
			continue
		}
		responseData[k] = v
	}

	if token := computeCurrentTOTP(sec); token != "" {
		responseData["current_totp"] = token
	}

	return sendResponse(responseData, api.Writer)
}

// extractTOTPKey extracts an explicit TOTP key from otpauth/totp metadata
// fields or otpauth:// URIs in the secret body or password line. It never
// falls back to treating an arbitrary password as a raw Base32 TOTP seed.
func extractTOTPKey(sec gopass.Secret) (*potp.Key, bool) {
	if uri, ok := findOTPAuthURI(sec); ok {
		key, err := potp.NewKeyFromURL(uri)
		if err != nil || key == nil || key.Type() != "totp" {
			return nil, false
		}

		return key, true
	}

	if val, ok := findFieldFold(sec, "totp"); ok && val != "" {
		if strings.HasPrefix(val, "otpauth://") {
			key, err := potp.NewKeyFromURL(val)
			if err != nil || key == nil || key.Type() != "totp" {
				return nil, false
			}

			return key, true
		}

		u := url.URL{
			Scheme: "otpauth",
			Host:   "totp",
			Path:   "/new",
			RawQuery: url.Values{
				"secret": {val},
				"issuer": {"gopass"},
			}.Encode(),
		}
		key, err := potp.NewKeyFromURL(u.String())
		if err != nil || key == nil || key.Type() != "totp" {
			return nil, false
		}

		return key, true
	}

	return nil, false
}

func findFieldFold(sec gopass.Secret, name string) (string, bool) {
	for _, k := range sec.Keys() {
		if strings.EqualFold(k, name) {
			return sec.Get(k)
		}
	}

	return "", false
}

func findOTPAuthURI(sec gopass.Secret) (string, bool) {
	if uri, ok := findFieldFold(sec, "otpauth"); ok && uri != "" {
		if strings.HasPrefix(uri, "//") {
			uri = "otpauth:" + uri
		}

		return uri, true
	}

	if pw := sec.Password(); strings.HasPrefix(pw, "otpauth://") {
		return pw, true
	}

	for line := range strings.SplitSeq(sec.Body(), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "otpauth://") {
			return trimmed, true
		}
	}

	return "", false
}

func computeCurrentTOTP(sec gopass.Secret) string {
	two, ok := extractTOTPKey(sec)
	if !ok {
		return ""
	}

	period := two.Period()
	if period == 0 || period > maxTOTPPeriodSeconds {
		debug.Log("Skipping OTP token generation: period %d out of bounds", period)

		return ""
	}

	digits := two.Digits()
	if digits < minTOTPDigits || digits > maxTOTPDigits {
		debug.Log("Skipping OTP token generation: digits %d out of bounds", digits)

		return ""
	}

	token, genErr := totp.GenerateCodeCustom(two.Secret(), nowFunc(), totp.ValidateOpts{
		Period:    uint(period), //nolint:gosec // bounded to [1, maxTOTPPeriodSeconds] above
		Skew:      1,
		Digits:    digits,
		Algorithm: two.Algorithm(),
	})
	if genErr != nil {
		// Never log genErr directly because OTP errors may embed raw seeds/URLs.
		debug.Log("Failed to compute OTP token")

		return ""
	}

	return token
}

func (api *API) getUsername(name string, sec gopass.Secret) string {
	// look for a meta-data entry containing the username first
	for _, key := range []string{"login", "username", "user", "email"} {
		if v, ok := sec.Get(key); ok && v != "" {
			return v
		}
	}

	// if no meta-data was found return the name of the secret itself
	// as the username, e.g. providers/amazon.com/foobar -> foobar
	if strings.Contains(name, "/") {
		return path.Base(name)
	}

	return ""
}

func (api *API) getPassword(ctx context.Context, name string, sec gopass.Secret) (string, error) {
	visited := make(map[string]struct{}, maxRefDepth)
	if name != "" {
		visited[name] = struct{}{}
	}

	return api.getPasswordWithDepthCounter(ctx, name, sec, 0, visited)
}

func (api *API) getPasswordWithDepthCounter(ctx context.Context, from string, sec gopass.Secret, depth int, visited map[string]struct{}) (string, error) {
	if depth >= maxRefDepth {
		return "", fmt.Errorf("failed to follow secret reference: maximum recursion depth exceeded")
	}

	ref, ok := sec.Ref()
	if !ok {
		return sec.Password(), nil
	}

	if err := validateSecretName(ref); err != nil {
		return "", fmt.Errorf("invalid secret reference: %w", err)
	}

	if _, seen := visited[ref]; seen {
		return "", fmt.Errorf("failed to follow secret reference: circular reference detected")
	}

	if from != "" {
		if scoper, ok := api.Store.(recipientScoper); ok && !scoper.SameRecipientScope(ctx, from, ref) {
			return "", fmt.Errorf("refusing to follow secret reference across different recipient scopes")
		}
	}

	visited[ref] = struct{}{}

	refSec, err := api.Store.Get(ctx, ref, "latest")
	if err != nil {
		return "", fmt.Errorf("failed to get secret: %w", err)
	}

	return api.getPasswordWithDepthCounter(ctx, ref, refSec, depth+1, visited)
}

func (api *API) secretExists(ctx context.Context, name string) (bool, error) {
	if exister, ok := api.Store.(secretExister); ok {
		return exister.Exists(ctx, name), nil
	}

	names, err := api.Store.List(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to list store: %w", err)
	}

	return slices.Contains(names, name), nil
}

func (api *API) respondCreateEntry(ctx context.Context, msgBytes []byte) error {
	var message createEntryMessage
	if err := json.Unmarshal(msgBytes, &message); err != nil {
		return fmt.Errorf("failed to unmarshal JSON message: %w", err)
	}

	if err := validateSecretName(message.Name); err != nil {
		return err
	}

	if strings.ContainsAny(message.Login, "\r\n") {
		return fmt.Errorf("invalid login: must not contain newlines")
	}

	if err := api.requireStore(); err != nil {
		return err
	}

	exists, err := api.secretExists(ctx, message.Name)
	if err != nil {
		return err
	}

	if exists {
		return fmt.Errorf("secret %s already exists", message.Name)
	}

	if message.Generate {
		if message.PasswordLength < 0 || message.PasswordLength > maxGeneratedPasswordLength {
			return fmt.Errorf("invalid password length: must be between 0 and %d", maxGeneratedPasswordLength)
		}
		message.Password = pwgen.GeneratePassword(message.PasswordLength, message.UseSymbols)
	} else if strings.ContainsAny(message.Password, "\r\n") {
		return fmt.Errorf("invalid password: must not contain newlines")
	}

	sec := secrets.New()
	sec.SetPassword(message.Password)
	if len(message.Login) > 0 {
		if err := sec.Set("user", message.Login); err != nil {
			return fmt.Errorf("failed to set user field: %w", err)
		}
	}

	if err := api.Store.Set(ctx, message.Name, sec); err != nil {
		return fmt.Errorf("failed to store secret: %w", err)
	}

	return sendResponse(loginResponse{
		Username: message.Login,
		Password: message.Password,
	}, api.Writer)
}

func (api *API) respondGetVersion() error {
	return sendResponse(getVersionMessage{
		Version: api.Version.String(),
		Major:   api.Version.Major,
		Minor:   api.Version.Minor,
		Patch:   api.Version.Patch,
	}, api.Writer)
}

func (api *API) respondCopyToClipboard(ctx context.Context, msgBytes []byte) error {
	var message copyToClipboardMessage
	if err := json.Unmarshal(msgBytes, &message); err != nil {
		return fmt.Errorf("failed to unmarshal JSON message: %w", err)
	}

	if isPasskeyField(message.Key) {
		return fmt.Errorf("passkeys can not be copied")
	}

	if err := validateSecretName(message.Entry); err != nil {
		return err
	}

	if err := api.requireStore(); err != nil {
		return err
	}

	sec, err := api.Store.Get(ctx, message.Entry, "latest")
	if err != nil {
		return fmt.Errorf("failed to get secret: %w", err)
	}

	val, err := api.lookupClipboardValue(ctx, message.Entry, message.Key, sec)
	if err != nil {
		return err
	}

	if val == "" {
		return fmt.Errorf("entry not found")
	}

	if err := api.copyToClipboard(ctx, message.Entry, []byte(val), clipboardTimeoutSeconds); err != nil {
		return fmt.Errorf("failed to copy to clipboard: %w", err)
	}

	return sendResponse(statusResponse{
		Status: "ok",
	}, api.Writer)
}

func (api *API) lookupClipboardValue(ctx context.Context, entry, key string, sec gopass.Secret) (string, error) {
	if key == "" {
		val, err := api.getPassword(ctx, entry, sec)
		if err != nil {
			return "", fmt.Errorf("failed to read the password: %w", err)
		}

		return val, nil
	}

	// Direct top-level keys match map entries without invoking yamlpath.
	if slices.Contains(sec.Keys(), key) {
		val, _ := sec.Get(key)

		return val, nil
	}

	// Only permit plain dot-separated nested YAML paths; reject yamlpath root
	// dumps ("."/"/"), backslash escapes, quote wrappers, and key-search
	// operators ("[.%...]") that could bypass passkey filtering or panic.
	if !isSafeNestedKeyPath(key) {
		return "", fmt.Errorf("invalid key")
	}

	val, _ := sec.Get(key)

	return val, nil
}
