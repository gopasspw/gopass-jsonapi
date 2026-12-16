package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/blang/semver/v4"
	"github.com/gopasspw/gopass-jsonapi/internal/jsonapi"
	"github.com/gopasspw/gopass/pkg/ctxutil"
	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/apimock"
	"github.com/gopasspw/gopass/pkg/passkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

type closeTrackingStore struct {
	*apimock.MockAPI
	closed bool
}

func (s *closeTrackingStore) Close(ctx context.Context) error {
	s.closed = true

	return s.MockAPI.Close(ctx)
}

func TestJSONAPI(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	ctx = ctxutil.WithAlwaysYes(ctx, true)

	store := &closeTrackingStore{MockAPI: apimock.New()}
	var out bytes.Buffer
	act := &jsonapiCLI{
		newStore: func(context.Context) (gopass.Store, error) {
			return store, nil
		},
		stdin:  bytes.NewReader(nil),
		stdout: &out,
	}

	require.NoError(t, act.listen(ctx, &cli.Command{}))
	assert.True(t, store.closed, "listen must close the lazily initialized store before returning")

	b, err := act.getBrowser(ctx, &cli.Command{})
	require.NoError(t, err)
	assert.Equal(t, "chrome", b)
}

func TestVersionDoesNotInitializeStore(t *testing.T) {
	t.Parallel()

	called := false
	ja := &jsonapiCLI{
		newStore: func(context.Context) (gopass.Store, error) {
			called = true

			return nil, assert.AnError
		},
	}

	app := buildApp(ja, []string{"gopass-jsonapi", "version"})
	app.Writer = io.Discard
	app.ErrWriter = io.Discard
	require.NoError(t, app.Run(t.Context(), []string{"gopass-jsonapi", "version"}))
	assert.False(t, called, "version command must not initialize the gopass store")
}

func TestIsNativeHostInvocation(t *testing.T) {
	t.Parallel()

	assert.False(t, isNativeHostInvocation(nil))
	assert.False(t, isNativeHostInvocation([]string{}))
	assert.False(t, isNativeHostInvocation([]string{"gopass-jsonapi"}))
	assert.True(t, isNativeHostInvocation([]string{"/usr/bin/gopass_native_host"}))
	assert.True(t, isNativeHostInvocation([]string{"gopass_native_host.exe"}))
	assert.True(t, isNativeHostInvocation([]string{"GOPASS_NATIVE_HOST.EXE"}))
}

func TestNativeMessageDisconnect(t *testing.T) {
	t.Setenv("GOPASS_HOMEDIR", t.TempDir())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	in, browser := io.Pipe()
	defer func() { _ = in.Close() }()
	defer func() { _ = browser.Close() }()
	const msg = `{"type":"passkeyCreate","origin":"https://example.com","options":{"user":{"id":"aWQ","name":"alice"},"challenge":"Yw"}}`
	go func() {
		frame := binary.NativeEndian.AppendUint32(nil, uint32(len(msg)))
		_, _ = browser.Write(append(frame, msg...))
	}()

	var out bytes.Buffer
	api := jsonapi.New(apimock.New(), in, &out, semver.Version{})
	api.Confirm = func(ctx context.Context, _ passkey.ConsentRequest) (bool, error) {
		require.NoError(t, browser.Close())
		<-ctx.Done()

		return false, ctx.Err()
	}

	require.NoError(t, serveNativeMessage(ctx, api))
	assert.Empty(t, out.Bytes(), "listen must not send an error frame after disconnect")
}
