package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClampUnclipTimeout(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 0, clampUnclipTimeout(-5))
	assert.Equal(t, 0, clampUnclipTimeout(0))
	assert.Equal(t, 30, clampUnclipTimeout(30))
	assert.Equal(t, maxUnclipTimeout, clampUnclipTimeout(maxUnclipTimeout+100))
}

func TestUnclipCommand(t *testing.T) {
	t.Setenv("GOPASS_UNCLIP_NAME", "sites/example.com/alice")
	t.Setenv("GOPASS_UNCLIP_CHECKSUM", "$argon2id$fakehash")

	var (
		gotName     string
		gotChecksum string
		gotForce    bool
		called      bool
		storeInit   bool
	)

	ja := &jsonapiCLI{
		newStore: func(context.Context) (gopass.Store, error) {
			storeInit = true

			return nil, assert.AnError
		},
		clearClip: func(_ context.Context, name, checksum string, force bool) error {
			called = true
			gotName = name
			gotChecksum = checksum
			gotForce = force

			return nil
		},
	}

	args := []string{"gopass-jsonapi", "unclip", "--timeout", "0", "--force"}
	app := buildApp(ja, args)
	require.NoError(t, app.Run(t.Context(), args))

	assert.True(t, called)
	assert.False(t, storeInit, "unclip must not initialize the gopass store")
	assert.Equal(t, "sites/example.com/alice", gotName)
	assert.Equal(t, "$argon2id$fakehash", gotChecksum)
	assert.True(t, gotForce)
	assert.Empty(t, os.Getenv("GOPASS_UNCLIP_NAME"))
	assert.Empty(t, os.Getenv("GOPASS_UNCLIP_CHECKSUM"))
}

func TestUnclipCancelsCleanlyDuringWait(t *testing.T) {
	t.Setenv("GOPASS_UNCLIP_NAME", "sites/example.com/alice")
	t.Setenv("GOPASS_UNCLIP_CHECKSUM", "$argon2id$fakehash")

	called := false
	ja := &jsonapiCLI{
		clearClip: func(context.Context, string, string, bool) error {
			called = true

			return nil
		},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	args := []string{"gopass-jsonapi", "unclip", "--timeout", "60"}
	app := buildApp(ja, args)
	require.NoError(t, app.Run(ctx, args))
	assert.False(t, called, "cancelled unclip must not clear the clipboard")
}
