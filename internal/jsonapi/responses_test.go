package jsonapi

import (
	"context"
	"fmt"
	"testing"

	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/apimock"
	"github.com/stretchr/testify/require"
)

type scopedRefStore struct {
	*apimock.MockAPI
	sameScope func(a, b string) bool
}

func (s scopedRefStore) SameRecipientScope(_ context.Context, a, b string) bool {
	return s.sameScope(a, b)
}

func TestGetUsername(t *testing.T) {
	t.Parallel()

	a := &API{}
	for _, tc := range []struct {
		Name string
		Sec  gopass.Secret
		Out  string
	}{
		{
			Name: "some/fixed/yamlother",
			Sec:  newSec(t, "thesecret\n---\nother: meh"),
			Out:  "yamlother",
		},
		{
			Name: "some/key/withaname",
			Sec:  newSec(t, "thesecret\n---\nlogin: foo"),
			Out:  "foo",
		},
		{
			Name: "some/key/withemail",
			Sec:  newSec(t, "thesecret\n---\nemail: emailasusername"),
			Out:  "emailasusername",
		},
		{
			Name: "some/key/withuserandemail",
			Sec:  newSec(t, "thesecret\n---\nemail: myemail\nuser: usertakespriority"),
			Out:  "usertakespriority",
		},
	} {
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.Out, a.getUsername(tc.Name, tc.Sec), "Wrong Username")
		})
	}
}

func TestGetPassword(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	t.Run("without referencing - simple password", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		api := &API{Store: store}

		sec := newSec(t, "my-simple-password")

		password, err := api.getPassword(ctx, "simple", sec)
		require.NoError(t, err)
		require.Equal(t, "my-simple-password", password)
	})

	t.Run("without referencing - password with yaml metadata", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		api := &API{Store: store}

		sec := newSec(t, "complex-password\n---\nlogin: username\nemail: user@example.com")

		password, err := api.getPassword(ctx, "complex", sec)
		require.NoError(t, err)
		require.Equal(t, "complex-password", password)
	})

	t.Run("with single level referencing", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		api := &API{Store: store}

		targetSec := newSec(t, "target-password")
		err := store.Set(ctx, "target/secret", targetSec)
		require.NoError(t, err)

		refSec := newSec(t, "gopass://target/secret")

		password, err := api.getPassword(ctx, "source/secret", refSec)
		require.NoError(t, err)
		require.Equal(t, "target-password", password)
	})

	t.Run("with multi-level referencing", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		api := &API{Store: store}

		finalSec := newSec(t, "final-password")
		err := store.Set(ctx, "final/secret", finalSec)
		require.NoError(t, err)

		intermediateSec := newSec(t, "gopass://final/secret")
		err = store.Set(ctx, "intermediate/secret", intermediateSec)
		require.NoError(t, err)

		firstSec := newSec(t, "gopass://intermediate/secret")

		password, err := api.getPassword(ctx, "first/secret", firstSec)
		require.NoError(t, err)
		require.Equal(t, "final-password", password)
	})

	t.Run("with deep referencing chain", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		api := &API{Store: store}

		finalSec := newSec(t, "deep-password")
		err := store.Set(ctx, "level5", finalSec)
		require.NoError(t, err)

		for i := 4; i >= 1; i-- {
			refSec := newSec(t, fmt.Sprintf("gopass://level%d", i+1))
			err = store.Set(ctx, fmt.Sprintf("level%d", i), refSec)
			require.NoError(t, err)
		}

		firstSec := newSec(t, "gopass://level1")

		password, err := api.getPassword(ctx, "level0", firstSec)
		require.NoError(t, err)
		require.Equal(t, "deep-password", password)
	})

	t.Run("recursion depth limit exceeded", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		api := &API{Store: store}

		finalSec := newSec(t, "too-deep-password")
		err := store.Set(ctx, "level11", finalSec)
		require.NoError(t, err)

		for i := 10; i >= 1; i-- {
			refSec := newSec(t, fmt.Sprintf("gopass://level%d", i+1))
			err = store.Set(ctx, fmt.Sprintf("level%d", i), refSec)
			require.NoError(t, err)
		}

		firstSec := newSec(t, "gopass://level1")

		password, err := api.getPassword(ctx, "level0", firstSec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "maximum recursion depth exceeded")
		require.Empty(t, password)
	})

	t.Run("circular reference protection", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		api := &API{Store: store}

		sec1 := newSec(t, "gopass://circular/secret2")
		err := store.Set(ctx, "circular/secret1", sec1)
		require.NoError(t, err)

		sec2 := newSec(t, "gopass://circular/secret1")
		err = store.Set(ctx, "circular/secret2", sec2)
		require.NoError(t, err)

		password, err := api.getPassword(ctx, "circular/secret1", sec1)
		require.Error(t, err)
		require.Contains(t, err.Error(), "circular reference")
		require.Empty(t, password)
	})

	t.Run("reference to non-existent secret", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		api := &API{Store: store}

		refSec := newSec(t, "gopass://does/not/exist")

		password, err := api.getPassword(ctx, "source", refSec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "failed to get secret")
		require.Empty(t, password)
	})

	t.Run("rejects invalid secret reference path", func(t *testing.T) {
		t.Parallel()

		store := apimock.New()
		api := &API{Store: store}

		for _, ref := range []string{"../outside", ".git/config", "team/.gpg-id", ""} {
			refSec := newSec(t, "gopass://"+ref)
			password, err := api.getPassword(ctx, "source", refSec)
			require.Error(t, err, "ref=%q", ref)
			require.Contains(t, err.Error(), "invalid secret reference")
			require.Empty(t, password)
		}
	})

	t.Run("enforces same recipient scope across mounts", func(t *testing.T) {
		t.Parallel()

		mock := apimock.New()
		require.NoError(t, mock.Set(ctx, "personal/bank/alice", newSec(t, "top-secret-password")))
		require.NoError(t, mock.Set(ctx, "team/shared/other", newSec(t, "team-password")))

		store := scopedRefStore{
			MockAPI: mock,
			sameScope: func(a, b string) bool {
				return (a == "team/shared/entry" && b == "team/shared/other")
			},
		}
		api := &API{Store: store}

		// Cross-scope reference from shared mount to personal store is refused.
		crossRef := newSec(t, "gopass://personal/bank/alice")
		password, err := api.getPassword(ctx, "team/shared/entry", crossRef)
		require.Error(t, err)
		require.Contains(t, err.Error(), "different recipient scopes")
		require.Empty(t, password)

		// Same-scope reference succeeds.
		sameRef := newSec(t, "gopass://team/shared/other")
		password, err = api.getPassword(ctx, "team/shared/entry", sameRef)
		require.NoError(t, err)
		require.Equal(t, "team-password", password)
	})
}
