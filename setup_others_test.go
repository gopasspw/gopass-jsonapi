//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstallWrapperAndManifestPermissions(t *testing.T) {
	t.Parallel()

	t.Run("local install uses private permissions", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		wrapPath := filepath.Join(dir, "wrap", "gopass_wrapper.sh")
		mfPath := filepath.Join(dir, "mf", "com.justwatch.gopass.json")

		require.NoError(t, installWrapperAndManifest(wrapPath, mfPath, []byte("#!/bin/sh\n"), []byte("{}\n"), false))

		fi, err := os.Stat(wrapPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), fi.Mode().Perm())

		fi, err = os.Stat(mfPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	})

	t.Run("global install uses world-readable permissions", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		wrapPath := filepath.Join(dir, "wrap", "gopass_wrapper.sh")
		mfPath := filepath.Join(dir, "mf", "com.justwatch.gopass.json")

		require.NoError(t, installWrapperAndManifest(wrapPath, mfPath, []byte("#!/bin/sh\n"), []byte("{}\n"), true))

		fi, err := os.Stat(wrapPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o755), fi.Mode().Perm())

		fi, err = os.Stat(mfPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), fi.Mode().Perm())
	})

	t.Run("refuses to overwrite existing symlink", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		target := filepath.Join(dir, "victim")
		require.NoError(t, os.WriteFile(target, []byte("original"), 0o600))

		linkPath := filepath.Join(dir, "gopass_wrapper.sh")
		require.NoError(t, os.Symlink(target, linkPath))

		err := writeFileAtomic(linkPath, []byte("overwritten"), 0o700, 0o700)
		require.ErrorContains(t, err, "refusing to overwrite symlink")

		got, err := os.ReadFile(target)
		require.NoError(t, err)
		assert.Equal(t, "original", string(got))
	})
}
