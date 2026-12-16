package manifest

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	wrapperGolden = `#!/bin/sh

export PATH="$PATH:$HOME/.nix-profile/bin" # required for Nix
export PATH="$PATH:/usr/local/bin"

if tty_dev="$(tty 2>/dev/null)"; then
	export GPG_TTY="$tty_dev"
fi

# Uncomment to debug gopass-jsonapi
# export GOPASS_DEBUG_LOG="${XDG_CACHE_HOME:-$HOME/.cache}/gopass/gopass-jsonapi.log"

if [ -f "$HOME/.gpg-agent-info" ] && command -v pgrep >/dev/null 2>&1 && [ -n "$(pgrep gpg-agent 2>/dev/null)" ]; then
	# shellcheck disable=SC1091
	. "$HOME/.gpg-agent-info"
	export GPG_AGENT_INFO
elif command -v gpgconf >/dev/null 2>&1; then
	gpgconf --launch gpg-agent >/dev/null 2>&1 || true
fi

exec 'gopass-jsonapi' listen
`
)

func TestWrapperContent(t *testing.T) {
	idf := isDirFn
	t.Cleanup(func() {
		isDirFn = idf
	})

	isDirFn = func(_ string) bool {
		return false
	}

	b, err := renderWrapperContent("gopass-jsonapi")
	require.NoError(t, err)
	assert.Equal(t, wrapperGolden, string(b))

	// Validate generated wrapper syntax with POSIX /bin/sh -n on Unix.
	if runtime.GOOS != "windows" {
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-n")
		cmd.Stdin = strings.NewReader(string(b))
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "generated wrapper failed /bin/sh -n: %s", string(out))
	}
}

func TestBinsPath(t *testing.T) {
	idf := isDirFn
	t.Cleanup(func() {
		isDirFn = idf
	})

	isDirFn = func(_ string) bool { return false }
	assert.Equal(t, "/usr/local/bin", binsPath())

	isDirFn = func(_ string) bool { return true }
	assert.Equal(t, "/opt/homebrew/bin:/usr/local/bin:/usr/local/MacGPG2/bin", binsPath())
}

func TestRenderWrapperContentQuotingAndValidation(t *testing.T) {
	idf := isDirFn
	t.Cleanup(func() {
		isDirFn = idf
	})
	isDirFn = func(_ string) bool { return false }

	// Spaces, quotes, ampersands, and shell metacharacters are single-quoted
	// without HTML entity corruption.
	evilPath := `/Users/O'Connor & Co/$(id)/gopass-jsonapi`
	b, err := renderWrapperContent(evilPath)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "&#39;")
	assert.NotContains(t, string(b), "&amp;")
	assert.Contains(t, string(b), `exec '/Users/O'\''Connor & Co/$(id)/gopass-jsonapi' listen`)

	// Reject empty paths and control characters (newlines/NUL).
	for _, bad := range []string{"", "foo\nbar", "foo\rbar", "foo\x00bar"} {
		_, err := renderWrapperContent(bad)
		require.Error(t, err, "path=%q", bad)
	}
}

func TestIsSubpath(t *testing.T) {
	t.Parallel()

	assert.False(t, isSubpath("", "/usr/local/bin/gopass-jsonapi"))
	assert.False(t, isSubpath("/home/bob", ""))
	assert.False(t, isSubpath("/home/bob", "/home/bobby/bin/gopass-jsonapi"))
	assert.False(t, isSubpath("/home/bob", "/usr/local/bin/gopass-jsonapi"))
	assert.True(t, isSubpath("/home/bob", "/home/bob/bin/gopass-jsonapi"))
	assert.True(t, isSubpath("/home/bob", "/home/bob"))
}
