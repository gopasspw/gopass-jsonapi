package manifest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/template"
	"unicode"

	"github.com/gopasspw/gopass/pkg/appdir"
	"github.com/gopasspw/gopass/pkg/fsutil"
)

const wrapperTemplate = `#!/bin/sh

export PATH="$PATH:$HOME/.nix-profile/bin" # required for Nix
export PATH="$PATH:{{ .Path }}"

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

exec {{ .Gopass }} listen
`

var (
	isDirFn           = fsutil.IsDir
	wrapperScriptTmpl = template.Must(template.New("wrapper").Parse(wrapperTemplate))
)

func binsPath() string {
	dirs := make([]string, 0, 3)

	// required for macOS with Homebrew on Apple Silicon
	if p := "/opt/homebrew/bin"; isDirFn(p) {
		dirs = append(dirs, p)
	}

	// required for macOS with Homebrew on Intel and standard local installs
	dirs = append(dirs, "/usr/local/bin")

	// required for GPGTools / GPGSuite on macOS
	if p := "/usr/local/MacGPG2/bin"; isDirFn(p) {
		dirs = append(dirs, p)
	}

	return strings.Join(dirs, ":")
}

// Render returns the rendered wrapper and manifest.
func Render(browser, wrapperPath, binPath string, global bool) ([]byte, []byte, error) {
	mf, err := renderManifestContent(browser, wrapperPath)
	if err != nil {
		return nil, nil, err
	}

	if binPath == "" {
		binPath = gopassPath(global)
	}

	wrap, err := renderWrapperContent(binPath)
	if err != nil {
		return nil, nil, err
	}

	return wrap, mf, nil
}

func renderWrapperContent(gopassPath string) ([]byte, error) {
	quotedPath, err := shellQuote(gopassPath)
	if err != nil {
		return nil, fmt.Errorf("invalid gopass binary path: %w", err)
	}

	buf := &bytes.Buffer{}
	err = wrapperScriptTmpl.Execute(
		buf,
		struct {
			Gopass string
			Path   string
		}{
			Gopass: quotedPath,
			Path:   binsPath(),
		},
	)

	return buf.Bytes(), err
}

// shellQuote wraps s in POSIX sh single quotes after rejecting empty strings
// and control characters (including NUL and newlines).
func shellQuote(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("path must not be empty")
	}

	for _, r := range s {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("path must not contain control characters")
		}
	}

	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'", nil
}

func gopassPath(global bool) string {
	// look for a gopass install in the user's homedir first
	if !global {
		hd := appdir.UserHome()
		gpp, err := os.Executable()
		if err == nil && isSubpath(hd, gpp) {
			return gpp
		}
	}

	if gpp, err := exec.LookPath("gopass-jsonapi"); err == nil {
		return gpp
	}

	return "gopass-jsonapi"
}

func isSubpath(base, target string) bool {
	if base == "" || target == "" {
		return false
	}

	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(target))
	if err != nil {
		return false
	}

	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
