package manifest

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRender(t *testing.T) {
	idf := isDirFn
	t.Cleanup(func() {
		isDirFn = idf
	})

	isDirFn = func(_ string) bool {
		return false
	}

	// windows: C:\Users\johndoe\AppData...
	// *nix: /tmp
	binDir := os.TempDir()

	manifestGolden := `{
    "name": "com.justwatch.gopass",
    "description": "Gopass wrapper to search and return passwords",
    "path": "` + strings.ReplaceAll(binDir, "\\", "\\\\") + `",
    "type": "stdio",
    "allowed_origins": [
        "chrome-extension://kkhfnlkhiapbiehimabddjbimfaijdhk/"
    ]
}`
	w, m, err := Render("chrome", binDir, "gopass-jsonapi", true)
	require.NoError(t, err)
	assert.Equal(t, wrapperGolden, string(w))
	assert.Equal(t, manifestGolden, string(m))

	// Arc uses Chromium native messaging manifests.
	_, arcMF, err := Render("arc", binDir, "gopass-jsonapi", false)
	require.NoError(t, err)
	assert.Equal(t, manifestGolden, string(arcMF))

	// Firefox and Floorp use allowed_extensions manifests.
	for _, b := range []string{"firefox", "floorp"} {
		_, ffMF, err := Render(b, binDir, "gopass-jsonapi", false)
		require.NoError(t, err, b)
		assert.Contains(t, string(ffMF), `"allowed_extensions"`, b)
		assert.Contains(t, string(ffMF), `{eec37db0-22ad-4bf1-9068-5ae08df8c7e9}`, b)
	}

	_, _, err = Render("unknown-browser", binDir, "gopass-jsonapi", false)
	require.Error(t, err)
}

func TestValidBrowser(t *testing.T) {
	t.Parallel()

	for _, b := range []string{"chrome", "chromium", "firefox"} {
		assert.True(t, ValidBrowser(b))
	}
}

func TestValidBrowsers(t *testing.T) {
	t.Parallel()

	var validBrowsers []string

	switch runtime.GOOS {
	case "darwin": // macOS
		validBrowsers = []string{"arc", "brave", "chrome", "chromium", "firefox", "iridium", "slimjet", "vivaldi"}
	case "windows": // Windows
		validBrowsers = []string{"brave", "chrome", "chromium", "firefox"}
	case "linux": // Linux
		validBrowsers = []string{"brave", "chrome", "chromium", "firefox", "floorp", "iridium", "slimjet", "vivaldi"}
	case "freebsd": // FreeBSD
		validBrowsers = []string{"chrome", "chromium", "firefox", "iridium", "ungoogled-chromium"}
	default: // Fallback, unsupported OS
		t.Fatalf("Unsupported OS: %s", runtime.GOOS)
	}

	assert.Equal(t, validBrowsers, ValidBrowsers())
}
