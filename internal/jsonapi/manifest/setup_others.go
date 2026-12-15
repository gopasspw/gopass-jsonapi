//go:build !windows

package manifest

import (
	"maps"
	"path/filepath"
	"slices"

	"github.com/gopasspw/gopass/pkg/appdir"
)

// WrapperName is the name of the gopass wrapper.
var WrapperName = "gopass_wrapper.sh"

// ValidBrowser returns true if the given browser is supported on this platform.
func ValidBrowser(name string) bool {
	_, err := manifestPaths.Local(name)

	return err == nil
}

// ValidBrowsers are all browsers for which the manifest can be currently installed.
func ValidBrowsers() []string {
	return slices.Sorted(maps.Keys(manifestPaths.local))
}

// Path returns the manifest file path.
func Path(browser, libpath string, globalInstall bool) (string, error) {
	loc, err := getLocation(browser, libpath, globalInstall)
	if err != nil {
		return "", err
	}

	return filepath.Join(expandHomedir(loc), Name+".json"), nil
}

func expandHomedir(dir string) string {
	if len(dir) < 1 || dir[0] != '~' {
		return dir
	}

	return filepath.Join(appdir.UserHome(), dir[1:])
}

// getLocation returns only the manifest path.
func getLocation(browser, libpath string, globalInstall bool) (string, error) {
	if globalInstall {
		return manifestPaths.Global(browser, libpath)
	}

	return manifestPaths.Local(browser)
}
