//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/fatih/color"
	"github.com/gopasspw/gopass-jsonapi/internal/jsonapi/manifest"
	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/gopasspw/gopass/pkg/termio"
	"github.com/urfave/cli/v3"
)

func (s *jsonapiCLI) getLibPath(ctx context.Context, c *cli.Command, browser string, global bool) (string, error) {
	if !c.IsSet("libpath") && runtime.GOOS == "linux" && (browser == "firefox" || browser == "floorp") && global {
		return termio.AskForString(ctx, color.BlueString("What is your lib path?"), "/usr/lib")
	}

	return c.String("libpath"), nil
}

// setup sets up manifest for gopass as native messaging host.
func (s *jsonapiCLI) setup(ctx context.Context, c *cli.Command) error {
	browser, err := s.getBrowser(ctx, c)
	if err != nil {
		return fmt.Errorf("failed to get browser: %w", err)
	}

	globalInstall, err := s.getGlobalInstall(ctx, c)
	if err != nil {
		return fmt.Errorf("failed to get global flag: %w", err)
	}

	libPath, err := s.getLibPath(ctx, c, browser, globalInstall)
	if err != nil {
		return fmt.Errorf("failed to get lib path: %w", err)
	}

	wrapperPath, err := s.getWrapperPath(ctx, c, api.ConfigDir(), manifest.WrapperName)
	if err != nil {
		return fmt.Errorf("failed to get wrapper path: %w", err)
	}
	wrapperPath = filepath.Join(wrapperPath, manifest.WrapperName)

	manifestPath := c.String("manifest-path")
	if manifestPath == "" {
		p, err := manifest.Path(browser, libPath, globalInstall)
		if err != nil {
			return fmt.Errorf("failed to get manifest path: %w", err)
		}
		manifestPath = p
	}

	wrap, mf, err := manifest.Render(browser, wrapperPath, c.String("gopass-path"), globalInstall)
	if err != nil {
		return fmt.Errorf("failed to render manifest: %w", err)
	}

	if c.Bool("print") {
		fmt.Printf("Native Messaging Setup Preview:\nWrapper Script (%s):\n%s\n\nManifest File (%s):\n%s\n", wrapperPath, string(wrap), manifestPath, string(mf))
	}

	if install, err := termio.AskForBool(ctx, color.BlueString("Install manifest and wrapper?"), true); err != nil || !install {
		return err
	}

	if os.Getenv("GNUPGHOME") != "" {
		fmt.Println("You seem to have GNUPGHOME set. If you intend to use the path in GNUPGHOME, you need to manually add:\n" +
			"\n  export GNUPGHOME=/path/to/gpg-home\n\nto the wrapper script.")
	}

	return installWrapperAndManifest(wrapperPath, manifestPath, wrap, mf, globalInstall)
}

func installWrapperAndManifest(wrapperPath, manifestPath string, wrap, mf []byte, globalInstall bool) error {
	dirPerm := os.FileMode(0o700)
	wrapperPerm := os.FileMode(0o700)
	manifestPerm := os.FileMode(0o600)
	if globalInstall {
		// Global system-wide manifests and wrapper scripts must be readable
		// and executable by all local users' browsers.
		dirPerm = 0o755
		wrapperPerm = 0o755
		manifestPerm = 0o644
	}

	if err := writeFileAtomic(wrapperPath, wrap, dirPerm, wrapperPerm); err != nil {
		return fmt.Errorf("failed to write wrapper script: %w", err)
	}

	if err := writeFileAtomic(manifestPath, mf, dirPerm, manifestPerm); err != nil {
		return fmt.Errorf("failed to write manifest file: %w", err)
	}

	return nil
}
