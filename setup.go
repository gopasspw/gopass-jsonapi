package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fatih/color"
	"github.com/gopasspw/gopass-jsonapi/internal/jsonapi/manifest"
	"github.com/gopasspw/gopass/pkg/termio"
	"github.com/urfave/cli/v3"
)

func (s *jsonapiCLI) getBrowser(ctx context.Context, c *cli.Command) (string, error) {
	browser := c.String("browser")
	if browser != "" {
		return browser, nil
	}

	browser, err := termio.AskForString(ctx, color.BlueString("For which browser do you want to install gopass native messaging? [%s]", strings.Join(manifest.ValidBrowsers(), ",")), manifest.DefaultBrowser)
	if err != nil {
		return "", fmt.Errorf("failed to ask for user input: %w", err)
	}

	if !manifest.ValidBrowser(browser) {
		return "", fmt.Errorf("%s not one of %s", browser, strings.Join(manifest.ValidBrowsers(), ","))
	}

	return browser, nil
}

func (s *jsonapiCLI) getGlobalInstall(ctx context.Context, c *cli.Command) (bool, error) {
	if !c.IsSet("global") {
		return termio.AskForBool(ctx, color.BlueString("Install for all users? (might require sudo gopass)"), false)
	}

	return c.Bool("global"), nil
}

func (s *jsonapiCLI) getWrapperPath(ctx context.Context, c *cli.Command, defaultWrapperPath string, wrapperName string) (string, error) {
	if path := c.String("path"); path != "" {
		return path, nil
	}

	path, err := termio.AskForString(ctx, color.BlueString("In which path should %s be installed?", wrapperName), defaultWrapperPath)
	if err != nil {
		return "", fmt.Errorf("failed to ask for user input: %w", err)
	}

	return path, nil
}

// writeFileAtomic creates parent directories and writes data to destPath via a
// temporary file in the same directory, setting permissions before renaming and
// refusing to overwrite an existing symlink.
func writeFileAtomic(destPath string, data []byte, dirPerm, filePerm os.FileMode) error {
	cleanDest := filepath.Clean(destPath)
	dir := filepath.Dir(cleanDest)
	if err := os.MkdirAll(dir, dirPerm); err != nil { //nolint:gosec // G703: user-selected installation directory
		return fmt.Errorf("failed to create directory %q: %w", dir, err)
	}

	if fi, err := os.Lstat(cleanDest); err == nil { //nolint:gosec // G703: user-selected installation path
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %q", cleanDest)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to inspect %q: %w", cleanDest, err)
	}

	tmp, err := os.CreateTemp(dir, ".gopass-jsonapi-*")
	if err != nil {
		return fmt.Errorf("failed to create temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath) //nolint:gosec // G703: temporary file created in installation directory
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()

		return fmt.Errorf("failed to write temporary file: %w", err)
	}

	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()

		return fmt.Errorf("failed to set permissions on temporary file: %w", err)
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()

		return fmt.Errorf("failed to sync temporary file: %w", err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close temporary file: %w", err)
	}

	if err := os.Rename(tmpPath, cleanDest); err != nil { //nolint:gosec // G703: atomic install to user-selected path
		return fmt.Errorf("failed to install file %q: %w", cleanDest, err)
	}

	cleanup = false

	return nil
}
