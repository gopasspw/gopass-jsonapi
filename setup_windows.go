//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/fatih/color"
	"github.com/gopasspw/gopass-jsonapi/internal/jsonapi/manifest"
	"github.com/gopasspw/gopass/pkg/termio"
	"github.com/urfave/cli/v3"
	"golang.org/x/sys/windows/registry"
)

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

	// Use windows specific folder to store wrapper and manifests.
	baseEnv := "LOCALAPPDATA"
	if globalInstall {
		baseEnv = "PROGRAMDATA"
	}
	baseDir := os.Getenv(baseEnv)
	if baseDir == "" || !filepath.IsAbs(baseDir) {
		return fmt.Errorf("environment variable %s must be an absolute path", baseEnv)
	}
	defaultWrapperPath := filepath.Join(baseDir, "gopass")

	wrapperPath, err := s.getWrapperPath(ctx, c, defaultWrapperPath, manifest.NativeHostExeName)
	if err != nil {
		return fmt.Errorf("failed to get wrapper path: %w", err)
	}
	wrapperFileName := filepath.Join(wrapperPath, manifest.NativeHostExeName)

	manifestPath := c.String("manifest-path")
	if manifestPath == "" {
		manifestPath = filepath.Join(wrapperPath, browser, manifest.Name+".json")
	}

	regPath, err := manifest.GetRegistryPath(browser)
	if err != nil {
		return fmt.Errorf("failed to get registry path: %w", err)
	}

	_, mf, err := manifest.Render(browser, wrapperFileName, c.String("gopass-path"), globalInstall)
	if err != nil {
		return fmt.Errorf("failed to render manifest: %w", err)
	}

	if c.Bool("print") {
		fmt.Printf("Native Messaging Setup Preview:\nWrapper Script (%s)\n\nManifest File (%s = %s):\n%s\n", wrapperFileName, regPath, manifestPath, string(mf))
	}

	if install, err := termio.AskForBool(ctx, color.BlueString("Install manifest and wrapper?"), true); err != nil || !install {
		return err
	}

	dirPerm := os.FileMode(0o700)
	manifestPerm := os.FileMode(0o600)
	if globalInstall {
		dirPerm = 0o755
		manifestPerm = 0o644
	}

	if err := os.MkdirAll(filepath.Dir(wrapperFileName), dirPerm); err != nil { //nolint:gosec // G703: user-selected installation directory
		return fmt.Errorf("failed to create wrapper path: %w", err)
	}

	if err := s.setRegistryValue(regPath, manifestPath, globalInstall); err != nil {
		return fmt.Errorf("failed to set registry value: %w", err)
	}

	// If the calling binary has native_host.exe as suffix listener will be started.
	if err := s.copyExecutionBinary(wrapperFileName, dirPerm); err != nil {
		return fmt.Errorf("failed to copy gopass binary to wrapper path: %w", err)
	}

	if err := writeFileAtomic(manifestPath, mf, dirPerm, manifestPerm); err != nil {
		return fmt.Errorf("failed to write manifest file: %w", err)
	}

	return nil
}

func (s *jsonapiCLI) setRegistryValue(path string, value string, globalInstall bool) error {
	key := registry.CURRENT_USER
	if globalInstall {
		key = registry.LOCAL_MACHINE
	}

	k, err := registry.OpenKey(key, path, registry.WRITE)
	if err != nil {
		if !errors.Is(err, registry.ErrNotExist) {
			return err
		}

		k, _, err = registry.CreateKey(key, path, registry.ALL_ACCESS)
		if err != nil {
			return err
		}
	}
	defer func() {
		_ = k.Close()
	}()

	return k.SetStringValue("", value)
}

func (s *jsonapiCLI) copyExecutionBinary(destFileName string, dirPerm os.FileMode) error {
	cleanDest := filepath.Clean(destFileName)
	srcFileName, err := os.Executable()
	if err != nil {
		return err
	}

	srcInfo, err := os.Stat(srcFileName)
	if err != nil {
		return err
	}

	if destInfo, err := os.Lstat(cleanDest); err == nil { //nolint:gosec // G703: user-selected installation path
		if destInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %q", cleanDest)
		}
		if os.SameFile(srcInfo, destInfo) {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	srcFile, err := os.Open(srcFileName)
	if err != nil {
		return err
	}
	defer func() {
		_ = srcFile.Close()
	}()

	dir := filepath.Dir(cleanDest)
	if err := os.MkdirAll(dir, dirPerm); err != nil { //nolint:gosec // G703: user-selected installation directory
		return err
	}

	tmp, err := os.CreateTemp(dir, ".gopass-jsonapi-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath) //nolint:gosec // G703: temporary file created in installation directory
		}
	}()

	if _, err := io.Copy(tmp, srcFile); err != nil {
		_ = tmp.Close()

		return err
	}

	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()

		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, cleanDest); err != nil { //nolint:gosec // G703: atomic install to user-selected path
		return err
	}

	cleanup = false

	return nil
}
