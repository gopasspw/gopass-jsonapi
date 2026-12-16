package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/gopasspw/gopass/pkg/clipboard"
	"github.com/urfave/cli/v3"
)

// maxUnclipTimeout caps the unclip wait duration to 24 hours, matching gopass.
const maxUnclipTimeout = 86400

// unclip waits for the configured timeout and clears the clipboard if it still
// holds the secret copied by gopass-jsonapi.
func (s *jsonapiCLI) unclip(ctx context.Context, c *cli.Command) error {
	force := c.Bool("force")
	timeout := clampUnclipTimeout(c.Int("timeout"))

	name := os.Getenv("GOPASS_UNCLIP_NAME")
	checksum := os.Getenv("GOPASS_UNCLIP_CHECKSUM")

	_ = os.Unsetenv("GOPASS_UNCLIP_NAME")
	_ = os.Unsetenv("GOPASS_UNCLIP_CHECKSUM")

	if timeout > 0 {
		timer := time.NewTimer(time.Second * time.Duration(timeout))
		defer timer.Stop()

		select {
		case <-timer.C:
		case <-ctx.Done():
			return nil
		}
	} else if ctx.Err() != nil {
		return nil
	}

	clearFn := s.clearClip
	if clearFn == nil {
		clearFn = clipboard.Clear
	}

	if err := clearFn(ctx, name, checksum, force); err != nil {
		return fmt.Errorf("failed to clear clipboard: %w", err)
	}

	return nil
}

func clampUnclipTimeout(timeout int) int {
	if timeout < 0 {
		return 0
	}

	if timeout > maxUnclipTimeout {
		return maxUnclipTimeout
	}

	return timeout
}
