package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/blang/semver/v4"
	"github.com/gopasspw/gopass-jsonapi/internal/jsonapi"
	"github.com/gopasspw/gopass/pkg/ageagent"
	"github.com/gopasspw/gopass/pkg/clipboard"
	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/api"
	"github.com/urfave/cli/v3"
)

type jsonapiCLI struct {
	gp         gopass.Store
	newStore   func(context.Context) (gopass.Store, error)
	stdin      io.Reader
	stdout     io.Writer
	stderr     io.Writer
	clearClip  func(ctx context.Context, name, checksum string, force bool) error
	serveAgent func(context.Context) error
}

func newCLI() *jsonapiCLI {
	return &jsonapiCLI{
		newStore: func(ctx context.Context) (gopass.Store, error) {
			return api.New(ctx)
		},
		stdin:      os.Stdin,
		stdout:     os.Stdout,
		stderr:     os.Stderr,
		clearClip:  clipboard.Clear,
		serveAgent: ageagent.Serve,
	}
}

func (s *jsonapiCLI) input() io.Reader {
	if s.stdin != nil {
		return s.stdin
	}

	return os.Stdin
}

func (s *jsonapiCLI) output() io.Writer {
	if s.stdout != nil {
		return s.stdout
	}

	return os.Stdout
}

// listen reads a json message on stdin and responds on stdout.
func (s *jsonapiCLI) listen(ctx context.Context, c *cli.Command) error {
	store := s.gp
	if store == nil && s.newStore != nil {
		gp, err := s.newStore(ctx)
		if err != nil {
			return fmt.Errorf("failed to initialize gopass API: %w", err)
		}
		store = gp
		defer func() {
			_ = store.Close(context.WithoutCancel(ctx))
		}()
	}

	ver, err := semver.Parse(strings.TrimPrefix(c.Root().Version, "v"))
	if err != nil {
		ver = semver.Version{}
	}

	japi := jsonapi.New(store, s.input(), s.output(), ver)

	return serveNativeMessage(ctx, japi)
}

func serveNativeMessage(ctx context.Context, japi *jsonapi.API) error {
	err := japi.ServeMessage(ctx)
	if err == nil || errors.Is(err, jsonapi.ErrDisconnected) {
		return nil
	}

	return japi.SendErrorResponse(err)
}
