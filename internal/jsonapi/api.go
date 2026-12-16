package jsonapi

import (
	"context"
	"fmt"
	"io"

	"github.com/blang/semver/v4"
	"github.com/gopasspw/gopass/pkg/clipboard"
	"github.com/gopasspw/gopass/pkg/ctxutil"
	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/passkey"
)

// ClipboardFunc copies a secret value to the clipboard and schedules clearing
// it after timeout seconds.
type ClipboardFunc func(ctx context.Context, name string, content []byte, timeout int) error

// API holds the password store, native messaging streams, and interactive hooks
// used to serve JSON API requests.
type API struct {
	Store   gopass.Store
	Reader  io.Reader
	Writer  io.Writer
	Version semver.Version
	// Confirm asks the user to approve the creation or the use of a
	// passkey. Without it no passkey is created or used. A confirmation is
	// a test of user presence, see passkey.ConsentByConfirmation.
	Confirm passkey.ConfirmFunc
	// CopyToClipboard copies a secret value to the clipboard. Defaults to
	// clipboard.CopyTo when nil.
	CopyToClipboard ClipboardFunc
}

// New creates a new instance of the JSON API.
func New(s gopass.Store, r io.Reader, w io.Writer, v semver.Version) *API {
	return &API{
		Store:           s,
		Reader:          r,
		Writer:          w,
		Version:         v,
		Confirm:         pinentryConfirm,
		CopyToClipboard: clipboard.CopyTo,
	}
}

// ServeMessage processes a single message. For passkey requests on streaming
// input, it consumes any remaining input to detect browser disconnects. Do not
// call it in a loop on that input.
func (api *API) ServeMessage(ctx context.Context) error {
	if api.Reader == nil {
		return fmt.Errorf("jsonapi reader is nil")
	}

	if api.Writer == nil {
		return fmt.Errorf("jsonapi writer is nil")
	}

	ctx = ctxutil.WithHidden(ctx, true)
	msg, err := readRequest(api.Reader)
	if msg == nil || err != nil {
		return err
	}

	return api.sendResponse(ctx, msg)
}

// SendErrorResponse sends err as JSON response.
func (api *API) SendErrorResponse(err error) error {
	if api.Writer == nil {
		return fmt.Errorf("jsonapi writer is nil")
	}

	return sendResponse(errorMessage(err), api.Writer)
}

func (api *API) requireStore() error {
	if api.Store == nil {
		return fmt.Errorf("password store is not initialized")
	}

	return nil
}

func (api *API) copyToClipboard(ctx context.Context, name string, content []byte, timeout int) error {
	if api.CopyToClipboard != nil {
		return api.CopyToClipboard(ctx, name, content, timeout)
	}

	return clipboard.CopyTo(ctx, name, content, timeout)
}
