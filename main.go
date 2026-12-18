package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/gopasspw/gopass-jsonapi/internal/jsonapi/manifest"
	"github.com/gopasspw/gopass/pkg/ageagent"
	"github.com/urfave/cli/v3"
)

const (
	name = "gopass-jsonapi"
)

// version is the released version of gopass-jsonapi (injected via -ldflags).
var version string

func main() {
	if err := run(context.Background(), os.Args); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %s\n", name, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	// Trap Ctrl+C, SIGHUP (Unix), and the SIGTERM a browser stops a native
	// messaging host with, and cancel the context cleanly so defers run.
	ctx, stop := signal.NotifyContext(ctx, shutdownSignals...)
	defer stop()

	// The age backend re-executes this binary as "age agent start" on demand.
	ctx = ageagent.WithSelfLauncher(ctx)
	ja := newCLI()
	app := buildApp(ja, args)

	return app.Run(ctx, args)
}

func buildApp(ja *jsonapiCLI, args []string) *cli.Command {
	browserUsage := "Target browser"
	if browsers := manifest.ValidBrowsers(); len(browsers) > 0 {
		browserUsage = fmt.Sprintf("One of %s", strings.Join(browsers, ", "))
	}

	return &cli.Command{
		Name:                  name,
		Version:               getVersion().String(),
		Usage:                 "Setup and run gopass-jsonapi as native messaging hosts, e.g. for browser plugins",
		EnableShellCompletion: true,
		Action: func(ctx context.Context, c *cli.Command) error {
			if isNativeHostInvocation(args) {
				return ja.listen(ctx, c)
			}

			return cli.ShowAppHelp(c)
		},
		Commands: []*cli.Command{
			{
				Name:        "listen",
				Usage:       "Listen and respond to messages via stdin/stdout",
				Description: "Gopass-jsonapi is started in listen mode from browser plugins using a wrapper specified in native messaging host manifests",
				Hidden:      true,
				Action:      ja.listen,
			},
			{
				Name:   "age",
				Hidden: true,
				Commands: []*cli.Command{
					{
						Name:   "agent",
						Hidden: true,
						Commands: []*cli.Command{
							{
								Name:   "start",
								Usage:  "Start the age agent in the foreground",
								Hidden: true,
								Action: func(ctx context.Context, _ *cli.Command) error {
									return ja.serveAgent(ctx)
								},
							},
						},
					},
				},
			},
			{
				Name:        "unclip",
				Usage:       "Clear the clipboard after timeout",
				Description: "Internal helper spawned by clipboard copy to clear secrets after a timeout",
				Hidden:      true,
				Action:      ja.unclip,
				Flags: []cli.Flag{
					&cli.IntFlag{
						Name:  "timeout",
						Usage: "Time to wait before clearing clipboard (seconds)",
						Value: 30,
					},
					&cli.BoolFlag{
						Name:  "force",
						Usage: "Clear clipboard even if checksum does not match",
					},
				},
			},
			{
				Name:        "configure",
				Usage:       "Setup gopass-jsonapi native messaging manifest for selected browser",
				Description: "To access gopass from browser plugins, a native app manifest must be installed at the correct location",
				Action:      ja.setup,
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:  "browser",
						Usage: browserUsage,
					},
					&cli.StringFlag{
						Name:  "path",
						Usage: "Path to install 'gopass_wrapper.sh' to",
					},
					&cli.StringFlag{
						Name:  "manifest-path",
						Usage: "Path to install 'com.justwatch.gopass.json' to",
					},
					&cli.BoolFlag{
						Name:  "global",
						Usage: "Install for all users, requires superuser rights",
					},
					&cli.StringFlag{
						Name:  "libpath",
						Usage: "Library path for global installation on linux. Default is /usr/lib",
					},
					&cli.StringFlag{
						Name:  "gopass-path",
						Usage: "Path to gopass binary. Default is auto detected",
					},
					&cli.BoolFlag{
						Name:  "print",
						Usage: "Print installation summary before creating any files",
						Value: true,
					},
				},
			},
			{
				Name:  "version",
				Usage: "Print version information",
				Action: func(_ context.Context, c *cli.Command) error {
					cli.VersionPrinter(c)

					return nil
				},
			},
		},
	}
}

func isNativeHostInvocation(args []string) bool {
	if len(args) == 0 {
		return false
	}

	base := strings.ToLower(filepath.Base(args[0]))

	return strings.HasSuffix(base, "native_host") || strings.HasSuffix(base, "native_host.exe")
}
