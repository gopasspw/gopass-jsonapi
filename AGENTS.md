# AGENTS.md

## Project Overview

`gopass-jsonapi` is a Go-based command-line application that enables communication with `gopass` via JSON messages. It is primarily used as a native messaging host for browser plugins like `gopassbridge`, allowing them to interact with a user's `gopass` store. This project acts as an integration around the public `gopass` Go API, exposing it through length-prefixed JSON messages over stdin/stdout.

The project targets Linux, FreeBSD, OpenBSD, macOS, and Windows.

## Folder Structure

- `main.go`: CLI entry point using `urfave/cli/v3`. Wires signal handling and subcommands (`listen`, `configure`, `unclip`, `version`).
- `signals_unix.go`, `signals_other.go`: Platform-specific signal lists for graceful shutdown (`SIGINT`, `SIGTERM`, and `SIGHUP` on Unix).
- `version.go`: Release version parsing using `github.com/blang/semver/v4`.
- `jsonapi.go`: Implements the `listen` command and lazy store initialization/cleanup (`api.New` / `Close`).
- `unclip.go`: Hidden `unclip` subcommand spawned by `gopass/pkg/clipboard` to clear copied secrets after timeout.
- `setup.go`, `setup_others.go`, `setup_windows.go`: Interactive native messaging setup (`configure`), atomic symlink-safe file installation, and Windows registry/executable setup.
- `internal/jsonapi/`: Core JSON API implementation.
  - `api.go`: Defines `API` and `ServeMessage` / `SendErrorResponse`.
  - `messages.go`: Length-prefixed native messaging framing (`readRequest`, `sendResponse`) and request/response DTOs.
  - `responses.go`: Message dispatcher and handlers for `query`, `queryHost`, `getLogin`, `getData`, `create`, `copyToClipboard`, and `getVersion`.
  - `validate.go`: Security validation helpers (secret names, passkey/clipboard field protection, host normalization & PSL checks, passkey origin/RP ID bounds).
  - `passkey.go`: WebAuthn (`passkeyCreate`, `passkeyQuery`, `passkeyGet`) handlers built on `github.com/gopasspw/gopass/pkg/passkey`.
  - `consent.go`, `consent_tty_unix.go`, `consent_tty_other.go`: Out-of-band user consent prompts via `pinentry`, process-group isolation/cleanup, and `gpgconf` fallback discovery.
  - `manifest/`: Native messaging manifest and wrapper script generation across platforms and browsers.
- `helpers/changelog/main.go`: Extracts the latest release notes from `CHANGELOG.md` for release automation.
- `docs/api.md`: Official documentation for the JSON API request and response formats.
- `Makefile`: Targets for building, race-enabled testing, formatting, linting, and vulnerability scanning.
- `go.mod`: Go module definition (`github.com/gopasspw/gopass` and supporting packages).
- `gopass_wrapper.sh`: Reference POSIX `/bin/sh` wrapper script for invoking `gopass-jsonapi listen`.

## Key Commands

- `make build`: Compiles the Go binary (`CGO_ENABLED=0`, PIE, `-trimpath`, `-tags=netgo`).
- `make test`: Runs the unit test suite with the race detector enabled (`-race`).
- `make fmt`: Formats Go source code (`gofumpt`) and tidies `go.mod`.
- `make codequality`: Runs `golangci-lint` (including `gosec`, `bidichk`, `bodyclose`, `errorlint`, etc.) and `govulncheck ./...`.
- `make crosscompile`: Cross-compiles binaries for Linux, macOS, FreeBSD, and Windows.

## Conventions

- Use only the closed Conventional Commit types: `feat fix security perf refactor revert deps docs test build ci chore`.
- Write the pull request title as a valid Conventional Commit (PRs are squash-merged, so the PR title enters `CHANGELOG.md`).
- Every commit must include a `Signed-off-by: Your Name <your@email.com>` trailer required by the [Developer Certificate of Origin](https://developercertificate.org/); use `git commit --signoff`.
- Agents SHOULD identify themselves by including their harness and model in every commit message.

## Libraries and Frameworks

- **[github.com/gopasspw/gopass](https://github.com/gopasspw/gopass)**: Core `gopass` API (`pkg/gopass`, `pkg/gopass/api`, `pkg/passkey`, `pkg/clipboard`, `pkg/otp`, `pkg/pwgen`).
- **[github.com/urfave/cli/v3](https://github.com/urfave/cli)**: CLI framework used for `listen`, `configure`, `unclip`, and `version`.
- Avoid introducing new external dependencies unless strictly necessary; state the reason if one is added.
- Only MIT-compatible licenses may be added.
- Avoid CGo dependencies (`CGO_ENABLED=0` must keep working for cross-compilation).

## Security & Hardening Practices

Apply the following invariants by default in all new and modified code:

### Untrusted Inputs (Store Content & Native Messaging Requests)

- Treat both password store contents (secret names, bodies, YAML/AKV fields, `gopass://` references, shared-mount passkeys) and incoming native-messaging JSON frames as untrusted.
- Validate secret names (`validateSecretName`) on every read, write, copy, and `gopass://` reference target (reject empty names, `..`, `.`, control/NUL chars, backslashes, leading/trailing/double slashes, leading dashes, Windows drive/device names, and reserved VCS/store metadata such as `.git`, `.jj`, `.gpg-id`, `.age-recipients`, `config`).
- Preserve recipient-scope boundaries: before following a `gopass://` reference, check `SameRecipientScope(ctx, from, ref)` when supported by the store, validate `ref`, and enforce cycle/depth limits.
- Never silently overwrite an existing secret on `create`: check `Exists` (or `List` without decrypting) rather than assuming a `Get` error means the secret does not exist.
- Enforce strict bounds on untrusted inputs: frame sizes (avoid eager multi-megabyte allocations on truncated headers), generated password lengths, hostnames (lowercase, strip trailing dot, cap length, reject path separators/control chars), WebAuthn `origin`/`top_origin`/`rpId` lengths prior to IDNA processing, and TOTP `Period`/`Digits` ranges.

### Passkey Private-Key Isolation & Consent Integrity

- Passkey private keys MUST never leave `gopass-jsonapi`. Filter `passkey` fields case-insensitively in `getData` and reject any `copyToClipboard` key addressing a passkey, root YAML dump (`.`/`/`), backslash escape, quote wrapper, or `yamlpath` search operator (`[.%...]`) before calling `sec.Get`.
- Filter `otpauth` case-insensitively in `getData`, and compute `current_totp` only when an explicit OTP field/URI is present (never fall back to treating a regular password as a TOTP seed).
- Require out-of-band `pinentry` confirmation for every `passkeyCreate` and `passkeyGet`; never allow a website or extension to forge lines or inject control/NUL/bidi characters into the consent prompt (`displayName`, `strconv.Quote`, sanitized origins/RP ID).

### Framing, Stdout/Stderr & Lifecycle Hygiene

- Never write plaintext diagnostics or errors to `os.Stdout` (it corrupts length-prefixed native messaging framing); send diagnostics to `os.Stderr`.
- Initialize `api.New(ctx)` lazily only for commands that access the store (`listen`), and always call `gp.Close(context.WithoutCancel(ctx))` before exit (never use `log.Fatal` where it skips defers).
- Check `uint64(len(msg)) > math.MaxUint32` before narrowing lengths to `uint32` (`G115` / CodeQL safety).
- Trap `SIGINT`, `SIGTERM`, and (on Unix) `SIGHUP` for graceful cancellation and cleanup.

### Subprocesses, Wrapper Scripts & Filesystem Hygiene

- Invoke external binaries (`pinentry`, `gpgconf`) via `exec.CommandContext` with explicit argument slices — never via a shell string. Isolate `pinentry` in its own session (`Setsid: true`), kill its entire process group on cancellation/timeout without racing `Wait`, and strip sensitive/terminal env vars (`GPG_TTY`, `GOPASS_AGE_PASSWORD`, `GOPASS_UNCLIP_CHECKSUM`).
- Never render shell scripts with `html/template`; use `text/template` and POSIX single-quoting for paths. Generated wrapper scripts and `gopass_wrapper.sh` must be valid POSIX `/bin/sh` (no bashisms like `source`, no `eval` of command output, no world-writable `/tmp` debug-log hints).
- Write manifest/wrapper files atomically via temp file + `Chmod` + `Sync` + `Close` + `Rename`, refusing to overwrite symlinks. Use `0o700`/`0o600` for user-local installs and `0o755`/`0o644` only for `--global` installs. On Windows, check `os.SameFile` before copying the running executable and validate `LOCALAPPDATA`/`PROGRAMDATA`.
- Never log plaintext secrets, TOTP seeds/URIs, or credentials in `debug.Log` or returned errors.

## Testing Instructions

- Always run `make fmt` before `make codequality`.
- Always run `make test` (runs with `-race`) and `make codequality` (`golangci-lint` including `gosec` + `govulncheck ./...`) before submitting.
- Avoid mutating global state or the host system clipboard in unit tests (inject test doubles such as `API.CopyToClipboard` and `API.Confirm`).
- Cross-platform test hygiene: use LIFO `t.Cleanup`, guard POSIX file-mode assertions on Windows, and check cross-compilation (`GOOS=... go vet ./...`) for `linux`, `darwin`, `freebsd`, `openbsd`, and `windows`.
- Add or update native Go fuzz tests (`*_fuzz_test.go`) when modifying parsers or validators for untrusted inputs.
