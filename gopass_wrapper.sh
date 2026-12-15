#!/bin/sh

export PATH="$PATH:$HOME/.nix-profile/bin" # required for Nix
export PATH="$PATH:/usr/local/bin" # required on macOS/brew

if tty_dev="$(tty 2>/dev/null)"; then
	export GPG_TTY="$tty_dev"
fi

if [ -f "$HOME/.gpg-agent-info" ] && command -v pgrep >/dev/null 2>&1 && [ -n "$(pgrep gpg-agent 2>/dev/null)" ]; then
	# shellcheck disable=SC1091
	. "$HOME/.gpg-agent-info"
	export GPG_AGENT_INFO
elif command -v gpgconf >/dev/null 2>&1; then
	gpgconf --launch gpg-agent >/dev/null 2>&1 || true
fi

exec gopass-jsonapi listen
