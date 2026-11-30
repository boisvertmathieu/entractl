#!/usr/bin/env bash
# Build entractl from source and install it in ~/.local/bin (or $PREFIX/bin).
set -euo pipefail

cd "$(dirname "$0")"
PREFIX="${PREFIX:-$HOME/.local}"

if ! command -v go >/dev/null 2>&1; then
  cat >&2 <<'MSG'
Go is required to build entractl (version 1.20 or newer).
Install it, for example:
  sudo apt update && sudo apt install -y golang-go      # Ubuntu 24.04+ / Debian 13+
or download the official tarball from https://go.dev/dl/ :
  curl -fsSLO https://go.dev/dl/go1.24.7.linux-amd64.tar.gz
  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.24.7.linux-amd64.tar.gz
  export PATH="$PATH:/usr/local/go/bin"
MSG
  exit 1
fi

ver="$(go env GOVERSION | sed 's/^go//')"
major="${ver%%.*}"; rest="${ver#*.}"; minor="${rest%%.*}"
if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -lt 20 ]; }; then
  echo "Go $ver is too old: entractl needs Go 1.20 or newer (see https://go.dev/dl/)." >&2
  exit 1
fi

version="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
echo "Building entractl $version with Go $ver..."
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$version" -o bin/entractl .

install -d "$PREFIX/bin"
install -m 0755 bin/entractl "$PREFIX/bin/entractl"
echo "Installed $PREFIX/bin/entractl"

# Bash completion (loaded automatically by bash-completion).
comp_dir="${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
mkdir -p "$comp_dir"
"$PREFIX/bin/entractl" completion bash > "$comp_dir/entractl"
echo "Installed bash completion in $comp_dir"

case ":$PATH:" in
  *":$PREFIX/bin:"*) ;;
  *) echo
     echo "Note: $PREFIX/bin is not in your PATH. Add this line to ~/.bashrc:"
     echo "  export PATH=\"\$PATH:$PREFIX/bin\"" ;;
esac

echo
echo "Done. Next step: entractl login"
