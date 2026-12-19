#!/bin/sh
# Install or update the Perimeter client: built from this checkout when the script is in one, and
# otherwise the latest release, checked against the digest that the GitHub release API publishes.
# Usage: curl -fsSL https://github.com/tinfoilsh/confidential-agent-monitor/raw/main/install.sh | sh
set -eu

REPO=tinfoilsh/confidential-agent-monitor

usage() {
    cat <<'EOF'
Usage: ./install.sh [--bin-dir DIR] [--daemon]

Install or update the Perimeter CLI and its agent skill. In a checkout it builds
the client from that checkout, which requires Go; run it again after pulling
changes. Anywhere else it downloads the latest release and checks its digest.
The default destination is ~/.local/bin/perimeter. From a terminal, it offers
to install the skill to ~/.claude/skills and ~/.agents/skills for the agents
already set up there, such as Claude Code and Codex.
The client requires OpenSSH on Linux or macOS.

--daemon also builds this checkout's Perimeter and runs it as a user service
with its state in ~/.local/share/perimeter/server. It requires a checkout, Go
and Bun. Run it from another checkout to switch the daemon to that code.
EOF
}

bin_dir=${HOME}/.local/bin
daemon=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --bin-dir)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf '%s\n' 'install: --bin-dir requires a directory' >&2
                exit 1
            fi
            bin_dir=$2
            shift 2
            ;;
        --daemon) daemon=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
done

if ! command -v ssh >/dev/null 2>&1; then
    printf '%s\n' 'install: OpenSSH is required on PATH as ssh' >&2
    exit 1
fi
case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) printf '%s\n' 'install: the client supports Linux and macOS' >&2; exit 1 ;;
esac
case $(uname -m) in
    x86_64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) printf 'install: unsupported architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac

# Piped into sh, the script has no file of its own and so no checkout.
source_dir=
if [ -f "$0" ]; then
    candidate=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd)
    if [ -f "$candidate/client/go.mod" ]; then
        source_dir=$candidate
    fi
fi
if [ -n "$daemon" ] && [ -z "$source_dir" ]; then
    printf '%s\n' 'install: --daemon builds the Perimeter from a checkout; clone the repository and run its install.sh' >&2
    exit 1
fi
tools=
if [ -n "$source_dir" ]; then tools=go; fi
if [ -n "$daemon" ]; then tools='go bun'; fi
for tool in $tools; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'install: building from a checkout requires %s on PATH\n' "$tool" >&2
        exit 1
    fi
done

mkdir -p -- "$bin_dir"
bin_dir=$(CDPATH= cd -P -- "$bin_dir" && pwd)
destination=$bin_dir/perimeter
if [ -d "$destination" ]; then
    printf 'install: destination is a directory: %s\n' "$destination" >&2
    exit 1
fi

# Stage alongside the destination so replacement is atomic, including updates
# while a client is running. A failed build or check leaves the old client intact.
temporary=$(mktemp "$bin_dir/.perimeter.XXXXXXXX")
work=$(mktemp -d)
trap 'rm -rf -- "$temporary" "$work"' EXIT
trap 'exit 1' HUP INT TERM
if [ -n "$source_dir" ]; then
    "$source_dir/dev/build-client" --host "$temporary"
    skill=$source_dir/client/skills/perimeter/SKILL.md
else
    if command -v curl >/dev/null 2>&1; then
        fetch() { curl -fsSL "$1"; }
    elif command -v wget >/dev/null 2>&1; then
        fetch() { wget -qO- "$1"; }
    else
        printf '%s\n' 'install: downloading a release requires curl or wget' >&2
        exit 1
    fi
    if ! release=$(fetch "https://api.github.com/repos/$REPO/releases/latest"); then
        printf '%s\n' 'install: could not fetch the latest release' >&2
        exit 1
    fi
    version=$(printf '%s\n' "$release" | grep '"tag_name":' | sed -E 's/.*"v?([^"]+)".*/\1/')
    if [ -z "$version" ]; then
        printf '%s\n' 'install: could not determine the latest release' >&2
        exit 1
    fi
    asset=perimeter_${version}_${os}_${arch}.tar.gz
    digest=$(printf '%s\n' "$release" | sed -n '/"assets": \[/,/^  \],/p' | grep -A 80 "\"name\": \"$asset\"" \
        | grep -m1 '"digest": "sha256:' | sed -E 's/.*sha256:([0-9a-f]{64}).*/\1/')
    if [ -z "$digest" ]; then
        printf 'install: release v%s publishes no SHA-256 digest for %s; nothing was installed\n' "$version" "$asset" >&2
        exit 1
    fi
    printf 'Downloading Perimeter CLI v%s\n' "$version"
    fetch "https://github.com/$REPO/releases/download/v$version/$asset" > "$work/$asset"
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$work/$asset")
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$work/$asset")
    else
        printf '%s\n' 'install: sha256sum or shasum is required to check the download' >&2
        exit 1
    fi
    if [ "${actual%% *}" != "$digest" ]; then
        printf '%s\n' 'install: SHA-256 digest mismatch; nothing was installed' >&2
        exit 1
    fi
    tar -xzf "$work/$asset" -C "$work" perimeter SKILL.md
    cat "$work/perimeter" > "$temporary"
    skill=$work/SKILL.md
fi
chmod 755 "$temporary"
"$temporary" --help >/dev/null
mv -f -- "$temporary" "$destination"

printf 'Installed Perimeter CLI to %s\n' "$destination"
active=$(command -v perimeter || true)
if [ "$active" != "$destination" ]; then
    printf 'Put %s first on PATH to use this installation.\n' "$bin_dir"
    if [ -n "$active" ]; then
        printf 'Your current PATH selects: %s\n' "$active"
    fi
fi
skills=
if [ -d "$HOME/.claude" ]; then skills=.claude/skills; fi
# Codex reads ~/.agents/skills but keeps its own settings in ~/.codex.
if [ -d "$HOME/.agents" ] || [ -d "$HOME/.codex" ]; then skills="$skills .agents/skills"; fi
if [ -n "$skills" ] && [ -t 0 ]; then
    printf 'Install the Perimeter skill for your coding agents? [Y/n] '
    read -r answer || answer=n
    case $answer in
        [Nn]*) ;;
        *)
            for dir in $skills; do
                mkdir -p -- "$HOME/$dir/perimeter"
                cp -- "$skill" "$HOME/$dir/perimeter/SKILL.md"
                printf 'Installed the Perimeter skill to ~/%s\n' "$dir"
            done
            ;;
    esac
fi

[ -n "$daemon" ] || exit 0
# Beside a dev/setup Perimeter, which uses 8080 and 2223.
api=127.0.0.1:8081
listen=127.0.0.1:2224
state=$HOME/.local/share/perimeter/server
label=sh.tinfoil.perimeter
mkdir -p -m 700 -- "$state" "$state/store"
[ -f "$state/owner.key" ] || (umask 077 && head -c 32 /dev/urandom | base64 > "$state/owner.key")
(cd -- "$source_dir" && go generate ./ui && CGO_ENABLED=0 GOWORK=off go -C cmd/perimeter build -o "$state/perimeter-server.new" .)
set -- "$state/perimeter-server" -api "$api" -listen "$listen" \
    -bucket "file://$state/store?no_tmp_dir=true" -owner-key-file "$state/owner.key"

case $os in
    linux) systemctl --user stop perimeter.service 2>/dev/null || true ;;
    darwin) launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true ;;
esac
# A checkout may rewrite the store; keep the previous one to roll back to.
rm -rf -- "$state/store.prev"
cp -R -- "$state/store" "$state/store.prev"
mv -f -- "$state/perimeter-server.new" "$state/perimeter-server"
case $os in
    linux)
        unit=$HOME/.config/systemd/user/perimeter.service
        mkdir -p -- "${unit%/*}"
        cat > "$unit" <<EOF
[Unit]
Description=Perimeter from $source_dir

[Service]
WorkingDirectory=$state
ExecStart=$*
Restart=on-failure

[Install]
WantedBy=default.target
EOF
        systemctl --user daemon-reload
        systemctl --user enable --now perimeter.service
        ;;
    darwin)
        plist=$HOME/Library/LaunchAgents/$label.plist
        mkdir -p -- "${plist%/*}"
        {
            printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
                '<plist version="1.0"><dict>' "<key>Label</key><string>$label</string>" \
                '<key>ProgramArguments</key><array>'
            printf '<string>%s</string>\n' "$@"
            printf '%s\n' '</array>' "<key>WorkingDirectory</key><string>$state</string>" \
                "<key>StandardErrorPath</key><string>$state/server.log</string>" \
                '<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>' '</dict></plist>'
        } > "$plist"
        launchctl bootstrap "gui/$(id -u)" "$plist"
        ;;
esac

# Waits for the Perimeter to answer, pairs this computer with it, and sets the default profile up unless one exists.
"$destination" _pair-daemon --owner-url "http://$api" --endpoint "$listen" \
    --owner-key-file "$state/owner.key" --directory "$state" < /dev/null

printf 'Perimeter from %s runs at http://%s/app/\n' "$source_dir" "$api"
printf 'Sign in with the owner key in %s/owner.key\n' "$state"
