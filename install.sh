#!/bin/sh
set -eu
if [ "$(id -u)" -ne 0 ]; then
    echo "Run this installer as root." >&2
    exit 1
fi
if ! command -v git >/dev/null 2>&1 || ! dpkg-query -W -f='${Status}\n' ca-certificates 2>/dev/null | grep -qx 'install ok installed'; then
    apt-get update
    apt-get install -y --no-install-recommends git ca-certificates
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone --depth 1 https://github.com/arslan823/subnet-top.git "$work/subnet-top"
cd "$work/subnet-top"
sh build.sh --install
cd /
rm -rf "$work"
trap - EXIT
if [ -t 0 ] && [ -t 1 ]; then
    exec subnet-top --no-update
elif [ -r /dev/tty ] && [ -w /dev/tty ] && ( : </dev/tty ) 2>/dev/null; then
    exec subnet-top --no-update </dev/tty >/dev/tty
fi
echo "Installed. Run: sudo subnet-top"
