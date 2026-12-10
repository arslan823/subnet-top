#!/bin/sh
set -eu
cd "$(dirname "$0")"
mode=${1:-}
case "$mode" in ""|--install|--run) ;; *) echo "Usage: sh build.sh [--install|--run]" >&2; exit 2;; esac
deps="build-essential pkg-config libpcap-dev libncurses-dev libnetfilter-conntrack-dev dpkg-dev python3 ca-certificates"
missing=""
for dep in $deps; do
    if ! dpkg-query -W -f='${Status}\n' "$dep" 2>/dev/null | grep -qx 'install ok installed'; then
        missing="$missing $dep"
    fi
done
if [ -n "$missing" ]; then
    if [ "$(id -u)" -eq 0 ]; then
        apt-get update
        apt-get install -y --no-install-recommends $missing
    else
        sudo apt-get update
        sudo apt-get install -y --no-install-recommends $missing
    fi
fi
arch=$(dpkg --print-architecture)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/usr/lib/subnet-top"
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/etc/subnet-top" "$root/usr/share/doc/subnet-top"
${CC:-cc} -std=c11 -O2 -Wall -Wextra -Werror -pthread -o "$root/usr/lib/subnet-top/subnet-top-bin" subnet-top.c $(pkg-config --cflags --libs libpcap ncursesw libnetfilter_conntrack)
install -m 755 launcher.py "$root/usr/bin/subnet-top"
install -d "$root/usr/share/subnet-top"
install -m 644 turkmenistan.tsv "$root/usr/share/subnet-top/turkmenistan.tsv"
install -m 755 update-bgp.py "$root/usr/bin/subnet-top-update-bgp"
install -m 644 networks.conf "$root/etc/subnet-top/networks.conf"
install -m 644 README.md "$root/usr/share/doc/subnet-top/README.md"
# Resolve dependencies against the libraries on the actual build host.
meta=$(mktemp -d)
trap 'rm -rf "$root" "$meta"' EXIT
mkdir -p "$meta/debian"
cat > "$meta/debian/control" <<DEB
Source: subnet-top
Section: net
Priority: optional
Maintainer: Subnet Top contributors <maintainer@example.invalid>

Package: subnet-top
Architecture: any
Description: Subnet traffic monitor
DEB
shlibs=$(cd "$meta" && dpkg-shlibdeps -O -e"$root/usr/lib/subnet-top/subnet-top-bin")
case "$shlibs" in
    shlibs:Depends=*) runtime=${shlibs#shlibs:Depends=} ;;
    *) echo "Failed to determine runtime dependencies" >&2; exit 1 ;;
esac
[ -n "$runtime" ] || exit 1
cat > "$root/DEBIAN/control" <<CONTROL
Package: subnet-top
Version: 2.0.6
Architecture: $arch
Maintainer: Subnet Top contributors <maintainer@example.invalid>
Section: net
Priority: optional
Depends: python3, ca-certificates, apt, $runtime
Description: Real-time IPv4 bandwidth monitor grouped by CIDR
 Linux libpcap monitor with ncursesw and independent capture thread.
CONTROL
printf '/etc/subnet-top/networks.conf\n' > "$root/DEBIAN/conffiles"
dpkg-deb --root-owner-group --build "$root" "subnet-top_2.0.6_${arch}.deb"
if [ "$mode" = --install ] || [ "$mode" = --run ]; then
    if [ "$(id -u)" -eq 0 ]; then
        apt-get install -y -o Dpkg::Options::=--force-confold "./subnet-top_2.0.6_${arch}.deb"
    else
        sudo apt-get install -y -o Dpkg::Options::=--force-confold "./subnet-top_2.0.6_${arch}.deb"
    fi
fi
if [ "$mode" = --run ]; then
    if [ "$(id -u)" -eq 0 ]; then subnet-top --no-update; else sudo subnet-top --no-update; fi
fi
