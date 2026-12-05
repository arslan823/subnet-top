#!/bin/sh
set -eu
cd "$(dirname "$0")"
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
cat > "$root/DEBIAN/control" <<CONTROL
Package: subnet-top
Version: 2.0.3
Architecture: $arch
Maintainer: Subnet Top contributors <maintainer@example.invalid>
Section: net
Priority: optional
Depends: python3, ca-certificates, apt, libpcap0.8t64 | libpcap0.8, libncursesw6, libnetfilter-conntrack3, libc6 (>= 2.39)
Description: Real-time IPv4 bandwidth monitor grouped by CIDR
 Linux libpcap monitor with ncursesw and independent capture thread.
CONTROL
printf '/etc/subnet-top/networks.conf\n' > "$root/DEBIAN/conffiles"
dpkg-deb --root-owner-group --build "$root" "subnet-top_2.0.3_${arch}.deb"
