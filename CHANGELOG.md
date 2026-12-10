Subnet-Top 2.0.6

- One-command source installer and automatic build dependency installation.
- Generate DEB library dependencies from the actual build host with dpkg-shlibdeps.
- Preserve existing configuration on upgrade.

Subnet-Top 2.0.5

- Add CONNS beside each provider/network and in provider history titles.
- Count active IPv4 TCP/UDP conntrack entries once by original tuple, including NAT and non-NAT flows.
- Merge AGTS/CDMA connection counts, process updates/deletions/expiry and resynchronize snapshots.
- Show '-' when unavailable and '~' when bounded cache capacity makes counts approximate.
- Group copied connection metadata outside the capture lock; verify real NAT connection lifecycle and curses cells.

Subnet-Top 2.0.4

- Bare subnet-top selects the Ethernet interface of the lowest-metric default IPv4 route; a sole IPv4 Ethernet interface is a fallback.
- Detect existing one-arm forwarded/NAT connections at startup and switch when forwarded traffic appears later.
- Keep local traffic in interface mode; do not assume one-arm routing on hosts with multiple active IPv4 interfaces.
- -i overrides interface selection; --forwarding and --interface-mode explicitly override automatic accounting.
- Retire saved-interface precedence and interactive startup prompts; verify bare launches in real NAT namespaces.

Subnet-Top 2.0.3

- Restore original client ASN on DNAT+MASQUERADE replies using read-only kernel conntrack.
- Initial connection dump, NEW/UPDATE/DESTROY events, bounded tuple cache and periodic resynchronization in a separate worker.
- Briefly defer ambiguous TCP/UDP metadata to handle replies racing conntrack NEW events.
- Expose CT availability, restored-packet hits and cache evictions without printing connection addresses.
- Add one-arm UDP/443 DNAT+MASQUERADE tests with existing and new connections, port translation and asymmetric payloads.

Subnet-Top 2.0.2

- Remove the Cumulative line from the interactive display.
- Pin separate RX, TX and TOTAL rows at the bottom, each with 2/10/40 second Mbps rates.
- Reserve footer space in both table and history views; verify curses cells at multiple terminal heights.

Subnet-Top 2.0.1

- Add --forwarding for one-arm routers: capture ingress only, count each forwarded packet once.
- Classify either IP endpoint, preferring the bundled Turkmenistan ASNs when a full BGP table is installed.
- Keep ambiguous traffic in totals with explicitly unresolved direction; never divide counters by two.
- Hide Other / unknown by default; U reveals it without changing totals.
- Show accounting mode and separate TX/RX/unresolved rates; add a real same-interface forwarding regression test.

Subnet-Top 2.0.0

- Buffered libpcap capture in a dedicated pthread; ncursesw rendering outside the statistics lock.
- Completed-second sliding 2/10/40 second means, traffic bars, 60/300/900 second provider history.
- Keep Turkmenistan ASN data, AGTS/CDMA aggregation, CIDR/BGP modes and updater.
- Remember interface selection; support --version and --help.
- Debian dependencies, sanitizer tests, synthetic veth/PTY checks and release checksums.
