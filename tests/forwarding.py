"""Real one-arm forwarding: two networks, a bridge, and one router NIC.

All routing/sysctl changes are scoped to temporary namespaces, never the host.
Compare simultaneous INTERFACE and FORWARD-ONCE captures of identical packets.
"""
import re
import signal
import subprocess
import time

names = ["stf-router", "stf-client", "stf-server"]
monitors = []
created = []
bridge = False

def run(*args):
    return subprocess.run(["sudo", *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def ns(name, *args):
    return run("ip", "netns", "exec", name, *args)

try:
    run("ip", "link", "add", "stf-br", "type", "bridge"); bridge = True
    run("ip", "link", "set", "stf-br", "up")
    for i, name in enumerate(names):
        run("ip", "netns", "add", name); created.append(name)
        run("ip", "link", "add", f"stf{i}", "type", "veth", "peer", "name", f"stfp{i}")
        run("ip", "link", "set", f"stf{i}", "master", "stf-br")
        run("ip", "link", "set", f"stf{i}", "up")
        run("ip", "link", "set", f"stfp{i}", "netns", name)
        ns(name, "ip", "link", "set", f"stfp{i}", "name", "eth0")
        ns(name, "ip", "link", "set", "eth0", "up")
        ns(name, "ip", "link", "set", "lo", "up")
    ns(names[0], "ip", "addr", "add", "95.85.100.1/24", "dev", "eth0")
    ns(names[0], "ip", "addr", "add", "10.1.0.1/24", "dev", "eth0")
    ns(names[1], "ip", "addr", "add", "95.85.100.2/24", "dev", "eth0")
    ns(names[2], "ip", "addr", "add", "10.1.0.2/24", "dev", "eth0")
    ns(names[1], "ip", "route", "add", "10.1.0.0/24", "via", "95.85.100.1")
    ns(names[2], "ip", "route", "add", "95.85.100.0/24", "via", "10.1.0.1")
    ns(names[0], "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf.eth0.send_redirects=0")
    # Warm ARP before capture; then send exactly one ICMP echo in each direction.
    ns(names[1], "ping", "-c", "1", "-W", "2", "10.1.0.2")
    for extra in (["--interface-mode"], ["--forwarding"]):
        monitors.append(subprocess.Popen(["sudo", "ip", "netns", "exec", names[0], "/usr/lib/subnet-top/subnet-top-bin", "-i", "eth0", *extra], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
    time.sleep(.5)
    ns(names[1], "ping", "-c", "1", "-W", "2", "10.1.0.2")
    ns(names[2], "ping", "-c", "1", "-W", "2", "95.85.100.2")
    time.sleep(2)
    results = []
    for process in monitors:
        process.send_signal(signal.SIGTERM)
        out, err = process.communicate(timeout=5)
        assert process.returncode == 0, (out, err)
        counts = re.findall(r'TX-bytes (\d+) RX-bytes (\d+) unresolved-bytes (\d+)', out)
        assert counts, (out, err)
        results.append(tuple(map(int, counts[-1])))
    # ICMP packets: Ethernet(14) + IPv4(20) + ICMP(64) = 98 bytes.
    # Two requests + two replies; wire sees 4 ingress + 4 egress copies.
    wire, once = results
    assert once[:2] == (196, 196) and wire[0] == 392 and wire[2] == 0, results
    # The bridge can also deliver ingress-only control traffic during startup.
    # Keep it once in unresolved; dividing the whole wire total by 2 is wrong.
    assert wire[1] == 392 + once[2], results
    assert sum(wire) == 2 * (once[0] + once[1]) + once[2], results
    print(f"actual same-eth0 routing: transit wire=784 / once=392 bytes; ingress-only unresolved={once[2]}: PASS")
finally:
    for process in monitors:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM); process.communicate(timeout=5)
    for name in reversed(created):
        subprocess.run(["sudo", "ip", "netns", "del", name], check=False)
    if bridge:
        subprocess.run(["sudo", "ip", "link", "del", "stf-br"], check=False)
