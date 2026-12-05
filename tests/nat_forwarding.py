"""One-arm UDP/443 DNAT+MASQUERADE, with asymmetric reply payloads.
Uses only temporary namespaces; production firewall is never changed.
"""
import re
import signal
import subprocess
import time

names = ["stn-router", "stn-client", "stn-backend"]
created, monitors, servers, clients = [], [], [], []
bridge = False
binary = "/usr/lib/subnet-top/subnet-top-bin"

def run(*args):
    return subprocess.run(["sudo", *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def ns(name, *args):
    return run("ip", "netns", "exec", name, *args)

def start(name, *args):
    return subprocess.Popen(["sudo", "ip", "netns", "exec", name, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

try:
    run("ip", "link", "add", "stn-br", "type", "bridge"); bridge = True
    run("ip", "link", "set", "stn-br", "up")
    for i, name in enumerate(names):
        run("ip", "netns", "add", name); created.append(name)
        run("ip", "link", "add", f"stn{i}", "type", "veth", "peer", "name", f"stnp{i}")
        run("ip", "link", "set", f"stn{i}", "master", "stn-br")
        run("ip", "link", "set", f"stn{i}", "up")
        run("ip", "link", "set", f"stnp{i}", "netns", name)
        ns(name, "ip", "link", "set", f"stnp{i}", "name", "eth0")
        ns(name, "ip", "link", "set", "eth0", "up")
        ns(name, "ip", "link", "set", "lo", "up")
    ns(names[0], "ip", "addr", "add", "95.85.100.1/24", "dev", "eth0")
    ns(names[0], "ip", "addr", "add", "93.171.220.1/24", "dev", "eth0")
    ns(names[0], "ip", "addr", "add", "10.1.0.1/24", "dev", "eth0")
    ns(names[1], "ip", "addr", "add", "95.85.100.2/24", "dev", "eth0")
    ns(names[1], "ip", "addr", "add", "93.171.220.2/24", "dev", "eth0")
    ns(names[2], "ip", "addr", "add", "10.1.0.2/24", "dev", "eth0")
    ns(names[1], "ip", "route", "add", "10.1.0.0/24", "via", "95.85.100.1")
    ns(names[0], "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf.eth0.send_redirects=0")
    ns(names[0], "iptables", "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport", "443", "-j", "DNAT", "--to-destination", "10.1.0.2:443")
    ns(names[0], "iptables", "-t", "nat", "-A", "POSTROUTING", "-j", "MASQUERADE")
    server_code = """import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('10.1.0.2',443))
while True:
 data,addr=s.recvfrom(65535); s.sendto(b'x'*1000,addr)
"""
    servers.append(start(names[2], "python3", "-u", "-c", server_code)); time.sleep(.2)
    # Keep one flow alive before monitor startup, then create a second afterwards.
    client_code = """import socket,time,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((sys.argv[1],50000)); s.settimeout(2)
print('READY',flush=True)
for line in sys.stdin:
 for _ in range(int(line)):
  s.sendto(b'q'*100,('95.85.100.1',443)); data=s.recv(65535); assert len(data)==1000
 print('DONE',flush=True)
"""
    def client(ip):
        p = subprocess.Popen(["sudo", "ip", "netns", "exec", names[1], "python3", "-u", "-c", client_code, ip], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        clients.append(p); assert p.stdout.readline().strip() == "READY"
        return p
    first = client("95.85.100.2")
    first.stdin.write("1\n"); first.stdin.flush(); assert first.stdout.readline().strip() == "DONE"
    monitor = start(names[0], binary, "-i", "eth0", "--forwarding"); monitors.append(monitor)
    time.sleep(.6)
    first.stdin.write("10\n"); first.stdin.flush(); assert first.stdout.readline().strip() == "DONE"
    second = client("93.171.220.2")
    second.stdin.write("10\n"); second.stdin.flush(); assert second.stdout.readline().strip() == "DONE"
    time.sleep(2)
    monitor.send_signal(signal.SIGTERM); output, errors = monitor.communicate(timeout=6)
    assert monitor.returncode == 0 and "NAT conntrack: active" in errors, (output, errors)
    counts = re.findall(r'TX-bytes (\d+) RX-bytes (\d+) unresolved-bytes (\d+)', output)
    assert counts, (output, errors)
    tx, rx, unknown = map(int, counts[-1])
    # 20 requests (100+42 Ethernet/IP/UDP), 20 responses (1000+42).
    assert tx == 20840 and rx == 2840, (tx, rx, unknown, output, errors)
    hits = re.findall(r'nat-hits (\d+)', output); assert hits and int(hits[-1]) >= 20, output
    groups = re.findall(r'TT-TX (\d+) TT-RX (\d+) AGTS-TX (\d+) AGTS-RX (\d+)', output)
    assert groups and tuple(map(int, groups[-1])) == (10420, 1420, 10420, 1420), output
    print(f"one-arm DNAT+MASQUERADE existing+new UDP flows: RX={rx}, TX={tx}, no double count: PASS")
finally:
    for p in monitors + clients + servers:
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try: p.communicate(timeout=6)
            except subprocess.TimeoutExpired: p.kill(); p.communicate()
    for name in reversed(created): subprocess.run(["sudo", "ip", "netns", "del", name], check=False)
    if bridge: subprocess.run(["sudo", "ip", "link", "del", "stn-br"], check=False)
