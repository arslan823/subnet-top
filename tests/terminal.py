"""Exercise the installed monitor with synthetic veth traffic and a real PTY."""
import fcntl
import os
import pty
import re
import select
import signal
import struct
import subprocess
import time

subprocess.run(["sudo", "ip", "link", "add", "st-test", "type", "veth", "peer", "name", "st-peer"], check=True)
try:
    for name in ("st-test", "st-peer"):
        subprocess.run(["sudo", "ip", "link", "set", name, "up"], check=True)
    monitor = subprocess.Popen(["sudo", "/usr/lib/subnet-top/subnet-top-bin", "-i", "st-test"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(.5)
    inject = """import socket,time
for iface,out in [('st-peer',False),('st-test',True)]:
 s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); s.bind((iface,0))
 mac=bytes.fromhex(open('/sys/class/net/'+iface+'/address').read().strip().replace(':',''))
 src=socket.inet_aton('10.0.0.1' if out else '93.171.220.1')
 dst=socket.inet_aton('185.69.185.1' if out else '10.0.0.1')
 p=bytes.fromhex('ffffffffffff')+mac+bytes.fromhex('0800450000320000000040110000')+src+dst+bytes(30)
 for _ in range(100): s.send(p); time.sleep(.001)
 s.close()
"""
    subprocess.run(["sudo", "python3", "-c", inject], check=True)
    time.sleep(2)
    monitor.send_signal(signal.SIGTERM)
    captured, errors = monitor.communicate(timeout=5)
    counts = re.findall(r'TX-bytes (\d+) RX-bytes (\d+)', captured)
    assert monitor.returncode == 0 and counts, (captured, errors)
    assert int(counts[-1][0]) == 6400 and int(counts[-1][1]) == 6400, captured
    assert any(float(v) > 0 for v in re.findall(r'2s ([0-9.]+)', captured)), captured
    master, slave = pty.openpty()
    fcntl.ioctl(slave, 0x5414, struct.pack("HHHH", 30, 120, 0, 0))
    process = subprocess.Popen(["sudo", "env", "TERM=xterm-256color", "LC_ALL=C.UTF-8", "/usr/lib/subnet-top/subnet-top-bin", "-i", "st-test"], stdin=slave, stdout=slave, stderr=slave)
    os.close(slave)
    time.sleep(.5)
    subprocess.run(["sudo", "python3", "-c", inject], check=True)
    output = bytearray()
    def drain(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if select.select([master], [], [], .1)[0]:
                try:
                    output.extend(os.read(master, 65536))
                except OSError:
                    break
    drain(3)
    for key in (b"g", b"t", b"s", b"h", b"h", b"a", b"b", b"2", b"u"):
        os.write(master, key); drain(.2)
    fcntl.ioctl(master, 0x5414, struct.pack("HHHH", 8, 60, 0, 0)); process.send_signal(signal.SIGWINCH); drain(.3)
    os.write(master, b"q"); drain(.3)
    assert process.wait(timeout=5) == 0, output[-2000:]
    assert b"SUBNET-TOP 2.0.6" in output and b"AGTS" in output, output[-2000:]
    assert b"Cumulative" not in output and b"BANDWIDTH Mbps" in output, output[-2000:]
    print("veth traffic, ncurses PTY, keys, resize, clean shutdown: PASS")
finally:
    if "monitor" in globals() and monitor.poll() is None:
        monitor.send_signal(signal.SIGTERM)
        monitor.wait(timeout=5)
    if "process" in globals() and process.poll() is None:
        subprocess.run(["sudo", "kill", "-TERM", str(process.pid)], check=False)
        process.wait(timeout=5)
    subprocess.run(["sudo", "ip", "link", "del", "st-test"], check=False)
