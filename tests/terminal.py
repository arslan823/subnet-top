"""Exercise the installed monitor with synthetic veth traffic and a real PTY."""
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import time

subprocess.run(["sudo", "ip", "link", "add", "st-test", "type", "veth", "peer", "name", "st-peer"], check=True)
try:
    for name in ("st-test", "st-peer"):
        subprocess.run(["sudo", "ip", "link", "set", name, "up"], check=True)
    master, slave = pty.openpty()
    fcntl.ioctl(slave, 0x5414, struct.pack("HHHH", 30, 120, 0, 0))
    process = subprocess.Popen(["sudo", "env", "TERM=xterm-256color", "LC_ALL=C.UTF-8", "/usr/lib/subnet-top/subnet-top-bin", "-i", "st-test"], stdin=slave, stdout=slave, stderr=slave)
    os.close(slave)
    sender = "import socket,time; s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); s.bind(('st-peer',0)); p=bytes.fromhex('ffffffffffff02000000000108004500003200000000401100005dabe4010a000001')+bytes(30); [(s.send(p),time.sleep(.001)) for _ in range(500)]"
    subprocess.run(["sudo", "python3", "-c", sender], check=True)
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
    assert b"SUBNET-TOP 2.0.0" in output and b"AGTS" in output, output[-2000:]
    print("veth traffic, ncurses PTY, keys, resize, clean shutdown: PASS")
finally:
    if "process" in globals() and process.poll() is None:
        subprocess.run(["sudo", "kill", "-TERM", str(process.pid)], check=False)
        process.wait(timeout=5)
    subprocess.run(["sudo", "ip", "link", "del", "st-test"], check=False)
