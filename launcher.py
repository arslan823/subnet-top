#!/usr/bin/env python3
"""Check official GitHub releases before starting the monitor."""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import socket
import urllib.request

REPO = "arslan823/subnet-top"
API = f"https://api.github.com/repos/{REPO}/releases/latest"
STATE = pathlib.Path("/var/lib/subnet-top")
BIN = "/usr/lib/subnet-top/subnet-top-bin"
UA = {"User-Agent": "Subnet-Top-Updater", "Accept": "application/vnd.github+json"}

def request(url, limit, timeout=4):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        result = response.read(limit + 1)
        if len(result) > limit:
            raise RuntimeError("Download exceeds permitted size")
        return result

def version(v):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v):
        raise ValueError("Invalid version")
    return tuple(map(int, v.split(".")))

def update():
    installed = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Version}", "subnet-top"], text=True
    ).strip()
    release = json.loads(request(API, 1024 * 1024))
    tag = release["tag_name"]
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        return
    new = tag[1:]
    if version(new) <= version(installed):
        return
    arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
    name = f"subnet-top_{new}_{arch}.deb"
    assets = {x["name"]: x for x in release["assets"]}
    if name not in assets or "SHA256SUMS" not in assets:
        return
    prefix = f"https://github.com/{REPO}/releases/download/{tag}/"
    sums = request(prefix + "SHA256SUMS", 65536).decode()
    expected = None
    for line in sums.splitlines():
        p = line.split()
        if len(p) == 2 and p[1].lstrip("*") == name and re.fullmatch("[0-9a-fA-F]{64}", p[0]):
            expected = p[0].lower()
    if not expected:
        raise RuntimeError("Missing package checksum")
    data = request(prefix + name, 32 * 1024 * 1024, 8)
    if hashlib.sha256(data).hexdigest() != expected:
        raise RuntimeError("Checksum mismatch")
    with tempfile.TemporaryDirectory(prefix="subnet-top-update-") as tmp:
        path = pathlib.Path(tmp) / name
        path.write_bytes(data)
        for key, value in [("Package", "subnet-top"), ("Version", new), ("Architecture", arch)]:
            actual = subprocess.check_output(["dpkg-deb", "-f", str(path), key], text=True).strip()
            if actual != value:
                raise RuntimeError(f"Unexpected package {key}")
        print(f"Subnet-Top: updating {installed} -> {new}", file=sys.stderr)
        subprocess.run(["apt-get", "-y", "--no-install-recommends", "-o",
                        "Dpkg::Options::=--force-confold", "install", str(path)], check=True,
                       stdin=subprocess.DEVNULL)
        print("Subnet-Top: update installed.", file=sys.stderr)

def interface_args(args):
    if any(x in args for x in ("-h", "--help", "-l", "-v", "--version")):
        return args
    config = pathlib.Path(os.environ.get("XDG_CONFIG_HOME", pathlib.Path.home() / ".config")) / "subnet-top" / "interface.json"
    available = {name for _, name in socket.if_nameindex()}
    selected = None
    for i, arg in enumerate(args):
        if arg == "-i" and i + 1 < len(args):
            selected = args[i + 1]
        elif arg.startswith("-i") and len(arg) > 2:
            selected = arg[2:]
    if selected is None:
        try:
            saved = json.loads(config.read_text())["interface"]
            if saved in available:
                selected = saved
        except (OSError, ValueError, KeyError, TypeError):
            pass
        if selected is None and sys.stdin.isatty():
            choices = sorted(available)
            for i, name in enumerate(choices, 1):
                print(f"{i}) {name}")
            try:
                index = int(input(f"Select interface [1-{len(choices)}]: "))
                if not 1 <= index <= len(choices):
                    raise ValueError("Invalid selection")
                selected = choices[index - 1]
            except (ValueError, EOFError):
                raise SystemExit("Invalid interface selection")
        if selected:
            args = ["-i", selected] + args
    if selected in available:
        try:
            config.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", dir=config.parent, delete=False) as f:
                json.dump({"interface": selected}, f)
                temp = pathlib.Path(f.name)
            temp.replace(config)
        except OSError:
            pass
    return args

def main():
    args = sys.argv[1:]
    no_update = "--no-update" in args
    args = [x for x in args if x != "--no-update"]
    if not no_update and os.geteuid() == 0 and not any(x in args for x in ("-h", "-l", "--help", "-v", "--version")):
        try:
            update()
        except Exception as exc:
            print(f"Subnet-Top: update unavailable ({exc}); starting installed version.", file=sys.stderr)
    os.execv(BIN, [BIN] + interface_args(args))

if __name__ == "__main__":
    main()
