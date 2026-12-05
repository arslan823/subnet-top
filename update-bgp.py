#!/usr/bin/env python3
import gzip
import ipaddress
import os
import pathlib
import tempfile
import urllib.request

base = pathlib.Path("/var/lib/subnet-top")
base.mkdir(parents=True, exist_ok=True)
names = {}
with urllib.request.urlopen("https://ftp.ripe.net/ripe/asnames/asn.txt", timeout=120) as response:
    for raw in response:
        parts = raw.decode("utf-8", "replace").strip().split(None, 1)
        if len(parts) == 2 and parts[0].removeprefix("AS").isdigit():
            names[int(parts[0].removeprefix("AS"))] = "".join(c if c.isprintable() else " " for c in parts[1])
if len(names) < 1000:
    raise RuntimeError("ASN database unexpectedly small")
tmp = None
count = 0
try:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=base, delete=False) as out:
        tmp = out.name
        with urllib.request.urlopen("https://www.ris.ripe.net/dumps/riswhoisdump.IPv4.gz", timeout=120) as response:
            with gzip.GzipFile(fileobj=response) as stream:
                for raw in stream:
                    parts = raw.decode("ascii", "replace").split()
                    if len(parts) < 3:
                        continue
                    try:
                        asn = int(parts[0])
                        net = ipaddress.IPv4Network(parts[1], strict=False)
                        peers = int(parts[2])
                    except ValueError:
                        continue
                    if asn <= 0 or peers < 1:
                        continue
                    out.write(f"{net}\t{asn}\t{peers}\t{names.get(asn, 'Unknown AS holder')}\n")
                    count += 1
        if count < 100000:
            raise RuntimeError(f"Incomplete or invalid RIS database: {count} routes")
        out.flush()
        os.fsync(out.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, base / "bgp.tsv")
    print(f"Installed {count} BGP records. Restart subnet-top.")
finally:
    if tmp and os.path.exists(tmp):
        os.unlink(tmp)
