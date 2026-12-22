"""Check all packaged targets and run the download installer against local assets."""

import hashlib
import http.client
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION.txt").read_text().strip()
OUT = ROOT / "dist" / ("v" + VERSION)
SCRIPT = (OUT / "install.sh").read_bytes()
assert SCRIPT == (ROOT / "install.sh").read_bytes()
sums = {name: digest for digest, name in (line.split() for line in (OUT / "SHA256SUMS").read_text().splitlines())}
assert len(sums) == 5 and sums["install.sh"] == hashlib.sha256(SCRIPT).hexdigest()
machine = platform.machine().lower()
native = platform.system().lower() + "_" + {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)

with tempfile.TemporaryDirectory(prefix="agx-rel-", dir="/tmp") as temp:
    home = Path(temp)
    for target in ("linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"):
        name = f"agenux-console_{VERSION}_{target}"
        package = OUT / (name + ".tar.gz")
        digest = hashlib.sha256(package.read_bytes()).hexdigest()
        assert sums[package.name] == digest and f'"{target}": "{digest}"'.encode() in SCRIPT
        with tarfile.open(package, "r:gz") as archive:
            for item in archive:
                assert item.isfile() and item.name.startswith(name + "/") and ".." not in Path(item.name).parts
            for filename in ("LICENSE", "NOTICE", "VERSION.txt", "deploy/install.py",
                             "deploy/agenux-console.service", "deploy/agenux-console-redis.service"):
                assert archive.extractfile(name + "/" + filename).read() == (ROOT / filename).read_bytes()
            assert archive.getmember(name + "/install.sh").mode == 0o755
            offline = archive.extractfile(name + "/install.sh").read()
            help_text = subprocess.check_output(["bash", "-s", "--", "--help"], input=offline)
            assert b"--upgrade" in help_text and b"use the bundled release" in help_text
            assert archive.getmember(name + "/agenux-console").mode == 0o755
            executable = home / target
            executable.write_bytes(archive.extractfile(name + "/agenux-console").read())
            executable.chmod(0o700)
            info = subprocess.check_output(["go", "version", "-m", executable], text=True)
            system, arch = target.split("_")
            assert f"GOOS={system}" in info and f"GOARCH={arch}" in info and "CGO_ENABLED=0" in info
            print(target, subprocess.check_output(["file", "-b", executable], text=True).strip())
            if target == native:
                assert subprocess.check_output([executable, "--version"], text=True).strip() == "agenux-console " + VERSION
                if system == "darwin":
                    subprocess.run(["codesign", "--verify", executable], check=True)
    # No network calls. Check the exact URL and simulate a corrupted download first.
    curl = home / "curl"
    curl.write_text('''#!/bin/sh
set -eu
while [ "$1" != "-o" ]; do shift; done
test "$3" = "$EXPECTED"
cp "$ASSET" "$2"
''')
    curl.chmod(0o755)
    name = f"agenux-console_{VERSION}_{native}.tar.gz"
    env = dict(os.environ, HOME=temp, PATH=temp + os.pathsep + os.environ["PATH"],
               ASSET=str(OUT / "SHA256SUMS"),
               EXPECTED=f"https://github.com/leo1394/agenux-console/releases/download/v{VERSION}/{name}")
    command = ["bash", "-s", "--", "--foreground"]
    failed = subprocess.run(command, input=SCRIPT, cwd=temp, env=env, capture_output=True, timeout=15)
    assert failed.returncode and b"SHA-256 mismatch" in failed.stderr and not (home / ".config").exists()
    env["ASSET"] = str(OUT / name)
    log = home / "output"
    with log.open("wb") as output:
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, cwd=temp, env=env,
                                stdout=output, stderr=output)
        try:
            proc.stdin.write(SCRIPT)
            proc.stdin.close()
            for _ in range(200):
                if b"Console is listening" in log.read_bytes():
                    break
                if proc.poll() is not None:
                    raise RuntimeError("Installer exited before readiness")
                time.sleep(0.1)
            else:
                raise RuntimeError("Installer timed out")
            conn = http.client.HTTPConnection("127.0.0.1", 19463, timeout=3)
            conn.request("GET", "/api/status")
            assert conn.getresponse().status == 200
            conn.close()
            assert (home / ".local/bin/agenux-console").read_bytes() == (home / native).read_bytes()
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
    assert not (home / ".config/agenux-console/redis/redis.sock").exists()
    print("PASS: four archives, version, corrupt download rejection, standalone install and startup")
