#!/usr/bin/env bash
set -euo pipefail
umask 077

# The published copy is standalone. Only explicit local modes use a checkout.
exec python3 -I - "${BASH_SOURCE[0]:-}" "$@" <<'PY'
import hashlib
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile

VERSION = "0.0.1"
SHA256 = {
    "linux_amd64": "08b38c96f5e5cdc289f26e5dfbeff4d20968c1bcf9b9b4e3bf3e3e0d8fd888ce",
    "linux_arm64": "be61e0325aaf83eda939ba5e19e86a548c4b1786fcf73192a2e91376c624da71",
    "darwin_amd64": "7ef3ef5ec1db2d8c8eb18e8794540129591e94f896c2b951286a0cb690c05fff",
    "darwin_arm64": "ad33fbf972e1249c8cd0c1337cc2b99d7129d23d142f3e8000e432670bdb147f",
}


def main():
    script, *args = sys.argv[1:]
    if "--help" in args or "-h" in args:
        print(f"""Agenux Console v{VERSION}
Usage: bash install.sh [--systemd | --foreground] [--origin URL] [--console-url URL]
Default: download and verify the native GitHub release, then run in the foreground.
Linux: --systemd installs user services. Supply both HTTPS origins on first install.
From a checkout: --source builds with Go, or --binary FILE uses a trusted absolute path.""")
        return
    if os.getuid() == 0:
        sys.exit("Installation failed: run as the unprivileged Console account, without sudo")
    local = "--source" in args or any(a == "--binary" or a.startswith("--binary=") for a in args)
    if local:
        if not script or not (Path(script).resolve().parent / "deploy/install.py").is_file():
            sys.exit("Installation failed: --source and --binary require a local checkout")
        if "--source" in args:
            if any(a == "--binary" or a.startswith("--binary=") for a in args):
                sys.exit("Installation failed: choose --source or --binary")
            args.remove("--source")
        installer = Path(script).resolve().parent / "deploy/install.py"
        os.execv(sys.executable, [sys.executable, "-I", str(installer), *args])

    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
    target = system + "_" + arch
    if target not in SHA256:
        sys.exit(f"Unsupported platform: {target}")
    if "--systemd" in args and system != "linux":
        sys.exit("--systemd requires Linux")
    if not shutil.which("redis-server"):
        sys.exit("Install redis-server 6.2+ on PATH before starting Console")
    name = f"agenux-console_{VERSION}_{target}"
    url = f"https://github.com/leo1394/agenux-console/releases/download/v{VERSION}/{name}.tar.gz"
    with tempfile.TemporaryDirectory(prefix="agenux-install-") as tmp:
        package = Path(tmp) / "release.tar.gz"
        print(f"Downloading {name}.tar.gz", flush=True)
        subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                        "--retry", "2", "--connect-timeout", "15", "--max-time", "180",
                        "-o", str(package), url], check=True)
        if hashlib.sha256(package.read_bytes()).hexdigest() != SHA256[target]:
            sys.exit("SHA-256 mismatch. Installation stopped.")
        print(f"Verified SHA-256 for Agenux Console v{VERSION}", flush=True)
        root = Path(tmp) / name
        required = ["agenux-console", "deploy/install.py", "deploy/agenux-console.service",
                    "deploy/agenux-console-redis.service"]
        with tarfile.open(package, "r:gz") as archive:
            for entry in required:
                member = archive.getmember(name + "/" + entry)
                if not member.isfile():
                    sys.exit(f"Invalid package member: {entry}")
                path = root / entry
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as src, path.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
        sys.argv = ["install.sh", "--binary", str(root / "agenux-console"), *args]
        runpy.run_path(str(root / "deploy/install.py"), run_name="__main__")


try:
    main()
except (OSError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as err:
    sys.exit(f"Installation failed: {err}")
PY
