#!/usr/bin/env bash
set -euo pipefail
umask 077

# The published copy is standalone. Only explicit local modes use a checkout.
exec python3 -I - "${BASH_SOURCE[0]:-}" "$@" <<'PY'
import argparse
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

PROC = Path("/proc")
VERSION = "0.0.2"
SHA256 = {
    "linux_amd64": "246932b46beb0d88b31008f35be0707d39b50cefe48c1a613bba0b8147919dd8",
    "linux_arm64": "08bc7274bd7f4023075b342196626f4e96f014aea6a9a69d338f123552fc4a8f",
    "darwin_amd64": "30c670920b1fb051cae4c27434af05b0f861583e689a1bc8d12c62bdcb9a83d6",
    "darwin_arm64": "8105c939b8c937a41ae3f9886f7b54cbf6ed788f9a1886ce7433c9c5e2286bc4",
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def download(folder):
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
    target = system + "_" + arch
    require(target in SHA256, f"Unsupported platform: {target}")
    name = f"agenux-console_{VERSION}_{target}"
    url = f"https://github.com/leo1394/agenux-console/releases/download/v{VERSION}/{name}.tar.gz"
    package = folder / "release.tar.gz"
    print(f"Downloading {name}.tar.gz", flush=True)
    subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                    "--retry", "2", "--connect-timeout", "15", "--max-time", "180",
                    "-o", str(package), url], check=True)
    require(hashlib.sha256(package.read_bytes()).hexdigest() == SHA256[target],
            "SHA-256 mismatch. Installation stopped.")
    print(f"Verified SHA-256 for Agenux Console v{VERSION}", flush=True)
    root = folder / name
    required = ["agenux-console", "deploy/install.py", "deploy/agenux-console.service",
                "deploy/agenux-console-redis.service"]
    with tarfile.open(package, "r:gz") as archive:
        for entry in required:
            member = archive.getmember(name + "/" + entry)
            require(member.isfile(), f"Invalid package member: {entry}")
            path = root / entry
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst)
    return root


def manager(*args):
    # Never print the service's environment or unfiltered command line.
    result = subprocess.run(["systemctl", "--user", "--no-pager", *args], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=45)
    require(result.returncode == 0, f"systemctl --user {args[0]} failed")
    return result.stdout.strip()


def properties(block):
    return dict(line.split("=", 1) for line in block.splitlines() if "=" in line)


def running():
    rows = manager("list-units", "--type=service", "--state=running", "--plain", "--no-legend")
    names = [line.split()[0] for line in rows.splitlines() if line.strip()]
    matches = {}
    if names:
        for block in manager("show", "--property=Id,MainPID", "--", *names).split("\n\n"):
            info = properties(block)
            pid = int(info["MainPID"])
            if not pid:
                continue
            try:
                exe = Path(os.readlink(PROC / str(pid) / "exe"))
            except FileNotFoundError:
                continue
            if exe.name == "agenux-console":
                matches[info["Id"]] = exe
    return matches


def owned(path, kind=stat.S_ISREG, private=False):
    st = path.lstat()
    mask = 0o077 if private else 0o022
    require(path.is_absolute() and path.resolve(strict=True) == path and
            kind(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & mask,
            f"Unsafe owner, permissions or path: {path}")
    return st


def service(name):
    fields = ("Id,MainPID,ActiveState,ExecStart,FragmentPath,NeedDaemonReload,"
              "ConsistsOf,BoundBy,RequiredBy,PropagatesStopTo")
    info = properties(manager("show", "--property=" + fields, "--", name))
    pid = int(info["MainPID"])
    require(info["Id"] == name and pid > 0 and info["ActiveState"] == "active" and
            info.get("NeedDaemonReload") == "no", f"{name} is not active or needs daemon-reload")
    require(not any(info.get(k) for k in ("ConsistsOf", "BoundBy", "RequiredBy", "PropagatesStopTo")),
            f"Restart of {name} could stop dependent units. Review dependencies first.")
    proc = PROC / str(pid)
    args = (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    require(proc.stat().st_uid == os.getuid() and len(args) == 2,
            "Expected a direct user-owned Console process")
    binary, config = (Path(os.fsdecode(arg)) for arg in args)
    require(binary.name == "agenux-console" and binary.samefile(proc / "exe") and
            info["ExecStart"].startswith("{ path=" + str(binary) + " ; argv[]=" +
                                         str(binary) + " " + str(config) + " ;") and
            info["ExecStart"].count("argv[]=") == 1,
            "ExecStart must match the running absolute agenux-console and configuration paths")
    unit = Path(info["FragmentPath"])
    for path in (binary, config, unit):
        owned(path.parent, stat.S_ISDIR)
        owned(path, private=path == config)
    return pid, binary, config, unit


def listeners(cfg):
    ports = []
    for field in ("AdminListen", "Listen"):
        host, _, port = cfg[field].rpartition(":")
        require(host == "127.0.0.1" and port.isdigit() and 0 < int(port) <= 65535,
                f"Expected a loopback HTTP {field}")
        ports.append(int(port))
    require(not cfg.get("CertFile") and not cfg.get("KeyFile") and ports[0] != ports[1],
            "Automatic upgrades require separate loopback HTTP listeners")
    return ports


def probe(ports):
    # A 503 can mean the Redis generation changed. Never accept it on upgrade.
    admin, oauth = ports
    for port, path, code in ((admin, "/api/status", 200), (oauth, "/oauth/challenge", 405)):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            conn.request("GET", path)
            response = conn.getresponse()
            require(response.status == code, f"Unexpected HTTP {response.status} on {path}")
            if port == admin:
                setup = json.loads(response.read(4096))["setup"]
                require(isinstance(setup, bool), "Invalid Console status")
        finally:
            conn.close()
    return setup


def socket_identity(redis):
    st = redis.lstat()
    require(stat.S_ISSOCK(st.st_mode), "Redis socket is not available")
    return st.st_dev, st.st_ino


def restart(name, previous_pid, paths, ports, setup, redis, identity):
    manager("restart", "--", name)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        # Type=simple can return before the new process reaches exec().
        try:
            pid, *current = service(name)
        except (OSError, RuntimeError, KeyError):
            time.sleep(0.2)
            continue
        try:
            if pid != previous_pid and current == paths and probe(ports) == setup:
                require(socket_identity(redis) == identity, "Redis socket changed during restart")
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.2)
    raise RuntimeError(f"{name} failed its restart checks")


def version_number(binary):
    result = subprocess.run([binary, "--version"], cwd=binary.parent, timeout=5, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    match = re.fullmatch(r"agenux-console (\d+\.\d+\.\d+)", result.stdout.strip())
    if result.returncode == 0 and match:
        return tuple(map(int, match[1].split(".")))
    return None


def state_files(state, root=True):
    # Fail on unreadable directories or links. Never archive live sockets.
    owned(state, stat.S_ISDIR, private=root)
    yield state, True
    with os.scandir(state) as entries:
        for entry in entries:
            path = Path(entry.path)
            kind = entry.stat(follow_symlinks=False).st_mode
            if stat.S_ISDIR(kind):
                yield from state_files(path, root=False)
            elif not stat.S_ISSOCK(kind):
                owned(path)
                yield path, False


def backup_files(binary, config, unit, state):
    backup = Path(tempfile.mkdtemp(prefix=".agenux-console-backup-", dir=binary.parent))
    print(f"Private backup: {backup}", flush=True)
    for source, dest in ((binary, "agenux-console"), (config, "issuer.json"), (unit, "unit.service")):
        shutil.copy2(source, backup / dest)
    for path, directory in state_files(state):
        target = backup / "state" / path.relative_to(state)
        if directory:
            target.mkdir(mode=0o700)
        else:
            shutil.copy2(path, target)


def upgrade(options, checkout):
    require(platform.system() == "Linux", "--upgrade requires Linux user systemd")
    matches = running()
    require(matches, "No running agenux-console user service found. Nothing installed.")
    name = options.service
    if not name:
        require(len(matches) == 1, "Select one with --service: " + ", ".join(sorted(matches)))
        name = next(iter(matches))
    require(name in matches, "Requested service is not a running Console")
    pid, *paths = service(name)
    binary, config, unit = paths
    require(matches[name] == binary and list(matches.values()).count(binary) == 1,
            "Multiple services share this executable. Upgrade them together manually.")
    original = config.read_bytes()
    original_unit = unit.read_bytes()
    cfg = json.loads(original)
    ports = listeners(cfg)
    state, redis = Path(cfg["StateDir"]), Path(cfg["RedisSocket"])
    owned(state, stat.S_ISDIR, private=True)
    require(state not in binary.parents and redis.is_absolute(), "Unsafe state or socket path")
    identity = socket_identity(redis)
    setup = probe(ports)
    print(f"Found {name} (PID {pid})\nExecutable: {binary}\nConfig: {config}\n"
          f"State: {state}\nRedis: {redis}\nDashboard: {ports[0]}  OAuth: {ports[1]}", flush=True)
    if options.check:
        for path, _ in state_files(state):
            require(os.access(path, os.R_OK), f"Cannot read state: {path}")
        for path in (binary.parent, config.parent):
            require(os.access(path, os.W_OK), f"Cannot write directory: {path}")
        print("Preflight passed. No changes made.")
        return
    # Share the managed installer's lock. Keep the replacement on the same filesystem.
    fd = os.open(config.parent / ".install.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+"), tempfile.TemporaryDirectory(dir=binary.parent) as temp:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        tmp = Path(temp)
        candidate = tmp / "agenux-console"
        if options.source:
            subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-ldflags",
                            f"-X main.version={VERSION}", "-o", str(candidate), "./cmd/agenux-console"],
                           cwd=checkout, env=dict(os.environ, GOWORK="off"), check=True)
        else:
            source = options.binary or download(tmp) / "agenux-console"
            shutil.copyfile(source, candidate)
        mode = stat.S_IMODE(binary.stat().st_mode)
        candidate.chmod(mode)
        target = version_number(candidate)
        require(target is not None, "Invalid or unversioned Console executable")
        version = ".".join(map(str, target))
        if not options.binary or not SHA256:
            require(version == VERSION, "Unexpected Console version")
        current = version_number(binary)
        require(current is None or current <= target, "Refusing to downgrade the installed Console")

        def unchanged():
            active = running()
            require(active.get(name) == binary and list(active.values()).count(binary) == 1 and
                    service(name) == (pid, *paths) and config.read_bytes() == original and
                    unit.read_bytes() == original_unit and socket_identity(redis) == identity and
                    probe(ports) == setup, "Service or configuration changed during preparation")

        unchanged()
        if candidate.read_bytes() == binary.read_bytes():
            print(f"Already installed: {version}. No restart needed.")
            return
        backup_files(binary, config, unit, state)
        previous = tmp / "previous"
        os.link(binary, previous)
        unchanged()
        try:
            candidate.replace(binary)
            restart(name, pid, paths, ports, setup, redis, identity)
        except (Exception, KeyboardInterrupt):
            if not candidate.exists():
                previous.replace(binary)
                print("Restored previous executable. Restarting Console.", file=sys.stderr)
                restart(name, 0, paths, ports, setup, redis, identity)
            raise
        print(f"Upgraded {name} to {version}. Redis and service configuration retained.")


def interrupt(signum, frame):
    raise KeyboardInterrupt


def main():
    script, *args = sys.argv[1:]
    if "--help" in args or "-h" in args:
        mode = "download and verify the native GitHub release" if SHA256 else "use the bundled release"
        print(f"""Agenux Console v{VERSION}
Usage: bash install.sh [--systemd | --foreground] [--origin URL] [--console-url URL]
       bash install.sh --upgrade [--service NAME.service] [--check]
Default: {mode}, then run in the foreground.
Linux: --systemd installs user services. Supply both HTTPS origins on first install.
Upgrade: discover a running user Console. --check only inspects the service and listeners.
From a checkout: --source builds with Go, or --binary FILE uses a trusted absolute path.""")
        return
    require(os.getuid() != 0, "Run as the unprivileged Console account, without sudo")
    checkout = Path(script).resolve().parent if script else None
    # Packaged installers carry an empty pin table and their own verified executable.
    if not SHA256:
        require(checkout and not any(a == "--source" or a.startswith("--binary") for a in args),
                "Use the bundled executable in offline mode")
        args.extend(["--binary", str(checkout / "agenux-console")])
    local = "--source" in args or any(a == "--binary" or a.startswith("--binary=") for a in args)
    if local:
        require(checkout and (checkout / "deploy/install.py").is_file(),
                "--source and --binary require a local checkout")
    if "--upgrade" in args:
        parser = argparse.ArgumentParser(prog="install.sh --upgrade", allow_abbrev=False)
        parser.add_argument("--upgrade", action="store_true")
        parser.add_argument("--service")
        parser.add_argument("--check", action="store_true")
        group = parser.add_mutually_exclusive_group()
        group.add_argument("--binary", type=Path)
        group.add_argument("--source", action="store_true")
        options = parser.parse_args(args)
        require(not options.binary or options.binary.is_absolute(), "Use an absolute --binary path")
        signal.signal(signal.SIGTERM, interrupt)
        signal.signal(signal.SIGHUP, interrupt)
        upgrade(options, checkout)
        return
    require(not any(a == "--check" or a.split("=")[0] == "--service" for a in args),
            "Use --check and --service with --upgrade")
    if local:
        if "--source" in args:
            require(not any(a.startswith("--binary") for a in args), "Choose --source or --binary")
            args.remove("--source")
        installer = checkout / "deploy/install.py"
        os.execv(sys.executable, [sys.executable, "-I", str(installer), *args])
    require(shutil.which("redis-server"), "Install redis-server 6.2+ on PATH before starting Console")
    with tempfile.TemporaryDirectory(prefix="agenux-install-") as tmp:
        root = download(Path(tmp))
        sys.argv = ["install.sh", "--binary", str(root / "agenux-console"), *args]
        runpy.run_path(str(root / "deploy/install.py"), run_name="__main__")


try:
    main()
except KeyboardInterrupt:
    sys.exit(130)
except (OSError, KeyError, ValueError, RuntimeError, tarfile.TarError,
        subprocess.SubprocessError, http.client.HTTPException) as err:
    sys.exit(f"Installation failed: {err}")
PY
