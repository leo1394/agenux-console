"""Install a single, user-owned Console and an isolated Unix-only Redis."""

import argparse
import fcntl
import filecmp
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
HOME = Path.home()
BASE = HOME / ".config/agenux-console"
CONFIG = BASE / "issuer.json"
KEY = BASE / "operator.key"
MARKER = BASE / ".install-mode"
REDIS = BASE / "redis"
SOCKET = REDIS / "redis.sock"
BINARY = HOME / ".local/bin/agenux-console"
UNITS = HOME / ".config/systemd/user"
APP = "agenux-console.service"
DB = "agenux-console-redis.service"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def directory(path, private=False):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    mask = 0o077 if private else 0o022
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & mask, f"Unsafe directory: {path}")


def exists(path):
    if not os.path.lexists(path):
        return False
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077, f"Unsafe file: {path}")
    return True


def write_new(path, text):
    with path.open("x") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())


def check_ports():
    for port in (19461, 19463):
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
            except OSError as err:
                raise RuntimeError(f"Cannot use loopback port {port}: {err}") from err


def wait_for(probe, description, child=None):
    for _ in range(100):
        if child and child.poll() is not None:
            raise RuntimeError(f"{description} exited during startup")
        try:
            if probe():
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.1)
    raise RuntimeError(f"{description} not ready")


def redis_ready():
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(0.5)
        s.connect(str(SOCKET))
        s.sendall(b"PING\r\n")
        return s.recv(32) == b"+PONG\r\n"


def healthy():
    for port, path, codes in ((19463, "/api/status", (200,)),
                              (19461, "/oauth/challenge", (405, 503))):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
        try:
            conn.request("GET", path)
            if conn.getresponse().status not in codes:
                return False
        finally:
            conn.close()
    return True


def announce():
    print("Console is listening on http://127.0.0.1:19463/ (OAuth on 127.0.0.1:19461).")
    print("Configure HTTPS separately before connecting external clients.")
    if exists(KEY):
        print(f"First sign-in: read {KEY} privately. Remove it after enrollment.")
    print(f"Configuration: {CONFIG}", flush=True)


def foreground(redis):
    children = []
    try:
        db = subprocess.Popen([redis, "--port", "0", "--save", "", "--appendonly", "no",
                               "--maxmemory-policy", "noeviction", "--unixsocket", "redis.sock",
                               "--unixsocketperm", "600"], cwd=REDIS)
        children.append(db)
        wait_for(redis_ready, "Redis", db)
        app = subprocess.Popen([str(BINARY), str(CONFIG)])
        children.append(app)
        wait_for(healthy, "Console", app)
        announce()
        while all(p.poll() is None for p in children):
            time.sleep(0.5)
        raise RuntimeError("Console or Redis exited unexpectedly")
    finally:
        for p in reversed(children):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


def systemctl(*args, check=True):
    return subprocess.run(["systemctl", "--user", *args], check=check).returncode == 0


def units(redis, fresh):
    require(sys.platform == "linux", "--systemd needs Linux and a running user manager")
    require(re.fullmatch(r"/[a-zA-Z0-9_./+-]+", redis), "Unsupported redis-server path")
    require(HOME == Path(pwd.getpwuid(os.getuid()).pw_dir) and
            Path(os.getenv("XDG_CONFIG_HOME") or HOME / ".config") == HOME / ".config",
            "Use the service account's default home and configuration directory")
    systemctl("show", "--property=Version")
    directory(UNITS.parent)
    directory(UNITS)
    result = {}
    for name in (DB, APP):
        target = UNITS / name
        text = (ROOT / "deploy" / name).read_text().replace("@REDIS@", redis)
        if exists(target):
            require(not fresh and target.read_text() == text, f"Refusing to replace {target}")
        else:
            result[target] = text
            unit = subprocess.run(["systemctl", "--user", "show", "-p", "LoadState",
                                   "--value", name], stdout=subprocess.PIPE, text=True)
            require(unit.stdout.strip() == "not-found", f"Cannot confirm unused unit: {name}")
    return result


def check_config(options, mode):
    require(MARKER.read_text().strip() == mode, "Install mode differs. Use a separate account.")
    require(exists(CONFIG), "Managed configuration missing. Restore a backup.")
    cfg = json.loads(CONFIG.read_text())
    expected = {"RedisSocket": str(SOCKET), "PrivateSocket": str(BASE / "introspect.sock"),
                "StateDir": str(BASE / "issuer-state"), "Listen": "127.0.0.1:19461",
                "AdminListen": "127.0.0.1:19463", "Origin": options.origin,
                "ConsumerURL": options.console_url}
    for field, value in expected.items():
        require(value is None or cfg.get(field) == value, f"Existing {field} differs. No changes made.")


def initialize(options, candidate, mode):
    if options.systemd:
        require(options.origin and options.console_url,
                "First --systemd install needs --origin and --console-url")
    origin = options.origin or "https://localhost:8443"
    console = options.console_url or "https://localhost:9444"
    require(origin != console, "Use separate AI and private Console origins")
    result = subprocess.run([str(candidate), "init", "--config", str(CONFIG), "--origin", origin,
                             "--console-url", console, "--redis-socket", str(SOCKET)],
                            stdout=subprocess.PIPE, text=True, check=True)
    match = re.search(r"^Operator key \(save privately, shown once\): ([\w-]+)$",
                      result.stdout, re.MULTILINE)
    require(match, "Unexpected init output. Check binary compatibility before retrying.")
    write_new(KEY, match[1] + "\n")
    write_new(MARKER, mode + "\n")


def install(options, redis):
    fresh = not exists(MARKER)
    if fresh:
        require(not exists(BINARY) and not any(p.name != ".install.lock" for p in BASE.iterdir()),
                "Existing unmanaged installation. See docs/reference.md for manual setup.")
    else:
        exists(BINARY)
        exists(KEY)
    mode = "systemd" if options.systemd else "foreground"
    if not fresh:
        check_config(options, mode)
    pending = units(redis, fresh) if options.systemd else {}
    running = options.systemd and systemctl("is-active", "--quiet", APP, check=False)
    if not running:
        check_ports()
    if not fresh:
        directory(REDIS, private=True)
        if os.path.lexists(BASE / "issuer-state"):
            directory(BASE / "issuer-state", private=True)
    if os.path.lexists(SOCKET):
        require(stat.S_ISSOCK(SOCKET.lstat().st_mode), f"Unsafe socket: {SOCKET}")
    if not options.systemd and SOCKET.is_socket():
        try:
            require(not redis_ready(), "Private Redis already running")
        except ConnectionRefusedError:
            pass

    with tempfile.TemporaryDirectory(dir=BINARY.parent) as tmp:
        candidate = Path(tmp) / "agenux-console"
        if options.binary:
            shutil.copyfile(options.binary, candidate)
        else:
            print("Building Agenux Console...", flush=True)
            version = (ROOT / "VERSION.txt").read_text().strip()
            require(re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", version), "Invalid VERSION.txt")
            subprocess.run(["go", "build", "-mod=readonly", "-trimpath",
                            "-ldflags", f"-X main.version={version}", "-o", str(candidate),
                            "./cmd/agenux-console"], cwd=ROOT, env=dict(os.environ, GOWORK="off"), check=True)
        candidate.chmod(0o700)
        if fresh:
            initialize(options, candidate, mode)
            directory(REDIS, private=True)
        for target, text in pending.items():
            write_new(target, text)
        changed = not exists(BINARY) or not filecmp.cmp(candidate, BINARY, shallow=False)
        previous = Path(tmp) / "previous"
        if changed:
            if BINARY.exists():
                os.link(BINARY, previous)
            candidate.replace(BINARY)
        if options.systemd:
            try:
                systemctl("daemon-reload")
                systemctl("enable", APP)
                systemctl("start", DB)
                wait_for(redis_ready, "Redis")
                systemctl("restart" if changed and running else "start", APP)
                wait_for(healthy, "Console")
                systemctl("is-active", "--quiet", APP)
            except (Exception, KeyboardInterrupt):
                if previous.exists():
                    previous.replace(BINARY)
                    if running:
                        systemctl("restart", APP)
                        wait_for(healthy, "Restored Console")
                    print("Restored the previous binary.", file=sys.stderr)
                raise
            announce()
            return
    foreground(redis)


def interrupt(signum, frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(prog="./install.sh", description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--foreground", action="store_true", help="run until Ctrl+C (default)")
    mode.add_argument("--systemd", action="store_true", help="enable and start Linux user services")
    parser.add_argument("--origin", help="public AI HTTPS origin")
    parser.add_argument("--console-url", help="private Console HTTPS origin")
    parser.add_argument("--binary", type=Path, help="use an absolute path to a trusted prebuilt binary")
    options = parser.parse_args()
    os.umask(0o077)
    require(os.getuid() != 0, "Run as the unprivileged Console account, without sudo")
    require(HOME.is_absolute() and len(os.fsencode(BASE / "introspect.sock")) < 104,
            "Use a shorter absolute home directory for Unix sockets")
    if options.binary:
        require(options.binary.is_absolute(), "Use an absolute --binary path")
    redis = shutil.which("redis-server")
    require(redis and os.path.isabs(redis), "Install redis-server 6.2+ on PATH")
    version = re.search(r"v=(\d+)\.(\d+)", subprocess.check_output([redis, "--version"], text=True))
    require(version and tuple(map(int, version.groups())) >= (6, 2), "Requires Redis 6.2+")
    for path in (HOME / ".config", HOME / ".local", BINARY.parent):
        directory(path)
    directory(BASE, private=True)
    fd = os.open(BASE / ".install.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+"):
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Installer or foreground instance already running") from None
        signal.signal(signal.SIGTERM, interrupt)
        install(options, redis)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as err:
        sys.exit(f"Installation failed: {err}")
