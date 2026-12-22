"""Exercise the standalone upgrade with real Console and Redis under a simulated user manager."""

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"
code = SCRIPT.read_text().split("<<'PY'\n", 1)[1].rsplit("\ntry:\n    main()", 1)[0]
installer = ModuleType("installer")
exec(compile(code, str(SCRIPT), "exec"), vars(installer))
name = "custom-issuer.service"
other = "other.service"
console = None
restarts = []
instances = {}
overrides = {}


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=5)


def start():
    global console
    stop(console)
    console = subprocess.Popen([binary, config], cwd=home, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    proc = installer.PROC / str(console.pid)
    proc.mkdir(parents=True)
    (proc / "exe").symlink_to(binary)
    (proc / "cmdline").write_bytes(os.fsencode(binary) + b"\0" + os.fsencode(config) + b"\0")
    instances[name] = console.pid


def manager(action, *args):
    if action == "list-units":
        return "\n".join(f"{key} loaded active running" for key in instances)
    if action == "show":
        if args[0] == "--property=Id,MainPID":
            return "\n\n".join(f"Id={key}\nMainPID={pid}" for key, pid in instances.items())
        assert args[-1] == name and console.poll() is None
        fields = dict(Id=name, MainPID=console.pid, ActiveState="active", NeedDaemonReload="no",
                      FragmentPath=unit, ExecStart=f"{{ path={binary} ; argv[]={binary} {config} ; }}")
        fields.update(overrides)
        return "\n".join(f"{key}={value}" for key, value in fields.items())
    assert action == "restart" and args == ("--", name)
    restarts.append(name)
    start()


def run(*args, error=None, script=SCRIPT):
    output = io.StringIO()
    with patch.object(sys, "argv", ["-", str(script), "--upgrade", *map(str, args)]), \
         contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        try:
            installer.main()
            assert error is None, error
        except RuntimeError as exc:
            if not error or error not in str(exc):
                raise
    assert cfg["IndexKey"] not in output.getvalue()
    return output.getvalue()


def build(path, version, flags=""):
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-ldflags",
                    f"{flags}-X main.version={version}", "-o", path, "./cmd/agenux-console"],
                   cwd=ROOT, env=dict(os.environ, GOWORK="off"), check=True)


with tempfile.TemporaryDirectory(prefix="agxu-", dir="/tmp") as tmp:
    home = Path(tmp).resolve()
    installer.PROC = home / "proc"
    installer.manager = manager
    deploy = home / "custom"
    deploy.mkdir(mode=0o700)
    binary = deploy / "agenux-console"
    config = deploy / "issuer.json"
    unit = home / name
    unit.write_text(f"[Service]\nExecStart={binary} {config}\n")
    old, new = home / "old", home / "new"
    build(old, "0.0.0")
    build(new, installer.VERSION)
    rebuilt = home / "rebuilt"
    build(rebuilt, installer.VERSION, "-s -w ")
    shutil.copy2(old, binary)
    binary.chmod(0o700)
    redis = home / "r.sock"
    subprocess.run([binary, "init", "--config", config, "--redis-socket", redis],
                   stdout=subprocess.DEVNULL, check=True)
    cfg = json.loads(config.read_bytes())
    with socket.socket() as admin, socket.socket() as oauth:
        for field, sock in (("AdminListen", admin), ("Listen", oauth)):
            sock.bind(("127.0.0.1", 0))
            cfg[field] = "127.0.0.1:" + str(sock.getsockname()[1])
    config.write_text(json.dumps(cfg))
    original = config.read_bytes(), unit.read_bytes()
    server = subprocess.Popen(["redis-server", "--port", "0", "--unixsocket", redis,
                               "--unixsocketperm", "600", "--save", "", "--appendonly", "no"],
                              cwd=home, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if redis.exists():
                break
            time.sleep(0.05)
        assert redis.exists()
        start()
        ports = installer.listeners(cfg)
        for _ in range(100):
            try:
                installer.probe(ports)
                break
            except OSError:
                time.sleep(0.05)
        assert installer.probe(ports)
        saved = Path(cfg["StateDir"]) / "preserved"
        saved.write_text("existing data")
        initial = console.pid
        with patch.object(installer.platform, "system", return_value="Linux"), \
             patch.dict(os.environ, HOME=str(home), PATH=str(home)):
            assert "Preflight passed" in run("--check")
            unsafe = saved.parent / "unsafe-link"
            unsafe.symlink_to(config)
            run("--check", error="Unsafe owner")
            unsafe.unlink()
            assert not (deploy / ".install.lock").exists()
            config.chmod(0o644)
            run("--check", error="Unsafe owner")
            config.chmod(0o600)
            with patch.dict(instances, clear=True):
                run(error="No running")
            overrides["ExecStart"] = "other"
            run(error="ExecStart")
            overrides.clear()
            overrides["RequiredBy"] = "other.service"
            run(error="dependent units")
            overrides.clear()
            instances[other] = initial
            run(error="Select one")
            run("--service", name, error="share this executable")
            second = installer.PROC / "42"
            second.mkdir()
            (second / "exe").symlink_to(home / "other" / "agenux-console")
            instances[other] = 42
            assert "No restart" in run("--service", name, "--binary", old)
            assert console.pid == initial and not restarts
            assert not list(deploy.glob(".agenux-console-backup-*"))
            offline = home / "offline"
            (offline / "deploy").mkdir(parents=True)
            shutil.copy2(ROOT / "deploy/install.py", offline / "deploy/install.py")
            shutil.copy2(new, offline / "agenux-console")
            with patch.dict(installer.SHA256, clear=True):
                assert "Upgraded" in run("--service", name, script=offline / "install.sh")
            assert console.pid != initial and restarts == [name]
            assert binary.read_bytes() == new.read_bytes() and binary.stat().st_mode & 0o777 == 0o700
            backup, = deploy.glob(".agenux-console-backup-*")
            assert backup.stat().st_mode & 0o777 == 0o700
            assert (backup / "agenux-console").read_bytes() == old.read_bytes()
            assert (backup / "state/preserved").read_text() == saved.read_text()
            assert ((backup / "issuer.json").read_bytes(), (backup / "unit.service").read_bytes()) == original
            del instances[other]
            run("--binary", old, error="downgrade")
            assert "No restart" in run("--binary", new)
            # Simulate an update of the same version that fails its first health check.
            real_probe = installer.probe

            def probe(ports):
                result = real_probe(ports)
                if len(restarts) == 2:
                    raise RuntimeError("unhealthy")
                return result

            def download(folder):
                (folder / "downloaded").mkdir()
                shutil.copy2(rebuilt, folder / "downloaded" / "agenux-console")
                return folder / "downloaded"

            with patch.object(installer, "probe", probe), patch.object(installer, "download", download):
                assert "Restored previous" in run(error="unhealthy")
            assert restarts == [name] * 3 and binary.read_bytes() == new.read_bytes()
            with patch.object(installer, "download", download):
                assert "Upgraded" in run(script="")
                assert "No restart" in run(script="")
            assert restarts == [name] * 4 and binary.read_bytes() == rebuilt.read_bytes()
            assert (config.read_bytes(), unit.read_bytes()) == original
            assert saved.read_text() == "existing data" and server.poll() is None
            assert console.poll() is None and real_probe(ports)
            assert not (home / ".config/agenux-console").exists()
            print("PASS: custom discovery, ambiguity, dependencies, no-op, backup, upgrade, downgrade refusal and rollback")
    finally:
        stop(console)
        stop(server)
