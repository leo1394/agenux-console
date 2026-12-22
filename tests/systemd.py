"""Run the generated unit commands locally with a simulated user manager."""

import importlib.util
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("installer", ROOT / "deploy/install.py")
installer = importlib.util.module_from_spec(spec)
children = {}
starts = []


def stop(name):
    child = children.pop(name, None)
    if child is not None and child.poll() is None:
        child.terminate()
        child.wait(timeout=5)


def manager(action, *args, check=True):
    name = args[-1] if args else None
    if action == "is-active":
        active = name in children and children[name].poll() is None
        assert active or not check
        return active
    if action in ("enable", "daemon-reload", "show"):
        return True
    assert action in ("start", "restart")
    if action == "restart":
        stop(name)
    if name not in children:
        fields = dict(line.split("=", 1) for line in (installer.UNITS / name).read_text()
                      .replace("%h", str(installer.HOME)).splitlines() if "=" in line)
        children[name] = subprocess.Popen(shlex.split(fields["ExecStart"]),
                                          cwd=fields.get("WorkingDirectory", installer.HOME),
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        starts.append(name)
    return True


with tempfile.TemporaryDirectory(prefix="agx-", dir="/tmp") as tmp:
    home = Path(tmp)
    binary = home / "console"
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-o", binary,
                    "./cmd/agenux-console"], cwd=ROOT, env=dict(os.environ, GOWORK="off"), check=True)
    with patch.dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=str(home / ".config")):
        spec.loader.exec_module(installer)
    # Only the load-state probe uses the command directly. Keep it off the host bus.
    probe = home / "systemctl"
    probe.write_text('#!/bin/sh\n[ "$2" = show ] || exit 1\necho not-found\nexit 4\n')
    probe.chmod(0o700)
    cli = ["install.sh", "--systemd", "--binary", str(binary), "--origin",
           "https://ai.example.org", "--console-url", "https://console.example.org"]
    app, db = installer.APP, installer.DB
    with patch.dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=str(home / ".config"),
                    PATH=tmp + os.pathsep + os.environ["PATH"]), patch.object(
                    installer.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=tmp)), patch.object(
                    sys, "platform", "linux"), patch.object(sys, "argv", cli), patch.object(
                    installer, "systemctl", manager):
        try:
            installer.main()
            config = installer.CONFIG.read_bytes()
            installer.main()
            assert starts == [db, app]
            # A distinct but valid build must restart only Console.
            original = home / "working"
            binary.rename(original)
            binary.write_text('#!/bin/sh\nexec "' + str(original) + '" "$@"\n')
            installer.main()
            assert starts == [db, app, app]
            binary.write_text("invalid executable")
            try:
                installer.main()
                raise AssertionError("Expected failed update")
            except OSError:
                pass
            assert starts == [db, app, app, app]
            assert installer.healthy() and config == installer.CONFIG.read_bytes()
            print("PASS: simulated systemd, real unit commands, repeat, upgrade and rollback")
        finally:
            stop(app)
            stop(db)
