"""Offline smoke test. Requires Go dependencies, Redis and free loopback ports."""

from pathlib import Path
import http.client
import os
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="agx-", dir="/tmp") as tmp:
    home = Path(tmp)
    base = home / ".config/agenux-console"
    env = dict(os.environ, HOME=tmp, GOWORK="off", GOCACHE=subprocess.check_output(
        ["go", "env", "GOCACHE"], text=True).strip(), GOMODCACHE=subprocess.check_output(
        ["go", "env", "GOMODCACHE"], text=True).strip())
    command = [str(ROOT / "install.sh"), "--source"]
    log = home / "output"

    def fail(*args):
        result = subprocess.run(command + list(args), env=env, capture_output=True, timeout=15)
        assert result.returncode != 0 and b"Installation failed" in result.stderr
        assert b"Operator key (" not in result.stdout + result.stderr

    def run():
        with log.open("wb") as output:
            proc = subprocess.Popen(command, env=env, stdout=output, stderr=output)
            try:
                for _ in range(1200):
                    if b"Console is listening" in log.read_bytes():
                        break
                    if proc.poll() is not None:
                        raise RuntimeError("Startup failed: " + next((s for s in
                            log.read_text().splitlines() if s.startswith("Installation failed")), "process exited"))
                    time.sleep(0.1)
                else:
                    raise RuntimeError("Startup timed out")
                for route in ("/", "/api/status", "/agents?audience=agenux&tag=coding"):
                    conn = http.client.HTTPConnection("127.0.0.1", 19463, timeout=2)
                    conn.request("GET", route)
                    assert conn.getresponse().status == 200
                    conn.close()
                assert (base / "redis/redis.sock").is_socket()
                assert (base / "issuer.json").stat().st_mode & 0o777 == 0o600
                assert base.stat().st_mode & 0o777 == 0o700
                fail()
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=10)
        assert not (base / "redis/redis.sock").exists()

    with socket.socket() as conflict:
        conflict.bind(("127.0.0.1", 19461))
        conflict.listen()
        fail()
    assert not (base / "issuer.json").exists()
    run()
    config = (base / "issuer.json").read_bytes()
    key = base / "operator.key"
    assert key.stat().st_mode & 0o777 == 0o600
    assert key.read_bytes().strip() not in log.read_bytes()
    key.unlink()
    binary = home / ".local/bin/agenux-console"
    assert subprocess.check_output([binary, "--version"], text=True).strip() == (
        "agenux-console " + (ROOT / "VERSION.txt").read_text().strip())
    command[1:] = ["--binary", str(binary)]
    fail("--origin", "https://changed.example.org")
    fail("--systemd")
    run()
    assert config == (base / "issuer.json").read_bytes() and not key.exists()
    marker = base / ".install-mode"
    marker.unlink()
    fail()
    marker.symlink_to(base / "issuer.json")
    fail()
    assert config == (base / "issuer.json").read_bytes()
    print("PASS: source install, listeners, permissions, locking, repeat install and refusal checks")
