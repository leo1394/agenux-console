"""Build the four release archives and pin their hashes in the standalone installer."""

import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION.txt").read_text().strip()
OUT = ROOT / "dist" / ("v" + VERSION)
ENV = dict(os.environ, GOWORK="off", CGO_ENABLED="0")
TARGETS = ("linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64")
FILES = ("LICENSE", "NOTICE", "VERSION.txt", "deploy/install.py",
         "deploy/agenux-console.service", "deploy/agenux-console-redis.service",
         "deploy/console-pages.conf", "deploy/console-private.conf",
         "deploy/consumer-nodes.conf", "deploy/consumer-routes.conf")


def installer(text, hashes):
    # The offline copy uses the bundled binary. Exclude the archive's own hash.
    pins = f'VERSION = "{VERSION}"\nSHA256 = {{\n'
    pins += "".join(f'    "{target}": "{digest}",\n' for target, digest in hashes.items())
    pins += "}"
    updated, count = re.subn(r'(?ms)^VERSION = "[^"]+"\nSHA256 = \{.*?^\}', pins, text)
    if count != 1:
        raise SystemExit("Missing installer pin block")
    return updated


def go(*args, env=ENV):
    return subprocess.check_output(["go", *args], cwd=ROOT, env=env, text=True).strip()


def licenses():
    goroot = Path(go("env", "GOROOT"))
    license_path = goroot / "LICENSE"
    if not license_path.exists():
        license_path = goroot.parent / "LICENSE"
    notices = [go("version"), license_path.read_text()]
    modules = set()
    for target in TARGETS:
        system, arch = target.split("_")
        fmt = "{{if and .Module (not .Module.Main)}}{{.Module.Path}} {{.Module.Version}} {{.Module.Dir}}{{end}}"
        modules.update(go("list", "-mod=readonly", "-deps", "-f", fmt, "./cmd/agenux-console",
                          env=dict(ENV, GOOS=system, GOARCH=arch)).splitlines())
    for module in sorted(modules):
        if not module:
            continue
        name, version, directory = module.split(" ", 2)
        files = sorted(Path(directory).glob("LICENSE*"))
        if not files:
            raise SystemExit(f"Missing license for {name}")
        notices.append(f"{name} {version}")
        for path in files + sorted(Path(directory).glob("NOTICE*")):
            notices.append(path.read_text())
    return "\n\n".join(notices).encode()


def archive(path, files):
    with path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            for name, data in sorted(files.items()):
                info = tarfile.TarInfo(path.name[:-7] + "/" + name)
                info.size = len(data)
                info.mode = 0o755 if name in ("agenux-console", "install.sh") else 0o644
                tar.addfile(info, io.BytesIO(data))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update-pins", action="store_true", help="update install.sh before tagging")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", VERSION):
        raise SystemExit("Invalid VERSION.txt")
    OUT.mkdir(parents=True, exist_ok=True)
    files = {name: (ROOT / name).read_bytes() for name in FILES}
    script = ROOT / "install.sh"
    text = script.read_text()
    files["install.sh"] = installer(text, {}).encode()
    files["THIRD_PARTY_NOTICES.txt"] = licenses()
    hashes = {}
    sums = []
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        binary = Path(tmp) / "agenux-console"
        for target in TARGETS:
            system, arch = target.split("_")
            print(f"Building {target}", flush=True)
            go("build", "-mod=readonly", "-trimpath", "-buildvcs=false",
               "-ldflags", f"-s -w -X main.version={VERSION}", "-o", str(binary),
               "./cmd/agenux-console", env=dict(ENV, GOOS=system, GOARCH=arch))
            metadata = go("version", "-m", str(binary))
            for setting in ("GOOS=" + system, "GOARCH=" + arch, "CGO_ENABLED=0"):
                if setting not in metadata:
                    raise SystemExit(f"Missing {setting}")
            path = Path(tmp) / f"agenux-console_{VERSION}_{target}.tar.gz"
            archive(path, {**files, "agenux-console": binary.read_bytes()})
            hashes[target] = hashlib.sha256(path.read_bytes()).hexdigest()
            sums.append(f"{hashes[target]}  {path.name}")
        updated = installer(text, hashes)
        if text != updated:
            if not args.update_pins:
                raise SystemExit("Installer hashes differ. Review builds before using --update-pins.")
            script.write_text(updated)
        for path in Path(tmp).glob("*.tar.gz"):
            path.replace(OUT / path.name)
    output = OUT / "install.sh"
    output.write_bytes(script.read_bytes())
    output.chmod(0o755)
    sums.append(hashlib.sha256(output.read_bytes()).hexdigest() + "  install.sh")
    (OUT / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    print(f"Release files in {OUT}")


if __name__ == "__main__":
    main()
