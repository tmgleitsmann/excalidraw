"""Pinned headless CLI and credential-free verification on Linux x86-64."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import process
URL = "https://registry.npmjs.org/@factory/cli-linux-x64/-/cli-linux-x64-1.29.0.tgz"
SRI = "NUM2IFMHwSbN5vIaawM+fmwKxs9cvLlO+ZV3hpst7jyOhabDBKLZxODS1EJBF4XGI1LQ/7YlCI4XS6SBYax5jg=="
ELF_SHA256 = "d54d59959434d41013a03aa0a80759f85167a39d69512d1d0dd279e95a9f69e5"
ELF_SIZE = 381769904


class Closed(ValueError):
    pass


def check(condition):
    if not condition:
        raise Closed("runtime prerequisites not met")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise Closed("unexpected registry redirect")


def install(directory):
    dest = directory / "droid"
    with tempfile.TemporaryFile(dir=directory) as archive:
        fetch = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        digest, size = hashlib.sha512(), 0
        with fetch.open(URL, timeout=20) as reply:
            while chunk := reply.read(1024 * 1024):
                size += len(chunk)
                check(size <= 230_000_000)
                digest.update(chunk)
                archive.write(chunk)
        check(base64.b64encode(digest.digest()).decode() == SRI)
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r|gz") as tar:
            for item in tar:
                if item.name == "package/bin/droid":
                    check(item.isreg() and item.size == ELF_SIZE)
                    with tar.extractfile(item) as src, dest.open("xb") as out:
                        shutil.copyfileobj(src, out, length=1024 * 1024)
    verify_native(dest)
    dest.chmod(0o500)
    return dest


def verify_native(path):
    check(path.is_file() and not path.is_symlink() and path.stat().st_size == ELF_SIZE)
    with path.open("rb") as f:
        check(hashlib.file_digest(f, "sha256").hexdigest() == ELF_SHA256)


def build_program(c_file, dest):
    subprocess.run(["/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Werror", str(HERE/c_file),
                    "-o", str(dest)], check=True, env={"PATH": "/usr/bin:/bin"}, timeout=15)


def libraries(executables):
    deps = set()
    for exe in executables:
        listing = subprocess.run(["/usr/bin/ldd", str(exe)], check=True, capture_output=True,
                                 text=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=7)
        for line in listing.stdout.splitlines():
            if "linux-vdso" not in line:
                m = re.fullmatch(r"\s*(?:\S+ => )?(/(?:lib|lib64|usr/lib)/\S+) \(0x[0-9a-f]+\)\s*", line)
                check(m is not None)
                deps.add(m[1])
    return sorted(deps)


def namespace(native, guard, packet, settings, *, probe=None, proxy=None, ca="/etc/ssl/certs/ca-certificates.crt"):
    exes = [(native, "/opt/droid"), (guard, "/bin/proc-guard")]
    if probe:
        exes.append((probe, "/bin/check-isolation"))
    if proxy:
        exes.extend([("/bin/dash", "/bin/sh"), ("/usr/bin/socat", "/bin/socat"), ("/usr/bin/curl", "/bin/curl")])
    mounts = exes + [(lib, lib) for lib in libraries(p for p, _ in exes)]
    mounts += [(packet, "/evidence/packet.json"), (settings, "/control/settings.json"),
               (settings, "/etc/factory/settings.json"), (HERE.parent/"diagnose.txt", "/control/diagnose.txt"),
               (ca, "/etc/ssl/certs/ca-certificates.crt")]
    if proxy:
        mounts.extend([(proxy, "/control/proxy.sock"), (HERE/"entry.sh", "/control/entry.sh")])
    args = ["/usr/bin/bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--unshare-user",
            "--disable-userns", "--uid", "10001", "--gid", "10001", "--cap-drop", "ALL", "--clearenv",
            "--hostname", "diagnostic", "--dev", "/dev", "--proc", "/proc",
            "--size", "67108864", "--tmpfs", "/tmp", "--size", "67108864", "--tmpfs", "/home/ci",
            "--setenv", "HOME", "/home/ci", "--setenv", "PATH", "/opt:/bin",
            "--setenv", "FACTORY_DROID_AUTO_UPDATE_ENABLED", "false",
            "--setenv", "SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt",
            "--setenv", "NODE_EXTRA_CA_CERTS", "/etc/ssl/certs/ca-certificates.crt",
            "--setenv", "CURL_CA_BUNDLE", "/etc/ssl/certs/ca-certificates.crt"]
    for src, dst in mounts:
        args.extend(["--ro-bind", str(src), dst])
    return args + ["--remount-ro", "/", "--chdir", "/evidence"]


def preflight(directory, native, announce=lambda stage: None):
    announce("verify executable digest")
    verify_native(native)
    announce("compile isolation checks")
    guard, probe = directory/"guard", directory/"probe"
    build_program("proc_guard.c", guard)
    build_program("isolation_probe.c", probe)
    packet, settings = directory/"test-packet", directory/"test-settings"
    packet.write_text('{"probe":true}')
    settings.write_text(json.dumps(process.restrictions("gpt-5.4")))
    announce("resolve system runtime libraries")
    cmd = namespace(native, guard, packet, settings, probe=probe) + ["/bin/proc-guard"]
    def run(stage, args):
        announce(stage)
        proc = subprocess.run(cmd + args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env={}, timeout=15)
        if proc.returncode:
            if proc.stderr.startswith(b"bwrap:"):
                announce("namespace launcher did not start the sandboxed program")
            announce(f"sandbox command exit {proc.returncode}")
            raise Closed("preflight command failed")
        return proc.stdout
    check(run("test isolation boundary", ["/bin/check-isolation"]) == b"")
    check(run("test CLI version", ["/opt/droid", "--version"]).strip() == b"1.29.0")
    help_text = run("check model and reasoning support", ["/opt/droid", "exec", "--help"])
    check(all(word in help_text for word in (b"--only-tools", b"--disable-builtin-skills", b"--settings", b"--reasoning-effort")))
    check(re.search(rb"(?m)^\s*gpt-5\.4\s+GPT-5\.4\s*$", help_text) and
          re.search(rb"GPT-5\.4: supports reasoning: Yes; supported: \[[^]\n]*\bhigh\b", help_text))
    listing = run("check read-only tool list", ["/opt/droid", "exec", "--settings", "/control/settings.json", "--disable-builtin-skills",
                   "--model", "gpt-5.4", "--reasoning-effort", "high", "--only-tools", "Read", "--list-tools"]).decode()
    tools = [line.strip()[2:] for line in listing.splitlines() if line.strip().startswith("• ")]
    check(tools and [line for line in tools if not line.endswith(" - status: blocked")] == ["Read - status: allowed"])
    print("Pinned 1.29.0: GPT-5.4 high, only Read allowed; isolation probe passed; no model call.")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        if len(sys.argv) != 2 or sys.argv[1] != "preflight":
            raise Closed("expected preflight")
        with tempfile.TemporaryDirectory(prefix="headless-preflight-") as tmp:
            directory = Path(tmp)
            print("Download and verify the pinned public CLI package.", flush=True)
            preflight(directory, install(directory), lambda stage: print(stage, flush=True))
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError):
        sys.exit("Pinned CLI preflight unavailable.")
