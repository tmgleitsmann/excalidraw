"""Consume one sealed grant in an ephemeral runner. No credentials or evidence on stdout."""
import hashlib
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import native
import process
import reports
import sealed_transport as wire

MODEL = "gpt-5.4"
EFFORT = "high"


@contextmanager
def proxy(work):
    with tempfile.TemporaryDirectory(dir=work, prefix="egress-") as tmp:
        folder = Path(tmp)
        with subprocess.Popen(["/usr/bin/node", str(HERE/"net.mjs"), "--directory", tmp, "--region", "global"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env={}, cwd="/", close_fds=True) as proc:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    wire.need(selector.select(5) and os.read(proc.stdout.fileno(), 256) == b"READY\n")
                sock, ca = folder/"proxy.sock", folder/"ca.pem"
                wire.need(stat.S_ISSOCK(sock.lstat().st_mode) and stat.S_ISREG(ca.lstat().st_mode))
                yield sock, ca
            finally:
                proc.stdin.close()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def approval(packet, authority, now):
    wire.need(type(packet) is dict and set(packet) == {
        "version", "repository", "pr", "head_sha", "runs", "failures", "sources"})
    wire.need(type(packet["version"]) is int and packet["version"] == 1
              and packet["repository"] == "tmgleitsmann/excalidraw" and wire.integer(packet["pr"])
              and wire.match(packet["head_sha"], wire.SHA) and len(wire.encode(packet)) <= 65536)
    wire.need(type(authority) is dict and set(authority) == {
        "version", "purpose", "model", "reasoning_effort", "not_after",
        "coordinator_evidence_sha256", "wire_packet_sha256"})
    wire.need(type(authority["version"]) is int and authority["version"] == 1
              and authority["purpose"] == "verified-test-diagnosis"
              and authority["model"] == MODEL and authority["reasoning_effort"] == EFFORT
              and type(authority["not_after"]) is int and now < authority["not_after"] <= now + 300
              and authority["coordinator_evidence_sha256"] == hashlib.sha256(reports.encode(packet)).hexdigest()
              and authority["wire_packet_sha256"] == wire.digest(wire.encode(packet)))
    runs, failures, sources = (packet[k] for k in ("runs", "failures", "sources"))
    wire.need(all(type(v) is list for v in (runs, failures, sources)) and
              1 <= len(runs) == len(failures) <= 8 and len(sources) <= len(runs))
    rids = [r["id"] for r in runs]
    wire.need(rids == [f"R{i+1}" for i in range(len(runs))])
    for run, failure in zip(runs, failures):
        ordinal = run["id"][1:]
        wire.need(run["provider"] in ("github", "buildkite") and wire.match(run["tested_sha"], wire.SHA)
                  and failure["id"] == "A"+ordinal and failure["run_id"] == run["id"]
                  and failure["kind"] in ("assertion", "exception", "timeout")
                  and isinstance(failure["test_name"], str) and bool(failure["test_name"].strip()))
    wire.need(len({s["id"] for s in sources}) == len(sources))
    for s in sources:
        wire.need(s["run_id"] in rids and s["id"] == "S"+s["run_id"][1:]
                  and wire.match(s["blob_sha"], wire.SHA) and wire.integer(s["start_line"])
                  and wire.integer(s["end_line"]) and 0 <= s["end_line"] - s["start_line"] < 24
                  and isinstance(s["excerpt"], str) and bool(s["excerpt"].strip()))


def infer(work, packet, authority):
    wire.need(bool(os.environ.get("HEADLESS_FACTORY_KEY")))
    binary, guard = work/"droid", work/"guard"
    native.verify_native(binary)
    packet_path, settings = work/"model-input.json", work/"settings.json"
    wire.save(packet_path, wire.encode(packet))
    wire.save(settings, wire.encode(process.restrictions(MODEL)))
    with proxy(work) as (sock, ca):
        key = os.environ.pop("HEADLESS_FACTORY_KEY")
        wire.need(re.fullmatch(r"[A-Za-z0-9._~-]{16,1024}", key))
        args = native.namespace(binary, guard, packet_path, settings, proxy=sock, ca=ca)
        args += ["/bin/sh", "/control/entry.sh", MODEL, "api.factory.ai", EFFORT]
        wire.need(int(time.time()) < authority["not_after"])
        try:
            raw = process.capture(args, key.encode("ascii"))
        except process.Unavailable as exc:
            raise native.Closed() from exc
    return wire.decode(raw, 16384)


def diagnose(work, now, invoke=infer):
    load = lambda name: wire.decode(wire.read(work/name, 65536, private=True))
    packet, authority = load("packet.json"), load("authority.json")
    approval(packet, authority, now)
    # The protected work directory is unique to this primary run. An interrupted inference never retries.
    wire.save(work/"consumed", b"1\n")
    value = reports.report(packet, lambda supported: invoke(work, supported, authority), offline=False)
    wire.save(work/"result.json", wire.encode(value))


def main():
    os.umask(0o077)
    wire.need(len(sys.argv) == 2 and os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch"
              and os.environ["GITHUB_RUN_ATTEMPT"] == "1" and os.environ["GITHUB_REF_PROTECTED"] == "true"
              and os.environ["GITHUB_REPOSITORY_ID"] == "1487433005"
              and os.environ["GITHUB_REF"] == "refs/heads/master"
              and os.environ["GITHUB_SHA"] == os.environ["GITHUB_WORKFLOW_SHA"])
    work = wire.private_dir(os.environ["HEADLESS_WORK"])
    if sys.argv[1] == "prepare":
        native.preflight(work, native.install(work))
    elif sys.argv[1] == "diagnose":
        diagnose(work, int(time.time()))
    else:
        raise wire.Hold()


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError, RecursionError):
        sys.exit("Private diagnosis unavailable.")
