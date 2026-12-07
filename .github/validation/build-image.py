"""Provisioning only: build a local validator image; never pushes or runs CI."""

import argparse
import hashlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

PNPM_SHA512 = ("94833387e35d503e8ad1010417cdeb82c120e7e69bafdf0a9db0690515beae71"
               "59274571e692b96abc2a085d3566fec54381afd978f65f64a85362dfd7e108f7")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--node-image", required=True, help="preloaded docker.io/library/node@sha256:…")
    p.add_argument("--node-version", required=True, help="exact approved 22.x.y")
    p.add_argument("--pnpm-tgz", required=True, type=Path)
    p.add_argument("--manifests", required=True, type=Path, help="three files from reviewed fork base")
    p.add_argument("--manifests-sha256", required=True, nargs=3,
                   metavar=("PACKAGE_JSON", "WORKSPACE_YAML", "LOCK_YAML"))
    a = p.parse_args()
    if not re.fullmatch(r"docker\.io/library/node@sha256:[0-9a-f]{64}", a.node_image):
        p.error("an immutable official Node digest is required")
    if not re.fullmatch(r"22\.[0-9]+\.[0-9]+", a.node_version) or int(a.node_version.split(".")[1]) < 13:
        p.error("exact Node 22.13+ version required")
    if hashlib.sha512(a.pnpm_tgz.read_bytes()).hexdigest() != PNPM_SHA512:
        p.error("pnpm archive digest mismatch")
    own = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        ctx = Path(td)
        (ctx / "manifests").mkdir()
        for name, expected in zip(["package.json", "pnpm-workspace.yaml", "pnpm-lock.yaml"], a.manifests_sha256):
            source = a.manifests / name
            data = source.read_bytes()
            if source.is_symlink() or hashlib.sha256(data).hexdigest() != expected:
                p.error("baseline manifest digest mismatch")
            (ctx / "manifests" / name).write_bytes(data)
        for f in ("Containerfile", "stages.sh", "stages.mjs", "isolation.mjs"):
            shutil.copyfile(own / f, ctx / f)
        shutil.copyfile(a.pnpm_tgz, ctx / "pnpm.tgz")
        # Rootless builder egress must be restricted outside the process to the
        # audited registry allowlist. This step is not part of candidate CI.
        subprocess.run(["/usr/bin/podman", "build", "--pull=never", "--no-cache",
                        "--build-arg", f"NODE_IMAGE={a.node_image}",
                        "--build-arg", f"NODE_VERSION={a.node_version}",
                        "--build-arg", f"PNPM_SHA512={PNPM_SHA512}",
                        "-t", "localhost/ticket-validation:provisioning", str(ctx)], check=True)


if __name__ == "__main__":
    main()
