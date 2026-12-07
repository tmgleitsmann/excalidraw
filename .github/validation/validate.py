"""Trusted host entry point. Never import or execute files from the candidate."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys
import tarfile
import tempfile


REPO = "tmgleitsmann/excalidraw"
ORIGIN = f"https://github.com/{REPO}.git"
POLICY = Path("/etc/ticket-validation/pins.json")
SHA = r"[0-9a-f]{40}"
UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
TEST = r"(?:packages|excalidraw-app)/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\.test\.tsx?"
KEYS = {"candidate_sha", "test_path", "request_id", "case_sha256"}
JOB = "validate-candidate"
MAX_TOTAL = 240 * 1024 * 1024
MAX_BLOB = 64 * 1024 * 1024
GIT = "/usr/bin/git"
PODMAN = "/usr/bin/podman"
BK = "/usr/bin/buildkite-agent"


class Blocked(Exception):
    """Fail closed without exposing arbitrary data in provider logs."""


def require(ok, reason):
    if not ok:
        raise Blocked(reason)


def match(pat, s):
    return type(s) is str and len(s) <= 512 and re.fullmatch(pat, s, re.ASCII) is not None


def request(obj):
    require(type(obj) is dict and set(obj) == KEYS, "unexpected inputs")
    require(match(SHA, obj["candidate_sha"]) and match(r"[0-9a-f]{32}", obj["request_id"])
            and match(TEST, obj["test_path"]) and match(r"[0-9a-f]{64}", obj["case_sha256"]),
            "invalid candidate, request, test path or case digest")
    return obj


def strict_json(data):
    def pairs(items):
        out = dict(items)
        require(len(out) == len(items), "duplicate JSON field")
        return out
    return json.loads(data, object_pairs_hook=pairs)


def root_file(path):
    s = path.lstat()
    require(s.st_uid == 0 and stat.S_ISREG(s.st_mode) and not s.st_mode & 0o022,
            "untrusted provisioning file")
    for directory in path.parents:
        s = directory.lstat()
        require(s.st_uid == 0 and stat.S_ISDIR(s.st_mode) and not s.st_mode & 0o022,
                "untrusted provisioning directory")
    return path.read_bytes()


def pins(obj, provider="buildkite"):
    patterns = {
        "control_sha": SHA,
        "driver_sha256": r"[0-9a-f]{64}",
        "control_repository": r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
        "control_branch": r"[a-zA-Z0-9][a-zA-Z0-9_-]*",
        "github_repository_id": r"[1-9][0-9]*",
        "image": r"ghcr\.io/tmgleitsmann/excalidraw-validation@sha256:[0-9a-f]{64}"
    }
    if provider == "github":
        patterns["github_actor_id"] = r"[1-9][0-9]*"
    else:
        require(provider == "buildkite", "unexpected provider")
        patterns.update(buildkite_pipeline_id=UUID, buildkite_organization_slug=r"[a-z0-9]+(?:-[a-z0-9]+)*")
    require(type(obj) is dict and set(obj) == set(patterns) and
            all(match(pat, obj[key]) for key, pat in patterns.items()), "invalid pins")
    require(obj["control_repository"] == REPO and obj["github_repository_id"] == "1487433005"
            and obj["control_branch"] == "master", "unexpected control repository or branch")
    return obj


def github_pins(e):
    return pins({"control_sha": e.get("VALIDATION_CONTROL_SHA"), "driver_sha256": e.get("VALIDATION_DRIVER_SHA256"),
                 "image": e.get("VALIDATION_IMAGE"), "github_actor_id": e.get("VALIDATION_ACTOR_ID"),
                 "control_repository": REPO, "control_branch": "master", "github_repository_id": "1487433005"}, "github")


def identity(provider, e, p):
    control, branch = p["control_sha"], p["control_branch"]
    if provider == "github":
        ref = "refs/heads/" + branch
        require(e.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
                e.get("GITHUB_REPOSITORY") == p["control_repository"] and
                e.get("GITHUB_REPOSITORY_ID") == p["github_repository_id"] and
                e.get("GITHUB_ACTOR_ID") == p["github_actor_id"] and e.get("GITHUB_REF_PROTECTED") == "true" and
                e.get("RUNNER_ENVIRONMENT") == "github-hosted" and e.get("RUNNER_OS") == "Linux" and e.get("RUNNER_ARCH") == "X64" and
                e.get("GITHUB_REF") == ref and e.get("GITHUB_SHA") == control and
                e.get("GITHUB_WORKFLOW_SHA") == control and
                e.get("GITHUB_WORKFLOW_REF") == p["control_repository"] +
                "/.github/workflows/validate-candidate.yml@" + ref and
                e.get("GITHUB_JOB") == JOB and e.get("GITHUB_RUN_ATTEMPT") == "1" and
                match(r"[1-9][0-9]*", e.get("GITHUB_RUN_ID")), "unexpected Actions origin")
        return e["GITHUB_RUN_ID"]
    require(provider == "buildkite" and e.get("BUILDKITE_SOURCE") == "api" and
            e.get("BUILDKITE_REPO") in (ORIGIN, ORIGIN.removesuffix(".git"), f"git@github.com:{REPO}.git") and
            e.get("BUILDKITE_ORGANIZATION_SLUG") == p["buildkite_organization_slug"] and
            e.get("BUILDKITE_PIPELINE_ID") == p["buildkite_pipeline_id"] and
            e.get("BUILDKITE_COMMIT") == control and e.get("BUILDKITE_BRANCH") == branch and
            e.get("BUILDKITE_STEP_KEY") == JOB and e.get("BUILDKITE_RETRY_COUNT", "0") == "0" and
            match(UUID, e.get("BUILDKITE_BUILD_ID")) and
            not e.get("BUILDKITE_REBUILT_FROM_BUILD_ID"), "unexpected Buildkite origin")
    return e["BUILDKITE_BUILD_ID"]


def metadata():
    # The agent CLI authenticates via the current job. Only this trusted process
    # sees the host environment; Podman and Git receive separate clean envs.
    def get(*args):
        return sp.check_output([BK, "meta-data", *args], stderr=sp.DEVNULL, timeout=15).decode()
    keys = get("keys").splitlines()
    require(len(keys) == len(KEYS) and set(keys) == KEYS, "unexpected build metadata")
    return {key: get("get", key).removesuffix("\n") for key in KEYS}


def git_env(home):
    return {"PATH": "/usr/bin:/bin", "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C", "GIT_ALLOW_PROTOCOL": "https"}


def git(args, cwd, env, timeout=120):
    return sp.check_output([GIT, "-c", "core.hooksPath=/dev/null", "-c",
                            "http.followRedirects=false", *args], cwd=cwd, env=env,
                           stdin=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout)


def fetch(temp, sha, control, origin=ORIGIN, env=None):
    work = temp / "objects.git"
    env = git_env(temp) if env is None else env
    git(["init", "--bare", "--template=", str(work)], temp, env)
    refs = git(["ls-remote", "--heads", origin, "refs/heads/droid/*"], work, env).splitlines()
    tips = [ref.split(b"\t", 1)[1].decode("ascii") for ref in refs if ref.startswith(sha.encode() + b"\t")]
    require(len(tips) == 1 and match(r"refs/heads/droid/[a-zA-Z0-9_-]+", tips[0]), "candidate ref absent or ambiguous")
    require(control != sha, "candidate cannot be control")
    git(["fetch", "--depth=64", "--no-tags", "--no-recurse-submodules", origin,
         tips[0] + ":refs/verify/candidate", "refs/heads/master:refs/verify/control"], work, env)
    require(git(["rev-parse", "--verify", "refs/verify/candidate^{commit}"], work, env).decode().strip() == sha,
            "candidate changed during fetch")
    require(git(["rev-parse", "--verify", "refs/verify/control^{commit}"], work, env).decode().strip() == control,
            "control branch changed")
    git(["merge-base", "--is-ancestor", control, sha], work, env)
    changed = git(["diff", "--name-only", "-z", "--no-renames", control, sha], work, env).split(b"\0")[:-1]
    # Pilot changes are app/package source and tests only, never runner inputs.
    require(changed and all(re.fullmatch(rb"(packages|excalidraw-app)/[^\0]+\.(tsx?|css|scss)", path)
                            and not any(part.startswith(b".") for part in path.split(b"/"))
                            and not re.search(rb"(^|/)(vitest|vite|eslint|tsconfig|setupTests)(\.|/)", path)
                            for path in changed), "candidate changed control, configuration or out-of-scope files")
    return work


def snapshot(repo, sha, test_path, archive, env):
    # Never check out repository content on the runner or honor export-ignore,
    # smudge filters, symlinks, hooks or submodules. Send ordinary blobs only.
    rows = git(["ls-tree", "-rlz", "--full-tree", sha], repo, env).split(b"\0")[:-1]
    require(0 < len(rows) <= 12000, "tree limit")
    files, total = [], 0
    for row in rows:
        info, path = row.split(b"\t", 1)
        mode, kind, oid, size = info.split()
        name = path.decode("utf-8")
        require(kind == b"blob" and mode in (b"100644", b"100755") and
                not any(s in ("", ".", "..") or s.casefold() == ".git" for s in name.split("/")) and
                not any(ord(c) < 32 or ord(c) == 127 or c == "\\" for c in name) and
                len(name.encode()) <= 1024, "unsafe tree entry")
        n = int(size)
        total += n
        require(0 <= n <= MAX_BLOB and total <= MAX_TOTAL, "blob size limit")
        files.append((name, oid, n, mode))
    require(test_path in {f[0] for f in files}, "focused regression absent")
    # Batch blob reads to avoid per-file Git processes and preserve exact bytes.
    with tempfile.TemporaryFile() as queries:
        queries.write(b"".join(oid + b"\n" for _, oid, _, _ in files))
        queries.seek(0)
        with sp.Popen([GIT, "cat-file", "--batch"], cwd=repo, env=env, stdin=queries,
                      stdout=sp.PIPE, stderr=sp.DEVNULL) as blobs:
            try:
                with tarfile.open(archive, "w") as tar:
                    for name, oid, n, mode in files:
                        require(blobs.stdout.readline() == oid + b" blob " + str(n).encode() + b"\n",
                                "object identity mismatch")
                        header = tarfile.TarInfo(name)
                        header.mode = 0o755 if mode == b"100755" else 0o644
                        header.size = n
                        tar.addfile(header, blobs.stdout)
                        require(blobs.stdout.read(1) == b"\n", "object framing mismatch")
                require(blobs.wait(timeout=15) == 0, "object export failed")
            finally:
                if blobs.poll() is None:
                    blobs.kill()


def sandbox_argv(image, test_path, case_sha256):
    return [PODMAN, "create", "--pull=never", "--network=none", "--http-proxy=false",
            "--read-only", "--read-only-tmpfs=false", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--user=10001:10001", "--pid=private",
            "--ipc=private", "--cgroupns=private", "--pids-limit=512", "--memory=10g", "--memory-swap=10g",
            "--cpus=4", "--ulimit=nofile=2048:2048", "--timeout=3000",
            "--tmpfs=/work:rw,nosuid,nodev,size=6g,mode=0700,uid=10001,gid=10001",
            "--tmpfs=/tmp:rw,nosuid,nodev,size=512m,mode=1777", "--image-volume=ignore",
            "--entrypoint=/opt/validate/stages.sh", "-i", image, test_path, case_sha256]


def check_container(obj):
    h = obj["HostConfig"]
    require(h["NetworkMode"] == "none" and h["Privileged"] is False and h["ReadonlyRootfs"] is True
            and not h.get("Binds") and not h.get("Devices") and not h.get("VolumesFrom")
            and "no-new-privileges" in (h.get("SecurityOpt") or [])
            and all(m["Type"] == "tmpfs" and m["Destination"] in ("/tmp", "/work") for m in obj["Mounts"]),
            "unexpected host mounts or privileges")
    require(all(item.partition("=")[0] in {"PATH", "HOME", "HOSTNAME", "TERM", "container", "LANG",
                                           "NODE_VERSION", "YARN_VERSION"} for item in obj["Config"]["Env"]),
            "unexpected container environment")


def runtime(p, env, provider):
    # Tests never get credentials. GitHub pulls a single public, independently
    # verified image digest; Buildkite must have that same digest preloaded.
    info = json.loads(sp.check_output([PODMAN, "info", "--format=json"], env=env, stderr=sp.DEVNULL, timeout=30))
    host = info["host"]
    require(host["security"]["rootless"] is True and host["security"]["seccompEnabled"] is True
            and host["cgroupVersion"] == "v2" and {"pids", "memory", "cpu"} <= set(host["cgroupControllers"]),
            "rootless isolation unavailable")
    if provider == "github":
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as auth:
            auth.write('{"auths":{}}'); auth.flush()
            sp.run([PODMAN, "pull", "--authfile", auth.name, "--tls-verify=true", p["image"]],
                   env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=420, check=True)
    repo_digests = json.loads(sp.check_output([PODMAN, "image", "inspect", "--format", "{{json .RepoDigests}}",
                                               p["image"]], env=env, stderr=sp.DEVNULL, timeout=30))
    require(p["image"] in repo_digests, "local image differs from approved digest")


def validate(req, p, provider):
    # Use a disposable non-root account and local rootless Podman, not a daemon
    # socket, on a single-use VM. The host policy disallows implicit mounts.
    require(os.getuid() != 0, "non-root validation account required")
    home = Path.home()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "XDG_RUNTIME_DIR": f"/run/user/{os.getuid()}"}
    require(req["candidate_sha"] != p["control_sha"], "candidate cannot equal control")
    runtime(p, env, provider)
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        repo = fetch(tmp, req["candidate_sha"], p["control_sha"])
        added = git(["diff", "--diff-filter=A", "--no-renames", "--name-only", "-z",
                     p["control_sha"], req["candidate_sha"]], repo, git_env(tmp)).split(b"\0")
        require(req["test_path"].encode() in added, "focused regression is not new on this candidate")
        tar = tmp / "source.tar"
        snapshot(repo, req["candidate_sha"], req["test_path"], tar, git_env(tmp))
        cid = sp.check_output(sandbox_argv(p["image"], req["test_path"], req["case_sha256"]),
                              env=env, stdin=sp.DEVNULL, stderr=sp.DEVNULL, timeout=30).decode().strip()
        require(match(r"[0-9a-f]{64}", cid), "invalid container identity")
        try:
            obj, = json.loads(sp.check_output([PODMAN, "container", "inspect", cid], env=env,
                                               stderr=sp.DEVNULL, timeout=30))
            check_container(obj)
            with tar.open("rb") as source:
                sp.run([PODMAN, "start", "--attach", "--interactive", cid], env=env, stdin=source,
                       stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=3060, check=True)
            state, = json.loads(sp.check_output([PODMAN, "container", "inspect", cid],
                                                 env=env, stderr=sp.DEVNULL, timeout=30))
            require(state["State"]["Status"] == "exited" and state["State"]["ExitCode"] == 0
                    and not state["State"]["OOMKilled"], "validation did not exit cleanly")
        finally:
            sp.run([PODMAN, "rm", "--force", cid], env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL,
                   stderr=sp.DEVNULL, timeout=30, check=True)


def receipt(provider, run_id, req, p):
    return {"schema": 2, **req, "provider": provider, "run_id": run_id, "job": JOB,
            "repository": REPO, "control_sha": p["control_sha"], "conclusion": "success"}


def main(args):
    require(args in (["github"], ["buildkite"], ["buildkite-checkout"]), "unsupported invocation")
    provider = args[0].removesuffix("-checkout")
    p = github_pins(os.environ) if provider == "github" else pins(strict_json(root_file(POLICY)))
    driver = Path(__file__).read_bytes() if provider == "github" else root_file(Path(__file__))
    require(hashlib.sha256(driver).hexdigest() == p["driver_sha256"],
            "installed driver differs from provisioning pin")
    run_id = identity(provider, os.environ, p)
    if args == ["buildkite-checkout"]:
        return
    if provider == "github":
        event = strict_json(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
        req = request(event["inputs"])
    else:
        req = request(metadata())
    validate(req, p, provider)
    print("VALIDATION_RESULT " + json.dumps(receipt(provider, run_id, req, p), separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Blocked as err:
        sys.exit(f"Validation blocked: {err}")
    except Exception:
        sys.exit("Validation failed; no successful receipt")
