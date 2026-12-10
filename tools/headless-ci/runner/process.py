"""Constrain the native process and discard all output except one valid proposal."""
import json
import os
import resource
import signal
import subprocess
import tempfile

OUTPUT_LIMIT = 16 * 1024
ENVELOPE_LIMIT = 64 * 1024
TIMEOUT = 110


class Unavailable(Exception):
    pass


def require(ok):
    if not ok:
        raise Unavailable()


def restrictions(model):
    return {
        "hooks": {"hooksDisabled": True}, "strictEnabledPlugins": True,
        "strictKnownMarketplaces": [], "mcpPolicy": {"allowlist": []},
        "cloudSessionSync": False, "allowSessionTitleInMetadata": False,
        "modelPolicy": {"allowedModelIds": [model], "allowCustomModels": False},
        "sandbox": {"enabled": True, "mode": "per-command", "filesystem": {
            "denyRead": ["/bin", "/control", "/dev", "/etc", "/home", "/lib",
                         "/lib64", "/opt", "/proc", "/sys", "/tmp", "/usr"],
            "denyWrite": ["/"],
        }},
    }


def unique(items):
    result = {}
    for key, value in items:
        require(key not in result)
        result[key] = value
    return result


def object_json(data):
    obj = json.loads(data, object_pairs_hook=unique,
                     parse_constant=lambda _: require(False))
    require(type(obj) is dict)
    return obj


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (ENVELOPE_LIMIT + 1, ENVELOPE_LIMIT + 1))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))


def capture(argv, key, timeout=TIMEOUT):
    with tempfile.TemporaryFile() as output:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=output,
                                stderr=subprocess.DEVNULL, env={}, cwd="/", close_fds=True,
                                start_new_session=True, preexec_fn=limits)
        try:
            proc.communicate(key + b"\n", timeout=timeout)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        require(proc.returncode == 0 and 0 < output.tell() <= ENVELOPE_LIMIT)
        output.seek(0)
        envelope = object_json(output.read(ENVELOPE_LIMIT))
    require(envelope.get("type") == "result" and envelope.get("subtype") == "success"
            and envelope.get("is_error") is False and type(envelope.get("result")) is str)
    obj = object_json(envelope["result"])
    require(set(obj) == {"findings"} and type(obj["findings"]) is list and obj["findings"])
    result = (json.dumps(obj, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode("ascii")
    require(len(result) <= OUTPUT_LIMIT and key not in result)
    return result
