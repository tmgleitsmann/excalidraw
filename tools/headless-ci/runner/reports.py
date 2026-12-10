"""Validate source-bound advisory output, independently of the private provider adapters."""
import hashlib
import json
import re
import subprocess

SECRET = re.compile(
    r"https?://|-----BEGIN|[\w.%+~-]+@[\w.-]+\.[A-Za-z]{2,}|"
    r"\b(?:gh[pousr]_|github_pat_|sk-[A-Za-z0-9]|xox[baprs]-|AKIA|ASIA|eyJ[\w-]{6}|"
    r"bkua_|bkra_|bkoa_|bkab_|fk-|droid[_-]key)|"
    r"\b(?:bearer|authorization|passwd|password|credentials?|api[_-]?key|secrets?|tokens?)\b|"
    r"(?:/home/|/Users/|/proc/|file://|169\.254\.169\.254)|[A-Za-z0-9_+/=-]{42,}", re.I
)

class Rejected(ValueError):
    pass


def require(condition):
    if not condition:
        raise Rejected("invalid data")


def encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def phrase(s):
    require(type(s) is str and 1 <= len(s) <= 700 and s == s.strip() and s.isprintable())
    require(not SECRET.search(s) and not re.search(r"(?i)www\.", s))
    require(not any(x in s for x in ("```", "<", ">")) and not s.startswith(("diff --git", "@@ ")))
    return s


def validate_proposal(proposal, packet):
    require(type(proposal) is dict and set(proposal) == {"findings"})
    proposed = proposal["findings"]
    expected = {a["id"]: a["run_id"] for a in packet["failures"]}
    sources = {s["id"]: s for s in packet["sources"]}
    runs = {r["id"]: r for r in packet["runs"]}
    require(type(proposed) is list and len(proposed) == len(expected) > 0)
    seen, result = set(), []
    for item in proposed:
        require(type(item) is dict and set(item) == {
            "run_id", "failure_id", "confidence", "hypothesis", "alternative_or_limit", "next_check", "citations"})
        rid, aid = item["run_id"], item["failure_id"]
        require(type(rid) is str and type(aid) is str and rid in runs and expected.get(aid) == rid and aid not in seen)
        seen.add(aid)
        confidence = item["confidence"]
        require(confidence in ("likely", "possible", "indeterminate"))
        cs = item["citations"]
        require(type(cs) is list and len(cs) <= 8)
        if confidence == "indeterminate":
            require(item["hypothesis"] is None)
        else:
            require(cs and phrase(item["hypothesis"]))
        refs, unique = [], set()
        for ref in cs:
            require(type(ref) is dict and set(ref) == {"source_id", "line"} and type(ref["source_id"]) is str)
            sid, line = ref["source_id"], ref["line"]
            s = sources.get(sid)
            require(s and s["run_id"] == rid and type(line) is int and
                    s["start_line"] <= line <= s["end_line"] and (sid, line) not in unique)
            unique.add((sid, line))
            refs.append({**ref, "path": s["path"], "blob_sha": s["blob_sha"], "tested_sha": runs[rid]["tested_sha"]})
        result.append({**item, "alternative_or_limit": phrase(item["alternative_or_limit"]),
                       "next_check": phrase(item["next_check"]), "citations": refs})
    return result


def report(packet, invoke, *, offline):
    result = {
        "version": 1, "mode": "offline-simulation" if offline else "isolated-runner",
        "authority": "advisory", "repository": packet["repository"], "pr": packet["pr"],
        "head_sha": packet["head_sha"], "runs": packet["runs"], "observed": packet["failures"],
        "findings": [], "evidence_sha256": hashlib.sha256(encode(packet)).hexdigest(),
    }
    supported_ids = {s["run_id"] for s in packet["sources"]}
    missing = [{"run_id": a["run_id"], "failure_id": a["id"], "confidence": "indeterminate",
                "hypothesis": None, "alternative_or_limit": "No verified source excerpt for this run.",
                "next_check": "Verify a source excerpt at the tested checkout.", "citations": []}
               for a in packet["failures"] if a["run_id"] not in supported_ids]
    if not supported_ids:
        return {**result, "findings": missing, "diagnosis": "indeterminate", "reason": "no tested source supplied"}
    supported = {**packet, "runs": [r for r in packet["runs"] if r["id"] in supported_ids],
                 "failures": [a for a in packet["failures"] if a["run_id"] in supported_ids]}
    try:
        findings = validate_proposal(invoke(supported), supported) + missing
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, RecursionError):
        return {**result, "diagnosis": "unavailable", "reason": "runner unavailable or invalid proposal"}
    return {**result, "findings": findings,
            "diagnosis": "indeterminate" if all(f["confidence"] == "indeterminate" for f in findings) else "explained"}
