"""Synthetic data only. No model or provider submission."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hosted as h


def packet():
    return {"version": 1, "repository": "tmgleitsmann/excalidraw", "pr": 1, "head_sha": "a"*40,
            "runs": [{"id": "R1", "provider": "github", "tested_sha": "b"*40, "run_url": "synthetic"}],
            "failures": [{"id": "A1", "run_id": "R1", "kind": "assertion", "suite": "case.test.ts",
                          "test_name": "préserve les centres", "inputs": [-1], "expected": 0, "actual": -1}],
            "sources": [{"id": "S1", "run_id": "R1", "blob_sha": "c"*40, "start_line": 4, "end_line": 4,
                         "path": "src/math.ts", "excerpt": "return x;"}]}


def auth(p):
    return {"version": 1, "purpose": "verified-test-diagnosis", "model": "gpt-5.4",
            "reasoning_effort": "high", "not_after": 600,
            "coordinator_evidence_sha256": h.wire.digest(h.reports.encode(p)),
            "wire_packet_sha256": h.wire.digest(h.wire.encode(p))}


class Hosted(unittest.TestCase):
    def files(self, p, a):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        work = Path(temp.name)
        for name, data in (("packet", p), ("authority", a)):
            h.wire.save(work/(name+".json"), h.wire.encode(data))
        return work

    def test_nonascii_signed_report_allows_exactly_one_call(self):
        p = packet()
        a = auth(p)
        self.assertEqual(a["coordinator_evidence_sha256"], "3ea266288bd5d06e8be23b3a52b2c64a7c4f8d94740b849d9799c85b9f392634")
        self.assertEqual(a["coordinator_evidence_sha256"], a["wire_packet_sha256"])
        w = self.files(p, a)
        fn = Mock(return_value={"findings":[{"run_id":"R1", "failure_id":"A1", "confidence":"possible",
                    "hypothesis":"The code may return the input unchanged.", "alternative_or_limit":"One input.",
                    "next_check":"Test a distinct input.", "citations":[{"source_id":"S1","line":4}]}]})
        h.diagnose(w, 500, fn)
        report = json.loads((w/"result.json").read_bytes())
        self.assertEqual(report["evidence_sha256"], a["coordinator_evidence_sha256"])
        self.assertEqual(report["findings"][0]["citations"][0]["tested_sha"], p["runs"][0]["tested_sha"])
        self.assertEqual(report["observed"], p["failures"])
        self.assertEqual((w/"result.json").stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            h.diagnose(w, 510, fn)
        fn.assert_called_once()

    def test_authority_and_freshness_are_not_advisory(self):
        p, a = packet(), auth(packet())
        utf8 = hashlib.sha256(json.dumps(p, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
        self.assertNotEqual(utf8, a["wire_packet_sha256"])
        for field, value in (("not_after", 500), ("not_after", 801), ("model", "other"),
                             ("reasoning_effort", "low"), ("purpose", "read"), ("extra", True),
                             ("wire_packet_sha256", utf8), ("coordinator_evidence_sha256", utf8)):
            w = self.files(p, {**a, field:value})
            fn = Mock()
            with self.subTest(field=field), self.assertRaises(ValueError):
                h.diagnose(w, 500, fn)
            fn.assert_not_called()
            self.assertFalse((w/"consumed").exists())

    def test_no_named_failure_or_no_source(self):
        p = packet()
        p["failures"] = []
        fn = Mock()
        with self.assertRaises(ValueError):
            h.diagnose(self.files(p, auth(p)), 500, fn)
        p = packet()
        p["sources"] = []
        w = self.files(p, auth(p))
        h.diagnose(w, 500, fn)
        self.assertEqual(json.loads((w/"result.json").read_bytes())["diagnosis"], "indeterminate")
        fn.assert_not_called()

    def test_invalid_output_keeps_facts_only(self):
        p = packet()
        fn = Mock(return_value={"findings":[{"confidence":"certain"}]})
        w = self.files(p, auth(p))
        h.diagnose(w, 500, fn)
        report = json.loads((w/"result.json").read_bytes())
        self.assertEqual((report["diagnosis"], report["observed"], report["findings"]),
                         ("unavailable", p["failures"], []))

    def test_production_entrypoint_without_credential_is_facts_only(self):
        p = packet()
        w = self.files(p, {**auth(p), "not_after": int(time.time()) + 120})
        env = dict(PATH="/usr/bin:/bin", HEADLESS_WORK=str(w), GITHUB_EVENT_NAME="workflow_dispatch",
                   GITHUB_REF_PROTECTED="true", GITHUB_RUN_ATTEMPT="1", GITHUB_REPOSITORY_ID="1487433005",
                   GITHUB_REF="refs/heads/master", GITHUB_SHA="2"*40, GITHUB_WORKFLOW_SHA="2"*40)
        control = Path(__file__).resolve().parent/"hosted.py"
        proc = subprocess.run([sys.executable, "-IB", str(control), "diagnose"], capture_output=True, env=env)
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, b"", b""))
        report = json.loads((w/"result.json").read_bytes())
        self.assertEqual((report["diagnosis"], report["findings"], report["observed"]), ("unavailable", [], p["failures"]))
        self.assertFalse((w/"model-input.json").exists())

    def test_mixed_projection_does_not_leak_sourceless_run_to_model(self):
        p = packet()
        p["runs"].append({**p["runs"][0], "provider":"buildkite", "id":"R2", "tested_sha":p["head_sha"]})
        p["failures"].append({**p["failures"][0], "id":"A2", "run_id":"R2"})
        w = self.files(p, auth(p))
        fn = Mock(side_effect=OSError("unavailable"))
        h.diagnose(w, 500, fn)
        self.assertEqual([r["id"] for r in fn.call_args.args[1]["runs"]], ["R1"])

    def test_sealed_controller_to_private_facts_only_result(self):
        import test_sealed_transport as transport_test
        fixture = transport_test.Sealed()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        p = packet()
        a = {**auth(p), "not_after":int(time.time())+200}
        fixture.publish_key()
        cid = h.wire.send_grant(fixture.api, transport_test.P, transport_test.N, fixture.rid,
                                p, a, fixture.home, fixture.fpr)
        grant = fixture.cli("carrier", cid, "grant.pgp")
        fixture.api.upload(cid, "headless-grant-"+str(fixture.rid), {"grant.pgp": grant})
        fixture.cli("receive", fixture.rid)
        from unittest.mock import patch
        with patch.dict("os.environ", clear=True):
            h.diagnose(fixture.work, int(time.time()))
        raw = fixture.cli("finish", fixture.rid, "result.pgp")
        fixture.api.upload(fixture.rid, "headless-result", {"result.pgp":raw})
        fixture.api.runs[fixture.rid].update(status="completed",conclusion="success")
        report = h.wire.read_result(fixture.api, transport_test.P, transport_test.N,
                                    fixture.rid, p, fixture.home, fixture.fpr)
        self.assertEqual(report["observed"], p["failures"])
        self.assertEqual((report["diagnosis"], report["findings"]), ("unavailable", []))
        self.assertNotIn(b"test_name", raw)
