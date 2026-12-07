"""Offline fixtures only. No contact with GitHub, Buildkite, registries or candidate code."""
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

import yaml  # PyYAML 6.0.3, tests only; never imported by the CI driver.

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


c = module("trusted_ci_driver", HERE / "validate.py")
build = module("trusted_ci_builder", HERE / "build-image.py")
P = {"control_sha": "b" * 40, "driver_sha256": hashlib.sha256((HERE/"validate.py").read_bytes()).hexdigest(),
     "control_repository": c.REPO, "control_branch": "master", "github_repository_id": "1487433005", "buildkite_organization_slug": "fixture",
     "buildkite_pipeline_id": "01234567-89ab-4def-8123-456789abcdef",
     "image": "ghcr.io/tmgleitsmann/excalidraw-validation@sha256:" + "c" * 64}
GP = {k:v for k,v in P.items() if not k.startswith("buildkite_")} | {"github_actor_id":"42"}
TEST = "packages/math/tests/sample.test.ts"
CASE_NAME = "geometry café  regression "
CASE = hashlib.sha256(CASE_NAME.encode("utf-8")).hexdigest()
REQ = {"candidate_sha": "a" * 40, "request_id": "0" * 32, "test_path": TEST, "case_sha256": CASE}
GH = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ID": "140", "GITHUB_RUN_ATTEMPT": "1",
      "GITHUB_WORKFLOW_SHA": P["control_sha"], "GITHUB_SHA": P["control_sha"], "GITHUB_JOB": c.JOB,
      "GITHUB_REPOSITORY_ID": "1487433005", "GITHUB_REPOSITORY": c.REPO, "GITHUB_REF": "refs/heads/master",
      "GITHUB_REF_PROTECTED": "true", "GITHUB_ACTOR_ID":"42", "RUNNER_ENVIRONMENT":"github-hosted",
      "RUNNER_OS":"Linux", "RUNNER_ARCH":"X64",
      "GITHUB_WORKFLOW_REF": c.REPO+"/.github/workflows/validate-candidate.yml@refs/heads/master"}
BK = {"BUILDKITE_SOURCE": "api", "BUILDKITE_BUILD_ID": "12345678-1234-4abc-8123-123456789abc",
      "BUILDKITE_BRANCH": "master", "BUILDKITE_REPO": c.ORIGIN, "BUILDKITE_COMMIT": P["control_sha"], "BUILDKITE_STEP_KEY": c.JOB,
      "BUILDKITE_PIPELINE_ID": P["buildkite_pipeline_id"], "BUILDKITE_ORGANIZATION_SLUG": "fixture"}


class Contract(unittest.TestCase):
    def test_configs_parse_and_do_not_substitute_inputs_into_commands(self):
        contract = json.loads((HERE / "contract.json").read_text())
        self.assertEqual(contract["version"], 2)
        self.assertEqual(contract["repository_id"], GH["GITHUB_REPOSITORY_ID"])
        self.assertEqual(contract["control_ref"], GH["GITHUB_REF"])
        self.assertEqual(contract["receipt"]["schema"], 2)
        self.assertEqual(set(contract["inputs"]), set(REQ))
        gh = yaml.safe_load((ROOT / contract["github"]["workflow"]).read_text())
        if True in gh:  # PyYAML 1.1 recognizes unquoted "on" as true.
            gh["on"] = gh.pop(True)
        self.assertEqual(set(gh["on"]), {"workflow_dispatch"})
        self.assertEqual(set(gh["on"]["workflow_dispatch"]["inputs"]), set(contract["inputs"]))
        self.assertEqual(gh["permissions"], {})
        self.assertEqual(gh["run-name"], "validate ${{ inputs.request_id }} ${{ inputs.candidate_sha }}")
        self.assertEqual(list(gh["jobs"]), [c.JOB])
        job = gh["jobs"][c.JOB]
        self.assertEqual(job["name"], c.JOB)
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        self.assertEqual(contract["github"]["runner"], "github-hosted " + job["runs-on"] + " Linux X64")
        self.assertEqual(set(job["steps"][0]), {"name", "run", "env", "shell"})
        self.assertEqual(len(job["steps"]), 1)
        step = job["steps"][0]
        self.assertNotIn("${{",step["run"])
        self.assertNotIn("inputs.",str(step["env"]))
        self.assertIn("VALIDATION_CONTROL_SHA}:.github/validation/validate.py", step["run"])
        self.assertIn("github.ref_protected", job["if"])
        bk = yaml.safe_load((ROOT / contract["buildkite"]["definition"]).read_text())
        self.assertEqual(list(bk), ["steps"])
        step, = bk["steps"]
        self.assertEqual(set(step), {"label", "key", "if", "agents", "timeout_in_minutes", "retry", "command"})
        self.assertEqual(step["key"], c.JOB)
        self.assertEqual(step["if"], "build.source == 'api'")
        self.assertEqual(step["command"], "/usr/bin/python3 -I /opt/ticket-validation/ci/validate.py buildkite")
        self.assertFalse(step["retry"]["manual"]["allowed"])
        for provider, run in [("github", "140"), ("buildkite", BK["BUILDKITE_BUILD_ID"])]:
            receipt = c.receipt(provider, run, REQ, P)
            self.assertEqual(receipt["schema"], 2)
            self.assertEqual(receipt["case_sha256"], CASE)
            self.assertEqual(set(receipt), set(contract["receipt"]["keys"]))
            self.assertEqual(receipt["repository"], contract["repository"])
            self.assertNotEqual(receipt["control_sha"], receipt["candidate_sha"])

    def test_bad_inputs_and_pins_fail_closed(self):
        self.assertEqual(c.request(REQ), REQ)
        self.assertEqual(c.pins(P), P)
        for bad in [{k: v for k, v in REQ.items() if k != "case_sha256"}, {**REQ, "schema": 1},
                    {**REQ, "case_sha256": CASE.upper()}, {**REQ, "case_sha256": CASE+"\n"},
                    {**REQ, "case_sha256": CASE[:-1]}, {**REQ, "case_sha256": "x"*64},
                    {**REQ, "repository": "elsewhere"}, {**REQ, "request_id": "J"*32},
                    {**REQ, "candidate_sha": "HEAD"}, {**REQ, "test_path": TEST+"\n"},
                    {**REQ, "test_path": "packages/../outside.test.ts"},
                    {**REQ, "test_path": "--help"}, {**REQ, "test_path": "/tmp/ok.test.ts"},
                    {**REQ, "test_path": "packages/$(date).test.ts"}, {}]:
            with self.subTest(bad=bad), self.assertRaises(c.Blocked):
                c.request(bad)
        for bad in [{**P, "image": "example.invalid/tool:latest"},
                    {**P, "control_repository": "other/control"}, {**P, "control_branch":"main"},
                    {**P, "github_repository_id":"42"}, {**P, "secret": "no"}]:
            with self.assertRaises(c.Blocked):
                c.pins(bad)
        with self.assertRaises(c.Blocked):
            c.strict_json('{"request_id":1,"request_id":2}')

    def test_provider_auth_context_and_attempts(self):
        self.assertEqual(c.identity("github", GH, GP), "140")
        self.assertEqual(c.identity("buildkite", BK, P), BK["BUILDKITE_BUILD_ID"])
        for key, value in GH.items():
            with self.subTest(key=key), self.assertRaises(c.Blocked):
                c.identity("github", {**GH, key: value+"x"}, GP)
        for key, value in BK.items():
            with self.subTest(key=key), self.assertRaises(c.Blocked):
                c.identity("buildkite", {**BK, key: value+"x"}, P)
        for extra in [{"BUILDKITE_REBUILT_FROM_BUILD_ID": BK["BUILDKITE_BUILD_ID"]},
                      {"BUILDKITE_RETRY_COUNT": "1"}]:
            with self.assertRaises(c.Blocked):
                c.identity("buildkite", {**BK, **extra}, P)

    def test_buildkite_api_creation_metadata_not_build_environment(self):
        def response(args, **_):
            self.assertEqual(args[1], "meta-data")
            return (("\n".join(REQ) if args[2] == "keys" else REQ[args[3]]) + "\n").encode()
        with mock.patch.object(c.sp, "check_output", side_effect=response):
            self.assertEqual(c.metadata(), REQ)
        with mock.patch.object(c.sp, "check_output", return_value=b"candidate_sha\ntest_path\nrequest_id\nother\n"):
            with self.assertRaises(c.Blocked):
                c.metadata()

    def test_both_entrypoints_publish_only_after_success(self):
        # Exercise entry points with their native input shape and real receipt.
        with tempfile.TemporaryDirectory() as d:
            event = Path(d) / "event.json"
            event.write_text(json.dumps({"inputs": REQ}))
            body = (HERE/"validate.py").read_bytes()
            policy = json.dumps({**P, "driver_sha256": hashlib.sha256(body).hexdigest()}).encode()
            gh_pins={"VALIDATION_CONTROL_SHA":P["control_sha"], "VALIDATION_DRIVER_SHA256":P["driver_sha256"],
                     "VALIDATION_ACTOR_ID":"42","VALIDATION_IMAGE":P["image"]}
            for provider, ctx in [("github", {**GH, **gh_pins,"GITHUB_EVENT_PATH": str(event)}), ("buildkite", BK)]:
                for success in (True, False):
                    buf = io.StringIO()
                    with mock.patch.dict(os.environ, ctx, clear=True), mock.patch.object(
                        c, "root_file", side_effect=(policy, body)), mock.patch.object(
                        c, "metadata", return_value=REQ), mock.patch.object(
                        c, "validate", side_effect=None if success else c.Blocked("fixture failed")
                    ) as validate, contextlib.redirect_stdout(buf):
                        if success:
                            c.main([provider])
                            marker, payload = buf.getvalue().strip().split(" ", 1)
                            self.assertEqual(marker, "VALIDATION_RESULT")
                            self.assertEqual(json.loads(payload)["provider"], provider)
                            self.assertEqual(json.loads(payload)["candidate_sha"], REQ["candidate_sha"])
                        else:
                            with self.assertRaises(c.Blocked):
                                c.main([provider])
                            self.assertEqual(buf.getvalue(), "")
                        self.assertEqual(validate.call_args.args[0], REQ)

    def test_container_is_networkless_and_has_no_host_mount_or_inherited_env(self):
        argv = c.sandbox_argv(P["image"], TEST, CASE)
        for x in ["--pull=never", "--network=none", "--read-only", "--user=10001:10001",
                  "--cap-drop=ALL", "--security-opt=no-new-privileges", "--http-proxy=false",
                  "--image-volume=ignore", "--pid=private", "--ipc=private", "--timeout=3000"]:
            self.assertIn(x, argv)
        for x in ["--privileged", "--mount", "--volume", "-v", "--env", "-e", "--device", "--secret"]:
            self.assertNotIn(x, argv)
        self.assertEqual(argv[-3:], [P["image"], TEST, CASE])
        self.assertEqual(c.git_env(Path("/tmp/example"))["GIT_ALLOW_PROTOCOL"], "https")

    def test_pnpm_integrity_matches_published_package(self):
        self.assertEqual(base64.b64encode(bytes.fromhex(build.PNPM_SHA512)).decode(),
                         "lIMzh+NdUD6K0QEEF83rgsEg5+abr98KnbBpBRW+rnFZJ0Vx5pK5arwqCF01Zv7FQ4Gv2Xj2X2SoU2Lf1+EI9w==")


class GitFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.env = {**c.git_env(self.root), "GIT_ALLOW_PROTOCOL": "file"}
        self.git("init", "--template=")
        (self.source / ".gitattributes").write_text("*.ts export-ignore\n")
        staged = self.source / ".github/validation/validate.py"
        staged.parent.mkdir(parents=True)
        shutil.copyfile(HERE/"validate.py", staged)
        self.git("add", ".")
        self.base = self.object_commit("")
        self.git("update-ref","refs/heads/master",self.base)
        path = self.source / TEST
        path.parent.mkdir(parents=True)
        path.write_text("harmless offline fixture\n")

    def git(self, *args, data=b""):
        return subprocess.run(["/usr/bin/git", *args], cwd=self.source, env=self.env,
                              check=True, input=data, capture_output=True).stdout.strip().decode()

    def object_commit(self, parent):
        tree = self.git("write-tree")
        # Literal synthetic object, independent of the user's Git identity.
        body = f"tree {tree}\n{parent}author Fixture <fixture@example.invalid> 1 +0000\ncommitter Fixture <fixture@example.invalid> 1 +0000\n\nfixture\n"
        return self.git("hash-object", "-t", "commit", "-w", "--stdin", data=body.encode())

    def fixture_commit(self):
        self.git("add", ".")
        sha = self.object_commit("parent "+self.base+"\n")
        self.git("update-ref", "refs/heads/droid/fixture", sha)
        return sha

    def test_branch_fetch_and_archive_exact_bytes_not_export_filters(self):
        sha = self.fixture_commit()
        repo = c.fetch(self.root, sha, self.base, origin=str(self.source), env=self.env)
        out = self.root / "source.tar"
        c.snapshot(repo, sha, TEST, out, self.env)
        with tarfile.open(out) as t:
            self.assertEqual(t.extractfile(TEST).read(), (self.source / TEST).read_bytes())
            self.assertTrue(all(i.isfile() for i in t))
            self.assertNotIn(".git", t.getnames())
        with self.assertRaises(c.Blocked):
            c.snapshot(repo, sha, "packages/missing.test.ts", out, self.env)

    def test_ref_moved_or_ambiguous_rejected(self):
        sha = self.fixture_commit()
        with self.assertRaises(c.Blocked):
            c.fetch(self.root, "a"*40, self.base, origin=str(self.source), env=self.env)
        self.git("update-ref", "refs/heads/droid/also", sha)
        with self.assertRaises(c.Blocked):
            c.fetch(self.root, sha, self.base, origin=str(self.source), env=self.env)

    def runtime_double(self):
        tool = self.root / "runtime-double"
        tool.write_text(
            "#!/usr/bin/python3\nimport os, sys, tarfile, json\n"
            "assert set(os.environ) <= {'PATH','HOME','XDG_RUNTIME_DIR','LC_CTYPE'}\n"
            "if sys.argv[1]=='info': print(json.dumps({'host':{'security':{'rootless':True,'seccompEnabled':True},"
            "'cgroupVersion':'v2','cgroupControllers':['cpu','pids','memory']}}))\n"
            "elif sys.argv[1]=='pull': assert '--authfile' in sys.argv\n"
            f"elif sys.argv[1:3]==['image','inspect']: print(json.dumps([{P['image']!r}]))\n"
            "elif sys.argv[1]=='create':\n"
            " assert '--network=none' in sys.argv and '--pull=never' in sys.argv\n"
            f" assert sys.argv[-2:]==[{TEST!r},{CASE!r}]; print('d'*64)\n"
            "elif sys.argv[1:3]==['container','inspect']:\n"
            " print(json.dumps([{'HostConfig':{'NetworkMode':'none','Privileged':False,'ReadonlyRootfs':True,'SecurityOpt':['no-new-privileges']},"
            "'Mounts':[],'Config':{'Env':['PATH=/bin']},'State':{'Status':'exited','ExitCode':0,'OOMKilled':False}}]))\n"
            "elif sys.argv[1]=='start':\n"
            " with tarfile.open(fileobj=sys.stdin.buffer,mode='r|') as t:\n"
            f"  assert any(i.name == {TEST!r} and t.extractfile(i).read() == b'harmless offline fixture\\n' for i in t)\n"
            " print('VALIDATION_RESULT not-a-receipt')\n"
            "elif sys.argv[1]!='rm': sys.exit(2)\n")
        tool.chmod(0o755)
        return tool

    def test_host_driver_streams_verified_git_bytes_and_scrubs_process_environment(self):
        sha = self.fixture_commit()
        tool = self.runtime_double()
        real_fetch = c.fetch
        with mock.patch.object(c.os, "getuid", return_value=10001), \
                mock.patch.object(c, "PODMAN", str(tool)), \
                mock.patch.dict(os.environ, {"BUILDKITE_AGENT_ACCESS_TOKEN": "fixture-sentinel", "GITHUB_TOKEN": "fixture-sentinel"}), \
                mock.patch.object(c, "fetch", side_effect=lambda tmp, x, b: real_fetch(tmp, x, b, str(self.source), self.env)):
            c.validate({**REQ, "candidate_sha": sha}, {**P, "control_sha":self.base}, "buildkite")
            tool.write_text("#!/bin/sh\nexit 7\n")
            with self.assertRaises(subprocess.CalledProcessError):
                c.validate({**REQ, "candidate_sha": sha}, {**P, "control_sha":self.base}, "github")

    def test_symlink_rejected_before_unpacking(self):
        (self.source / "link").symlink_to("never-follow")
        sha = self.fixture_commit()
        with self.assertRaises(c.Blocked):
            c.snapshot(self.source, sha, TEST, self.root / "x.tar", self.env)

    def test_modified_preexisting_focused_test_is_not_a_new_regression(self):
        self.base = self.fixture_commit()
        self.git("update-ref", "refs/heads/master", self.base)
        (self.source / TEST).write_text("modified existing fixture\n")
        sha = self.fixture_commit()
        real_fetch = c.fetch
        with mock.patch.object(c.os, "getuid", return_value=10001), \
                mock.patch.object(c, "runtime"), \
                mock.patch.object(c, "fetch", side_effect=lambda t, s, b: real_fetch(t,s,b,str(self.source),self.env)):
            with self.assertRaisesRegex(c.Blocked, "focused regression is not new"):
                c.validate({**REQ, "candidate_sha":sha}, {**P, "control_sha":self.base}, "github")

    def test_unrelated_head_control_changes_and_stale_base_rejected(self):
        sha = self.fixture_commit()
        with self.assertRaises(c.Blocked):
            c.fetch(self.root, sha, sha, str(self.source), self.env)
        with self.assertRaises(c.Blocked):
            c.fetch(self.root, sha, "a"*40, str(self.source), self.env)
        self.git("update-ref","refs/heads/droid/fixture",self.object_commit(""))
        with self.assertRaises(subprocess.CalledProcessError):
            c.fetch(self.root, self.git("rev-parse","refs/heads/droid/fixture"), self.base, str(self.source), self.env)
        (self.source/".github/validation/validate.py").write_text("changed")
        sha = self.fixture_commit()
        fresh = self.root/"fresh"
        fresh.mkdir()
        with self.assertRaisesRegex(c.Blocked, "out-of-scope"):
            c.fetch(fresh, sha, self.base, str(self.source), self.env)

    def test_hosted_bootstrap_invokes_fetched_verified_driver(self):
        # Replay the real workflow shell and the exact control Git blob. Only
        # the transports and OCI runtime are replaced; no remote CI runs here.
        sha = self.fixture_commit()
        event = self.root/"event.json"
        event.write_text(json.dumps({"inputs":{**REQ,"candidate_sha":sha}}))
        workflow = yaml.safe_load((ROOT/".github/workflows/validate-candidate.yml").read_text())
        script = workflow["jobs"][c.JOB]["steps"][0]["run"]
        shim = self.root/"fixture_boundary.py"
        tool = self.runtime_double()
        shim.write_text(
          "import importlib.util,sys\nfrom pathlib import Path\n"
          "s=importlib.util.spec_from_file_location('job',sys.argv[1]); c=importlib.util.module_from_spec(s);s.loader.exec_module(c)\n"
          f"c.PODMAN={str(tool)!r}\n"
          "orig=c.fetch\n"
          f"c.fetch=lambda d,sha,control:orig(d,sha,control,{str(self.source)!r},dict(c.git_env(d),GIT_ALLOW_PROTOCOL='file'))\n"
          "c.main(['github'])\n")
        script = script.replace(c.ORIGIN,str(self.source)).replace("GIT_ALLOW_PROTOCOL=https","GIT_ALLOW_PROTOCOL=file")
        script = script.replace('/usr/bin/python3 -I "$d/validate.py" github',
                                f'/usr/bin/python3 -I "{shim}" "$d/validate.py"')
        env = dict(GH, PATH="/usr/bin:/bin", GITHUB_SHA=self.base, GITHUB_WORKFLOW_SHA=self.base,
                   VALIDATION_CONTROL_SHA=self.base, VALIDATION_DRIVER_SHA256=P["driver_sha256"],
                   VALIDATION_ACTOR_ID="42", VALIDATION_IMAGE=P["image"], GITHUB_EVENT_PATH=str(event))
        for override in ({}, {"GITHUB_REF_PROTECTED":"false"}, {"VALIDATION_CONTROL_SHA":"f"*40},
                         {"VALIDATION_DRIVER_SHA256":"0"*64}, {"GITHUB_REF":"refs/heads/droid/fixture"},
                         {"RUNNER_ENVIRONMENT":"self-hosted"}, {"VALIDATION_IMAGE":"untrusted:latest"}):
            with self.subTest(override=override):
                result = subprocess.run(["bash","--noprofile","--norc","-euo","pipefail","-c",script],
                                        env={**env,**override},capture_output=True,text=True)
                if override:
                    self.assertNotEqual(result.returncode,0)
                    self.assertNotIn("VALIDATION_RESULT ",result.stdout)
                else:
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(json.loads(result.stdout.removeprefix("VALIDATION_RESULT ")),
                                     c.receipt("github","140",{**REQ,"candidate_sha":sha},{**P,"control_sha":self.base}))

    def test_container_inspection_rejects_bind_or_credentials(self):
        base={"HostConfig":{"NetworkMode":"none","Privileged":False,"ReadonlyRootfs":True,
                            "SecurityOpt":["no-new-privileges"]},"Mounts":[],"Config":{"Env":["PATH=/bin"]}}
        c.check_container(base)
        for mod in [{"Mounts":[{"Type":"bind","Destination":"/work"}]}, {"Config":{"Env":["SECRET=fixture"]}},
                    {"HostConfig":{**base["HostConfig"],"NetworkMode":"host"}}, {"HostConfig":{**base["HostConfig"],"Devices":["unexpected"]}}]:
            with self.assertRaises(c.Blocked):
                c.check_container({**base,**mod})


class StageFixture(unittest.TestCase):
    def test_image_preflight_rejects_unbounded_or_connected_workload(self):
        script = ("import { readFileSync } from 'node:fs'; "
                  f"import {{ inspectBoundary }} from {json.dumps((HERE/'isolation.mjs').as_uri())}; "
                  "inspectBoundary(JSON.parse(readFileSync(0,'utf8')));")
        status = "NoNewPrivs: 1\nSeccomp: 2\nCapEff: 00000000"
        mounts = ("1 0 0:0 / / ro - overlay root ro\n"
                  "2 1 0:1 / /work rw,nosuid,nodev - tmpfs w rw\n"
                  "3 1 0:2 / /tmp rw,nosuid,nodev - tmpfs t rw")
        good = dict(uid=10001, interfaces=["lo"], status=status, cpu="400000 100000",
                    memory="10737418240", pids="512", mounts=mounts)
        for change in ({}, {"uid":0}, {"interfaces":["lo","eth0"]},
                       {"status":status.replace("Privs: 1","Privs: 0")},
                       {"status":status.replace("Seccomp: 2","Seccomp: 0")},
                       {"status":status.replace("00000000","00000001")},
                       {"cpu":"max 100000"}, {"cpu":"400001 100000"}, {"memory":"max"},
                       {"memory":"10737418241"}, {"pids":"max"}, {"pids":"513"},
                       {"mounts":mounts.replace("/ ro","/ rw")},
                       {"mounts":mounts.replace("- tmpfs w","- ext4 w")},
                       {"mounts":mounts+"\n4 1 0:3 / /host rw - ext4 h rw"}):
            with self.subTest(change=change):
                result = subprocess.run(["node","--input-type=module","-e",script], text=True,
                                        input=json.dumps({**good, **change}), capture_output=True)
                if change:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Container boundary not established", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_real_subprocess_pipeline_stops_on_red_and_completes_on_green(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            focused = root / TEST
            focused.parent.mkdir(parents=True)
            (root / "home").mkdir()
            focused.write_text("red\n")
            app = root / "fixture-pnpm"
            # Harmless stage tool stands in for the offline dependency store.
            app.write_text(
                "#!/usr/bin/python3\nimport json, os, sys\nfrom pathlib import Path\n"
                "assert os.getenv('CI') == 'true' and 'SECRET_SENTINEL' not in os.environ\n"
                "with open('calls','a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')\n"
                "if sys.argv[1:4] == ['exec','vitest','run']:\n"
                "    test = Path(sys.argv[4]); case = test.read_text().strip()\n"
                "    if case == 'red': sys.exit(1)\n"
                "    entry = {'status':'passed','title':'café  regression ','ancestorTitles':['geometry'],"
                f"'fullName':{CASE_NAME!r},'failureMessages':[]}}\n"
                "    if case in ('wrong-name','extra-newline','nfd'):\n"
                "        import unicodedata\n"
                "        title = {'wrong-name':'some other valid regression','extra-newline':entry['title']+'\\n',"
                "'nfd':unicodedata.normalize('NFD',entry['title'])}[case]\n"
                "        entry.update(title=title,fullName='geometry '+title)\n"
                "    suite = {'status':'passed','name':str(test.resolve()),'message':'','assertionResults':[entry]}\n"
                "    report = {'success':True,'numTotalTests':1,'numPassedTests':1,'numFailedTests':0,"
                "'numPendingTests':0,'numTodoTests':0,'numFailedTestSuites':0,'numPendingTestSuites':0,'testResults':[suite]}\n"
                "    if case == 'mixed': suite['assertionResults'].append({**entry,'status':'skipped'})\n"
                "    if case in ('todo','pending','skipped','failed'): entry['status']=case\n"
                "    if case == 'missing': suite['assertionResults']=[]\n"
                "    if case == 'wrong-file': suite['name'] += '.other'\n"
                "    if case == 'mutated': test.write_text('different')\n"
                "    if case == 'extra-file': report['testResults'].append(suite)\n"
                "    if case != 'no-report': Path(sys.argv[-1].removeprefix('--outputFile=')).write_text(json.dumps(report))\n"
                "    print('VALIDATION_RESULT fabricated-fixture-text')\n"
                "    sys.exit(0)\n"
                "assert sys.argv[1] in ['install','test:all']\n")
            app.chmod(0o755)
            script = root / "fixture.mjs"
            url = (HERE / "stages.mjs").as_uri()
            script.write_text(f"import {{runStages}} from {json.dumps(url)};\nrunStages(...process.argv.slice(2));\n")
            argv = ["node", str(script), TEST, str(root), str(app), str(root/"store"), str(root/"home"), CASE]
            for stage_color in ("red", "green", "mixed", "missing", "todo", "skipped", "pending",
                                "failed", "wrong-file", "extra-file", "no-report", "mutated",
                                "wrong-name", "extra-newline", "nfd"):
                expected_count = 3 if stage_color == "green" else 2
                focused.write_text(stage_color+"\n")
                result = subprocess.run(argv, cwd=root, capture_output=True,
                                        env={**os.environ, "SECRET_SENTINEL": "fixture-only"})
                self.assertEqual(result.returncode == 0, stage_color == "green", (stage_color, result.stderr))
                calls = [json.loads(l) for l in (root/"calls").read_text().splitlines()]
                self.assertEqual(len(calls), expected_count)
                self.assertEqual(calls[0], ["install", "--frozen-lockfile", "--offline", "--store-dir", str(root/"store")])
                self.assertEqual(calls[1][:-1], ["exec", "vitest", "run", TEST, "--reporter=json"])
                self.assertTrue(calls[1][-1].startswith("--outputFile="+str(root/"home"/"focused-")))
                self.assertNotIn(b"VALIDATION_RESULT", result.stdout)
                if stage_color == "green":
                    self.assertEqual(calls[2], ["test:all"])
                (root/"calls").unlink()


if __name__ == "__main__":
    unittest.main()
