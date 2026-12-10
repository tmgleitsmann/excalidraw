"""Real OpenPGP, simulated GitHub JSON and artifact ZIPs. No hosted runs or model calls."""
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

import sealed_transport as t


P = dict(repository="example/project",repository_id=101,workflow_id=202,actor_id=303,
         branch="diagnostics",workflow_sha="d"*40)
N = "f"*32
PACKET = {"failures":[{"observed":"private-observation …"}],"sources":[{"text":"verified private source"}]}
AUTH = {"lease":"dedicated-test-lease","calls":1}
RESULT = {"diagnosis":"test-only-private-hypothesis"}


class FakeGitHub:
    repository=P["repository"]

    def __init__(self):
        self.runs,self.payloads,self.rows,self.zips={},{},{},{}

    def call(self,path,*,obj=None,binary=False):
        if obj is not None:
            assert path=="/actions/workflows/202/dispatches" and obj["ref"]==P["branch"]
            rid=700+len(self.runs)
            x=obj["inputs"]
            self.payloads[rid]=x.copy()
            self.runs[rid]=dict(id=rid,run_attempt=1,event="workflow_dispatch",workflow_id=P["workflow_id"],
                                path=t.WORKFLOW,repository={"id":101,"full_name":self.repository},
                                head_repository={"id":101},actor={"id":303},triggering_actor={"id":303},
                                head_branch=P["branch"],head_sha=P["workflow_sha"],status="in_progress",
                                display_title=f"headless-{x['mode']}-{x['nonce']}",conclusion=None)
            return dict(workflow_run_id=rid,run_url=f"https://api.github.com/repos/{self.repository}/actions/runs/{rid}",
                        html_url=f"https://github.com/{self.repository}/actions/runs/{rid}")
        if path.startswith("/actions/artifacts?name="):
            name=path.split("name=")[1].split("&")[0]
            rows=[r for r in self.rows.values() if r["name"]==name]
        elif path.endswith("/artifacts?per_page=32"):
            rid=int(path.split("/")[3])
            rows=[r for r in self.rows.values() if r["workflow_run"]["id"]==rid]
        elif path.endswith("/zip"):
            assert binary
            return self.zips[int(path.split("/")[3])]
        else:
            return self.runs[int(path.split("/")[3])]
        return {"artifacts":rows,"total_count":len(rows)}

    def upload(self,rid,name,files):
        raw=io.BytesIO()
        with zipfile.ZipFile(raw,"w",zipfile.ZIP_DEFLATED) as z:
            for path,data in files.items():
                z.writestr(path,data)
        aid=1200+len(self.rows)
        self.zips[aid]=body=raw.getvalue()
        self.rows[aid]=dict(id=aid,name=name,size_in_bytes=len(body),digest="sha256:"+t.digest(body),expired=False,
                            workflow_run=dict(id=rid,repository_id=P["repository_id"],head_sha=P["workflow_sha"]))
        return aid


class Sealed(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.home=self.root/"issuer"
        self.work=self.root/"work"
        self.work.mkdir(mode=0o700)
        self.addCleanup(self.stop_agents)
        self.cert=t.ephemeral(self.home)
        self.fpr=t.inspect_key(self.home,self.cert)
        self.api=FakeGitHub()
        self.rid=t.dispatch_primary(self.api,P,N)
        self.scope=t.scope(P,N,self.rid)
        self.enrollment=self.root/"enrolled.json"
        t.save(self.enrollment,t.encode(dict(P,issuer_public_b64=t.b64(self.cert),issuer_fingerprint=self.fpr)))

    def stop_agents(self):
        for home in (self.home,self.work/"keys",self.root/"wrong"):
            if home.is_dir():
                subprocess.run(["/usr/bin/gpgconf","--homedir",str(home),"--kill","gpg-agent"],capture_output=True)

    def cli(self,mode,rid,expect_output=None,**overrides):
        event=self.root/(f"event-{rid}.json")
        event.write_bytes(t.encode(dict(inputs=self.api.payloads[rid])))
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            env=dict(GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_EVENT_PATH=str(event),GITHUB_RUN_ATTEMPT="1",
                     GITHUB_RUN_ID=str(rid),GITHUB_REPOSITORY=P["repository"],GITHUB_REPOSITORY_ID="101",
                     GITHUB_SHA=P["workflow_sha"],GITHUB_WORKFLOW_SHA=P["workflow_sha"],GITHUB_ACTOR_ID="303",
                     GITHUB_WORKFLOW_REF=P["repository"]+"/"+t.WORKFLOW+"@refs/heads/"+P["branch"],
                     GITHUB_REF="refs/heads/"+P["branch"],HEADLESS_WORK=str(self.work),HEADLESS_UPLOAD=tmp,
                     HEADLESS_ENROLLMENT=str(self.enrollment))
            env.update(overrides)
            with patch.dict(os.environ,env),patch.object(t,"GitHub",return_value=self.api):
                t.runner_cli(mode)
            names=[p.name for p in Path(tmp).iterdir()]
            self.assertEqual(names,[expect_output] if expect_output else [])
            if expect_output:
                return (Path(tmp)/expect_output).read_bytes()

    def publish_key(self):
        raw=self.cli("challenge",self.rid,"challenge.json")
        self.api.upload(self.rid,"headless-challenge",{"challenge.json":raw})
        return t.unb64(t.decode(raw)["public_key"],12000)

    def test_round_trip_real_crypto_all_four_entry_points_and_listener_api(self):
        self.assertEqual(self.api.payloads[self.rid],{"mode":"primary","nonce":N,"primary_id":"","envelope":""})
        self.assertEqual(t.encode(PACKET),
                         br'{"failures":[{"observed":"private-observation \u2026"}],'
                         br'"sources":[{"text":"verified private source"}]}')
        self.api.runs[self.rid]["status"]="queued"
        with self.assertRaises(t.NotReady):
            t.send_grant(self.api,P,N,self.rid,PACKET,AUTH,self.home,self.fpr)
        self.api.runs[self.rid]["status"]="in_progress"
        with self.assertRaises(t.NotReady):
            t.send_grant(self.api,P,N,self.rid,PACKET,AUTH,self.home,self.fpr)
        self.publish_key()
        cid=t.send_grant(self.api,P,N,self.rid,PACKET,AUTH,self.home,self.fpr)
        public=self.cli("carrier",cid,"grant.pgp")
        self.assertNotIn(b"private",public)
        self.assertEqual(self.api.payloads[cid]["envelope"],t.b64(public))
        unrelated=self.api.upload(self.rid+25,f"headless-grant-{self.rid}",{"grant.pgp":b"untrusted outsider"})
        self.api.rows[unrelated]["workflow_run"]["head_sha"]="e"*40
        self.api.upload(cid,f"headless-grant-{self.rid}",{"grant.pgp":public})
        self.cli("receive",self.rid)
        self.assertEqual(t.read(self.work/"packet.json",65536,private=True),t.encode(PACKET))
        self.assertEqual(t.read(self.work/"authority.json",8192,private=True),t.encode(AUTH))
        with self.assertRaises(FileExistsError):
            self.cli("receive",self.rid)
        t.save(self.work/"result.json",t.encode(RESULT))
        sealed=self.cli("finish",self.rid,"result.pgp")
        self.assertNotIn(b"private",sealed)
        self.api.upload(self.rid,"headless-result",{"result.pgp":sealed})
        with self.assertRaises(t.NotReady):
            t.read_result(self.api,P,N,self.rid,PACKET,self.home,self.fpr)
        self.api.runs[self.rid].update(status="completed",conclusion="success")
        self.assertEqual(t.read_result(self.api,P,N,self.rid,PACKET,self.home,self.fpr),RESULT)
        with self.assertRaises(t.Hold):
            t.read_result(self.api,P,N,self.rid,{},self.home,self.fpr)

    def test_run_sha_actor_and_attempt_must_match_authenticated_readback(self):
        good=copy.deepcopy(self.api.runs[self.rid])
        for k,value in (("id",55),("event","push"),("run_attempt",2),("workflow_id",999),("path","other.yml"),
                        ("head_sha","a"*40),("triggering_actor",{"id":44}),("actor",{"id":44}),("head_branch","master"),
                        ("head_repository",{"id":33}),("display_title","other")):
            self.api.runs[self.rid]={**good,k:value}
            with self.subTest(k=k),self.assertRaises(t.Hold):
                t.check_run(self.api,P,N,self.rid,"primary")
        for env in (dict(GITHUB_RUN_ATTEMPT="2"),dict(GITHUB_SHA="a"*40),dict(GITHUB_REPOSITORY_ID="999")):
            with self.assertRaises(t.Hold):
                self.cli("challenge",self.rid,**env)

    def test_replay_issuer_recipient_expiry_and_ciphertext_tamper(self):
        peer=self.publish_key()
        own=t.inspect_key(self.home,peer)
        home=self.work/"keys"
        now=int(time.time())
        c=t.unb64(t.seal_grant(self.home,self.fpr,peer,self.scope,PACKET,AUTH,now),t.MAX_B64)
        other=t.ephemeral(self.root/"wrong")
        for scope,ts,cert,raw in ((dict(self.scope,primary_id=999),now,self.cert,c),
                                  (dict(self.scope,nonce="a"*32),now,self.cert,c),
                                  (self.scope,now+300,self.cert,c),(self.scope,now-1,self.cert,c),
                                  (self.scope,now,other,c),(self.scope,now,self.cert,c[:-1]+bytes([c[-1]^1]))):
            with self.assertRaises(t.Hold):
                t.open_grant(home,own,cert,scope,raw,ts)
        with self.assertRaises(t.Hold):
            t.open_grant(self.root/"wrong",t.inspect_key(home,other),self.cert,self.scope,c,now)
        with self.assertRaises(t.Hold):
            t.inspect_key(self.home,t.gpg(self.home,["--export-secret-keys",self.fpr]))

    def test_immutable_named_archive_only_no_extraction(self):
        aid=self.api.upload(self.rid,"headless-result",{"result.pgp":b"abc"})
        row=self.api.rows[aid].copy()
        for k,val in (("digest","sha256:"+"f"*64),("size_in_bytes",0),("expired",True),
                      ("workflow_run",dict(id=self.rid,repository_id=0,head_sha=P["workflow_sha"]))):
            self.api.rows[aid]={**row,k:val}
            with self.assertRaises(t.Hold):
                t.artifact(self.api,P,self.rid,"headless-result","result.pgp",4)
        self.api.rows[aid]=row
        with self.assertRaises(t.Hold):
            t.artifact(self.api,P,self.rid,"headless-result","result.pgp",2)
        for files in ({"../result.pgp":b"x"},{"result.pgp":b"x","extra":b"y"}):
            self.api.rows.clear()
            self.api.upload(self.rid,"headless-result",files)
            with self.assertRaises(t.Hold):
                t.artifact(self.api,P,self.rid,"headless-result","result.pgp",4)

    def test_oversize_and_ambiguous_dispatch_response_do_not_send_another_request(self):
        key=self.publish_key()
        with self.assertRaises(t.Hold):
            t.seal_grant(self.home,self.fpr,key,self.scope,{"source":t.b64(os.urandom(46000))},{},int(time.time()))
        with patch.object(self.api,"call",return_value={}) as api:
            with self.assertRaises((KeyError,t.Hold)):
                t.dispatch_primary(self.api,P,N)
            self.assertEqual(api.call_count,1)

    def test_producer_needs_only_public_cert_maximum_size_and_authenticates_nothing(self):
        val=os.urandom(t.MAX_CAPTURE)
        cert=t.b64(self.cert)
        cipher=t.seal_for_listener(cert,self.fpr,val)
        self.assertEqual(t.open_from_producer(self.home,self.fpr,cipher),val)
        self.assertNotIn(val[:128],cipher)
        with self.assertRaises(t.Hold):
            t.seal_for_listener(cert,self.fpr,val+b"!")
        for fpr,blob in (("A"*40,cipher),(self.fpr,cipher[:-1])):
            with self.assertRaises(t.Hold):
                t.open_from_producer(self.home,fpr,blob)
        with self.assertRaises(t.Hold):
            t.seal_for_listener(cert,"A"*40,b"mismatch")


if __name__=="__main__":
    unittest.main()
