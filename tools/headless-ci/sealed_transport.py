"""GitHub-native private transport. The caller owns admission, durable deduplication and spend caps.

Only a public challenge or signed-and-encrypted OpenPGP message may be uploaded.
No endpoint, codec, key location or model credential is selected by the PR or dispatch.
"""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys
import tempfile
import time
import zipfile


WIRE = "headless-sealed-v1"
WORKFLOW = ".github/workflows/headless-ci-diagnosis.yml"
API_VERSION = "2026-03-10"
MAX_B64 = 60000
MAX_CIPHER = MAX_B64 // 4 * 3
MAX_CLEAR = 128 * 1024
MAX_ZIP = 192 * 1024
MAX_CAPTURE = 1024 * 1024
FPR = r"[0-9A-F]{40}"
SHA = r"[a-f0-9]{40}"
NONCE = r"[a-f0-9]{32}"


class Hold(ValueError):
    """Permanent/ambiguous: preserve the reservation and do not retry a write."""


class NotReady(Hold):
    """The required run-scoped artifact is not yet visible; only repeat reads."""


def need(ok):
    if not ok:
        raise Hold("transport held")


def match(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value, re.ASCII) is not None


def integer(value):
    return type(value) is int and 0 < value < 2**53


def duplicate(pairs):
    obj = dict(pairs)
    need(len(obj) == len(pairs))
    return obj


def encode(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decode(raw, limit=MAX_CLEAR):
    need(type(raw) is bytes and 0 < len(raw) <= limit)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=duplicate, parse_constant=lambda _: need(False))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(s, limit):
    need(type(s) is str and 0 < len(s) <= limit)
    b = base64.b64decode(s, validate=True)
    need(b64(b) == s)
    return b


def private_dir(path):
    p = Path(path)
    st = p.lstat()
    need(p.is_absolute() and stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077)
    return p


def read(path, limit, *, private=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit)
        if private:
            need(st.st_uid == os.getuid() and not st.st_mode & 0o077)
        data = f.read(limit+1)
        need(len(data) == st.st_size)
        return data


def save(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600), "wb") as f:
        f.write(data)


def command(argv, data=b"", *, limit=MAX_CLEAR, env=None, status=False):
    def cap():
        resource.setrlimit(resource.RLIMIT_FSIZE, (2*1024*1024, 2*1024*1024))

    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p = subprocess.run(argv, input=data, stdout=out, stderr=err, env=env, timeout=35,
                           check=False, preexec_fn=cap)
        need(p.returncode == 0 and 0 <= out.tell() <= limit)
        out.seek(0)
        if not status:
            return out.read()
        need(err.tell() <= 32768)
        err.seek(0)
        return out.read(), [l.split()[1:] for l in err.read().splitlines() if l.startswith(b"[GNUPG:] ")]


def gpg(home, args, data=b"", *, ring=None, status=False, limit=MAX_CLEAR):
    opts = ["--no-default-keyring","--keyring",str(ring)] if ring else []
    return command(["/usr/bin/gpg","--no-options","--homedir",str(private_dir(home)),"--batch","--no-tty",
                    "--no-auto-key-retrieve","--auto-key-locate","clear","--no-auto-check-trustdb",
                    "--status-fd","2",*opts,*args], data, env={"PATH":"/usr/bin:/bin","LANG":"C"}, status=status,limit=limit)


def inspect_key(home, cert):
    need(0 < len(cert) <= 8192)
    rows = [s.split(b":") for s in gpg(home,["--with-colons","--show-keys"],cert).splitlines()]
    need([r[0] for r in rows if r[0] in (b"pub",b"sec",b"ssb")] == [b"pub"])
    idx = next(i for i,r in enumerate(rows) if r[0] == b"pub")
    need(rows[idx+1][0] == b"fpr" and rows[idx][3] == b"22" and b"s" in rows[idx][11])
    need(any(r[0] == b"sub" and r[3] == b"18" and b"e" in r[11] for r in rows))
    fpr = rows[idx+1][9].decode("ascii")
    need(match(fpr,FPR))
    return fpr


def ephemeral(home):
    home.mkdir(mode=0o700)
    plain = ["--pinentry-mode","loopback","--passphrase",""]
    gpg(home,[*plain,"--quick-generate-key","headless-ephemeral","ed25519","sign","1d"])
    keys = gpg(home,["--with-colons","--fingerprint","--list-keys"])
    fpr = next(s.split(b":")[9].decode() for s in keys.splitlines() if s.startswith(b"fpr:"))
    need(match(fpr,FPR))
    gpg(home,[*plain,"--quick-add-key",fpr,"cv25519","encr","1d"])
    return gpg(home,["--export",fpr])


def seal_for_listener(public_b64, fingerprint, clear):
    """Producer confidentiality only. This does not authenticate the runner or the producer."""
    need(type(clear) is bytes and 0 < len(clear) <= MAX_CAPTURE and match(fingerprint,FPR))
    cert=unb64(public_b64,12000)
    with tempfile.TemporaryDirectory() as tmp:
        home=Path(tmp)
        need(inspect_key(home,cert)==fingerprint)
        keyfile=home/"recipient.pub"
        save(keyfile,cert)
        return gpg(home,["--compress-algo","none","--recipient-file",str(keyfile),"--encrypt"],
                   clear,limit=MAX_CAPTURE+8192)


def open_from_producer(issuer_home, issuer_fpr, cipher):
    """Decrypt only after validating provider/job provenance. Never treat a valid cipher as admission."""
    need(type(cipher) is bytes and 0<len(cipher)<=MAX_CAPTURE+8192 and match(issuer_fpr,FPR))
    clear,stats=gpg(issuer_home,["--max-output",str(MAX_CAPTURE),"--decrypt"],cipher,status=True,limit=MAX_CAPTURE)
    keys=[s for s in stats if s[0]==b"DECRYPTION_KEY"]
    need(len(keys)==1 and keys[0][2].decode()==issuer_fpr and
         sum(s[0]==b"DECRYPTION_OKAY" for s in stats)==1 and sum(s[0]==b"PLAINTEXT" for s in stats)==1
         and any(s[0]==b"GOODMDC" for s in stats) and len(clear)>0)
    return clear


def crypt(home, own, peer_cert, data, *, opening):
    need(match(own,FPR) and type(data) is bytes and 0 < len(data) <= MAX_CLEAR)
    peer = inspect_key(home,peer_cert)
    need(peer != own)
    # Never add untrusted runner certificates to the listener's durable keyring.
    with tempfile.TemporaryDirectory() as tmp:
        ring = Path(tmp)/"peers.gpg"
        local = gpg(home,["--export",own])
        need(inspect_key(home,local) == own)
        gpg(home,["--import-options","import-minimal","--import"],local+peer_cert,ring=ring)
        if not opening:
            return gpg(home,["--trust-model","always","--compress-algo","ZLIB","--digest-algo","SHA256",
                             "--local-user",own+"!","--recipient",peer,"--sign","--encrypt"],data,ring=ring)
        clear, status = gpg(home,["--max-output",str(MAX_CLEAR),"--decrypt"],data,ring=ring,status=True)
        sigs = [s for s in status if s[0] == b"VALIDSIG"]
        keys = [s for s in status if s[0] == b"DECRYPTION_KEY"]
        need(len(sigs)==len(keys)==1 and sigs[0][1].decode()==peer and sigs[0][8] in (b"8",b"9",b"10"))
        need(keys[0][2].decode()==own and sum(s[0]==b"DECRYPTION_OKAY" for s in status)==1 and
             sum(s[0]==b"PLAINTEXT" for s in status)==1 and any(s[0]==b"GOODMDC" for s in status))
        return clear


class GitHub:
    def __init__(self, repository):
        need(match(repository,r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+"))
        self.repository = repository

    def call(self, path, *, obj=None, binary=False):
        need(path.startswith("/") and ".." not in path)
        env = dict(os.environ)
        for name in ["GH_DEBUG","DEBUG","GH_FORCE_TTY","GH_PROMPT_DISABLED","GH_PAGER"]:
            env.pop(name,None)
        env.update(GH_PROMPT_DISABLED="1",GH_PAGER="cat")
        args = ["gh","api","--hostname","github.com","-H","X-GitHub-Api-Version: "+API_VERSION,
                "-X","GET" if obj is None else "POST","repos/"+self.repository+path]
        if obj is not None:
            args.extend(["--input","-"])
        raw = command(args, encode(obj) if obj is not None else b"", limit=MAX_ZIP,env=env)
        return raw if binary else decode(raw,MAX_ZIP)


def pin(p):
    need(match(p["repository"],r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+") and
         all(integer(p[k]) for k in ("repository_id","workflow_id","actor_id")) and
         match(p["branch"],r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*") and match(p["workflow_sha"],SHA))
    return {k:p[k] for k in ("repository","repository_id","workflow_id","actor_id","branch","workflow_sha")}


def check_run(api, pins, nonce, rid, mode, *, finished=False):
    p = pin(pins)
    need(integer(rid) and match(nonce,NONCE) and api.repository == p["repository"] and mode in ("primary","publish-grant"))
    r = api.call(f"/actions/runs/{rid}")
    need(r["id"]==rid and r["run_attempt"]==1 and r["event"]=="workflow_dispatch" and r["workflow_id"]==p["workflow_id"]
         and r["path"]==WORKFLOW and r["repository"]["id"]==r["head_repository"]["id"]==p["repository_id"]
         and r["repository"]["full_name"]==p["repository"] and r["actor"]["id"]==r["triggering_actor"]["id"]==p["actor_id"]
         and r["head_branch"]==p["branch"] and r["head_sha"]==p["workflow_sha"]
         and r["display_title"]==f"headless-{mode}-{nonce}")
    if finished and r["status"]!="completed":
        raise NotReady("awaiting completion")
    if finished:
        need(r["conclusion"]=="success")
    elif mode=="primary":
        if r["status"] in ("requested","queued","pending","waiting"):
            raise NotReady("awaiting runner")
        need(r["status"]=="in_progress")


def dispatch(api,p,inputs):
    pins=pin(p)
    need(api.repository==pins["repository"])
    d = api.call(f"/actions/workflows/{pins['workflow_id']}/dispatches",
                 obj={"ref":pins["branch"],"inputs":inputs})
    rid=d["workflow_run_id"]
    need(integer(rid) and d["run_url"]==f"https://api.github.com/repos/{api.repository}/actions/runs/{rid}"
         and d["html_url"]==f"https://github.com/{api.repository}/actions/runs/{rid}")
    return rid


def dispatch_primary(api,pins,nonce):
    need(match(nonce,NONCE))
    return dispatch(api,pins,dict(mode="primary",nonce=nonce,primary_id="",envelope=""))


def artifact_list(api, path):
    obj=api.call(path)
    need(type(obj["artifacts"]) is list and type(obj["total_count"]) is int and
         0<=obj["total_count"]<=32 and len(obj["artifacts"])==obj["total_count"])
    return obj["artifacts"]


def artifact(api, p, rid, name, member, limit):
    rows=[r for r in artifact_list(api,f"/actions/runs/{rid}/artifacts?per_page=32") if r["name"]==name]
    if not rows:
        raise NotReady("awaiting artifact")
    need(len(rows)==1)
    r=rows[0]
    need(integer(r["id"]) and r["expired"] is False and integer(r["size_in_bytes"]) and r["size_in_bytes"]<=MAX_ZIP
         and r["workflow_run"]["id"]==rid and r["workflow_run"]["repository_id"]==p["repository_id"]
         and r["workflow_run"]["head_sha"]==p["workflow_sha"] and match(r["digest"],r"sha256:[a-f0-9]{64}"))
    data=api.call(f"/actions/artifacts/{r['id']}/zip",binary=True)
    need(type(data) is bytes and len(data)==r["size_in_bytes"] and "sha256:"+digest(data)==r["digest"])
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        need(z.namelist()==[member])
        info=z.infolist()[0]
        need(0<info.file_size<=limit and info.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
             and not info.flag_bits & 1 and not stat.S_ISLNK(info.external_attr >> 16))
        data=z.read(info)
        need(len(data)==info.file_size)
        return data


def scope(p,nonce,rid):
    need(integer(rid) and match(nonce,NONCE))
    return dict(pin(p),version=WIRE,nonce=nonce,primary_id=rid,attempt=1)


def challenge(home,s):
    cert=ephemeral(home)
    return encode(dict(version=WIRE,primary_id=s["primary_id"],nonce=s["nonce"],
                       public_key=b64(cert),fingerprint=inspect_key(home,cert)))


def get_peer(api,p,nonce,rid,home):
    c=decode(artifact(api,p,rid,"headless-challenge","challenge.json",16384))
    need(c["version"]==WIRE and c["primary_id"]==rid and c["nonce"]==nonce)
    cert=unb64(c["public_key"],12000)
    need(inspect_key(home,cert)==c["fingerprint"])
    return cert


def seal_grant(home,own,peer,s,packet,authority,now):
    need(type(packet) is dict and 0<len(encode(packet))<=65536 and type(authority) is dict and
         len(encode(authority))<=8192 and integer(now))
    body=dict(scope=s,kind="grant",recipient=inspect_key(home,peer),issued=now,expires=now+300,
              packet=packet,packet_sha256=digest(encode(packet)),authority=authority)
    wire=b64(crypt(home,own,peer,encode(body),opening=False))
    need(len(wire)<=MAX_B64)
    return wire


def open_grant(home,own,issuer,s,cipher,now):
    need(type(cipher) is bytes and len(cipher)<=MAX_CIPHER)
    b=decode(crypt(home,own,issuer,cipher,opening=True))
    need(b["scope"]==s and b["kind"]=="grant" and b["recipient"]==own and type(b["packet"]) is dict
         and type(b["authority"]) is dict and b["packet_sha256"]==digest(encode(b["packet"]))
         and integer(now) and integer(b["issued"]) and integer(b["expires"])
         and b["issued"]<=now<b["expires"]<=b["issued"]+300)
    return b


def send_grant(api,pins,nonce,primary_id,packet,authority,issuer_home,issuer_fpr):
    check_run(api,pins,nonce,primary_id,"primary")
    cert=get_peer(api,pins,nonce,primary_id,issuer_home)
    wire=seal_grant(issuer_home,issuer_fpr,cert,scope(pins,nonce,primary_id),packet,authority,int(time.time()))
    return dispatch(api,pins,dict(mode="publish-grant",nonce=nonce,primary_id=str(primary_id),envelope=wire))


def seal_result(home,own,issuer,s,packet,result):
    need(type(result) is dict and len(encode(result))<=65536)
    body=dict(scope=s,kind="result",runner=own,packet_sha256=digest(encode(packet)),result_sha256=digest(encode(result)),result=result)
    return crypt(home,own,issuer,encode(body),opening=False)


def read_result(api,pins,nonce,primary_id,packet,issuer_home,issuer_fpr):
    check_run(api,pins,nonce,primary_id,"primary",finished=True)
    peer=get_peer(api,pins,nonce,primary_id,issuer_home)
    raw=artifact(api,pins,primary_id,"headless-result","result.pgp",MAX_CLEAR)
    b=decode(crypt(issuer_home,issuer_fpr,peer,raw,opening=True))
    need(b["kind"]=="result" and b["scope"]==scope(pins,nonce,primary_id) and b["runner"]==inspect_key(issuer_home,peer)
         and b["packet_sha256"]==digest(encode(packet)) and type(b["result"]) is dict
         and b["result_sha256"]==digest(encode(b["result"])))
    return b["result"]


def carrier_grant(api,p,nonce,rid):
    name=f"headless-grant-{rid}"
    rows=artifact_list(api,f"/actions/artifacts?name={name}&per_page=32")
    approved=[]
    # Public candidate runs can reuse an artifact name. Only the authenticated
    # original dispatch on the pinned control SHA can carry an eligible grant.
    for row in rows:
        run=row["workflow_run"]
        cid=run["id"]
        if not (row["name"]==name and integer(cid) and cid!=rid and run["repository_id"]==p["repository_id"]
                and run["head_sha"]==p["workflow_sha"]):
            continue
        try:
            check_run(api,p,nonce,cid,"publish-grant")
        except Hold:
            continue
        approved.append(cid)
    if not approved:
        raise NotReady("awaiting authenticated carrier")
    need(len(approved)==1)
    return artifact(api,p,approved[0],name,"grant.pgp",MAX_CIPHER)


def public_out(member,data):
    folder=private_dir(os.environ["HEADLESS_UPLOAD"])
    need(not any(folder.iterdir()))
    save(folder/member,data)


def runner_cli(action):
    e=os.environ
    need(e["GITHUB_EVENT_NAME"]=="workflow_dispatch" and e["GITHUB_RUN_ATTEMPT"]=="1"
         and match(e["GITHUB_RUN_ID"],r"[1-9][0-9]{0,15}"))
    rid=int(e["GITHUB_RUN_ID"])
    inputs=decode(read(Path(e["GITHUB_EVENT_PATH"]),MAX_CLEAR))["inputs"]
    need(match(inputs["nonce"],NONCE))
    nonce=inputs["nonce"]
    if action=="carrier":
        need(inputs["mode"]=="publish-grant" and match(inputs["primary_id"],r"[1-9][0-9]{0,15}")
             and int(inputs["primary_id"])!=rid)
        public_out("grant.pgp",unb64(inputs["envelope"],MAX_B64))
        return
    need(action in ("challenge","receive","finish") and inputs["mode"]=="primary" and
         inputs.get("primary_id","")==inputs.get("envelope","")=="")
    enrollment=decode(read(Path(e["HEADLESS_ENROLLMENT"]),32768,private=True))
    p=pin(enrollment)
    issuer=unb64(enrollment["issuer_public_b64"],12000)
    need(match(enrollment["issuer_fingerprint"],FPR))
    need(e["GITHUB_REPOSITORY"]==p["repository"] and e["GITHUB_REPOSITORY_ID"]==str(p["repository_id"])
         and e["GITHUB_REF"]=="refs/heads/"+p["branch"] and e["GITHUB_SHA"]==e["GITHUB_WORKFLOW_SHA"]==p["workflow_sha"]
         and e["GITHUB_WORKFLOW_REF"]==f"{p['repository']}/{WORKFLOW}@refs/heads/{p['branch']}"
         and e["GITHUB_ACTOR_ID"]==str(p["actor_id"]))
    api=GitHub(p["repository"])
    check_run(api,p,nonce,rid,"primary")
    s=scope(p,nonce,rid)
    work=private_dir(e["HEADLESS_WORK"])
    home=work/"keys"
    if action=="challenge":
        c=challenge(home,s)
        need(inspect_key(home,issuer)==enrollment["issuer_fingerprint"])
        save(work/"challenge.json",c)
        public_out("challenge.json",c)
        return
    c=decode(read(work/"challenge.json",16384,private=True))
    own=c["fingerprint"]
    need(c["version"]==WIRE and c["primary_id"]==rid and c["nonce"]==nonce and inspect_key(home,issuer)==enrollment["issuer_fingerprint"])
    if action=="receive":
        deadline=time.monotonic()+180
        while True:
            try:
                raw=carrier_grant(api,p,nonce,rid)
                break
            except NotReady:
                if time.monotonic()>=deadline:
                    raise Hold("grant not received")
                time.sleep(3)
        b=open_grant(home,own,issuer,s,raw,int(time.time()))
        # O_EXCL crosses the grant boundary once in this runner even if a step is repeated.
        save(work/"authority.json",encode(b["authority"]))
        save(work/"packet.json",encode(b["packet"]))
        return
    packet=decode(read(work/"packet.json",65536,private=True))
    result=decode(read(work/"result.json",65536,private=True))
    public_out("result.pgp",seal_result(home,own,issuer,s,packet,result))


if __name__=="__main__":
    try:
        need(len(sys.argv)==2)
        runner_cli(sys.argv[1])
    except Exception:
        # External errors can contain entire plaintexts, paths or temporary URLs.
        print("sealed transport held",file=sys.stderr)
        sys.exit(2)
