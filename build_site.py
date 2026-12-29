"""Build a static signed Eclipse Connect release feed. Never executes installer contents."""
from __future__ import annotations
import base64,hashlib,html,io,json,os,re,stat,subprocess,tempfile,time,zipfile
from pathlib import Path

OWNER="xloloz"
REPO="EclipseConnect-Releases"
BASE=f"https://{OWNER}.github.io/{REPO}/"
MANIFEST=BASE+"latest.json"
MAX_ZIP=32*1024*1024
MAX_EXPANDED=80*1024*1024
RUNTIME={"eclipse_remote.py","security_core.py","diagnostic_core.py","desktop.py","worker_agent.py","performance.py","version.txt",
"web/index.html","web/app.js","web/app.css","web/manifest.webmanifest","web/icon-192.png","web/icon-512.png","web/apple-touch-icon.png","web/demo-display-1.jpg","web/demo-display-2.jpg"}
REQUIRED=RUNTIME|{"connect_ui.py","cloud_setup.py","owner_service.py","local_update.py","launch_setup.py","pc_setup.py","supervisor.py","update_core.py","cloudflare/worker.mjs","cloudflare/wrangler.toml","Install Eclipse Connect.vbs"}
ROOT_FILES={"1 - INSTALL ECLIPSE CONNECT.cmd","START HERE.txt"}
ALLOWED_SUFFIXES={".py",".js",".mjs",".css",".png",".jpg",".jpeg",".ico",".html",".md",".txt",".cmd",".vbs",".sh",".toml",".json",".webmanifest"}
class ReleaseError(ValueError):pass

def version_key(s):
    m=re.fullmatch(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})-beta",s or "")
    if not m:raise ReleaseError("Expected an Eclipse Connect beta version.")
    return tuple(map(int,m.groups()))

def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")

def load_package(raw):
    if not 1<=len(raw)<=MAX_ZIP:raise ReleaseError("Source installer exceeds the size limit.")
    files={};root=None;seen=set();expanded=0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            if not 1<=len(z.infolist())<=200:raise ReleaseError("Unexpected archive size.")
            for entry in z.infolist():
                name=entry.filename.rstrip("/");parts=name.split("/")
                if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,119}",p) or p.endswith((".", " ")) or p.split(".")[0].upper() in {"CON","PRN","AUX","NUL",*[f"COM{i}" for i in range(1,10)],*[f"LPT{i}" for i in range(1,10)]} for p in parts):
                    raise ReleaseError("Unsafe installer path.")
                if entry.flag_bits&1 or stat.S_ISLNK(entry.external_attr>>16):raise ReleaseError("Encrypted or linked entries are not permitted.")
                if root is None:root=parts[0]
                if parts[0]!=root:raise ReleaseError("Mixed archive roots.")
                if entry.is_dir():continue
                rel="/".join(parts[1:]);fold=rel.lower()
                if fold in seen:raise ReleaseError("Duplicate installer entry.")
                seen.add(fold);expanded+=entry.file_size
                if expanded>MAX_EXPANDED:raise ReleaseError("Installer expands beyond the size limit.")
                if len(parts)==2:
                    if rel not in ROOT_FILES:raise ReleaseError("Unexpected installer root file.")
                elif len(parts) in (3,4) and parts[1]=="App":
                    if len(parts)==4 and parts[2] not in ("cloudflare","web","tests"):raise ReleaseError("Unexpected App folder.")
                    if Path(rel).suffix.lower() not in ALLOWED_SUFFIXES:raise ReleaseError("Unexpected installer file type.")
                    if any(x in fold for x in ("config.json","cloud-setup-pending","health-","private-key","credential","secret","service-owner","service-invite","service-join")):raise ReleaseError("Private or local data may not be published.")
                    if Path(rel).suffix.lower()==".json" and rel!="App/update-feed.json":raise ReleaseError("Unrecognized JSON file; publishing refused.")
                else:raise ReleaseError("Expected the organized Eclipse Connect installer.")
                files[rel]=z.read(entry)
    except (zipfile.BadZipFile,RuntimeError,UnicodeError) as exc:raise ReleaseError("Invalid installer ZIP.") from exc
    version=files.get("App/version.txt",b"").decode("ascii").strip()
    version_key(version)
    if root.lower()!="eclipseconnect-"+version.lower():raise ReleaseError("Installer name and version do not match.")
    if not ROOT_FILES.issubset(files) or not {"App/"+p for p in REQUIRED}.issubset(files):raise ReleaseError("Installer missing required files.")
    files.pop("App/update-feed.json",None)
    return version,files

def zip_bytes(files):
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name in sorted(files):
            entry=zipfile.ZipInfo(name,(2025,1,1,0,0,0));entry.compress_type=zipfile.ZIP_DEFLATED;entry.external_attr=0o100644<<16
            z.writestr(entry,files[name],compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    return stream.getvalue()

def public_feed(public_key):
    if len(base64.b64decode(public_key,validate=True))!=32:raise ReleaseError("Invalid Ed25519 public key.")
    return {"enabled":True,"channel":"beta","manifest_url":MANIFEST,"public_key":public_key}

def make_installer(version,files,public_key):
    feed=public_feed(public_key);payload=dict(files)
    payload["App/update-feed.json"]=json.dumps(feed,indent=2).encode()+b"\n"
    root="EclipseConnect-"+version.removesuffix("-beta")+"-Beta/"
    return zip_bytes({root+k:v for k,v in payload.items()})

def openssl_signer(seed,expected_public):
    """Runner-only ephemeral private DER. Check the publisher key before signing."""
    raw=base64.b64decode(seed,validate=True)
    if len(raw)!=32:raise ReleaseError("Invalid Ed25519 signing seed.")
    public=base64.b64decode(expected_public,validate=True)
    expected=bytes.fromhex("302a300506032b6570032100")+public
    from contextlib import contextmanager
    @contextmanager
    def signer_context():
        with tempfile.TemporaryDirectory(prefix="eclipse-release-signing-") as tmp:
            root=Path(tmp);key=root/"key.der"
            fd=os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as f:f.write(bytes.fromhex("302e020100300506032b657004220420")+raw)
            result=subprocess.run(["openssl","pkey","-inform","DER","-in",str(key),"-pubout","-outform","DER"],capture_output=True,check=True)
            if result.stdout!=expected:raise ReleaseError("Signing secret does not match the pinned public key; publication refused.")
            def sign(payload):
                (root/"message").write_bytes(payload)
                r=subprocess.run(["openssl","pkeyutl","-sign","-rawin","-inkey",str(key),"-keyform","DER","-in",str(root/"message")],capture_output=True,check=True)
                if len(r.stdout)!=64:raise ReleaseError("Unexpected signature size.")
                return base64.b64encode(r.stdout).decode("ascii")
            yield sign
    return signer_context()

def build(raw,public_key,sign,out,now=None):
    version,files=load_package(raw);public_feed(public_key)
    runtime=zip_bytes({name:files["App/"+name] for name in RUNTIME})
    installer=make_installer(version,files,public_key)
    out.mkdir(parents=True,exist_ok=False);(out/"releases").mkdir()
    runtime_name=f"EclipseConnect-{version}-runtime.zip"
    installer_name=f"EclipseConnect-{version}-installer.zip"
    (out/"releases"/runtime_name).write_bytes(runtime)
    (out/"releases"/installer_name).write_bytes(installer)
    now=int(time.time()) if now is None else now
    release={"product":"EclipseConnect","channel":"beta","version":version,"url":BASE+"releases/"+runtime_name,
    "size":len(runtime),"sha256":hashlib.sha256(runtime).hexdigest(),"issued":now,"expires":now+60*86400,"notes":"Eclipse Connect "+version+" — verified beta runtime update."}
    (out/"latest.json").write_bytes(canonical({"release":release,"signature":sign(canonical(release))})+b"\n")
    full={"product":"EclipseConnect","version":version,"url":BASE+"releases/"+installer_name,"size":len(installer),
          "sha256":hashlib.sha256(installer).hexdigest(),"issued":now,"expires":now+60*86400}
    (out/"installer-latest.json").write_bytes(canonical({"release":full,"signature":sign(canonical(full))})+b"\n")
    (out/"update-feed.json").write_text(json.dumps(public_feed(public_key),indent=2)+"\n",encoding="utf-8")
    title=html.escape(version)
    (out/"index.html").write_text(f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Eclipse Connect Releases</title>
<style>body{{background:#101820;color:#e8edf5;font:16px system-ui;margin:0;padding:48px 24px}}main{{max-width:640px;margin:auto}}a{{color:#a5e6cb}}.download{{display:inline-block;background:#a5e6cb;color:#122620;padding:14px 20px;border-radius:8px;text-decoration:none;font-weight:700}}small{{color:#aebac9}}</style>
<main><p>ECLIPSE CONNECT</p><h1>Windows beta · {title}</h1><p>Get the latest installer with the signed update feed already configured.</p><a class="download" href="releases/{installer_name}">Download Eclipse Connect</a><p><small>Install only if you trust the publisher. Remote access still requires local authorization and secure pairing.</small></p><p><a href="latest.json">Signed runtime manifest</a> · <a href="update-feed.json">Public verification settings</a></p><p>Runtime updates are installed automatically by the Windows companion. Control-center upgrades use the full installer.</p></main></html>''',encoding="utf-8")
    return release,full

def main():
    seed=os.environ.pop("ECLIPSE_RELEASE_SEED","")
    if not seed:raise ReleaseError("Missing owner-configured signing secret.")
    public=Path("public-key.txt").read_text().strip()
    with openssl_signer(seed,public) as sign:
        release,_=build(Path("release/installer.zip").read_bytes(),public,sign,Path("site"))
    print("Built and signed "+release["version"]+"; private signing material was not published.")

if __name__=="__main__":main()
