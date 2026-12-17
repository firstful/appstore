#!/usr/bin/env python3
"""Sutliff Apps store backend — catalog + APK hosting + OTA manifests + web UI.

Endpoints:
  GET  /                          web frontend: app catalog + APK download links
  GET  /health
  GET  /apps.json                 catalog: [{package, name, version, apk, size, built}]
  GET  /version/<package>.json    OTA manifest {app, version, apk}
  GET  /apk/<StoreDir>/<file>     APK download
  POST /publish/<StoreDir>/<file> CI publish (multipart file + manifest form field,
                                  auth: X-Publish-Token == APPSTORE_PUBLISH_TOKEN)
Storage: /data (mounted PVC; NFS bulk — APKs are re-creatable artifacts).
"""
import hashlib
import html
import json
import os
import re
import secrets
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, UploadFile, File, Form
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from axml import version_code_from_apk

DATA = Path(os.environ.get("STORE_DATA", "/data"))
DATA.mkdir(parents=True, exist_ok=True)
TOKEN = os.environ.get("APPSTORE_PUBLISH_TOKEN", "")

# Root CA cert for internal *.homelab.internal services. Baked into image.
CA_CERT = Path(os.environ.get("CA_CERT_PATH", "/app/ca.crt"))

app = FastAPI(title="Sutliff Apps Store")


NO_CACHE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Expires": "0",
    "Pragma": "no-cache",
}


def manifest_path(pkg: str) -> Path:
    return DATA / "version" / f"{pkg}.json"


def apk_facts(path: Path) -> dict:
    """sha256 of the stored APK. Always computed here, never trusted from CI.

    Cheap, exact, and it gives the client a second independent signal: if the
    hash is unchanged the bytes are identical, so there is nothing to install
    even when the metadata is ambiguous.
    """
    try:
        return {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    except OSError:
        return {}


def apk_version_code(path: Path) -> int | None:
    """versionCode read directly from the APK's binary AndroidManifest.

    The store is the authority for this value. It was previously taken only
    from CI's `versionCode` field, which meant the catalog's update signal was
    only as good as each app repo remembering to send it — and three of the
    four did not. An entry with no versionCode carries no ordering information,
    so the client could not tell "up to date" from "an update exists" and
    reported "Up to date" forever.

    Reading the APK makes the dependency disappear: already-published apps
    backfill immediately with no rebuild, and CI's value becomes a cross-check
    rather than the source. See axml.py for the format.
    """
    try:
        return version_code_from_apk(str(path))
    except Exception:
        # Never let enrichment break the catalog — an unparseable APK simply
        # has no versionCode, which is the pre-existing behaviour.
        return None


def apk_is_signed(path: Path) -> bool:
    """Whether the APK carries any real signature.

    Android refuses to install an unsigned APK, so one reaching the catalog
    turns a working entry into a dead download. Accepts either scheme: a v1
    JAR signature (META-INF/*.RSA|DSA|EC) or a v2/v3 APK Signing Block (which
    lives just before the central directory and has no META-INF entry).
    """
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if any(n.upper().startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
                   for n in names):
                return True
            # v2/v3: the signing block sits immediately before the central
            # directory and ends with a 16-byte magic; there is no META-INF
            # entry for it.
            with open(path, "rb") as fh:
                fh.seek(0, 2)
                size = fh.tell()
                fh.seek(max(0, size - 65536))
                tail = fh.read()
            idx = tail.rfind(b"PK\x05\x06")
            if idx < 0:
                return False
            cd_off = int.from_bytes(tail[idx + 16:idx + 20], "little")
            with open(path, "rb") as fh:
                fh.seek(max(0, cd_off - 24))
                block = fh.read(24)
            return b"APK Sig Block 42" in block
    except Exception:
        return False


def catalog() -> list[dict]:
    out = []
    vdir = DATA / "version"
    if vdir.exists():
        for mf in sorted(vdir.glob("*.json")):
            try:
                m = json.loads(mf.read_text())
                apk_path = DATA / m["apk"]
                m["exists"] = apk_path.exists()
                # Backfill on read: apps published before this change have no
                # versionCode/sha256 in their manifest. Both are derived from
                # the stored bytes, so they can be recovered exactly — no
                # rebuild required — and written back so the cost is paid once.
                if m["exists"] and (not m.get("sha256") or not m.get("versionCode")):
                    facts = apk_facts(apk_path)
                    vc = apk_version_code(apk_path)
                    if facts.get("sha256") and not m.get("sha256"):
                        m["sha256"] = facts["sha256"]
                    if vc is not None and not m.get("versionCode"):
                        m["versionCode"] = vc
                    # Persist so we stop re-hashing megabytes on every request.
                    try:
                        mf.write_text(json.dumps(m, indent=2))
                    except OSError:
                        pass
                out.append(m)
            except Exception:
                continue
    return out


@app.get("/", response_class=HTMLResponse)
def index():
    """Single-purpose landing page: get the Sutliff Apps client APK.

    This page used to render the whole catalog as a list of install buttons,
    which competed with the app it was advertising — the phone has a real
    store client that talks to /apps.json, and that client is what decides
    install-vs-update per app. A second, static list here can only ever be a
    stale copy of the catalog, so it was the wrong place to surface apps.

    What belongs here is exactly one thing: the download for the store client
    itself. Everything else stays reachable via /apps.json and /apk/..., which
    are the machine-facing endpoints and are unchanged.
    """
    store_dir = os.environ.get("APPSTORE_SELF_DIR", "SutliffApps")
    self_pkg = os.environ.get("APPSTORE_SELF_PKG", "com.reedsutliff.sutliffapps")
    m = {}
    try:
        m = json.loads(manifest_path(self_pkg).read_text())
    except Exception:
        pass

    apk_rel = m.get("apk", "")
    ver = m.get("version", "?")
    size = m.get("size", 0)
    exists = bool(apk_rel) and (DATA / apk_rel).exists()
    try:
        built_d = datetime.fromisoformat(m.get("built", "")).strftime("%d %b %Y")
    except Exception:
        built_d = ""
    try:
        size_mb = f"{size / 1048576:.1f} MB"
    except Exception:
        size_mb = "?"

    name = m.get("name") or "Sutliff Apps"
    if exists:
        btn = (f'<a class="btn" href="/{html.escape(apk_rel, quote=True)}" '
               f'download>Download APK</a>')
        meta = f"{size_mb} · v{html.escape(str(ver))}"
        if built_d:
            meta += f" · {built_d}"
    else:
        btn = '<span class="btn off">Not published yet</span>'
        meta = "The store client has not been published to this catalog."

    return HTMLResponse(content=f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sutliff Apps</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 480px;
         margin: 0 auto; padding: 32px 16px; text-align: center; }}
  .icon {{ width: 96px; height: 96px; border-radius: 22px; margin: 0 auto 16px;
           background: #1c222a; display: flex; align-items: center;
           justify-content: center; }}
  .icon svg {{ width: 56px; height: 56px; }}
  h1 {{ font-size: 1.5rem; margin: 0 0 4px; }}
  p.sub {{ opacity: .7; margin: 0 0 24px; font-size: .92rem; line-height: 1.5; }}
  .card {{ border: 1px solid #8884; border-radius: 14px; padding: 18px 16px; }}
  .meta {{ opacity: .6; font-size: .85rem; margin-bottom: 14px; }}
  .btn {{ background: #4caf50; color: #fff; text-decoration: none; padding: 12px 26px;
         border-radius: 10px; font-weight: 600; font-size: .98rem;
         display: inline-block; }}
  .btn.off {{ background: #8886; cursor: not-allowed; }}
  p.foot {{ opacity: .5; font-size: .8rem; margin-top: 28px; }}
  code {{ font-size: .78rem; }}
</style></head>
<body>
  <div class="icon">
    <svg viewBox="0 0 96 96" fill="none" aria-hidden="true">
      <path d="M30 24 L48 46 L66 24" stroke="#4caf50" stroke-width="7"
            stroke-linecap="round" stroke-linejoin="round"/>
      <path d="M26 58 V70 H70 V58" stroke="#4caf50" stroke-width="7"
            stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  </div>
  <h1>{html.escape(name)}</h1>
  <p class="sub">The store client for this household. It reads the live catalog and
  installs or updates your apps &mdash; including Talaria.</p>
  <div class="card">
    <div class="meta">{meta}</div>
    {btn}
  </div>
  <div class="card" style="margin-top:16px">
    <h2 style="font-size:1.1rem;margin:0 0 8px">Internal Root CA</h2>
    <p style="opacity:.7;font-size:.88rem;margin:0 0 12px;line-height:1.5">
      Install this once to trust all <code>*.homelab.internal</code> services
      (Pocket config, LLM, etc.) over HTTPS.
    </p>
    <a class="btn" href="/ca.crt" download>Download CA cert</a>
    <p style="opacity:.5;font-size:.78rem;margin-top:10px;line-height:1.4">
      Android: Settings &rarr; Security &rarr; Install from storage &rarr; CA certificate.<br>
      Then retry Config import in Pocket.
    </p>
  </div>
  <p class="foot">Other endpoints: <a href="/apps.json">catalog</a> ·
  <a href="/health">health</a></p>
</body></html>""", headers=NO_CACHE_HEADERS)


@app.get("/health")
def health():
    return {"status": "ok", "store": "sutliff-apps"}


@app.get("/ca.crt")
def root_ca():
    """Serve the Sutliff homelab internal root CA certificate.

    Android users install this once; afterwards every *.homelab.internal
    service (pocket-cfg, llm, etc.) is trusted without per-app CA pinning.
    """
    if not CA_CERT.exists():
        raise HTTPException(404, "root CA not available")
    return FileResponse(
        CA_CERT,
        media_type="application/x-x509-ca-cert",
        filename="sutliff-homelab-root-ca.crt",
        headers=NO_CACHE_HEADERS,
    )


@app.get("/apps.json")
def apps():
    return JSONResponse(catalog(), headers=NO_CACHE_HEADERS)


@app.get("/version/{pkg}.json")
def version(pkg: str):
    p = manifest_path(pkg)
    if not p.exists():
        raise HTTPException(404, "no such app")
    return JSONResponse(json.loads(p.read_text()), headers=NO_CACHE_HEADERS)


@app.get("/apk/{store_dir}/{file}")
def apk(store_dir: str, file: str):
    p = (DATA / "apk" / store_dir / file).resolve()
    if not str(p).startswith(str(DATA)) or not p.exists():
        raise HTTPException(404, "not found")
    return FileResponse(p, media_type="application/vnd.android.package-archive",
                        filename=p.name)


@app.post("/publish/{store_dir}/{file}")
async def publish(store_dir: str, file: str,
                  x_publish_token: str = Header(default=""),
                  payload: UploadFile = File(...),
                  manifest: str = Form(...)):
    if not TOKEN or not secrets.compare_digest(x_publish_token, TOKEN):
        raise HTTPException(401, "bad publish token")
    try:
        m = json.loads(manifest)
    except Exception:
        raise HTTPException(400, "manifest must be JSON")
    pkg = m.get("app", "")
    if not pkg:
        raise HTTPException(400, "manifest missing app")
    dest = DATA / "apk" / store_dir
    dest.mkdir(parents=True, exist_ok=True)
    # Stage first, validate, then move into place: a rejected publish must
    # never clobber the APK the store is currently serving.
    staging = DATA / "apk" / f".staging-{store_dir}"
    staging.mkdir(parents=True, exist_ok=True)
    staged = staging / file
    with staged.open("wb") as fh:
        shutil.copyfileobj(payload.file, fh)

    # versionCode is derived from the bytes being published, always.
    vc = apk_version_code(staged)
    if vc is None:
        staged.unlink(missing_ok=True)
        raise HTTPException(422, "cannot read versionCode from the uploaded APK "
                                 "(unparseable AndroidManifest) — refusing to publish blind")

    # An unsigned APK can never be installed by Android, so publishing one only
    # replaces a working catalog entry with a dead download.
    if not apk_is_signed(staged):
        staged.unlink(missing_ok=True)
        raise HTTPException(422, "uploaded APK carries no signature (no v1 META-INF "
                                 "block and no APK Signing Block) — refusing to publish")

    # Monotonicity: Android itself refuses a non-increasing versionCode, so a
    # publish that would regress or duplicate only creates a permanently
    # un-installable catalog entry. Same code is allowed only for the exact
    # same bytes (idempotent re-publish of an unchanged build).
    target = dest / file
    prev_manifest = {}
    try:
        prev_manifest = json.loads(manifest_path(pkg).read_text())
    except Exception:
        pass
    prev_vc = prev_manifest.get("versionCode")
    if isinstance(prev_vc, int) and prev_vc:
        if vc < prev_vc:
            staged.unlink(missing_ok=True)
            raise HTTPException(409, f"{pkg}: uploaded versionCode {vc} < already-published {prev_vc} "
                                     f"(Android would reject the install)")
        if vc == prev_vc:
            prev_sha = prev_manifest.get("sha256")
            new_sha = apk_facts(staged).get("sha256")
            if prev_sha and new_sha and prev_sha != new_sha:
                staged.unlink(missing_ok=True)
                raise HTTPException(409, f"{pkg}: versionCode {vc} is already published with different "
                                         f"bytes (sha256 {prev_sha[:12]} != {new_sha[:12]}) — bump the "
                                         f"version (tag or new commit) before publishing")

    # CI's cross-check is advisory: log disagreement, the APK wins.
    sent = m.get("versionCode")
    if sent is not None:
        try:
            if int(sent) != vc:
                print(f"warn: {pkg} manifest versionCode {sent} != APK {vc}; using APK")
        except (TypeError, ValueError):
            print(f"warn: {pkg} manifest versionCode {sent!r} is not an int; using APK {vc}")

    # overwrite-in-place: keep a .prev of the last build for rollback
    if target.exists():
        shutil.copy2(target, dest / f"{file}.prev")
    os.replace(staged, target)
    m.update({
        "apk": f"apk/{store_dir}/{file}",
        "size": target.stat().st_size,
        "built": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "versionCode": vc,
    })
    # sha256 is always computed here from the stored bytes.
    m.update(apk_facts(target))
    vdir = DATA / "version"
    vdir.mkdir(exist_ok=True)
    (vdir / f"{pkg}.json").write_text(json.dumps(m, indent=2))
    return {
        "ok": True,
        "package": pkg,
        "apk": m["apk"],
        "size": m["size"],
        "versionCode": m.get("versionCode"),
        "sha256": m.get("sha256"),
    }
