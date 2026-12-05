"""NetSentinel web application (FastAPI).

Run:  uvicorn app.main:app --host 127.0.0.1 --port 8000   (single worker: the scheduler runs in-process)
"""
import logging
import time
from contextlib import asynccontextmanager
from urllib.parse import urlparse

from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import core, demo, firewall, scheduler, security, settings
from .drivers import PLATFORMS

log = logging.getLogger("netsentinel")
STATIC = settings.ROOT / "static"
COOKIE = "ns_session"
VERSION = "0.2.1"


@asynccontextmanager
async def lifespan(app):
    pw = security.ensure_admin()
    if pw:
        banner = "=" * 64
        print(f"\n{banner}\n NetSentinel first start: created user 'admin'\n password: {pw}\n"
              f" (also saved to {settings.DATA_DIR / 'initial-admin-password.txt'})\n"
              f" Sign in and change it under Settings.\n{banner}\n", flush=True)
    else:
        pw_file = settings.DATA_DIR / "initial-admin-password.txt"
        print(f"NetSentinel {'demo mode, ' if settings.DEMO else ''}data folder: {settings.DATA_DIR}\n"
              + (f"  First-start admin password is in {pw_file} (unless it has since been changed).\n"
                 if pw_file.exists() else "")
              + f"  Forgot it? Run: python -m app.reset_admin{' --demo' if settings.DEMO else ''}", flush=True)
    if settings.DEMO:
        demo.seed()
    scheduler.start()
    yield


app = FastAPI(title="NetSentinel", version=VERSION, lifespan=lifespan)


@app.exception_handler(core.NotFound)
async def _nf(request, exc):
    return JSONResponse({"detail": str(exc)}, status_code=404)


@app.exception_handler(core.Invalid)
async def _inv(request, exc):
    return JSONResponse({"detail": str(exc)}, status_code=400)


@app.middleware("http")
async def same_origin(request: Request, call_next):
    """Reject cross-site state-changing requests (cookies are also SameSite=Strict)."""
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and urlparse(origin).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "Cross-origin request rejected"}, status_code=403)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"  # always revalidate (cheap 304 via ETag)
    return response


def current_user(request: Request):
    user = security.session_user(request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(401, "Sign in required")
    return user


# ------------------------------------------------------------------ auth ---

_failed = {}


@app.post("/api/login")
def login(response: Response, request: Request, payload: dict = Body(...)):
    ip = request.client.host if request.client else "?"
    now = time.time()
    recent = [t for t in _failed.get(ip, []) if now - t < 300]
    if len(recent) >= 10:
        raise HTTPException(429, "Too many failed sign-ins. Try again in a few minutes.")
    from . import db
    u = db.one("SELECT * FROM users WHERE username = ?", ((payload.get("username") or "").strip().lower(),))
    if not u or not security.verify_password(payload.get("password") or "", u["pw_hash"]):
        _failed[ip] = recent + [now]
        raise HTTPException(401, "Incorrect username or password")
    _failed.pop(ip, None)
    token = security.create_session(u["id"])
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=settings.SECURE_COOKIES,
                        max_age=settings.SESSION_HOURS * 3600, path="/")
    return {"username": u["username"]}


@app.post("/api/logout")
def logout(response: Response, request: Request):
    security.end_session(request.cookies.get(COOKIE))
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


api = APIRouter(prefix="/api", dependencies=[Depends(current_user)])


@api.get("/me")
def me(user=Depends(current_user)):
    return user


@api.post("/me/password")
def my_password(payload: dict = Body(...), user=Depends(current_user)):
    core.change_password(user["id"], payload.get("current"), payload.get("new"))
    return {"ok": True}


@api.get("/meta")
def meta():
    from . import db
    sites = sorted({r["site"] for r in db.q("SELECT DISTINCT site FROM devices") if r["site"]})
    return {"platforms": [{"id": k, "label": v[0], "vendor": v[1]} for k, v in PLATFORMS.items()],
            "roles": core.ROLES, "sites": sites, "demo": settings.DEMO, "version": VERSION}


# --------------------------------------------------------------- devices ---

@api.get("/summary")
def summary():
    return core.summary()


@api.get("/devices")
def devices(q: str = "", site: str = "", platform: str = "", status: str = ""):
    return core.list_devices(q, site, platform, status)


@api.post("/devices")
def add_device(payload: dict = Body(...), user=Depends(current_user)):
    d = core.create_device(payload)
    core.log_job("add-device", d["hostname"], user["username"], True, "Added manually")
    return d


@api.get("/devices/{dev_id}")
def device(dev_id: str):
    d = core.device_summary(core.device_row(dev_id))
    d["compliance"] = core.compliance_for(dev_id)
    return d


@api.put("/devices/{dev_id}")
def edit_device(dev_id: str, payload: dict = Body(...)):
    return core.update_device(dev_id, payload)


@api.delete("/devices/{dev_id}")
def remove_device(dev_id: str, user=Depends(current_user)):
    d = core.device_row(dev_id)
    core.delete_device(dev_id)
    core.log_job("delete-device", d["hostname"], user["username"], True, "Deleted with its config history")
    return {"ok": True}


@api.get("/devices/{dev_id}/configs")
def config_versions(dev_id: str):
    return core.versions(dev_id)


@api.get("/devices/{dev_id}/configs/{version}", response_class=PlainTextResponse)
def config_text(dev_id: str, version: int):
    return core.version_text(dev_id, version)


@api.get("/devices/{dev_id}/diff")
def config_diff(dev_id: str, a: int = Query(...), b: int = Query(...)):
    return {"a": a, "b": b, "lines": core.diff(dev_id, a, b)}


@api.post("/devices/{dev_id}/backup")
def backup(dev_id: str, user=Depends(current_user)):
    res = core.backup_device(dev_id, user["username"], "manual backup")
    core.log_job("backup", dev_id, user["username"], res["ok"], res["message"])
    if not res["ok"]:
        raise HTTPException(409, res["message"])
    return res


@api.get("/devices/{dev_id}/policy")
def device_policy(dev_id: str):
    return core.policy_for(dev_id)


@api.post("/backups/run")
def backup_all(user=Depends(current_user)):
    job = core.backup_all(user["username"], "manual backup")
    if job is None:
        raise HTTPException(409, "A backup run is already in progress")
    return {"job": job}


@api.get("/jobs")
def jobs(limit: int = 100):
    return core.list_jobs(min(max(limit, 1), 500))


@api.get("/jobs/{job_id}")
def job(job_id: int):
    return core.get_job(job_id)


# ------------------------------------------------------ compliance/audit ---

@api.get("/compliance")
def compliance_overview():
    return core.compliance_overview()


@api.get("/firewall")
def firewall_overview():
    return core.firewall_overview()


@api.get("/firewall/checks")
def firewall_checks():
    return firewall.CHECKS


@api.get("/firewall/findings.csv")
def findings_csv():
    return Response(core.findings_csv(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="firewall-findings.csv"'})


# ------------------------------------------------------------- discovery ---

@api.post("/discovery/scan")
def scan(payload: dict = Body(...), user=Depends(current_user)):
    return core.scan(payload.get("cidr"), user["username"])


@api.post("/discovery/add")
def add_discovered(payload: dict = Body(...), user=Depends(current_user)):
    return core.add_discovered(payload, user["username"])


# ----------------------------------------------------------------- admin ---

@api.get("/credentials")
def credentials():
    return core.list_credentials()


@api.post("/credentials")
def add_credential(payload: dict = Body(...)):
    return {"id": core.save_credential(payload)}


@api.put("/credentials/{cred_id}")
def edit_credential(cred_id: int, payload: dict = Body(...)):
    return {"id": core.save_credential(payload, cred_id)}


@api.delete("/credentials/{cred_id}")
def delete_credential(cred_id: int):
    core.delete_credential(cred_id)
    return {"ok": True}


@api.get("/users")
def users():
    return core.list_users()


@api.post("/users")
def add_user(payload: dict = Body(...)):
    core.create_user(payload.get("username"), payload.get("password"))
    return {"ok": True}


@api.delete("/users/{user_id}")
def delete_user(user_id: int, user=Depends(current_user)):
    core.delete_user(user_id, user["id"])
    return {"ok": True}


@api.get("/settings")
def get_settings():
    return core.get_settings()


@api.put("/settings")
def put_settings(payload: dict = Body(...)):
    return core.update_settings(payload)


app.include_router(api)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    # Stamp asset URLs with their modification time so browsers never run a stale app.js / styles.css.
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    for name in ("styles.css", "app.js"):
        stamp = int((STATIC / name).stat().st_mtime)
        html = html.replace(f'"/static/{name}"', f'"/static/{name}?v={stamp}"')
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})
