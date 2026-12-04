"""NetSentinel - network config & compliance manager (clickable prototype).

Run:  uvicorn app.main:app --reload   then open http://127.0.0.1:8000
"""
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .store import STORE

STATIC = Path(__file__).resolve().parent.parent / "static"

app = FastAPI(title="NetSentinel", version="0.1.0")


def _device_or_404(dev_id: str):
    if dev_id not in STORE.devices:
        raise HTTPException(404, f"Unknown device '{dev_id}'")
    return STORE.devices[dev_id]


@app.get("/api/summary")
def summary():
    return STORE.summary()


@app.get("/api/devices")
def devices(q: str = "", site: str = "", vendor: str = "", status: str = ""):
    out = []
    ql = q.lower()
    for dev_id in STORE.devices:
        d = STORE.device_summary(dev_id)
        if ql and ql not in f"{d['hostname']} {d['ip']} {d['model']} {d['os']}".lower():
            continue
        if site and d["site"] != site:
            continue
        if vendor and d["vendor"] != vendor:
            continue
        if status and d["status"] != status:
            continue
        out.append(d)
    return sorted(out, key=lambda d: (d["site"], d["hostname"]))


@app.get("/api/devices/{dev_id}")
def device(dev_id: str):
    _device_or_404(dev_id)
    return STORE.device_summary(dev_id) | {"compliance": STORE.compliance_for(dev_id)}


@app.get("/api/devices/{dev_id}/configs")
def config_versions(dev_id: str):
    _device_or_404(dev_id)
    return STORE.versions(dev_id)


@app.get("/api/devices/{dev_id}/configs/{version}", response_class=PlainTextResponse)
def config_text(dev_id: str, version: int):
    _device_or_404(dev_id)
    ver = STORE.version_text(dev_id, version)
    if not ver:
        raise HTTPException(404, "Unknown version")
    return ver["text"]


@app.get("/api/devices/{dev_id}/diff")
def config_diff(dev_id: str, a: int = Query(...), b: int = Query(...)):
    _device_or_404(dev_id)
    lines = STORE.diff(dev_id, a, b)
    if lines is None:
        raise HTTPException(404, "Unknown version")
    return {"a": a, "b": b, "lines": lines}


@app.post("/api/devices/{dev_id}/backup")
def backup(dev_id: str):
    _device_or_404(dev_id)
    res = STORE.backup(dev_id)
    if not res["ok"]:
        raise HTTPException(409, res["message"])
    return res


@app.get("/api/compliance")
def compliance_overview():
    return STORE.compliance_overview()


class ScanRequest(BaseModel):
    cidr: str


class AddRequest(BaseModel):
    ip: str


@app.post("/api/discovery/scan")
def scan(req: ScanRequest):
    try:
        return STORE.scan(req.cidr)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/discovery/add")
def add_discovered(req: AddRequest):
    d = STORE.add_discovered(req.ip)
    if not d:
        raise HTTPException(404, "No new device discovered at that address")
    return STORE.device_summary(d["id"])


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
