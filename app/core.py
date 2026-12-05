"""Application logic: inventory, backups, history, compliance, firewall audit, discovery."""
import csv
import difflib
import hashlib
import io
import ipaddress
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from . import compliance, db, demo, discovery, drivers, firewall, parsers, security, settings
from .drivers import DriverError, FIREWALL_PLATFORMS, PLATFORMS

ROLES = ["router", "switch", "firewall", "other"]


class NotFound(Exception):
    pass


class Invalid(Exception):
    pass


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def now_iso():
    return _now().isoformat()


# ------------------------------------------------------------- inventory ---

def _slug(hostname):
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", hostname.strip()).strip("-").lower()
    return s or "device"


def device_row(dev_id):
    d = db.one("SELECT * FROM devices WHERE id = ?", (dev_id,))
    if not d:
        raise NotFound(f"Unknown device '{dev_id}'")
    return d


def _validate_device(data, partial=False):
    out = {}
    if not partial or "hostname" in data:
        h = (data.get("hostname") or "").strip()
        if not h or len(h) > 100:
            raise Invalid("Hostname is required (max 100 characters)")
        out["hostname"] = h
    if not partial or "ip" in data:
        try:
            out["ip"] = str(ipaddress.ip_address((data.get("ip") or "").strip()))
        except ValueError:
            raise Invalid("Management IP must be a valid IP address")
    if not partial or "platform" in data:
        if data.get("platform") not in PLATFORMS:
            raise Invalid("Platform must be one of: " + ", ".join(PLATFORMS))
        out["platform"] = data["platform"]
        out["vendor"] = PLATFORMS[data["platform"]][1]
    if not partial or "role" in data:
        role = data.get("role") or "other"
        if role not in ROLES:
            raise Invalid("Role must be one of: " + ", ".join(ROLES))
        out["role"] = role
    if not partial or "site" in data:
        out["site"] = (data.get("site") or "").strip()[:60] or "Unassigned"
    if not partial or "credential_id" in data:
        cid = data.get("credential_id")
        if cid in ("", None):
            out["credential_id"] = None
        else:
            if not db.one("SELECT id FROM credentials WHERE id = ?", (int(cid),)):
                raise Invalid("Unknown credential profile")
            out["credential_id"] = int(cid)
    return out


def create_device(data, via="manual"):
    v = _validate_device(data)
    if db.one("SELECT id FROM devices WHERE ip = ?", (v["ip"],)):
        raise Invalid(f"A device with IP {v['ip']} is already in the inventory")
    dev_id = base = _slug(v["hostname"])
    n = 2
    while db.one("SELECT id FROM devices WHERE id = ?", (dev_id,)):
        dev_id, n = f"{base}-{n}", n + 1
    db.run("INSERT INTO devices(id, hostname, ip, platform, vendor, role, site, credential_id, status, "
           "added_via, created) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
           (dev_id, v["hostname"], v["ip"], v["platform"], v["vendor"], v["role"], v["site"],
            v["credential_id"], "unknown", via, now_iso()))
    return device_summary(device_row(dev_id))


def update_device(dev_id, data):
    device_row(dev_id)
    v = _validate_device(data, partial=True)
    if "ip" in v and db.one("SELECT id FROM devices WHERE ip = ? AND id != ?", (v["ip"], dev_id)):
        raise Invalid(f"Another device already uses IP {v['ip']}")
    if v:
        cols = ", ".join(f"{k} = ?" for k in v)
        db.run(f"UPDATE devices SET {cols} WHERE id = ?", (*v.values(), dev_id))
    _policy_cache.pop(dev_id, None)
    return device_summary(device_row(dev_id))


def delete_device(dev_id):
    device_row(dev_id)
    db.run("DELETE FROM devices WHERE id = ?", (dev_id,))
    _policy_cache.pop(dev_id, None)


def latest_version(dev_id):
    return db.one("SELECT * FROM config_versions WHERE device_id = ? ORDER BY version DESC LIMIT 1", (dev_id,))


def is_firewall(d, latest=None):
    if d["platform"] not in FIREWALL_PLATFORMS:
        return False
    if d["role"] == "firewall":
        return True
    latest = latest or latest_version(d["id"])
    return bool(latest and _policy(d, latest)["rules"])


def device_summary(d):
    out = dict(d)
    latest = latest_version(d["id"])
    out["platform_label"] = PLATFORMS.get(d["platform"], (d["platform"],))[0]
    out["config_versions"] = db.one("SELECT COUNT(*) AS n FROM config_versions WHERE device_id = ?",
                                    (d["id"],))["n"]
    cred = db.one("SELECT name FROM credentials WHERE id = ?", (d["credential_id"],)) if d["credential_id"] else None
    out["credential_name"] = cred["name"] if cred else None
    if latest:
        res = compliance.evaluate(d, latest["text"])
        out["compliance_score"] = compliance.score(res)
        out["violations"] = sum(r["status"] == "fail" for r in res)
    else:
        out["compliance_score"] = None
        out["violations"] = 0
    out["is_firewall"] = is_firewall(d, latest)
    if out["is_firewall"] and latest:
        p = _policy(d, latest)
        out["policy_score"] = p["score"]
        out["policy_findings"] = len(p["findings"])
        out["policy_rules"] = len(p["rules"])
    return out


def list_devices(q="", site="", platform="", status=""):
    rows = db.q("SELECT * FROM devices ORDER BY site, hostname")
    ql = q.lower()
    out = []
    for d in rows:
        if ql and ql not in f"{d['hostname']} {d['ip']} {d['model'] or ''} {d['os'] or ''}".lower():
            continue
        if site and d["site"] != site:
            continue
        if platform and d["platform"] != platform:
            continue
        if status and d["status"] != status:
            continue
        out.append(device_summary(d))
    return out


# -------------------------------------------------------------- versions ---

def _changed_contexts(old, new):
    a, b = old.splitlines(), new.splitlines()
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    labels = []

    def ctx(lines, i):
        line = lines[i]
        if line.startswith((" ", "\t")):
            for k in range(i - 1, -1, -1):
                if lines[k] and not lines[k].startswith((" ", "\t", "!")):
                    return lines[k].strip()
        toks = line.split()
        if toks[:1] in (["set"], ["deactivate"], ["delete"]):
            return " ".join(toks[1:4])
        return " ".join(toks[:3])

    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        for i in range(i1, i2):
            if a[i].strip():
                labels.append(ctx(a, i))
        for j in range(j1, j2):
            if b[j].strip():
                labels.append(ctx(b, j))
    seen = []
    for l in labels:
        if l and l not in seen:
            seen.append(l)
    return seen


def store_version(dev_id, text, ts, summary=None, source="manual backup", user=None):
    """Store a config version if it differs from the latest. Returns the version row or None."""
    sha = hashlib.sha256(text.encode()).hexdigest()
    prev = latest_version(dev_id)
    if prev and prev["sha256"] == sha:
        return None
    added = removed = 0
    if prev:
        for line in difflib.ndiff(prev["text"].splitlines(), text.splitlines()):
            added += line.startswith("+ ")
            removed += line.startswith("- ")
        if not summary:
            ctxs = _changed_contexts(prev["text"], text)
            summary = "Changed " + ", ".join(ctxs[:3]) + (f" and {len(ctxs) - 3} more" if len(ctxs) > 3 else "") \
                if ctxs else "Configuration changed"
    else:
        summary = summary or "Initial backup"
    n = (prev["version"] + 1) if prev else 1
    db.run("INSERT INTO config_versions(device_id, version, ts, text, sha256, summary, source, user, added, "
           "removed, lines) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
           (dev_id, n, ts, text, sha, summary, source, user, added, removed, text.count("\n")))
    return latest_version(dev_id)


def versions(dev_id):
    device_row(dev_id)
    return db.q("SELECT version, ts AS timestamp, summary, source, user, added, removed, lines "
                "FROM config_versions WHERE device_id = ? ORDER BY version", (dev_id,))


def version_text(dev_id, n):
    v = db.one("SELECT text FROM config_versions WHERE device_id = ? AND version = ?", (dev_id, n))
    if not v:
        raise NotFound("Unknown version")
    return v["text"]


def diff(dev_id, a, b):
    ta, tb = version_text(dev_id, a), version_text(dev_id, b)
    out = []
    old_no = new_no = 0
    for line in difflib.unified_diff(ta.splitlines(), tb.splitlines(), lineterm="", n=3):
        if line.startswith(("---", "+++")):
            continue
        if line.startswith("@@"):
            parts = line.split()
            old_no = int(parts[1][1:].split(",")[0]) - 1
            new_no = int(parts[2][1:].split(",")[0]) - 1
            out.append({"type": "hunk", "text": line})
        elif line.startswith("+"):
            new_no += 1
            out.append({"type": "add", "text": line[1:], "new": new_no})
        elif line.startswith("-"):
            old_no += 1
            out.append({"type": "del", "text": line[1:], "old": old_no})
        else:
            old_no += 1
            new_no += 1
            out.append({"type": "ctx", "text": line[1:], "old": old_no, "new": new_no})
    return out


# ------------------------------------------------------------ compliance ---

def compliance_for(dev_id):
    d = device_row(dev_id)
    latest = latest_version(dev_id)
    return compliance.evaluate(d, latest["text"]) if latest else []


def compliance_overview():
    rules = compliance.public_rules()
    stats = {r["id"]: {"pass": 0, "fail": 0, "na": 0} for r in rules}
    violations = []
    for d in db.q("SELECT * FROM devices"):
        latest = latest_version(d["id"])
        if not latest:
            continue
        for r in compliance.evaluate(d, latest["text"]):
            stats[r["rule_id"]][r["status"]] += 1
            if r["status"] == "fail":
                violations.append(r | {"device": d["id"], "hostname": d["hostname"], "site": d["site"],
                                       "vendor": d["vendor"]})
    violations.sort(key=lambda v: (compliance.SEVERITY_ORDER[v["severity"]], v["device"]))
    for r in rules:
        r.update(stats[r["id"]])
    return {"rules": rules, "violations": violations}


# -------------------------------------------------------------- firewall ---

_policy_cache = {}
_cache_lock = threading.Lock()


def internet_zones():
    raw = db.get_setting("internet_zones")
    return [z.strip() for z in raw.split(",") if z.strip()] if raw else firewall.DEFAULT_INTERNET_ZONES


def _policy(d, latest):
    stamp = db.one("SELECT MAX(updated) AS u, COUNT(*) AS n FROM fw_rule_stats WHERE device_id = ?", (d["id"],))
    key = (latest["sha256"], stamp["u"], stamp["n"], ",".join(internet_zones()))
    with _cache_lock:
        hit = _policy_cache.get(d["id"])
        if hit and hit[0] == key:
            return hit[1]
    p = parsers.parse_policy(d["platform"], latest["text"])
    stats = {r["rule_key"]: r for r in db.q("SELECT * FROM fw_rule_stats WHERE device_id = ?", (d["id"],))}
    for r in p["rules"]:
        s = stats.get(r["key"])
        if s:
            r["hits"], r["last_hit"], r["first_seen"] = s["hits"], s["last_hit"], s["first_seen"]
    findings = firewall.audit(p["rules"], p["objects"], p["services"], internet_zones=internet_zones())
    p["findings"] = findings
    p["score"] = firewall.policy_score(findings)
    with _cache_lock:
        _policy_cache[d["id"]] = (key, p)
    return p


def update_rule_stats(dev_id, text, hits, ts):
    d = device_row(dev_id)
    rules = parsers.parse_policy(d["platform"], text)["rules"]
    for r in rules:
        db.run("INSERT OR IGNORE INTO fw_rule_stats(device_id, rule_key, first_seen, updated) VALUES(?,?,?,?)",
               (dev_id, r["key"], ts, ts))
        if hits is not None:
            h = hits.get(r["name"])
            db.run("UPDATE fw_rule_stats SET hits = ?, last_hit = ?, updated = ? WHERE device_id = ? AND rule_key = ?",
                   (h[0] if h else None, h[1] if h else None, ts, dev_id, r["key"]))


def policy_for(dev_id):
    d = device_row(dev_id)
    latest = latest_version(dev_id)
    if not latest or not is_firewall(d, latest):
        raise NotFound(f"{d['hostname']} has no firewall policy to audit")
    p = _policy(d, latest)
    finding_by_rule = {}
    for f in p["findings"]:
        if f["rule_key"]:
            finding_by_rule.setdefault(f["rule_key"], []).append(
                {"check_id": f["check_id"], "name": f["name"], "severity": f["severity"]})
    rules = []
    for r in p["rules"]:
        rules.append(r | {"findings": finding_by_rule.get(r["key"], []),
                          "src_detail": firewall.describe_objects(r["src"], p["objects"]),
                          "dst_detail": firewall.describe_objects(r["dst"], p["objects"]),
                          "svc_detail": firewall.describe_services(r["svc"], p["services"])})
    hits_known = any(r["hits"] is not None for r in p["rules"])
    return {"device": d["id"], "hostname": d["hostname"], "platform": d["platform"],
            "version": latest["version"], "score": p["score"], "rules": rules, "findings": p["findings"],
            "hits_known": hits_known,
            "sections": sorted({r["section"] for r in p["rules"]}, key=[r["section"] for r in p["rules"]].index)}


def _firewalls():
    out = []
    for d in db.q("SELECT * FROM devices ORDER BY site, hostname"):
        latest = latest_version(d["id"])
        if latest and is_firewall(d, latest):
            out.append((d, latest, _policy(d, latest)))
    return out


def firewall_overview():
    fws, findings = [], []
    counts = {c["id"]: 0 for c in firewall.CHECKS}
    rules_total = 0
    for d, latest, p in _firewalls():
        by_sev = {s: 0 for s in firewall.SEVERITY_ORDER}
        for f in p["findings"]:
            by_sev[f["severity"]] += 1
            counts[f["check_id"]] += 1
            findings.append(f | {"device": d["id"], "hostname": d["hostname"], "site": d["site"],
                                 "vendor": d["vendor"]})
        rules_total += len(p["rules"])
        fws.append({"id": d["id"], "hostname": d["hostname"], "vendor": d["vendor"], "model": d["model"],
                    "platform": d["platform"], "site": d["site"], "rules": len(p["rules"]),
                    "enabled_rules": sum(r["enabled"] for r in p["rules"]), "score": p["score"],
                    "findings": len(p["findings"]), "by_severity": by_sev, "version": latest["version"],
                    "last_backup": d["last_backup"]})
    findings.sort(key=lambda f: (firewall.SEVERITY_ORDER[f["severity"]], f["hostname"], f["section"] or "",
                                 f["position"] or 10**6))
    checks = [c | {"count": counts[c["id"]]} for c in firewall.CHECKS]
    sev = {s: sum(f["severity"] == s for f in findings) for s in firewall.SEVERITY_ORDER}
    return {"firewalls": fws, "checks": checks, "findings": findings, "rules_total": rules_total,
            "by_severity": sev, "internet_zones": internet_zones(),
            "avg_score": round(sum(f["score"] for f in fws) / len(fws)) if fws else None}


def findings_csv():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["firewall", "site", "vendor", "severity", "check_id", "check", "section", "position",
                "rule", "detail", "recommendation"])
    for f in firewall_overview()["findings"]:
        w.writerow([f["hostname"], f["site"], f["vendor"], f["severity"], f["check_id"], f["name"],
                    f["section"], f["position"] or "", f["rule_name"] or "", f["detail"], f["recommendation"]])
    return buf.getvalue()


# ---------------------------------------------------------------- backups ---

def backup_device(dev_id, user=None, source="manual backup"):
    d = device_row(dev_id)
    now = now_iso()
    db.run("UPDATE devices SET last_attempt = ? WHERE id = ?", (now, dev_id))
    try:
        if demo.is_demo_device(dev_id):
            res = demo.fetch(d)
        else:
            res = drivers.fetch(d, credential_secret(d["credential_id"]))
    except DriverError as e:
        msg = str(e)
        status = "unreachable" if "Timed out" in msg or "timed out" in msg else "error"
        db.run("UPDATE devices SET status = ?, last_error = ? WHERE id = ?", (status, msg, dev_id))
        return {"ok": False, "device": dev_id, "message": f"{d['hostname']}: {msg}"}
    facts = {k: v for k, v in (res.get("facts") or {}).items() if v}
    cols = ", ".join(f"{k} = ?" for k in facts)
    db.run(f"UPDATE devices SET status = 'up', last_seen = ?, last_backup = ?, last_error = NULL"
           f"{', ' + cols if cols else ''} WHERE id = ?", (now, now, *facts.values(), dev_id))
    who = f"{source} ({user})" if user else source
    ver = store_version(dev_id, res["config"], now, res.get("note"), who, res.get("user"))
    if d["platform"] in FIREWALL_PLATFORMS:
        update_rule_stats(dev_id, res["config"], res.get("hits"), now)
    if ver:
        return {"ok": True, "changed": True, "device": dev_id, "version": ver["version"],
                "message": f"Change detected: stored as version {ver['version']}." if ver["version"] > 1
                else "First backup stored as version 1."}
    return {"ok": True, "changed": False, "device": dev_id,
            "message": "Running config collected. No changes since last version."}


def _job_start(kind, target, user, total=0):
    return db.run("INSERT INTO jobs(kind, target, started, status, user, total) VALUES(?,?,?,?,?,?)",
                  (kind, target, now_iso(), "running", user, total))


def _job_finish(job_id, status, message):
    db.run("UPDATE jobs SET finished = ?, status = ?, message = ? WHERE id = ?",
           (now_iso(), status, message, job_id))


def log_job(kind, target, user, ok, message):
    jid = _job_start(kind, target, user, 1)
    db.run("UPDATE jobs SET done = 1 WHERE id = ?", (jid,))
    _job_finish(jid, "ok" if ok else "failed", message)


_backup_lock = threading.Lock()


def backup_all(user=None, source="scheduled backup", wait=False):
    """Back up every device in the background. Returns the job id (or None if one is running)."""
    if not _backup_lock.acquire(blocking=False):
        return None
    ids = [r["id"] for r in db.q("SELECT id FROM devices ORDER BY hostname")]
    job = _job_start("backup-all", f"{len(ids)} devices", user, len(ids))

    def work():
        ok = changed = 0
        failures = []
        try:
            with ThreadPoolExecutor(max_workers=settings.BACKUP_WORKERS) as pool:
                for res in pool.map(lambda i: _safe_backup(i, user, source), ids):
                    db.run("UPDATE jobs SET done = done + 1 WHERE id = ?", (job,))
                    if res["ok"]:
                        ok += 1
                        changed += res.get("changed", False)
                    else:
                        failures.append(res["message"])
            msg = f"{ok} of {len(ids)} backed up, {changed} changed"
            if failures:
                msg += f"; {len(failures)} failed: " + " | ".join(failures[:5])
            _job_finish(job, "ok" if not failures else "partial", msg)
        except Exception as e:
            _job_finish(job, "failed", f"{type(e).__name__}: {e}")
        finally:
            _backup_lock.release()

    t = threading.Thread(target=work, daemon=True, name="backup-all")
    t.start()
    if wait:
        t.join()
    return job


def _safe_backup(dev_id, user, source):
    try:
        return backup_device(dev_id, user, source)
    except Exception as e:
        return {"ok": False, "device": dev_id, "message": f"{dev_id}: {type(e).__name__}: {e}"}


def list_jobs(limit=50):
    return db.q("SELECT * FROM jobs ORDER BY id DESC LIMIT ?", (limit,))


def get_job(job_id):
    j = db.one("SELECT * FROM jobs WHERE id = ?", (job_id,))
    if not j:
        raise NotFound("Unknown job")
    return j


# ------------------------------------------------------------ credentials ---

def list_credentials():
    rows = db.q("SELECT c.*, (SELECT COUNT(*) FROM devices d WHERE d.credential_id = c.id) AS devices "
                "FROM credentials c ORDER BY name")
    return [{"id": r["id"], "name": r["name"], "username": r["username"], "port": r["port"],
             "has_password": bool(r["password_enc"]), "has_enable": bool(r["enable_enc"]),
             "has_snmp": bool(r["snmp_enc"]), "devices": r["devices"], "created": r["created"]}
            for r in rows]


def save_credential(data, cred_id=None):
    name = (data.get("name") or "").strip()
    if not name or len(name) > 60:
        raise Invalid("Profile name is required (max 60 characters)")
    try:
        port = int(data.get("port") or 22)
        assert 1 <= port <= 65535
    except (ValueError, AssertionError):
        raise Invalid("SSH port must be 1-65535")
    clash = db.one("SELECT id FROM credentials WHERE name = ? AND id != ?", (name, cred_id or -1))
    if clash:
        raise Invalid(f"A profile named '{name}' already exists")
    fields = {"name": name, "username": (data.get("username") or "").strip(), "port": port}
    # Secrets: only overwrite when a new value is supplied; "clear_*" removes them.
    for key, col in (("password", "password_enc"), ("enable", "enable_enc"), ("snmp", "snmp_enc")):
        if data.get(f"clear_{key}"):
            fields[col] = None
        elif data.get(key):
            fields[col] = security.encrypt(data[key])
    if cred_id is None:
        fields["created"] = now_iso()
        cols = ", ".join(fields)
        return db.run(f"INSERT INTO credentials({cols}) VALUES({', '.join('?' * len(fields))})",
                      tuple(fields.values()))
    if not db.one("SELECT id FROM credentials WHERE id = ?", (cred_id,)):
        raise NotFound("Unknown credential profile")
    db.run(f"UPDATE credentials SET {', '.join(f'{k} = ?' for k in fields)} WHERE id = ?",
           (*fields.values(), cred_id))
    return cred_id


def delete_credential(cred_id):
    db.run("DELETE FROM credentials WHERE id = ?", (cred_id,))


def credential_secret(cred_id):
    if not cred_id:
        return None
    r = db.one("SELECT * FROM credentials WHERE id = ?", (cred_id,))
    if not r:
        return None
    return {"username": r["username"], "password": security.decrypt(r["password_enc"]),
            "enable": security.decrypt(r["enable_enc"]), "port": r["port"]}


def snmp_communities():
    out = []
    for r in db.q("SELECT snmp_enc FROM credentials WHERE snmp_enc IS NOT NULL"):
        c = security.decrypt(r["snmp_enc"])
        if c and c not in out:
            out.append(c)
    return out


# -------------------------------------------------------------- discovery ---

def scan(cidr, user=None):
    try:
        net = ipaddress.ip_network((cidr or "").strip(), strict=False)
    except ValueError:
        raise Invalid("Enter a range in CIDR notation, e.g. 10.10.0.0/24")
    if net.version != 4:
        raise Invalid("Only IPv4 ranges are supported")
    if net.num_addresses > discovery.MAX_ADDRESSES:
        raise Invalid(f"Range too large (max /20, {discovery.MAX_ADDRESSES} addresses)")
    use_demo = settings.DEMO and demo.is_demo_range(str(net))
    if use_demo:
        cidr_s, scanned, found = demo.scan(str(net))
    else:
        communities = snmp_communities()
        cidr_s, scanned, found = discovery.scan(str(net), communities)
    known = {d["ip"]: d for d in db.q("SELECT * FROM devices")}
    results = []
    ts = now_iso()
    for r in found:
        if r["ip"] in known:
            d = known[r["ip"]]
            results.append({"ip": r["ip"], "state": "known", "device": d["id"], "hostname": d["hostname"],
                            "vendor": d["vendor"], "model": d["model"], "os": d["os"], "platform": d["platform"],
                            "site": d["site"]})
            continue
        state = "new" if (r["snmp"] or r["platform"] or r["ssh_banner"]) else "ping-only"
        extra = r.get("_demo") or {}
        row = {"ip": r["ip"], "state": state, "hostname": r["sysname"], "vendor": r["vendor"],
               "model": r["model"], "os": r["os"], "platform": r["platform"], "sysdescr": r["sysdescr"],
               "ssh_banner": r["ssh_banner"], "site": extra.get("site"), "role": extra.get("role")}
        db.run("INSERT OR REPLACE INTO discovery(ip, cidr, state, sysname, sysdescr, vendor, platform, model, os, "
               "ssh_banner, ts, demo) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
               (r["ip"], cidr_s, state, r["sysname"], r["sysdescr"], r["vendor"], r["platform"], r["model"],
                r["os"], r["ssh_banner"], ts,
                f"{extra.get('role')}|{extra.get('site')}" if use_demo and state == "new" else None))
        results.append(row)
    counts = {k: sum(x["state"] == k for x in results) for k in ("known", "new", "ping-only")}
    log_job("discovery", cidr_s, user, True,
            f"{scanned} addresses: {counts['known']} managed, {counts['new']} new, {counts['ping-only']} ping-only")
    return {"cidr": cidr_s, "scanned": scanned, "results": results, "counts": counts,
            "simulated": use_demo, "communities": 0 if use_demo else len(snmp_communities())}


def add_discovered(data, user=None):
    ip = (data.get("ip") or "").strip()
    found = db.one("SELECT * FROM discovery WHERE ip = ?", (ip,))
    payload = {"hostname": data.get("hostname") or (found or {}).get("sysname") or ip,
               "ip": ip, "platform": data.get("platform") or (found or {}).get("platform"),
               "role": data.get("role") or "other", "site": data.get("site") or "",
               "credential_id": data.get("credential_id")}
    if found and found["demo"]:
        role, site = found["demo"].split("|")
        payload["role"], payload["site"] = data.get("role") or role, data.get("site") or site
        payload["credential_id"] = payload["credential_id"] or \
            (db.one("SELECT id FROM credentials WHERE name = ?", (demo.DEMO_CREDENTIAL,)) or {}).get("id")
    dev = create_device(payload, via="discovery")
    if found and (found["model"] or found["os"]):
        db.run("UPDATE devices SET model = ?, os = ? WHERE id = ?", (found["model"], found["os"], dev["id"]))
    if found and found["demo"]:
        demo.onboard(dev["id"], ip, dev["platform"], dev["role"], dev["site"], found["model"], found["os"])
    db.run("UPDATE discovery SET state = 'known' WHERE ip = ?", (ip,))
    res = backup_device(dev["id"], user, "initial backup")
    log_job("add-device", dev["hostname"], user, res["ok"], res["message"])
    return {"device": device_summary(device_row(dev["id"])), "backup": res}


# -------------------------------------------------------------- dashboard ---

def summary():
    devs = [device_summary(d) for d in db.q("SELECT * FROM devices")]
    sev = {s: 0 for s in compliance.SEVERITY_ORDER}
    for d in devs:
        for r in compliance_for(d["id"]):
            if r["status"] == "fail":
                sev[r["severity"]] += 1
    cutoff = (_now() - timedelta(days=7)).isoformat()
    changes = db.q("SELECT v.device_id AS device, d.hostname, v.version, v.ts AS timestamp, v.summary, "
                   "v.user, v.source, v.added, v.removed FROM config_versions v JOIN devices d ON d.id = v.device_id "
                   "WHERE v.version > 1 ORDER BY v.ts DESC LIMIT 8")
    by_site = {}
    for d in devs:
        s = by_site.setdefault(d["site"], {"site": d["site"], "devices": 0, "compliant": 0})
        s["devices"] += 1
        s["compliant"] += d["violations"] == 0 and d["compliance_score"] is not None
    backed = [d for d in devs if d["compliance_score"] is not None]
    fw = firewall_overview()
    worst = sorted(fw["firewalls"], key=lambda f: f["score"])[:5]
    return {
        "devices": len(devs),
        "up": sum(d["status"] == "up" for d in devs),
        "unreachable": sum(d["status"] in ("unreachable", "error") for d in devs),
        "never_backed_up": sum(d["config_versions"] == 0 for d in devs),
        "compliant_devices": sum(d["violations"] == 0 for d in backed),
        "avg_score": round(sum(d["compliance_score"] for d in backed) / len(backed)) if backed else None,
        "violations_by_severity": sev,
        "changes_7d": db.one("SELECT COUNT(*) AS n FROM config_versions WHERE version > 1 AND ts >= ?",
                             (cutoff,))["n"],
        "recent_changes": changes,
        "sites": sorted(by_site.values(), key=lambda s: s["site"]),
        "firewall": {"count": len(fw["firewalls"]), "avg_score": fw["avg_score"], "by_severity": fw["by_severity"],
                     "worst": worst, "rules": fw["rules_total"]},
        "demo": settings.DEMO,
    }


# --------------------------------------------------------- users/settings ---

def list_users():
    return db.q("SELECT id, username, created FROM users ORDER BY username")


def create_user(username, password):
    username = (username or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9._-]{2,32}", username):
        raise Invalid("Username: 2-32 characters, letters, digits, . _ -")
    try:
        security.check_password_policy(password)
    except ValueError as e:
        raise Invalid(str(e))
    if db.one("SELECT id FROM users WHERE username = ?", (username,)):
        raise Invalid("That username is taken")
    db.run("INSERT INTO users(username, pw_hash, created) VALUES(?,?,?)",
           (username, security.hash_password(password), now_iso()))


def delete_user(user_id, current_user_id):
    if user_id == current_user_id:
        raise Invalid("You can't delete your own account")
    db.run("DELETE FROM users WHERE id = ?", (user_id,))


def change_password(user_id, current, new):
    u = db.one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not u or not security.verify_password(current or "", u["pw_hash"]):
        raise Invalid("Current password is incorrect")
    try:
        security.check_password_policy(new)
    except ValueError as e:
        raise Invalid(str(e))
    db.run("UPDATE users SET pw_hash = ? WHERE id = ?", (security.hash_password(new), user_id))
    db.run("DELETE FROM sessions WHERE user_id = ?", (user_id,))


def get_settings():
    return {"backup_enabled": db.get_setting("backup_enabled", "1") == "1",
            "backup_time": db.get_setting("backup_time", "02:00"),
            "internet_zones": ", ".join(internet_zones()),
            "last_scheduled_run": db.get_setting("last_scheduled_run"),
            "demo": settings.DEMO}


def update_settings(data):
    if "backup_enabled" in data:
        db.set_setting("backup_enabled", "1" if data["backup_enabled"] else "0")
    if "backup_time" in data:
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", data["backup_time"] or ""):
            raise Invalid("Backup time must be HH:MM (24-hour)")
        db.set_setting("backup_time", data["backup_time"])
    if "internet_zones" in data:
        zones = [z.strip().lower() for z in (data["internet_zones"] or "").split(",") if z.strip()]
        if not zones:
            raise Invalid("List at least one internet-facing zone or interface name")
        db.set_setting("internet_zones", ",".join(zones))
        with _cache_lock:
            _policy_cache.clear()
    return get_settings()
