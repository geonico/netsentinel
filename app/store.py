"""In-memory sample data: inventory, config history, discovery simulation.

Everything is generated deterministically from hostnames / IPs so the
prototype looks the same on every start, but lives only in memory.
"""
import difflib
import ipaddress
import random
from datetime import datetime, timedelta, timezone

from . import compliance, configs

SITES = {
    "NYC-DC1": {"city": "New York", "net": 10},
    "LON-DC2": {"city": "London", "net": 20},
    "SFO-BR1": {"city": "San Francisco", "net": 30},
    "CHI-BR2": {"city": "Chicago", "net": 40},
}
NET_TO_SITE = {v["net"]: k for k, v in SITES.items()}

FAMILY = {"Cisco": "ios", "Arista": "eos", "Juniper": "junos"}

SEED_DEVICES = [
    # hostname,         vendor,    model,            os,                role,     site,      ip
    ("nyc-core-rtr01", "Cisco", "ISR 4451", "IOS-XE 17.9.4", "router", "NYC-DC1", "10.10.0.1"),
    ("nyc-core-rtr02", "Cisco", "ISR 4451", "IOS-XE 17.9.4", "router", "NYC-DC1", "10.10.0.2"),
    ("nyc-dist-sw01", "Arista", "7280R3", "EOS 4.31.2F", "switch", "NYC-DC1", "10.10.0.11"),
    ("nyc-dist-sw02", "Arista", "7280R3", "EOS 4.30.5M", "switch", "NYC-DC1", "10.10.0.12"),
    ("nyc-acc-sw01", "Cisco", "Catalyst 9300", "IOS-XE 17.6.5", "switch", "NYC-DC1", "10.10.0.21"),
    ("nyc-acc-sw02", "Cisco", "Catalyst 9300", "IOS-XE 17.9.4", "switch", "NYC-DC1", "10.10.0.22"),
    ("lon-core-rtr01", "Juniper", "MX204", "Junos 22.4R2", "router", "LON-DC2", "10.20.0.1"),
    ("lon-dist-sw01", "Arista", "7050X3", "EOS 4.31.2F", "switch", "LON-DC2", "10.20.0.11"),
    ("lon-acc-sw01", "Cisco", "Catalyst 9200", "IOS-XE 17.3.4", "switch", "LON-DC2", "10.20.0.21"),
    ("lon-acc-sw02", "Cisco", "Catalyst 2960X", "IOS 15.2(7)E8", "switch", "LON-DC2", "10.20.0.22"),
    ("sfo-br-rtr01", "Juniper", "SRX345", "Junos 21.4R3", "router", "SFO-BR1", "10.30.0.1"),
    ("sfo-acc-sw01", "Cisco", "Catalyst 9200", "IOS-XE 17.9.4", "switch", "SFO-BR1", "10.30.0.21"),
    ("chi-br-rtr01", "Cisco", "ISR 1111", "IOS-XE 17.6.5", "router", "CHI-BR2", "10.40.0.1"),
    ("chi-acc-sw01", "Arista", "720XP", "EOS 4.29.1F", "switch", "CHI-BR2", "10.40.0.21"),
    ("chi-acc-sw02", "Cisco", "Catalyst 2960X", "IOS 15.2(4)E10", "switch", "CHI-BR2", "10.40.0.22"),
]
UNREACHABLE = {"chi-acc-sw02"}

ENGINEERS = ["a.patel", "j.moreno", "k.osei", "l.chen", "r.novak"]
VLAN_NAMES = ["PRINTERS", "IOT", "GUEST", "CAMERAS", "LAB", "WIFI-CORP", "BMS"]


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


# ---------------------------------------------------------------- changes ---

def _benign_change(device, o, rng):
    choices = ["desc"]
    if device["role"] == "switch":
        choices += ["vlan", "vlan"]
    else:
        choices += ["acl", "acl"]
    kind = rng.choice(choices)
    if kind == "vlan":
        used = {v for v, _ in o["vlans"]}
        vid = next(v for v in range(30, 400, 10) if v not in used)
        name = rng.choice(VLAN_NAMES)
        o["vlans"].append((vid, name))
        return f"Added VLAN {vid} ({name})"
    if kind == "acl":
        net = f"198.51.100.{rng.randrange(0, 255, 8)}"
        if device["family"] == "junos":
            o["acl_extra"].append(f"block-scanner-{len(o['acl_extra']) + 1} from source-address {net}/29")
        else:
            o["acl_extra"].append(f"deny   ip host {net} any")
        return f"Blocked scanner source {net} on edge ACL"
    o["uplink_desc"] = rng.choice(["Uplink to core - CKT 4471", "Uplink to core (LAG member)",
                                   "Uplink to dist pair", "Uplink - migrated 40G"])
    return "Updated uplink interface description"


FLAWS = {
    "telnet": ("Enabled Telnet for vendor TAC session", lambda o: o.update(telnet=True)),
    "snmp_public": ("Set SNMP community to 'public' for monitoring trial",
                    lambda o: o.update(snmp_community="public")),
    "ntp": ("Pointed NTP at lab server 10.0.0.99", lambda o: o.update(ntp="10.0.0.99")),
    "syslog": ("Removed remote syslog during troubleshooting", lambda o: o.update(syslog=False)),
    "banner": ("Removed login banner", lambda o: o.update(banner=False)),
    "pw_encryption": ("Disabled password encryption", lambda o: o.update(pw_encryption=False)),
    "ssh_v2": ("Removed SSH version pinning", lambda o: o.update(ssh_v2=False)),
}


def _flaw_change(device, o, rng):
    options = list(FLAWS)
    if device["family"] != "ios":
        options.remove("pw_encryption")
    if device["family"] == "eos":
        options.remove("ssh_v2")
    key = rng.choice(options)
    text, apply = FLAWS[key]
    apply(o)
    return text


# --------------------------------------------------------------- building ---

class Store:
    def __init__(self):
        self.devices = {}   # id -> device dict
        self.history = {}   # id -> list of versions (oldest first)
        self.options = {}   # id -> current option state
        self.discovered = {}  # ip -> candidate from last scans
        for row in SEED_DEVICES:
            self._seed(*row)

    # ---- inventory
    def _make_device(self, hostname, vendor, model, os, role, site, ip, via="seed"):
        rng = random.Random(hostname)
        return {
            "id": hostname, "hostname": hostname, "ip": ip, "vendor": vendor,
            "family": FAMILY[vendor], "model": model, "os": os, "role": role,
            "site": site, "city": SITES.get(site, {}).get("city", "Unassigned"),
            "serial": f"{vendor[:2].upper()}{rng.randrange(10**8, 10**9)}",
            "uptime_days": rng.randrange(3, 400),
            "status": "unreachable" if hostname in UNREACHABLE else "up",
            "discovered_via": via,
        }

    def _seed(self, hostname, vendor, model, os, role, site, ip):
        d = self._make_device(hostname, vendor, model, os, role, site, ip)
        rng = random.Random("history:" + hostname)
        o = configs.default_options(d)
        start = _now() - timedelta(days=rng.randrange(60, 120), hours=rng.randrange(0, 23))
        versions = [self._version(d, o, 1, start, "Initial baseline", "scheduled", None)]
        n_changes = rng.randrange(2, 6)
        ts = start
        for i in range(n_changes):
            ts = ts + timedelta(days=rng.randrange(4, 25), hours=rng.randrange(0, 23),
                                minutes=rng.randrange(0, 59))
            if ts > _now() - timedelta(hours=2):
                break
            notes = [_benign_change(d, o, rng)]
            if rng.random() < 0.45:
                notes.append(_flaw_change(d, o, rng))
            versions.append(self._version(d, o, len(versions) + 1, ts, "; ".join(notes),
                                          "change detected", rng.choice(ENGINEERS), versions[-1]))
        self.devices[d["id"]] = d
        self.history[d["id"]] = versions
        self.options[d["id"]] = o
        last = versions[-1]["timestamp"]
        if d["status"] == "unreachable":
            d["last_backup"] = last
            d["last_seen"] = last
        else:
            d["last_backup"] = (_now() - timedelta(hours=rng.randrange(1, 20))).isoformat()
            d["last_seen"] = (_now() - timedelta(minutes=rng.randrange(1, 15))).isoformat()

    def _version(self, d, o, n, ts, summary, source, user, prev=None):
        text = configs.render(d, o)
        added = removed = 0
        if prev:
            for line in difflib.ndiff(prev["text"].splitlines(), text.splitlines()):
                added += line.startswith("+ ")
                removed += line.startswith("- ")
        return {"version": n, "timestamp": ts.isoformat() if isinstance(ts, datetime) else ts,
                "summary": summary, "source": source, "user": user,
                "added": added, "removed": removed, "lines": text.count("\n"), "text": text}

    # ---- queries
    def latest_config(self, dev_id):
        return self.history[dev_id][-1]["text"]

    def compliance_for(self, dev_id):
        d = self.devices[dev_id]
        return compliance.evaluate(d, self.latest_config(dev_id))

    def device_summary(self, dev_id):
        d = dict(self.devices[dev_id])
        res = self.compliance_for(dev_id)
        d["compliance_score"] = compliance.score(res)
        d["violations"] = sum(r["status"] == "fail" for r in res)
        d["config_versions"] = len(self.history[dev_id])
        return d

    def versions(self, dev_id):
        return [{k: v for k, v in ver.items() if k != "text"} for ver in self.history[dev_id]]

    def version_text(self, dev_id, n):
        for ver in self.history[dev_id]:
            if ver["version"] == n:
                return ver
        return None

    def diff(self, dev_id, a, b):
        va, vb = self.version_text(dev_id, a), self.version_text(dev_id, b)
        if not va or not vb:
            return None
        out = []
        old_no = new_no = 0
        for line in difflib.unified_diff(va["text"].splitlines(), vb["text"].splitlines(),
                                         lineterm="", n=3):
            if line.startswith(("---", "+++")):
                continue
            if line.startswith("@@"):
                # @@ -a,b +c,d @@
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

    # ---- actions
    def backup(self, dev_id):
        d = self.devices[dev_id]
        if d["status"] != "up":
            return {"ok": False, "message": f"{d['hostname']} is unreachable (SSH timeout after 30s)"}
        rng = random.Random()
        now = _now()
        d["last_backup"] = now.isoformat()
        d["last_seen"] = now.isoformat()
        if rng.random() < 0.45:
            return {"ok": True, "changed": False,
                    "message": "Running config collected. No changes since last version."}
        o = self.options[dev_id]
        notes = [_benign_change(d, o, rng)]
        if rng.random() < 0.3:
            notes.append(_flaw_change(d, o, rng))
        hist = self.history[dev_id]
        ver = self._version(d, o, len(hist) + 1, now, "; ".join(notes), "manual backup",
                            rng.choice(ENGINEERS), hist[-1])
        hist.append(ver)
        return {"ok": True, "changed": True, "version": ver["version"],
                "message": f"Change detected: stored as version {ver['version']}."}

    # ---- discovery (simulated SNMP sweep)
    def scan(self, cidr):
        net = ipaddress.ip_network(cidr, strict=False)
        if net.version != 4:
            raise ValueError("Only IPv4 ranges are supported")
        if net.num_addresses > 1024:
            raise ValueError("Range too large for the prototype (max /22, 1024 addresses)")
        known = {d["ip"]: d for d in self.devices.values()}
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        results = []
        for ip in hosts:
            s = str(ip)
            if s in known:
                d = known[s]
                results.append({"ip": s, "state": "known", "hostname": d["hostname"],
                                "vendor": d["vendor"], "model": d["model"], "os": d["os"],
                                "snmp": d["status"] == "up",
                                "reachable": d["status"] == "up"})
                continue
            if s in self.discovered:
                results.append(self.discovered[s])
                continue
            rng = random.Random("scan:" + s)
            roll = rng.random()
            if roll < 0.02:
                cand = self._candidate(s, rng)
                self.discovered[s] = cand
                results.append(cand)
            elif roll < 0.05:
                results.append({"ip": s, "state": "ping-only", "hostname": None, "vendor": None,
                                "model": None, "os": None, "snmp": False, "reachable": True})
        return {"cidr": str(net), "scanned": len(hosts), "results": results,
                "counts": {k: sum(r["state"] == k for r in results)
                           for k in ("known", "new", "ping-only")}}

    def _candidate(self, ip, rng):
        vendor, model, os, role = rng.choice([
            ("Cisco", "Catalyst 9200", "IOS-XE 17.9.4", "switch"),
            ("Cisco", "Catalyst 2960X", "IOS 15.2(7)E8", "switch"),
            ("Arista", "720XP", "EOS 4.31.2F", "switch"),
            ("Juniper", "EX2300", "Junos 22.4R2", "switch"),
            ("Cisco", "ISR 1111", "IOS-XE 17.6.5", "router"),
        ])
        octets = ip.split(".")
        site = NET_TO_SITE.get(int(octets[1]), "Unassigned")
        prefix = site.split("-")[0].lower() if site != "Unassigned" else "unk"
        kind = "rtr" if role == "router" else "sw"
        return {"ip": ip, "state": "new", "hostname": f"{prefix}-{kind}-{octets[2]}-{octets[3]}",
                "vendor": vendor, "model": model, "os": os, "role": role, "site": site,
                "snmp": True, "reachable": True}

    def add_discovered(self, ip):
        cand = self.discovered.get(ip)
        if not cand or cand["state"] != "new":
            return None
        d = self._make_device(cand["hostname"], cand["vendor"], cand["model"], cand["os"],
                              cand["role"], cand["site"], ip, via="discovery")
        rng = random.Random("onboard:" + ip)
        o = configs.default_options(d)
        # Freshly found devices are rarely clean: give them one or two gaps.
        for _ in range(rng.randrange(1, 3)):
            _flaw_change(d, o, rng)
        now = _now()
        self.devices[d["id"]] = d
        self.options[d["id"]] = o
        self.history[d["id"]] = [self._version(d, o, 1, now, "Initial backup after discovery",
                                               "discovery", None)]
        d["last_backup"] = d["last_seen"] = now.isoformat()
        cand["state"] = "known"
        return d

    # ---- dashboard
    def summary(self):
        devs = [self.device_summary(i) for i in self.devices]
        all_results = {i: self.compliance_for(i) for i in self.devices}
        sev = {s: 0 for s in compliance.SEVERITY_ORDER}
        for res in all_results.values():
            for r in res:
                if r["status"] == "fail":
                    sev[r["severity"]] += 1
        cutoff = _now() - timedelta(days=7)
        changes = []
        for dev_id, hist in self.history.items():
            for v in hist[1:]:
                changes.append({"device": dev_id, "version": v["version"], "timestamp": v["timestamp"],
                                "summary": v["summary"], "user": v["user"],
                                "added": v["added"], "removed": v["removed"]})
        changes.sort(key=lambda c: c["timestamp"], reverse=True)
        by_site = {}
        for d in devs:
            s = by_site.setdefault(d["site"], {"site": d["site"], "devices": 0, "compliant": 0})
            s["devices"] += 1
            s["compliant"] += d["violations"] == 0
        return {
            "devices": len(devs),
            "up": sum(d["status"] == "up" for d in devs),
            "unreachable": sum(d["status"] != "up" for d in devs),
            "compliant_devices": sum(d["violations"] == 0 for d in devs),
            "avg_score": round(sum(d["compliance_score"] for d in devs) / max(len(devs), 1)),
            "violations_by_severity": sev,
            "changes_7d": sum(c["timestamp"] >= cutoff.isoformat() for c in changes),
            "recent_changes": changes[:8],
            "sites": sorted(by_site.values(), key=lambda s: s["site"]),
            "vendors": {v: sum(d["vendor"] == v for d in devs) for v in FAMILY},
        }

    def compliance_overview(self):
        rules = compliance.public_rules()
        stats = {r["id"]: {"pass": 0, "fail": 0, "na": 0} for r in rules}
        violations = []
        for dev_id in self.devices:
            d = self.devices[dev_id]
            for r in self.compliance_for(dev_id):
                stats[r["rule_id"]][r["status"]] += 1
                if r["status"] == "fail":
                    violations.append(r | {"device": dev_id, "site": d["site"], "vendor": d["vendor"]})
        violations.sort(key=lambda v: (compliance.SEVERITY_ORDER[v["severity"]], v["device"]))
        for r in rules:
            r.update(stats[r["id"]])
        return {"rules": rules, "violations": violations}


STORE = Store()
