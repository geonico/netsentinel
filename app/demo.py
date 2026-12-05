"""Demo mode: a simulated network behind a fake device driver.

Enabled with NETSENTINEL_DEMO=1. On first start the database is seeded with 18
devices and a few months of config history. "Backups" of demo devices go through
DemoDriver, which mutates a stored option state and renders vendor-style configs;
everything downstream (diffs, compliance, firewall parsing and audit) is the same
code path used for real devices.
"""
import ipaddress
import json
import random
from datetime import datetime, timedelta, timezone

from . import configs, db, demo_fw
from .drivers import DriverError

SITES = {
    "NYC-DC1": {"city": "New York", "net": 10},
    "LON-DC2": {"city": "London", "net": 20},
    "SFO-BR1": {"city": "San Francisco", "net": 30},
    "CHI-BR2": {"city": "Chicago", "net": 40},
}
NET_TO_SITE = {v["net"]: k for k, v in SITES.items()}
VENDOR = {"ios": "Cisco", "asa": "Cisco", "eos": "Arista", "junos": "Juniper",
          "panos": "Palo Alto", "fortios": "Fortinet"}

SEED_DEVICES = [
    # hostname,         platform,  model,            os,                role,       site,      ip
    ("nyc-core-rtr01", "ios", "ISR 4451", "IOS-XE 17.9.4", "router", "NYC-DC1", "10.10.0.1"),
    ("nyc-core-rtr02", "ios", "ISR 4451", "IOS-XE 17.9.4", "router", "NYC-DC1", "10.10.0.2"),
    ("nyc-edge-fw01", "panos", "PA-3220", "PAN-OS 10.2.7", "firewall", "NYC-DC1", "10.10.0.5"),
    ("nyc-dist-sw01", "eos", "7280R3", "EOS 4.31.2F", "switch", "NYC-DC1", "10.10.0.11"),
    ("nyc-dist-sw02", "eos", "7280R3", "EOS 4.30.5M", "switch", "NYC-DC1", "10.10.0.12"),
    ("nyc-acc-sw01", "ios", "Catalyst 9300", "IOS-XE 17.6.5", "switch", "NYC-DC1", "10.10.0.21"),
    ("nyc-acc-sw02", "ios", "Catalyst 9300", "IOS-XE 17.9.4", "switch", "NYC-DC1", "10.10.0.22"),
    ("lon-core-rtr01", "junos", "MX204", "Junos 22.4R2", "router", "LON-DC2", "10.20.0.1"),
    ("lon-edge-fw01", "fortios", "FortiGate-200F", "FortiOS 7.2.8", "firewall", "LON-DC2", "10.20.0.5"),
    ("lon-dist-sw01", "eos", "7050X3", "EOS 4.31.2F", "switch", "LON-DC2", "10.20.0.11"),
    ("lon-acc-sw01", "ios", "Catalyst 9200", "IOS-XE 17.3.4", "switch", "LON-DC2", "10.20.0.21"),
    ("lon-acc-sw02", "ios", "Catalyst 2960X", "IOS 15.2(7)E8", "switch", "LON-DC2", "10.20.0.22"),
    ("sfo-br-rtr01", "junos", "SRX345", "Junos 21.4R3", "firewall", "SFO-BR1", "10.30.0.1"),
    ("sfo-acc-sw01", "ios", "Catalyst 9200", "IOS-XE 17.9.4", "switch", "SFO-BR1", "10.30.0.21"),
    ("chi-br-rtr01", "ios", "ISR 1111", "IOS-XE 17.6.5", "router", "CHI-BR2", "10.40.0.1"),
    ("chi-edge-fw01", "asa", "ASA 5516-X", "ASA 9.16(4)", "firewall", "CHI-BR2", "10.40.0.5"),
    ("chi-acc-sw01", "eos", "720XP", "EOS 4.29.1F", "switch", "CHI-BR2", "10.40.0.21"),
    ("chi-acc-sw02", "ios", "Catalyst 2960X", "IOS 15.2(4)E10", "switch", "CHI-BR2", "10.40.0.22"),
]
UNREACHABLE = {"chi-acc-sw02"}
ENGINEERS = ["a.patel", "j.moreno", "k.osei", "l.chen", "r.novak"]
VLAN_NAMES = ["PRINTERS", "IOT", "GUEST", "CAMERAS", "LAB", "WIFI-CORP", "BMS"]
DEMO_CREDENTIAL = "demo-lab"


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _render_device(d):
    return {"hostname": d["hostname"], "ip": d["ip"], "platform": d["platform"], "role": d["role"],
            "model": d.get("model") or "unknown", "os": d.get("os") or "unknown 0", "city": SITES.get(d["site"], {}).get("city", "Unassigned")}


# --------------------------------------------------------------- changes ---

def _benign_change(d, o, rng, ts):
    if o.get("fw_rules") is not None:
        return demo_fw.benign_change(o, rng, ts)
    choices = ["desc"] + (["vlan", "vlan"] if d["role"] == "switch" else ["acl", "acl"])
    kind = rng.choice(choices)
    if kind == "vlan":
        used = {v for v, _ in o["vlans"]}
        vid = next(v for v in range(30, 400, 10) if v not in used)
        name = rng.choice(VLAN_NAMES)
        o["vlans"].append([vid, name])
        return f"Added VLAN {vid} ({name})"
    if kind == "acl":
        net = f"198.51.100.{rng.randrange(0, 255, 8)}"
        if d["platform"] == "junos":
            o["acl_extra"].append(f"block-scanner-{len(o['acl_extra']) + 1} from source-address {net}/29")
        else:
            o["acl_extra"].append(f"deny   ip host {net} any")
        return f"Blocked scanner source {net} on edge ACL"
    o["uplink_desc"] = rng.choice(["Uplink to core - CKT 4471", "Uplink to core (LAG member)",
                                   "Uplink to dist pair", "Uplink - migrated 40G"])
    return "Updated uplink interface description"


FLAWS = {
    "telnet": ("Enabled Telnet for vendor TAC session", {"telnet": True}),
    "snmp_public": ("Set SNMP community to 'public' for monitoring trial", {"snmp_community": "public"}),
    "ntp": ("Pointed NTP at lab server 10.0.0.99", {"ntp": "10.0.0.99"}),
    "syslog": ("Removed remote syslog during troubleshooting", {"syslog": False}),
    "banner": ("Removed login banner", {"banner": False}),
    "pw_encryption": ("Disabled password encryption", {"pw_encryption": False}),
    "ssh_v2": ("Removed SSH version pinning", {"ssh_v2": False}),
}


def _flaw_change(d, o, rng, ts):
    if o.get("fw_rules") is not None and rng.random() < 0.6:
        return demo_fw.risky_change(o, rng, ts)
    options = list(FLAWS)
    if d["platform"] != "ios":
        options.remove("pw_encryption")
    if d["platform"] in ("eos", "panos", "fortios"):
        options.remove("ssh_v2")
    text, update = FLAWS[rng.choice(options)]
    o.update(update)
    return text


# ------------------------------------------------------------------ seed ---

def seed():
    """Populate an empty database with the demo network."""
    from . import core, security
    if db.one("SELECT id FROM devices LIMIT 1"):
        return
    cred_id = db.run("INSERT INTO credentials(name, username, password_enc, snmp_enc, port, created) "
                     "VALUES(?, ?, ?, ?, 22, ?)",
                     (DEMO_CREDENTIAL, "demo", security.encrypt("demo-password"),
                      security.encrypt("demo-ro"), _now().isoformat()))
    for hostname, platform, model, os_, role, site, ip in SEED_DEVICES:
        d = {"id": hostname, "hostname": hostname, "platform": platform, "model": model, "os": os_,
             "role": role, "site": site, "ip": ip}
        rng = random.Random("history:" + hostname)
        o = configs.default_options(d)
        start = _now() - timedelta(days=rng.randrange(60, 120), hours=rng.randrange(0, 23))
        if role == "firewall":
            demo_fw.seed_rulebase(_render_device(d), o, start)
        status = "unreachable" if hostname in UNREACHABLE else "up"
        db.run("INSERT INTO devices(id, hostname, ip, platform, vendor, model, os, serial, role, site, uptime, "
               "credential_id, status, added_via, created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (hostname, hostname, ip, platform, VENDOR[platform], model, os_,
                f"{VENDOR[platform][:2].upper()}{rng.randrange(10**8, 10**9)}", role, site,
                f"{rng.randrange(3, 400)} days", cred_id, status, "demo", start.isoformat()))
        versions = [(start, "Initial baseline", "scheduled", None, _render(d, o))]
        ts = start
        for _ in range(rng.randrange(2, 6)):
            ts = ts + timedelta(days=rng.randrange(4, 25), hours=rng.randrange(0, 23),
                                minutes=rng.randrange(0, 59))
            if ts > _now() - timedelta(hours=2):
                break
            notes = [_benign_change(d, o, rng, ts)]
            if rng.random() < 0.45:
                notes.append(_flaw_change(d, o, rng, ts))
            versions.append((ts, "; ".join(notes), "change detected", rng.choice(ENGINEERS), _render(d, o)))
        for ts, summary, source, user, text in versions:
            core.store_version(hostname, text, ts.isoformat(), summary, source, user)
            if role == "firewall":
                core.update_rule_stats(hostname, text, None, ts.isoformat())
        if role == "firewall":
            core.update_rule_stats(hostname, versions[-1][4], _hits_by_parsed_name(d, o, versions[-1][4]),
                                   _now().isoformat())
        last = versions[-1][0].isoformat()
        if status == "unreachable":
            db.run("UPDATE devices SET last_backup = ?, last_seen = ?, last_attempt = ?, last_error = ? "
                   "WHERE id = ?", (last, last, _now().isoformat(),
                                    f"Timed out connecting to {ip}:22", hostname))
        else:
            db.run("UPDATE devices SET last_backup = ?, last_seen = ?, last_attempt = ? WHERE id = ?",
                   ((_now() - timedelta(hours=rng.randrange(1, 20))).isoformat(),
                    (_now() - timedelta(minutes=rng.randrange(1, 15))).isoformat(),
                    (_now() - timedelta(hours=rng.randrange(1, 20))).isoformat(), hostname))
        db.run("INSERT INTO demo_state(device_id, state) VALUES(?, ?)", (hostname, json.dumps(o)))


def _render(d, o):
    return configs.render(_render_device(d), o)


def _hits_by_parsed_name(d, o, text):
    """Map demo hit counters onto the names the parser gives each rule."""
    from . import parsers
    by_name = demo_fw.hit_counts(o)
    out = {}
    for r in parsers.parse_policy(d["platform"], text)["rules"]:
        name = r["comment"].split(":")[0] if d["platform"] == "asa" else r["name"]
        if name in by_name:
            out[r["name"]] = by_name[name]
    return out


# ---------------------------------------------------------------- driver ---

def is_demo_device(device_id):
    return db.one("SELECT 1 AS x FROM demo_state WHERE device_id = ?", (device_id,)) is not None


def fetch(device):
    if device["hostname"] in UNREACHABLE:
        raise DriverError(f"Timed out connecting to {device['ip']}:22")
    row = db.one("SELECT state FROM demo_state WHERE device_id = ?", (device["id"],))
    o = json.loads(row["state"])
    rng = random.Random()
    note = None
    if rng.random() >= 0.45:
        notes = [_benign_change(device, o, rng, _now())]
        if rng.random() < 0.3:
            notes.append(_flaw_change(device, o, rng, _now()))
        note = "; ".join(notes)
        db.run("UPDATE demo_state SET state = ? WHERE device_id = ?", (json.dumps(o), device["id"]))
    text = _render(device, o)
    hits = _hits_by_parsed_name(device, o, text) if o.get("fw_rules") is not None else None
    return {"config": text, "facts": {}, "hits": hits, "note": note,
            "user": rng.choice(ENGINEERS) if note else None}


# ------------------------------------------------------------- discovery ---

def is_demo_range(cidr):
    net = ipaddress.ip_network(cidr, strict=False)
    return net.version == 4 and any(net.subnet_of(ipaddress.ip_network(f"10.{s['net']}.0.0/16"))
                                    for s in SITES.values())


def scan(cidr):
    net = ipaddress.ip_network(cidr, strict=False)
    addrs = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
    managed = {d["ip"]: d for d in db.q("SELECT * FROM devices")}
    results = []
    for ip in addrs:
        if ip in managed:
            d = managed[ip]
            results.append({"ip": ip, "snmp": d["status"] == "up", "sysname": d["hostname"], "sysdescr": None,
                            "ssh_banner": None, "vendor": d["vendor"], "platform": d["platform"],
                            "model": d["model"], "os": d["os"]})
            continue
        rng = random.Random("scan:" + ip)
        roll = rng.random()
        if roll < 0.02:
            platform, model, os_, role = rng.choice([
                ("ios", "Catalyst 9200", "IOS-XE 17.9.4", "switch"),
                ("ios", "Catalyst 2960X", "IOS 15.2(7)E8", "switch"),
                ("eos", "720XP", "EOS 4.31.2F", "switch"),
                ("junos", "EX2300", "Junos 22.4R2", "switch"),
                ("ios", "ISR 1111", "IOS-XE 17.6.5", "router"),
            ])
            o = ip.split(".")
            site = NET_TO_SITE.get(int(o[1]), "Unassigned")
            prefix = site.split("-")[0].lower() if site != "Unassigned" else "unk"
            name = f"{prefix}-{'rtr' if role == 'router' else 'sw'}-{o[2]}-{o[3]}"
            results.append({"ip": ip, "snmp": True, "sysname": name,
                            "sysdescr": f"{VENDOR[platform]} {model} running {os_}", "ssh_banner": None,
                            "vendor": VENDOR[platform], "platform": platform, "model": model, "os": os_,
                            "_demo": {"role": role, "site": site}})
        elif roll < 0.05:
            results.append({"ip": ip, "snmp": False, "sysname": None, "sysdescr": None, "ssh_banner": None,
                            "vendor": None, "platform": None, "model": None, "os": None})
    return str(net), len(addrs), results


def onboard(hostname, ip, platform, role, site, model=None, os=None):
    """Create demo state for a device added from a simulated scan."""
    rng = random.Random("onboard:" + ip)
    d = {"hostname": hostname, "ip": ip, "platform": platform, "role": role, "site": site,
         "model": model, "os": os}
    o = configs.default_options(d)
    for _ in range(rng.randrange(1, 3)):
        _flaw_change(d, o, rng, _now())
    db.run("INSERT OR REPLACE INTO demo_state(device_id, state) VALUES(?, ?)", (hostname, json.dumps(o)))
