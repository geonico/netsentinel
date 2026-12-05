"""Demo-mode firewall rulebases: generation, change simulation and vendor rendering.

Only used by the demo driver. The rendered text goes through the same parsers
(app/parsers.py) as configs pulled from real firewalls.
"""
import ipaddress
import random
from datetime import datetime, timedelta, timezone

SERVICES = {
    "any": [("any", 0, 65535)],
    "http": [("tcp", 80, 80)], "https": [("tcp", 443, 443)], "ssh": [("tcp", 22, 22)],
    "telnet": [("tcp", 23, 23)], "ftp": [("tcp", 21, 21)], "tftp": [("udp", 69, 69)],
    "smtp": [("tcp", 25, 25)], "dns": [("udp", 53, 53), ("tcp", 53, 53)],
    "ntp": [("udp", 123, 123)], "snmp": [("udp", 161, 161)], "syslog": [("udp", 514, 514)],
    "ldaps": [("tcp", 636, 636)], "smb": [("tcp", 445, 445)], "rdp": [("tcp", 3389, 3389)],
    "mssql": [("tcp", 1433, 1433)], "lpd": [("tcp", 515, 515)], "backup": [("tcp", 10000, 10000)],
    "icmp": [("icmp", 0, 255)], "bittorrent": [("tcp", 6881, 6889)], "web-alt": [("tcp", 8080, 8443)],
}


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def address_book(device):
    n = int(device["ip"].split(".")[1])
    return {
        "USERS-NET": [f"10.{n}.100.0/22"], "SERVERS-NET": [f"10.{n}.50.0/24"],
        "DB-SERVERS": [f"10.{n}.50.20/32", f"10.{n}.50.21/32"], "DMZ-NET": [f"10.{n}.60.0/24"],
        "WEB-SERVERS": [f"10.{n}.60.10/32", f"10.{n}.60.11/32"], "MAIL-RELAY": [f"10.{n}.60.25/32"],
        "MGMT-NET": [f"10.{n}.0.0/24"], "JUMP-HOSTS": ["10.0.5.10/32", "10.0.5.11/32"],
        "DNS-SERVERS": ["10.0.0.53/32", "10.0.0.54/32"], "NTP-SERVERS": ["10.0.0.10/32", "10.0.0.11/32"],
        "MONITORING": ["10.0.0.40/32"], "BACKUP-SRV": ["10.0.0.60/32"],
        "PARTNER-ACME": ["198.51.100.64/27"], "VENDOR-VPN": ["192.0.2.0/24"],
    }


def R(name, sz, dz, src, dst, svc, action="allow", log=True, comment="", enabled=True,
      expires=None, unused=False):
    return {"name": name, "src_zone": sz, "dst_zone": dz, "src": list(src), "dst": list(dst),
            "svc": list(svc), "action": action, "log": log, "enabled": enabled,
            "comment": comment, "expires": expires, "unused": unused}


def _is_cleanup(r):
    return (r["action"] == "deny" and r["src_zone"] == "any" and r["dst_zone"] == "any"
            and r["src"] == ["any"] and r["dst"] == ["any"] and r["svc"] == ["any"])


def _baseline():
    return [
        R("Internet-Web", "trust", "untrust", ["USERS-NET"], ["any"], ["http", "https"],
          comment="CHG-1001 user web browsing"),
        R("DMZ-Web-Inbound", "untrust", "dmz", ["any"], ["WEB-SERVERS"], ["https"],
          comment="CHG-1002 public website"),
        R("DMZ-Mail-Inbound", "untrust", "dmz", ["any"], ["MAIL-RELAY"], ["smtp"],
          comment="CHG-1003 inbound mail relay"),
        R("Partner-SFTP", "untrust", "dmz", ["PARTNER-ACME"], ["WEB-SERVERS"], ["ssh"],
          comment="CHG-1017 ACME file exchange"),
        R("Web-to-DB", "dmz", "trust", ["WEB-SERVERS"], ["DB-SERVERS"], ["mssql"],
          comment="CHG-1004 web tier to database"),
        R("Users-to-Servers", "trust", "trust", ["USERS-NET"], ["SERVERS-NET"], ["https", "ldaps", "smb"],
          comment="CHG-1005 file shares and intranet"),
        R("Admin-Access", "trust", "trust", ["JUMP-HOSTS"], ["MGMT-NET"], ["ssh", "https"],
          comment="CHG-1006 jump hosts to device management"),
        R("Monitoring", "trust", "trust", ["MONITORING"], ["MGMT-NET", "SERVERS-NET"], ["snmp", "icmp"],
          comment="CHG-1007 NMS polling"),
        R("Backup", "trust", "trust", ["BACKUP-SRV"], ["SERVERS-NET"], ["backup"],
          comment="CHG-1008 nightly backups"),
        R("DNS-NTP-Out", "trust", "untrust", ["DNS-SERVERS", "NTP-SERVERS"], ["any"], ["dns", "ntp"],
          comment="CHG-1009 recursive DNS and NTP"),
        R("Cleanup-Deny", "any", "any", ["any"], ["any"], ["any"], action="deny",
          comment="Default deny - log all drops"),
    ]


def _insert_after(rules, name, rule):
    i = next(i for i, r in enumerate(rules) if r["name"] == name)
    rules.insert(i + 1, rule)


def _insert_before_cleanup(rules, rule):
    if rules and _is_cleanup(rules[-1]):
        rules.insert(len(rules) - 1, rule)
    else:
        rules.append(rule)


def _site_issues(hostname, rules, start):
    day = lambda n: (start + timedelta(days=n)).date().isoformat()
    if hostname.startswith("nyc"):
        _insert_after(rules, "DMZ-Web-Inbound", R(
            "Web-Inbound-Legacy", "untrust", "dmz", ["any"], ["WEB-SERVERS"], ["https"],
            comment="Old web farm cutover", unused=True))
        _insert_before_cleanup(rules, R(
            "Temp-Vendor-RDP", "untrust", "trust", ["VENDOR-VPN"], ["SERVERS-NET"], ["rdp"],
            comment="CHG-4410 temporary vendor access", expires=day(14)))
        _insert_before_cleanup(rules, R(
            "Legacy-FTP", "trust", "untrust", ["USERS-NET"], ["any"], ["ftp"], log=False))
        _insert_before_cleanup(rules, R(
            "Old-Citrix", "untrust", "dmz", ["any"], ["DMZ-NET"], ["https"], enabled=False,
            comment="Citrix gateway - decommissioned", unused=True))
    elif hostname.startswith("lon"):
        _insert_after(rules, "Internet-Web", R(
            "Troubleshoot-Any", "trust", "untrust", ["any"], ["any"], ["any"], log=False,
            comment="TEMP j.moreno - INC-2291"))
        _insert_after(rules, "Troubleshoot-Any", R(
            "Block-P2P", "trust", "untrust", ["USERS-NET"], ["any"], ["bittorrent"], action="deny",
            comment="Security policy SP-12: no peer-to-peer", unused=True))
        _insert_before_cleanup(rules, R(
            "Partner-Legacy", "untrust", "dmz", ["PARTNER-ACME"], ["WEB-SERVERS"], ["ssh"], unused=True))
        for r in rules:
            if r["name"] == "DNS-NTP-Out":
                r["unused"] = True
    elif hostname.startswith("chi"):
        rules.pop()
        rules.append(R("RDP-Inbound", "untrust", "trust", ["any"], ["SERVERS-NET"], ["rdp"],
                       comment="Remote support - temporary"))
        rules.append(R("Telnet-Mgmt", "trust", "trust", ["USERS-NET"], ["MGMT-NET"], ["telnet", "ssh"],
                       comment="NOC access to legacy switches"))
        rules.append(R("Any-Svc-to-DB", "dmz", "trust", ["WEB-SERVERS"], ["DB-SERVERS"], ["any"],
                       comment="App team request APP-311"))
    else:
        rules[:] = [r for r in rules if "dmz" not in (r["src_zone"], r["dst_zone"])]
        _insert_before_cleanup(rules, R(
            "Old-Scanner", "trust", "trust", ["MONITORING"], ["USERS-NET"], ["icmp", "snmp"],
            comment="Nessus v8 scanner - retired", unused=True))
        for r in rules:
            if r["name"] == "Backup":
                r["comment"] = ""


def _traffic(rule, rng):
    if rule.get("unused") or not rule["enabled"]:
        return 0, None
    hits = max(1, int(rng.lognormvariate(10, 2)))
    if _is_cleanup(rule):
        hits *= 40
    return hits, (_now() - timedelta(minutes=rng.randrange(1, 60 * 24 * 3))).isoformat()


def seed_rulebase(device, o, start):
    rng = random.Random("rules:" + device["hostname"])
    rules = _baseline()
    _site_issues(device["hostname"], rules, start)
    for r in rules:
        r["hits"], r["last_hit"] = _traffic(r, rng)
    o["fw_rules"] = rules


BENIGN = [
    ("SaaS-CRM", "trust", "untrust", ["USERS-NET"], ["any"], ["https"], "Salesforce access for sales"),
    ("Partner-API", "untrust", "dmz", ["PARTNER-ACME"], ["WEB-SERVERS"], ["https"], "ACME order API"),
    ("Print-Queue", "trust", "trust", ["USERS-NET"], ["SERVERS-NET"], ["lpd"], "Central print servers"),
    ("Syslog-to-SIEM", "trust", "trust", ["MGMT-NET"], ["MONITORING"], ["syslog"], "Device logs to SIEM"),
    ("Staging-Web", "untrust", "dmz", ["any"], ["WEB-SERVERS"], ["web-alt"], "Staging site on 8080-8443"),
]
RISKY = [
    ("Temp-Troubleshoot", "trust", "untrust", ["any"], ["any"], ["any"], False,
     "TEMP remove after INC-{n}", 3, "Added temporary any-any rule for troubleshooting (INC-{n})"),
    ("Vendor-RDP", "untrust", "trust", ["any"], ["SERVERS-NET"], ["rdp"], True,
     "Vendor support INC-{n}", None, "Opened RDP from the internet for vendor support (INC-{n})"),
    ("Quick-Fix", "trust", "dmz", ["USERS-NET"], ["DMZ-NET"], ["any"], False,
     "", None, "Added broad users-to-DMZ rule without logging"),
    ("Supplier-FTP", "trust", "untrust", ["SERVERS-NET"], ["any"], ["ftp"], True,
     "Legacy supplier upload CHG-{n}", None, "Allowed FTP to the internet for a supplier upload (CHG-{n})"),
]


def _unique(rules, name):
    names = {r["name"] for r in rules}
    if name not in names:
        return name
    i = 2
    while f"{name}-{i}" in names:
        i += 1
    return f"{name}-{i}"


def _add(o, rng, ts, rule, dmz=True):
    rules = o["fw_rules"]
    if not dmz:  # branch firewalls have no DMZ zone
        rule["src_zone"] = "trust" if rule["src_zone"] == "dmz" else rule["src_zone"]
        rule["dst_zone"] = "trust" if rule["dst_zone"] == "dmz" else rule["dst_zone"]
    rule["name"] = _unique(rules, rule["name"])
    rule["hits"], rule["last_hit"] = _traffic(rule, rng)
    if ts > _now() - timedelta(days=1):
        rule["hits"] = rng.randrange(0, 40)
    _insert_before_cleanup(rules, rule)
    return rule


def _has_dmz(o):
    return any("dmz" in (r["src_zone"], r["dst_zone"]) for r in o["fw_rules"])


def benign_change(o, rng, ts):
    rules = o["fw_rules"]
    n = rng.randrange(5000, 9999)
    if rng.random() < 0.3:
        disabled = [r for r in rules if not r["enabled"]]
        if disabled:
            rules.remove(disabled[0])
            return f"Removed disabled rule {disabled[0]['name']} (CHG-{n})"
        undocumented = [r for r in rules if not r["comment"]]
        if undocumented:
            undocumented[0]["comment"] = f"CHG-{n} documented in policy review"
            return f"Documented rule {undocumented[0]['name']} (CHG-{n})"
    name, sz, dz, src, dst, svc, why = rng.choice(BENIGN)
    r = _add(o, rng, ts, R(name, sz, dz, src, dst, svc, comment=f"CHG-{n} {why}"), _has_dmz(o))
    return f"Added policy rule {r['name']} (CHG-{n})"


def risky_change(o, rng, ts):
    n = rng.randrange(2000, 4999)
    name, sz, dz, src, dst, svc, log, comment, ttl, summary = rng.choice(RISKY)
    expires = (ts + timedelta(days=ttl)).date().isoformat() if ttl else None
    _add(o, rng, ts, R(name, sz, dz, src, dst, svc, log=log, comment=comment.format(n=n),
                       expires=expires), _has_dmz(o))
    return summary.format(n=n)


def hit_counts(o):
    return {r["name"]: (r["hits"], r["last_hit"]) for r in o.get("fw_rules", [])}


# ------------------------------------------------------------ rendering ---

def _comment(r):
    c = r["comment"]
    if r.get("expires"):
        c = f"{c} [expires {r['expires']}]".strip()
    return c


def _used_objects(rules, book):
    names = []
    for r in rules:
        for n in r["src"] + r["dst"]:
            if n != "any" and n not in names:
                names.append(n)
    return [(n, book[n]) for n in names]


def _used_services(rules):
    out = []
    for r in rules:
        for s in r["svc"]:
            if s not in ("any", "icmp") and s not in out:
                out.append(s)
    return out


def _mask(cidr):
    net = ipaddress.ip_network(cidr)
    return str(net.network_address), str(net.netmask)


def render_policy(device, o):
    book = address_book(device)
    fn = {"panos": _panos, "fortios": _fortios, "asa": _asa, "junos": _srx}[device["platform"]]
    return fn(o["fw_rules"], book)


def _svc_obj(s, p):
    return f"svc-{s}" + (f"-{p}" if len(SERVICES[s]) > 1 else "")


def _panos(rules, book):
    L = []
    for name, cidrs in _used_objects(rules, book):
        if len(cidrs) == 1:
            L.append(f"set address {name} ip-netmask {cidrs[0]}")
        else:
            hosts = [f"h-{c.split('/')[0]}" for c in cidrs]
            L += [f"set address {h} ip-netmask {c}" for h, c in zip(hosts, cidrs)]
            L.append(f"set address-group {name} static [ {' '.join(hosts)} ]")
    for s in _used_services(rules):
        for p, lo, hi in SERVICES[s]:
            L.append(f"set service {_svc_obj(s, p)} protocol {p} port {lo if lo == hi else f'{lo}-{hi}'}")
    for r in rules:
        svcs = [_svc_obj(s, p) for s in r["svc"] if s not in ("any", "icmp") for p, _, _ in SERVICES[s]]
        app = "[ ping ]" if "icmp" in r["svc"] else "any"
        svc = "any" if "any" in r["svc"] else (f"[ {' '.join(svcs)} ]" if svcs else "application-default")
        if "icmp" in r["svc"] and svcs:
            app = "any"  # mixed ping + ports: keep ports precise
        base = f'set rulebase security rules "{r["name"]}"'
        L.append(f"{base} from {r['src_zone']} to {r['dst_zone']} source [ {' '.join(r['src'])} ] "
                 f"destination [ {' '.join(r['dst'])} ] application {app} service {svc} "
                 f"action {'allow' if r['action'] == 'allow' else 'deny'} "
                 f"log-end {'yes' if r['log'] else 'no'}")
        if _comment(r):
            L.append(f'{base} description "{_comment(r)}"')
        if not r["enabled"]:
            L.append(f"{base} disabled yes")
    return L


FORTI_INTF = {"trust": "internal", "untrust": "wan1", "dmz": "dmz", "any": "any"}


def _fortios(rules, book):
    L = ["config firewall address"]
    groups = []
    for name, cidrs in _used_objects(rules, book):
        if len(cidrs) == 1:
            net, mask = _mask(cidrs[0])
            L += [f'    edit "{name}"', f"        set subnet {net} {mask}", "    next"]
        else:
            members = []
            for c in cidrs:
                h = f"h-{c.split('/')[0]}"
                members.append(h)
                net, mask = _mask(c)
                L += [f'    edit "{h}"', f"        set subnet {net} {mask}", "    next"]
            groups.append((name, members))
    L.append("end")
    if groups:
        L.append("config firewall addrgrp")
        for name, members in groups:
            L += [f'    edit "{name}"', "        set member " + " ".join(f'"{m}"' for m in members), "    next"]
        L.append("end")
    L.append("config firewall service custom")
    for s in _used_services(rules):
        L.append(f'    edit "{s.upper()}"')
        by_proto = {}
        for p, lo, hi in SERVICES[s]:
            by_proto.setdefault(p, []).append(str(lo) if lo == hi else f"{lo}-{hi}")
        for p, ports in by_proto.items():
            L.append(f"        set {p}-portrange {' '.join(ports)}")
        L.append("    next")
    L += ["end", "config firewall policy"]
    for i, r in enumerate(rules, start=1):
        svc = " ".join('"ALL"' if s == "any" else '"ALL_ICMP"' if s == "icmp" else f'"{s.upper()}"'
                       for s in r["svc"])
        addr = lambda names: " ".join('"all"' if n == "any" else f'"{n}"' for n in names)
        L += [f"    edit {i}", f'        set name "{r["name"]}"',
              f'        set srcintf "{FORTI_INTF[r["src_zone"]]}"',
              f'        set dstintf "{FORTI_INTF[r["dst_zone"]]}"',
              f"        set srcaddr {addr(r['src'])}", f"        set dstaddr {addr(r['dst'])}",
              f"        set action {'accept' if r['action'] == 'allow' else 'deny'}",
              '        set schedule "always"', f"        set service {svc}",
              f"        set logtraffic {'all' if r['log'] else 'disable'}"]
        if not r["enabled"]:
            L.append("        set status disable")
        if _comment(r):
            L.append(f'        set comments "{_comment(r)}"')
        L.append("    next")
    L.append("end")
    return L


ASA_ACL = {"untrust": "OUTSIDE-IN", "trust": "INSIDE-IN", "dmz": "DMZ-IN", "any": "GLOBAL-POLICY"}
ASA_IFACE = {"OUTSIDE-IN": "outside", "INSIDE-IN": "inside", "DMZ-IN": "dmz"}


def _asa(rules, book):
    L = []
    for name, cidrs in _used_objects(rules, book):
        if len(cidrs) == 1:
            net, mask = _mask(cidrs[0])
            L += [f"object network {name}",
                  f" host {net}" if mask == "255.255.255.255" else f" subnet {net} {mask}"]
        else:
            L.append(f"object-group network {name}")
            L += [f" network-object host {c.split('/')[0]}" for c in cidrs]
    tok = lambda n: "any" if n == "any" else (f"object {n}" if len(book[n]) == 1 else f"object-group {n}")
    used = []
    for r in rules:
        acl = ASA_ACL[r["src_zone"]]
        if acl not in used:
            used.append(acl)
        L.append(f"access-list {acl} remark {r['name']}" + (f": {_comment(r)}" if _comment(r) else ""))
        act = "permit" if r["action"] == "allow" else "deny"
        tail = (" log" if r["log"] else "") + ("" if r["enabled"] else " inactive")
        for s in r["src"]:
            for d in r["dst"]:
                for svc in r["svc"]:
                    if svc == "any":
                        L.append(f"access-list {acl} extended {act} ip {tok(s)} {tok(d)}{tail}")
                    elif svc == "icmp":
                        L.append(f"access-list {acl} extended {act} icmp {tok(s)} {tok(d)}{tail}")
                    else:
                        for p, lo, hi in SERVICES[svc]:
                            port = f"eq {lo}" if lo == hi else f"range {lo} {hi}"
                            L.append(f"access-list {acl} extended {act} {p} {tok(s)} {tok(d)} {port}{tail}")
    for acl in used:
        L.append(f"access-group {acl} global" if acl == "GLOBAL-POLICY"
                 else f"access-group {acl} in interface {ASA_IFACE[acl]}")
    return L


def _srx(rules, book):
    L = []
    for name, cidrs in _used_objects(rules, book):
        if len(cidrs) == 1:
            L.append(f"set security address-book global address {name} {cidrs[0]}")
        else:
            for c in cidrs:
                h = f"h-{c.split('/')[0]}"
                L.append(f"set security address-book global address {h} {c}")
                L.append(f"set security address-book global address-set {name} address {h}")
    for s in _used_services(rules):
        for p, lo, hi in SERVICES[s]:
            app = f"app-{s}" + (f"-{p}" if len(SERVICES[s]) > 1 else "")
            L.append(f"set applications application {app} protocol {p}")
            L.append(f"set applications application {app} destination-port {lo if lo == hi else f'{lo}-{hi}'}")
    for r in rules:
        if r["src_zone"] == "any":
            path = f"security policies global policy {r['name']}"
        else:
            path = f"security policies from-zone {r['src_zone']} to-zone {r['dst_zone']} policy {r['name']}"
        base = "set " + path
        apps = []
        for s in r["svc"]:
            if s == "any":
                apps.append("any")
            elif s == "icmp":
                apps.append("junos-icmp-all")
            else:
                apps += [f"app-{s}" + (f"-{p}" if len(SERVICES[s]) > 1 else "") for p, _, _ in SERVICES[s]]
        for a in r["src"]:
            L.append(f"{base} match source-address {a}")
        for a in r["dst"]:
            L.append(f"{base} match destination-address {a}")
        for a in apps:
            L.append(f"{base} match application {a}")
        L.append(f"{base} then {'permit' if r['action'] == 'allow' else 'deny'}")
        if r["log"]:
            L.append(f"{base} then log session-close")
        if _comment(r):
            L.append(f'{base} description "{_comment(r)}"')
        if not r["enabled"]:
            L.append(f"deactivate {path}")
    return L
