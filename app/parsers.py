"""Parse firewall security policy out of running configs.

parse_policy(platform, text) -> {"rules": [...], "objects": {...}, "services": {...}}

Supported platforms:
  panos   Palo Alto PAN-OS, "set" output format (set cli config-output-format set)
  fortios FortiGate FortiOS "show" output
  asa     Cisco ASA "show running-config" (ACLs bound with access-group)
  junos   Juniper SRX "show configuration | display set" (security policies)

Anything the parser can't resolve (FQDN objects, negation, dynamic groups, unknown
services) is recorded as None so the audit treats it conservatively.
"""
import ipaddress
import re
import shlex

ANY = ["0.0.0.0/0", "::/0"]
ANY_SVC = [("any", 0, 65535)]
EXPIRY_RX = re.compile(r"\b(?:expires?|expiry|exp|until)\b[:\s=]*\[?\s*(\d{4}-\d{2}-\d{2})", re.I)


def parse_policy(platform, text):
    fn = {"panos": _panos, "fortios": _fortios, "asa": _asa, "junos": _junos}.get(platform)
    if not fn or not text:
        return {"rules": [], "objects": {}, "services": {}}
    res = fn(text)
    seen = {}
    for r in res["rules"]:
        seen[r["section"]] = seen.get(r["section"], 0) + 1
        r.setdefault("position", seen[r["section"]])
        r["expires"] = _expiry(r.get("comment"))
        r.setdefault("hits", None)
        r.setdefault("last_hit", None)
        r.setdefault("first_seen", None)
    return res


def _expiry(comment):
    m = EXPIRY_RX.search(comment or "")
    return m.group(1) if m else None


def _rule(**kw):
    r = {"key": "", "name": "", "section": "policy", "src_zones": ["any"], "dst_zones": ["any"],
         "src": ["any"], "dst": ["any"], "svc": ["any"], "action": "deny", "log": False,
         "enabled": True, "comment": ""}
    r.update(kw)
    return r


def _split(line):
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()


def _cidr(value):
    """'10.0.0.1' / '10.0.0.0/24' / '10.0.0.0 255.255.255.0' -> CIDR string or None."""
    try:
        if " " in value.strip():
            addr, mask = value.split()
            return str(ipaddress.ip_network(f"{addr}/{mask}", strict=False))
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None


def _range(a, b):
    try:
        return [str(n) for n in ipaddress.summarize_address_range(ipaddress.ip_address(a),
                                                                    ipaddress.ip_address(b))]
    except (ValueError, TypeError):
        return None


def _resolve_groups(objects, groups):
    """Flatten groups (name -> member names) into objects; unresolvable -> None."""
    def walk(name, stack):
        if name in objects and name not in groups:
            return objects[name]
        if name not in groups or name in stack:
            lit = _cidr(name)
            return [lit] if lit else None
        out = []
        for m in groups[name]:
            v = walk(m, stack | {name})
            if v is None:
                return None
            out.extend(v)
        return out
    for g in groups:
        objects[g] = walk(g, set())


def _literal_objects(rules, objects):
    for r in rules:
        for n in r["src"] + r["dst"]:
            if n not in objects:
                if n.lower() in ("any", "all", "any4", "any6"):
                    objects[n] = ANY
                else:
                    lit = _cidr(n)
                    if lit:
                        objects[n] = [lit]
                    elif "-" in n and n.count(".") == 6:
                        objects[n] = _range(*n.split("-", 1))
                    else:
                        objects[n] = None


def _port_range(text):
    """'443' / '1000-2000' / '80:1024-65535' (dst:src) -> (lo, hi) or None."""
    text = text.split(":")[0]
    try:
        if "-" in text:
            lo, hi = text.split("-", 1)
            return int(lo), int(hi)
        return int(text), int(text)
    except ValueError:
        return None


# --------------------------------------------------------------- PAN-OS ---

PAN_SERVICES = {"any": ANY_SVC, "service-http": [("tcp", 80, 80), ("tcp", 8080, 8080)],
                "service-https": [("tcp", 443, 443)], "application-default": None}


def _pan_attrs(tokens):
    out, i = {}, 0
    while i < len(tokens):
        key = tokens[i]
        if i + 1 < len(tokens) and tokens[i + 1] == "[":
            j = tokens.index("]", i + 2) if "]" in tokens[i + 2:] else len(tokens)
            out[key] = tokens[i + 2:j]
            i = j + 1
        elif i + 1 < len(tokens):
            out[key] = [tokens[i + 1]]
            i += 2
        else:
            out[key] = []
            i += 1
    return out


def _panos(text):
    objects, groups, services, svc_groups = {}, {}, dict(PAN_SERVICES), {}
    rules, order = {}, []
    for raw in text.splitlines():
        t = _split(raw.strip())
        if not t or t[0] != "set":
            continue
        t = t[1:]
        if t[:1] == ["vsys"] and len(t) > 2:
            t = t[2:]
        elif t[:1] == ["shared"]:
            t = t[1:]
        if len(t) < 3:
            continue
        kind, name, rest = t[0], t[1], t[2:]
        if kind == "address":
            if rest[0] == "ip-netmask" and len(rest) > 1:
                objects[name] = [_cidr(rest[1])] if _cidr(rest[1]) else None
            elif rest[0] == "ip-range" and len(rest) > 1 and "-" in rest[1]:
                objects[name] = _range(*rest[1].split("-", 1))
            elif rest[0] in ("fqdn", "ip-wildcard"):
                objects[name] = None
        elif kind == "address-group":
            a = _pan_attrs(rest)
            if "static" in a:
                groups[name] = a["static"]
            elif "dynamic" in a:
                groups[name] = ["__dynamic__"]
                objects["__dynamic__"] = None
        elif kind == "service":
            a = _pan_attrs(rest)
            if "protocol" in a and a["protocol"]:
                proto = a["protocol"][0]
                b = _pan_attrs(rest[2:])
                ports = (b.get("port") or [""])[0]
                rngs = [_port_range(p) for p in ports.split(",") if p]
                services[name] = None if not rngs or None in rngs else [(proto, lo, hi) for lo, hi in rngs]
        elif kind == "service-group":
            svc_groups[name] = _pan_attrs(rest).get("members", [])
        elif kind in ("rulebase", "pre-rulebase", "post-rulebase") and name == "security" \
                and len(rest) >= 2 and rest[0] == "rules":
            rname, attrs = rest[1], _pan_attrs(rest[2:])
            if rname not in rules:
                rules[rname] = {"name": rname}
                order.append(rname)
            rules[rname].update(attrs)
    _resolve_groups(objects, groups)
    for g, members in svc_groups.items():
        rng = []
        for m in members:
            if services.get(m) is None:
                rng = None
                break
            rng.extend(services[m])
        services[g] = rng
    out = []
    for rname in order:
        a = rules[rname]
        apps = a.get("application", ["any"])
        svc = a.get("service", ["any"])
        if svc == ["any"] and apps != ["any"]:
            key = "app:" + ",".join(apps)
            services[key] = None
            svc = [key]
        src, dst = a.get("source", ["any"]), a.get("destination", ["any"])
        if a.get("negate-source") == ["yes"]:
            src = [f"not({','.join(src)})"]
        if a.get("negate-destination") == ["yes"]:
            dst = [f"not({','.join(dst)})"]
        action = (a.get("action") or ["allow"])[0]
        out.append(_rule(key=f"security|{rname}", name=rname, section="security",
                         src_zones=a.get("from", ["any"]), dst_zones=a.get("to", ["any"]),
                         src=src, dst=dst, svc=svc, action="allow" if action == "allow" else "deny",
                         log=(a.get("log-end") or ["yes"])[0] != "no",
                         enabled=(a.get("disabled") or ["no"])[0] != "yes",
                         comment=" ".join(a.get("description", []))))
    _literal_objects(out, objects)
    return {"rules": out, "objects": objects, "services": services}


# -------------------------------------------------------------- FortiOS ---

FORTI_SERVICES = {
    "ALL": ANY_SVC, "ALL_TCP": [("tcp", 1, 65535)], "ALL_UDP": [("udp", 1, 65535)],
    "ALL_ICMP": [("icmp", 0, 255)], "PING": [("icmp", 0, 255)],
    "HTTP": [("tcp", 80, 80)], "HTTPS": [("tcp", 443, 443)], "SSH": [("tcp", 22, 22)],
    "TELNET": [("tcp", 23, 23)], "FTP": [("tcp", 21, 21)], "TFTP": [("udp", 69, 69)],
    "SMTP": [("tcp", 25, 25)], "DNS": [("tcp", 53, 53), ("udp", 53, 53)],
    "NTP": [("tcp", 123, 123), ("udp", 123, 123)], "SNMP": [("tcp", 161, 162), ("udp", 161, 162)],
    "RDP": [("tcp", 3389, 3389)], "SMB": [("tcp", 445, 445)], "SAMBA": [("tcp", 139, 139)],
    "MS-SQL": [("tcp", 1433, 1434)], "MYSQL": [("tcp", 3306, 3306)], "LDAP": [("tcp", 389, 389)],
    "SYSLOG": [("udp", 514, 514)], "VNC": [("tcp", 5900, 5900)], "IMAP": [("tcp", 143, 143)],
    "POP3": [("tcp", 110, 110)],
}


def _forti_tree(text):
    """Parse config/edit/set/next/end into nested dicts."""
    root = {"blocks": {}, "entries": {}, "order": [], "set": {}}
    stack = [root]
    entry = [None]
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        t = _split(line)
        cur = stack[-1]
        if t[0] == "config":
            node = {"blocks": {}, "entries": {}, "order": [], "set": {}, "parent_entry": entry[-1]}
            holder = entry[-1]["blocks"] if entry[-1] is not None else cur["blocks"]
            holder[" ".join(t[1:])] = node
            stack.append(node)
            entry.append(None)
        elif t[0] == "edit":
            name = " ".join(t[1:])
            e = {"set": {}, "blocks": {}}
            cur["entries"][name] = e
            cur["order"].append(name)
            entry[-1] = e
        elif t[0] == "set" and len(t) >= 2:
            target = entry[-1]["set"] if entry[-1] is not None else cur["set"]
            target[t[1]] = t[2:]
        elif t[0] == "next":
            entry[-1] = None
        elif t[0] == "end":
            if len(stack) > 1:
                stack.pop()
                entry.pop()
    return root


def _fortios(text):
    tree = _forti_tree(text)
    blocks = tree["blocks"]
    objects, groups = {"all": ANY, "none": []}, {}
    addr = blocks.get("firewall address", {"entries": {}})
    for name, e in addr["entries"].items():
        s = e["set"]
        typ = (s.get("type") or ["ipmask"])[0]
        if typ == "ipmask" and "subnet" in s:
            objects[name] = [_cidr(" ".join(s["subnet"][:2]))] if _cidr(" ".join(s["subnet"][:2])) else None
        elif typ == "iprange":
            objects[name] = _range((s.get("start-ip") or [""])[0], (s.get("end-ip") or [""])[0])
        elif typ == "ipmask":
            objects[name] = ANY
        else:
            objects[name] = None
    for name, e in blocks.get("firewall addrgrp", {"entries": {}})["entries"].items():
        groups[name] = e["set"].get("member", [])
        if e["set"].get("exclude") == ["enable"]:
            groups[name] = ["__excluded__"]
            objects["__excluded__"] = None
    _resolve_groups(objects, groups)

    services = dict(FORTI_SERVICES)
    for name, e in blocks.get("firewall service custom", {"entries": {}})["entries"].items():
        s = e["set"]
        proto = (s.get("protocol") or ["TCP/UDP/SCTP"])[0].upper()
        rngs = []
        if proto in ("ICMP", "ICMP6"):
            rngs = [("icmp", 0, 255)]
        elif proto == "IP":
            num = (s.get("protocol-number") or ["0"])[0]
            rngs = ANY_SVC if num == "0" else None
        else:
            for p in ("tcp", "udp", "sctp"):
                for spec in s.get(f"{p}-portrange", []):
                    pr = _port_range(spec)
                    if pr is None:
                        rngs = None
                        break
                    rngs.append((p, pr[0], pr[1]))
                if rngs is None:
                    break
        services[name] = rngs if rngs else None
    for name, e in blocks.get("firewall service group", {"entries": {}})["entries"].items():
        rng = []
        for m in e["set"].get("member", []):
            if services.get(m) is None:
                rng = None
                break
            rng.extend(services[m])
        services[name] = rng

    out = []
    pol = blocks.get("firewall policy", {"entries": {}, "order": []})
    for pid in pol["order"]:
        s = pol["entries"][pid]["set"]
        src, dst = s.get("srcaddr", ["all"]), s.get("dstaddr", ["all"])
        if s.get("srcaddr-negate") == ["enable"]:
            src = [f"not({','.join(src)})"]
        if s.get("dstaddr-negate") == ["enable"]:
            dst = [f"not({','.join(dst)})"]
        if s.get("internet-service") == ["enable"]:
            dst = ["internet-service"]
        name = " ".join(s.get("name", [])) or f"policy {pid}"
        out.append(_rule(key=f"policy|{pid}", name=name, section="policy",
                         src_zones=s.get("srcintf", ["any"]), dst_zones=s.get("dstintf", ["any"]),
                         src=src, dst=dst, svc=s.get("service", ["ALL"]),
                         action="allow" if (s.get("action") or ["deny"])[0] == "accept" else "deny",
                         log=(s.get("logtraffic") or ["utm"])[0] != "disable",
                         enabled=(s.get("status") or ["enable"])[0] != "disable",
                         comment=" ".join(s.get("comments", []))))
    _literal_objects(out, objects)
    return {"rules": out, "objects": objects, "services": services}


# ------------------------------------------------------------------ ASA ---

ASA_PORTS = {"www": 80, "http": 80, "https": 443, "ssh": 22, "telnet": 23, "ftp": 21, "ftp-data": 20,
             "tftp": 69, "domain": 53, "smtp": 25, "snmp": 161, "snmptrap": 162, "ntp": 123,
             "ldap": 389, "ldaps": 636, "netbios-ssn": 139, "sqlnet": 1521, "syslog": 514,
             "imap4": 143, "pop3": 110, "isakmp": 500, "bgp": 179, "kerberos": 88, "lpd": 515,
             "citrix-ica": 1494, "h323": 1720, "sip": 5060, "nfs": 2049, "pptp": 1723, "echo": 7,
             "rsh": 514, "rtsp": 554, "whois": 43, "nntp": 119, "radius": 1645, "tacacs": 49}
ASA_PROTOS = {"ip", "tcp", "udp", "icmp", "icmp6", "esp", "ah", "gre", "sctp", "ipsec", "pim", "ospf",
              "eigrp", "igmp"}
PORT_OPS = {"eq", "lt", "gt", "range", "neq"}


def _asa_port(tokens, i):
    """Parse a port operator at tokens[i]; returns ((lo, hi) | None, next index)."""
    op = tokens[i]
    num = lambda s: int(s) if s.isdigit() else ASA_PORTS.get(s)
    if op == "range":
        lo, hi = num(tokens[i + 1]), num(tokens[i + 2])
        return ((lo, hi) if lo is not None and hi is not None else None), i + 3
    p = num(tokens[i + 1])
    if p is None or op == "neq":
        return None, i + 2
    return {"eq": (p, p), "lt": (1, p - 1), "gt": (p + 1, 65535)}[op], i + 2


def _asa(text):
    objects, groups, services, port_groups = {}, {}, {}, {}
    acls, bindings = {}, {}
    ctx = None
    for raw in text.splitlines():
        if not raw.strip() or raw.startswith(":"):
            continue
        t = _split(raw.strip())
        if raw.startswith(" ") and ctx:
            kind, name = ctx[0], ctx[1]
            if kind == "object network":
                if t[0] == "host":
                    objects[name] = [_cidr(t[1])]
                elif t[0] == "subnet":
                    objects[name] = [_cidr(" ".join(t[1:3])) if len(t) > 2 else _cidr(t[1])]
                elif t[0] == "range":
                    objects[name] = _range(t[1], t[2])
                elif t[0] == "fqdn":
                    objects[name] = None
            elif kind == "object-group network":
                g = groups.setdefault(name, [])
                if t[0] == "network-object":
                    if t[1] == "host":
                        objects[f"host {t[2]}"] = [_cidr(t[2])]
                        g.append(f"host {t[2]}")
                    elif t[1] == "object":
                        g.append(t[2])
                    else:
                        lit = _cidr(" ".join(t[1:3])) if len(t) > 2 else _cidr(t[1])
                        objects[lit or t[1]] = [lit] if lit else None
                        g.append(lit or t[1])
                elif t[0] == "group-object":
                    g.append(t[1])
            elif kind == "object service" and t[0] == "service":
                proto = t[1]
                if proto in ("ip",):
                    services[name] = ANY_SVC
                elif proto.startswith("icmp"):
                    services[name] = [("icmp", 0, 255)]
                else:
                    rng = (0, 65535)
                    if "destination" in t:
                        j = t.index("destination") + 1
                        rng, _ = _asa_port(t, j)
                    services[name] = [(proto, rng[0], rng[1])] if rng else None
            elif kind == "object-group service":
                proto = ctx[2]
                cur = services.setdefault(name, [])
                if cur is None:
                    continue
                if t[0] == "port-object":
                    rng, _ = _asa_port(t, 1)
                    protos = ["tcp", "udp"] if proto == "tcp-udp" else [proto]
                    if rng is None:
                        services[name] = None
                    else:
                        cur.extend((p, rng[0], rng[1]) for p in protos)
                    port_groups[name] = True
                elif t[0] == "service-object":
                    if t[1] == "object":
                        sub = services.get(t[2])
                        if sub is None:
                            services[name] = None
                        else:
                            cur.extend(sub)
                    elif t[1] == "ip":
                        cur.extend(ANY_SVC)
                    elif t[1].startswith("icmp"):
                        cur.append(("icmp", 0, 255))
                    else:
                        j = t.index("destination") + 1 if "destination" in t else 2
                        if j < len(t) and t[j] in PORT_OPS:
                            rng, _ = _asa_port(t, j)
                        else:
                            rng = (0, 65535)
                        protos = ["tcp", "udp"] if t[1] == "tcp-udp" else [t[1]]
                        if rng is None:
                            services[name] = None
                        else:
                            cur.extend((p, rng[0], rng[1]) for p in protos)
                elif t[0] == "group-object":
                    sub = services.get(t[1])
                    if sub is None:
                        services[name] = None
                    else:
                        cur.extend(sub)
            continue
        ctx = None
        if t[0] == "object" and len(t) >= 3 and t[1] in ("network", "service"):
            ctx = (f"object {t[1]}", t[2])
        elif t[0] == "object-group" and len(t) >= 3 and t[1] in ("network", "service"):
            ctx = (f"object-group {t[1]}", t[2], t[3] if len(t) > 3 else "")
            if t[1] == "network":
                groups.setdefault(t[2], [])
        elif t[0] == "name" and len(t) >= 3:
            objects[t[2]] = [_cidr(t[1])]
        elif t[0] == "access-list" and len(t) >= 3:
            acls.setdefault(t[1], []).append(t[2:])
        elif t[0] == "access-group" and len(t) >= 3:
            if t[2] == "global":
                bindings[t[1]] = (["any"], ["any"])
            elif len(t) >= 5 and t[3] == "interface":
                bindings[t[1]] = ([t[4]], ["any"]) if t[2] == "in" else (["any"], [t[4]])
    _resolve_groups(objects, groups)
    objects.setdefault("any", ANY)
    objects.setdefault("any4", ["0.0.0.0/0"])
    objects.setdefault("any6", ["::/0"])

    def addr(t, i):
        if t[i] in ("any", "any4", "any6"):
            return t[i], i + 1
        if t[i] == "host":
            n = f"host {t[i + 1]}"
            objects[n] = [_cidr(t[i + 1])]
            return n, i + 2
        if t[i] in ("object", "object-group"):
            return t[i + 1], i + 2
        if t[i] == "interface":
            n = f"interface {t[i + 1]}"
            objects[n] = None
            return n, i + 2
        lit = _cidr(f"{t[i]} {t[i + 1]}") if i + 1 < len(t) and "." in t[i + 1] else _cidr(t[i])
        n = lit or t[i]
        objects[n] = [lit] if lit else None
        return n, i + (2 if i + 1 < len(t) and "." in t[i + 1] else 1)

    def ports_at(t, i):
        if i < len(t) and t[i] in PORT_OPS:
            return _asa_port(t, i)
        if i + 1 < len(t) and t[i] == "object-group" and t[i + 1] in port_groups:
            g = services.get(t[i + 1])
            return (g if g is None else [(lo, hi) for _, lo, hi in g]), i + 2
        return "none", i

    out = []
    for acl, lines in acls.items():
        if acl not in bindings:
            continue
        sz, dz = bindings[acl]
        remark, lineno = [], 0
        for t in lines:
            lineno += 1
            if t[0] == "remark":
                remark.append(" ".join(t[1:]))
                continue
            if t[0] != "extended" or len(t) < 4:
                remark = []
                continue
            action = "allow" if t[1] == "permit" else "deny"
            i = 2
            if t[i] in ("object-group", "object"):
                svc_name, i = t[i + 1], i + 2
                proto = None
            else:
                proto, i = t[i], i + 1
                svc_name = None
            src, i = addr(t, i)
            sp, i = ports_at(t, i)
            dst, i = addr(t, i)
            dp, i = ports_at(t, i)
            flags = t[i:]
            if svc_name is None:
                if proto == "ip":
                    svc_name = "ip"
                    services["ip"] = ANY_SVC
                elif proto in ("icmp", "icmp6"):
                    svc_name = proto
                    services[proto] = [("icmp", 0, 255)]
                elif proto in ("tcp", "udp", "sctp"):
                    if dp == "none":
                        svc_name = f"{proto}/any"
                        services[svc_name] = [(proto, 0, 65535)]
                    elif dp is None:
                        svc_name = f"{proto}/?"
                        services[svc_name] = None
                    elif isinstance(dp, list):
                        svc_name = f"{proto}/{t[i - 1]}"
                        services[svc_name] = [(proto, lo, hi) for lo, hi in dp]
                    else:
                        lo, hi = dp
                        svc_name = f"{proto}/{lo}" if lo == hi else f"{proto}/{lo}-{hi}"
                        services[svc_name] = [(proto, lo, hi)]
                else:
                    svc_name = proto
                    services[proto] = None if not proto.isdigit() and proto not in ASA_PROTOS else \
                        [(proto, 0, 65535)]
            log = "log" in flags and flags[flags.index("log") + 1:][:1] != ["disable"]
            ace = " ".join(x for x in t if x not in ("inactive",))
            out.append(_rule(key=f"{acl}|{ace}", name=f"{acl} line {lineno}", section=acl,
                             src_zones=sz, dst_zones=dz, src=[src], dst=[dst], svc=[svc_name],
                             action=action, log=log, enabled="inactive" not in flags,
                             comment=" ".join(remark)))
            out[-1]["acl_line"] = lineno
    return {"rules": out, "objects": objects, "services": services}


# ---------------------------------------------------------------- Junos ---

JUNOS_APPS = {
    "any": ANY_SVC, "junos-http": [("tcp", 80, 80)], "junos-https": [("tcp", 443, 443)],
    "junos-ssh": [("tcp", 22, 22)], "junos-telnet": [("tcp", 23, 23)], "junos-ftp": [("tcp", 21, 21)],
    "junos-tftp": [("udp", 69, 69)], "junos-smtp": [("tcp", 25, 25)],
    "junos-dns-udp": [("udp", 53, 53)], "junos-dns-tcp": [("tcp", 53, 53)],
    "junos-ntp": [("udp", 123, 123)], "junos-snmp-get": [("udp", 161, 161)],
    "junos-snmp-agentx": [("tcp", 705, 705)], "junos-ms-sql": [("tcp", 1433, 1433)],
    "junos-smb": [("tcp", 445, 445)], "junos-ldap": [("tcp", 389, 389)],
    "junos-syslog": [("udp", 514, 514)], "junos-icmp-all": [("icmp", 0, 255)],
    "junos-ping": [("icmp", 0, 255)], "junos-rdp": [("tcp", 3389, 3389)],
    "junos-vnc": [("tcp", 5800, 5800), ("tcp", 5900, 5900)], "junos-mysql": [("tcp", 3306, 3306)],
}
PROTO_NUM = {"6": "tcp", "17": "udp", "1": "icmp"}


def _junos(text):
    objects, groups = {"any": ANY, "any-ipv4": ["0.0.0.0/0"], "any-ipv6": ["::/0"]}, {}
    apps, app_sets = {}, {}
    pols, order, inactive = {}, [], set()
    default_permit = False
    for raw in text.splitlines():
        t = _split(raw.strip())
        if not t:
            continue
        if t[0] == "deactivate":
            inactive.add(" ".join(t[1:]))
            continue
        if t[0] != "set":
            continue
        t = t[1:]
        # address books: global or per-zone
        if t[:2] == ["security", "address-book"] and len(t) >= 6:
            body = t[3:]
        elif t[:3] == ["security", "zones", "security-zone"] and len(t) >= 7 and t[4] == "address-book":
            body = t[5:]
        else:
            body = None
        if body:
            if body[0] == "address" and len(body) >= 3:
                name = body[1]
                if body[2] == "range-address" and len(body) >= 6:
                    objects[name] = _range(body[3], body[5])
                elif body[2] in ("dns-name", "wildcard-address"):
                    objects[name] = None
                elif body[2] != "description":
                    lit = _cidr(body[2])
                    objects[name] = [lit] if lit else None
            elif body[0] == "address-set" and len(body) >= 4 and body[2] in ("address", "address-set"):
                groups.setdefault(body[1], []).append(body[3])
            continue
        if t[:2] == ["applications", "application"] and len(t) >= 5:
            a = apps.setdefault(t[2], {"terms": {}})
            rest = t[3:]
            term = "_"
            if rest[0] == "term":
                term, rest = rest[1], rest[2:]
            d = a["terms"].setdefault(term, {})
            if len(rest) >= 2:
                d[rest[0]] = rest[1]
            continue
        if t[:2] == ["applications", "application-set"] and len(t) >= 5:
            app_sets.setdefault(t[2], []).append(t[4])
            continue
        if t[:3] == ["security", "policies", "default-policy"] and len(t) >= 4:
            default_permit = t[3] == "permit-all"
            continue
        if t[:2] == ["security", "policies"] and len(t) >= 5:
            if t[2] == "from-zone" and len(t) >= 8 and t[4] == "to-zone" and t[6] == "policy":
                key = (t[3], t[5], t[7])
                rest = t[8:]
                path = f"security policies from-zone {t[3]} to-zone {t[5]} policy {t[7]}"
            elif t[2] == "global" and t[3] == "policy" and len(t) >= 5:
                key = ("global", "global", t[4])
                rest = t[5:]
                path = f"security policies global policy {t[4]}"
            else:
                continue
            if key not in pols:
                pols[key] = {"src": [], "dst": [], "app": [], "from": [], "to": [], "then": [],
                             "desc": "", "path": path, "excluded": False}
                order.append(key)
            p = pols[key]
            if rest[:1] == ["match"] and len(rest) >= 3:
                field = {"source-address": "src", "destination-address": "dst", "application": "app",
                         "from-zone": "from", "to-zone": "to"}.get(rest[1])
                if field:
                    p[field].append(rest[2])
                elif rest[1].endswith("-excluded"):
                    p["excluded"] = True
            elif rest[:1] == ["then"] and len(rest) >= 2:
                p["then"].append(" ".join(rest[1:]))
            elif rest[:1] == ["description"]:
                p["desc"] = " ".join(rest[1:])
    _resolve_groups(objects, groups)

    services = dict(JUNOS_APPS)
    for name, a in apps.items():
        rng = []
        for d in a["terms"].values():
            proto = PROTO_NUM.get(d.get("protocol", ""), d.get("protocol", ""))
            if proto in ("icmp", "icmp6"):
                rng.append(("icmp", 0, 255))
                continue
            if proto not in ("tcp", "udp"):
                rng = None
                break
            port = d.get("destination-port")
            if port is None:
                rng.append((proto, 0, 65535))
                continue
            pr = _port_range(port) if port[0].isdigit() else None
            if pr is None:
                rng = None
                break
            rng.append((proto, pr[0], pr[1]))
        services[name] = rng or None
    for name, members in app_sets.items():
        rng = []
        for m in members:
            if services.get(m) is None:
                rng = None
                break
            rng.extend(services[m])
        services[name] = rng

    zone_keys = [k for k in order if k[0] != "global"] + [k for k in order if k[0] == "global"]
    out = []
    for k in zone_keys:
        p = pols[k]
        then = " ".join(p["then"])
        action = "allow" if re.search(r"\bpermit\b", then) else "deny"
        src = p["src"] or ["any"]
        if p["excluded"]:
            src = [f"not({','.join(src)})"]
        sz = (p["from"] or ["any"]) if k[0] == "global" else [k[0]]
        dz = (p["to"] or ["any"]) if k[0] == "global" else [k[1]]
        out.append(_rule(key=f"policies|{k[0]}>{k[1]}|{k[2]}", name=k[2], section="policies",
                         src_zones=sz, dst_zones=dz, src=src, dst=p["dst"] or ["any"],
                         svc=p["app"] or ["any"], action=action, log="log" in then,
                         enabled=p["path"] not in inactive, comment=p["desc"]))
    if default_permit:
        out.append(_rule(key="policies|default-policy", name="default-policy permit-all",
                         section="policies", action="allow", log=False,
                         comment="Junos default-policy"))
    _literal_objects(out, objects)
    return {"rules": out, "objects": objects, "services": services}
