"""Firewall policy audit.

Works on a vendor-neutral rule model produced by `parsers.parse_policy`:

    {"key", "name", "section", "position", "src_zones": [...], "dst_zones": [...],
     "src": [addr objects], "dst": [...], "svc": [service objects], "action": "allow"|"deny",
     "log": bool, "enabled": bool, "comment": str, "expires": "YYYY-MM-DD"|None,
     "hits": int|None, "last_hit": iso|None, "first_seen": iso|None}

`objects` maps address names to lists of CIDR strings (None = unresolvable, e.g. FQDN);
`services` maps service names to lists of (protocol, low_port, high_port) (None = unknown).
Rules are first-match within a section (an ACL on ASA; the whole rulebase elsewhere).
"""
import ipaddress
from datetime import datetime, timedelta, timezone

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_WEIGHT = {"critical": 20, "high": 10, "medium": 4, "low": 1}
ANY_NET = "0.0.0.0/0"

RISKY_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 69: "TFTP", 161: "SNMP", 445: "SMB",
               1433: "MS-SQL", 3306: "MySQL", 3389: "RDP", 5900: "VNC"}
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP"}
DEFAULT_INTERNET_ZONES = ["untrust", "outside", "internet", "external", "wan", "wan1", "wan2",
                          "virtual-wan-link", "sd-wan"]
UNUSED_AFTER_DAYS = 30

CHECKS = [
    {"id": "FW-001", "name": "Any-to-any permit", "severity": "critical",
     "description": "Rule allows any source to any destination on any service.",
     "recommendation": "Replace with rules scoped to the specific sources, destinations and services "
                       "the business needs, or remove it if it was temporary."},
    {"id": "FW-002", "name": "Risky service open to the internet", "severity": "critical",
     "description": "Rule exposes an administrative or high-risk service (RDP, SSH, SMB, Telnet, "
                    "FTP, SNMP, database) to any internet source.",
     "recommendation": "Restrict the source to known partner or VPN ranges, or publish the service "
                       "through a VPN or bastion instead of directly."},
    {"id": "FW-003", "name": "Any service allowed", "severity": "high",
     "description": "Rule permits every port and protocol between its endpoints.",
     "recommendation": "List only the services the application uses (check the rule's traffic logs)."},
    {"id": "FW-004", "name": "Shadowed rule", "severity": "high",
     "description": "An earlier rule with the opposite action matches all of this rule's traffic, "
                    "so this rule never takes effect.",
     "recommendation": "Move this rule above the shadowing rule, or narrow the earlier rule. "
                       "Confirm which behaviour is intended before changing order."},
    {"id": "FW-005", "name": "Expired temporary rule", "severity": "high",
     "description": "Rule is past the expiry date in its description but still active.",
     "recommendation": "Remove the rule, or renew it through change control with a new expiry date."},
    {"id": "FW-006", "name": "Cleartext protocol permitted", "severity": "medium",
     "description": "Rule allows Telnet, FTP or TFTP, which send credentials and data unencrypted.",
     "recommendation": "Move to SSH, SFTP or HTTPS and remove the cleartext service from the rule."},
    {"id": "FW-007", "name": "Logging disabled", "severity": "medium",
     "description": "Traffic matching this allow rule is not logged.",
     "recommendation": "Enable session-end logging so traffic is visible for audit and incident response."},
    {"id": "FW-008", "name": "No logged cleanup rule", "severity": "medium",
     "description": "Policy does not end with an explicit, logged deny-all rule.",
     "recommendation": "Add a final rule: any source, any destination, any service, deny, log."},
    {"id": "FW-009", "name": "Redundant rule", "severity": "low",
     "description": "An earlier rule with the same action already matches all of this rule's traffic.",
     "recommendation": "Remove the redundant rule to keep the policy small and reviewable."},
    {"id": "FW-010", "name": "Unused rule", "severity": "low",
     "description": f"Enabled rule has had no hits since it was first seen more than "
                    f"{UNUSED_AFTER_DAYS} days ago.",
     "recommendation": "Confirm with the owner and remove it; unused rules widen the attack surface."},
    {"id": "FW-011", "name": "Disabled rule left in policy", "severity": "low",
     "description": "Rule is disabled but still part of the rulebase.",
     "recommendation": "Delete disabled rules after confirming they are no longer needed."},
    {"id": "FW-012", "name": "Missing description", "severity": "low",
     "description": "Rule has no description, owner or change ticket.",
     "recommendation": "Record the business purpose, owner and change ticket in the rule description."},
]
CHECK_BY_ID = {c["id"]: c for c in CHECKS}


# ----------------------------------------------------------- resolution ---

def _nets(names, objects):
    """Resolve names to networks; returns None if any member can't be resolved."""
    out = []
    for n in names:
        cidrs = objects.get(n)
        if cidrs is None:
            return None
        for c in cidrs:
            try:
                out.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                return None
    return out


def _ports(names, services):
    out = []
    for n in names:
        rng = services.get(n)
        if rng is None:
            return None
        out.extend(rng)
    return out


def _addr_covers(a, b, objects):
    A, B = _nets(a, objects), _nets(b, objects)
    if A is None or B is None or not B:
        return False
    return all(any(bn.version == an.version and bn.subnet_of(an) for an in A) for bn in B)


def _svc_covers(a, b, services):
    A, B = _ports(a, services), _ports(b, services)
    if A is None or B is None or not B:
        return False
    return all(any((pa == "any" or pa == pb) and la <= lb and hb <= ha for pa, la, ha in A)
               for pb, lb, hb in B)


def _zones_cover(a, b):
    return "any" in a or set(b) <= set(a)


def _covers(a, b, objects, services):
    return (_zones_cover(a["src_zones"], b["src_zones"]) and _zones_cover(a["dst_zones"], b["dst_zones"])
            and _addr_covers(a["src"], b["src"], objects) and _addr_covers(a["dst"], b["dst"], objects)
            and _svc_covers(a["svc"], b["svc"], services))


def _is_any_addr(names, objects):
    nets = _nets(names, objects) or []
    return any(n.prefixlen == 0 for n in nets)


def _is_any_svc(names, services):
    return any(p == "any" for p, _, _ in (_ports(names, services) or []))


def _ports_hit(names, services, table):
    """Which entries of `table` (port -> label) the rule's services include."""
    rng = _ports(names, services) or []
    hit = []
    for port, label in table.items():
        if any(p in ("tcp", "udp", "any") and lo <= port <= hi for p, lo, hi in rng):
            hit.append(f"{label} ({port})")
    return hit


def is_cleanup(r, objects, services, check_zones=True):
    zones_ok = not check_zones or ("any" in r["src_zones"] and "any" in r["dst_zones"])
    return (r["action"] == "deny" and zones_ok
            and _is_any_addr(r["src"], objects) and _is_any_addr(r["dst"], objects)
            and _is_any_svc(r["svc"], services))


def _internet(zones, internet_zones):
    return any(z == "any" or z.lower() in internet_zones for z in zones)


# ---------------------------------------------------------------- audit ---

def _finding(check_id, rule, detail, related=None, section=None):
    c = CHECK_BY_ID[check_id]
    return {"check_id": check_id, "name": c["name"], "severity": c["severity"],
            "rule_key": rule["key"] if rule else None, "rule_name": rule["name"] if rule else None,
            "section": rule["section"] if rule else section,
            "position": rule["position"] if rule else None, "detail": detail,
            "related_rule": related, "recommendation": c["recommendation"]}


def audit(rules, objects, services, now=None, internet_zones=None):
    now = now or datetime.now(timezone.utc)
    inet = {z.lower() for z in (internet_zones or DEFAULT_INTERNET_ZONES)}
    out = []
    sections = []
    for r in rules:
        if r["section"] not in sections:
            sections.append(r["section"])
    for section in sections:
        sec_rules = [r for r in rules if r["section"] == section]
        for i, r in enumerate(sec_rules):
            if not r["enabled"]:
                out.append(_finding("FW-011", r, f"Rule #{r['position']} is disabled."))
                continue
            covered = None
            for e in sec_rules[:i]:
                if e["enabled"] and _covers(e, r, objects, services):
                    covered = e
                    break
            if covered:
                e = covered
                if e["action"] != r["action"]:
                    out.append(_finding("FW-004", r, f"Rule #{e['position']} {e['name']} ({e['action']}) "
                                        f"matches all traffic this {r['action']} rule would match.", e["name"]))
                else:
                    out.append(_finding("FW-009", r, f"Rule #{e['position']} {e['name']} already "
                                        f"{e['action']}s all of this traffic.", e["name"]))
            if r["action"] == "allow":
                any_src = _is_any_addr(r["src"], objects)
                any_dst = _is_any_addr(r["dst"], objects)
                any_svc = _is_any_svc(r["svc"], services)
                from_inet = _internet(r["src_zones"], inet) and any_src
                if any_src and any_dst and any_svc:
                    out.append(_finding("FW-001", r, f"{', '.join(r['src_zones'])} → "
                                        f"{', '.join(r['dst_zones'])}: any source, any destination, any service."))
                else:
                    risky = _ports_hit(r["svc"], services, RISKY_PORTS)
                    if from_inet and (risky or any_svc):
                        what = "all services" if any_svc else ", ".join(risky)
                        out.append(_finding("FW-002", r, f"{what} reachable from any internet source "
                                            f"to {', '.join(r['dst'])}."))
                    if any_svc:
                        out.append(_finding("FW-003", r, f"All services allowed from {', '.join(r['src'])} "
                                            f"to {', '.join(r['dst'])}."))
                if not any_svc:
                    clear = _ports_hit(r["svc"], services, CLEARTEXT_PORTS)
                    if clear and not from_inet:
                        out.append(_finding("FW-006", r, f"Permits {', '.join(clear)}."))
                if not r["log"]:
                    out.append(_finding("FW-007", r, "Allow rule has logging turned off."))
            if r.get("expires") and r["expires"] < now.date().isoformat():
                days = (now.date() - datetime.fromisoformat(r["expires"]).date()).days
                out.append(_finding("FW-005", r, f"Expired {r['expires']} ({days} days ago) but still enabled."))
            if r.get("hits") == 0 and r.get("first_seen") and not covered:
                age = now - datetime.fromisoformat(r["first_seen"])
                if age > timedelta(days=UNUSED_AFTER_DAYS):
                    out.append(_finding("FW-010", r, f"0 hits; rule first seen {age.days} days ago."))
            if not (r.get("comment") or "").strip():
                out.append(_finding("FW-012", r, "No description, owner or change ticket."))
        enabled = [r for r in sec_rules if r["enabled"]]
        label = f" in {section}" if len(sections) > 1 else ""
        # A section bound to one interface/zone pair (e.g. an ASA ACL) only needs a deny-all for that pair.
        uniform = len({(tuple(r["src_zones"]), tuple(r["dst_zones"])) for r in sec_rules}) == 1
        if not enabled or not is_cleanup(enabled[-1], objects, services, check_zones=not uniform):
            out.append(_finding("FW-008", None, f"Last rule{label} is not an explicit deny-all; unmatched "
                                "traffic relies on the platform's implicit deny, which is not logged.",
                                section=section))
        elif not enabled[-1]["log"]:
            out.append(_finding("FW-008", enabled[-1], f"Cleanup rule{label} exists but does not log."))
    out.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["section"] or "", f["position"] or 10**6))
    return out


def policy_score(findings):
    return max(0, 100 - sum(SEVERITY_WEIGHT[f["severity"]] for f in findings))


def describe_services(names, services):
    out = {}
    for n in names:
        rng = services.get(n)
        if rng is None:
            out[n] = "unresolved"
        else:
            out[n] = ", ".join("any" if p == "any" else p if p == "icmp" else
                               f"{p}/{lo}" if lo == hi else f"{p}/{lo}-{hi}" for p, lo, hi in rng)
    return out


def describe_objects(names, objects):
    return {n: (objects.get(n) if objects.get(n) is not None else ["unresolved"]) for n in names}
