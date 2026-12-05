"""Compliance policy rules evaluated against device configs.

A rule is "require" (pattern must appear) or "forbid" (pattern must not
appear), with a regex and remediation per vendor family. Families without a
pattern are reported as not applicable.
"""
import re

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

RULES = [
    {
        "id": "SEC-001", "name": "Telnet disabled", "severity": "critical", "kind": "forbid",
        "category": "Management plane",
        "description": "Clear-text Telnet must not be enabled for device management.",
        "patterns": {
            "panos": r"^set deviceconfig system service disable-telnet no\b",
            "fortios": r"^\s*set admin-telnet enable\b",
            "asa": r"^telnet \S+ \S+ \S+",
            "ios": r"^\s*transport input .*telnet",
            "eos": r"^management telnet\n\s+no shutdown",
            "junos": r"^set system services telnet\b",
        },
        "remediation": {
            "panos": "set deviceconfig system service disable-telnet yes",
            "fortios": "config system global\n    set admin-telnet disable\nend",
            "asa": "clear configure telnet",
            "ios": "line vty 0 4\n transport input ssh",
            "eos": "management telnet\n   shutdown",
            "junos": "delete system services telnet",
        },
    },
    {
        "id": "SEC-002", "name": "No default SNMP community", "severity": "critical", "kind": "forbid",
        "category": "Management plane",
        "description": "SNMP communities 'public' and 'private' are forbidden.",
        "patterns": {
            "panos": r"snmp-community-string (public|private)\b",
            "fortios": r'^config system snmp community\n\s+edit \d+\n\s+set name "(public|private)"',
            "asa": r"^snmp-server community (public|private)\b",
            "ios": r"^snmp-server community (public|private)\b",
            "eos": r"^snmp-server community (public|private)\b",
            "junos": r"^set snmp community (public|private)\b",
        },
        "remediation": {
            "panos": "set deviceconfig system snmp-setting access-setting version v2c snmp-community-string <vault-secret>",
            "fortios": 'config system snmp community\n    edit 1\n        set name "<vault-secret>"\n    next\nend',
            "asa": "no snmp-server community public\nsnmp-server community <vault-secret>",
            "ios": "no snmp-server community public\nsnmp-server community <vault-secret> RO",
            "eos": "no snmp-server community public\nsnmp-server community <vault-secret> ro",
            "junos": "delete snmp community public\nset snmp community <vault-secret> authorization read-only",
        },
    },
    {
        "id": "SEC-003", "name": "SSH version 2 enforced", "severity": "high", "kind": "require",
        "category": "Management plane",
        "description": "SSH must be restricted to protocol version 2.",
        "patterns": {
            "asa": r"^ssh version 2\b",
            "ios": r"^ip ssh version 2\b",
            "junos": r"^set system services ssh protocol-version v2\b",
        },
        "remediation": {
            "asa": "ssh version 2",
            "ios": "ip ssh version 2",
            "junos": "set system services ssh protocol-version v2",
        },
    },
    {
        "id": "SEC-004", "name": "Centralised AAA (TACACS+)", "severity": "high", "kind": "require",
        "category": "Access control",
        "description": "Logins must authenticate against TACACS+ with local fallback.",
        "patterns": {
            "panos": r"^set deviceconfig system authentication-profile \S+",
            "fortios": r"^config user tacacs\+",
            "asa": r"^aaa authentication ssh console \S+",
            "ios": r"^aaa authentication login default group tacacs\+",
            "eos": r"^aaa authentication login default group tacacs\+",
            "junos": r"^set system authentication-order \[ tacplus",
        },
        "remediation": {
            "panos": "set deviceconfig system authentication-profile TACACS",
            "fortios": 'config user tacacs+\n    edit "CORP-TACACS"\n        set server "10.0.0.30"\n    next\nend',
            "asa": "aaa-server CORP-TACACS protocol tacacs+\naaa authentication ssh console CORP-TACACS LOCAL",
            "ios": "aaa new-model\naaa authentication login default group tacacs+ local",
            "eos": "aaa authentication login default group tacacs+ local",
            "junos": "set system authentication-order [ tacplus password ]",
        },
    },
    {
        "id": "OPS-001", "name": "Primary NTP server", "severity": "medium", "kind": "require",
        "category": "Operations",
        "description": "Devices must sync to the corporate NTP server 10.0.0.10.",
        "patterns": {
            "panos": r"ntp-server-address 10\.0\.0\.10\b",
            "fortios": r'^\s*set server "10\.0\.0\.10"',
            "asa": r"^ntp server 10\.0\.0\.10\b",
            "ios": r"^ntp server 10\.0\.0\.10\b",
            "eos": r"^ntp server 10\.0\.0\.10\b",
            "junos": r"^set system ntp server 10\.0\.0\.10\b",
        },
        "remediation": {
            "panos": "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 10.0.0.10",
            "fortios": 'config system ntp\n    config ntpserver\n        edit 1\n            set server "10.0.0.10"\n        next\n    end\nend',
            "asa": "ntp server 10.0.0.10 prefer",
            "ios": "ntp server 10.0.0.10 prefer",
            "eos": "ntp server 10.0.0.10 prefer",
            "junos": "set system ntp server 10.0.0.10 prefer",
        },
    },
    {
        "id": "OPS-002", "name": "Remote syslog", "severity": "medium", "kind": "require",
        "category": "Operations",
        "description": "Logs must be forwarded to the central syslog collector 10.0.0.20.",
        "patterns": {
            "panos": r"^set shared log-settings syslog \S+ server \S+ server 10\.0\.0\.20\b",
            "fortios": r'^config log syslogd setting\n\s+set status enable\n\s+set server "10\.0\.0\.20"',
            "asa": r"^logging host \S+ 10\.0\.0\.20\b",
            "ios": r"^logging host 10\.0\.0\.20\b",
            "eos": r"^logging host 10\.0\.0\.20\b",
            "junos": r"^set system syslog host 10\.0\.0\.20\b",
        },
        "remediation": {
            "panos": "set shared log-settings syslog CORP-SYSLOG server central server 10.0.0.20",
            "fortios": 'config log syslogd setting\n    set status enable\n    set server "10.0.0.20"\nend',
            "asa": "logging host inside 10.0.0.20",
            "ios": "logging host 10.0.0.20",
            "eos": "logging host 10.0.0.20",
            "junos": "set system syslog host 10.0.0.20 any notice",
        },
    },
    {
        "id": "SEC-005", "name": "Password encryption", "severity": "medium", "kind": "require",
        "category": "Access control",
        "description": "Type-7 obfuscation must be enabled for stored passwords.",
        "patterns": {"ios": r"^service password-encryption\b"},
        "remediation": {"ios": "service password-encryption"},
    },
    {
        "id": "LEG-001", "name": "Login banner", "severity": "low", "kind": "require",
        "category": "Legal",
        "description": "A legal warning banner must be shown before login.",
        "patterns": {
            "panos": r"^set deviceconfig system login-banner\b",
            "fortios": r"^\s*set pre-login-banner enable\b",
            "asa": r"^banner (motd|login)\b",
            "ios": r"^banner (motd|login)\b",
            "eos": r"^banner (motd|login)\b",
            "junos": r"^set system login message\b",
        },
        "remediation": {
            "panos": 'set deviceconfig system login-banner "Authorized access only. Activity is monitored."',
            "fortios": "config system global\n    set pre-login-banner enable\nend",
            "asa": "banner motd Authorized access only. Activity is monitored.",
            "ios": "banner motd ^C\nAuthorized access only. Activity is monitored.\n^C",
            "eos": "banner motd\nAuthorized access only. Activity is monitored.\nEOF",
            "junos": 'set system login message "Authorized access only. Activity is monitored."',
        },
    },
]

_COMPILED = {
    r["id"]: {fam: re.compile(p, re.M) for fam, p in r["patterns"].items()} for r in RULES
}


def _line_no(text, pos):
    return text.count("\n", 0, pos) + 1


def evaluate(device, config_text):
    """Return one result per rule: status pass / fail / na, plus evidence."""
    fam = device["platform"]
    results = []
    for rule in RULES:
        rx = _COMPILED[rule["id"]].get(fam)
        res = {"rule_id": rule["id"], "name": rule["name"], "severity": rule["severity"],
               "category": rule["category"]}
        if rx is None:
            res.update(status="na", evidence=None, remediation=None)
        else:
            matches = list(rx.finditer(config_text))
            if rule["kind"] == "require":
                ok = bool(matches)
                evidence = (f"line {_line_no(config_text, matches[0].start())}: {matches[0].group(0).strip()}"
                            if ok else "Required statement not found in running config")
            else:
                ok = not matches
                evidence = ("No forbidden statements found" if ok else
                            "; ".join(f"line {_line_no(config_text, m.start())}: {m.group(0).strip().splitlines()[0]}"
                                      for m in matches))
            res.update(status="pass" if ok else "fail", evidence=evidence,
                       remediation=None if ok else rule["remediation"].get(fam))
        results.append(res)
    return results


def score(results):
    applicable = [r for r in results if r["status"] != "na"]
    if not applicable:
        return 100
    return round(100 * sum(r["status"] == "pass" for r in applicable) / len(applicable))


def public_rules():
    return [{k: v for k, v in r.items() if k != "patterns"} | {"families": sorted(r["patterns"])}
            for r in RULES]
