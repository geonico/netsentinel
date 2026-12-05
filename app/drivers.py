"""Device access: pull running configs, facts and firewall rule hit counts.

`fetch(device, credential)` returns
    {"config": str, "facts": {model, os, serial, uptime}, "hits": {rule_name: (hits, last_hit)} | None,
     "note": optional change note}
and raises DriverError with a readable message on failure.

Everything is read-only: only "show"-type commands are sent.
"""
import re

PLATFORMS = {
    # platform: (label, vendor, netmiko device_type)
    "ios": ("Cisco IOS / IOS-XE", "Cisco", "cisco_ios"),
    "eos": ("Arista EOS", "Arista", "arista_eos"),
    "junos": ("Juniper Junos (incl. SRX)", "Juniper", "juniper_junos"),
    "asa": ("Cisco ASA", "Cisco", "cisco_asa"),
    "panos": ("Palo Alto PAN-OS", "Palo Alto", "paloalto_panos"),
    "fortios": ("Fortinet FortiOS", "Fortinet", "fortinet"),
}
FIREWALL_PLATFORMS = {"asa", "panos", "fortios", "junos"}


class DriverError(Exception):
    pass


# Lines that change on every pull without a real config change.
VOLATILE = [
    re.compile(r"^! (Last configuration change|NVRAM config last updated|No configuration change).*$", re.M),
    re.compile(r"^ntp clock-period .*$", re.M),
    re.compile(r"^Cryptochecksum:.*$", re.M),
    re.compile(r"^: (Written by|Saved).*$", re.M),
    re.compile(r"^! (Startup-config last modified|Command: show running-config).*$", re.M),
    re.compile(r"^## Last (commit|changed):.*$", re.M),
    re.compile(r"^#(config-version|conf_file_ver|buildno|global_vdom)=.*$", re.M),
    re.compile(r"^Building configuration\.\.\.\s*$", re.M),
    re.compile(r"^Current configuration : \d+ bytes\s*$", re.M),
]


def normalize(text):
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    for rx in VOLATILE:
        text = rx.sub("\x00", text)
    lines = [l.rstrip() for l in text.split("\n") if l != "\x00"]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines) + "\n"


def _grab(rx, text, flags=re.M):
    m = re.search(rx, text or "", flags)
    return m.group(1).strip() if m else None


def parse_facts(platform, out):
    if platform == "ios":
        model = _grab(r"^[Cc]isco (\S+) \(.*\) processor", out) or _grab(r"^Model [Nn]umber\s*:\s*(\S+)", out)
        ver = _grab(r"Version ([\w.()]+)", out)
        os = (("IOS-XE " if "IOS-XE" in out or "IOS XE" in out else "IOS ") + ver) if ver else None
        return {"model": model, "os": os, "serial": _grab(r"Processor board ID (\S+)", out),
                "uptime": _grab(r"uptime is (.+)$", out)}
    if platform == "eos":
        ver = _grab(r"Software image version:\s*(\S+)", out)
        return {"model": _grab(r"^Arista (\S+)", out), "os": f"EOS {ver}" if ver else None,
                "serial": _grab(r"Serial number:\s*(\S+)", out), "uptime": _grab(r"Uptime:\s*(.+)$", out)}
    if platform == "junos":
        ver = _grab(r"^Junos:\s*(\S+)", out) or _grab(r"JUNOS .*\[([\w.\-]+)\]", out)
        return {"model": _grab(r"^Model:\s*(\S+)", out), "os": f"Junos {ver}" if ver else None,
                "serial": _grab(r"^Chassis\s+\S*\s*(\S+)\s", out), "uptime": None}
    if platform == "asa":
        ver = _grab(r"Adaptive Security Appliance Software Version (\S+)", out)
        return {"model": _grab(r"^Hardware:\s*([^,]+)", out), "os": f"ASA {ver}" if ver else None,
                "serial": _grab(r"^Serial Number:\s*(\S+)", out), "uptime": _grab(r" up (.+)$", out)}
    if platform == "panos":
        ver = _grab(r"^sw-version:\s*(\S+)", out)
        return {"model": _grab(r"^model:\s*(\S+)", out), "os": f"PAN-OS {ver}" if ver else None,
                "serial": _grab(r"^serial:\s*(\S+)", out), "uptime": _grab(r"^uptime:\s*(.+)$", out)}
    if platform == "fortios":
        m = re.search(r"^Version:\s*(\S+)\s+v([\d.]+)", out or "", re.M)
        return {"model": m.group(1) if m else None, "os": f"FortiOS {m.group(2)}" if m else None,
                "serial": _grab(r"^Serial-Number:\s*(\S+)", out), "uptime": None}
    return {}


def parse_hits(platform, out):
    """Best-effort parse of rule hit counters, keyed by the parser's rule name."""
    hits = {}
    if not out:
        return None
    if platform == "asa":
        for m in re.finditer(r"^access-list (\S+) line (\d+) .*\(hitcnt=(\d+)\)", out, re.M):
            hits[f"{m.group(1)} line {m.group(2)}"] = (int(m.group(3)), None)
    elif platform == "junos":
        for m in re.finditer(r"^\s*\d+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$", out, re.M):
            hits[m.group(3)] = (int(m.group(4)), None)
    elif platform == "panos":
        for m in re.finditer(r"^(\S+)\s+(\d+)\s+(\w{3} \w{3}\s+\d+ [\d:]+ \d{4}|-)", out, re.M):
            hits[m.group(1)] = (int(m.group(2)), None)
    return hits or None


def fetch(device, cred):
    try:
        from netmiko import ConnectHandler
        from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
    except ImportError:
        raise DriverError("Netmiko is not installed (pip install -r requirements.txt)")
    platform = device["platform"]
    if platform not in PLATFORMS:
        raise DriverError(f"Unsupported platform '{platform}'")
    if not cred or not cred.get("username"):
        raise DriverError("No credential profile assigned to this device")
    params = {"device_type": PLATFORMS[platform][2], "host": device["ip"],
              "username": cred["username"], "password": cred.get("password") or "",
              "secret": cred.get("enable") or "", "port": cred.get("port") or 22,
              "conn_timeout": 15, "auth_timeout": 20, "banner_timeout": 20, "timeout": 60}
    try:
        with ConnectHandler(**params) as c:
            if platform in ("ios", "asa", "eos") and params["secret"]:
                c.enable()
            facts_out = hits_out = None
            if platform in ("ios", "eos", "asa"):
                config = c.send_command("show running-config", read_timeout=180)
                facts_out = c.send_command("show version")
                if platform == "asa":
                    hits_out = c.send_command("show access-list", read_timeout=180)
            elif platform == "junos":
                config = c.send_command("show configuration | display set | no-more", read_timeout=180)
                facts_out = c.send_command("show version | no-more") + "\n" + \
                    c.send_command("show chassis hardware | no-more")
                if "set security policies" in config:
                    hits_out = c.send_command("show security policies hit-count | no-more")
            elif platform == "panos":
                c.send_command("set cli pager off")
                c.send_command("set cli config-output-format set")
                facts_out = c.send_command("show system info")
                hits_out = c.send_command(
                    "show rule-hit-count vsys vsys-name vsys1 rule-base security rules all",
                    read_timeout=120)
                c.config_mode()
                config = c.send_command("show", read_timeout=240, expect_string=r"#")
                c.exit_config_mode()
            elif platform == "fortios":
                facts_out = c.send_command("get system status")
                config = c.send_command("show", read_timeout=240)
    except NetmikoAuthenticationException:
        raise DriverError(f"Authentication failed for user '{cred['username']}'")
    except NetmikoTimeoutException:
        raise DriverError(f"Timed out connecting to {device['ip']}:{params['port']}")
    except DriverError:
        raise
    except Exception as e:  # paramiko / socket errors
        raise DriverError(f"{type(e).__name__}: {e}".strip()[:300])
    if not config or len(config.strip().splitlines()) < 5:
        raise DriverError("Device returned an empty or truncated configuration")
    if re.search(r"^(% ?Invalid|Invalid input|Command fail|Unknown command|syntax error)", config, re.M | re.I) \
            and len(config) < 500:
        raise DriverError("Device rejected the config command: " + config.strip()[:200])
    return {"config": normalize(config), "facts": parse_facts(platform, facts_out),
            "hits": parse_hits(platform, hits_out), "note": None}
