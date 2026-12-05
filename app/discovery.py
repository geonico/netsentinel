"""Network discovery: ping / TCP reachability, SNMP system MIB and SSH banner."""
import ipaddress
import platform as _platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

from . import settings, snmp

ENTERPRISE = {"9": "Cisco", "30065": "Arista", "2636": "Juniper", "25461": "Palo Alto",
              "12356": "Fortinet", "11": "HP", "25506": "HP", "1916": "Extreme", "6027": "Dell"}
MAX_ADDRESSES = 4096


def hosts(cidr):
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4:
        raise ValueError("Only IPv4 ranges are supported")
    if net.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"Range too large (max /20, {MAX_ADDRESSES} addresses)")
    return net, [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]


def ping(ip, timeout=1):
    system = _platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout * 1000), ip]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout * 1000), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(timeout), ip]
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=timeout + 2).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def tcp_open(ip, port, timeout=1.0):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def ssh_banner(ip, timeout=2.0):
    try:
        with socket.create_connection((ip, 22), timeout=timeout) as s:
            s.settimeout(timeout)
            return s.recv(256).decode("ascii", "replace").strip()[:120]
    except OSError:
        return None


def classify(sysdescr, sysobjectid, banner):
    """Guess vendor / platform / model / OS from SNMP and SSH data."""
    d = sysdescr or ""
    vendor = None
    if sysobjectid and sysobjectid.startswith("1.3.6.1.4.1."):
        vendor = ENTERPRISE.get(sysobjectid.split(".")[6])
    platform = model = os_ver = None
    if re.search(r"Adaptive Security Appliance|Cisco ASA", d):
        vendor, platform = "Cisco", "asa"
        m = re.search(r"Version ([\w.()]+)", d)
        os_ver = f"ASA {m.group(1)}" if m else None
    elif re.search(r"Cisco IOS|IOS-XE|IOS XE", d):
        vendor, platform = "Cisco", "ios"
        m = re.search(r"Version ([\w.()]+)", d)
        os_ver = (("IOS-XE " if "XE" in d else "IOS ") + m.group(1)) if m else None
    elif "Arista" in d:
        vendor, platform = "Arista", "eos"
        m = re.search(r"EOS version ([\w.]+)", d)
        os_ver = f"EOS {m.group(1)}" if m else None
        m = re.search(r"Arista Networks EOS.*running on an Arista Networks (\S+)", d)
        model = m.group(1) if m else None
    elif "Juniper" in d or "JUNOS" in d:
        vendor, platform = "Juniper", "junos"
        m = re.search(r"JUNOS ([\w.\-]+)", d)
        os_ver = f"Junos {m.group(1)}" if m else None
        m = re.search(r"Inc\. (\S+) internet router|Inc\. (\S+),", d)
        model = (m.group(1) or m.group(2)) if m else None
    elif "Palo Alto" in d or vendor == "Palo Alto":
        vendor, platform = "Palo Alto", "panos"
    elif "Forti" in d or vendor == "Fortinet":
        vendor, platform = "Fortinet", "fortios"
        m = re.search(r"(Forti\w+-\w+)", d)
        model = m.group(1) if m else None
    if not vendor and banner:
        if "Cisco" in banner:
            vendor, platform = "Cisco", "ios"
        elif "FortiSSH" in banner or "Forti" in banner:
            vendor, platform = "Fortinet", "fortios"
    return vendor, platform, model, os_ver


def probe(ip, communities):
    alive = ping(ip) or any(tcp_open(ip, p, 0.7) for p in (22, 443, 23))
    if not alive:
        return None
    info = None
    for c in communities:
        info = snmp.get(ip, c, timeout=1.0, retries=0)
        if info:
            break
    banner = ssh_banner(ip) if tcp_open(ip, 22, 0.7) else None
    sysdescr = (info or {}).get(snmp.SYS_DESCR)
    vendor, platform, model, os_ver = classify(sysdescr, (info or {}).get(snmp.SYS_OBJECT_ID), banner)
    return {"ip": ip, "snmp": bool(info), "sysname": (info or {}).get(snmp.SYS_NAME),
            "sysdescr": (sysdescr or "")[:300] or None, "ssh_banner": banner,
            "vendor": vendor, "platform": platform, "model": model, "os": os_ver}


def scan(cidr, communities):
    net, addrs = hosts(cidr)
    with ThreadPoolExecutor(max_workers=settings.SCAN_WORKERS) as pool:
        results = [r for r in pool.map(lambda ip: probe(ip, communities), addrs) if r]
    return str(net), len(addrs), results
