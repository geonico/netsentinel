"""Render vendor-style device configs from a small option set.

Each device's config history is a sequence of option states; rendering each
state gives realistic text, so diffs between versions come out naturally.
"""

NTP_PRIMARY = "10.0.0.10"
NTP_SECONDARY = "10.0.0.11"
SYSLOG_HOST = "10.0.0.20"
TACACS_HOST = "10.0.0.30"


def default_options(device):
    """A fully compliant starting state."""
    return {
        "ntp": NTP_PRIMARY,
        "syslog": True,
        "telnet": False,
        "ssh_v2": True,
        "snmp_community": "Nx7-ro-2f9q",
        "banner": True,
        "pw_encryption": True,
        "aaa": True,
        "vlans": [(10, "USERS"), (20, "VOICE"), (99, "MGMT")] if device["role"] == "switch" else [],
        "acl_extra": [],
        "uplink_desc": "Uplink to core",
    }


def render(device, o):
    fn = {"junos": _render_junos, "eos": _render_eos, "panos": _render_panos,
          "fortios": _render_fortios, "asa": _render_asa}.get(device["platform"], _render_ios)
    text = fn(device, o)
    if o.get("fw_rules"):
        from . import demo_fw
        text += "\n".join(demo_fw.render_policy(device, o)) + "\n"
    return text


def _render_panos(device, o):
    h = device["hostname"]
    L = [f"set deviceconfig system hostname {h}",
         "set deviceconfig system domain corp.example.net",
         f"set deviceconfig system ip-address {device['ip']}",
         "set deviceconfig system netmask 255.255.255.0",
         f"set deviceconfig system service disable-telnet {'no' if o['telnet'] else 'yes'}",
         "set deviceconfig system service disable-http yes"]
    if o["banner"]:
        L.append('set deviceconfig system login-banner "Authorized access only. Activity is monitored."')
    if o["ntp"]:
        L.append(f"set deviceconfig system ntp-servers primary-ntp-server ntp-server-address {o['ntp']}")
    L.append(f"set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address {NTP_SECONDARY}")
    if o["snmp_community"]:
        L.append("set deviceconfig system snmp-setting access-setting version v2c "
                 f"snmp-community-string {o['snmp_community']}")
    if o["aaa"]:
        L += [f"set shared server-profile tacplus CORP-TACACS server PRIMARY address {TACACS_HOST}",
              "set shared authentication-profile TACACS method tacplus server-profile CORP-TACACS",
              "set deviceconfig system authentication-profile TACACS"]
    if o["syslog"]:
        L.append(f"set shared log-settings syslog CORP-SYSLOG server central server {SYSLOG_HOST}")
    L += ["set mgt-config users admin permissions role-based superuser yes",
          "set network interface ethernet ethernet1/1 layer3 ip 203.0.113.5/29",
          f"set network interface ethernet ethernet1/2 layer3 ip 10.{device['ip'].split('.')[1]}.1.1/24",
          "set zone untrust network layer3 ethernet1/1",
          "set zone trust network layer3 ethernet1/2",
          "set zone dmz network layer3 ethernet1/3"]
    return "\n".join(L) + "\n"


def _render_fortios(device, o):
    L = ["config system global", f'    set hostname "{device["hostname"]}"',
         f"    set admin-telnet {'enable' if o['telnet'] else 'disable'}",
         "    set admin-sport 443", "    set timezone 12"]
    if o["banner"]:
        L.append("    set pre-login-banner enable")
    L += ["end", "config system interface", '    edit "wan1"', "        set ip 203.0.113.5 255.255.255.248",
          "        set allowaccess ping", "    next", '    edit "internal"',
          f"        set ip {device['ip']} 255.255.255.0", "        set allowaccess ping https ssh snmp",
          "    next", "end"]
    if o["ntp"]:
        L += ["config system ntp", "    set ntpsync enable", "    set type custom", "    config ntpserver",
              "        edit 1", f'            set server "{o["ntp"]}"', "        next", "    end", "end"]
    if o["snmp_community"]:
        L += ["config system snmp community", "    edit 1", f'        set name "{o["snmp_community"]}"',
              "    next", "end"]
    if o["aaa"]:
        L += ["config user tacacs+", '    edit "CORP-TACACS"', f'        set server "{TACACS_HOST}"',
              "        set key ENC redacted", "    next", "end"]
    if o["syslog"]:
        L += ["config log syslogd setting", "    set status enable", f'    set server "{SYSLOG_HOST}"', "end"]
    return "\n".join(L) + "\n"


def _render_asa(device, o):
    L = [": Saved", ":", f"ASA Version {device['os'].split()[-1]}", "!",
         f"hostname {device['hostname']}", "domain-name corp.example.net",
         "enable password ***** pbkdf2", "names", "!",
         "interface GigabitEthernet0/0", " nameif outside", " security-level 0",
         " ip address 203.0.113.5 255.255.255.248", "!",
         "interface GigabitEthernet0/1", " nameif inside", " security-level 100",
         f" ip address {device['ip']} 255.255.255.0", "!",
         "interface GigabitEthernet0/2", " nameif dmz", " security-level 50",
         f" ip address 10.{device['ip'].split('.')[1]}.60.1 255.255.255.0", "!"]
    if o["banner"]:
        L.append("banner motd Authorized access only. Activity is monitored.")
    if o["aaa"]:
        L += ["aaa-server CORP-TACACS protocol tacacs+",
              f"aaa-server CORP-TACACS (inside) host {TACACS_HOST}", " key *****",
              "aaa authentication ssh console CORP-TACACS LOCAL"]
    if o["ssh_v2"]:
        L.append("ssh version 2")
    L.append("ssh 10.0.0.0 255.0.0.0 inside")
    if o["telnet"]:
        L.append("telnet 10.0.0.0 255.0.0.0 inside")
    if o["syslog"]:
        L += ["logging enable", "logging trap informational", f"logging host inside {SYSLOG_HOST}"]
    if o["ntp"]:
        L.append(f"ntp server {o['ntp']} prefer")
    L.append(f"ntp server {NTP_SECONDARY}")
    if o["snmp_community"]:
        L.append(f"snmp-server community {o['snmp_community']}")
    L.append(f"snmp-server location {device['city']}")
    return "\n".join(L) + "\n"


def _iface_lines_ios(device, o, prefix):
    host_octet = int(device["ip"].split(".")[-1])
    lines = []
    if device["role"] == "router":
        lines += [
            f"interface {prefix}0/0/0",
            f" description {o['uplink_desc']}",
            f" ip address 172.16.{host_octet}.1 255.255.255.252",
            " no shutdown",
            "!",
            f"interface {prefix}0/0/1",
            " description WAN - ISP circuit",
            f" ip address 203.0.113.{host_octet} 255.255.255.248",
            " ip access-group EDGE-IN in",
            " no shutdown",
            "!",
        ]
    else:
        lines += [
            f"interface {prefix}1/0/1",
            f" description {o['uplink_desc']}",
            " switchport mode trunk",
            "!",
        ]
        for i, (vid, _) in enumerate(o["vlans"][:2], start=2):
            lines += [
                f"interface {prefix}1/0/{i}",
                " switchport mode access",
                f" switchport access vlan {vid}",
                " spanning-tree portfast",
                "!",
            ]
    lines += [
        "interface Vlan99" if device["role"] == "switch" else "interface Loopback0",
        f" ip address {device['ip']} 255.255.255.0",
        "!",
    ]
    return lines


def _ios_version(os_string):
    """'IOS-XE 17.9.4' -> '17.9', 'IOS 15.2(7)E8' -> '15.2'."""
    ver = os_string.split()[-1]
    return ".".join(ver.split("(")[0].split(".")[:2])


def _render_ios(device, o):
    L = ["!", "! Last configuration change by NetSentinel backup", "!",
         f"version {_ios_version(device['os'])}",
         "service timestamps debug datetime msec",
         "service timestamps log datetime msec"]
    if o["pw_encryption"]:
        L.append("service password-encryption")
    L += ["!", f"hostname {device['hostname']}", "!"]
    if o["aaa"]:
        L += ["aaa new-model",
              "aaa authentication login default group tacacs+ local",
              "aaa authorization exec default group tacacs+ local", "!"]
    L += ["ip domain name corp.example.net"]
    if o["ssh_v2"]:
        L.append("ip ssh version 2")
    L += ["!", "username netadmin privilege 15 secret 9 $9$hQ2w8Yb1$redacted", "!"]
    for vid, name in o["vlans"]:
        L += [f"vlan {vid}", f" name {name}", "!"]
    L += _iface_lines_ios(device, o, "GigabitEthernet")
    if device["role"] == "router":
        L += ["ip access-list extended EDGE-IN",
              " deny   ip 10.0.0.0 0.255.255.255 any",
              " deny   ip 192.168.0.0 0.0.255.255 any"]
        L += [f" {a}" for a in o["acl_extra"]]
        L += [" permit ip any any", "!"]
    if o["snmp_community"]:
        L.append(f"snmp-server community {o['snmp_community']} RO")
    L.append(f"snmp-server location {device['city']}")
    if o["syslog"]:
        L += ["logging trap informational", f"logging host {SYSLOG_HOST}"]
    if o["ntp"]:
        L.append(f"ntp server {o['ntp']} prefer")
    L.append(f"ntp server {NTP_SECONDARY}")
    if o["aaa"]:
        L += ["tacacs server PRIMARY", f" address ipv4 {TACACS_HOST}", " key 7 redacted"]
    L.append("!")
    if o["banner"]:
        L += ["banner motd ^C", "Authorized access only. Activity is monitored.", "^C", "!"]
    L += ["line con 0", " exec-timeout 10 0", "line vty 0 4", " exec-timeout 10 0",
          " transport input telnet ssh" if o["telnet"] else " transport input ssh",
          "!", "end"]
    return "\n".join(L) + "\n"


def _render_eos(device, o):
    host_octet = int(device["ip"].split(".")[-1])
    L = ["! device: " + device["hostname"] + f" ({device['model']}, {device['os']})", "!",
         f"hostname {device['hostname']}", "ip domain-name corp.example.net", "!"]
    if o["aaa"]:
        L += [f"tacacs-server host {TACACS_HOST} key 7 redacted",
              "aaa authentication login default group tacacs+ local",
              "aaa authorization exec default group tacacs+ local", "!"]
    L += ["username netadmin privilege 15 role network-admin secret sha512 redacted", "!"]
    for vid, name in o["vlans"]:
        L += [f"vlan {vid}", f"   name {name}", "!"]
    L += ["interface Ethernet1", f"   description {o['uplink_desc']}",
          "   switchport mode trunk", "!",
          "interface Ethernet49/1", "   description Peer link",
          f"   ip address 172.17.{host_octet}.1/31", "   no switchport", "!",
          "interface Management1", f"   ip address {device['ip']}/24", "!"]
    if o["snmp_community"]:
        L.append(f"snmp-server community {o['snmp_community']} ro")
    L.append(f"snmp-server location {device['city']}")
    if o["syslog"]:
        L += ["logging trap informational", f"logging host {SYSLOG_HOST}"]
    if o["ntp"]:
        L.append(f"ntp server {o['ntp']} prefer")
    L += [f"ntp server {NTP_SECONDARY}", "!"]
    if o["banner"]:
        L += ["banner motd", "Authorized access only. Activity is monitored.", "EOF", "!"]
    L += ["management api http-commands", "   no shutdown", "!",
          "management ssh", "   idle-timeout 10", "!"]
    if o["telnet"]:
        L += ["management telnet", "   no shutdown", "!"]
    L.append("end")
    return "\n".join(L) + "\n"


def _render_junos(device, o):
    host_octet = int(device["ip"].split(".")[-1])
    h = device["hostname"]
    L = [f"set version {device['os'].split()[-1]}",
         f"set system host-name {h}",
         "set system domain-name corp.example.net"]
    if o["aaa"]:
        L += ["set system authentication-order [ tacplus password ]",
              f"set system tacplus-server {TACACS_HOST} secret redacted"]
    L.append("set system login user netadmin class super-user authentication encrypted-password redacted")
    if o["banner"]:
        L.append('set system login message "Authorized access only. Activity is monitored."')
    L.append("set system services ssh root-login deny")
    if o["ssh_v2"]:
        L.append("set system services ssh protocol-version v2")
    if o["telnet"]:
        L.append("set system services telnet")
    L.append("set system services netconf ssh")
    if o["syslog"]:
        L.append(f"set system syslog host {SYSLOG_HOST} any notice")
    L.append("set system syslog file messages any notice")
    if o["ntp"]:
        L.append(f"set system ntp server {o['ntp']} prefer")
    L.append(f"set system ntp server {NTP_SECONDARY}")
    L += [f'set interfaces ge-0/0/0 description "{o["uplink_desc"]}"',
          f"set interfaces ge-0/0/0 unit 0 family inet address 172.16.{host_octet}.1/30",
          'set interfaces ge-0/0/1 description "WAN - ISP circuit"',
          f"set interfaces ge-0/0/1 unit 0 family inet address 203.0.113.{host_octet}/29",
          f"set interfaces fxp0 unit 0 family inet address {device['ip']}/24"]
    if o["snmp_community"]:
        L.append(f"set snmp community {o['snmp_community']} authorization read-only")
    L.append(f'set snmp location "{device["city"]}"')
    for a in o["acl_extra"]:
        L.append(f"set firewall filter EDGE-IN term {a}")
    L += ["set firewall filter EDGE-IN term block-rfc1918 from source-address 10.0.0.0/8",
          "set firewall filter EDGE-IN term block-rfc1918 then discard",
          "set firewall filter EDGE-IN term allow then accept"]
    return "\n".join(L) + "\n"
