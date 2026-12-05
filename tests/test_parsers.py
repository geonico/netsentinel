"""Parser and audit tests against realistic vendor config excerpts."""
import unittest
from datetime import datetime, timezone

from app import firewall, parsers
from app.drivers import parse_hits, parse_facts, normalize

PANOS = """
set deviceconfig system hostname pa-edge-01
set address web-01 ip-netmask 10.1.60.10/32
set address web-02 ip-netmask 10.1.60.11
set address "partner range" ip-range 198.51.100.10-198.51.100.20
set address saas fqdn app.example.com
set address-group web-servers static [ web-01 web-02 ]
set service tcp-8443 protocol tcp port 8443
set service rdp protocol tcp port 3389
set service-group admin members [ rdp tcp-8443 ]
set rulebase security rules "Allow Web" from untrust
set rulebase security rules "Allow Web" to dmz
set rulebase security rules "Allow Web" source any
set rulebase security rules "Allow Web" destination web-servers
set rulebase security rules "Allow Web" application [ ssl web-browsing ]
set rulebase security rules "Allow Web" service application-default
set rulebase security rules "Allow Web" action allow
set rulebase security rules "Allow Web" description "CHG-1 public site"
set rulebase security rules Admin-In from untrust
set rulebase security rules Admin-In to trust
set rulebase security rules Admin-In source any
set rulebase security rules Admin-In destination 10.1.50.0/24
set rulebase security rules Admin-In application any
set rulebase security rules Admin-In service admin
set rulebase security rules Admin-In action allow
set rulebase security rules Admin-In log-end no
set rulebase security rules Partner from untrust
set rulebase security rules Partner to dmz
set rulebase security rules Partner source "partner range"
set rulebase security rules Partner destination saas
set rulebase security rules Partner application any
set rulebase security rules Partner service service-https
set rulebase security rules Partner action allow
set rulebase security rules Partner description "temp expires 2020-01-31"
set rulebase security rules Old from any
set rulebase security rules Old to any
set rulebase security rules Old source any
set rulebase security rules Old destination any
set rulebase security rules Old application any
set rulebase security rules Old service any
set rulebase security rules Old action allow
set rulebase security rules Old disabled yes
set rulebase security rules deny-all from any
set rulebase security rules deny-all to any
set rulebase security rules deny-all source any
set rulebase security rules deny-all destination any
set rulebase security rules deny-all application any
set rulebase security rules deny-all service any
set rulebase security rules deny-all action drop
set rulebase security rules deny-all description "cleanup"
"""

FORTIOS = """
#config-version=FG200F-7.02.08-FW-build1639-240313:opmode=0:vdom=0
config system global
    set hostname "fg-lon-01"
end
config firewall address
    edit "all"
        set uuid 6a1c2f9e-0000-51ee-0000-000000000000
    next
    edit "SRV-NET"
        set uuid 7b2c3f0e-0000-51ee-0000-000000000000
        set subnet 10.2.50.0 255.255.255.0
    next
    edit "VPN-POOL"
        set type iprange
        set start-ip 10.255.0.1
        set end-ip 10.255.0.254
    next
end
config firewall addrgrp
    edit "INTERNAL"
        set member "SRV-NET" "VPN-POOL"
    next
end
config firewall service custom
    edit "RDP"
        set category "Remote Access"
        set tcp-portrange 3389
    next
    edit "WEB-ALT"
        set tcp-portrange 8080-8090:1024-65535
    next
end
config firewall policy
    edit 7
        set name "VPN to servers"
        set uuid 1d2e3f40-0000-51ee-0000-000000000000
        set srcintf "ssl.root"
        set dstintf "internal"
        set srcaddr "VPN-POOL"
        set dstaddr "SRV-NET"
        set action accept
        set schedule "always"
        set service "RDP" "HTTPS"
        set logtraffic all
        set comments "Remote admin CHG-77"
    next
    edit 3
        set name "Inbound RDP"
        set srcintf "wan1"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "SRV-NET"
        set action accept
        set schedule "always"
        set service "RDP"
    next
    edit 9
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set logtraffic disable
        set nat enable
    next
end
"""

ASA = """
: Saved
ASA Version 9.16(4)
hostname asa-chi-01
names
name 10.4.50.25 MAILSRV
object network WEB01
 host 10.4.60.10
object network SRV-NET
 subnet 10.4.50.0 255.255.255.0
object-group network WEB-FARM
 network-object object WEB01
 network-object host 10.4.60.11
object-group service WEB-PORTS tcp
 port-object eq www
 port-object eq https
object-group service MGMT
 service-object tcp destination eq ssh
 service-object tcp destination eq 3389
access-list OUTSIDE_IN remark CHG-200 public web
access-list OUTSIDE_IN extended permit tcp any4 object-group WEB-FARM object-group WEB-PORTS log
access-list OUTSIDE_IN extended permit object-group MGMT any object SRV-NET
access-list OUTSIDE_IN extended permit tcp any host 10.4.50.25 eq smtp log informational interval 300
access-list OUTSIDE_IN extended permit tcp any object WEB01 eq https inactive
access-list OUTSIDE_IN extended deny ip any any log
access-list INSIDE_IN extended permit ip 10.4.0.0 255.255.0.0 any
access-list INSIDE_IN extended permit tcp 10.4.10.0 255.255.255.0 object SRV-NET eq telnet log
access-list NAT_EXEMPT extended permit ip any any
access-group OUTSIDE_IN in interface outside
access-group INSIDE_IN in interface inside
"""

SRX = """
set security address-book global address WEB 10.3.60.10/32
set security address-book global address RANGE range-address 10.3.70.1 to 10.3.70.30
set security address-book global address-set WEBS address WEB
set security zones security-zone trust address-book address USERS 10.3.100.0/22
set applications application app-rdp protocol tcp
set applications application app-rdp destination-port 3389
set applications application app-multi term t1 protocol tcp
set applications application app-multi term t1 destination-port 8000-8010
set applications application app-multi term t2 protocol udp
set applications application app-multi term t2 destination-port 5000
set applications application-set remote application app-rdp
set applications application-set remote application junos-ssh
set security policies from-zone untrust to-zone trust policy rdp-in match source-address any
set security policies from-zone untrust to-zone trust policy rdp-in match destination-address USERS
set security policies from-zone untrust to-zone trust policy rdp-in match application remote
set security policies from-zone untrust to-zone trust policy rdp-in then permit
set security policies from-zone untrust to-zone trust policy rdp-in description "vendor access"
set security policies from-zone trust to-zone untrust policy web-out match source-address USERS
set security policies from-zone trust to-zone untrust policy web-out match destination-address any
set security policies from-zone trust to-zone untrust policy web-out match application junos-https
set security policies from-zone trust to-zone untrust policy web-out then permit
set security policies from-zone trust to-zone untrust policy web-out then log session-close
set security policies from-zone trust to-zone untrust policy web-out description "CHG-9 browsing"
set security policies from-zone trust to-zone untrust policy legacy match source-address USERS
set security policies from-zone trust to-zone untrust policy legacy match destination-address any
set security policies from-zone trust to-zone untrust policy legacy match application junos-https
set security policies from-zone trust to-zone untrust policy legacy then permit
deactivate security policies from-zone trust to-zone untrust policy legacy
set security policies global policy cleanup match source-address any
set security policies global policy cleanup match destination-address any
set security policies global policy cleanup match application any
set security policies global policy cleanup then deny
set security policies global policy cleanup then log session-init
set security policies default-policy permit-all
"""


def audit(platform, text, **kw):
    p = parsers.parse_policy(platform, text)
    return p, firewall.audit(p["rules"], p["objects"], p["services"],
                             now=datetime(2026, 6, 1, tzinfo=timezone.utc), **kw)


def checks(findings, rule=None):
    return sorted(f["check_id"] for f in findings if rule is None or f["rule_name"] == rule)


class PanosTest(unittest.TestCase):
    def setUp(self):
        self.p, self.f = audit("panos", PANOS)

    def test_rules_and_order(self):
        self.assertEqual([r["name"] for r in self.p["rules"]], ["Allow Web", "Admin-In", "Partner", "Old", "deny-all"])

    def test_objects(self):
        o = self.p["objects"]
        self.assertEqual(o["web-servers"], ["10.1.60.10/32", "10.1.60.11/32"])
        self.assertEqual(o["partner range"], ["198.51.100.10/31", "198.51.100.12/30", "198.51.100.16/30",
                                              "198.51.100.20/32"])
        self.assertIsNone(o["saas"])
        self.assertEqual(self.p["services"]["admin"], [("tcp", 3389, 3389), ("tcp", 8443, 8443)])

    def test_findings(self):
        self.assertIn("FW-002", checks(self.f, "Admin-In"))  # RDP open to any source
        self.assertIn("FW-007", checks(self.f, "Admin-In"))  # log-end no
        self.assertIn("FW-012", checks(self.f, "Admin-In"))
        self.assertIn("FW-005", checks(self.f, "Partner"))   # expired 2020-01-31
        self.assertEqual(checks(self.f, "Old"), ["FW-011"])
        self.assertNotIn("FW-008", checks(self.f))           # drop-all cleanup exists and logs
        self.assertEqual(checks(self.f, "Allow Web"), [])     # app-restricted, documented


class FortiTest(unittest.TestCase):
    def setUp(self):
        self.p, self.f = audit("fortios", FORTIOS)

    def test_parse(self):
        r = {x["name"]: x for x in self.p["rules"]}
        self.assertEqual(list(r), ["VPN to servers", "Inbound RDP", "policy 9"])
        self.assertEqual(r["Inbound RDP"]["action"], "allow")
        self.assertTrue(r["Inbound RDP"]["log"])  # default logtraffic utm
        self.assertEqual(self.p["objects"]["all"], parsers.ANY)
        self.assertEqual(self.p["services"]["WEB-ALT"], [("tcp", 8080, 8090)])
        self.assertIsNotNone(self.p["objects"]["INTERNAL"])

    def test_findings(self):
        self.assertIn("FW-002", checks(self.f, "Inbound RDP"))
        self.assertIn("FW-001", checks(self.f, "policy 9"))
        self.assertIn("FW-007", checks(self.f, "policy 9"))
        self.assertIn("FW-008", checks(self.f))
        self.assertNotIn("FW-002", checks(self.f, "VPN to servers"))  # source is the VPN pool


class AsaTest(unittest.TestCase):
    def setUp(self):
        self.p, self.f = audit("asa", ASA)

    def test_bound_acls_only(self):
        self.assertEqual({r["section"] for r in self.p["rules"]}, {"OUTSIDE_IN", "INSIDE_IN"})

    def test_parse(self):
        r = self.p["rules"]
        self.assertEqual(r[0]["name"], "OUTSIDE_IN line 2")  # remarks count as lines, like show access-list
        self.assertEqual(r[0]["comment"], "CHG-200 public web")
        self.assertEqual(self.p["services"][r[0]["svc"][0]], [("tcp", 80, 80), ("tcp", 443, 443)])
        self.assertEqual(self.p["objects"]["WEB-FARM"], ["10.4.60.10/32", "10.4.60.11/32"])
        self.assertEqual(r[0]["src_zones"], ["outside"])
        self.assertTrue(r[2]["log"])
        self.assertFalse(r[3]["enabled"])

    def test_findings(self):
        self.assertIn("FW-002", checks(self.f, "OUTSIDE_IN line 3"))  # SSH + RDP from any
        self.assertIn("FW-006", checks(self.f, "INSIDE_IN line 2"))   # telnet
        self.assertIn("FW-009", checks(self.f, "INSIDE_IN line 2"))   # covered by line 1 permit ip
        self.assertIn("FW-011", checks(self.f, "OUTSIDE_IN line 5"))
        sec = [f for f in self.f if f["check_id"] == "FW-008"]
        self.assertEqual([f["section"] for f in sec], ["INSIDE_IN"])


class SrxTest(unittest.TestCase):
    def setUp(self):
        self.p, self.f = audit("junos", SRX)

    def test_parse(self):
        names = [r["name"] for r in self.p["rules"]]
        self.assertEqual(names, ["rdp-in", "web-out", "legacy", "cleanup", "default-policy permit-all"])
        self.assertEqual(self.p["services"]["remote"], [("tcp", 3389, 3389), ("tcp", 22, 22)])
        self.assertEqual(self.p["services"]["app-multi"], [("tcp", 8000, 8010), ("udp", 5000, 5000)])
        self.assertFalse(self.p["rules"][2]["enabled"])
        self.assertEqual(self.p["objects"]["RANGE"], ["10.3.70.1/32", "10.3.70.2/31", "10.3.70.4/30",
                                                      "10.3.70.8/29", "10.3.70.16/29", "10.3.70.24/30",
                                                      "10.3.70.28/31", "10.3.70.30/32"])

    def test_findings(self):
        self.assertIn("FW-002", checks(self.f, "rdp-in"))
        self.assertIn("FW-001", checks(self.f, "default-policy permit-all"))
        self.assertIn("FW-011", checks(self.f, "legacy"))
        self.assertNotIn("FW-009", checks(self.f, "legacy"))  # disabled rules aren't compared


class NonFirewallTest(unittest.TestCase):
    def test_router_has_no_policy(self):
        self.assertEqual(parsers.parse_policy("junos", "set system host-name mx1\n")["rules"], [])
        self.assertEqual(parsers.parse_policy("ios", "hostname r1\n")["rules"], [])


class DriverHelpersTest(unittest.TestCase):
    def test_hits(self):
        out = ("access-list OUTSIDE_IN line 2 extended permit tcp any4 object-group WEB-FARM object-group WEB-PORTS log (hitcnt=1234) 0x1\n"
               "  access-list OUTSIDE_IN line 2 extended permit tcp any4 host 10.4.60.10 eq www (hitcnt=1000) 0x2\n")
        self.assertEqual(parse_hits("asa", out), {"OUTSIDE_IN line 2": (1234, None)})
        srx = "Index   From zone   To zone   Name   Policy count\n1   untrust   trust   rdp-in   0\n2   trust   untrust   web-out   99812\n"
        self.assertEqual(parse_hits("junos", srx), {"rdp-in": (0, None), "web-out": (99812, None)})

    def test_facts(self):
        f = parse_facts("asa", "Cisco Adaptive Security Appliance Software Version 9.16(4)\nHardware:   ASA5516, 8192 MB RAM\nSerial Number: JAD123\nasa up 41 days 2 hours\n")
        self.assertEqual((f["model"], f["os"], f["serial"]), ("ASA5516", "ASA 9.16(4)", "JAD123"))
        f = parse_facts("panos", "hostname: pa1\nmodel: PA-3220\nserial: 0123\nsw-version: 10.2.7\nuptime: 12 days\n")
        self.assertEqual(f["os"], "PAN-OS 10.2.7")

    def test_normalize_strips_volatile(self):
        t = "Building configuration...\n\nCurrent configuration : 123 bytes\n!\n! Last configuration change at 10:00\nhostname r1\nntp clock-period 1234\n"
        self.assertEqual(normalize(t), "!\nhostname r1\n")


if __name__ == "__main__":
    unittest.main()
