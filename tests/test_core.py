"""End-to-end tests of the core logic in demo mode, on a throwaway database."""
import shutil
import tempfile
import unittest
from pathlib import Path

from app import core, db, demo, security, settings, snmp


class CoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="netsentinel-test-"))
        cls.saved = (settings.DATA_DIR, settings.DB_PATH, settings.KEY_PATH, settings.DEMO)
        settings.DATA_DIR, settings.DB_PATH = cls.tmp, cls.tmp / "test.db"
        settings.KEY_PATH, settings.DEMO = cls.tmp / "secret.key", True
        security._fernet = None
        demo.seed()

    @classmethod
    def tearDownClass(cls):
        settings.DATA_DIR, settings.DB_PATH, settings.KEY_PATH, settings.DEMO = cls.saved
        security._fernet = None
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_seeded_inventory(self):
        s = core.summary()
        self.assertGreaterEqual(s["devices"], len(demo.SEED_DEVICES))  # other tests may add one
        self.assertEqual(s["firewall"]["count"], 4)
        self.assertEqual(s["unreachable"], 1)

    def test_firewall_audit_has_each_vendor(self):
        fw = core.firewall_overview()
        self.assertEqual(sorted(f["platform"] for f in fw["firewalls"]), ["asa", "fortios", "junos", "panos"])
        found = {c["id"] for c in fw["checks"] if c["count"]}
        for check in ("FW-001", "FW-002", "FW-004", "FW-005", "FW-008", "FW-009", "FW-010", "FW-011"):
            self.assertIn(check, found)

    def test_backup_and_diff(self):
        before = len(core.versions("nyc-acc-sw01"))
        changed = False
        for _ in range(12):  # demo devices change ~55% of the time
            r = core.backup_device("nyc-acc-sw01", "tester")
            self.assertTrue(r["ok"])
            changed = changed or r["changed"]
        self.assertTrue(changed)
        vs = core.versions("nyc-acc-sw01")
        self.assertGreater(len(vs), before)
        self.assertTrue(any(l["type"] == "add" for l in core.diff("nyc-acc-sw01", 1, vs[-1]["version"])))

    def test_unreachable(self):
        r = core.backup_device("chi-acc-sw02")
        self.assertFalse(r["ok"])
        self.assertEqual(core.device_row("chi-acc-sw02")["status"], "unreachable")

    def test_unchanged_config_not_stored_twice(self):
        text = core.version_text("nyc-core-rtr01", core.versions("nyc-core-rtr01")[-1]["version"])
        self.assertIsNone(core.store_version("nyc-core-rtr01", text, core.now_iso()))

    def test_credentials_encrypted(self):
        cid = core.save_credential({"name": "t1", "username": "u", "password": "hunter2-secret"})
        raw = db.one("SELECT password_enc FROM credentials WHERE id = ?", (cid,))["password_enc"]
        self.assertNotIn("hunter2", raw)
        self.assertEqual(core.credential_secret(cid)["password"], "hunter2-secret")
        core.save_credential({"name": "t1", "username": "u2"}, cid)  # blank password keeps the old one
        self.assertEqual(core.credential_secret(cid)["password"], "hunter2-secret")

    def test_passwords(self):
        h = security.hash_password("correct horse")
        self.assertTrue(security.verify_password("correct horse", h))
        self.assertFalse(security.verify_password("wrong", h))

    def test_discovery_add(self):
        res = core.scan("10.30.0.0/24")
        new = [r for r in res["results"] if r["state"] == "new"]
        self.assertTrue(new)
        out = core.add_discovered({"ip": new[0]["ip"]})
        self.assertTrue(out["backup"]["ok"])
        self.assertEqual(out["device"]["config_versions"], 1)

    def test_validation(self):
        with self.assertRaises(core.Invalid):
            core.create_device({"hostname": "x", "ip": "10.10.0.1", "platform": "ios"})  # duplicate IP
        with self.assertRaises(core.Invalid):
            core.update_settings({"backup_time": "7pm"})


class SnmpCodecTest(unittest.TestCase):
    def test_roundtrip(self):
        vb = lambda oid, tag, val: snmp._tlv(0x30, snmp._oid(oid) + snmp._tlv(tag, val))
        body = vb(snmp.SYS_NAME, 0x04, b"core1") + vb(snmp.SYS_UPTIME, 0x43, (90000).to_bytes(3, "big"))
        resp = snmp._tlv(0x30, snmp._int(1) + snmp._tlv(0x04, b"c") +
                         snmp._tlv(0xA2, snmp._int(77) + snmp._int(0) + snmp._int(0) + snmp._tlv(0x30, body)))
        self.assertEqual(snmp.decode_response(resp, 77), {snmp.SYS_NAME: "core1", snmp.SYS_UPTIME: 90000})
        req = snmp.encode_get("public", [snmp.SYS_DESCR], 1)
        self.assertEqual(req[:2], b"\x30\x26")


if __name__ == "__main__":
    unittest.main()
