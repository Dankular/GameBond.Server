import json, os, pathlib, tempfile, time, unittest
import watchdog as w

class Decide(unittest.TestCase):
    def test_wait_until_enough_failures(self):
        self.assertEqual(w.decide(3, False, [], 100, 6, 3, 600), "wait")
        self.assertEqual(w.decide(6, False, [], 100, 6, 3, 600), "recover")
    def test_lock_blocks_recovery(self):
        self.assertEqual(w.decide(99, True, [], 100, 6, 3, 600), "locked")
    def test_rate_limit(self):
        self.assertEqual(w.decide(9, False, [10, 20, 30], 100, 6, 3, 600), "limited")
        self.assertEqual(w.decide(9, False, [10, 20, 30], 1000, 6, 3, 600), "recover")

class ConfigOk(unittest.TestCase):
    def test_guard(self):
        good = json.dumps({"l2": {"bridge": {"address": "10.78.0.1/24"}}})
        bad = json.dumps({"l2": {"enabled": True, "segment_token_file": "/x"}})
        self.assertTrue(w.config_ok(good, "l2.bridge"))
        self.assertFalse(w.config_ok(bad, "l2.bridge"))
        self.assertFalse(w.config_ok("not json", "l2.bridge"))
        self.assertTrue(w.config_ok(bad, ""))

    def test_default_mode(self):
        primary = json.dumps({"provisioning": {"mode": "primary"}, "l2": {"bridge": {"a": 1}}})
        standby = json.dumps({"provisioning": {"mode": "passthrough"}, "l2": {"segment_remote_address": "10.79.0.1:1"}})
        self.assertTrue(w.config_ok(primary, "l2.bridge", "primary"))
        self.assertFalse(w.config_ok(standby, "l2.bridge", "primary"))
        self.assertTrue(w.config_ok(standby, "l2.segment_remote_address", "passthrough"))
        self.assertFalse(w.config_ok(primary, "l2.segment_remote_address", "passthrough"))

class Lock(unittest.TestCase):
    def test_ttl_and_all(self):
        with tempfile.TemporaryDirectory() as d:
            now = time.time()
            self.assertFalse(w.lock_active(d, "ionos", now, 900))
            pathlib.Path(d, "lock-all").write_text(str(now - 100))
            self.assertTrue(w.lock_active(d, "ionos", now, 900))
            self.assertFalse(w.lock_active(d, "ionos", now + 1000, 900))
            pathlib.Path(d, "lock-ionos").write_text("garbage")
            self.assertFalse(w.lock_active(d, "apps", now + 1000, 900))

if __name__ == "__main__":
    unittest.main()
