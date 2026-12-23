"""Tests against a running Ekant server. Set EKANT_URL and EKANT_API_KEY;
skipped otherwise.

    python3 -m unittest discover -s sdk/python/tests
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ekant import Ekant, EkantError  # noqa: E402

LIVE = bool(os.environ.get("EKANT_URL") and os.environ.get("EKANT_API_KEY"))


@unittest.skipUnless(LIVE, "set EKANT_URL and EKANT_API_KEY")
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ek = Ekant()

    def test_health(self):
        self.assertEqual(self.ek.health()["status"], "ok")

    def test_run_and_files(self):
        with self.ek.create(ttl_secs=120) as sb:
            r = sb.run("echo hi; echo err >&2; exit 3")
            self.assertEqual((r.exit_code, r.stdout, r.stderr), (3, "hi\n", "err\n"))
            self.assertFalse(r.ok)
            r = sb.run(["sh", "-c", "echo $A"], env={"A": "1"})
            self.assertEqual(r.stdout, "1\n")
            sb.write("/tmp/x.sh", "echo from-file\n", mode=0o755)
            self.assertEqual(sb.read_text("/tmp/x.sh"), "echo from-file\n")
            self.assertEqual(sb.run("sh /tmp/x.sh").stdout, "from-file\n")
            r = sb.run("sleep 5", timeout_secs=1)
            self.assertTrue(r.timed_out)
            self.assertIn(sb.id, [s.id for s in self.ek.list()])
        with self.assertRaises(EkantError) as e:
            self.ek.get(sb.id)
        self.assertEqual(e.exception.status, 404)

    def test_errors(self):
        with self.assertRaises(EkantError) as e:
            self.ek.create(cpus=999)
        self.assertEqual(e.exception.status, 400)
        bad = Ekant(api_key="wrong-key-0123456789")
        with self.assertRaises(EkantError) as e:
            bad.list()
        self.assertEqual(e.exception.status, 401)

    def test_fork_and_network(self):
        with self.ek.create(ttl_secs=120) as sb:
            sb.write("/tmp/state", "one")
            forks = sb.fork(count=2)
            try:
                self.assertEqual(len(forks), 2)
                for f in forks:
                    self.assertEqual(f.read_text("/tmp/state"), "one")
                    self.assertEqual(f.info["forked_from"], sb.id)
            finally:
                for f in forks:
                    f.delete()
            rules = sb.set_network(
                allow=[{"host": "example.com", "methods": ["GET"]}],
                secrets=[{"host": "example.com", "header": "Authorization", "value": "Bearer secret-123"}],
            )
            self.assertEqual(rules["secrets"], [{"host": "example.com", "header": "Authorization"}])
            self.assertEqual(sb.network_log(), [])


if __name__ == "__main__":
    unittest.main()
