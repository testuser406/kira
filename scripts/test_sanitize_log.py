import argparse, unittest, importlib.util, pathlib

spec = importlib.util.spec_from_file_location("sanitize", pathlib.Path(__file__).with_name("sanitize-log.py"))
san = importlib.util.module_from_spec(spec); spec.loader.exec_module(san)

LINE = 'device_name="FW-HQ" user_name="alice" src_ip=192.168.1.5 dst_ip=93.184.216.34 src_mac="aa:bb:cc:dd:ee:ff" url="http://example.com/a?token=SECRET" message="alice logged in" severity="Information" bytes=10'


class Sanitize(unittest.TestCase):
    def run_line(self, **kw):
        a = argparse.Namespace(hash_public=False, hash_domains=False, **kw)
        m = san.Mapper("s")
        return san.sanitize_line(LINE, m, a), san.sanitize_line(LINE, m, a)

    def test_removes_personal_values_and_keeps_the_rest(self):
        out, again = self.run_line()
        for secret in ("alice", "192.168.1.5", "aa:bb:cc:dd:ee:ff", "SECRET", "FW-HQ"):
            self.assertNotIn(secret, out)
        self.assertIn("93.184.216.34", out)
        self.assertIn('severity="Information"', out)
        self.assertIn("bytes=10", out)
        self.assertEqual(out, again, "same input must map to the same output")

    def test_public_and_domains_are_optional(self):
        a = argparse.Namespace(hash_public=True, hash_domains=True)
        out = san.sanitize_line(LINE, san.Mapper("s"), a)
        self.assertNotIn("93.184.216.34", out)
        self.assertNotIn("example.com", out)


if __name__ == "__main__":
    unittest.main()
