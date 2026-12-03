import contextlib
import importlib.util
import io
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("cf", pathlib.Path(__file__).with_name("compare-fastvue.py"))
cf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf)

KIRA = "﻿Executive Summary\nx to y\n\nSummary\nTotal events,5\n\nTop sites\nSite,Requests,Traffic\nexample.com,3,1048576\nother.test,2,500\n\nTop categories\nCategory,Requests\nNews,5\n"


class CompareTest(unittest.TestCase):
    def run_main(self, fastvue):
        with tempfile.TemporaryDirectory() as d:
            kira, fv = pathlib.Path(d, "k.csv"), pathlib.Path(d, "f.csv")
            kira.write_text(KIRA, encoding="utf-8")
            fv.write_text(fastvue, encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = cf.main(["--compare", "sites", f"{kira}#Top sites", str(fv)])
            return code, out.getvalue()

    def test_matching_exports_pass(self):
        code, _ = self.run_main('Website,Size\nwww.example.com,1 MB\nother.test,"500"\n')
        self.assertEqual(code, 0)

    def test_difference_and_missing_row_fail(self):
        code, out = self.run_main("Website,Size\nexample.com,2 MB\n")
        self.assertEqual(code, 1)
        self.assertIn("example.com", out)
        self.assertIn("other.test: Kira 500 | Fastvue missing", out)

    def test_unknown_columns_are_an_error(self):
        self.assertEqual(self.run_main("a,b\n1,2\n")[0], 2)

    def test_values_and_users(self):
        self.assertEqual(cf.number("1,234", "requests"), 1234)
        self.assertEqual(cf.number("01:30:00", "time"), 90)
        self.assertEqual(cf.normalise("CORP\\Ali", "users"), "ali")
        self.assertEqual(cf.normalise("ali@corp.test", "users"), "ali")


if __name__ == "__main__":
    unittest.main()
