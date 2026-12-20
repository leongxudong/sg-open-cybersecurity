import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("vm_lab", Path(__file__).resolve().parents[1] / "scripts/vm_lab.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class VMTests(unittest.TestCase):
    def test_fixture_has_stable_oid_and_clean_retest(self):
        before = v.fixture_xml(True)
        after = v.fixture_xml(False)
        self.assertEqual(len(v.matching_results(before)), 1)
        self.assertEqual(len(v.matching_results(after)), 0)
        self.assertEqual(len(v.xml_results(after)[1]), 1)

    def test_missing_results_refused(self):
        with self.assertRaises(v.LabError):
            v.xml_results(b"<report><report/></report>")

    def test_dtd_refused(self):
        with self.assertRaises(v.LabError):
            v.xml_results(b"<!DOCTYPE report><report><report><results/></report></report>")

    def test_multipart_uses_xml_filename(self):
        payload, content_type = v.multipart({"scan_type": v.PARSER}, v.fixture_xml(True))
        self.assertIn(b'filename="report.xml"', payload)
        self.assertIn(v.OID.encode(), payload)
        self.assertIn("boundary=", content_type)


if __name__ == "__main__":
    unittest.main()
