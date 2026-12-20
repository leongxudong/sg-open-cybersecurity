import importlib.util
from pathlib import Path
import unittest
import tempfile
import json
from unittest.mock import patch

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

    def test_backend_network_and_loopback_port_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            dojo = v.Dojo(Path(tmp))
            cfg = {"networks": {"default": {"internal": True}, "edge": {"driver": "bridge"}},
                   "services": {"nginx": {"networks": {"default": None, "edge": None},
                                  "ports": [{"host_ip": "127.0.0.1", "published": "18080", "target": 8080}]},
                                "postgres": {"networks": {"default": None}}}}
            with patch.object(dojo, "check_source"), patch.object(dojo, "compose", return_value=json.dumps(cfg)):
                dojo.check_ports()
            cfg["services"]["postgres"]["networks"]["edge"] = None
            with patch.object(dojo, "check_source"), patch.object(dojo, "compose", return_value=json.dumps(cfg)):
                with self.assertRaises(v.LabError):
                    dojo.check_ports()

    def test_multipart_uses_xml_filename(self):
        payload, content_type = v.multipart({"scan_type": v.PARSER}, v.fixture_xml(True))
        self.assertIn(b'filename="report.xml"', payload)
        self.assertIn(v.OID.encode(), payload)
        self.assertIn("boundary=", content_type)


if __name__ == "__main__":
    unittest.main()
