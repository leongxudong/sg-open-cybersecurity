import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import greenbone_lab as g


class GreenboneTests(unittest.TestCase):
    def report(self):
        return ET.fromstring(
            '<get_reports_response><report id="report1"><report>'
            '<scan_start>2026-12-20</scan_start><scan_end>2026-12-20</scan_end>'
            '<results><result><host>172.20.0.2</host><port>2121/tcp</port></result>'
            '</results></report></report></get_reports_response>')

    def test_accept_comparable_report(self):
        self.assertIn(b'<results>', g.report_payload(self.report(), "report1", "172.20.0.2"))

    def test_wrong_report_rejected(self):
        with self.assertRaises(g.LabError):
            g.report_payload(self.report(), "report2", "172.20.0.2")

    def test_unrelated_target_rejected(self):
        with self.assertRaises(g.LabError):
            g.report_payload(self.report(), "report1", "172.20.0.3")

    def test_partial_scan_not_valid_for_closure(self):
        report = self.report()
        report.find("report/report/scan_end").text = ""
        with self.assertRaises(g.LabError):
            g.report_payload(report, "report1", "172.20.0.2")

    def test_no_port_coverage_no_closure(self):
        report = self.report()
        report.find("report/report/results/result/port").text = "22/tcp"
        with self.assertRaises(g.LabError):
            g.report_payload(report, "report1", "172.20.0.2")


if __name__ == "__main__":
    unittest.main()
