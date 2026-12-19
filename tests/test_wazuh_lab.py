from pathlib import Path
import importlib.util
import json
import tempfile
import unittest
from unittest.mock import patch

p = Path(__file__).resolve().parents[1] / "scripts/wazuh_lab.py"
spec = importlib.util.spec_from_file_location("wazuh_lab", p)
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)


class LabTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.lab = w.Lab(Path(self.tmp.name))
        self.cfg = {"services":{name:{"image":f"wazuh/{name.replace('.', '-')}:5.0.0"}
                    for name in (*w.SERVICES, "wazuh.agent")}}
        self.cfg["services"]["wazuh.dashboard"]["ports"] = [
            {"host_ip":"127.0.0.1", "published":"8443", "target":443}]

    def test_expected_ports(self):
        with patch.object(self.lab, "compose", return_value=json.dumps(self.cfg)):
            self.lab.validate_ports()

    def test_reject_public_dashboard(self):
        self.cfg["services"]["wazuh.dashboard"]["ports"][0]["host_ip"] = "0.0.0.0"
        with patch.object(self.lab, "compose", return_value=json.dumps(self.cfg)), self.assertRaises(w.LabError):
            self.lab.validate_ports()

    def test_reject_manager_port(self):
        self.cfg["services"]["wazuh.manager"]["ports"] = [{"published":"55000"}]
        with patch.object(self.lab, "compose", return_value=json.dumps(self.cfg)), self.assertRaises(w.LabError):
            self.lab.validate_ports()

    def test_reject_wrong_image(self):
        self.cfg["services"]["wazuh.agent"]["image"] = "evil/test:latest"
        with patch.object(self.lab, "compose", return_value=json.dumps(self.cfg)), self.assertRaises(w.LabError):
            self.lab.validate_ports()

    def test_reject_host_network(self):
        self.cfg["services"]["wazuh.agent"]["network_mode"] = "host"
        with patch.object(self.lab, "compose", return_value=json.dumps(self.cfg)), self.assertRaises(w.LabError):
            self.lab.validate_ports()

    def test_find_marker_not_any_event(self):
        hits = [{"_source":{"user":{"name":"someone"}}}, {"_source":{"user":{"name":"sgtest"},"source":{"ip":"192.0.2.37"}}}]
        self.assertIs(w.find_marker(hits, "sgtest", "192.0.2.37"), hits[1])
        self.assertIsNone(w.find_marker(hits, "sgtest", "192.0.2.99"))
        self.assertIsNone(w.find_marker(hits, "never-found"))

    def test_classified_event_and_exact_finding_correlation(self):
        marker = "sgcyberlab123"
        hit = {"_index": ".ds-wazuh-events-v5-system-activity-000001", "_id": "event1",
               "_source": {"event": {"dataset": "system-auth", "outcome": "failure"},
                           "user": {"name": marker}, "source": {"ip": w.IP}}}
        self.assertTrue(w.is_auth_event(hit, marker))
        raw = {"_source": {"event": {"original": marker + " " + w.IP}}}
        self.assertIsNotNone(w.find_marker([raw], marker, w.IP))
        self.assertFalse(w.is_auth_event(raw, marker))
        finding = json.loads(json.dumps(hit))
        finding["_index"] = ".ds-wazuh-findings-v5-system-activity-000001"
        finding["_id"] = "finding1"
        finding["_source"]["event"].update({"doc_id": "event1", "index": hit["_index"]})
        finding["_source"]["wazuh"] = {"rule": {"id": "rule1"}}
        seen = {(hit["_index"], hit["_id"]): hit}
        self.assertIs(w.correlated_finding([finding], seen, marker), finding)
        finding["_source"]["event"]["doc_id"] = "unrelated"
        self.assertIsNone(w.correlated_finding([finding], seen, marker))
        finding["_source"]["event"]["doc_id"] = "event1"
        finding["_source"]["event"]["index"] = "wrong-index"
        self.assertIsNone(w.correlated_finding([finding], seen, marker))
        finding["_source"]["event"]["index"] = hit["_index"]
        del finding["_source"]["wazuh"]["rule"]["id"]
        self.assertIsNone(w.correlated_finding([finding], seen, marker))

    def test_enabled_detectors_only(self):
        hits = [{"_source": {"name": "normalized-authentication", "enabled": True}},
                {"_source": {"name": "system-auth", "enabled": False}},
                {"_source": {"detector": {"name": "other", "enabled": True}}}]
        result = w.detector_summary(hits)
        self.assertEqual(result["authentication_enabled"], ["normalized-authentication"])
        self.assertEqual(result["enabled_count"], 2)

    def test_unique_project(self):
        self.assertNotEqual(self.lab.project, w.Lab(Path(self.tmp.name)/"other").project)

    def test_curl_config(self):
        result = w.Lab.curl_config(user="admin:example", data={"user.name":"synthetic"}, method="POST")
        self.assertIn('user = "admin:example"', result)
        self.assertIn('request = "POST"', result)

    def test_fail_timeout(self):
        with self.assertRaises(w.LabError):
            w.wait_for(lambda: False, 0, "absent")


if __name__ == "__main__":
    unittest.main()
