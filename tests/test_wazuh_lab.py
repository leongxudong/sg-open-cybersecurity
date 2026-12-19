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
