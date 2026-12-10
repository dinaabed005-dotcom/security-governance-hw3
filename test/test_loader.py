import json
from pathlib import Path
import tempfile
import unittest

from script.LOADER import flow_rows, reachability, read_model

ROOT = Path(__file__).resolve().parents[1]


class SystemModelTests(unittest.TestCase):
    def setUp(self):
        _, self.hosts, self.rules, _, self.flows, _ = read_model(ROOT / "network.json")

    def test_allowed_service_is_directional(self):
        _, policy, effective = reachability(self.hosts, self.rules)
        self.assertEqual(effective["internet", "H01"], {80, 443})
        self.assertEqual(effective["H01", "H17"], {8080})
        self.assertEqual(effective["H17", "H01"], set())
        self.assertEqual(policy["H07", "internet"], {80, 443})

    def test_backup_inventory_gap(self):
        _, policy, effective = reachability(self.hosts, self.rules)
        rows = list(flow_rows(self.flows, self.hosts, policy, effective))
        self.assertEqual({row["id"] for row in rows if not row["effective_ports"]},
                         {"F5", "F6", "F7"})
        self.assertEqual(policy["H18", "H20"], {22})
        self.assertEqual(effective["H18", "H20"], set())

    def test_invalid_firewall_host_reference(self):
        data = json.loads((ROOT / "network.json").read_text())
        data["network"]["firewall_rules"][0]["dst_host"] = "H99"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "network.json"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, r"firewall_rules\[0\].*H99"):
                read_model(path)

    def test_invalid_json_syntax(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "network.json"
            path.write_text('{"network": }')
            with self.assertRaises(json.JSONDecodeError):
                read_model(path)
