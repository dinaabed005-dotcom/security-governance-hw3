import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "script"))
from STRIDE import PROPERTIES, threats


class ThreatRegisterTests(unittest.TestCase):
    def setUp(self):
        self.model = json.loads((ROOT / "output/system_model.json").read_text())
        self.rows = list(threats(self.model))

    def test_complete_rows_and_stable_unique_ids(self):
        ids = [row["id"] for row in self.rows]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(all(row.values()) for row in self.rows))
        self.assertEqual({row["stride_category"] for row in self.rows}, set(PROPERTIES))

    def test_inactive_flows_and_https(self):
        ids = {row["id"] for row in self.rows}
        self.assertFalse(any(row["element"] in {"F5", "F6", "F7"} for row in self.rows))
        self.assertIn("F8-I", ids)
        self.assertNotIn("F1-I", ids)
        self.assertIn("F1-D", ids)

    def test_loss_of_supported_flow(self):
        for flow in self.model["data_flows"]:
            if flow["id"] == "F8":
                flow["effective_ports"] = []
        elements = {row["element"] for row in threats(self.model)}
        self.assertTrue({"F8", "ext-partner"}.isdisjoint(elements))

    def test_report_priorities_exist(self):
        ids = {row["id"] for row in self.rows}
        self.assertTrue({"H13-E", "store-H20-I", "store-H21-I", "store-H18-T", "store-H19-R"} <= ids)
