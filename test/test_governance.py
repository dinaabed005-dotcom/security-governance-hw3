import json
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"script"))
from MITIGATE import build, evaluate, optimize
from MAPPER import crosswalk


class GovernanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.net = json.loads((ROOT/"network.json").read_text())
        model = json.loads((ROOT/"output/system_model.json").read_text())
        cls.goals, cls.controls = build(cls.net, model)

    def test_inventory_and_no_silent_drops(self):
        index = json.loads((ROOT/"data/catalogues.json").read_text())
        rows = list(crosswalk(self.net, index))
        cves = {v["cve"] for h in self.net["network"]["hosts"] for v in h["vulnerabilities"]}
        self.assertEqual({r[0] for r in rows}, cves | {"MC1","MC2"})
        self.assertTrue(all(r[-1] != "mapped" or all(r[3:8]) for r in rows))

    def test_resource_constraints_and_order(self):
        for budget in (74010,148020):
            methods = optimize(self.goals,self.controls,budget)
            values = {}
            for method, ids in methods.items():
                spend, rem, _ = evaluate(self.goals,self.controls,ids)
                self.assertLessEqual(spend,budget)
                values[method] = sum(rem.values())
            self.assertLessEqual(values["exact"],values["greedy"])

    def test_control_semantics(self):
        base = evaluate(self.goals,self.controls,[])[1]
        for ids, factor in [(["M18"],1),(["M14"],2)]:
            _, rem, observed = evaluate(self.goals,self.controls,ids)
            self.assertEqual((rem,observed),(base,factor))
        self.assertEqual(evaluate(self.goals,self.controls,["M08","M08"]),
                         evaluate(self.goals,self.controls,["M08"]))
        self.assertGreater(self.controls["M11"][1].bit_count(),1)

    def test_exact_can_reject_best_ratio(self):
        goals = {"G": (1 << 10)-1}
        controls = {"A": ({"cost":3}, 15), "B": ({"cost":5}, 31),
                    "C": ({"cost":5}, 992)}
        plans = optimize(goals,controls,10)
        self.assertEqual(set(plans["exact"]), {"B","C"})
        self.assertIn("A",plans["greedy"])
