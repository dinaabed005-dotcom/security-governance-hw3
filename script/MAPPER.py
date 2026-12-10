"""Cross-reference a vulnerability inventory with pinned catalogue indexes."""
import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path
import xml.etree.ElementTree as ET

# Primary STRIDE lens by tactical purpose. This is an analytical convention.
LENS = {
    "reconnaissance": "Information disclosure", "resource-development": "Spoofing",
    "initial-access": "Elevation of privilege", "execution": "Tampering",
    "persistence": "Tampering", "privilege-escalation": "Elevation of privilege",
    "stealth": "Repudiation", "defense-evasion": "Repudiation",
    "defense-impairment": "Tampering", "credential-access": "Information disclosure",
    "discovery": "Information disclosure", "lateral-movement": "Elevation of privilege",
    "collection": "Information disclosure", "command-and-control": "Tampering",
    "exfiltration": "Information disclosure", "impact": "Denial of service",
}
FIELDS = "finding hosts cwe capec technique technique_name tactic stride status".split()


def catalogues(capec_path, enterprise_path):
    root = ET.parse(capec_path).getroot()
    patterns = {}
    for p in root.findall("./{*}Attack_Patterns/{*}Attack_Pattern"):
        if p.get("Status") == "Deprecated":
            continue
        patterns[p.get("ID")] = {
            "name": p.get("Name"),
            "cwe": sorted({w.get("CWE_ID") for w in p.findall("./{*}Related_Weaknesses/{*}Related_Weakness")}),
            "techniques": sorted({"T" + m.findtext("{*}Entry_ID").removeprefix("T")
                                  for m in p.findall('./{*}Taxonomy_Mappings/{*}Taxonomy_Mapping[@Taxonomy_Name="ATTACK"]')
                                  if m.findtext("{*}Entry_ID")}),
        }
    objects = json.loads(enterprise_path.read_text())["objects"]
    techniques = {}
    active = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    for obj in active:
        if obj["type"] == "attack-pattern":
            key = next(x["external_id"] for x in obj["external_references"] if x["source_name"] == "mitre-attack")
            techniques[key] = {"name": obj["name"], "tactics": sorted(
                k["phase_name"] for k in obj["kill_chain_phases"] if k["kill_chain_name"] == "mitre-attack")}
    matrix = next(o for o in active if o["type"] == "x-mitre-matrix" and o["name"] == "Enterprise ATT&CK")
    tactics = {o["id"]: o["x_mitre_shortname"] for o in active if o["type"] == "x-mitre-tactic"}
    return {"patterns": patterns, "techniques": techniques, "tactics": [tactics[t] for t in matrix["tactic_refs"]]}


def crosswalk(network, index):
    locations = defaultdict(list)
    for host in network["network"]["hosts"]:
        for v in host["vulnerabilities"]:
            locations[v["cve"]].append(host["id"])
        for m in host.get("misconfigurations", []):
            locations[m["id"]].append(host["id"])
    by_cwe = defaultdict(list)
    for pid, p in index["patterns"].items():
        for number in p["cwe"]:
            by_cwe["CWE-" + number].append(pid)
    for finding, hosts in sorted(locations.items()):
        prefix = (finding, ",".join(hosts))
        if finding in ("MC1", "MC2"):
            branches = [("", ["70" if finding == "MC1" else "49"])]
        else:
            cwes = index["nvd"][finding]["cwes"]
            branches = [(c, by_cwe[c]) for c in cwes] or [("", [])]
        for cwe, patterns in branches:
            for pid in patterns or [""]:
                links = index["patterns"].get(pid, {}).get("techniques", [])
                for tid in links or [""]:
                    tech = index["techniques"].get(tid, {})
                    for tactic in tech.get("tactics") or [""]:
                        status = ("mapped" if tactic else "no concrete NVD CWE" if not pid and not cwe
                                  else "no CAPEC weakness reference" if not pid else
                                  "no CAPEC ATT&CK reference" if not tid else "no active Enterprise tactic")
                        yield (*prefix, cwe, "CAPEC-" + pid if pid else "", tid, tech.get("name", ""),
                               tactic, LENS[tactic] if tactic else "", status)


def generate(network, index, out):
    out.mkdir(exist_ok=True, parents=True)
    rows = list(crosswalk(network, index))
    with (out / "mapping_table.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(FIELDS)
        writer.writerows(rows)
    counts = {t: len({r[4] for r in rows if r[6] == t}) for t in index["tactics"]}
    with (out / "tactic_heatmap.csv").open("w", newline="") as f:
        csv.writer(f).writerows([("tactic", "distinct_techniques"), *counts.items()])
    from html import escape
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="510" height="%d">' % (65+28*len(counts)),
             '<rect width="100%" height="100%" fill="white"/>',
             '<g font-family="sans-serif"><text x="12" y="24" font-size="17">Distinct mapped techniques per Enterprise tactic</text>']
    for i, (tactic, count) in enumerate(counts.items()):
        y = 40+28*i
        shade = 247-round(140*count/max(1,*counts.values()))
        parts.append(f'<rect x="200" y="{y}" width="280" height="25" fill="rgb({shade},{shade+6},255)"/>'
                     f'<text x="12" y="{y+18}">{escape(tactic)}</text><text x="332" y="{y+18}">{count}</text>')
    (out / "tactic_heatmap.svg").write_text("".join(parts)+"</g></svg>")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--network", type=Path, default=Path("network.json"))
    parser.add_argument("--index", type=Path, default=Path("data/catalogues.json"))
    parser.add_argument("--output", type=Path, default=Path("output"))
    a = parser.parse_args()
    generate(json.loads(a.network.read_text()), json.loads(a.index.read_text()), a.output)
