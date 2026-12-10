"""Rebuild the offline crosswalk index from locally downloaded MITRE and NVD data."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from MAPPER import catalogues


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(source, network):
    capec = source/"capec.xml"
    enterprise = source/"enterprise.json"
    index = catalogues(capec, enterprise)
    index["nvd"] = {}
    manifest = {"capec_sha256": digest(capec), "enterprise_sha256": digest(enterprise), "nvd": {}}
    ids = {v["cve"] for h in network["network"]["hosts"] for v in h["vulnerabilities"]}
    for cid in sorted(ids):
        path = source/"nvd"/(cid+".json")
        response = json.loads(path.read_text())
        record, = response["vulnerabilities"]
        cve = record["cve"]
        if cve["id"] != cid:
            raise ValueError(f"NVD response does not match {cid}")
        weaknesses = cve.get("weaknesses", [])
        cwes = sorted({d["value"] for w in weaknesses for d in w["description"]
                       if re.fullmatch(r"CWE-\d+", d["value"])})
        index["nvd"][cid] = {"cwes": cwes, "lastModified": cve["lastModified"]}
        manifest["nvd"][cid] = {"sha256": digest(path), "timestamp": response["timestamp"],
                                "lastModified": cve["lastModified"],
                                "weaknesses": weaknesses}
    return index, manifest


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    args = p.parse_args()
    idx, manifest = build(args.source, json.loads(Path("network.json").read_text()))
    for name, value in [("catalogues", idx), ("source_manifest", manifest)]:
        Path("data", name+".json").write_text(json.dumps(value, indent=2, sort_keys=True)+"\n")
