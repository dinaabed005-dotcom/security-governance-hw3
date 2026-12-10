"""Render business objectives, their assets, and the required assurance evidence."""
import json
from pathlib import Path
import subprocess

CHECKS = {
    "confidentiality": ["Data access review", "Sensitive read audit"],
    "integrity": ["Privileged change review", "Independent audit trail"],
}


def render(network, out):
    hosts = {h["id"]: h for h in network["network"]["hosts"]}
    lines = ['digraph assurance {', 'rankdir=LR;', 'bgcolor="white";',
             'node [fontname="DejaVu Sans",shape=box,style="rounded,filled",fillcolor="#edf5fb"];',
             'edge [color="#728798"];']
    q = json.dumps
    for goal in network["goals"]:
        host = hosts[goal["host"]]
        label = goal["id"] + " • " + goal["property"]
        assets = host["name"] + "\n" + ", ".join(host["data_assets"])
        lines += [f'{q(goal["id"])} [label={q(label)}];',
                  f'{q(host["id"])} [label={q(assets)},fillcolor="#f4efe5"];',
                  f'{q(goal["id"])} -> {q(host["id"])};']
        for check in CHECKS[goal["property"]]:
            lines.append(f'{q(host["id"])} -> {q(check)};')
    path = out / "goal_assurance.dot"
    path.write_text("\n".join(lines + ["}"]))
    subprocess.run(["dot", "-Tpng", str(path), "-o", str(out/"goal_assurance.png")], check=True)


if __name__ == "__main__":
    render(json.loads(Path("network.json").read_text()), Path("output"))
