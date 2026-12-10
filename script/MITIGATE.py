"""Budgeted reduction of inventory exposure indicators. No path inference."""
import argparse
import csv
import json
from pathlib import Path
from LOADER import reachability


def build(network, model):
    net = network["network"]
    hosts = {h["id"]: h for h in net["hosts"]}
    _, _, effective = reachability(hosts, net["firewall_rules"])
    entries = {}
    for h, host in hosts.items():
        for v in host["vulnerabilities"]:
            entries[("patch", h, v["cve"])] = h
        for m in host.get("misconfigurations", []):
            entries[("fix_misconfig", m["id"])] = h
    for t in net["trust_relations"]:
        entries[("remove_trust", t["id"])] = t["to_host"]
    # Count distinct configured, effective inbound permissions once per port.
    for (src, dst), ports in effective.items():
        for port in sorted(ports):
            entries[("block_flow", src, dst, port)] = dst
    items = list(entries)
    goals = {}
    for g in network["goals"]:
        target = g["host"]
        scope = {target}
        scope.update(f["source"] for f in model["data_flows"] if f["destination"] == target
                     and f["effective_ports"] and f["source"] in hosts)
        scope.update(t["from_host"] for t in net["trust_relations"] if t["to_host"] == target)
        goals[g["id"]] = sum(1 << i for i, key in enumerate(items) if entries[key] in scope)
    controls = {}
    for m in network["mitigations"]:
        mask = 0
        for i, key in enumerate(items):
            kind, *args = key
            if kind != m["type"]:
                continue
            if kind == "block_flow":
                src, dst, port = args
                hit = any(s in (src, hosts.get(src, {}).get("zone")) and d in (dst, hosts[dst]["zone"]) and p == port
                          for s, d, p in m["flows"])
            elif kind == "patch":
                hit = args in m["targets"]
            elif kind == "remove_trust":
                hit = args[0] in m["trusts"]
            else:
                hit = args[0] in m["targets"]
            if hit:
                mask |= 1 << i
        controls[m["id"]] = (m, mask)
    return goals, controls


def evaluate(goals, controls, chosen):
    removed = 0
    factor = 1.0
    cost = 0
    for key in sorted(set(chosen)):
        m, mask = controls[key]
        cost += m["cost"]
        removed |= mask
        if m["type"] == "scale_time":
            factor *= m["factor"]
    remaining = {g: (mask & ~removed).bit_count() for g, mask in goals.items()}
    # Record a timing modifier separately from structural coverage.
    return cost, remaining, factor


def optimize(goals, controls, budget):
    # Optimize structural coverage; timing and monitoring have no structural benefit.
    relevant = {k: v for k, v in controls.items() if any(v[1] & g for g in goals.values())}
    def score(mask):
        return sum((mask & g).bit_count() for g in goals.values())
    chosen = []
    cost = covered = 0
    while True:
        candidates = [(score(m & ~covered) / c["cost"], -c["cost"], k)
                      for k, (c, m) in relevant.items() if k not in chosen and cost+c["cost"] <= budget]
        if not candidates or max(candidates)[0] <= 0:
            break
        k = max(candidates)[2]
        chosen.append(k)
        c, m = relevant[k]
        cost += c["cost"]
        covered |= m
    best = (0, 0, ())
    options = list(relevant.items())
    def search(i, mask, spent, ids):
        nonlocal best
        if i == len(options):
            best = max(best, (score(mask), -spent, ids))
            return
        search(i+1, mask, spent, ids)
        k, (c, m) = options[i]
        if spent+c["cost"] <= budget:
            search(i+1, mask | m, spent+c["cost"], ids+(k,))
    search(0, 0, 0, ())
    return {"greedy": chosen, "exact": list(best[2])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--select", nargs="*", help="evaluate an arbitrary subset of control IDs")
    a = parser.parse_args()
    network = json.loads(Path("network.json").read_text())
    model = json.loads(Path("output/system_model.json").read_text())
    goals, controls = build(network, model)
    if a.select is not None:
        if set(a.select) - controls.keys():
            parser.error("unknown mitigation ID")
        print(evaluate(goals, controls, a.select))
        return
    total = sum(m["cost"] for m, _ in controls.values())
    assert total == network["total_mitigation_cost"]
    rows = []
    for fraction in (0,30,60):
        budget = total*fraction//100
        portfolios = optimize(goals, controls, budget) if fraction else {"baseline":[]}
        for method, ids in portfolios.items():
            cost, residual, _ = evaluate(goals, controls, ids)
            rows.append([fraction, budget, method, " ".join(sorted(ids)), cost, *residual.values(), sum(residual.values())])
    with Path("output/mitigation_plan.csv").open("w", newline="") as f:
        csv.writer(f).writerows([["budget_pct","budget_eur","method","controls","spent_eur",*goals,"total_remaining"], *rows])
    with Path("output/control_coverage.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["control","cost_eur","goal_indicator_instances_removed"])
        for k, (m, mask) in controls.items():
            w.writerow([k,m["cost"],sum((mask & g).bit_count() for g in goals.values())])


if __name__ == "__main__":
    main()
