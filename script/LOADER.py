"""Validate the HW3 system model and export defensive network documentation."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

INTERNET = "internet"
EXTERNAL_DISPLAY = {
    "ext-customer": "Customer",
    "ext-partner": "Business partner",
    "ext-employee": "Remote employee",
}
PROTOCOL_PORTS = {
    "HTTPS": {443},
    "HTTP": {80, 3000, 8080, 8090},
    "FTP": {21},
    "SSH": {22},
    "MySQL": {3306},
    "PostgreSQL": {5432},
}


def require(condition, label, message):
    if not condition:
        raise ValueError(f"{label}: {message}")


def field(record, key, kind, label):
    require(type(record) is dict, label, "expected an object")
    value = record.get(key)
    require(type(value) is kind, f"{label}.{key}", f"expected {kind.__name__}")
    if kind is str:
        require(value.strip(), f"{label}.{key}", "expected non-empty text")
    return value


def records(values, key, label):
    result = {}
    for index, value in enumerate(values):
        item = f"{label}[{index}]"
        identifier = field(value, key, str, item)
        require(identifier not in result, item, f"duplicate {key} {identifier}")
        result[identifier] = value
    return result


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "JSON", f"duplicate object key {key}")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"JSON: invalid constant {value}")


def read_model(path):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object,
                      parse_constant=invalid_constant)
    metadata = field(data, "metadata", dict, "root")
    net = field(data, "network", dict, "root")
    zones = records(field(net, "zones", list, "network"), "id", "zones")
    hosts = records(field(net, "hosts", list, "network"), "id", "hosts")
    require(INTERNET in zones, "zones", "missing external internet zone")
    require(field(metadata, "hosts", int, "metadata") == len(hosts),
            "metadata.hosts", "does not match the host inventory")
    for key, zone in zones.items():
        field(zone, "trusted", bool, key)
    for key, host in hosts.items():
        zone = field(host, "zone", str, key)
        require(zone in zones and zone != INTERNET, key, f"invalid host zone {zone}")
        for name in ("name", "os", "role"):
            field(host, name, str, key)
        require(field(host, "criticality", int, key) > 0, key, "invalid criticality")
        services = records(field(host, "services", list, key), "name", f"{key}.services")
        for name, service in services.items():
            label = f"{key}.services.{name}"
            port = field(service, "port", int, label)
            require(0 <= port <= 65535, label, "port must be in 0..65535")
            for attr in ("product", "version"):
                field(service, attr, str, label)
        for index, vulnerability in enumerate(field(host, "vulnerabilities", list, key)):
            label = f"{key}.vulnerabilities[{index}]"
            field(vulnerability, "cve", str, label)
            name = field(vulnerability, "service", str, label)
            require(name in services, label, f"unknown service {name}")
        for index, account in enumerate(field(host, "accounts", list, key)):
            for attr in ("user", "privilege"):
                field(account, attr, str, f"{key}.accounts[{index}]")
        assets = field(host, "data_assets", list, key)
        require(all(type(asset) is str and asset.strip() for asset in assets),
                key, "data assets must be non-empty strings")
    rules = field(net, "firewall_rules", list, "network")
    for index, rule in enumerate(rules):
        label = f"firewall_rules[{index}]"
        for end in ("src", "dst"):
            zone = field(rule, f"{end}_zone", str, label)
            host = field(rule, f"{end}_host", str, label)
            require(zone in zones, label, f"unknown zone {zone}")
            require(host == "*" or (host in hosts and hosts[host]["zone"] == zone),
                    label, f"{end} host {host} does not belong to {zone}")
        ports = field(rule, "ports", list, label)
        require(ports and all(type(port) is int and 1 <= port <= 65535 for port in ports),
                label, "ports must be a non-empty list of integers in 1..65535")
        require(field(rule, "action", str, label) in {"allow", "deny"},
                label, "expected allow or deny")
    trusts = records(field(net, "trust_relations", list, "network"), "id", "trust_relations")
    for key, trust in trusts.items():
        for end in ("from_host", "to_host"):
            require(field(trust, end, str, key) in hosts, key, f"unknown {end}")
        for attr in ("type", "grants"):
            field(trust, attr, str, key)
    flows = records(field(net, "data_flows", list, "network"), "id", "data_flows")
    external = set()
    for key, flow in flows.items():
        for end in ("src", "dst"):
            endpoint = field(flow, end, str, key)
            if endpoint.startswith("ext-") and len(endpoint) > 4:
                external.add(endpoint)
            else:
                require(endpoint in hosts, key, f"unknown endpoint {endpoint}")
        for attr in ("protocol", "data"):
            field(flow, attr, str, key)
    return zones, hosts, rules, trusts, flows, sorted(external)


def reachability(hosts, rules):
    """Expand directed ACL rules and intersect them with receiver inventory."""
    zones = {key: host["zone"] for key, host in hosts.items()} | {INTERNET: INTERNET}
    listeners = {key: {s["port"] for s in host["services"] if s["port"]}
                 for key, host in hosts.items()}
    policy = {}
    effective = {}
    for source, source_zone in zones.items():
        for target, target_zone in zones.items():
            if source == target:
                continue
            allowed, denied = set(), set()
            for rule in rules:
                if (rule["src_zone"] == source_zone and rule["src_host"] in {"*", source}
                        and rule["dst_zone"] == target_zone
                        and rule["dst_host"] in {"*", target}):
                    (allowed if rule["action"] == "allow" else denied).update(rule["ports"])
            ports = allowed - denied
            policy[source, target] = ports
            effective[source, target] = ports & listeners[target] if target in hosts else set()
    return list(zones), policy, effective


def matrix(path, endpoints, entries, external_policy=None):
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["source / destination", *endpoints])
        for source in endpoints:
            row = []
            for target in endpoints:
                ports = entries.get((source, target), set())
                value = "|".join(map(str, sorted(ports))) or "-"
                if external_policy is not None and target == INTERNET:
                    allowed = external_policy.get((source, target), set())
                    if allowed:
                        ports = "|".join(map(str, sorted(allowed)))
                        value = f"unknown ({ports} allowed)"
                row.append(value)
            writer.writerow([source, *row])


def flow_rows(flows, hosts, policy, effective):
    for identifier, flow in flows.items():
        source, target = flow["src"], flow["dst"]
        pair = tuple(end if end in hosts else INTERNET for end in (source, target))
        candidates = PROTOCOL_PORTS.get(flow["protocol"], set())
        allowed = candidates & policy.get(pair, set())
        observed = candidates & effective.get(pair, set())
        if not candidates:
            status = "Protocol port unspecified"
        elif not allowed:
            status = "No matching firewall allow"
        elif target not in hosts:
            status = "External listener unknown"
        elif not observed:
            status = "Allowed port absent from destination service inventory"
        else:
            status = "Consistent with firewall and service inventory"
        yield {
            "id": identifier, "source": source, "destination": target,
            "source_zone": hosts[source]["zone"] if source in hosts else INTERNET,
            "destination_zone": hosts[target]["zone"] if target in hosts else INTERNET,
            "protocol": flow["protocol"], "data": flow["data"],
            "allowed_ports": sorted(allowed), "effective_ports": sorted(observed),
            "status": status,
        }


def render_level1(path, zones, hosts, external, flows):
    quote = json.dumps
    lines = [
        "digraph DFD {",
        'graph [rankdir=LR, bgcolor="#ffffff", pad=0.25, nodesep=0.25, ranksep=0.9,'
        ' fontname="DejaVu Sans", fontsize=18, labelloc=t,'
        ' label="Level 1 | ACME Retail declared data flows"];',
        'node [fontname="DejaVu Sans", fontsize=10, style=filled, color="#516581"];',
        'edge [fontname="DejaVu Sans", fontsize=9, color="#435675"];',
    ]
    for key in external:
        label = EXTERNAL_DISPLAY.get(key, key)
        lines.append(f'{quote(key)} [shape=box, fillcolor="#fff0d6", label={quote(label)}];')
    for index, (zone, attrs) in enumerate(zones.items()):
        if zone == INTERNET:
            continue
        label = zone + (" | trusted" if attrs["trusted"] else " | untrusted")
        lines.extend([f"subgraph cluster_{index} {{", f"label={quote(label)};",
                      'style="rounded,dashed"; color="#8294aa";'])
        for key, host in hosts.items():
            if host["zone"] != zone:
                continue
            label = f'{key}  {host["name"]}'
            lines.append(f'{quote(key)} [shape=ellipse, fillcolor="#e8f1ff", label={quote(label)}];')
            if host["data_assets"]:
                store = quote(f"store:{key}")
                assets = quote("\n".join(host["data_assets"]))
                lines.append(f'{store} [shape=cylinder, fillcolor="#dff5e9", label={assets}];')
                lines.append(f'{quote(key)} -> {store} [style=dotted, arrowhead=none, constraint=false];')
        lines.append("}")
    for flow in flows:
        label = f'{flow["id"]}  {flow["protocol"]}\n{flow["data"]}'
        attrs = "" if flow["effective_ports"] else ', style=dashed, color="#ad551c"'
        lines.append(f'{quote(flow["source"])} -> {quote(flow["destination"])} '
                     f'[label={quote(label)}{attrs}];')
    lines.append("}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run(["dot", "-Tpng", str(path), "-o", str(path.with_suffix(".png"))], check=True)


def export(source, output):
    zones, hosts, rules, trusts, flows, external = read_model(source)
    endpoints, policy, effective = reachability(hosts, rules)
    audited_flows = list(flow_rows(flows, hosts, policy, effective))
    output.mkdir(parents=True, exist_ok=True)
    matrix(output / "firewall_policy_matrix.csv", endpoints, policy)
    matrix(output / "reachability_matrix.csv", endpoints, effective, external_policy=policy)
    model = {
        "zones": list(zones.values()),
        "external_entities": [{"id": key, "zone": INTERNET} for key in external],
        "processes": [{key: host[key] for key in ("id", "name", "zone", "role", "services")}
                      for host in hosts.values()],
        "data_stores": [{"host": key, "assets": host["data_assets"]}
                        for key, host in hosts.items() if host["data_assets"]],
        "data_flows": audited_flows,
        "firewall_rules": rules,
        "trust_relations": list(trusts.values()),
    }
    (output / "system_model.json").write_text(json.dumps(model, indent=2) + "\n",
                                              encoding="utf-8")
    render_level1(output / "dfd_level1.dot", zones, hosts, external, audited_flows)
    count = sum(bool(ports) for ports in effective.values())
    confirmed = sum(bool(flow["effective_ports"]) for flow in audited_flows)
    print(f"{len(hosts)} hosts, {len(zones)-1} company zones, {len(rules)} firewall rules, "
          f"{count} effective directed pairs, {confirmed}/{len(flows)} declared flows supported.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("output"))
    args = parser.parse_args()
    try:
        export(args.input, args.output)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"LOADER error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
