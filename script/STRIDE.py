"""Generate a defensive threat register from the Level-1 DFD."""
import argparse
import csv
import json
from pathlib import Path

PROPERTIES = {
    "Spoofing": "Authenticity", "Tampering": "Integrity",
    "Repudiation": "Accountability", "Information disclosure": "Confidentiality",
    "Denial of service": "Availability", "Elevation of privilege": "Authorization",
}
FIELDS = ("id", "element", "element_type", "stride_category", "violated_property",
          "description", "trust_boundary_crossed", "evidence", "precondition")


def threats(model):
    def row(element, kind, category, description, boundary, evidence, condition):
        tag = {"Information disclosure": "I", "Denial of service": "D"}.get(category, category[0])
        return dict(zip(FIELDS, (f"{element}-{tag}", element, kind, category,
                                 PROPERTIES[category], description, boundary, evidence, condition)))

    active = [flow for flow in model["data_flows"] if flow["effective_ports"]]
    for process in model["processes"]:
        host = process["id"]
        local = "None (local to " + process["zone"] + ")"
        role = process["role"]
        yield row(host, "Process", "Denial of service", f"Loss of {role} interrupts its business function.",
                  local, role, "An actor can stop the process or exhaust a required local resource.")
        grants = [t["id"] for t in model["trust_relations"]
                  if t["to_host"] == host and t["grants"] in ("root", "admin", "domain-admin")]
        if grants:
            yield row(host, "Process", "Elevation of privilege",
                      f"An unauthorized principal obtains administrative authority over {role}.",
                      local, ", ".join(grants), "A privileged identity is misused and accepted by the process.")

    for store in model["data_stores"]:
        host = store["host"]
        assets = ", ".join(store["assets"])
        local = f"None (store on {host})"
        for category, verb, permission in [
            ("Information disclosure", "read", "read access"),
            ("Tampering", "alter", "write access")]:
            yield row("store-" + host, "Data store", category, f"Unauthorized parties could {verb} {assets}.",
                      local, assets, f"A principal with {permission} to the affected records exceeds its business authorization.")
        if "audit-logs" in store["assets"]:
            yield row("store-" + host, "Data store", "Repudiation",
                      "A disputed action cannot be attributed reliably during an investigation.",
                      local, "audit-logs", "The affected event lacks an independently retained record tied to its actor.")

    for entity in model["external_entities"]:
        exchanges = [f for f in active if f["source"] == entity["id"]]
        if exchanges:
            yield row(entity["id"], "External entity", "Spoofing",
                      f"An interaction is falsely attributed to {entity['id']}.",
                      ", ".join(sorted({f["source_zone"] + " -> " + f["destination_zone"] for f in exchanges})),
                      ", ".join(f["id"] for f in exchanges),
                      "The receiver relies on a claimed identity and accepts an incorrect identity binding.")

    for f in active:
        protocol, data = f["protocol"], f["data"]
        boundary = f["source_zone"] + " -> " + f["destination_zone"]
        if f["source_zone"] == f["destination_zone"]:
            boundary = "None (same zone)"
        evidence = f"{f['source']} -> {f['destination']} via {protocol}, ports {f['effective_ports']}"
        yield row(f["id"], "Data flow", "Denial of service", f"Interruption delays or prevents delivery of {data}.",
                  boundary, evidence, "The channel is disrupted while the exchange is needed.")
        if protocol.upper() in ("HTTP", "FTP"):
            yield row(f["id"], "Data flow", "Information disclosure",
                      f"An observer could read {data} in transit.", boundary, evidence,
                      "The observer can see the traffic and no independent encryption protects the payload.")
            yield row(f["id"], "Data flow", "Tampering",
                      f"Altered {data} could be accepted by the receiver.", boundary, evidence,
                      "An intermediary can modify traffic and the receiver lacks independent integrity verification.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("--output", type=Path, default=Path("output/threat_table.csv"))
    args = parser.parse_args()
    model = json.loads(args.model.read_text(encoding="utf-8"))
    rows = list(threats(model))
    args.output.parent.mkdir(exist_ok=True, parents=True)
    with args.output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows)} threat hypotheses written to {args.output}")


if __name__ == "__main__":
    main()
