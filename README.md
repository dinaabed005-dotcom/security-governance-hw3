# HW3 · Security Governance Homework

Requirements: Python 3.9+ and Graphviz (`dot` on PATH). From this directory:

```sh
python3 script/LOADER.py network.json --output output
dot -Tpng script/dfd_level0.dot -o output/dfd_level0.png
python3 -m unittest discover -s test
```

Level 0 was drawn manually as a context diagram using a hand-authored Graphviz
source. Level 1 is generated from the input. Ellipses represent processes, rectangles
external entities, cylinders host-local stores and dashed boxes zone boundaries.
Solid arrows are declared data flows consistent with the inventory. Orange dashed
arrows indicate declared flows requiring validation. Dotted lines attach stores
to their hosts without assuming application-level read/write directions.

The two matrices use source rows and destination columns. Cells list
pipe-separated destination ports. A hyphen means no observed reachability under
the model (or no allowed port in the policy matrix). The diagonal is omitted.
The reachability matrix requires both a firewall permit and a documented destination
listener. Approved egress to the internet is marked `unknown` with its allowed
ports because the external service inventory is unavailable. The internet row
represents the shared firewall policy for external actors.

The loader validates the Task 1 inventory, topology, rules, trust relations and
declared flows. Scenario, goal and mitigation sections remain in the original
source for later tasks. The JSON graph export records process/zone membership,
services, stores, flows, trust relationships and firewall policy.

## Task 2 — Generate the STRIDE register

After running LOADER as shown above, run these commands from the same directory.

~~~sh
python3 script/STRIDE.py output/system_model.json --output output/threat_table.csv
python3 -m unittest discover -s test -v
~~~

Open output/threat_table.csv for the full register. Task_2_Report.md contains the qualitative priority assessment for the final PDF. Register IDs refer to the Level-1 element and STRIDE initial. The store- prefix denotes the data assets on the named host. To update the assessment after an inventory change, regenerate both model and register and review the priorities.
## Catalogue mapping and defensive portfolio analysis

Extract these files into the root of the existing Tasks 1–2 repository, next to network.json. Run from that directory using Python 3.10+ and Graphviz on PATH. The verified environment used Python 3.12.16 and Graphviz 2.42.4. The Python scripts use the standard library only.

~~~sh
python script/LOADER.py network.json --output output
python script/MAPPER.py
python script/goal_dependencies.py
python script/MITIGATE.py
python script/MITIGATE.py --select M09 M12 M14 M18
python -m unittest discover -s test -v
~~~

MAPPER uses data/catalogues.json offline. Its complete and partial rows are in output/mapping_table.csv. The tactic heatmap is provided as CSV and SVG. Task_3_Report.md explains the STRIDE rules and coverage. The goal-assurance diagram and accompanying section cover defensive verification. MITIGATE compares structural exposure at two budgets and accepts arbitrary control IDs. See Task_5_Report.md for objective, limitations and residual risks.

To reconstruct the catalogue index, place the CAPEC XML and Enterprise STIX JSON identified by SHA-256 in data/source_manifest.json in a directory under the names capec.xml and enterprise.json. Add the NVD API 2.0 responses under nvd/CVE-….json, then run python script/pin_catalogues.py DIRECTORY. NVD responses are time-stamped and later downloads can differ. The shipped index preserves the evidence used for the results. Regenerate the mapping and review conclusions after an intentional data change.

The PDF contains the English Task 3–5 sections for integration. It is an intermediate report. The assignment requires one final group PDF with attributed member contributions, repository URL, all tasks and the closing four questions. Confirm actual contributions with Dina Abed and Viola Cotesta before attributing work.

Pinned upstream Enterprise bundle: https://raw.githubusercontent.com/mitre-attack/attack-stix-data/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack/enterprise-attack.json

CAPEC source: https://capec.mitre.org/data/xml/capec_latest.xml

NVD endpoint: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-ID
