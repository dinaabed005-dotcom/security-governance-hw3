# HW3 · Tasks 1 and 2 — System Model and Threat Elicitation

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
