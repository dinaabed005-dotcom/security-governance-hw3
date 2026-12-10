# Task 4 companion — Assurance of the three business objectives

The three objectives identify different business failures. G1 concerns unauthorized disclosure of customer information, G2 concerns the integrity of directory administration, and G3 concerns unauthorized access to payroll and ledger records. The inventory assigns all three target hosts criticality 5. This supports a high impact assessment for each objective. Criticality alone cannot distinguish their likelihood.

| Objective | Evidence in the model | Decision and verification |
|---|---|---|
| G1 · Customer confidentiality | H20 lists customer PII and payment tokens. F3 carries customer records. T9 records an application database identity. | Require the database owner to demonstrate which records the application identity can read, reconcile those grants with its business purpose, and retain evidence of exceptional reads. |
| G2 · Directory integrity | H13 holds the directory and password hashes. T6 explicitly records an administrative trust with a source privilege condition. | Require the identity owner to reconcile privileged memberships and review independent records of privileged directory changes. Removing the documented trust addresses one dependency. |
| G3 · Financial confidentiality | H21 stores payroll and ledger records. F4 documents an invoice exchange. F6 remains an unverified backup transport. | Require separate evidence for invoice and payroll access. Verify backup configuration independently before crediting recovery or assuming SSH reachability. |

![Business objectives, protected assets and proposed assurance evidence.](output/goal_assurance.png)

The graph links each business objective to its stored assets and proposed review evidence. A review is complete only when an owner supplies evidence that the relevant control operates. The inventory describes design intent and technical dependencies. It contains no observations of control operation or incident frequencies.

**Assignment coverage.** This companion supplies a defensive goal and evidence graph. The requested attack graph, privilege transition engine, enumeration and timing of intrusion paths, per-path MTAO, likelihood, risk and top-three path visualization are outstanding. No numerical claim about the probability or duration of compromise follows from the indicator counts in the next section.
