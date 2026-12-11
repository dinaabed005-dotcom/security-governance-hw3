# Task 4 companion — Assurance of the three business objectives

The three objectives identify different business failures. G1 concerns unauthorized disclosure of customer information, G2 concerns the integrity of directory administration, and G3 concerns unauthorized access to payroll and ledger records. The inventory assigns all three target hosts criticality 5. This supports a high impact assessment for each objective. Criticality alone cannot distinguish their likelihood.

The assessment uses the supplied `network.json` as the baseline. A firewall permit and a listed destination service establish modeled network reachability. Verification of a full path also requires evidence that every required access condition is met and that the resulting privilege satisfies the objective. Apply the status below to the full path under review.

| Objective | Evidence in the model | Full path status | Evidence to request from the client |
|---|---|---|---|
| G1 · Customer confidentiality | H20 lists customer PII and payment tokens. F3 carries customer records. T9 records an application database identity. | [**non verificato**]{.underline style="color: #000000"} | Require the database owner to demonstrate which records the application identity can read, reconcile those grants with its business purpose, and retain evidence of exceptional reads. Confirm the privileges relevant to the objective. |
| G2 · Directory integrity | H13 holds the directory and password hashes. T6 records an administrative trust with a source privilege condition. The reachability matrix records seven sources with a documented reachable port. The DFD records zero declared business flows into H13. | [**non verificato**]{.underline style="color: #000000"} | Require the identity owner to reconcile privileged memberships and review independent records of privileged directory changes. Confirm the mail gateway's need for LDAP and SMB, the printer's need for directory access, and the protocol and source actually used for emergency administration. Show how the privilege required by G2 is evidenced. |
| G3 · Financial confidentiality | H21 stores payroll and ledger records. F4 documents an invoice exchange. The inventory does not confirm the SSH listener described by F6. | [**non verificato**]{.underline style="color: #000000"} | Require separate evidence for invoice and payroll access. Verify the backup transport and the relevant service account's rights. |

## Handling unresolved paths

The three rows are open client-verification items. The current review gives no path-based risk or timing estimate for them. The 389 and 445 services on H13 support modeled reachability from H03, while the purpose and account privileges for that access still require confirmation. Treat the other corporate ports allowed toward H13 (443, 8080 and 8090), management ports 22 and 443 toward H13, and the backup connections F5–F7 as unresolved where the destination service is missing from the inventory. Inbound SSH to H26 is a separate, documented service. A request to verify emergency SSH concerns H26 → H13.

Exclude unverified paths from validated attack-path counts, MTAO, likelihood, risk and rankings. Report path-based exposure for G1, G2 and G3 as undetermined until the client evidence is available. The zero declared DFD flows into H13 is a data-flow count and supplies no estimate of G2 risk.

![Business objectives, protected assets and proposed assurance evidence.](output/goal_assurance.png)

The graph links each business objective to its stored assets and proposed review evidence. A review is complete only when an owner supplies evidence that the relevant control operates. The inventory describes design intent and technical dependencies. It contains no observations of control operation or incident frequencies.

**Assignment coverage.** This companion supplies a defensive goal and evidence graph. The requested attack graph, privilege transition engine, enumeration and timing of intrusion paths, per-path MTAO, likelihood, risk and top-three path visualization are outstanding. No numerical claim about the probability or duration of compromise follows from the indicator counts in the next section.

**Generative AI disclosure.** ChatGPT helped organize existing model evidence, apply the verification status to the three objectives and draft questions for the client.
