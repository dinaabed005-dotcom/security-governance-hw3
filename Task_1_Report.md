---
title: "HW3 · Task 1 | System Model"
subtitle: "Security Governance · AY 2026–27"
geometry: margin=22mm
fontsize: 11pt
---

## System scope and trust boundaries

ACME Retail operates a public e-commerce front end, partner file exchange and remote employee access. Its internal network supports corporate endpoints, identity and application services, databases, development and management. The inventory defines 27 hosts in six company zones and an external Internet zone. The Level-0 context diagram shows the services as one process, with three external actors and their declared exchanges across the company boundary. The Level-1 DFD expands the company into six zone boundaries. Each host represents a process at inventory granularity, and its listed data assets are grouped into a host-local data store. Services are retained in the machine-readable model. Separate zone boundaries remain meaningful even when both zones are marked trusted because each zone has a different firewall policy and administrative purpose.

![Figure 1. Level-0 context diagram, drawn manually.](output/dfd_level0.png){width=95%}

## Reachability and model assumptions

The model separates declared application flows, permitted traffic and destination services. This lets reviewers distinguish an intended business exchange from a firewall permit and from a documented listening service. The reachability matrix records direct, directed destination ports. It combines source and destination selectors in the firewall rules with the receiver's service inventory. There are 119 directed source-destination pairs with at least one documented reachable port. The policy matrix retains allowed ports independently for review.

Unlisted traffic is treated as denied, including within a zone, because the input supplies no separate intra-zone topology or permit-all policy. If explicit deny rules are added, they take precedence over overlapping permits in this model. Port zero identifies local components and is excluded from network reachability. The external actors share the Internet firewall policy. Approved Internet egress has unknown effective reachability because the source does not inventory external listeners. The matrices model connection initiation and do not infer reverse initiation from return traffic. Trust relations describe credential or authorization dependencies and are recorded separately from network connectivity.

Seven of the ten declared flows have support in both the firewall rules and the destination service inventory. For F5–F7, the firewall allows SSH from the backup server to the three database hosts, but those hosts do not advertise an SSH listener. The Level-1 diagram keeps these as dashed declared flows. The effective matrix excludes those SSH entries until the inventory or the intended backup transport can be verified. No changes were made to the supplied network configuration.

\newpage

## Security goals

| Goal | Property and rationale |
|---|---|
| Protect customer records and payment tokens (H20) | **Confidentiality.** Customer PII and payment tokens are sensitive commercial data. Restrict access to documented business and administrative roles. This addresses G1. |
| Preserve domain administration (H13) | **Integrity.** The domain controller governs identity and access across internal services. Limit directory and privilege changes to authorized administrators and make them auditable. This addresses G2. |
| Restrict access to payroll and ledger data (H21) | **Confidentiality.** These records contain employee and financial information. Limit access to authorized finance roles and approved applications. This addresses G3. |
| Maintain order processing and verifiable recovery | **Availability and integrity.** The storefront depends on the application and database tiers. Verify successful backups and recovery, especially while the declared backup transport remains unresolved. |

## Validation and sources

Four automated checks cover directed service reachability, the backup-flow discrepancy, an invalid firewall host reference and invalid JSON. These are configuration-level checks. They use the supplied inventory and do not probe any hosts.

- *Threat Modeling Homework HW3*, Security Governance, AY 2026–27, pp. 2 and 6.
- *ACME Retail Ltd – hw network*, supplied `network.json`, version 1.0.
- *Introduction to Threat Modelling*, Security Governance, AY 2026/27.
- *Attack Graphs*, Security Governance, AY 2026–27, pp. 24–27, for the reachability matrix representation.
- Graphviz 2.42.4 was used to render both diagrams. The loader and checks used the Python 3.12.16 standard library.

**Generative AI disclosure.** ChatGPT assisted with reviewing the assignment and inventory, drafting the loader, diagrams and report, and running configuration-level checks.

\newpage

## Level-1 data flow diagram

Solid arrows show declared flows supported by the inventory and firewall rules. Orange dashed arrows identify F5–F7. Dotted lines associate a data store with its host without specifying read or write direction.

![Figure 2. Level-1 data flow diagram generated from the inventory. See the accompanying PNG for the full-resolution image.](output/dfd_level1.png){height=194mm}
