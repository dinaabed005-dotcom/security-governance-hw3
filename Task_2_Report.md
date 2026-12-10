# Task 2 — Threat elicitation

## What could go wrong at ACME Retail?

Three business objectives drive the assessment: protect customer records (G1), preserve control of the corporate directory (G2), and restrict payroll and ledger access (G3). We also consider the ability to recover operations and reconstruct disputed events. The register contains 99 conditional threat hypotheses. Each identifies the affected DFD element, the property at stake, the relevant boundary, the supporting inventory entry and the condition required for harm.

| STRIDE category | Property | Cases |
|---|---|---:|
| Spoofing | Authenticity | 3 |
| Tampering | Integrity | 29 |
| Repudiation | Accountability | 1 |
| Information disclosure | Confidentiality | 29 |
| Denial of service | Availability | 34 |
| Elevation of privilege | Authorization | 3 |

The review covers 27 processes, 26 host-local stores, three external entities and seven supported flows. For processes we consider interruption of the host's stated business function and misuse of explicitly documented administrative grants. For stores we consider improper reads and writes, with a separate accountability question for audit logs. For external actors we consider false attribution of a supported exchange. For flows we consider interruption and, where HTTP or FTP is declared, exposure or alteration in transit conditional on access to the channel and absence of independent protection. The local boundary label identifies where the harm occurs. It makes no claim about how a principal first obtained access.

F5–F7 remain open inventory questions. SSH is permitted by policy but the destinations list no SSH listener. We therefore exclude interception or disruption of those specific connections from the register. The backup store itself is documented and remains in scope.

## Five priority threats

Priority reflects the sensitivity of the affected asset, the number of business functions that depend on it, and the strength of the evidence for the required access. These are qualitative decisions. The network description supplies neither incident frequencies nor a complete set of application permissions.

| Priority and register ID | Business consequence | Why it is feasible and what remains uncertain |
|---|---|---|
| 1 · H13-E | Unauthorized directory administration could invalidate access decisions across the company (G2). | H13 is the domain controller. T6 explicitly records a privileged identity accepted for domain administration, subject to its source privilege requirement. The register considers misuse of that identity conditional on the requirement being met. The mere presence of cached credentials does not establish access. |
| 2 · store-H20-I | Disclosure of customer PII or payment tokens would expose customers beyond a single order (G1). | The records are listed on H20. F3 carries customer records to the database over a supported service, and T9 documents an application database identity. An identity able to read records beyond its business purpose could disclose them. Its precise table grants and the full G1 root objective require separate validation. |
| 3 · store-H21-I | Unauthorized reading of payroll or ledger entries would expose employee or financial information (G3). | H21 holds both asset classes. F4 establishes a working invoice exchange with the finance database. This supports a real application dependency. Payroll disclosure additionally requires access to payroll records. Invoice connectivity alone establishes no such permission. |
| 4 · store-H18-T | An altered backup could reintroduce incorrect records during recovery, even after the production system was repaired. | H18 explicitly stores database backups. A principal with write access to a recovery copy could change its contents. The operational impact depends on whether an independent, verified version survives. This concern applies to stored copies even while the transport for new backups is unresolved. |
| 5 · store-H19-R | If an administrative action is disputed, investigators may be unable to determine who performed it. | H19 holds audit logs. F10 documents an exchange of metrics with monitoring, which does not establish independent retention of attributable audit events. The threat is feasible for an event whose only record is missing or cannot be tied to an individual. Retention and identity binding need confirmation. |

The first three priorities directly concern the stated objectives. Backup integrity ranks next because it affects the reliability of recovery. Audit accountability follows because an evidence gap could prevent the company from determining the scope of any of the preceding incidents. For example, exposing a partner transfer on F8 also matters, but it requires visibility of that particular channel and the documented data scope is narrower.

## Sources and disclosure

- Security Governance AY 2026–27, *Threat Modeling Homework HW3*, pp. 6–7 and 11–12.
- Supplied ACME Retail network.json, version 1.0, and Task 1 Level-1 DFD and system model derived from it.
- Reproduction environment: Python 3.12.16 standard library.
- Generative AI disclosure: ChatGPT reviewed the supplied model, drafted the STRIDE register and qualitative analysis, and generated and ran the sanity checks. Group members should record their own review and decisions in the final submission.
