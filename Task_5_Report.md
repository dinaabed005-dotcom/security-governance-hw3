# Task 5 — Mitigation selection under budget

## Investment decision

The input lists 18 controls totalling €246,700. The 30% ceiling is €74,010 and the 60% ceiling is €148,020. We compare two ways to reduce **documented exposure indicators** associated with the three objectives. This is a structural measure. A residual score of 14 means 14 indicators remain in the defined scope.

| Portfolio | Budget | Spend | G1 | G2 | G3 | Total remaining |
|---|---:|---:|---:|---:|---:|---:|
| Before controls | — | €0 | 26 | 20 | 18 | 64 |
| 30% greedy | €74,010 | €63,500 | 16 | 16 | 9 | 41 |
| 30% exact | €74,010 | €71,500 | 14 | 17 | 9 | 40 |
| 60% greedy | €148,020 | €90,500 | 13 | 16 | 9 | 38 |
| 60% exact | €148,020 | €90,500 | 13 | 16 | 9 | 38 |

At 30%, the exact portfolio buys M09 (database and kernel updates) in place of M13 (VPN restrictions). It costs €8,000 more, removes two additional G1 indicators and leaves one additional G2 indicator. A decision maker who places special weight on directory integrity could reasonably prefer the greedy portfolio. At 60%, both methods select the same nine measures. Spending the remaining €57,520 produces no further improvement on this metric. Other controls can still provide valuable monitoring or address assets outside its scope.

## What the numbers measure

For each objective, scope includes the target host, hosts supplying a documented effective business flow directly to it, and hosts supplying a direct recorded trust. Scope is fixed before comparing controls. Each listed host–CVE pair, misconfiguration, inbound trust or effective inbound source–destination–port permission in scope counts once. A shared item counts once per affected objective. Indicators have equal weight, so a single firewall change can receive substantial credit for affecting many permissions. A permitted port may serve a legitimate business need. Removal is a technical change whose operational acceptability must be reviewed.

Patches remove their listed host–CVE pairs, configuration fixes clear their targeted findings, flow blocks remove matching effective permissions, and trust removals use the explicit trust IDs in the input. M12 therefore removes T6, T9 and T4 despite its narrower title. M14 records the specified timing factor of two, and M18 records a detection expense. Neither removes an inventory indicator. Detection performance and the timing benefit are outside the objective function. Changes to secondary service architecture, such as a future SFTP listener after M04, require a revised inventory.

The greedy method selects the largest remaining reduction per euro at each step. The exact method compares every affordable subset of controls with a possible structural benefit and prefers lower spending on tied coverage. The most influential individual control on this metric is M11, which removes **12 goal–indicator instances**. Its deployment should include validation that legitimate corporate applications still function. CVSS measures the technical severity of an individual vulnerability. It cannot express a control's price, the number of applicable permissions, or the portfolio trade-off illustrated by M09 and M13.

## Residual Task 2 threats

| Threat | Residual issue | Treatment and evidence |
|---|---|---|
| H13-E | M07 and M12 address recorded exposures. Other privileged identities can still be misused. | Reduce. The identity owner reviews privileged memberships and tests whether retired credentials are rejected. |
| store-H20-I | M09 removes two CVE instances. Legitimate application grants can still exceed business need. | Reduce. Review read grants against approved customer-data use and verify exceptional-read alerting. |
| store-H21-I | F4 justifies invoice connectivity. It supplies no evidence that payroll access is appropriately restricted. | Reduce. The finance owner approves a separate payroll role and checks a sample of access decisions. |
| store-H18-T | The control catalogue gives no direct assurance of immutable, recoverable copies. | Reduce. Keep an independently protected recovery copy and perform a documented restore test. |
| store-H19-R | The catalogue supplies no end-to-end guarantee of attribution or independent retention. | Reduce. Preserve audit events independently and verify that a sampled privileged change can be attributed. |

**Assignment coverage.** The budget comparison is exact for the stated structural objective. Surviving attack-path counts, per-goal path risk before and after treatment, and a critical edge ranked by paths broken require the missing path model. These results remain outstanding.
