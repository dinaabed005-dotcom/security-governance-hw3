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

## Proposed firewall changes after client verification

The baseline review identifies additional proposals for the client. The portfolio optimization uses the 18 controls and costs in the assignment. The proposals below have no assigned cost or credited reduction in the reported portfolios. Check each proposed rule against the documented business dependency before implementing any change.

| Finding | Proposed treatment | Evidence needed before deciding |
|---|---|---|
| H07–H11 → H13 on 443, 8080 and 8090 | Remove the permissions that have no justified operational use. Limit the domain rules for 389 and 445 to the clients that need them. | Service, authorized sources and business purpose for each exception. |
| H12 → H13 | Narrow the firewall rule for domain clients to exclude the printer by default. Allow a printer exception only for the documented service and minimum account rights. | Required directory function and applicable access rights. |
| H03 → H13 on 389 and 445 | Evaluate LDAP and SMB independently. Keep each permission only for a documented dependency. Where LDAP is required, use a protected connection and a service account with the necessary read rights. | Documented query or integration for LDAP, a separate business purpose for SMB, and the permissions of the service identity. |
| H26 → H13 on 22 and 443 | Maintain inbound SSH to H26 from authorized administrative sources. Retain the distinct rule for SSH from H26 to H13 only if its necessity is confirmed. Review 443 separately. If SSH is the emergency channel, verify administrative continuity before removing the rule. | Active service on H13, approved management source, permitted accounts and a documented and tested emergency procedure. |
| H27 → H13 on 22 and 443 | Limit monitoring to the documented metrics interface and the rights needed to collect them. Withdraw other permissions after validation of monitoring continuity. | Monitoring configuration, destination service and minimum rights. |
| H13 → corporate endpoints on 3389 | Review the outbound RDP rule and remove access where the domain controller has no justified need to initiate it. Include H08 in this review because its inventory lists RDP. | Explicit operating procedure and authorized destinations. |
| F5–F7 · H18 → H20–H22 on 22 | Reconcile the declared SSH backup flows with the observed configuration before changing the firewall or relying on the backup channel. | Actual backup transport, service configuration and evidence of a successful restore. |

Paths marked **non verificato** in Task 4 are excluded from path-based before-and-after comparisons. Track them as open evidence items for the client. A proposed rule restriction earns no path-risk reduction solely because it removes an unverified route from consideration.

## Residual Task 2 threats

| Threat | Residual issue | Treatment and evidence |
|---|---|---|
| H13-E | M07 and M12 address recorded exposures. Other privileged identities can still be misused. | Reduce. The identity owner reviews privileged memberships and tests whether retired credentials are rejected. |
| store-H20-I | M09 removes two CVE instances. Legitimate application grants can still exceed business need. | Reduce. Review read grants against approved customer-data use and verify exceptional-read alerting. |
| store-H21-I | F4 justifies invoice connectivity. It supplies no evidence that payroll access is appropriately restricted. | Reduce. The finance owner approves a separate payroll role and checks a sample of access decisions. |
| store-H18-T | The control catalogue gives no direct assurance of immutable, recoverable copies. | Reduce. Keep an independently protected recovery copy and perform a documented restore test. |
| store-H19-R | The catalogue supplies no end-to-end guarantee of attribution or independent retention. | Reduce. Preserve audit events independently and verify that a sampled privileged change can be attributed. |

**Assignment coverage.** The budget comparison is exact for the stated structural objective. Surviving attack-path counts, per-goal path risk before and after treatment, and a critical edge ranked by paths broken require the missing path model. These results remain outstanding.

**Generative AI disclosure.** ChatGPT helped draft the proposed treatments and reconcile the distinction between budgeted exposure indicators and unverified path-based risk.
