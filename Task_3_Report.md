# Task 3 — Mapping inventory findings to attack libraries

## Coverage and interpretation

ACME Retail lists **22 distinct CVEs across 24 host–CVE instances**. Six distinct CVEs have at least one complete chain through CWE, CAPEC, an active Enterprise ATT&CK technique and a tactic (**27.3%**). Sixteen stop before a tactic (**72.7%**). The two configuration findings are tracked separately and both have a direct CAPEC interpretation.

A chain establishes a catalogue relationship. A broad weakness can lead to patterns that need additional software or environmental conditions. Its presence in the crosswalk supports a review question, rather than a conclusion that every associated technique is feasible on the listed host.

| Outcome | Distinct CVEs |
|---|---|
| At least one complete chain | CVE-2012-2122, CVE-2017-7494, CVE-2018-7600, CVE-2021-22205, CVE-2021-44228, CVE-2022-22965 |
| NVD record contains no specific CWE | CVE-2017-0144, CVE-2020-1472, CVE-2021-34527 |
| No matching weakness reference in active CAPEC patterns | CVE-2017-5638, CVE-2019-0708, CVE-2021-3156, CVE-2022-26134 |
| CAPEC pattern found, but no ATT&CK reference completes the chain | CVE-2011-2523, CVE-2016-5195, CVE-2018-15473, CVE-2019-11510, CVE-2021-26855, CVE-2021-4034, CVE-2021-41773, CVE-2021-43798, CVE-2022-0847 |

The table groups each outstanding CVE by its furthest documented hop. For CVE-2021-4034 a second weakness branch stops earlier. The machine-readable register retains unsuccessful branches even when another branch succeeds. A missing reference leaves the inventory finding open for defensive review.

**Configuration findings.** MC1 explicitly records default administrator credentials, matching CAPEC-70. MC2 records SSH password authentication without lockout, matching the repeated-password-attempt condition of CAPEC-49. These analyst-selected links bypass the CVE and CWE columns and then follow CAPEC's own cross-references. Neither finding enters the CVE coverage denominator.

## Tactic heatmap and STRIDE interpretation

Each heatmap cell counts distinct active techniques in that tactic across the entire inventory, including MC1 and MC2. Multiple host assignments and repeated catalogue chains do not inflate a cell. A technique associated with two tactics contributes once to each. The largest cell is Stealth (9). A zero means the pinned crosswalk provided no technique in that tactic.

![Distinct technique counts in Enterprise matrix order.](output/tactic_heatmap.png){width=70%}

The STRIDE tag describes the primary security property at stake in each technique–tactic context. Reconnaissance, credential access, discovery, collection and exfiltration concern information disclosure. Initial access, lateral movement and privilege escalation concern crossing authorization limits. Execution, persistence, defense impairment and command and control concern unauthorized changes to system behavior. Stealth threatens accountability and receives Repudiation. Impact uses Denial of service as a representative availability consequence. Resource development uses Spoofing as a representative concern where misleading infrastructure or identities are prepared. These last two broad categories can require a different lens during a case-specific review. A technique associated with several tactics can have several justified tags.

## Sources and reproducibility

- NIST NVD CVE API 2.0. Snapshot collected 10 December 2026. All concrete CWE identifiers supplied by NVD or CNA weakness entries in each API record are retained. Placeholder labels are excluded. Per-record timestamps, source attributions and checksums are in the source manifest. <https://nvd.nist.gov/developers/vulnerabilities>
- MITRE CAPEC XML 3.9, catalogue date 24 January 2023. Only direct weakness and ATT&CK taxonomy references on non-deprecated entries are followed. <https://capec.mitre.org/data/downloads.html>
- MITRE Enterprise ATT&CK STIX collection 20.1. The source bundle was verified against Git blob 4acfc94abd56693ca590ccab493c087deaa7cfb5. Versioned source and SHA-256 digests are recorded alongside the offline index. Revoked and deprecated techniques are excluded. <https://github.com/mitre-attack/attack-stix-data>
- Course sources for Tasks 3–5: *Threat Modeling Homework HW3*, AY 2026–27, pp. 8–12, and ACME Retail network.json v1.0.
- Generative AI disclosure for these sections: ChatGPT prepared the scripts and draft analysis, retrieved the catalogue records and ran the checks. The group should document its own verification, decisions and contributions in the final submission.
