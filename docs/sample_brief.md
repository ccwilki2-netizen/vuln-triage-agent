> Generated on 2026-12-17 from the sample (fictional) inventory with `--offline --top 8` (claude-opus-5-5). The report body is as the model produced it; the "Method and sources" section is the code-generated one introduced right after that run. Review notes kept as they were.
>
> This sample is older than the version-matcher fix described in docs/EVALUATION.md. With the current code the last row, CVE-2026-104935 on LCU-003, is `not_affected` (22.7 is below the 25.1 ranges whatever follows the "R") and would not be in the brief; the counts are now 57 active, 15 REVIEW and 65 suppressed. A fresh live sample comes with the live evaluation (stage 4b).

# Vulnerability Intelligence Brief: Known Exploited Vulnerabilities

**Date:** 2026-12-17
**Scope:** Inventory `sample_inventory.csv` · CISA KEV catalog version 2026.12.17 · Run mode: offline

## Executive summary
- This brief covers **8 of 60 active findings**: the top 8 of the 34 P1 findings. The 23 P2 and 3 P3 findings are not covered here.
- All 8 covered findings are P1, and all are past their CISA KEV due dates. 6 of them are linked to ransomware use.
- LCU-003 (Remote-access VPN gateway) has three of the findings, including the two highest scores (99.7 and 98.5).
- 2 covered findings have an unknown version status and need analyst judgment.

## Fix now (P1)

| CVE | Asset | Score | Band | Why | Action |
|---|---|---|---|---|---|
| CVE-2025-22457 | LCU-003 Remote-access VPN gateway | 99.7 | P1 | Internet-facing prod VPN gateway (criticality 5/5) on Ivanti Connect Secure 22.7R2.3, which is affected. A stack-based buffer overflow allows unauthenticated remote code execution. Used in ransomware campaigns. KEV due 2025-04-11 (overdue). | Network Engineering: apply the mitigations in the CISA instructions linked from the KEV entry, then update out of the affected version per Ivanti guidance. Act immediately. |
| CVE-2025-0282 | LCU-003 Remote-access VPN gateway | 98.5 | P1 | Same gateway; 22.7R2.3 is affected. A stack-based buffer overflow leads to unauthenticated remote code execution. Used in ransomware campaigns. KEV due 2025-01-15 (overdue). | Follow the CISA KEV instructions: hunt for signs of compromise, remediate if anything is found, and apply updates before returning the device to service. Coordinate with the CVE-2025-22457 work on LCU-003. |
| CVE-2024-21762 | LCU-001 HQ edge firewall | 96.8 | P1 | Internet-facing prod firewall (criticality 5/5) on FortiOS 7.2.6, inside the range 7.2.0 <= v < 7.2.7. An out-of-bound write allows unauthenticated code execution via crafted HTTP requests. Used in ransomware campaigns. KEV due 2024-02-16 (overdue). | Network Engineering: apply mitigations per Fortinet and move out of the affected range to the version named in Fortinet's advisory. Discontinue use if mitigations are unavailable. |
| CVE-2023-34362 | LCU-006 Partner file transfer | 95.9 | P1 | Internet-facing prod server (criticality 4/5) on MOVEit Transfer 2023.0.1, inside the range 2023.0.0 <= v < 2023.0.2. Unauthenticated SQL injection lets an attacker read, alter and delete database contents. Used in ransomware campaigns. KEV due 2023-06-23 (overdue). | Integration Services: apply updates per Progress, using the version in the vendor advisory. Review the server for signs of compromise. |
| CVE-2024-40711 | LCU-013 Backup server | 89.3 | P1 | Prod backup server (criticality 5/5, not internet-facing) on Veeam B&R 12.1.2.172, inside the range 12.0.0.1420 <= v < 12.2.0.334. Unauthenticated deserialization leads to remote code execution. Used in ransomware campaigns, and backups are a prime target. KEV due 2024-11-07 (overdue). | Infrastructure: apply mitigations per Veeam and move out of the affected range to the version in Veeam's advisory. Discontinue use if mitigations are unavailable. |
| CVE-2026-59310 | LCU-007 Virtualization manager | 87.4 | P1 | Prod vCenter 8.0.2 (criticality 5/5, not internet-facing). A path traversal lets anyone with network access execute arbitrary code. Used in ransomware campaigns. KEV due 2026-08-21 (overdue). **Version status unknown.** | Confirm the exact vCenter 8.0 build and update level against the vendor's affected list (NVD lists 8.0 a/b/c). If it is affected, apply vendor mitigations per BOD 26-04 guidance, or discontinue use if mitigations are unavailable. |
| CVE-2026-3055 | LCU-014 Online banking load balancer | 87.1 | P1 | Internet-facing prod load balancer (criticality 5/5) on NetScaler ADC 14.1-47.46, inside the range 14.1 <= v < 14.1-60.58. An out-of-bounds read causes memory overread when the device is configured as a SAML IDP. KEV due 2026-04-02 (overdue). | Network Engineering: apply mitigations per Citrix and move out of the affected range to the version in the vendor advisory. Follow BOD 22-01 guidance, or discontinue use if mitigations are unavailable. Check whether the device is configured as a SAML IDP. |
| CVE-2026-104935 | LCU-003 Remote-access VPN gateway | 86.5 | P1 | Internet-facing prod VPN gateway (criticality 5/5) on Ivanti Connect Secure 22.7R2.3. An authentication bypass by spoofing allows unauthenticated command execution. KEV due 2026-10-16 (overdue). **Version status unknown**: the NVD ranges cover only 25.1.x. | Confirm with Ivanti's advisory whether the 22.7R2.x line is affected. If it is affected, or the answer is unclear, apply vendor mitigations per BOD 26-04 guidance, or discontinue use if mitigations are unavailable. |

## This week (P2)
This brief covers no P2 findings. There are 23 P2 findings among the active findings, and they are not detailed here.

## Schedule (P3)
This brief covers no P3 findings. There are 3 P3 findings among the active findings, and they are not detailed here.

## Needs analyst judgment
- **CVE-2026-59310 on LCU-007:** Version status is unknown: 8.0.2 could not be compared with the NVD entries 'exactly 8.0 (a); exactly 8.0 (b); exactly 8.0 (c)'. What is the precise vCenter build/update, and does it fall within the vendor's affected builds?
- **CVE-2026-104935 on LCU-003:** Version status is unknown: 22.7R2.3 could not be compared with '25.1.0.0 <= v < 25.1.1.2; 25.1.2.0 <= v < 25.1.3.0'. Does Ivanti's advisory consider the 22.7R2.x line affected?

## Set aside
- **REVIEW: 15 findings.** NVD names specific versions, and the installed version is not among them. These are probably not affected, but an analyst needs to confirm.
- **Suppressed: 62 findings.** The installed version is outside every vulnerable range.

The 60 active, 15 REVIEW and 62 suppressed findings make up 137 findings in total.

## Method and sources

Each asset in the inventory was matched by vendor and product name to the CISA KEV catalog. Each finding gets a 0-100 score; each part adds at most these points (missing data adds 0):

- kev: 30 points, listed in the CISA KEV catalog (every finding)
- ransomware: 10 points, CISA says it is known to be used in ransomware
- epss: 20 points, EPSS probability of exploitation in the next 30 days, times the maximum
- severity: 15 points, CVSS base score / 10, times the maximum
- criticality: 15 points, (asset criticality - 1) / 4, times the maximum
- exposure: 10 points, the asset is reachable from the internet

Bands: P1 (score 75 or more) fix now, P2 (55 to under 75) fix this week, P3 (under 55) schedule. Overdue (the KEV due date has passed) is shown as information and adds no points.

Version status, from NVD's vulnerable version lines:

- affected: the installed version is inside a vulnerable range or equals a listed vulnerable version; banded by score.
- unknown: the data cannot settle it; banded by score and flagged for an analyst.
- not_listed: NVD names specific versions and this one is not among them; set aside as REVIEW (probably not affected, an analyst confirms).
- not_affected: the installed version is outside every vulnerable range; suppressed (score 0).

Scores, bands and version statuses are computed by code and reproduced in this brief unchanged.

Sources: CISA KEV https://www.cisa.gov/known-exploited-vulnerabilities-catalog , FIRST EPSS https://www.first.org/epss/ , NIST NVD https://nvd.nist.gov/

Draft for analyst review: not final until approved.

## Review notes (open issues)

- [data_warning] No embedded instructions were found in the feed data. (feed data)
- [data_warning] CVE-2026-104935 has an unusually long (six-digit) sequence number; verify the identifier against the official KEV/NVD record. (feed data)
- [data_warning] The NVD configuration for CVE-2026-59310 uses non-standard version notation ('exactly 8.0 (a)/(b)/(c)'), which prevented automated version comparison. (feed data)
