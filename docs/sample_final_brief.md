# Vulnerability intelligence brief: sample_inventory.csv

Approved by Sample Analyst on 2026-12-17 23:57 UTC. Run id: `20261217T235641Z-7e1e22`.

Scope: inventory `sample_inventory.csv`, CISA KEV catalog 2026.12.17, offline feed data.

## Executive summary

- The analyst reviewed the top 8 of 57 active findings (P1-P3) by score: 7 approved, 1 rejected.
- Approved: P1 7, P2 0, P3 0.
- 1 approved findings needed analyst judgment; the answers are below.

## Fix now (P1)

| CVE | Asset | Score | Band | Why | Action |
|---|---|---|---|---|---|
| CVE-2025-22457 | LCU-003 Remote-access VPN gateway | 99.7 | P1 | LCU-003 is the production remote-access VPN gateway, internet-facing and rated criticality 5 of 5. The KEV entry says a remote unauthenticated attacker can exploit a stack-based buffer overflow in Ivanti Connect Secure to achieve remote code execution, and it is known to be used in ransomware campaigns. The KEV due date of 2025-04-11 has passed. | Network Engineering should apply the mitigations in the CISA instructions linked from the KEV entry for CVE-2025-22457 right away, because installed version 22.7R2.3 is on the affected NVD line (exactly 22.7 r2.3). Because the device is internet-facing and exploited by ransomware actors, also check it for signs of compromise. Get the fixed release from Ivanti's advisory, since none is listed in this data. |
| CVE-2025-0282 | LCU-003 Remote-access VPN gateway | 98.5 | P1 | This is the same internet-facing, criticality-5 production VPN gateway (Ivanti Connect Secure 22.7R2.3). The KEV entry says a stack-based buffer overflow can lead to unauthenticated remote code execution, and it is known to be used in ransomware campaigns. The KEV due date of 2025-01-15 is well past. | Apply the Ivanti fix this week, run the vendor integrity checker first, and limit the admin portal to the management network. (analyst edit) |
| CVE-2023-34362 | LCU-006 Partner file transfer | 95.9 | P1 | LCU-006 is the production partner file transfer system, internet-facing and rated criticality 4 of 5. The KEV entry says a SQL injection in MOVEit Transfer lets an unauthenticated attacker access the database, read its structure and contents, and alter or delete data. It is known to be used in ransomware campaigns, and the KEV due date of 2023-06-23 is long past. | Apply updates per Progress's instructions. Installed version 2023.0.1 is in the NVD affected range 2023.0.0 <= v < 2023.0.2, so Integration Services should upgrade to a release outside that range as confirmed by the vendor advisory. Also review the system for signs of past compromise. |
| CVE-2024-40711 | LCU-013 Backup server | 89.3 | P1 | LCU-013 is the production backup server, rated criticality 5 of 5. It is not internet-facing, but it is a prime ransomware target. The KEV entry says a deserialization flaw lets an unauthenticated user perform remote code execution, it is known to be used in ransomware campaigns, and the KEV due date of 2024-11-07 has passed. | Apply mitigations per Veeam's instructions, or discontinue use of the product if mitigations are unavailable. Installed version 12.1.2.172 is in the NVD affected range 12.0.0.1420 <= v < 12.2.0.334, so Infrastructure should move to a release outside that range as confirmed by Veeam's advisory. Until then, restrict network access to the backup server. |
| CVE-2026-59310 | LCU-007 Virtualization manager | 87.4 | P1 | LCU-007 is the production virtualization manager (VMware vCenter), rated criticality 5 of 5. It is internal rather than internet-facing. The KEV entry says a path traversal flaw lets a threat actor with network access to vCenter execute arbitrary code, and it is known to be used in ransomware campaigns. | First confirm the exact vCenter build and update level for installed version 8.0.2, and compare it with the vendor advisory for CVE-2026-59310. The NVD entries list 8.0 update levels (a), (b) and (c), which code could not compare with 8.0.2. If the build is affected, apply mitigations per vendor instructions and the BOD 26-04 and Forensics Triage guidance cited in the KEV entry, or discontinue use if mitigations are unavailable. |
| CVE-2026-3055 | LCU-014 Online banking load balancer | 87.1 | P1 | LCU-014 is the production online banking load balancer (Citrix NetScaler ADC), internet-facing and rated criticality 5 of 5. The KEV entry says that when the device is configured as a SAML IdP, an out-of-bounds read leads to memory overread, which can expose sensitive memory contents. The KEV due date of 2026-04-02 has passed. | Apply mitigations per Citrix's instructions, follow applicable BOD 22-01 guidance, or discontinue use if mitigations are unavailable. Installed version 14.1-47.46 is in the NVD affected range 14.1 <= v < 14.1-60.58. Upgrade to a release outside that range as confirmed by Citrix, and check whether the appliance is configured as a SAML IdP. |
| CVE-2026-88771 | LCU-014 Online banking load balancer | 86.3 | P1 | This is the same internet-facing, criticality-5 production online banking load balancer. The KEV entry says an improper input validation flaw could let an unauthenticated attacker execute arbitrary commands on the NetScaler. | Apply mitigations per Citrix's instructions, following the BOD 26-04 and Forensics Triage guidance cited in the KEV entry, or discontinue use if mitigations are unavailable. Installed version 14.1-47.46 is in the NVD affected range 14.1 <= v < 14.1-73.37. A Citrix-confirmed release outside this range would also clear CVE-2026-3055. Plan this together with the CVE-2026-3055 work. |

## Analyst notes

- CVE-2025-0282 on LCU-003: VPN owner agreed to a Thursday night window.

## Needs analyst judgment

- CVE-2026-59310 on LCU-007: Version status is unknown: 8.0.2 could not be compared with the NVD entries exactly 8.0 (a), (b) and (c). Which exact vCenter 8.0 build and update level is installed, and is it covered by the vendor's fixed releases?
  - Analyst's answer: The vendor advisory lists 8.0.2 among the affected builds: treat as affected.

## Rejected by the analyst

| CVE | Asset | Score | Band | Reason | By | When (UTC) |
|---|---|---|---|---|---|---|
| CVE-2024-21762 | LCU-001 HQ edge firewall | 96.8 | P1 | not applicable: version confirmed patched (FortiOS upgraded to 7.2.7 last week; inventory not yet updated) | Sample Analyst | 2026-12-17T23:57:55+00:00 |

## Set aside

- REVIEW: 15 (NVD names specific vulnerable versions and the installed one is not among them: probably not affected, an analyst confirms).
- Suppressed: 65 (the installed version is outside every vulnerable range in NVD).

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

Final: approved by Sample Analyst.
