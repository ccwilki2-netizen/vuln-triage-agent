> Generated on 2026-12-17 by the real model (claude-opus-5-5) from the sample (fictional) inventory with `--offline --top 8`: 3 model calls, no revision needed, about 56 seconds, about $0.24. Nothing below was edited by hand: the model wrote the brief, and code appended the "Method and sources" section and the "not final" line.

# Vulnerability Intelligence Brief

**Date:** 2026-12-17  
**Scope:** Inventory `sample_inventory.csv` · CISA KEV catalog version 2026.12.17 · Run mode: offline

## Executive summary
- This brief covers **8 of 57 active findings**. All 8 are P1. Overall there are 33 P1, 21 P2 and 3 P3 active findings, so 25 P1, all 21 P2 and all 3 P3 findings are not detailed here.
- All 8 covered findings are on KEV and past their KEV due dates. Six are known to be used in ransomware campaigns.
- The most urgent assets are the internet-facing VPN gateway (LCU-003), the HQ edge firewall (LCU-001), the partner file transfer system (LCU-006) and the online banking load balancer (LCU-014). The backup server (LCU-013) also needs urgent work.
- One covered finding needs analyst judgment before action: CVE-2026-59310 on LCU-007, because its version status is unknown.
- Another 15 findings are set aside for REVIEW and 65 are suppressed.

## Fix now (P1)

| CVE | Asset | Score | Band | Why | Action |
|---|---|---|---|---|---|
| CVE-2025-22457 | LCU-003 Remote-access VPN gateway | 99.7 | P1 | Internet-facing production VPN gateway rated criticality 5. The flaw is a stack-based buffer overflow that allows unauthenticated remote code execution. It is used in ransomware campaigns. The KEV due date of 2025-04-11 has passed. | Network Engineering: apply the CISA-linked mitigations now. Installed version 22.7R2.3 is on the affected NVD line (exactly 22.7 r2.3). Check the device for compromise. Get the fixed release from Ivanti's advisory, because none is listed in this data. |
| CVE-2025-0282 | LCU-003 Remote-access VPN gateway | 98.5 | P1 | Same device. The flaw is a stack-based buffer overflow that allows unauthenticated remote code execution. It is used in ransomware campaigns. The KEV due date of 2025-01-15 is well past. | Follow the CISA instructions: run hunt activities, remediate if anything is found, and apply updates before returning the device to service. Combine this work with CVE-2025-22457 on LCU-003. Get the fixed release from Ivanti's advisory. |
| CVE-2024-21762 | LCU-001 HQ edge firewall | 96.8 | P1 | Internet-facing production firewall rated criticality 5. A FortiOS out-of-bound write allows unauthenticated code or command execution through crafted HTTP requests. It is used in ransomware campaigns. The KEV due date of 2024-02-16 has passed. | Apply Fortinet mitigations, or discontinue use if none are available. Installed version 7.2.6 is in the affected range 7.2.0 <= v < 7.2.7. Move to a release outside this range as confirmed by Fortinet. Check the firewall for compromise. |
| CVE-2023-34362 | LCU-006 Partner file transfer | 95.9 | P1 | Internet-facing production system rated criticality 4. A MOVEit Transfer SQL injection gives unauthenticated database access, including the ability to alter or delete data. It is used in ransomware campaigns. The KEV due date of 2023-06-23 is long past. | Integration Services: apply updates per Progress. Installed version 2023.0.1 is in the affected range 2023.0.0 <= v < 2023.0.2. Upgrade to a release outside this range as confirmed by the vendor. Review the system for past compromise. |
| CVE-2024-40711 | LCU-013 Backup server | 89.3 | P1 | Production backup server rated criticality 5. It is not internet-facing, but it is a prime ransomware target. A Veeam deserialization flaw allows unauthenticated remote code execution. It is used in ransomware campaigns. The KEV due date of 2024-11-07 has passed. | Infrastructure: apply Veeam mitigations, or discontinue use if none are available. Installed version 12.1.2.172 is in the affected range 12.0.0.1420 <= v < 12.2.0.334. Move to a release outside this range as confirmed by Veeam. Restrict network access to the server until then. |
| CVE-2026-59310 | LCU-007 Virtualization manager | 87.4 | P1 | Internal production vCenter rated criticality 5. A path traversal flaw allows arbitrary code execution by anyone with network access to vCenter. It is used in ransomware campaigns. **Version status: unknown.** | First confirm the exact vCenter build and update level for installed version 8.0.2 against the vendor advisory. If the build is affected, apply vendor mitigations together with the BOD 26-04 and Forensics Triage guidance, or discontinue use. |
| CVE-2026-3055 | LCU-014 Online banking load balancer | 87.1 | P1 | Internet-facing production NetScaler ADC rated criticality 5. When the device is configured as a SAML IdP, an out-of-bounds read can expose memory contents. The KEV due date of 2026-04-02 has passed. | Network Engineering: apply Citrix mitigations and follow applicable BOD 22-01 guidance, or discontinue use. Installed version 14.1-47.46 is in the affected range 14.1 <= v < 14.1-60.58. Upgrade to a release outside this range as confirmed by Citrix. Check whether the appliance is configured as a SAML IdP. |
| CVE-2026-88771 | LCU-014 Online banking load balancer | 86.3 | P1 | Same device. An improper input validation flaw could let an unauthenticated attacker execute arbitrary commands. | Apply Citrix mitigations with the BOD 26-04 and Forensics Triage guidance, or discontinue use. Installed version 14.1-47.46 is in the affected range 14.1 <= v < 14.1-73.37. A Citrix-confirmed release outside this range also clears CVE-2026-3055 on LCU-014, so plan the two together. |

## Needs analyst judgment
- **CVE-2026-59310 on LCU-007:** Version status is unknown: 8.0.2 could not be compared with the NVD entries exactly 8.0 (a), (b) and (c). Which exact vCenter 8.0 build and update level is installed, and is it covered by the vendor's fixed releases?

## Set aside
- **REVIEW: 15 findings.** For each, NVD names specific affected versions and the installed version is not among them. These are probably not affected, but an analyst should confirm.
- **Suppressed: 65 findings.** For each, the installed version is outside every vulnerable range listed in NVD.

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
