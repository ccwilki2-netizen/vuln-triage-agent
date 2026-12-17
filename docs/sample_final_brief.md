# Vulnerability intelligence brief: sample_inventory.csv

Approved by Sample Analyst on 2026-12-17 20:07 UTC. Run id: `20261217T200708Z-b3f4e5`.

Scope: inventory `sample_inventory.csv`, CISA KEV catalog 2026.12.17, offline feed data.

## Executive summary

- The analyst reviewed the top 10 of 60 active findings (P1-P3) by score: 9 approved, 1 rejected.
- Approved: P1 9, P2 0, P3 0.
- 2 approved findings needed analyst judgment; the answers are below.

## Fix now (P1)

| CVE | Asset | Score | Band | Why | Action |
|---|---|---|---|---|---|
| CVE-2025-22457 | LCU-003 Remote-access VPN gateway | 99.7 | P1 | Remote-access VPN gateway runs Ivanti Connect Secure 22.7R2.3, is internet-facing and has criticality 5 of 5. CISA lists CVE-2025-22457 as exploited in the wild. | Apply the vendor fix. KEV required action: Apply mitigations as set forth in the CISA instructions linked below. |
| CVE-2025-0282 | LCU-003 Remote-access VPN gateway | 98.5 | P1 | Remote-access VPN gateway runs Ivanti Connect Secure 22.7R2.3, is internet-facing and has criticality 5 of 5. CISA lists CVE-2025-0282 as exploited in the wild. | Apply the Ivanti fix this week, run the vendor integrity checker first, and limit the admin portal to the management network. (analyst edit) |
| CVE-2023-34362 | LCU-006 Partner file transfer | 95.9 | P1 | Partner file transfer runs Progress MOVEit Transfer 2023.0.1, is internet-facing and has criticality 4 of 5. CISA lists CVE-2023-34362 as exploited in the wild. | Apply the vendor fix. KEV required action: Apply updates per vendor instructions. |
| CVE-2024-40711 | LCU-013 Backup server | 89.3 | P1 | Backup server runs Veeam Backup & Replication 12.1.2.172, is internal and has criticality 5 of 5. CISA lists CVE-2024-40711 as exploited in the wild. | Apply the vendor fix. KEV required action: Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable. |
| CVE-2026-59310 | LCU-007 Virtualization manager | 87.4 | P1 | Virtualization manager runs VMware vCenter Server 8.0.2, is internal and has criticality 5 of 5. CISA lists CVE-2026-59310 as exploited in the wild. | Confirm the installed version against the vendor advisory, then act. KEV required action: Apply mitigations in accordance with vendor instructions, ensuring compliance with CISA’s BOD 26-04 Prioritizing Security Updates Based on Risk (see URL in Notes) guidance and CISA’s “Forensics Triage Requirements” (see URL in Notes). Follow applicable BOD 26-04 guidance for cloud services or discontinue use of the product if mitigations are unavailable. Stakeholders are responsible for evaluating each asset's internet exposure and ensuring adherence to BOD 26-04 patching guidelines. |
| CVE-2026-3055 | LCU-014 Online banking load balancer | 87.1 | P1 | Online banking load balancer runs Citrix NetScaler ADC 14.1-47.46, is internet-facing and has criticality 5 of 5. CISA lists CVE-2026-3055 as exploited in the wild. | Apply the vendor fix. KEV required action: Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable. |
| CVE-2026-104935 | LCU-003 Remote-access VPN gateway | 86.5 | P1 | Remote-access VPN gateway runs Ivanti Connect Secure 22.7R2.3, is internet-facing and has criticality 5 of 5. CISA lists CVE-2026-104935 as exploited in the wild. | Confirm the installed version against the vendor advisory, then act. KEV required action: Apply mitigations in accordance with vendor instructions, ensuring compliance with CISA’s BOD 26-04 Prioritizing Security Updates Based on Risk (see URL in Notes) guidance and CISA’s “Forensics Triage Requirements” (see URL in Notes). Follow applicable BOD 26-04 guidance for cloud services or discontinue use of the product if mitigations are unavailable. Stakeholders are responsible for evaluating each asset's internet exposure and ensuring adherence to BOD 26-04 patching guidelines. |
| CVE-2026-88771 | LCU-014 Online banking load balancer | 86.3 | P1 | Online banking load balancer runs Citrix NetScaler ADC 14.1-47.46, is internet-facing and has criticality 5 of 5. CISA lists CVE-2026-88771 as exploited in the wild. | Apply the vendor fix. KEV required action: Apply mitigations in accordance with vendor instructions, ensuring compliance with CISA’s BOD 26-04 Prioritizing Security Updates Based on Risk (see URL in Notes) guidance and CISA’s “Forensics Triage Requirements” (see URL in Notes). Follow applicable BOD 26-04 guidance for cloud services or discontinue use of the product if mitigations are unavailable. Stakeholders are responsible for evaluating each asset's internet exposure and ensuring adherence to BOD 26-04 patching guidelines. |
| CVE-2025-24813 | LCU-011 Loan application portal | 85.9 | P1 | Loan application portal runs Apache Tomcat 9.0.98, is internet-facing and has criticality 4 of 5. CISA lists CVE-2025-24813 as exploited in the wild. | Apply the vendor fix. KEV required action: Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for cloud services, or discontinue use of the product if mitigations are unavailable. |

## Analyst notes

- CVE-2025-0282 on LCU-003: VPN owner agreed to a Thursday night window.

## Needs analyst judgment

- CVE-2026-59310 on LCU-007: Check: version status unknown: 8.0.2 could not be compared with: exactly 8.0 (a); exactly 8.0 (b); exactly 8.0 (c)
  - Analyst's answer: The vendor advisory lists 8.0.2 among the affected builds: treat as affected.
- CVE-2026-104935 on LCU-003: Check: version status unknown: 22.7R2.3 could not be compared with: 25.1.0.0 <= v < 25.1.1.2; 25.1.2.0 <= v < 25.1.3.0
  - Analyst's answer: 22.7R2.3 is a different release line from the 25.1 ranges in NVD; the owner confirms with Ivanti by Friday.

## Rejected by the analyst

| CVE | Asset | Score | Band | Reason | By | When (UTC) |
|---|---|---|---|---|---|---|
| CVE-2024-21762 | LCU-001 HQ edge firewall | 96.8 | P1 | not applicable: version confirmed patched (FortiOS upgraded to 7.2.7 last week; inventory not yet updated) | Sample Analyst | 2026-12-17T20:07:09+00:00 |

## Set aside

- REVIEW: 15 (NVD names specific vulnerable versions and the installed one is not among them: probably not affected, an analyst confirms).
- Suppressed: 62 (the installed version is outside every vulnerable range in NVD).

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
