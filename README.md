# corp-sidi — Honeypot Compromise Investigation (Microsoft Sentinel + Defender for Endpoint)

Investigation of an intentionally exposed Azure honeypot (Windows 11 + MySQL 8.0) that was compromised along two separate paths within 24 hours, from first brute-force attempt to remediation.

> **Lab environment.** corp-sidi was a deliberately vulnerable VM in the LOG(N) Pacific Cyber Range Capstone. No production or personal data was involved. Passwords and other participants' data are redacted.

## Lab architecture

![Lab architecture](images/architecture.png)

The VM was exposed on RDP, SMB and MySQL. Two log pipelines fed the investigation: the MySQL general log through the Azure Monitor Agent (`MySQLAudit_CL`), and Defender for Endpoint device telemetry (`Device*` tables), plus the pre/post-breach investigation packages used for the DFIR report.

## Attack chain

![Attack chain](images/attack_chain.png)

## Key findings

- **RDP compromise.** After thousands of failed logons from the internet, an attacker guessed the password of a local admin account. A second IP then took over the same RDP session, which fits an access broker handing off to an operator.
- **Hidden backdoor account.** A batch script created a local admin (`mainsystem`) and hid it from the logon screen through `SpecialAccounts\Userlist`.
- **Defense evasion.** Defender real-time protection, cloud reporting and Smart App Control were turned off, and a Defender-disable `.reg` was imported.
- **Scanning attempt.** The attacker downloaded nmap, Npcap and a masscan GUI from a public GitHub repository, built a 248 KB target list (most likely from ipdeny.com country IP blocks) and launched masscan on port 3389. Correlating file, process and network telemetry showed the scan left no recorded results.
- **MySQL extortion attempt.** Separate automated bots logged in to the exposed MySQL server as `root` and created a database named `RECOVER_YOUR_DATA` six times, the signature of known MySQL extortion bots. No ransom note, table or data deletion was recorded in the available logs.
- **Detection, measured.** Of the two Sentinel rules deployed before the attack, one raised an incident 10 minutes after the first successful RDP logon; the MySQL rule fired only on a false positive, and its 24-hour suppression hid the real intrusions. Three improved rules were written and backtested against the incident.
- **Remediation, verified in the logs.** Both compromised accounts were deleted and a full Defender scan found no remaining threat. No attacker activity was seen in the following 24 hours.

## How the investigation was done

| Step | Data sources | What it answered |
| --- | --- | --- |
| Scoping | DeviceLogonEvents, MySQLAudit_CL | Which IPs attacked which service, and which ones succeeded |
| Host forensics | MDE investigation packages (pre/post breach) | Security log, prefetch, Defender logs, configuration deltas |
| Attack reconstruction | DeviceProcessEvents, DeviceFileEvents, DeviceRegistryEvents | Command lines, file hashes, registry changes, tool download sources |
| Network analysis | DeviceNetworkEvents (protocol inspections) | DNS and HTTP activity of the attacker session, scan traffic |
| Scope check | IOC sweep across the workspace | Same IPs hit other lab VMs: opportunistic, untargeted scanning |
| Remediation proof | DeviceEvents | Account deletions and full antivirus scan, with timestamps |
| Detection engineering | SecurityIncident, SecurityAlert, KQL analytics rules | What the deployed rules caught and missed; three improved rules, backtested against the incident |

## MITRE ATT&CK

| Tactic | Technique |
| --- | --- |
| Credential Access | T1110.001 Password Guessing |
| Initial Access / Persistence | T1078.003 Valid Accounts: Local Accounts |
| Lateral Movement | T1021.001 Remote Desktop Protocol |
| Persistence | T1136.001 Create Local Account, T1098.007 Additional Local Groups |
| Defense Evasion | T1564.002 Hidden Users, T1562.001 Disable or Modify Tools, T1112 Modify Registry |
| Command and Control | T1105 Ingress Tool Transfer |
| Discovery | T1046 Network Service Discovery |
| Persistence (tool side effect) | T1543.003 Windows Service, T1053.005 Scheduled Task |

## Analysis highlights

- **Counting MySQL logons correctly.** The MySQL general log writes a `Connect` line *before* authentication. Counting those lines as successes overstated the compromise, so successes were counted per thread ID with no matching `Access denied`.
- **Explaining a missing signal.** masscan sends raw packets through the Npcap driver, which most likely bypasses the network stack MDE monitors. An empty network result was therefore not treated as proof: the conclusion relies on the empty output files instead.
- **Separating the owner from the attacker.** The host firewall was turned off three minutes after the baseline. MDE telemetry attributed it to the owner's lab setup, not to the attacker.
- **Reconciling two sources.** The Security log and MDE disagree on failed-logon counts (85 vs 7 for one IP). Both reports explain why, and use the Security log as the reference for counts.

## Repository contents

| Path | Content |
| --- | --- |
| `reports/Incident_Report_corp-sidi.pdf` | Full incident report: timeline, IOCs with SHA256, root cause, response, detection rules (Europe/Paris time) |
| `reports/DFIR_corp-sidi.pdf` | Pre/post-breach comparison of the MDE investigation packages (UTC) |
| `queries/hunting_queries.kql` | Every KQL query used in the investigation, grouped by question |
| `images/architecture.png` | Lab architecture: exposure path and telemetry pipeline |
| `images/attack_chain.png` | Attack chain diagram |

## Skills demonstrated

Microsoft Sentinel · Microsoft Defender for Endpoint · KQL (joins, unions, `summarize`, `parse_json`, `extract`) · Windows event log analysis · DFIR baseline comparison · MITRE ATT&CK mapping · IOC extraction and enrichment · detection engineering and backtesting · incident reporting

## Author

**Sidi Ouattara** — junior cybersecurity analyst (SOC / blue team), CompTIA Security+.
