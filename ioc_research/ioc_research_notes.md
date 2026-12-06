# IOC Research Notes — Cyberion ThreatShield

## 1. Purpose
Document indicators of compromise (IOCs) and suspicious infrastructure observed in the selected EVTX lab datasets. Record their evidence source, context, confidence, and recommended operational use.

## 2. Indicator Summary

| Indicator | Type | Evidence source | Observed context | Assessment |
|---|---|---|---|---|
| 172.16.66.1 | Private IPv4 address | kerberos_pwd_spray_4771.evtx | Source address associated with multiple Kerberos authentication events | Suspicious activity source in lab |
| 10.0.2.17 | Private IPv4 address | discovery_bloodhound.evtx | Source address associated with repeated IPC$ and RPC named-pipe access | Suspicious discovery source in lab |
| 10.0.2.18 | Private IPv4 address | discovery_bloodhound.evtx | Source address associated with an IPC$ SAMR access event | Contextual indicator |
| 108.179.232.58 | Public IPv4 address | exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx | Network connection associated with the MSHTA and scheduled-task activity sequence | External network indicator; reputation not yet verified |

## 3. Indicator Details

### IOC-01: 172.16.66.1
- Type: IPv4 address
- Address scope: Private network
- Dataset: Credential Access/kerberos_pwd_spray_4771.evtx
- Evidence: Multiple Event ID 4768 and 4771 records.
- Context: Authentication failures involving several account names, followed by successful ticket-request events.
- Assessment: Suspicious authentication activity.
- Confidence: Medium for association with the observed activity; attacker identity and intent are unconfirmed.
- Operational use: Hunt for repeated Kerberos failures involving multiple accounts from the same source.
- Limitation: A private address is environment-specific and must not be treated as a globally malicious IOC.

### IOC-02: 10.0.2.17
- Type: IPv4 address
- Address scope: Private network
- Dataset: Discovery/discovery_bloodhound.evtx
- Evidence: Seven Event ID 5145 records associated with user01.
- Context: Access checks involving IPC$, SAMR, LSARPC, NETLOGON, and SRVSVC.
- Assessment: Suspicious domain-related RPC access.
- Confidence: Medium for the observed activity; successful enumeration is not established.
- Operational use: Investigate repeated RPC named-pipe access and correlate with endpoint process telemetry.
- Limitation: Private address; its meaning is restricted to the lab environment.

### IOC-03: 10.0.2.18
- Type: IPv4 address
- Address scope: Private network
- Dataset: Discovery/discovery_bloodhound.evtx
- Evidence: Event ID 5145 involving admin01 and IPC$/SAMR.
- Context: Domain-related RPC access.
- Assessment: Contextual indicator requiring additional investigation.
- Confidence: Low to medium.
- Operational use: Correlate with authentication, process creation, and other domain access events.
- Limitation: One observed event does not establish malicious activity.

### IOC-04: 108.179.232.58
- Type: Public IPv4 address
- Dataset: Execution/exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx
- Evidence: Sysmon Event ID 3 network connection during the MSHTA and scheduled-task activity sequence.
- Context: Connection to TCP port 443 during a sequence involving remote MSHTA execution and scheduled-task creation.
- Assessment: Suspicious external network indicator associated with the lab execution sequence.
- Confidence: Medium for association with the sequence; malicious ownership or reputation is unverified.
- Operational use: Enrich with approved threat-intelligence sources, DNS/proxy records, and endpoint telemetry before blocking.
- Limitation: A network connection to an IP address over port 443 does not independently prove malicious communication.

## 4. File Hashes and Domain Indicators

### File hashes
No confirmed malicious file hash has been extracted and validated from the evidence reviewed so far.

Required follow-up:
- Identify relevant executable or script files from the source datasets.
- Calculate SHA-256 hashes.
- Record the file path, filename, dataset, and associated event.
- Do not classify a hash as malicious without supporting evidence.

### Domains
No confirmed domain IOC has been extracted and validated in the reviewed evidence.

Required follow-up:
- Review relevant process command lines, DNS events, network events, and script contents.
- Record exact domain names only when present in the evidence.
- Separate observed domains from domains identified through external enrichment.

## 5. Threat Intelligence Context

The indicators in this document are evidence-derived observations, not confirmed threat-intelligence verdicts.

Before assigning a malicious reputation:
- Check IP and domain indicators against reputable threat-intelligence sources.
- Record the source, lookup date, verdict, and confidence.
- Check whether the address belongs to a shared hosting, cloud, VPN, proxy, or legitimate service provider.
- Review historical context and the possibility of false positives.
- Do not infer attacker attribution from an IP address alone.

## 6. IOC Operationalization

| Indicator type | Recommended detection or response |
|---|---|
| Private IP | Use only within the relevant lab or enterprise network context |
| Public IP | Enrich and validate before adding to a blocklist |
| File hash | Use SHA-256 for endpoint hunting and file reputation checks |
| Domain | Search DNS, proxy, firewall, and endpoint telemetry |
| Related event sequence | Correlate process, network, and persistence events |

Recommended monitoring:
- Repeated authentication failures from a common source.
- RPC named-pipe access across multiple domain resources.
- Remote MSHTA execution followed by outbound network activity.
- Scheduled-task creation following suspicious process execution.

## 7. Confidence and Handling
- High: independently corroborated by multiple reliable sources.
- Medium: supported by multiple relevant observations, but not independently confirmed.
- Low: limited or contextual evidence.

Do not automatically block indicators solely because they appear in a lab dataset. Validate ownership, business context, and current threat intelligence first.

## 8. Evidence Limitations
- The datasets are controlled attack-simulation samples.
- Private addresses are specific to the sample environment.
- External IP reputation has not yet been independently verified.
- No confirmed malicious file hashes or domains have been extracted.
- Event evidence does not independently establish attacker identity or successful compromise.

## 9. Related Project Evidence
- threat_hunts/threat_hunt_01_kerberos_account_activity.md
- threat_hunts/threat_hunt_02_active_directory_rpc_discovery.md
- incident_reports/incident_case_01_kerberos_activity.md
- incident_reports/incident_case_02_active_directory_rpc.md
- correlation_rules/mshta_scheduled_task_persistence.yml
