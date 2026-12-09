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

## 4. File Hashes, Domains and Additional Network Indicators

Extracted with `documentation/extract_iocs.py` from the Sysmon samples used for the project's tests (Event ID 1 hashes and command lines, Event ID 3 network connections, Event ID 22 DNS queries). Samples without those event types, such as the Security-log datasets, produce no output.

### 4.1 File hashes

Every hash extracted belongs to a legitimate Windows system binary that the sample attacks abuse (living-off-the-land binaries). None is a malware hash and none should be used for blocking. Their value is baselining: confirming that a process with a system-binary name has the expected hash, which helps detect masquerading.

| Binary | SHA-256 | Dataset |
|---|---|---|
| lsass.exe | c41f0eca09cbcec776e807522c048a9e7a2d92cc3b4eccde2f8f6c42536ad094 | sysmon_rdrleakdiag_lsass_dump |
| rdrleakdiag.exe | d66e1ee7970598a5f34fd4b468b5b7705219e80a8a2784e7b18564831fca797c | sysmon_rdrleakdiag_lsass_dump |
| mshta.exe | 949485ba939953642714ae6831d7dcb261691cac7cbb8c1a9220333801f60820 | exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11; sysmon_mshta_sharpshooter_stageless_meterpreter |
| rundll32.exe | 3fa4912eb43fc304652d7b01f118589259861e2d628fa7c86193e54d5f987670 | exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11 |
| schtasks.exe | 15018d0093befabba8b927743191030d1f8c17bb97fdb48c2fc3eab20e2d4b3d | exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11 |
| cmd.exe | 17f746d82695fa9b35493b41859d39d786d32b23a9d2e00f4011dec7a02402ae | exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11; exec_wmic_xsl_internet_sysmon_3_1_11 |
| WMIC.exe | 132aa270790f56a7524cab968927ed5e1d91b9a26d4badcb24e450e7decc5f81 | exec_wmic_xsl_internet_sysmon_3_1_11 |
| WMIADAP.exe | be4838f4db23d56cf75730dd36451c5f0f2aca36b8a74844e7675dc5d5ad0c58 | exec_wmic_xsl_internet_sysmon_3_1_11 |
| dllhost.exe | f7ad4b09afb301ce46df695b22114331a57d52e6d4163ff74787bf68ccf44c78 | sysmon_mshta_sharpshooter_stageless_meterpreter |

SHA-1 values were also extracted and can be regenerated by re-running the script.

### 4.2 Domains

| Domain | Evidence | Context | Assessment |
|---|---|---|---|
| hotelesms.com | URL host in a process command line, exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx | Appears in the remote MSHTA and scheduled-task sample | Suspicious in the sample context; reputation unverified |
| a.uguu.se | URL host in a process command line, exec_wmic_xsl_internet_sysmon_3_1_11.evtx | Appears in the WMIC remote XSL sample | Suspicious in the sample context; reputation unverified |

Operational use: search DNS and proxy logs for lookups of these names and correlate hits with mshta.exe or wmic.exe process starts before blocking.

### 4.3 Additional public IP addresses

| Address | Evidence | Context |
|---|---|---|
| 105.73.6.105:80 | Sysmon Event ID 3 from mshta.exe and from WMIC.exe | The same address appears in two separate samples |
| 105.73.6.112:80 | Sysmon Event ID 3 from mshta.exe | Connection during the MSHTA sample |
| 45.76.12.27:443 | Sysmon Event ID 3 from WMIC.exe | Connection during the WMIC remote XSL sample |

108.179.232.58:443 is covered under IOC-04. A connection alone does not prove malicious ownership, and reputation has not been verified for any of these addresses.

## 5. Threat Intelligence Context

The indicators in this document are evidence-derived observations, not confirmed threat-intelligence verdicts.

Before assigning a malicious reputation:
- Check IP and domain indicators against reputable threat-intelligence sources.
- Record the source, lookup date, verdict, and confidence.
- Check whether the address belongs to a shared hosting, cloud, VPN, proxy, or legitimate service provider.
- Review historical context and the possibility of false positives.
- Do not infer attacker attribution from an IP address alone.

### Published references used for context

- MITRE ATT&CK, Mshta (T1218.005): https://attack.mitre.org/techniques/T1218/005/
- MITRE ATT&CK, XSL Script Processing (T1220), which describes the "Squiblytwo" WMIC technique: https://attack.mitre.org/techniques/T1220/
- Splunk Security Content, WMIC XSL Execution via URL: https://research.splunk.com/endpoint/787e9dd0-4328-11ec-a029-acde48001122/
- Elastic, Suspicious WMIC XSL Script Execution: https://www.elastic.co/guide/en/security/current/suspicious-wmic-xsl-script-execution.html
- Cyderes, How attackers turn mshta against you (scheduled-task persistence that fetches a remote payload with mshta.exe): https://cyderes.com/blog/how-attackers-turn-mshta-against-you

These sources describe the techniques the samples demonstrate. None names the specific hosts above, so no campaign attribution is made and host reputation remains unverified.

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
- Extracted hashes belong to legitimate Windows binaries, and the extracted domains and public IPs have no verified reputation. None is a confirmed malicious indicator.
- Event evidence does not independently establish attacker identity or successful compromise.

## 9. Related Project Evidence
- threat_hunts/threat_hunt_01_kerberos_account_activity.md
- threat_hunts/threat_hunt_02_active_directory_rpc_discovery.md
- incident_reports/incident_case_01_kerberos_activity.md
- incident_reports/incident_case_02_active_directory_rpc.md
- correlation_rules/mshta_scheduled_task_persistence.yml
