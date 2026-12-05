# Week 1 — MITRE ATT&CK Technique Register

Project: Cyberion ThreatShield
Dataset: EVTX-ATTACK-SAMPLES
Status: Initial evidence review; mappings require final validation.

| No. | ATT&CK ID | Technique | Tactic | Sample file | Evidence observed | Relevant fields | Validation notes |
|---|---|---|---|---|---|---|---|
| 1 | T1003.006 | OS Credential Dumping: DCSync | Credential Access | Credential Access/CA_DCSync_4662.evtx | Three Security Event 4662 records with AD replication-related GUIDs | SubjectUserName, SubjectDomainName, ObjectType, Properties, AccessMask, EventRecordID | Consistent with DCSync-related replication activity. Administrator activity may be legitimate; the events alone do not prove successful credential dumping. |
| 2 | T1548.002 | Bypass User Account Control | Privilege Escalation | UACME_59_Sysmon.evtx | Akagi_64.exe launched Taskmgr.exe, followed by cmd.exe; both observed at High integrity | Image, CommandLine, ParentImage, User, IntegrityLevel, TargetImage, GrantedAccess | Consistent with UAC bypass activity. Validate the exact bypass method and process sequence before final rule mapping. |
| 3 | T1056.002 | Input Capture: GUI Input Capture | Collection, Credential Access | Credential Access/phish_windows_credentials_powershell_scriptblockLog_4104.evtx | PowerShell script displays a Windows Security-style credential prompt and collects entered credentials | ScriptBlockText, Path, EventID | Strong evidence of credential-prompt harvesting behavior. The separate Base64/Gzip script block also supports investigation of obfuscated PowerShell. |
| 4 | T1021.006 | Remote Services: Windows Remote Management | Lateral Movement | Lateral Movement/LM_PowershellRemoting_sysmon_1_wsmprovhost.evtx | HOSTNAME.EXE launched with wsmprovhost.exe as its parent | Image, CommandLine, ParentImage, User, ProcessGuid, UtcTime | Consistent with a process launched in a WinRM session. A single process event does not prove malicious lateral movement. |
| 5 | T1047 | Windows Management Instrumentation | Execution | Execution/exec_wmic_xsl_internet_sysmon_3_1_11.evtx | WMIC executed a remote XSL format command; related DLL load, file creation, network connections and child cmd.exe observed | Image, CommandLine, ParentImage, ImageLoaded, TargetFilename, DestinationIp, DestinationPort, ProcessGuid | Strong evidence of suspicious WMIC/XSL execution. Correlate events using ProcessGuid and timestamps; investigate external destinations. |

## Week 1 evidence summary

- Three telemetry source types inspected:
  1. Windows Security Auditing — Event ID 4662.
  2. Microsoft Sysmon — Event IDs 1, 3, 7, 10 and 11.
  3. Microsoft PowerShell Operational — Event ID 4104.
- Five candidate ATT&CK techniques identified.
- Actual EVTX event fields inspected.
- Initial detection-relevant fields recorded.
- Technique mappings remain subject to validation before rule development.

## Next validation tasks

1. Verify each ATT&CK technique ID and tactic against the MITRE ATT&CK knowledge base.
2. Record the exact dataset sample paths and evidence references.
3. Create detection hypotheses and prioritize techniques for Sigma rule development.
4. Preserve false-positive considerations during rule testing.

Note: Candidate selection and sample inspection do not count as completed Sigma rules or validated detections.

## Official MITRE ATT&CK Mapping Validation

Validation source: Official MITRE ATT&CK Enterprise technique pages.
Validation date: 2026-11-23.

| ATT&CK ID | Official technique | Official tactic | Validation result |
|---|---|---|---|
| T1003.006 | OS Credential Dumping: DCSync | Credential Access | Technique mapping confirmed; sample evidence does not prove successful credential dumping. |
| T1548.002 | Abuse Elevation Control Mechanism: Bypass User Account Control | Privilege Escalation | Mapping is consistent with the UACME sample; exact bypass method needs further validation. |
| T1056.002 | Input Capture: GUI Input Capture | Collection, Credential Access | Mapping confirmed by the fake Windows credential prompt and credential collection logic. |
| T1021.006 | Remote Services: Windows Remote Management | Lateral Movement | Mapping is plausible; wsmprovhost.exe parentage alone is insufficient to prove malicious remote access. |
| T1047 | Windows Management Instrumentation | Execution | Mapping is consistent with the WMIC command and related process, file and network events. |

### Official references

- T1003.006: https://attack.mitre.org/techniques/T1003/006/
- T1548.002: https://attack.mitre.org/techniques/T1548/002/
- T1056.002: https://attack.mitre.org/techniques/T1056/002/
- T1021.006: https://attack.mitre.org/techniques/T1021/006/
- T1047: https://attack.mitre.org/techniques/T1047/

Validation note: Technique mapping, sample evidence and detection confidence are separate assessments. Do not treat a technique mapping as proof of a confirmed intrusion.

