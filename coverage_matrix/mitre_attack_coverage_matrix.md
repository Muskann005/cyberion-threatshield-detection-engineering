\# Cyberion ThreatShield â€“ MITRE ATT&CK Coverage Matrix



**Project:** Cyberion Defense Labs â€“ Detection Engineering & Threat Hunting  

**Project Code:** CDL-DET-V2  

**Framework:** MITRE ATT&CK Enterprise  

**Validation Method:** Local EVTX dataset testing and pySigma rule validation



\## 1. Objective



This matrix documents the mapping between Cyberion ThreatShield detection rules and MITRE ATT&CK techniques.



It identifies:

\- Techniques covered by tested detection rules.

\- Techniques requiring further detection development.

\- Gaps in current detection coverage.

\- Opportunities for future threat hunting and detection engineering.



\## 2. Coverage Status Definitions



| Status | Meaning |

|---|---|

| Covered | A corresponding detection rule has been tested against the selected dataset. |

| Partially Covered | Some relevant behavior is detected, but coverage is incomplete or requires further validation. |

| Not Covered | No tested detection rule currently provides coverage for the technique. |



\## 3. MITRE ATT&CK Coverage Matrix



| No. | ATT&CK Tactic | Technique ID | Technique Name | Detection Rule / Evidence | Status |

|---:|---|---|---|---|---|

| 1 | Credential Access | T1003.006 | OS Credential Dumping: DCSync | windows\_security\_dcsync\_4662.yml | Covered |

| 2 | Credential Access | T1003.001 | OS Credential Dumping: LSASS Memory | windows\_powershell\_lsass\_memory\_dump.yml; windows\_sysmon\_procdump\_lsass\_access.yml | Covered |

| 3 | Collection; Credential Access | T1056.002 | Input Capture: GUI Input Capture | windows\_powershell\_credential\_prompt.yml | Covered |

| 4 | Credential Access | T1110.001 | Brute Force: Password Guessing | No tested rule | Not Covered |

| 5 | Privilege Escalation | T1548.002 | Abuse Elevation Control Mechanism: Bypass User Account Control | windows\_sysmon\_uac\_bypass.yml | Covered |

| 6 | Execution | T1047 | Windows Management Instrumentation | windows\_sysmon\_wmic\_remote\_xsl.yml | Covered |

| 7 | Execution | T1059.001 | Command and Scripting Interpreter: PowerShell | No tested rule for this technique | Not Covered |

| 8 | Execution | T1059.003 | Command and Scripting Interpreter: Windows Command Shell | No tested rule for this technique | Not Covered |

| 9 | Defense Evasion | T1070.001 | Indicator Removal: Clear Windows Event Logs | windows\_security\_log\_cleared\_1102.yml | Covered |

| 10 | Defense Evasion | T1562.001 | Impair Defenses: Disable or Modify Tools | windows\_sysmon\_powershell\_logging\_disabled.yml | Covered |

| 11 | Stealth | T1218.005 | System Binary Proxy Execution: Mshta | Remote MSHTA URL execution component rule; correlation03 test | Covered |

| 12 | Defense Evasion | T1027 | Obfuscated Files or Information | No tested rule | Not Covered |

| 13 | Persistence | T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | windows\_sysmon\_registry\_run\_key\_persistence.yml; windows\_sysmon\_startup\_folder\_modification.yml | Covered |

| 14 | Persistence | T1136.001 | Create Account: Local Account | windows\_sysmon\_hidden\_local\_account.yml | Covered |

| 15 | Persistence | T1053.005 | Scheduled Task/Job: Scheduled Task | windows\_sysmon\_suspicious\_scheduled\_task.yml; MSHTA correlation components | Covered |

| 16 | Persistence | T1543.003 | Create or Modify System Process: Windows Service | windows\_suspicious\_service\_installation.yml | Covered |

| 17 | Lateral Movement | T1021.002 | Remote Services: SMB/Windows Admin Shares | windows\_security\_remote\_svcctl\_access.yml | Covered |

| 18 | Lateral Movement | T1021.006 | Remote Services: Windows Remote Management | windows\_sysmon\_winrm\_process.yml | Covered |

| 19 | Discovery | T1087.001 | Account Discovery: Local Account | No tested rule | Not Covered |
| 20 | Discovery | T1087.002 | Account Discovery: Domain Account | Hunt 01 — hunt evidence only; no tested detection rule | Not Covered |

| 21 | Discovery | T1018 | Remote System Discovery | No tested rule | Not Covered |

| 22 | Command and Control | T1071.001 | Application Layer Protocol: Web Protocols | No independently tested technique-specific rule | Not Covered |



\## 4. Coverage Summary



| Metric | Result |

|---|---:|

| Total techniques assessed | 22 |

| Covered | 14 |

| Partially Covered | 0 |

| Not Covered | 8 |

| ATT&CK tactics represented | 10 |



\## 5. Tactic Coverage

The matrix includes techniques from the following 10 ATT&CK tactics:

1. Collection
2. Credential Access
3. Privilege Escalation
4. Execution
5. Defense Evasion
6. Stealth
7. Persistence
8. Lateral Movement
9. Discovery
10. Command and Control

## 6. Detection Coverage Gaps



The following areas require additional detection engineering:



\- Password guessing and brute-force detection.

\- PowerShell and Windows command-shell execution monitoring.

\- File obfuscation detection.

\- Local account discovery.

\- Remote system discovery.

\- Web-based command-and-control detection.



These gaps can be addressed through additional telemetry analysis, Sigma rule development, and hypothesis-driven threat hunting.



\## 7. Validation Methodology



Coverage status was assigned using the following approach:



1\. Identify the relevant ATT&CK technique.

2\. Map the technique to an existing detection rule.

3\. Test the rule against the selected EVTX dataset.

4\. Record the observed matching events and test results.

5\. Assign the appropriate coverage status.



The detection rules were parsed and validated using pySigma. Local Python test scripts were used to evaluate matching behavior against the selected EVTX samples.



Correlation rules were also validated for their component references and structure.



This matrix does not represent live SIEM deployment or production detection coverage.



\## 8. Conclusion



Cyberion ThreatShield currently documents 21 ATT&CK techniques across ten tactics, with 14 techniques supported by tested detection rules.



The remaining seven techniques represent identified detection gaps and provide a basis for future detection engineering and threat hunting activities.



This matrix will be updated as additional detection rules are developed, tested, and validated.



\---



**Project:** Cyberion ThreatShield  

**Document:** MITRE ATT&CK Coverage Matrix  

**Version:** 1.1  

**Status:** Initial coverage assessment






