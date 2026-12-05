# Cyberion ThreatShield
## Executive Summary

**Project:** Cyberion Defense Labs – Detection Engineering & Threat Hunting Engagement  
**Project Code:** CDL-DET-V2  
**Version:** 1.0  
**Date:** 26 November 2026  
**Framework:** MITRE ATT&CK Enterprise

---

## 1. Project Overview

Cyberion ThreatShield is a detection engineering and threat hunting project designed to identify, investigate, and document suspicious activity in Windows endpoint and security telemetry.

The project uses the EVTX-ATTACK-SAMPLES dataset to study security events, develop Sigma detection rules, test detection logic against selected event logs, correlate related activities, and investigate suspicious behavior.

The project follows a structured security operations approach involving telemetry analysis, detection engineering, threat hunting, incident investigation, incident response documentation, and detection tuning.

It is a research and practical detection engineering engagement, not a production SIEM or automated security application.

## 2. Problem Statement

Organizations generate large volumes of security events from Windows systems, endpoints, authentication services, and administrative activities.

Suspicious activities can be difficult to identify when individual events are investigated in isolation. Attackers may use legitimate Windows utilities, credential-access techniques, remote administration mechanisms, and persistence methods to carry out malicious operations.

The project addresses these challenges by:

- Identifying security-relevant telemetry.
- Developing detection rules for suspicious behavior.
- Correlating multiple related events.
- Investigating activity using threat-hunting hypotheses.
- Mapping observed behaviors to MITRE ATT&CK.
- Documenting incident response procedures.
- Identifying detection gaps and tuning opportunities.

## 3. Project Objectives

1. Examine multiple Windows telemetry sources.
2. Create a telemetry data dictionary.
3. Develop and test at least 15 Sigma detection rules.
4. Develop at least three correlation-style rules.
5. Map detection coverage to MITRE ATT&CK.
6. Conduct at least two hypothesis-driven threat hunts.
7. Prepare at least two incident case reports.
8. Develop incident response playbooks.
9. Research relevant indicators of compromise.
10. Document detection tuning opportunities.
11. Prepare technical documentation and a final presentation.

## 4. Telemetry Sources and Dataset

The project uses the EVTX-ATTACK-SAMPLES repository, which contains Windows Event Log samples representing different security behaviors.

Three primary telemetry source types were examined:

### 4.1 Windows Security Auditing

- Provider: Microsoft-Windows-Security-Auditing
- Channel: Security
- Example event: Event ID 4662
- Use: Investigating directory service access and DCSync-related activity.

### 4.2 Microsoft Sysmon

- Provider: Microsoft-Windows-Sysmon
- Relevant event types include:
  - Event ID 1 – Process creation
  - Event ID 3 – Network connection
  - Event ID 7 – Image loaded
  - Event ID 10 – Process access
  - Event ID 11 – File creation

Use: Investigating process execution, network activity, process access, and file creation.

### 4.3 PowerShell Operational Logging

- Provider: Microsoft-Windows-PowerShell
- Channel: Microsoft-Windows-PowerShell/Operational
- Example event: Event ID 4104
- Use: Investigating PowerShell script-block content, credential prompts, and potentially obfuscated commands.

A telemetry data dictionary records observed fields and their detection relevance.

## 5. Detection Engineering

### 5.1 Sigma Detection Rules

A total of 15 Sigma detection rules were developed.

The rules address behaviors including:

- DCSync-related directory service access.
- User Account Control bypass.
- Credential prompt harvesting.
- Remote WMIC execution.
- WinRM process execution.
- LSASS memory access.
- Windows security log clearing.
- Registry Run key persistence.
- Hidden local account creation.
- Startup folder modification.
- PowerShell logging impairment.
- Suspicious scheduled-task creation.
- Suspicious Windows service installation.
- Remote service control access.
- ProcDump-related LSASS access.

Each rule includes detection logic, relevant event fields, ATT&CK mapping, severity, and false-positive considerations.

Individual test reports document observed matches against selected EVTX samples.

### 5.2 Rule Validation

The project uses Python-based local testing and pySigma validation.

The all-rule validation script reports:

- Sigma YAML documents: 15
- Successfully parsed rules: 15
- Core validators used: 31
- Reported validation issues: 0

Individual rule test reports preserve the dataset-specific matching evidence.

An earlier seven-rule audit is also retained as historical validation evidence. In that audit, six rules passed 32 registered validators, while the seventh passed 31 validators with the ATT&CK tag validator excluded because of a local reference-data compatibility issue.

These results establish local parsing and validation, not production SIEM execution.

## 6. Correlation Engineering

Three correlation-style rules were developed.

### Correlation 1 – Repeated LSASS Access

Identifies repeated LSASS process-access activity within a defined time window.

The selected dataset contains three relevant Sysmon process-access events within 60 seconds.

### Correlation 2 – WMIC Remote XSL Sequence

Identifies an ordered sequence involving:

1. WMIC remote XSL execution.
2. XSL file creation.
3. WMIC network activity.
4. Child process execution.

The custom test verifies process relationships, event order, and the 60-second window.

### Correlation 3 – MSHTA Scheduled-Task Persistence

Identifies a sequence involving:

1. Remote MSHTA execution.
2. MSHTA network connection.
3. SCHTASKS scheduled-task creation.
4. Scheduled-task file creation.

The observed sequence completed within 1.943 seconds.

The custom Python test verifies process GUID relationships and task-file association. The Sigma correlation itself uses host-level grouping and does not independently enforce every relationship checked by the custom test.

All three correlation rules passed their documented local structural and dataset-based validation.

## 7. MITRE ATT&CK Coverage

The coverage matrix assesses 21 ATT&CK techniques across 10 tactics.

| Coverage metric | Result |
|---|---:|
| Techniques assessed | 21 |
| Covered | 14 |
| Partially Covered | 0 |
| Not Covered | 7 |
| Tactics represented | 10 |

A technique is marked Covered when a corresponding detection rule has been tested against a selected dataset.

The matrix also identifies detection gaps involving brute-force activity, command execution, obfuscation, account discovery, remote system discovery, and web-based command-and-control.

Coverage represents the scope of this project and its selected datasets, not comprehensive organizational security coverage.

## 8. Threat Hunting

Two hypothesis-driven threat hunts were completed.

### Hunt 1 – Kerberos Account Activity

Dataset: kerberos_pwd_spray_4771.evtx

The investigation examined Kerberos authentication events, including Event IDs 4768 and 4771, along with a Windows security log-clearing event.

The observed records included multiple account requests from the same source, failed pre-authentication events, and successful ticket requests.

The evidence supports suspicious account probing and authentication activity. It does not independently prove a successful password-spraying attack or account compromise.

### Hunt 2 – Active Directory RPC Discovery

Dataset: discovery_bloodhound.evtx

The investigation examined Windows Event ID 5145 records involving access to named pipes and administrative shares.

The records included access involving SAMR, LSARPC, NETLOGON, and SRVSVC.

The activity supports investigation of suspicious domain-related RPC access and possible Active Directory discovery. The records alone do not prove successful enumeration or the use of BloodHound.

## 9. Incident Case Reports

Two detailed incident case reports were prepared from the threat-hunting investigations.

Each report documents:

- Investigation context.
- Raw-event timeline.
- Suspicious behavior.
- Root-cause assessment.
- MITRE ATT&CK mapping.
- Potential impact.
- Evidence limitations.
- Classification and closure justification.

The reports distinguish suspicious behavior from confirmed compromise. Independent second-source corroboration was not available for the two cases and is documented as a limitation.

## 10. Incident Response Playbooks

Three incident response playbooks were developed:

1. Kerberos authentication activity.
2. Active Directory RPC activity.
3. Windows security log clearing.

Each playbook includes:

- Detection trigger.
- Investigation steps.
- Evidence collection.
- Containment recommendations.
- Eradication and recovery.
- Stakeholder communication.
- Closure criteria.

These playbooks provide documented response procedures rather than automated response execution.

## 11. IOC Research

IOC research notes document indicators observed during the investigations.

The notes include:

- 172.16.66.1
- 10.0.2.17
- 10.0.2.18
- 108.179.232.58

The addresses are documented with their relevant dataset context.

The research distinguishes private network addresses from the observed public destination address. No confirmed malicious file hashes or domains have been established in the current research.

An observed indicator is not automatically a confirmed malicious IOC.

## 12. Detection Tuning

Three detection tuning reports were prepared:

1. Windows security log clearing.
2. Scheduled-task creation.
3. Suspicious service installation.

The reports document potential false-positive scenarios, proposed logic changes, and trade-offs between detection coverage and noise.

The proposed tuning changes are recommendations. They have not been implemented and independently tested as final tuned production rules.

## 13. Tools and Technologies

| Technology | Project use |
|---|---|
| Python | Local testing and event analysis |
| Sigma | Detection rule definition |
| pySigma | Sigma parsing and validation |
| YAML | Detection rule configuration |
| PowerShell | Windows environment and investigation |
| EVTX-ATTACK-SAMPLES | Security event datasets |
| MITRE ATT&CK | Adversary technique classification |
| Sysmon | Endpoint telemetry |
| Windows Event Logs | Security event investigation |
| Git | Project version control |

## 14. Project Limitations

The project has the following limitations:

- Testing uses selected training EVTX datasets rather than live enterprise telemetry.
- Local Python tests do not establish production detection performance.
- No production SIEM deployment has been completed.
- Sigma backend conversion and execution are not established by the documented parser validation.
- Correlation rules require additional backend testing and tuning.
- False-positive rates in real environments have not been measured.
- IOC reputation has not been independently confirmed for every indicator.
- Proposed detection tuning changes require implementation and retesting.
- The incident case reports have limited independent corroboration.

These limitations are documented to distinguish demonstrated results from future work.

## 15. Future Improvements

Recommended next steps include:

1. Test Sigma rules using an appropriate backend.
2. Validate correlation behavior in a SIEM or equivalent detection platform.
3. Test against additional benign and malicious datasets.
4. Implement and retest proposed detection tuning.
5. Expand ATT&CK coverage for currently uncovered techniques.
6. Enrich IOC research using trusted threat intelligence sources.
7. Conduct additional threat hunts and investigations.
8. Develop a purple-team validation plan.

## 16. Conclusion

Cyberion ThreatShield demonstrates a structured detection engineering and threat hunting workflow using Windows security telemetry and selected EVTX datasets.

The project produced 15 Sigma detection rules, three correlation-style rules, an ATT&CK coverage assessment of 21 techniques across 10 tactics, two threat hunts, two incident case reports, three incident response playbooks, IOC research notes, and three detection tuning reports.

The work demonstrates practical experience in interpreting Windows telemetry, writing detection logic, validating rules locally, correlating related events, investigating suspicious behavior, and documenting incident response procedures.

The project provides a foundation for further detection engineering and SIEM-based validation.

---

**Project:** Cyberion ThreatShield  
**Project Code:** CDL-DET-V2  
**Document:** Executive Summary  
**Version:** 1.0  
**Status:** Project documentation draft
