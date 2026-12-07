# Cyberion ThreatShield
## Project Methodology

**Project:** Detection Engineering & Threat Hunting Engagement  
**Project Code:** CDL-DET-V2  
**Version:** 1.0  
**Date:** 26 November 2026

---

## 1. Introduction

This document describes the methodology followed during the Cyberion ThreatShield detection engineering and threat hunting engagement.

The project follows a structured approach to understanding security telemetry, identifying suspicious behavior, developing detection logic, validating detections against available datasets, conducting threat hunts, documenting incidents, and recommending improvements.

The work is based on offline security event datasets. It does not represent a deployment in a live enterprise environment.

## 2. Project Workflow

The project follows these stages:

1. Dataset identification and selection.
2. Telemetry analysis and data dictionary preparation.
3. MITRE ATT&CK technique identification.
4. Sigma detection rule development.
5. Local detection testing and validation.
6. Correlation rule development.
7. Threat hunting investigations.
8. Incident case documentation.
9. Incident response playbook development.
10. IOC research and detection tuning.
11. Coverage assessment and final quality review.

## 3. Dataset Selection

The EVTX-ATTACK-SAMPLES repository was selected as the primary source of Windows security event data.

The repository contains Windows Event Log files representing different attack techniques and security-related behaviors.

The project environment contained 278 EVTX files.

Datasets were selected based on their relevance to the detection objectives and availability of useful event fields.

The analysis focused on three telemetry categories:

- Windows Security Auditing.
- Sysmon.
- PowerShell Operational Logging.

The selected samples were treated as controlled test evidence, not as proof of real-world compromise.

In addition, locally generated telemetry was produced on a personal Windows host instrumented with Sysmon (version 15.22, SwiftOnSecurity configuration). This is real log data from real system activity. It was used to capture benign events for the detection tuning passes (Section 13) and is stored in the evidence folder with SHA256 hashes recorded in the tuning reports.

## 4. Telemetry Analysis and Data Dictionary

The selected EVTX files were examined to understand their event structures and available fields.

The analysis examined fields observed across the selected EVTX samples. Field availability varied by sample; the following categories describe the analysis scope, not fields verified in every sample:

- Event IDs and event providers.
- Event timestamps.
- Computer and user information.
- Process names and command lines.
- Process GUIDs and parent process relationships.
- File and registry activity.
- Network connection details.
- PowerShell script block content.
- Security access and authentication information.

The findings were recorded in:

`documentation/telemetry_data_dictionary.md`

The data dictionary provides the telemetry source, relevant event information, observed fields, and limitations.

## 5. MITRE ATT&CK Technique Mapping

Relevant behaviors were mapped to MITRE ATT&CK techniques.

The mapping process considered:

- The behavior represented by the dataset.
- The event fields available to identify that behavior.
- The corresponding ATT&CK technique ID.
- The detection logic that could be developed.
- The strength and limitations of the available evidence.

The initial candidate techniques were recorded in:

`documentation/attack_technique_register.md`

The final coverage assessment was recorded in:

`coverage_matrix/mitre_attack_coverage_matrix.md`

A technique was marked Covered only when a corresponding detection rule had been tested. Partial or unavailable detection coverage was not presented as confirmed coverage.

## 6. Sigma Detection Rule Development

Sigma was used as the detection rule format.

Rules were developed using relevant event fields and suspicious behavior patterns found in the selected datasets.

The rule development process included:

1. Identifying the behavior to detect.
2. Selecting the relevant event source and Event ID.
3. Identifying useful fields.
4. Defining detection conditions.
5. Adding ATT&CK tags.
6. Assigning a severity level.
7. Documenting the detection rationale.
8. Considering possible false positives.

The project produced 15 Sigma detection rules under the `rules` directory.

Each rule includes its detection logic and relevant metadata.

## 7. Detection Rule Testing and Validation

The rules were tested against selected EVTX samples using a local Python-based testing approach.

The testing process involved:

- Reading the selected event records.
- Extracting relevant event fields.
- Applying the detection conditions.
- Comparing expected and observed matches.
- Recording test results.
- Documenting limitations and potential false positives.

The project also used pySigma for Sigma parsing and core validation.

The final validation script reported:

- 15 YAML rule files.
- 15 successfully parsed rules.
- 31 validators.
- Zero reported validation issues.

An earlier seven-rule audit was documented separately. The ATT&CK tag validator was excluded in that audit because of a local reference-data compatibility issue.

These results demonstrate local parsing, validation, and dataset-based testing. They do not demonstrate execution in a production SIEM or a Sigma backend.

## 8. Correlation Rule Development

Correlation rules were developed to identify suspicious activity involving multiple related events.

Three correlation scenarios were documented:

1. Repeated LSASS process access.
2. WMIC remote XSL execution sequence.
3. MSHTA execution followed by scheduled-task persistence activity.

The correlation approach considered event ordering, timestamps, host information, process relationships, and relevant file activity.

Custom Python tests were used to verify the observed event sequences and relationships in the selected datasets.

The reports distinguish between structural Sigma validation and additional checks performed by the custom Python tests. These checks should not be interpreted as full production SIEM correlation execution.

## 9. Threat Hunting Methodology

Two hypothesis-driven threat hunts were conducted.

### Hunt 1: Kerberos Account Activity

Dataset:

`kerberos_pwd_spray_4771.evtx`

The investigation examined Kerberos authentication events, account-related failures, successful ticket requests, and security log clearing.

The objective was to identify suspicious authentication patterns and possible account probing. The investigation also examined candidate domain account discovery behavior (ATT&CK T1087.002). This technique remains Not Covered in the coverage matrix because no tested detection rule addresses it. The available events support investigation of account probing but do not prove successful domain account enumeration.

The findings were documented in:

`threat_hunts/threat_hunt_01_kerberos_account_activity.md`

### Hunt 2: Active Directory RPC Discovery

Dataset:

`discovery_bloodhound.evtx`

The investigation examined network share access events and named-pipe activity involving SAMR, LSARPC, NETLOGON, and SRVSVC.

The objective was to identify suspicious domain-related discovery behavior.

The findings were documented in:

`threat_hunts/threat_hunt_02_active_directory_rpc_discovery.md`

The investigations distinguish observed event evidence from suspected attacker intent. They do not claim that a specific tool or successful compromise was proven when the available telemetry could not establish it.

## 10. Incident Case Documentation

Two incident case reports were prepared using the threat hunting findings.

Each report includes:

- Incident overview.
- Evidence and event timeline.
- Relevant event details.
- Root-cause assessment.
- MITRE ATT&CK mapping.
- Potential impact.
- Investigation findings.
- False-positive and closure considerations.
- Evidence limitations.

The reports are available under:

`incident_reports/`

Where independent corroborating evidence was unavailable, this limitation was explicitly documented rather than assumed.

## 11. Incident Response Playbooks

Three incident response playbooks were prepared:

1. Kerberos authentication activity.
2. Active Directory RPC activity.
3. Security log clearing.

Each playbook includes:

- Detection trigger.
- Initial investigation.
- Evidence collection.
- Containment recommendations.
- Eradication and recovery guidance.
- Stakeholder communication.
- Closure criteria.

The playbooks provide recommended response procedures. They do not represent automated SOAR workflows or actions executed against production systems.

## 12. IOC Research

IOC research was performed using indicators observed in the selected datasets.

The research notes include:

- IP addresses.
- Indicator context.
- Related event evidence.
- Internal versus public address classification.
- Potential operational use.
- Confidence and verification limitations.

The findings are recorded in:

`ioc_research/ioc_research_notes.md`

An observed indicator was not automatically classified as malicious. External reputation and threat-intelligence verification were identified as separate requirements where not completed.

## 13. Detection Tuning

Three detection tuning passes were completed and re-tested. Each has an observed benign event, a documented Sigma logic change and an accepted trade-off:

1. Registry Run key persistence (T1547.001), documented in tuning_reports/tuning_pass1_runkey.md.
2. PowerShell LSASS memory dump (Rule 06, T1003.001), documented in tuning_reports/tuning_report_06_lsass_memory_dump.md.
3. Suspicious service installation (T1543.003), documented in tuning_reports/tuning_pass3_service.md.

Each report records the observed event, the rule versions before and after tuning, re-test results against both the benign evidence and an attack sample, and the trade-off accepted.

The Run key and service passes use benign events generated in a personal lab, and the Rule 06 pass uses a benign event from our own analyst activity. Each report states the origin of its evidence.

Earlier draft tuning reports based on synthetic scenarios were superseded by the passes above and are not part of the final deliverables.

The tuning evidence is small (two to three events per pass), so it shows that the logic works but does not measure production false-positive rates.

The tuned versions of the three rules are the versions in the rules folder. For the Run key and service rules the original versions are preserved in tuning_reports; for Rule 06 the original logic is described in its report. Operational tuning and validation against additional real-world telemetry remain future work.
## 14. Tools and Technologies

The project used:

- Windows 11.
- PowerShell.
- Python 3.13.
- Python virtual environment.
- EVTX-ATTACK-SAMPLES.
- python-evtx.
- Sigma.
- pySigma.
- YAML.
- pandas.
- MITRE ATT&CK.
- Git.

A custom Python testing approach was used for local dataset analysis and validation.

## 15. Quality Assurance

Quality assurance included:

- Checking the existence of required project files.
- Reviewing telemetry fields and event evidence.
- Parsing Sigma YAML files.
- Running available Sigma core validators.
- Testing detection logic against selected datasets.
- Verifying correlation component references.
- Checking event ordering and time windows in custom tests.
- Reviewing ATT&CK technique mappings.
- Checking report consistency and documenting limitations.

Testing results were recorded in the documentation directory.

## 16. Project Limitations

The project was conducted using offline sample datasets.

The following limitations apply:

- No live enterprise telemetry was analyzed.
- No production SIEM was deployed.
- No automated SOAR integration was implemented.
- Detection performance in a real production environment was not measured.
- Some attack behaviors could not be conclusively established from the available event records.
- External IOC reputation checks were not completed for every indicator.
- Tuning evidence is limited to a small number of lab-generated or locally observed benign events and does not measure production false-positive rates.
- Custom correlation tests do not replace validation in a production correlation engine.

## 17. Future Improvements

Potential future improvements include:

- Testing detections against additional datasets.
- Converting selected rules into SIEM-specific query languages such as KQL or SPL.
- Validating correlation rules in a supported SIEM environment.
- Expanding threat hunting to additional ATT&CK techniques.
- Performing external IOC reputation research.
- Applying the tuning approach to the remaining rules and validating allowlists against larger benign datasets.
- Conducting controlled purple-team exercises.
- Measuring detection accuracy and false-positive rates using broader datasets.

## 18. Conclusion

Cyberion ThreatShield follows a structured detection engineering and threat hunting methodology.

The engagement combines telemetry analysis, MITRE ATT&CK mapping, Sigma rule development, local detection testing, event correlation, hypothesis-driven threat hunting, incident documentation, response playbooks, IOC research, and detection tuning.

The methodology emphasizes evidence-based conclusions, reproducible testing, clear documentation, and honest reporting of technical limitations.

The resulting deliverables provide a foundation for further detection engineering and security operations validation.

