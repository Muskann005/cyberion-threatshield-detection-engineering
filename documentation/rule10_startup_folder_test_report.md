# Rule 10 — Startup Folder Registry Modification Test Report

## Detection
- Rule: Windows Startup Folder Registry Modification
- Rule file: windows_sysmon_startup_folder_modification.yml
- MITRE ATT&CK: T1547.001 — Registry Run Keys / Startup Folder
- Severity: High

## Dataset
- File: persistence_startup_UserShellStartup_Folder_Changed_sysmon_13.evtx
- Source: EVTX-ATTACK-SAMPLES
- Provider: Microsoft-Windows-Sysmon
- Event ID: 13

## Test Results
- Total records inspected: 1
- Matching records: 1
- Result: PASS

## Observed Evidence
- Process: C:\Windows\system32\reg.exe
- Event type: SetValue
- Registry path: HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders\startup
- Modified value: c:\programdata\StartupNewHomeAddress

## Detection Logic
Detects Sysmon Event ID 13 SetValue events where TargetObject contains User Shell Folders and ends with startup.

## False Positive Considerations
- Approved changes to user Startup folder configuration
- Legitimate profile migration
- Authorized endpoint management activity

## Limitations
The event confirms a registry value modification. It does not independently prove that a malicious executable was launched or persistence was successfully achieved.

## Conclusion
The detection logic matched the observed dataset event. Dataset test status: PASS.
