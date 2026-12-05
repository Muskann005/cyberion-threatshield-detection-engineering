# Rule 11 — PowerShell Script Block Logging Disabled Test Report

## Detection
- Rule: PowerShell Script Block Logging Disabled
- Rule file: windows_sysmon_powershell_logging_disabled.yml
- MITRE ATT&CK: T1562.001 — Impair Defenses: Disable or Modify Tools
- Severity: High

## Dataset
- File: de_PsScriptBlockLogging_disabled_sysmon12_13.evtx
- Source: EVTX-ATTACK-SAMPLES
- Provider: Microsoft-Windows-Sysmon
- Event IDs: 12 and 13

## Test Results
- Total records inspected: 2
- Matching records: 2
- Result: PASS

## Observed Evidence

### Event 1
- Event ID: 13
- Event type: SetValue
- Process: C:\Windows\system32\reg.exe
- Registry value: EnableScriptBlockLogging
- Details: DWORD (0x00000000)

### Event 2
- Event ID: 12
- Event type: DeleteValue
- Process: C:\Windows\system32\reg.exe
- Registry value: EnableScriptBlockLogging
- Action: Registry value deleted

## Detection Logic
Detects registry changes to the PowerShell Script Block Logging policy when the value is set to zero or deleted.

## False Positive Considerations
- Authorized security policy changes
- Endpoint management tools modifying PowerShell logging settings
- Approved troubleshooting or system configuration

## Limitations
The events show changes to the logging policy. They do not independently establish who authorized the changes or whether other PowerShell logging mechanisms remained enabled.

## Conclusion
Both observed registry events matched the detection logic. Dataset test status: PASS.
