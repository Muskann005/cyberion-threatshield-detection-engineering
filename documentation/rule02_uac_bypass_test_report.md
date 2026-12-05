# Sigma Rule Test Report — Rule 02

## Rule
- File: windows_sysmon_uac_bypass.yml
- ATT&CK: T1548.002
- Severity: High
- YAML validation: PASS
- Sample-logic test: PASS

## Dataset
- File: UACME_59_Sysmon.evtx
- Provider: Microsoft-Windows-Sysmon
- Event ID: 1 — Process Creation

## Test Results

| Metric | Result |
|---|---:|
| Total records | 7 |
| Matching records | 1 |
| Non-matching records | 6 |

## Matching Evidence
- Parent: Akagi_64.exe
- Child: Taskmgr.exe
- Process ID: 18404

## False Positives
- Authorized UACME security testing
- Approved administrative security testing

## Limitations
This rule detects the specific process relationship observed in the selected sample. Other UAC bypass methods may use different processes. The sample match does not independently prove a successful privilege escalation.

## Result
PASS — one matching process-creation event found in the selected sample.
