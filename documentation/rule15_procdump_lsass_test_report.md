# Rule 15 — ProcDump Access to LSASS Test Report

## Objective
Detect Sysmon process access events where ProcDump utilities access LSASS with extensive permissions.

## Dataset
- File: sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx
- Source: EVTX-ATTACK-SAMPLES
- Provider: Microsoft-Windows-Sysmon
- Event ID: 10

## MITRE ATT&CK
- Technique: T1003.001 — OS Credential Dumping: LSASS Memory
- Tactic: Credential Access

## Detection Logic
- EventID equals 10.
- TargetImage ends with `\lsass.exe`.
- SourceImage ends with `\procdump.exe` or `\procdump64.exe`.
- GrantedAccess equals `0x001fffff`.

## Test Results
- Total records inspected: 3
- Matching records: 3
- Result: PASS

## Observed Evidence
1. procdump.exe accessed lsass.exe; source PID 30256; target PID 908.
2. procdump64.exe accessed lsass.exe; source PID 28528; target PID 908.
3. procdump64.exe accessed lsass.exe; source PID 28528; target PID 30096.

## Severity
Critical. ProcDump access to LSASS with extensive permissions is a strong credential-dumping indicator.

## False Positives
- Authorized security assessments using Microsoft Sysinternals ProcDump.
- Approved endpoint troubleshooting or memory diagnostics.

## Limitations
This test confirms matching process-access events in the selected sample. It does not independently prove that a memory dump was successfully created or that credentials were extracted.
