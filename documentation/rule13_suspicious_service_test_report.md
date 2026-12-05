# Rule 13 — Suspicious Windows Service Installation Test Report

## Detection
- Rule: Suspicious Windows Service Image Path
- Rule file: windows_suspicious_service_installation.yml
- MITRE ATT&CK: T1543.003 — Create or Modify System Process: Windows Service
- Severity: High

## Dataset
- File: LM_Remote_Service02_7045.evtx
- Source: EVTX-ATTACK-SAMPLES
- Provider: Service Control Manager
- Event ID: 7045

## Test Results
- Total records inspected: 3
- Matching records: 3
- Result: PASS

## Observed Evidence

### Event 1
- Service name: spoolfool
- Image path: cmd.exe
- Start type: auto start
- Account: LocalSystem

### Event 2
- Service name: spoolsv
- Image path: cmd.exe
- Start type: auto start
- Account: LocalSystem

### Event 3
- Service name: remotesvc
- Image path: calc.exe
- Start type: auto start
- Account: LocalSystem

## Detection Logic
Detects Windows Event ID 7045 when the configured ImagePath is cmd.exe or calc.exe.

## False Positive Considerations
- Authorized testing or troubleshooting services
- Legitimate custom services using unusual executable paths
- Approved administrative service installation

## Limitations
The event confirms service installation and its configured image path. It does not independently prove malicious intent or successful execution.

## Conclusion
All three observed service installation events matched the detection logic. Dataset test status: PASS.
