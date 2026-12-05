# Rule 14 — Remote Service Control Manager Access Test Report

## Detection
- Rule: Remote Service Control Manager Named Pipe Access
- Rule file: windows_security_remote_svcctl_access.yml
- MITRE ATT&CK: T1021.002 — SMB/Windows Admin Shares
- Severity: Medium

## Dataset
- File: LM_Remote_Service01_5145_svcctl.evtx
- Source: EVTX-ATTACK-SAMPLES
- Provider: Microsoft-Windows-Security-Auditing
- Event ID: 5145

## Test Results
- Total records inspected: 1
- Matching records: 1
- Result: PASS

## Observed Evidence
- Account: EXAMPLE\Administrator
- Source IP: 10.0.2.17
- Share: \\*\IPC$
- Relative target: svcctl
- Access mask: 0x0012019f

## Detection Logic
Detects Windows Security Event ID 5145 when ShareName ends with IPC$ and RelativeTargetName equals svcctl.

## False Positive Considerations
- Authorized remote service administration
- Legitimate endpoint management tools
- Approved remote system maintenance

## Limitations
The event confirms access to the Service Control Manager named pipe. It does not independently prove that a remote service was installed or executed.

## Conclusion
The detection logic matched the observed dataset event. Dataset test status: PASS.
