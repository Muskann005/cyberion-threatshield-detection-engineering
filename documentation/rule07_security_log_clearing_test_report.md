# Rule 07 — Windows Security Audit Log Cleared

## Detection Details
- Rule file: `windows_security_log_cleared_1102.yml`
- Technique: T1070.001 — Clear Windows Event Logs
- Tactic: Defense Evasion
- Event ID: 1102
- Provider: Microsoft-Windows-Eventlog
- Channel: Security
- Severity: High

## Dataset
- Dataset: EVTX-ATTACK-SAMPLES
- File: `Defense Evasion/DE_1102_security_log_cleared.evtx`
- Records inspected: 112

## Observed Evidence
- Matching records: 1
- Event ID: 1102
- Computer: PC01.example.corp
- Timestamp: 2019-03-19 23:35:07.524200 UTC
- Username: user01
- Domain: EXAMPLE
- Logon ID: 0x0000000000017dad
- Event Record ID: 452811

## Test Result
PASS — The detection condition matched the observed Event ID 1102 record.

## Detection Logic
The rule selects Windows Security events with EventID 1102.

## False Positive Considerations
- Authorized security log maintenance by administrators.
- Approved troubleshooting or system administration activity.

## Limitations
This test confirms a match against the supplied training dataset. It does not establish that the activity was malicious or demonstrate production deployment.
