# Rule 06 Test Report: PowerShell LSASS Memory Dump Attempt

## Rule details
- File: windows_powershell_lsass_memory_dump.yml
- Rule name: PowerShell LSASS Memory Dump Attempt
- ATT&CK technique: T1003.001 — OS Credential Dumping: LSASS Memory
- Severity: Critical

## Dataset
- Source: EVTX-ATTACK-SAMPLES
- File: Credential Access/Powershell_4104_MiniDumpWriteDump_Lsass.evtx
- Log source: PowerShell Script Block Logging
- Event ID: 4104

## Test results
- YAML validation: PASS
- Event 4104 records examined: 1
- Matching records: 1
- Detection result: PASS

## Evidence
Record ID 4 contains:
- Get-Process lsass
- MiniDumpWriteDump
- MiniDumpWithFullMemory

These script-block indicators support detection of an LSASS memory-dumping attempt.

## Detection logic
The rule matches PowerShell Event ID 4104 when ScriptBlockText contains both:
- MiniDumpWriteDump
- lsass

## Severity rationale
Critical severity is justified because LSASS memory dumping can expose credentials and authentication material, potentially enabling account compromise and lateral movement.

## False-positive considerations
Potential legitimate matches include:
- Authorized incident response and forensic investigations
- Approved endpoint security diagnostics
- Controlled security testing

Validate the process owner, command context, host, and approved activity before classifying an alert as malicious.

## Testing scope
This test confirms the rule's matching logic against one actual Event ID 4104 record in the selected training dataset. It does not by itself establish full Sigma backend execution or a real-world incident.

## Conclusion
The rule matched the observed LSASS memory-dumping script block. Dataset test passed. Full Sigma parser and backend validation are tracked separately.
