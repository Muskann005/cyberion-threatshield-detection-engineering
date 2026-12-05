# Rule 05 Test Report — Windows Remote Management

- Rule file: `windows_sysmon_winrm_process.yml`
- ATT&CK technique: T1021.006 — Windows Remote Management
- Dataset: `LM_PowershellRemoting_sysmon_1_wsmprovhost.evtx`
- Log source: Sysmon Process Creation (Event ID 1)

## Test results

- YAML syntax validation: PASS
- Sample-logic test: PASS
- Total records inspected: 1
- Matching records: 1
- Parent process: `C:\Windows\System32\wsmprovhost.exe`
- Child process: `C:\Windows\System32\HOSTNAME.EXE`

## Detection condition

The rule matches process creation events where ParentImage ends with `\wsmprovhost.exe`.

## Assessment

The sample confirms that HOSTNAME.EXE was launched under a Windows Remote Management host process. This is evidence of process execution through WinRM, but does not independently establish malicious lateral movement.

## False positives

- Legitimate PowerShell remoting by system administrators
- Approved remote administration tools and scripts

## Limitations

This is a test against a public training dataset, not a live production environment. The test validates sample-matching logic, not full Sigma backend execution.

## Result

PASS — one matching event found.
