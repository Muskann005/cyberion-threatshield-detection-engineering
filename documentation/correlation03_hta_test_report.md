# Correlation Rule 3 - Remote HTA Execution and Scheduled-Task Persistence

## 1. Objective

Detect a sequence involving remote MSHTA execution, network activity, scheduled-task creation, and creation of the corresponding scheduled-task file.

## 2. Dataset

- Repository: EVTX-ATTACK-SAMPLES
- File: `Execution/exec_persist_rundll32_mshta_scheduledtask_sysmon_1_3_11.evtx`
- Host: IEWIN7
- Telemetry: Sysmon
- Observed behavior: Remote HTA execution and scheduled-task persistence

## 3. Correlation Logic

The local test identifies the following ordered activity:

1. MSHTA executes a remote HTTPS resource.
2. The same MSHTA process establishes a network connection.
3. MSHTA launches `schtasks.exe` to create the scheduled task `MSOFFICE_`.
4. Sysmon records creation of the corresponding task file.

The MSHTA network event is associated using its `ProcessGuid`. The `schtasks.exe` process is linked using `ParentProcessGuid`. The task-file event is associated using the host, task filename, and timestamp because it has a different `ProcessGuid`.

The Sigma correlation rule uses four component rules and the `temporal_ordered` correlation type. It groups events by `Computer` and applies a 60-second time window. The custom Python test performs additional checks for process GUID relationships and task-file association.

## 4. Observed Evidence

| Time (UTC) | Event | Activity |
|---|---|---|
| 15:32:57.867088 | Sysmon 1 | Remote MSHTA execution |
| 15:32:59.389278 | Sysmon 3 | MSHTA network connection to 108.179.232.58:443 |
| 15:32:59.769825 | Sysmon 1 | SCHTASKS creates MSOFFICE_ |
| 15:32:59.809883 | Sysmon 11 | Task file MSOFFICE_ created |

**MSHTA Process GUID:**

`{365abb72-1a29-5ce4-0000-001079f92101}`

**SCHTASKS ParentProcessGuid:**

`{365abb72-1a29-5ce4-0000-001079f92101}`

**Scheduled-task file:**

`C:\Windows\System32\Tasks\MSOFFICE_`

## 5. Test Result

**Status: PASS**

- Remote MSHTA execution: Detected
- MSHTA network connection: Detected
- Scheduled-task creation: Detected
- Scheduled-task file creation: Detected
- MSHTA process relationship: Verified
- Chronological event order: Verified
- Task-file correlation by host, filename, and timestamp: Verified
- 60-second overall correlation window: Verified
- Total sequence duration: 1.943 seconds

## 6. Sigma Validation

The correlation rule and its four component rules were successfully parsed and reference-validated using pySigma.

| Validation check | Result |
|---|---|
| YAML documents loaded | 5 |
| Total parsed rules | 5 |
| Correlation rules | 1 |
| Component references resolved | 4/4 |
| Correlation type | `temporal_ordered` |
| Grouping field | `Computer` |
| Time window | 60 seconds |
| Correlation condition | All four component rules required |

The four resolved component rules are:

1. `remote_mshta_execution`
2. `mshta_network_connection`
3. `mshta_schtasks_creation`
4. `windows_scheduled_task_file_creation`

This confirms successful pySigma parsing and reference resolution. It does not establish execution through a Sigma backend or SIEM.

## 7. False Positive Considerations

Legitimate software installers, administration scripts, and enterprise management tools may use MSHTA, network connections, or scheduled tasks.

Potential tuning considerations:

- Review the remote URL and destination IP.
- Validate the initiating user and parent process.
- Review the scheduled-task name and configured action.
- Consider approved scheduled tasks and known software deployment tools.
- Correlate the task-file creation with the preceding task creation event.

## 8. Validation and Limitations

The test was performed using a local Python correlation script against the supplied EVTX dataset.

The custom test verifies the observed event order and process relationships. The task-file event is correlated using host, task filename, and timestamp rather than a shared process GUID.

The Sigma correlation rule uses host-level grouping and a 60-second ordered sequence. It does not independently enforce the complete process GUID and task-filename relationships checked by the custom Python test. This distinction should be considered when deploying or tuning the rule.

This is dataset-based validation. It does not establish execution through a Sigma backend, live SIEM, or production environment.

## 9. Conclusion

The remote HTA execution and scheduled-task persistence sequence was successfully identified in the sample dataset.

Four events were verified in chronological order within 1.943 seconds. The four component rules and their correlation references also passed pySigma parsing and reference validation.

The evidence supports a multi-event detection approach for investigating remote script execution followed by scheduled-task persistence. Further backend testing and correlation tuning would be required before production deployment.