# Correlation Rule 2 - WMIC Remote XSL Activity

## 1. Objective
Detect an ordered sequence of related events associated with WMIC remote XSL execution, including XSL file creation, network activity, and child process creation.

## 2. Dataset
- Repository: EVTX-ATTACK-SAMPLES
- File: `Execution/exec_wmic_xsl_internet_sysmon_3_1_11.evtx`
- Host: IEWIN7
- Telemetry: Sysmon
- Technique: T1047 - Windows Management Instrumentation

## 3. Correlation Logic
The correlation identifies the following ordered activity:

1. WMIC executes a remote XSL command.
2. The WMIC process creates an XSL file.
3. The WMIC process establishes a network connection.
4. WMIC launches a child process.

Events are associated using the WMIC Process GUID. The child process is linked using its ParentProcessGuid.

The sequence must occur in chronological order within a 60-second time window.

## 4. Observed Evidence

| Time (UTC) | Activity |
|---|---|
| 16:49:05.736570 | WMIC remote XSL execution |
| 16:49:07.731892 | XSL file creation |
| 16:49:08.208763 | WMIC network connection |
| 16:49:08.422098 | WMIC child process |
| 16:49:09.576626 | Second WMIC network connection |

WMIC Process GUID:

`{365abb72-cf01-5ce6-0000-00105da50c00}`

Child ParentProcessGuid:

`{365abb72-cf01-5ce6-0000-00105da50c00}`

## 5. Test Result

**Status: PASS**

The corrected local Python test verified the complete ordered sequence.

- Correlated candidate events: 5
- WMIC remote XSL execution: Detected
- XSL file creation: Detected
- WMIC network connections: 2 detected
- Child process creation: Detected
- Process GUID relationship: Verified
- Chronological event order: Verified
- 60-second correlation window: Verified
- Total duration of the verified four-event sequence: 2.686 seconds

## 6. False Positive Considerations

Legitimate administrative scripts may use WMIC, remote XSL resources, or create child processes.

Potential tuning considerations:
- Validate the remote URL and destination.
- Review the initiating user and parent process.
- Consider approved administrative tools and known management servers.
- Correlate with file creation and network activity before escalating.

## 7. Validation and Limitations

The test was performed using a local Python correlation script against the supplied EVTX dataset.

The test confirms that the four required event types occur in the expected chronological order and are linked through process GUID relationships.

The Sigma correlation YAML and its referenced component rules were separately parsed and reference-validated using pySigma.

This does not establish execution through a Sigma backend, live SIEM, or production environment.

## 8. Conclusion

The WMIC remote XSL activity sequence was successfully identified in the sample dataset.

The corrected test verified four events in chronological order, linked through the WMIC Process GUID and ParentProcessGuid, within 2.686 seconds.

This provides dataset-based evidence for a multi-event detection approach associated with MITRE ATT&CK technique T1047.
