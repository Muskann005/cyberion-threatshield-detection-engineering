# Telemetry Data Dictionary – EVTX-ATTACK-SAMPLES

## Source
Dataset: EVTX-ATTACK-SAMPLES
File: CA_DCSync_4662.evtx
Log Provider: Microsoft-Windows-Security-Auditing
Log Channel: Security
Event ID: 4662
Records inspected: 3

## Verified Fields

| Field | Observed value | Detection relevance |
|---|---|---|
| SubjectUserSid | S-1-5-21-738609754-2819869699-4189121830-500 | Identifies the account SID |
| SubjectUserName | Administrator | Identifies the account performing the operation |
| SubjectDomainName | insecurebank | Identifies the domain |
| SubjectLogonId | 0x00000000040c6511 | Correlates activity within a logon session |
| ObjectServer | DS | Indicates directory service activity |
| ObjectType | GUID value | Identifies the accessed object type |
| ObjectName | GUID value | Identifies the accessed object |
| OperationType | Object Access | Describes the operation |
| AccessMask | 0x00000100 | Identifies the requested access rights |
| Properties | Replication-related GUIDs | Helps identify DCSync-related permissions |
| EventRecordID | 202791–202793 | Identifies individual event records |
| Computer | DC1.insecurebank.local | Identifies the reporting host |
| TimeCreated | 2019-05-08 02:10:43.487217 UTC | Supports event timeline analysis |

## Initial Analysis

Three Event ID 4662 records were extracted successfully.
The records share the same subject account, logon ID, computer and timestamp.
The Properties field contains replication-related GUIDs associated with DCSync detection.

## Validation Notes

This analysis is based on one EVTX sample.
The sample is not sufficient by itself to establish a confirmed real-world incident.
Further testing and contextual investigation are required.

# Second Telemetry Sample – Sysmon

## Source
Dataset: EVTX-ATTACK-SAMPLES
File: UACME_59_Sysmon.evtx
Log Provider: Microsoft-Windows-Sysmon
Computer: LAPTOP-JU4M3I0E
Records inspected: 7

## Verified Event Types
| Event ID | Event type | Record count |
|---|---|---:|
| 1 | Process creation | 2 |
| 10 | Process access | 5 |

## Verified Fields
| Field | Detection relevance |
|---|---|
| UtcTime | Event timestamp |
| ProcessGuid | Identifies a process uniquely |
| ProcessId | Identifies a process |
| Image | Executable path |
| CommandLine | Process command and arguments |
| ParentImage | Parent executable path |
| ParentCommandLine | Parent process command |
| User | Account associated with process |
| IntegrityLevel | Process integrity context |
| Hashes | Supports executable identification |
| SourceImage | Process accessing another process |
| TargetImage | Process being accessed |
| SourceProcessId | ID of accessing process |
| TargetProcessId | ID of target process |
| GrantedAccess | Access rights requested or granted |
| CallTrace | Helps investigate process access |

## Initial Analysis
Seven records were extracted successfully.
The sample contains two process-creation events and five process-access events.
The records include process relationships and access information relevant to suspicious process activity and privilege-escalation investigations.

## Validation Notes
Fields listed above were observed in the sample.
Further investigation and testing are required before classifying activity as malicious.

## 3. PowerShell Script Block Logging

- Dataset: EVTX-ATTACK-SAMPLES
- Sample: phish_windows_credentials_powershell_scriptblockLog_4104.evtx
- Provider: Microsoft-Windows-PowerShell
- Event ID: 4104
- Records inspected: 2
- Channel: Microsoft-Windows-PowerShell/Operational
- Computer: MSEDGEWIN10

| Field | Observed value or detection relevance |
|---|---|
| MessageNumber | Script-block message sequence number |
| MessageTotal | Total number of messages in the script block |
| ScriptBlockText | PowerShell script content; inspect for suspicious or encoded commands |
| ScriptBlockId | Identifier for correlating script-block events |
| Path | Script path; empty in this observed event |

### Initial analysis
The inspected event contains Base64-encoded, Gzip-compressed content inside ScriptBlockText. This is relevant to investigating obfuscated PowerShell activity. The observation alone does not establish malicious execution or impact.

### Validation note
The fields above were observed in the selected EVTX record. Additional records should be examined before generalizing field availability or classifying the activity.


