# Sigma Rule Test Report — Rule 01

## Rule
- File: windows_security_dcsync_4662.yml
- Title: Active Directory Replication Rights Access - Potential DCSync
- ATT&CK: T1003.006
- Severity: High
- Status: YAML validated; sample-logic test passed

## Test Dataset
- Dataset: EVTX-ATTACK-SAMPLES
- Sample: Credential Access/CA_DCSync_4662.evtx
- Event provider: Microsoft-Windows-Security-Auditing
- Event ID: 4662

## Test Results

| Metric | Result |
|---|---:|
| Total records inspected | 3 |
| Matching records | 3 |
| Non-matching records | 0 |
| Match rate in this sample | 100% |

Matching EventRecordIDs:
- 202791
- 202792
- 202793

Observed account: Administrator

## Detection Conditions
- EventID = 4662
- ObjectServer = DS
- AccessMask = 0x00000100
- Properties contains either of the selected AD replication GUIDs

## False Positive Considerations
Legitimate Active Directory replication and approved directory synchronization services may generate similar events. Validate the account, source host, permissions and expected replication activity before escalation.

## Limitations
This test evaluated the detection conditions using Python against one EVTX sample. It was not a full Sigma CLI or SIEM backend test. A match does not independently prove successful credential dumping or a confirmed incident.

## Result
PASS — all three records in the selected sample matched the implemented detection conditions.
