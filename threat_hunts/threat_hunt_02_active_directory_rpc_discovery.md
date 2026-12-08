# Threat Hunt 02: Active Directory RPC Named-Pipe Discovery

## 1. Hunt Overview

**Hunt type:** Hypothesis-driven threat hunt  
**Dataset:** `datasets/EVTX-ATTACK-SAMPLES/Discovery/discovery_bloodhound.evtx`  
**Domain:** EXAMPLE  
**Primary event:** Windows Security Event ID 5145  
**Additional event:** Windows Security Event ID 1102  
**Assessment:** Suspicious domain-related named-pipe access requiring further investigation.

## 2. Hypothesis

A user or process may be accessing Windows domain-related RPC named pipes to discover account, domain, or network-share information.

The hunt examines:
- IPC$ access involving SAMR, LSARPC, NETLOGON, and SRVSVC.
- Repeated named-pipe access by the same account and source IP.
- The timing and sequence of these accesses.
- Security audit-log clearing in the surrounding period.

## 3. Data Source and Fields

The dataset contains Windows Security events.

| Event ID | Description | Fields examined |
|---|---|---|
| 5145 | Detailed network share access check | SubjectUserName, IpAddress, ShareName, RelativeTargetName, AccessMask, timestamp |
| 1102 | Security audit log cleared | timestamp |

Event 5145 records detailed share-access checks. Access to a named pipe is evidence of an access attempt, not proof that the requested enumeration succeeded.

## 4. Investigation Logic

Review Event ID 5145 for:
- `IPC$` share access.
- Named pipes such as `samr`, `lsarpc`, `NETLOGON`, and `srvsvc`.
- Repeated requests from the same source IP and account.
- Several related named-pipe accesses within a short time window.

Compare the activity with expected administrative behavior and legitimate domain-management tools.

## 5. Findings

### 5.1 Event counts

- Event ID 1102: 1
- Event ID 5145: 9

### 5.2 Account and source observations

**Account: admin01**
- Source IP: `10.0.2.18`
- Time: `2019-01-20 07:00:56.784849 UTC`
- Share: `IPC$`
- Named pipe: `samr`

**Account: user01**
- Source IP: `10.0.2.17`
- Seven Event ID 5145 records were observed.
- Named pipes accessed: `samr`, `lsarpc`, `NETLOGON`, and `srvsvc`.
- Activity occurred between `07:01:41.206379 UTC` and `07:02:45.550112 UTC`.

**Computer account: WIN-77LTAPHIQ1R$**
- Source IP: `fe80::79bf:8ee2:433c:2567`
- Time: `2019-01-20 07:01:20.972601 UTC`
- Share: `SYSVOL`
- Relative target: `\`

### 5.3 Detailed user01 activity

| Time (UTC) | Named pipe |
|---|---|
| 07:01:41.206379 | samr |
| 07:02:45.409321 | samr |
| 07:02:45.424917 | lsarpc |
| 07:02:45.440693 | NETLOGON |
| 07:02:45.472383 | samr |
| 07:02:45.503201 | samr |
| 07:02:45.550112 | srvsvc |

The rapid sequence of access checks across multiple domain-related RPC interfaces is suspicious and merits investigation.

### 5.4 Security audit log clearing

Event ID 1102 occurred at:

`2019-01-20 07:00:50.800224 UTC`

The first observed named-pipe access followed approximately six seconds later.

The event indicates that the Security audit log was cleared. The available extracted event data does not identify the actor responsible or establish that the clearing and subsequent named-pipe activity were performed by the same person or process.

## 6. MITRE ATT&CK Mapping

| Technique | Name | Assessment |
|---|---|---|
| T1087.002 | Domain Account Discovery | Candidate mapping: SAMR access may be associated with domain account discovery |
| T1069.002 | Domain Groups Discovery | Candidate mapping: domain-related RPC access may support group discovery |
| T1685.005 | Clear Windows Event Logs (formerly T1070.001) | Event ID 1102 observed; already represented in the project's detection rules |

The first two mappings are investigative hypotheses, not confirmed technique execution. The dataset records named-pipe access checks but does not contain the enumeration results. T1087.002 has no covering detection rule (coverage matrix, row 20).

## 7. Conclusion

**Hunt outcome: Confirmed (access pattern observed). Suspicious domain-related RPC access observed; successful account or group enumeration and malicious intent are not confirmed.**

The most notable sequence involves `user01` from `10.0.2.17`, accessing SAMR, LSARPC, NETLOGON, and SRVSVC through IPC$ within a short period.

This behavior is consistent with activity that may support Active Directory discovery. However, the logs do not establish which tool was used, whether enumeration succeeded, or whether the activity was malicious.

## 8. Recommended Follow-up

1. Identify the endpoint assigned to `10.0.2.17`.
2. Determine whether `user01` normally performs domain administration or discovery.
3. Correlate with process-creation telemetry for tools that access SAMR and LSARPC.
4. Review domain-controller logs for account and group enumeration activity.
5. Investigate the Event ID 1102 audit-log clearing event.
6. Compare the observed activity with approved administrative scripts and security assessment tools.

## 9. Limitations

- The report is based on one supplied EVTX sample.
- Event ID 5145 records access checks, not necessarily successful enumeration.
- No process command line or executable name is available in these records.
- The actor responsible for Event ID 1102 is not identified.
- The dataset does not establish that BloodHound was used.
- No production SIEM execution or live-environment validation is claimed.

## 10. Validation Record

The EVTX file was parsed locally using Python and `python-evtx`.

Observed:
- 1 Event ID 1102
- 9 Event ID 5145
- 7 named-pipe access records from `user01` at `10.0.2.17`

The report is based on manual/custom Python evidence extraction, not SIEM alert validation.
