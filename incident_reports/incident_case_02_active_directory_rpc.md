# Incident Case Report 02: Active Directory RPC Named-Pipe Activity

## 1. Case Information

- **Case ID:** CDL-IR-002
- **Title:** Suspicious Active Directory RPC Named-Pipe Access
- **Dataset:** `datasets/EVTX-ATTACK-SAMPLES/Discovery/discovery_bloodhound.evtx`
- **Domain:** EXAMPLE
- **Primary source:** 10.0.2.17
- **Date:** 2019-01-20
- **Severity:** Medium - provisional
- **Closure:** True Positive for suspicious domain-related access behavior; successful enumeration not confirmed.

## 2. Executive Summary

The supplied Windows Security EVTX sample contains nine Event ID 5145 records and one Event ID 1102 record.

The most notable activity involves account `user01` from `10.0.2.17`, which accessed several domain-related named pipes through the IPC$ share. These included SAMR, LSARPC, NETLOGON, and SRVSVC.

The activity is consistent with investigation or discovery of Active Directory information. A Security audit-log clearing event occurred approximately six seconds before the first observed named-pipe access.

The available evidence does not establish that BloodHound or another specific tool was used, nor does it prove that account or group enumeration succeeded.

## 3. Evidence Sources

Primary source:
- `datasets/EVTX-ATTACK-SAMPLES/Discovery/discovery_bloodhound.evtx`

Events reviewed:
- Event ID 5145: Detailed network share access check.
- Event ID 1102: Security audit log cleared.

The records were extracted locally using Python and `python-evtx`.

## 4. Raw-Log Timeline

All timestamps are UTC.

| Timestamp | Event ID | Account | Source | Activity |
|---|---:|---|---|---|
| 07:00:50.800224 | 1102 | Not available | Not available | Security audit log cleared |
| 07:00:56.784849 | 5145 | admin01 | 10.0.2.18 | IPC$ / SAMR |
| 07:01:20.972601 | 5145 | WIN-77LTAPHIQ1R$ | IPv6 link-local | SYSVOL access |
| 07:01:41.206379 | 5145 | user01 | 10.0.2.17 | IPC$ / SAMR |
| 07:02:45.409321 | 5145 | user01 | 10.0.2.17 | IPC$ / SAMR |
| 07:02:45.424917 | 5145 | user01 | 10.0.2.17 | IPC$ / LSARPC |
| 07:02:45.440693 | 5145 | user01 | 10.0.2.17 | IPC$ / NETLOGON |
| 07:02:45.472383 | 5145 | user01 | 10.0.2.17 | IPC$ / SAMR |
| 07:02:45.503201 | 5145 | user01 | 10.0.2.17 | IPC$ / SAMR |
| 07:02:45.550112 | 5145 | user01 | 10.0.2.17 | IPC$ / SRVSVC |

## 5. Investigation Findings

### 5.1 Activity from admin01

At `07:00:56.784849 UTC`, account `admin01` from `10.0.2.18` accessed the SAMR named pipe through IPC$.

This is relevant because SAMR provides interfaces used for Security Account Manager operations.

### 5.2 Activity from user01

Seven Event ID 5145 records were observed for `user01` from `10.0.2.17`.

The account accessed:
- SAMR
- LSARPC
- NETLOGON
- SRVSVC

Six of these records occurred within approximately 141 milliseconds at `07:02:45 UTC`.

This concentrated sequence of related named-pipe access checks is suspicious and warrants further investigation.

### 5.3 Computer account activity

Account `WIN-77LTAPHIQ1R$` accessed SYSVOL at `07:01:20.972601 UTC` from IPv6 link-local address `fe80::79bf:8ee2:433c:2567`.

This may represent normal domain-computer activity. The available record alone does not establish malicious behavior.

### 5.4 Security audit-log clearing

Event ID 1102 was observed at `07:00:50.800224 UTC`.

The first Event ID 5145 record followed approximately six seconds later.

The timing is noteworthy, but the available event data does not identify who cleared the log or establish a direct connection between the log clearing and subsequent RPC access.

## 6. Root-Cause Analysis

**Observed behavior:** Repeated access checks involving Active Directory-related RPC named pipes.

**Possible explanation:** A user or process may have been querying domain account, policy, or server information through Windows RPC interfaces.

The evidence is consistent with discovery activity, but it is insufficient to identify the tool, command, operator, or intent.

**Root-cause status:** Undetermined pending endpoint process telemetry and domain-controller log correlation.

## 7. MITRE ATT&CK Mapping

| Technique | Name | Evidence and confidence |
|---|---|---|
| T1087.002 | Domain Account Discovery | Candidate mapping based on SAMR access; successful enumeration is unconfirmed |
| T1069.002 | Domain Groups Discovery | Candidate mapping; group enumeration results are not present in the sample |
| T1685.005 | Clear Windows Event Logs (formerly T1070.001) | Event ID 1102 observed |

These mappings describe possible behaviors for investigation. They should not be treated as proof that all listed techniques were successfully executed.

## 8. Impact Assessment

**Confirmed observations:**
- Multiple domain-related named-pipe access checks.
- Repeated access by `user01` from `10.0.2.17`.
- A Security audit-log clearing event.

**Not confirmed:**
- Successful account enumeration.
- Successful group enumeration.
- Unauthorized access to domain resources.
- Privilege escalation.
- Lateral movement.
- Data theft or exfiltration.
- Compromise of the user01 account.

The impact cannot be determined from this dataset alone.

## 9. Corroboration

The supplied EVTX sample is the primary evidence.

No independent endpoint process logs, domain-controller LDAP/RPC records, network capture, or authentication telemetry were supplied for this case.

Independent corroboration is therefore unavailable.

Recommended additional evidence:
1. Sysmon Event ID 1 process creation records from `10.0.2.17`.
2. Domain-controller authentication and directory-service logs.
3. Endpoint security telemetry identifying RPC client processes.
4. Network records covering SMB and RPC traffic.
5. Administrative activity records for `user01` and `admin01`.

## 10. Closure Decision

**Classification: TRUE POSITIVE - suspicious domain-related RPC access observed.**

Justification:
- `user01` accessed multiple domain-related named pipes.
- Several access checks occurred in a concentrated sequence.
- The activity involved SAMR, LSARPC, NETLOGON, and SRVSVC.
- Security audit-log clearing was observed shortly before the access activity.

This classification applies to the suspicious behavior, not to confirmed malicious intent or successful compromise.

The case should remain subject to further investigation until the account owner, source endpoint, and process responsible for the activity are identified.

## 11. Recommended Response Actions

1. Identify the endpoint assigned to `10.0.2.17`.
2. Confirm whether `user01` was authorized to perform domain administration or discovery.
3. Review process-creation logs for RPC and directory-discovery utilities.
4. Examine domain-controller logs for successful account or group queries.
5. Investigate the Event ID 1102 log-clearing event.
6. Preserve available endpoint and network evidence.
7. Escalate if unauthorized discovery or access is confirmed.

## 12. Limitations

- One supplied EVTX dataset was examined.
- Event ID 5145 records share-access checks, not necessarily successful enumeration.
- No process names or command lines were present in the extracted records.
- The actor responsible for Event ID 1102 is unknown.
- The dataset does not prove that BloodHound was used.
- No production SIEM execution or live incident-response activity is claimed.

## 13. Validation Record

Locally extracted event counts:
- Event ID 1102: 1
- Event ID 5145: 9

The event timeline and account/source observations were obtained through Python EVTX parsing.

This case report is based on a supplied lab dataset and does not represent a confirmed production security incident.
