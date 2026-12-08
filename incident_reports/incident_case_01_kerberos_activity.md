# Incident Case Report 01: Suspicious Kerberos Account Activity

## 1. Case Information

- **Case ID:** CDL-IR-001
- **Title:** Suspicious Kerberos Account Enumeration and Authentication Activity
- **Dataset:** `datasets/EVTX-ATTACK-SAMPLES/Credential Access/kerberos_pwd_spray_4771.evtx`
- **Domain:** THREEBEESCO.COM
- **Observed source IP:** 172.16.66.1
- **Date:** 2020-07-22
- **Severity:** High - provisional
- **Closure:** True Positive for suspicious authentication activity; compromise not established.

## 2. Executive Summary

The reviewed Windows Security event sample contains a concentrated burst of Kerberos authentication requests from `172.16.66.1`.

Seven Event ID 4768 failures targeted different account names with status `0x00000006`, followed by two Event ID 4771 pre-authentication failures for `Administrator` and `backdoor`. Two successful Event ID 4768 ticket requests for `normal` were also recorded.

A Security audit-log clearing event (1102) occurred approximately nine seconds before the authentication burst.

The evidence supports suspicious account probing and authentication activity. It does not establish that an account was compromised or that a password-spraying tool was used.

## 3. Evidence Sources

Primary source:
- Windows Security EVTX dataset: `kerberos_pwd_spray_4771.evtx`

Event types:
- 1102 - Security audit log cleared
- 4768 - Kerberos authentication ticket requested
- 4771 - Kerberos pre-authentication failed

The report is based on locally extracted EVTX records using Python and `python-evtx`.

## 4. Raw-Log Timeline

All timestamps are UTC.

| Timestamp | Event ID | Account / detail | Source | Result |
|---|---:|---|---|---|
| 20:29:27.321770 | 1102 | Security audit log cleared | Not present in extracted event data | Log cleared |
| 20:29:36.414 | 4768 | HD01, admin, svc-02, HD02, svc-01, bob, admin02 | 172.16.66.1 | Seven failures, status 0x00000006 |
| 20:29:36.425364 | 4771 | Administrator | 172.16.66.1 | Failure, status 0x00000018 |
| 20:29:36.425838 | 4771 | backdoor | 172.16.66.1 | Failure, status 0x00000018 |
| 20:29:36.434698 | 4768 | normal | 172.16.66.1 | Success, status 0x00000000 |
| 20:29:36.437702 | 4768 | normal | ::ffff:172.16.66.1 | Success, status 0x00000000 |

### Status interpretation

- `0x00000006`: Kerberos client principal not found.
- `0x00000018`: Kerberos pre-authentication failed.
- `0x00000000`: successful Kerberos ticket request.

The IPv4-mapped IPv6 address `::ffff:172.16.66.1` represents the same IPv4 address.

## 5. Investigation Findings

1. Seven different account names generated failed Kerberos ticket requests from one source IP.
2. Two additional accounts, `Administrator` and `backdoor`, generated pre-authentication failures.
3. The `normal` account had two successful ticket requests from the same source.
4. Security audit-log clearing occurred shortly before the authentication burst.
5. The available sample does not establish the identity of the source device or the process responsible.

## 6. Root-Cause Analysis

**Most likely activity:** Domain account probing followed by authentication attempts against selected account names.

The sequence is consistent with automated or scripted account discovery and authentication activity. However, the precise tool, operator, initial access method, and motivation cannot be determined from this dataset.

The audit-log clearing event may indicate an attempt to reduce available evidence, but a direct connection to the authentication activity has not been established.

**Root cause status:** Undetermined. Additional endpoint and domain-controller evidence is required.

## 7. MITRE ATT&CK Mapping

| Technique | Name | Evidence |
|---|---|---|
| T1087.002 | Domain Account Discovery | Multiple different account names submitted to the Kerberos service; candidate mapping |
| T1110.003 | Password Spraying | Possible authentication pattern, but same-password use is not demonstrated |
| T1685.005 | Clear Windows Event Logs (formerly T1070.001) | Event ID 1102 |

These are evidence-based candidate mappings. The available records do not prove every technique was successfully executed.

## 8. Impact Assessment

**Confirmed impact:**
- Security audit logging was cleared.
- Multiple account names were involved in failed Kerberos requests.
- Successful Kerberos ticket requests were recorded for `normal`.

**Not confirmed:**
- Unauthorized access to an account.
- Data access or exfiltration.
- Privilege escalation.
- Lateral movement.
- Successful compromise of the `normal` account.

Overall impact cannot be determined from this sample alone.

## 9. Corroboration

The inspected EVTX sample provides the primary evidence. No independent endpoint process log, network capture, identity-provider record, or second telemetry source has been supplied for this case.

Therefore, independent corroboration is unavailable.

Recommended corroboration:
- Domain-controller authentication records.
- Endpoint process-creation logs from `172.16.66.1`.
- Network connection records.
- Additional Security events for the affected accounts.

## 10. Closure Decision

**Classification: TRUE POSITIVE - suspicious authentication behavior observed.**

Justification:
- Multiple different account names were involved in a concentrated sequence of Kerberos failures.
- Two additional pre-authentication failures followed.
- The same source IP also generated successful ticket requests.
- A Security audit-log clearing event preceded the activity.

This classification confirms the suspicious behavior, not a successful compromise. The incident should remain subject to further investigation until the source host, account activity, and successful ticket requests are explained.

## 11. Recommended Response Actions

1. Identify the system assigned to `172.16.66.1`.
2. Investigate the source system's process and network activity.
3. Review subsequent logons and activity associated with `normal`.
4. Investigate the Security audit-log clearing event.
5. Review authentication activity for `Administrator` and `backdoor`.
6. Preserve available logs and escalate if unauthorized activity is confirmed.

## 12. Limitations

- One supplied EVTX sample was examined.
- Attempted passwords are not recorded in the inspected events.
- The source host and operator have not been identified.
- The successful ticket requests do not independently prove interactive logon or compromise.
- The audit-log clearing event's actor is unknown.
- No production SIEM or live incident-response execution is claimed.

## 13. Validation Record

Observed event counts:
- Event ID 1102: 1
- Event ID 4768: 9
- Event ID 4771: 2

The timeline and findings were extracted through local Python EVTX parsing. This is an evidence-based case study using a supplied lab dataset.
