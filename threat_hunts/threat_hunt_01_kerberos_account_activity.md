# Threat Hunt 01: Suspicious Kerberos Account Activity

## 1. Hunt Overview

**Hunt type:** Hypothesis-driven threat hunt  
**Dataset:** `datasets/EVTX-ATTACK-SAMPLES/Credential Access/kerberos_pwd_spray_4771.evtx`  
**Host/domain context:** `THREEBEESCO.COM`  
**Observed source IP:** `172.16.66.1`  
**Event period:** 2020-07-22, approximately 20:29:27–20:29:36 UTC  
**Primary event IDs:** 1102, 4768, 4771  
**Assessment:** Suspicious Kerberos account enumeration and authentication activity; possible password spraying, not conclusively proven.

## 2. Hypothesis

A source host may be attempting to identify valid domain accounts and then authenticate against selected accounts using Kerberos.

The hunt looks for:
- Multiple failed Kerberos ticket requests for different account names from one source IP.
- Kerberos pre-authentication failures against selected accounts.
- Successful Kerberos ticket requests from the same source during the activity.
- Security audit-log clearing near the authentication activity.

## 3. Data Sources and Relevant Fields

The dataset contains Windows Security events.

| Event ID | Purpose | Relevant fields |
|---|---|---|
| 1102 | Security audit log cleared | Event timestamp |
| 4768 | Kerberos authentication ticket requested | TargetUserName, Status, IpAddress, IpPort, PreAuthType |
| 4771 | Kerberos pre-authentication failed | TargetUserName, Status, IpAddress, IpPort, PreAuthType |

## 4. Investigation Logic

Review Event IDs 4768 and 4771. Group failed requests by source IP and compare the number of distinct target account names. Examine successful requests from the same source and check for Event ID 1102 around the same period.

Important status-code interpretation:
- `0x00000006` in Event 4768: Kerberos client principal not found.
- `0x00000018` in Event 4771: Kerberos pre-authentication failed.
- `0x00000000` in Event 4768: successful ticket request.

A principal-not-found response is not the same as an incorrect-password response.

## 5. Findings

### 5.1 Kerberos ticket request failures

Seven Event ID 4768 failures were observed at approximately `20:29:36.414 UTC`.

All seven came from `172.16.66.1` and had status `0x00000006`.

Target account names:
- HD01
- admin
- svc-02
- HD02
- svc-01
- bob
- admin02

These requests indicate attempts involving multiple account names that the Kerberos service did not recognize.

### 5.2 Kerberos pre-authentication failures

Two Event ID 4771 failures followed at approximately `20:29:36.425 UTC`.

| Account | Source IP | Status | Source port |
|---|---|---|---|
| Administrator | 172.16.66.1 | 0x00000018 | 55967 |
| backdoor | 172.16.66.1 | 0x00000018 | 55968 |

Both events used pre-authentication type `2`.

These failures are consistent with invalid Kerberos pre-authentication credentials.

### 5.3 Successful ticket requests

Two successful Event ID 4768 requests for account `normal` were observed:

- `20:29:36.434698 UTC` from `172.16.66.1`, source port `55969`.
- `20:29:36.437702 UTC` from `::ffff:172.16.66.1`, source port `52559`.

The second address is the IPv4-mapped IPv6 representation of the same IPv4 address.

These events show successful ticket requests for `normal`. They do not establish that the account was compromised.

### 5.4 Security audit log clearing

Event ID 1102 occurred at `20:29:27.321770 UTC`, approximately nine seconds before the Kerberos request burst.

This is security-relevant context because clearing the Security audit log can reduce available investigation evidence. The event alone does not identify who cleared the log or prove that the same source performed the Kerberos activity.

## 6. Timeline

| Time (UTC) | Event | Observation |
|---|---|---|
| 20:29:27.321770 | 1102 | Security audit log cleared |
| 20:29:36.414 | 4768 | Seven failed requests for different account names from 172.16.66.1 |
| 20:29:36.425364 | 4771 | Administrator pre-authentication failure |
| 20:29:36.425838 | 4771 | backdoor pre-authentication failure |
| 20:29:36.434698 | 4768 | Successful ticket request for normal |
| 20:29:36.437702 | 4768 | Another successful ticket request for normal |

## 7. MITRE ATT&CK Mapping

| Technique | Name | Assessment |
|---|---|---|
| T1087.002 | Domain Account Discovery | Candidate mapping: multiple domain account names were submitted to the Kerberos service |
| T1110.003 | Password Spraying | Possible, but not confirmed by the available events |
| T1685.005 | Clear Windows Event Logs (formerly T1070.001) | Event 1102 observed; this technique is already represented in the project's detection rules |

The account-discovery mapping is a hunting hypothesis based on the observed account-name probing. The available logs do not reveal the exact tool or command used. T1087.002 is the technique this hunt targets: no detection rule covers it (coverage matrix, row 20), so the hunt addresses a gap that no existing rule handles.

## 8. Conclusion

**Hunt outcome: Confirmed (hypothesis supported). Suspicious account enumeration and authentication activity observed; password spraying not conclusively established.**

The dataset shows a concentrated burst of Kerberos requests from one source IP involving seven unrecognized account names, two pre-authentication failures, and two successful ticket requests for the `normal` account. A Security audit-log clearing event occurred approximately nine seconds before the request burst.

The pattern supports further investigation into domain account discovery and suspicious authentication activity. However, the evidence does not prove that a password-spraying tool was used, that one password was attempted against multiple accounts, or that the successful ticket requests resulted in account compromise.

## 9. Recommended Follow-up

1. Identify the device assigned to `172.16.66.1` and establish who was using it.
2. Review domain-controller and endpoint logs for activity before and after this time window.
3. Investigate the `normal` account's subsequent logons and activity.
4. Determine which account or process cleared the Security audit log.
5. Check for additional Kerberos failures involving the same source over a longer time window.
6. Correlate with endpoint process telemetry and network records where available.

## 10. Limitations

- This report is based on one supplied EVTX sample, not a complete production environment.
- The event sample does not contain the attempted password.
- The Security log-clearing event's actor is not identified in the extracted event data.
- Successful ticket requests do not independently prove successful interactive logon or compromise.
- The source IP is observed in the sample; its real-world owner or role has not been established.
- No SIEM or production detection execution is claimed.

## 11. Validation Record

The EVTX file was parsed locally using Python and `python-evtx`.

Observed event counts:
- Event ID 1102: 1
- Event ID 4768: 9
- Event ID 4771: 2

The timeline and field values in this report were extracted from the supplied dataset. This is a manual/custom Python evidence review, not a SIEM alert validation.
