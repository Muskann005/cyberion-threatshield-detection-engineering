
# Correlation Rule 01 — Repeated LSASS Process Access

## 1. Rule Details

- **Rule title:** Repeated LSASS Process Access
- **Rule ID:** `25c0a8d1-7e43-4b92-a615-9f2d6c8e1047`
- **Rule name:** `repeated_lsass_access`
- **Rule type:** Event Count Correlation
- **MITRE ATT&CK:** T1003.001 — LSASS Memory
- **Severity:** Critical
- **Correlation window:** 1 minute
- **Threshold:** At least 2 matching events
- **Status:** Experimental

## 2. Objective

Detect repeated ProcDump or ProcDump64 access to the Local Security Authority Subsystem Service (LSASS) process within a one-minute window.

Repeated access to LSASS may indicate an attempt to obtain credentials from process memory.

## 3. Dataset

- **Dataset repository:** EVTX-ATTACK-SAMPLES
- **Dataset category:** Credential Access
- **Source file:** `sysmon_2x10_lsass_with_different_pid_RtlCreateProcessReflection.evtx`
- **Telemetry source:** Sysmon Event ID 10 — Process Access

## 4. Correlation Logic

The correlation rule references the individual detection rule:

`15b9d4e2-6c73-4a81-a520-8f3e7d9c1065`

Conditions:

- Source image ends with `procdump.exe` or `procdump64.exe`.
- Target image is `lsass.exe`.
- GrantedAccess equals `0x001fffff`.
- Group events by `Computer` and `TargetImage`.
- Count at least 2 matching events within 1 minute.

## 5. Test Results

| Test metric | Observed result |
|---|---|
| Total matching events | 3 |
| Grouping fields | Computer + TargetImage |
| Correlation window | 60 seconds |
| Required threshold | 2 events |
| Events in first matching window | 3 |
| Correlation result | PASS |

### Observed event timeline

- First event: `2020-07-07 21:51:39.204636 UTC`
- Second event: `2020-07-07 21:51:39.256632 UTC`
- Third event: `2020-07-07 21:51:39.262861 UTC`

All three events occurred within approximately 59 milliseconds.

## 6. Findings

The test identified three matching LSASS process-access events from the same computer and targeting the same LSASS image.

The event-count threshold of two was satisfied within the configured 60-second window.

The correlation test returned:

**PASS**

## 7. False Positive Considerations

Authorized system administrators or security tools may use ProcDump for legitimate troubleshooting and diagnostics.

Recommended tuning:

- Review the initiating process and user context.
- Validate whether ProcDump execution was authorized.
- Check for an approved diagnostic or incident-response activity.
- Avoid broad exclusions based only on the ProcDump filename.

## 8. Limitations

- Tested using a local Python correlation harness against the supplied EVTX sample.
- The individual Sigma rule was parsed and validated with pySigma.
- Correlation YAML parsing and rule-reference resolution were verified.
- No live SIEM execution or production telemetry validation was performed.

## 9. Conclusion

The repeated LSASS access correlation logic successfully detected three matching events within the configured one-minute window.

The test demonstrates that event-count correlation can identify repeated LSASS access activity beyond the individual-event detection.

**Final status: PASS — Local correlation test**
