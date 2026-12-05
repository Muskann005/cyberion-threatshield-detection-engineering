# Tuning Pass 1: Registry Run Key Persistence (T1547.001)

**Rule:** windows_sysmon_registry_run_key_persistence.yml (v1.0 -> v1.1)
**Date:** 2026-12-03
**Files:** tuning_reports/runkey_v1.0.yml, tuning_reports/runkey_v1.1.yml

## Method
Telemetry was generated on a Windows host running Sysmon v15.22 with the SwiftOnSecurity configuration (lab-generated, real system activity). Two Run key writes were produced and the two Event ID 13 records were exported from the Sysmon Operational log, filtered to the lab time window, to evidence/runkey_sysmon13.evtx. The full session export was not committed because it also contained unrelated activity such as process command lines and DNS queries.

SHA256 of runkey_sysmon13.evtx: 6B6B1285E7D33FAEE0E3E4B324080ED7F29A2A4A5C37CCDBD08C48DAD920D195

Rules were evaluated with tuning_reports/match_rule.py, a small Python script (python-evtx + PyYAML) that applies the selection, filter and condition logic of the rule to Sysmon Event ID 13 records. It supports only the Sigma features these rules use (contains, startswith, endswith, all, and/or/not).

## Observed events
| Time (UTC) | Image | Value written | Role |
|---|---|---|---|
| 2026-12-03 05:01:47 | C:\WINDOWS\system32\reg.exe | Run\LabBenignTest -> notepad.exe | True-positive sample (command-line Run key write, attacker-style) |
| 2026-12-03 05:05:08 | C:\Program Files\LabVendor\labupdater.exe | Run\LabVendorUpdater -> "C:\Program Files\LabVendor\labupdater.exe" --autostart | Observed false positive (lab-simulated vendor installer registering its own autostart) |

The false positive is lab-simulated: a renamed copy of powershell.exe placed in a Program Files vendor folder wrote its own Run entry, reproducing installer behavior. It is not from a natural application install.

## Change made (v1.0 -> v1.1)
- Matches `\CurrentVersion\Run\` and `\CurrentVersion\RunOnce\` explicitly instead of the loose substring `\CurrentVersion\Run`.
- Added filter_trusted_vendor: suppress only when BOTH the writing process (Image) and the registered value (Details) are under the same trusted vendor path.
- Logsource category changed to registry_set (the standard Sigma category for Sysmon Event ID 13); the redundant EventID field was removed. Status changed from experimental to test.

## Re-test result (evidence/runkey_sysmon13.evtx, 2 Event ID 13 records)
| Version | Matches | Detail |
|---|---|---|
| v1.0 | 2 | reg.exe event and labupdater.exe event |
| v1.1 | 1 | reg.exe event only; labupdater.exe suppressed |

The false positive is removed and the true-positive sample still fires.

## Trade-off accepted
The filter suppresses Run key writes only when the writing process and the registered value both reside under a trusted vendor path in C:\Program Files\, which is writable only by administrators. Requiring both conditions means an attacker cannot evade detection by naming a binary after a vendor, or by pointing a Run value at a trusted path from an untrusted process. The accepted risk is that an attacker with administrative rights who places a malicious binary inside an allowlisted vendor folder would no longer trigger this rule. This is mitigated by keeping the allowlist short and reviewed, and by pairing the rule with file-creation monitoring (Sysmon Event ID 11) for new executables written into those folders. The LabVendor path is a lab stand-in; a production allowlist would list specific vendor paths.

## Limitations
- Only two Event ID 13 records were available, so this shows the logic works but not production-scale false-positive rates.
- The false positive was simulated, not observed from a natural application install.

