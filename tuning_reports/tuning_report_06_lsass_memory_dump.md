# PRD 4.8 – Tuning Pass 2: Rule 06

## Rule
- File: windows_powershell_lsass_memory_dump.yml
- Title: PowerShell LSASS Memory Dump Attempt
- ATT&CK: T1003.001 – OS Credential Dumping: LSASS Memory

## 1. Observed benign false-positive scenario
On December 2, 2026, a PowerShell event-log search command was recorded in PowerShell Operational Event ID 4104.

- Event Record ID: 1364
- Time: 2026-12-02 11:32:45 AM
- Activity: Searching PowerShell logs for MiniDumpWriteDump and lsass indicators using Get-WinEvent.
- The command contained both strings monitored by the original rule.
- The activity was performed as part of authorized ThreatShield detection validation.

## 2. Original detection logic
The original rule matched Event ID 4104 script blocks containing both:
- MiniDumpWriteDump
- lsass

The observed analyst search therefore matched the original detection logic.

## 3. Logic change
Added the filter_analyst_search condition:
- ScriptBlockText contains Get-WinEvent
- ScriptBlockText contains -MaxEvents 300

Updated condition:
selection and not filter_analyst_search

This excludes the specific observed analyst log-search pattern.

## 4. Validation results
- YAML syntax validation: PASS
- Benign event Record ID 1364 found: PASS
- Original detection matches benign event: PASS
- Tuning exclusion matches benign event: PASS
- Benign event excluded: PASS
- Original attack sample Event ID 4104 records: 1
- Retained attack detections: 1
- Excluded attack records: 0
- Attack detection preserved: PASS

## 5. Trade-off accepted
The exclusion is based on command content rather than a verified script path or signed analyst tool. Because the filter matches text inside the script, which the script author controls, it can be bypassed deliberately: an attacker who knows the filter could include Get-WinEvent and -MaxEvents 300 in a comment and suppress the alert. This tuning is therefore valid as a lab example of reducing analyst-search noise, but a production version should instead require genuine dump-code indicators (for example Add-Type with DllImport, or OpenProcess) in the selection, rather than excluding by analyst-search strings.

The tuning is intentionally narrow, but it is not risk-free. The exclusion should be reviewed if analyst workflows change.

## 6. Evidence and limitations
The benign evidence is a locally observed PowerShell Operational event. The attack validation uses the project's EVTX-ATTACK-SAMPLES dataset.

The validation script evaluates the relevant rule conditions against these records. It does not constitute full Sigma backend execution or production SIEM validation.

## Conclusion
Rule 06 has one documented tuning pass with an observed benign event, an implemented Sigma logic change, an accepted trade-off, and successful benign-exclusion and attack-retention tests.

## Evidence file (added 2026-12-03)
The benign event described in section 1 was exported from the live PowerShell Operational log into the project repository so the benign-exclusion test can be reproduced.

- File: evidence/rule06_benign_4104.evtx
- Contents: one record, Event ID 4104, Event Record ID 1364, 2026-12-02 11:32:45 AM
- SHA256: 99AED74D8F50A2A54BB8A86B0FE831135300D3C4EDE330BCDDF01C94038A585A
- Export method: wevtutil epl with an EventRecordID=1364 query filter

The record contains the full ScriptBlockText of the analyst's Get-WinEvent search, plus the local username and hostname.


