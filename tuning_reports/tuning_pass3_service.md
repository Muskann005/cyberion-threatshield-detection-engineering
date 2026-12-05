# Tuning Pass 3: Suspicious Windows Service Image Path (T1543.003)

**Rule:** windows_suspicious_service_installation.yml (v1.0 -> v1.1 -> v1.2)
**Date:** 2026-12-03
**Files:** tuning_reports/service_v1.0.yml, service_v1.1.yml, service_v1.2.yml

## Method
A benign service was created on a Windows host with sc.exe, using a cmd wrapper command line, and the resulting Service Control Manager Event ID 7045 was exported from the System log to evidence/rule13_benign_7045.evtx (one record, Record ID 11088, 2026-12-03 05:33:38 UTC).

SHA256 of rule13_benign_7045.evtx: 7D70BA78450D016D14BC301195ECA0F4C166C60C2731CE76DEDBC77D712001A0

Attack-side retention was tested against EVTX-ATTACK-SAMPLES, Lateral Movement\LM_Remote_Service02_7045.evtx (3 Event ID 7045 records: spoolfool, spoolsv, remotesvc).

Rules were evaluated with tuning_reports/match_rule_v2.py (python-evtx + PyYAML), which applies the selection, filter and condition logic to records of a given Event ID. It supports only the Sigma features these rules use and is not a full Sigma backend.

## Observed benign event (false positive)
- Service name: Lab Backup Helper (created as LabBackupSvc)
- Service File Name: cmd.exe /c C:\Windows\System32\timeout.exe /t 1
- Start type: demand start; account: LocalSystem
- Origin: lab-generated. A harmless cmd wrapper service was created to reproduce the pattern some installers and maintenance tasks use. It is not from a natural application install.

## Step 1: bug found in the original rule (v1.0 -> v1.1)
v1.0 matched ImagePath against the exact strings cmd.exe and calc.exe. It did not fire on the benign event above (0 matches), because the full path is a command line, not just cmd.exe. The same flaw would cause v1.0 to miss a malicious service installed as a cmd.exe /c command line. The attack samples hide this flaw, since their ImagePath is exactly cmd.exe or calc.exe, so v1.0 matched all 3.

Fix (v1.1): ImagePath changed to ImagePath|contains. This is a detection bug correction, kept separate from the tuning. After the fix the rule fires on the benign event, which is the observed false positive.

## Step 2: tuning (v1.1 -> v1.2)
Added filter_approved_wrapper, an exact match on the full approved command line (cmd.exe /c C:\Windows\System32\timeout.exe /t 1), with condition: selection and not filter_approved_wrapper. Status changed to test.

An exact match was chosen on purpose. A prefix or path-based filter (for example, anything starting with cmd.exe /c C:\Windows\System32\) would let an attacker append further commands after an approved-looking start and stay suppressed.

## Re-test results
| Version | Benign event (1 record) | Attack samples (3 records) |
|---|---|---|
| v1.0 | 0 matches | 3 matches |
| v1.1 | 1 match (false positive) | 3 matches |
| v1.2 | 0 matches | 3 matches |

The false positive is removed and all three attack services are still detected.

## Trade-off accepted
The filter suppresses only one exact command line. Any change to that command line, however small, alerts again, which is the safe direction for a high-severity rule. The residual risk is that an attacker who installs a service with this identical command line would be suppressed. That command only runs timeout.exe for one second, so it gives an attacker no useful execution unless timeout.exe itself is replaced, which requires tampering with a protected System32 binary. The cost of this narrow filter is maintenance: every approved wrapper needs its own allowlist entry, so it does not scale to large environments without a reviewed allowlist process.

## Limitations
- The benign event is lab-simulated, from one host and one record, so this shows the logic works but not production false-positive rates.
- The allowlisted command line is a lab stand-in; a production list would contain real, documented service wrappers.
- The substring match on cmd.exe and calc.exe is broad and may match unrelated paths that merely contain those names; this was not exercised by the available evidence.
- The attack dataset cannot reveal the v1.0 exact-match bug, so that finding rests on the lab event.
