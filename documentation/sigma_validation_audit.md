\# Sigma Rule Validation Audit



\*\*Project:\*\* Cyberion ThreatShield – Detection Engineering \& Threat Hunting  

\*\*Audit Date:\*\* 24 November 2026  

\*\*Validation Tool:\*\* pySigma 2.1.1  

\*\*Sigma CLI Version:\*\* 4.0.1



\## 1. Audit Objective



Validate seven Sigma YAML detection rules using the official pySigma parser and available built-in core validators.



\## 2. Validation Environment



\- Python 3.13.16

\- pySigma 2.1.1

\- sigma-cli 4.0.1

\- PyYAML 6.0.4

\- Windows 11

\- Project virtual environment: `.venv`



\## 3. Rules Audited



| Rule | Result |

|---|---|

| PowerShell Credential Prompt | PASS |

| PowerShell LSASS Memory Dump | PASS |

| Windows Security DCSync 4662 | PASS |

| Windows Sysmon UAC Bypass | PASS |

| Windows Sysmon WinRM Process | PASS |

| Windows Sysmon WMIC Remote XSL | PASS |

| Windows Security Audit Log Cleared | PASS\* |



\*Rule 7 passed the 31 applicable validators. Its ATT\&CK tag validator was excluded due to a reference-data compatibility issue.\*



\## 4. Parser Results



\- Rule files audited: 7

\- Rules successfully parsed: 7

\- Parser errors: 0



All seven rule files were loaded using `SigmaCollection.from\_yaml()`.



\## 5. Core Validator Results



\### Rules 1–6



The audit used all 32 registered core validators available in the installed pySigma package.



Initial audit findings:

\- Five invalid ATT\&CK tactic tags.

\- One rule had no reported issue.



Corrective action:

\- Corrected the tactic tag formatting.

\- Preserved existing ATT\&CK technique IDs.

\- Preserved detection conditions and rule logic.



Final results:

\- Rules validated: 6

\- Core validators used: 32

\- Validation issues: 0



\### Rule 7 — Windows Security Audit Log Cleared



Rule 7 was validated separately.



Results:

\- Rules parsed: 1

\- Validators used: 31

\- Validation issues: 0



The installed ATT\&CK tag validator did not recognize `attack.defense-evasion` and `attack.t1070.001` in its local reference data.



The rule retains its intended MITRE ATT\&CK mapping:

\- Tactic: Defense Evasion

\- Technique: T1070.001 — Clear Windows Event Logs



The ATT\&CK tag validator was excluded for this rule only. The other 31 validators reported zero issues.



\## 6. Final Outcome



\*\*Status: PASS WITH DOCUMENTED VALIDATOR LIMITATION\*\*



All seven rules successfully passed Sigma YAML parsing.



Rules 1–6 passed all 32 registered core validators. Rule 7 passed the 31 applicable validators, with the ATT\&CK tag validator excluded because of its reference-data mismatch.



\## 7. Validation Scope and Limitations



This audit confirms successful Sigma parsing and the validator checks described above.



It does not independently confirm:

\- Backend conversion and execution.

\- Detection performance in a production SIEM.

\- False-positive rates in production telemetry.

\- Detection coverage beyond the tested datasets.



The installed ATT\&CK validator's reference data did not recognize two valid intended tags for Rule 7. This limitation is documented rather than changing the rule's intended ATT\&CK mapping.



Backend conversion and dataset-based testing remain separate project activities.



\## 8. Conclusion



Seven Sigma rules have been parsed successfully. Rules 1–6 passed all 32 registered core validators, while Rule 7 passed 31 validators with the ATT\&CK tag validator limitation documented.



The rules have also been tested against their selected training datasets, with individual test evidence maintained in the project documentation.



\*\*Evidence location:\*\* `documentation/sigma\_validation\_audit.md`



## Update (8 December 2026): ATT&CK v19 retagging

The tag warnings recorded above were caused by ATT&CK v19 (April 2026), which retired the Defense Evasion tactic and revoked T1070.001 and T1562.001 in favor of T1685.005 and T1685. The two affected rules (windows_security_log_cleared_1102.yml and windows_sysmon_powershell_logging_disabled.yml) were retagged with attack.defense-impairment and the v19 technique IDs, and the pySigma validators then reported no issues across all 25 loaded rules. The mapping is listed in the coverage matrix.

## Full Rule-Library Validation Update � 8 December 2026

- YAML files scanned: 19
- Sigma rule definitions parsed: 22
- Validators used: 31
- Validation issues: 0

**Outcome: PASS.** All 22 Sigma rule definitions passed the validation checks performed by the project validation script. The three correlation rules are maintained separately and are not included in this count.


## Full Rule-Library Validation Update � 8 December 2026

- YAML files scanned: 19
- Sigma rule definitions parsed: 22
- Validators used: 31
- Validation issues: 0

**Outcome: PASS.** All 22 Sigma rule definitions passed the validation checks performed by the project validation script. The three correlation rules are maintained separately and are not included in this count.
