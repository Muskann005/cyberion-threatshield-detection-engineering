# Cyberion ThreatShield: Detection Engineering and Threat Hunting

**Engagement code:** CDL-DET-V2 (Cyberion Defense Labs)
**Scope:** Sigma detection rules, ATT&CK coverage, threat hunts, incident case reports, response playbooks, IOC research and rule tuning, built on public Windows event-log samples and a small amount of lab telemetry. No application or live SIEM was built.

## Where each deliverable lives

| PRD deliverable | Location |
|---|---|
| Detection rule library (22 Sigma rule definitions across 19 YAML files) | `rules/` |
| Correlation rules (3) | `correlation_rules/` |
| ATT&CK coverage matrix | `coverage_matrix/mitre_attack_coverage_matrix.md` |
| Threat hunt reports (2) | `threat_hunts/` |
| Incident case reports (2) | `incident_reports/` |
| Incident response playbooks (3) | `playbooks/` |
| IOC research notes | `ioc_research/ioc_research_notes.md` |
| Rule tuning passes (3), versions and write-ups | `tuning_reports/` |
| Evidence for the tuning passes | `evidence/` |
| Executive summary | `documentation/executive_summary.md` |
| Methodology | `documentation/project_methodology.md` |
| Telemetry data dictionary | `documentation/telemetry_data_dictionary.md` |
| Severity rationale for every rule | `documentation/severity_rationale.md` |
| Per-rule test reports (15) and correlation test reports (3) | `documentation/` |
| Test, inspection and validation scripts | `documentation/*.py`, `tuning_reports/*.py` |

## Results at a glance

- 22 Sigma rule definitions across 19 YAML files, plus 3 correlation rules. The Sigma rule library passed pySigma validation with zero reported issues. Dataset-based testing evidence is documented separately.
- 22 ATT&CK techniques assessed: 14 covered by a tested rule, 8 gaps.
- 2 hypothesis-driven hunts and 2 incident case reports (both closed as true positive for suspicious behavior, with compromise not established).
- 3 playbooks, IOC notes and a plain-language executive summary.
- 3 rule-tuning passes: Run key persistence (T1547.001), PowerShell LSASS dump (Rule 06, T1003.001) and service installation (T1543.003). Each documents an observed benign event, the logic change, re-test results and the trade-off accepted.

## Reproducing the results

The EVTX sample dataset is not included in this repository.

1. Create a Python environment and install the tools used (tested versions: pySigma 2.1.1, sigma-cli 4.0.1, python-evtx 0.8.1, PyYAML 6.0.4).

        python -m venv .venv
        .venv\Scripts\activate
        pip install pysigma sigma-cli python-evtx pyyaml

2. Clone the public EVTX-ATTACK-SAMPLES repository into `datasets/EVTX-ATTACK-SAMPLES/`.

3. Validate all rules with pySigma.

        python documentation/validate_all_rules.py

4. Re-run an individual rule test. Each test script names its dataset file inside the script and prints matching records.

        python documentation/test_rule08.py

5. Re-run the tuning comparisons. The matcher reads the Sigma YAML, evaluates its selections and filter, and prints matches. Arguments are the rule file, the EVTX file and the Event ID.

        python tuning_reports/match_rule_v2.py tuning_reports/service_v1.2.yml evidence/rule13_benign_7045.evtx 7045

Each tuning report records the SHA256 hash of its evidence file.

## Data sources

- EVTX-ATTACK-SAMPLES: public Windows Event Log samples mapped to attack techniques (main source).
- Locally generated telemetry from a personal Windows host with Sysmon (SwiftOnSecurity configuration), used to capture benign events for the tuning passes.

## Limitations

- Testing used offline sample data and a single lab host. No production SIEM or live network was involved.
- The tuning evidence is small (two to three events per pass) and does not measure production false-positive rates.
- Two of the three benign tuning events were created in a lab to reproduce common behavior, and the reports say so.
- The local test scripts reimplement rule logic for most rules; the tuning matcher reads the YAML directly.
- Severity levels are analyst judgment and have not been calibrated against real alert volumes.
- See the coverage matrix for notes on the ATT&CK version used.
