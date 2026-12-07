from datetime import datetime
from pathlib import Path

REPORT_DIR = Path("tuning_reports")
REPORT_DIR.mkdir(exist_ok=True)

print("=" * 60)
print("CYBERION THREATSHIELD - TUNING REPORT GENERATOR")
print("=" * 60)

rule_number = input("Rule number (example: 04): ").strip()
rule_name = input("Rule title: ").strip()
rule_file = input("Rule YAML filename: ").strip()

print("\n--- 1. OBSERVED FALSE-POSITIVE EVIDENCE ---")
scenario = input("What legitimate activity caused the alert? ").strip()
event_source = input("Evidence source / EVTX filename: ").strip()
event_id = input("Event ID: ").strip()
record_id = input("Event Record ID (or N/A): ").strip()
event_time = input("Event timestamp (or N/A): ").strip()
original_match = input("Did the original rule match this event? (yes/no): ").strip().lower()

print("\n--- 2. TUNING LOGIC CHANGE ---")
old_logic = input("Original detection logic: ").strip()
new_logic = input("Exclusion or logic change made: ").strip()
benign_test = input("Was the benign event excluded after tuning? (yes/no/not tested): ").strip()
attack_test = input("Did a suspicious test event still trigger? (yes/no/not tested): ").strip()

print("\n--- 3. ACCEPTED TRADE-OFF ---")
tradeoff = input("What suspicious activity could this exclusion miss? ").strip()
limitations = input("Validation limitations: ").strip()

evidence_complete = all([
    scenario, event_source, event_id, old_logic, new_logic,
    tradeoff, original_match == "yes"
])

validation_pass = benign_test == "yes" and attack_test == "yes"

status = (
    "VALIDATION PASSED - REVIEW EVIDENCE"
    if evidence_complete and validation_pass
    else "DRAFT - EVIDENCE OR VALIDATION INCOMPLETE"
)

report = f"""# False-Positive Tuning Report - Rule {rule_number}

**Rule:** {rule_name}  
**Rule file:** `{rule_file}`  
**Generated:** {datetime.now().isoformat(timespec="seconds")}  
**Status:** {status}

## 1. Observed False-Positive Scenario

**Legitimate activity:** {scenario}

**Evidence source:** `{event_source}`  
**Event ID:** {event_id}  
**Record ID:** {record_id}  
**Timestamp:** {event_time}  
**Original rule matched the event:** {original_match}

Evidence must be retained with the project. Do not describe a synthetic test as an observed false positive.

## 2. Detection Logic Change

**Original logic:**

{old_logic}

**Tuning change:**

{new_logic}

**Benign event excluded after tuning:** {benign_test}  
**Suspicious event still detected:** {attack_test}

## 3. Accepted Trade-Off

{tradeoff}

## Validation Limitations

{limitations}

## Evidence Integrity

This report records the information supplied during generation.
It does not independently verify event files, rule execution, or SIEM results.
Synthetic tests must be identified as synthetic and cannot replace observed event evidence.
"""

output = REPORT_DIR / f"tuning_report_{rule_number}.md"
output.write_text(report, encoding="utf-8")

print("\n" + "=" * 60)
print("REPORT CREATED:", output)
print("STATUS:", status)
print("=" * 60)
