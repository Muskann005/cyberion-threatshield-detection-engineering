# IR Playbook 03: Windows Security Log Clearing and Defense Evasion

## 1. Purpose
Provide a structured response process for investigating Windows Security audit log clearing and determining whether it was part of unauthorized defense evasion.

## 2. Trigger Conditions
Start this playbook when:
- Windows Security Event ID 1102 is detected.
- Security logs are cleared unexpectedly or outside an approved maintenance window.
- Log clearing occurs near suspicious authentication, process execution, or privilege-related activity.
- Additional telemetry indicates attempts to disable or impair security monitoring.

Event ID 1102 records that the Security audit log was cleared. It does not, by itself, prove malicious intent.

## 3. Investigation

### Step 1: Preserve available evidence
- Record the Event ID 1102 timestamp and affected host.
- Export remaining Security, System, and Application logs.
- Preserve relevant endpoint and centralized logging records.
- Record the account and other event details included in the 1102 record.
- Calculate hashes of exported evidence where possible.
- Check whether centralized log collection retained records from before the clearing event.

### Step 2: Establish context
Review:
- Event ID 1102: Security audit log cleared.
- Event ID 4719: System audit policy changed.
- Event ID 1100: Event logging service shut down.
- Event ID 1101: Audit events dropped by the transport.
- Event ID 4688: Process creation, where enabled.
- Sysmon Event ID 1: Process creation, where available.
- Sysmon Event ID 12, 13, and 14: Registry activity, where relevant.

Determine:
- Which account performed the action, if recorded.
- Whether the action was expected and authorized.
- Whether log clearing occurred during maintenance.
- Whether other security controls were disabled or modified.
- Whether suspicious activity occurred immediately before or after the event.

### Step 3: Correlate independent evidence
Where available:
- Compare centralized SIEM records with local event logs.
- Review endpoint detection and response telemetry.
- Examine domain controller and authentication logs.
- Review administrative activity and change-management records.
- Check backup and log-forwarding systems for preserved evidence.

Do not assume missing local events indicate that an attack occurred. Establish what evidence is available and what is missing.

### Step 4: Establish scope and classification
Identify affected hosts, accounts, time windows, and security controls.

Classify the activity as:
- Confirmed malicious: additional evidence establishes unauthorized log clearing or defense evasion.
- Suspicious / needs further investigation: unexpected clearing occurred but intent is unconfirmed.
- Benign positive: approved maintenance or administration explains the action.
- False positive: detection logic incorrectly identified an unrelated event.

## 4. Containment
If malicious activity is confirmed and containment is authorized:
- Isolate affected endpoints when justified.
- Restrict compromised administrative accounts.
- Preserve centralized and remote logging sources.
- Prevent further unauthorized changes to audit policy.
- Increase monitoring of affected systems and privileged accounts.
- Coordinate containment with the incident response lead and system owners.

Avoid deleting or modifying evidence during containment.

## 5. Eradication and Recovery
- Remove unauthorized tools and persistence mechanisms.
- Investigate whether attackers modified audit policies or disabled security controls.
- Restore approved audit policies and event forwarding configurations.
- Reset credentials where compromise is established.
- Re-enable and verify endpoint and centralized monitoring.
- Confirm that new Security events are being generated and collected.
- Review whether missing historical evidence can be recovered from backups or remote collectors.

## 6. Stakeholder Communications
Notify:
- Security operations: event details, evidence preservation, and investigation status.
- IT / Windows administrators: affected systems and audit-policy restoration.
- Incident response lead: severity, scope, and containment decisions.
- Compliance or audit teams: potential evidence-retention impact.
- Management and legal/privacy teams: where organizational policy or reporting requirements apply.

Clearly communicate confirmed facts, uncertainty, evidence gaps, and operational impact.

## 7. Closure Criteria
Close the incident when:
- The reason for log clearing has been investigated.
- The activity has been classified and documented.
- Relevant evidence has been preserved.
- Audit policy and centralized logging are restored and verified.
- Required containment and recovery actions are complete.
- Remaining risks and monitoring requirements are documented.
- The incident owner approves closure.

## 8. Evidence and Lessons Learned
Retain:
- Event ID 1102 and related event records.
- Host, account, timestamps, and audit-policy details.
- Centralized logging and endpoint telemetry.
- Investigation timeline and classification.
- Containment and recovery actions.
- Evidence gaps and recommendations.

Review whether log forwarding, retention, access controls, and alerting need improvement.

## 9. Lab Evidence Reference
Related project evidence:
- Threat hunt: `threat_hunt_01_kerberos_account_activity.md`
- Incident case: `incident_case_01_kerberos_activity.md`
- Detection rule: `windows_security_log_cleared_1102.yml`
- Dataset: `kerberos_pwd_spray_4771.evtx`

The supplied lab dataset contains Event ID 1102. It does not independently establish who cleared the log or prove malicious intent.
