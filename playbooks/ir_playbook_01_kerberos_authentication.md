# IR Playbook 01: Suspicious Kerberos Authentication Activity

## 1. Purpose
Provide a repeatable response process for investigating suspicious Kerberos authentication activity, including account probing, repeated pre-authentication failures, and possible password spraying.

## 2. Trigger Conditions
Start this playbook when one or more of the following are observed:
- Multiple Kerberos Event ID 4768 failures from the same source address.
- Kerberos Event ID 4771 pre-authentication failures involving multiple accounts.
- Repeated authentication failures followed by successful authentication.
- Unusual authentication activity involving privileged or service accounts.
- Event ID 1102 indicating that the Windows Security audit log was cleared near the suspicious activity.

These events are investigation triggers, not proof of compromise.

## 3. Investigation

### Step 1: Preserve evidence
- Record the affected host, source IP address, account names, event IDs, and timestamps.
- Export relevant Windows Security event logs.
- Preserve original log files and record their hashes where possible.
- Record the investigation start time and analyst.

### Step 2: Examine authentication events
Review:
- Event ID 4768: Kerberos authentication ticket requested.
- Event ID 4771: Kerberos pre-authentication failed.
- Event ID 4769: Kerberos service ticket requested.
- Event ID 4624: Successful logon.
- Event ID 4625: Failed logon.
- Event ID 1102: Security audit log cleared.

Check:
- Whether failures involve one account or multiple accounts.
- Whether activity originates from one source address.
- Whether successful authentication follows suspicious failures.
- Whether privileged accounts are involved.
- Whether the activity matches an approved administrative or testing operation.

### Step 3: Establish scope
- Identify all affected user and service accounts.
- Identify systems accessed by the accounts.
- Review authentication activity before and after the suspicious window.
- Correlate with endpoint, domain controller, VPN, and network telemetry where available.

### Step 4: Determine classification
Classify the activity as:
- Confirmed malicious: supporting evidence establishes unauthorized activity.
- Suspicious / needs further investigation: unusual behavior exists but compromise is unconfirmed.
- Benign positive: approved activity explains the observed events.
- False positive: detection logic matched activity that does not represent the intended behavior.

## 4. Containment
If unauthorized activity is confirmed and containment is authorized:
- Disable or temporarily restrict affected accounts according to organizational policy.
- Reset compromised credentials using an approved secure process.
- Revoke active sessions or tickets where supported by the environment.
- Restrict the source host or address when justified by investigation evidence.
- Apply additional monitoring to affected domain controllers and endpoints.

Do not disable accounts or block addresses solely because of an isolated event without validating operational impact.

## 5. Eradication and Recovery
- Remove unauthorized tools, persistence mechanisms, or scheduled tasks identified during investigation.
- Investigate affected endpoints for credential theft or malware.
- Rotate credentials that may have been exposed.
- Restore affected systems from trusted backups if required.
- Confirm that affected accounts and systems are operating normally.
- Maintain enhanced authentication monitoring after recovery.

## 6. Stakeholder Communications
Notify:
- Security operations team: initial detection, evidence, and investigation status.
- Identity / Active Directory administrators: affected accounts and required account actions.
- IT operations: affected systems and potential service impact.
- Incident response lead: severity, scope, containment decisions, and recovery status.
- Management and legal/privacy teams: when organizational policy or reporting requirements apply.

Communications should distinguish confirmed facts from hypotheses and include timestamps.

## 7. Closure Criteria
Close the incident when:
- The activity has been classified and documented.
- Affected accounts and systems have been reviewed.
- Required containment and recovery actions are complete.
- Evidence has been preserved.
- Remaining risks and monitoring requirements are documented.
- The incident owner approves closure.

## 8. Evidence and Lessons Learned
Retain:
- Relevant event log exports.
- Event IDs, timestamps, source addresses, and affected accounts.
- Investigation notes and correlation results.
- Containment and recovery actions.
- Final classification and closure rationale.

Document detection gaps, false-positive scenarios, and recommended rule improvements.

## 9. Lab Evidence Reference
Related project evidence:
- Threat hunt: `threat_hunt_01_kerberos_account_activity.md`
- Incident case: `incident_case_01_kerberos_activity.md`
- Dataset: `kerberos_pwd_spray_4771.evtx`

The supplied lab dataset demonstrates suspicious authentication activity. It does not independently establish successful account compromise.
