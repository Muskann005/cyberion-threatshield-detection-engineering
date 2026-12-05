# IR Playbook 02: Active Directory Discovery and Suspicious RPC Access

## 1. Purpose
Provide a structured response process for investigating suspicious domain-related RPC and named-pipe access that may indicate Active Directory discovery.

## 2. Trigger Conditions
Start this playbook when:
- Windows Security Event ID 5145 shows unusual access to IPC$.
- A user accesses multiple RPC-related named pipes, including SAMR, LSARPC, NETLOGON, or SRVSVC.
- An unusual account accesses domain-related resources from an unexpected workstation.
- Multiple domain discovery indicators occur within a short period.
- Related endpoint or network telemetry supports suspicious discovery activity.

These conditions indicate activity requiring investigation. They do not independently prove successful enumeration or compromise.

## 3. Investigation

### Step 1: Preserve evidence
- Record event IDs, timestamps, source addresses, account names, workstation names, and accessed resources.
- Export relevant Windows Security logs.
- Preserve original evidence and calculate file hashes where possible.
- Record the investigation time window.

### Step 2: Review Event ID 5145
Examine:
- Subject account and domain.
- Source address and source port.
- Share name, especially IPC$.
- Relative target name and named-pipe path.
- Access mask and access-check result.
- Frequency and sequence of requests.

Determine whether the activity is expected for the account and workstation.

### Step 3: Correlate additional telemetry
Where available, review:
- Event ID 4624 for successful logons.
- Event ID 4688 for process creation.
- Sysmon Event ID 1 for process creation.
- Sysmon Event ID 3 for network connections.
- Domain controller authentication and directory-service logs.
- Endpoint detection alerts and network monitoring records.

Look for command-line tools, scripts, unusual parent-child process relationships, and repeated RPC access.

### Step 4: Establish scope
- Identify the originating host and account.
- Identify other systems contacted during the same period.
- Determine whether privileged accounts or sensitive domain resources were involved.
- Compare activity with approved administration, inventory, and security assessment operations.

### Step 5: Determine classification
Classify the activity as:
- Confirmed malicious: additional evidence establishes unauthorized discovery or access.
- Suspicious / needs further investigation: unusual RPC activity exists, but intent or success is unconfirmed.
- Benign positive: approved administrative or security activity explains the events.
- False positive: the detection matched unrelated or expected activity.

## 4. Containment
If unauthorized activity is confirmed and containment is authorized:
- Isolate the originating endpoint when justified.
- Restrict the affected account or revoke its sessions according to policy.
- Block or limit suspicious network paths when approved.
- Protect privileged accounts and sensitive domain systems.
- Increase monitoring of affected endpoints and domain controllers.

Consider business impact before restricting shared administrative systems or service accounts.

## 5. Eradication and Recovery
- Remove unauthorized scripts, tools, and persistence mechanisms.
- Investigate the originating endpoint for malware or credential theft.
- Reset credentials if evidence indicates exposure.
- Restore affected systems from trusted backups if necessary.
- Validate endpoint security controls and domain connectivity.
- Monitor for repeated RPC discovery behavior after recovery.

## 6. Stakeholder Communications
Notify:
- Security operations: detection details, evidence, and investigation status.
- Active Directory administrators: affected accounts, systems, and resources.
- Endpoint / IT operations: isolation or remediation requirements.
- Incident response lead: severity, scope, and decisions.
- Management and legal/privacy teams: when required by organizational policy.

Communications must clearly separate observed events from inferred attacker intent.

## 7. Closure Criteria
Close the incident when:
- Relevant RPC and authentication activity has been reviewed.
- The source account and endpoint have been identified.
- The activity has been classified with supporting evidence.
- Required containment and recovery actions are complete.
- Evidence and remaining risks are documented.
- The incident owner approves closure.

## 8. Evidence and Lessons Learned
Retain:
- Event ID 5145 records and correlated telemetry.
- Source addresses, account names, timestamps, and named-pipe paths.
- Investigation timeline and scope assessment.
- Containment and recovery actions.
- Final classification and closure rationale.

Document visibility gaps, false-positive scenarios, and improvements to detection logic.

## 9. Lab Evidence Reference
Related project evidence:
- Threat hunt: `threat_hunt_02_active_directory_rpc_discovery.md`
- Incident case: `incident_case_02_active_directory_rpc.md`
- Dataset: `discovery_bloodhound.evtx`

The supplied lab dataset demonstrates domain-related RPC access patterns. It does not independently prove BloodHound execution or successful Active Directory enumeration.
