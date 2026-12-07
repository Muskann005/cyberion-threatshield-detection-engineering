# Severity Rationale

**Project:** Cyberion ThreatShield (CDL-DET-V2)
**Purpose:** Documents why each Sigma rule carries its `level` value, as required by the PRD (Sections 4.2 and 8).

## 1. Severity scale used

| Level | Meaning in this project |
|---|---|
| critical | Behavior with very few legitimate explanations that directly enables credential theft or confirms a multi-stage attack. Triage immediately. |
| high | Behavior strongly associated with an attack step (persistence, privilege escalation, defense impairment, credential access) where some legitimate triggers exist. Triage the same day. |
| medium | Behavior used by attackers but also common in normal administration. Needs context before escalating. |

Each level reflects three factors: the potential impact if the activity is malicious, how rarely legitimate activity produces the same pattern, and how directly the technique leads to compromise. Levels were assigned at rule-authoring time from technique knowledge and the dataset samples; they have not been calibrated against production alert volumes.

## 2. Standalone rules

| Rule | Technique | Level | Rationale |
|---|---|---|---|
| windows_security_dcsync_4662.yml | T1003.006 | high | Replication-rights access from a non-domain-controller account lets an attacker pull credential material for the whole domain. Legitimate replication exists (domain controllers, sync services), so it is high rather than critical. |
| windows_sysmon_uac_bypass.yml | T1548.002 | high | A successful UAC bypass gives an attacker administrator rights without a prompt. Few legitimate processes behave this way. |
| windows_powershell_credential_prompt.yml | T1056.002 | high | A script that fakes a credential prompt harvests user passwords. Legitimate scripts can prompt for credentials, which is why this is not critical. |
| windows_sysmon_wmic_remote_xsl.yml | T1047 | high | WMIC loading a remote XSL stylesheet executes attacker-controlled script. Normal administration rarely uses this form. |
| windows_sysmon_winrm_process.yml | T1021.006 | medium | WinRM is a common legitimate administration channel, so the process alone is weak evidence. It matters for lateral movement and needs surrounding context. |
| windows_powershell_lsass_memory_dump.yml | T1003.001 | critical | A script combining MiniDumpWriteDump with LSASS targets the process that holds credentials. Legitimate use is very rare. |
| windows_security_log_cleared_1102.yml | T1070.001 | high | Clearing the Security log removes evidence. It appeared before suspicious activity in both investigated cases. Authorized maintenance exists, so not critical. |
| windows_sysmon_registry_run_key_persistence.yml | T1547.001 | high | Run keys give persistence across reboots. Installers legitimately write them, which tuning addressed with a narrow vendor allowlist; if production volume is high, this is a candidate to lower to medium. |
| windows_sysmon_hidden_local_account.yml | T1136.001 | high | Writes under the SAM Names path can hide an account from normal listings, a stealth persistence method with few legitimate causes. |
| windows_sysmon_startup_folder_modification.yml | T1547.001 | high | Files placed in the startup folder execute at logon. Software installers occasionally do this. |
| windows_sysmon_powershell_logging_disabled.yml | T1562.001 | high | Disabling PowerShell logging blinds defenders to later activity. It is defense impairment with limited legitimate use. |
| windows_sysmon_suspicious_scheduled_task.yml | T1053.005 | high | A scheduled task launching a remote HTA gives persistence and remote code execution. The pattern is narrow and rarely legitimate. |
| windows_suspicious_service_installation.yml | T1543.003 | high | New services run as SYSTEM and survive reboots. Service paths using cmd.exe or calc.exe are unusual, though installers and wrappers can produce cmd-based paths (see tuning pass). |
| windows_security_remote_svcctl_access.yml | T1021.002 | medium | Remote service-control access is used for lateral movement but is also routine in administration and software deployment. |
| windows_sysmon_procdump_lsass_access.yml | T1003.001 | critical | A dumping tool opening LSASS is a direct credential-theft indicator. Administrator debugging use is uncommon. |

## 3. Correlation rules

| Rule | Level | Rationale |
|---|---|---|
| mshta_scheduled_task_persistence.yml | critical | Four ordered signals within one minute (remote MSHTA, network connection, scheduled-task creation, task file creation) raise confidence far above any single event. |
| repeated_lsass_access.yml | critical | Repeated LSASS access in one minute inherits the critical severity of the underlying LSASS rule and suggests deliberate dumping. |
| wmic_remote_xsl_sequence.yml | critical | An ordered chain of remote XSL execution, file creation, network activity and a child shell linked by process GUID is strong evidence of malicious script execution. |

## 4. Correlation component rules

The component rules feed the correlation rules above and are not meant to be triaged alone: windows_sysmon_wmic_child_process.yml, windows_sysmon_wmic_network_connection.yml, windows_sysmon_wmic_xsl_file_creation.yml and windows_hta_correlation_components.yml. Their levels (high or medium) reflect single-event weakness, which is why the combined sequences are rated critical.

## 5. Limitations

- Levels are analyst judgment, not measured against real alert volumes or incident outcomes.
- Several rules (run key, startup folder, service installation, WinRM, remote service access) may need re-leveling after production tuning.
- Severity does not account for asset criticality, which a real SOC would apply when prioritizing.
