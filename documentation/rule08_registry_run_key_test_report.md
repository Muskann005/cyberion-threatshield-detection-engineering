# Rule 08 — Windows Registry Run Key Persistence Test Report

## 1. Detection Details

- Rule file: windows_sysmon_registry_run_key_persistence.yml
- Rule title: Windows Registry Run Key Persistence
- MITRE ATT&CK: T1547.001 — Registry Run Keys / Startup Folder
- Tactic: Persistence
- Log source: Windows Sysmon
- Event ID: 13
- Event type: SetValue
- Severity: High

## 2. Dataset Information

- Dataset: evasion_persis_hidden_run_keyvalue_sysmon_13.evtx
- Dataset category: Persistence
- Total records inspected: 1
- Matching records: 1

## 3. Observed Evidence

- Process: C:\Users\Public\tools\evasion\a.exe
- TargetObject: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\
- Details: "c:\windows\tasks\taskhost.exe"
- Timestamp: 2020-07-04 14:18:58.231

## 4. Detection Logic

The rule identifies Sysmon Event ID 13 when:
- EventType is SetValue.
- TargetObject contains \CurrentVersion\Run.

## 5. Test Result

**Result: PASS**

The detection conditions matched the single event in the selected training dataset.

## 6. False Positive Considerations

- Legitimate software installation or updates.
- Approved administrative startup configuration changes.
- Endpoint management tools modifying startup entries.

## 7. Limitations

- Only one event was available in this sample.
- A registry modification alone does not establish malicious intent.
- Detection performance has not been tested in a production SIEM.

## 8. Conclusion

Rule 08 successfully matched the observed Sysmon registry modification in the selected EVTX training dataset. The result supports the intended persistence-detection logic.
