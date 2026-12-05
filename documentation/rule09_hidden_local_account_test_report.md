# Rule 09 — Windows Hidden Local Account Registry Modification Test Report

## 1. Detection Details

- Rule file: windows_sysmon_hidden_local_account.yml
- Rule title: Windows Hidden Local Account Registry Modification
- MITRE ATT&CK: T1136.001 — Create Account: Local Account
- Tactic: Persistence
- Log source: Windows Sysmon
- Event ID: 13
- Event type: SetValue
- Severity: High

## 2. Dataset Information

- Dataset: persistence_hidden_local_account_sysmon.evtx
- Dataset category: Persistence
- Total records inspected: 1
- Matching records: 1

## 3. Observed Evidence

- Process: C:\Windows\system32\lsass.exe
- TargetObject: HKLM\SAM\SAM\Domains\Account\Users\Names\hideme0007$\(Default)
- Details: Binary Data
- Dataset RuleName: Hidden Local Account Created

## 4. Detection Logic

The rule identifies Sysmon Event ID 13 when:
- EventType is SetValue.
- TargetObject contains the SAM registry path.
- TargetObject contains the Users\Names registry path.

## 5. Test Result

**Result: PASS**

The detection conditions matched the single event in the selected training dataset.

## 6. False Positive Considerations

- Legitimate local account administration.
- Approved system or security management tools.
- Authorized account provisioning activity.

## 7. Limitations

- Only one event was available in this sample.
- A registry modification alone does not prove successful account creation or account concealment.
- Detection performance has not been tested in a production SIEM.

## 8. Conclusion

Rule 09 successfully matched the observed Sysmon registry modification associated with a local account name in the selected EVTX training dataset.
