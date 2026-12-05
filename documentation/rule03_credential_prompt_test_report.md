# Sigma Rule Test Report — Rule 03

## Rule
- File: windows_powershell_credential_prompt.yml
- ATT&CK: T1056.002
- Severity: High
- YAML validation: PASS
- Sample-logic test: PASS

## Dataset
- File: Credential Access/phish_windows_credentials_powershell_scriptblockLog_4104.evtx
- Provider: Microsoft-Windows-PowerShell
- Event ID: 4104 — PowerShell Script Block Logging

## Test Results

| Metric | Result |
|---|---:|
| Total records | 2 |
| Matching records | 1 |
| Non-matching records | 1 |

## Matching Evidence
- EventRecordID: 1123
- Field: ScriptBlockText
- Matching content: PromptForCredential

## False Positives
- Legitimate administrative scripts requesting credentials
- Approved PowerShell automation using credential prompts

## Limitations
This test checks for PromptForCredential in the selected sample. Legitimate scripts can also use credential prompts. The match alone does not prove credential theft.

## Result
PASS — one matching record found in the selected sample.
