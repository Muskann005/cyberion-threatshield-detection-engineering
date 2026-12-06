# Cyberion ThreatShield
## Executive Summary

**Engagement:** Detection Engineering & Threat Hunting (CDL-DET-V2)
**Audience:** Security leadership and non-technical stakeholders
**Version:** 2.0
**Date:** 6 December 2026

---

## 1. The short version

- We built a library of automated detection rules for Windows computers: 15 individual rules plus 3 that connect related events. We tested them against recorded attack data.
- We investigated two suspicious activity patterns. Both resemble someone probing the network for accounts and directory information. In both, the computer's security log was erased moments before the activity began. Neither case proves that an account was taken over.
- Our rules cover 14 of the 22 attack techniques we assessed. We found 8 gaps, mainly password guessing, script-based attacks and network discovery.
- We tuned three rules to reduce false alarms without losing the ability to catch the attacks we tested.
- All testing used recorded sample data and one lab computer, not a live company network. Real-world alert volumes are still unknown.

## 2. What we set out to do

The goal was to show that raw Windows security logs can be turned into useful alerts, that suspicious behavior can be investigated with evidence, and that the response can be written down so a team can repeat it.

## 3. What we found

### 3.1 Two suspicious activity patterns

**Case 1: repeated sign-in probing (priority: High, provisional).**
From one computer, a burst of sign-in requests tried seven account names that do not exist. Two more attempts failed for the accounts "Administrator" and "backdoor", and two requests succeeded for an ordinary account. About nine seconds earlier, the Windows security log had been erased. This looks like account guessing, but the evidence does not prove that a password-guessing tool was used or that any account was compromised.

**Case 2: directory information gathering (priority: Medium, provisional).**
One user account, from one computer, rapidly accessed the Windows services that list users, groups and servers. There were seven access records, six of them within about 0.14 seconds. About six seconds before the first access, the security log had been erased. This is consistent with someone mapping the company directory. Whether the attempt succeeded, and who was behind it, is not established.

### 3.2 A pattern worth noting: erased logs

In both cases the security log was cleared shortly before the suspicious activity. Attackers erase logs to hide what they do, so this is an important warning sign. It also shows why logs should be copied to a separate system.

### 3.3 How much of the attack surface is covered

| Measure | Result |
|---|---:|
| Attack techniques assessed | 22 |
| Covered by a tested detection rule | 14 |
| Gaps (no tested rule) | 8 |
| Attack tactics represented | 10 |

The eight gaps are: password guessing, PowerShell misuse, command-prompt misuse, hidden or disguised files, discovery of local accounts, discovery of domain accounts, discovery of other computers, and attacker traffic hidden in ordinary web traffic.

### 3.4 Fewer false alarms

A detection rule is only useful if analysts can trust its alerts. We tuned three rules after finding harmless activity that set them off:

| Rule | Harmless activity that triggered it | Result after tuning |
|---|---|---|
| Programs set to start with Windows | A trusted software installer registering itself | Trusted installer no longer alerts; an attacker-style change still does |
| New background services | A harmless helper service | We also found the original rule would have missed some malicious services. After the fix and tuning, the helper no longer alerts and all 3 sample attacks are still caught |
| Credential theft through PowerShell | An analyst's own log search | Analyst search no longer alerts; the sample attack is still caught |

Two of the three harmless events were created deliberately in a lab to reproduce common behavior. The third came from our own analyst activity. The trade-offs we accepted are documented for each rule.

## 4. Recommended actions

1. **Identify and review the two computers behind the suspicious activity**, and confirm whether the behavior was authorized.
2. **Protect the audit logs.** Copy security logs to a central system and raise an alert whenever a log is erased.
3. **Close the detection gaps**, starting with password guessing and script-based attacks.
4. **Test the rules in a security monitoring platform (SIEM) before relying on them**, and measure the false-alarm rate over a trial period.
5. **Use the three response playbooks** (sign-in probing, directory discovery, log erasure) so the first responders follow the same steps every time.

## 5. How reliable are these results

- Testing used recorded sample attack data and one lab computer, not a live network.
- We could not identify the people or tools behind either case. Both are classified as suspicious behavior, not confirmed compromise.
- Neither case had a second, independent source of evidence.
- The rules have not been run in a production monitoring platform, so real-world false-alarm rates are unknown.
- Public-internet reputation of the one external address we found has not been verified.

## 6. What was delivered

| Deliverable | Location |
|---|---|
| Detection rules (15) and correlation rules (3) | rules/, correlation_rules/ |
| Attack coverage matrix | coverage_matrix/ |
| Threat hunts (2) and incident case reports (2) | threat_hunts/, incident_reports/ |
| Response playbooks (3) | playbooks/ |
| Indicator research | ioc_research/ |
| Rule tuning reports (3) and supporting evidence | tuning_reports/, evidence/ |
| Test reports, methodology and data dictionary | documentation/ |

---

**Project:** Cyberion ThreatShield | **Code:** CDL-DET-V2 | **Document:** Executive Summary | **Version:** 2.0
