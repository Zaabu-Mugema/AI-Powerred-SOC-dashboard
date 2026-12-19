# Investigation | Repeated Windows logon failures

## Decision

Prioritize the synthetic sequence for review. Nine network logon failures targeted one simulated account from one source in 5.23 seconds. The pattern warrants investigation for credential guessing. A service with stale credentials is another plausible cause. The evidence contains no confirmed compromise. No response action was taken.

## Test register

| Test and environment | Observed result | Interpretation |
|---|---|---|
| Windows agent to live Wazuh | Interactive 4625 record 94435 matched 60122, level 5 | Single failure verified, no IP recorded |
| Later live check | Four more 4625 records with msedge.exe, type 2 and substatus 0xC000006A, each under 60122 | Timing coincided with local rendering tests. Cause unconfirmed. No IP recorded |
| Isolated Windows replay | 9 of 9 records decoded, records 9901–9909 | One dashboard cluster at #5, Wazuh 60204 at #8 |
| Wazuh SSH Ruleset Test | 9 simulated failures in 24 seconds, 5760 then 5763 on #8 | Level 10, T1110. No SSH sessions attempted |
| Successful Windows logon control | Synthetic 4624 record 9921 decoded in archives without an alert | Separate account and source. No evidence of success in the failure sequence |
| Account control | Synthetic 4720 record 9922 triggered 60109, level 8, T1098 | No account created on a live host |
| File integrity control | A disposable file was changed under isolated syscheck monitoring. Rule 550, level 7, T1565.001 | Expected checksum change |
| Integration suite | 32 tests passed with both integration flags enabled | Includes normalization, missing and distinct sources, controls, API, AI safeguards, database and indexer checks |

The live API check returned five Windows failures, zero matching clusters and zero 60204 alerts. Four events spanned about three minutes of endpoint time. The fifth event was much earlier. None supplied a usable IP.

Ubuntu lagged Windows by about 17 hours 12 minutes during collection. Chrony corrected the guest clock. The indexer then measured within 0.5 seconds of Windows, new manager alerts appeared at the corrected time and 32 tests passed again. The Windows agent's last observed heartbeat still predated the correction. A separate check verified fresh Windows event 4672 at 02:17:07.506 UTC on December 19, 2026 and Wazuh receipt at 02:17:08.269 UTC, a difference of 0.763 seconds. Older indexed timestamps remain shifted. Use original event times and record numbers to investigate.

## Why the thresholds differ

- **Sentinel** groups Windows 4625 by agent and known source address. Five matches in a rolling 300 seconds qualify. Overlapping qualifying windows merge. The detector does not require a single account.
- **Wazuh** evaluated the unmodified [Windows Security rules for 4.14.11](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0580-win-security_rules.xml). Rule 60204 correlates authentication failures by the Windows source IP field with frequency 8 and a 240-second window. Record 9908 raised level 10. Record 9909 returned to 60122. The nine records include the correlation event.
- **ATT&CK** labels describe rule metadata. T1110 denotes Brute Force, T1098 Account Manipulation and T1565.001 Stored Data Manipulation. The Windows base rule also supplied T1531, Account Access Removal. A failed password alone cannot establish account removal.

## Reproduce and investigate

1. Review [sanitized engine output](../backend/app/windows-replay.json) and [controls](../backend/app/controls.json). The Windows replay came from an isolated Wazuh manager package, version 4.14.11-1, with synthetic EventChannel input and the standard decoder. The files contain selected fields. The app replays these results without running a second manager.
2. Open the [viewer](Sentinel.html) and compare record 9905 with 9908. Check the single simulated source, type 3, and failure codes 0xC000006D and 0xC000006A in the underlying exercise. The AI received the minimized sequence summary.
3. In a real investigation, confirm account ownership and expected source. Compare 4624 successes, 4776 credential checks, 4771 failures, 4740 lockouts and MFA records for the same identity and time. Determine whether a service or scheduled job retried after a password change.
4. Preserve the timeline and alternative explanations. Escalate unexpected successful access or corroborated misuse according to local policy. A level or AI recommendation alone is insufficient for containment.

![Separate control results and the Windows cluster](controls.png)
