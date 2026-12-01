# Suspicious Process-Chain Detection — Real Event Validation

**Date:** December 1, 2026
**Environment:** Windows 11 Home, PowerShell 5.1
**Data source:** Windows Security Event Log
**Validation type:** Controlled real-event validation
**Detection:** `CHAIN-002 — PowerShell to command shell`

## 1. Objective

Validate the suspicious process-chain detector against actual Windows Security process creation and termination events.

The test specifically evaluates whether the lab can:

- Collect real process lifecycle events.
- Correlate process creation and termination.
- Reconstruct a confirmed parent-child relationship.
- Preserve process command-line evidence.
- Identify a PowerShell-to-command-shell process chain.
- Generate an appropriately prioritized analyst-review finding.

## 2. Controlled Test Procedure

A new PowerShell process was launched. It executed a benign command that started `cmd.exe` and printed the following marker:

`SOC-LAB-CHAIN-VALIDATION`

The child PowerShell process was launched with `-NoProfile`, a temporary execution-policy bypass, and an encoded command.

The command executed by the child process was:

`cmd.exe /c echo SOC-LAB-CHAIN-VALIDATION`

No malicious payload or unauthorized activity was involved.

## 3. Windows Security Event Evidence

Four real Security events were collected during the controlled test.

| Event Record ID | Event ID | Process |
|---:|---:|---|
| 2490388 | 4688 | PowerShell creation |
| 2490389 | 4688 | cmd.exe creation |
| 2490390 | 4689 | cmd.exe termination |
| 2490391 | 4689 | PowerShell termination |

All four events were successfully parsed by `ConvertFrom-ProcessLifecycleEvent`.

## 4. Process Identity and Relationship

### Parent process

- Image: `powershell.exe`
- PID: `6440`
- Creation record: `2490388`
- Termination record: `2490391`

### Child process

- Image: `cmd.exe`
- PID: `14704`
- Parent PID: `6440`
- Creation record: `2490389`
- Termination record: `2490390`
- Command line: `cmd.exe /c echo SOC-LAB-CHAIN-VALIDATION`

### Relationship result

The ancestry reconstruction engine confirmed the relationship:

`powershell.exe (PID 6440) → cmd.exe (PID 14704)`

- Relationship status: `Confirmed`
- Reason: `OneParentInstanceFitsCreationTime`
- Parent name match: `True`

The relationship was confirmed using the observed parent PID, parent process creation record, and process timing.

## 5. Process Tree Reconstruction

The process-tree reconstruction module produced:

| Metric | Result |
|---|---:|
| Process instances | 2 |
| Confirmed edges | 1 |
| Unlinked relationships | 1 |
| Anomalies | 0 |

The confirmed edge connected creation record `2490388` to creation record `2490389`.

The single unlinked relationship represents the new PowerShell process's own parent, PID `13556`. Its creation event was outside the controlled collection window and was not included in the reconstructed tree.

This is an expected limitation of the collection scope, not a reconstruction anomaly.

## 6. Detection Result

The detector `Invoke-SuspiciousProcessChainReview` was executed against the reconstructed process tree.

### Finding

| Field | Result |
|---|---|
| Pattern ID | `CHAIN-002` |
| Pattern name | PowerShell to command shell |
| Priority | Medium |
| Status | `ReviewRecommended` |
| Process chain | `powershell.exe → cmd.exe` |
| Process IDs | `6440 → 14704` |
| Command-line evidence | Available for both processes |
| Input issues | 0 |

The detector correctly identified the controlled process chain and retained its process identifiers, command lines, and node identifiers.

## 7. Interpretation and Limitations

The finding demonstrates that the detection logic recognizes a configured process-chain pattern using reconstructed Windows process relationships.

It does not establish malicious intent.

PowerShell launching a command shell can occur during legitimate administration, automation, software installation, and troubleshooting. A SOC analyst should review the command line, user context, process ancestry, execution timing, and surrounding endpoint activity before determining whether the behavior is suspicious.

The test intentionally used a benign command. The Medium-priority finding was therefore an expected detection result.

The root PowerShell process's parent was not observed in the controlled event collection. Consequently, the test validates the PowerShell-to-cmd relationship, not the entire ancestry extending beyond the captured process tree.

## 8. Validation Conclusion

**Result: Successful controlled real-event validation.**

The lab successfully demonstrated the following end-to-end pipeline:

1. Windows Security process event collection.
2. Process lifecycle parsing.
3. Process creation and termination correlation.
4. Parent-child relationship reconstruction.
5. Process tree construction.
6. Command-line evidence preservation.
7. Suspicious process-chain detection.
8. Analyst-review finding generation.

The detector produced one expected Medium-priority finding with no input issues. The reconstructed tree contained no anomalies.

This validation provides evidence that the suspicious process-chain detector operates against real Windows Security telemetry rather than relying exclusively on synthetic test data.

**Evidence limitation:** This was a controlled local validation, not a test against a confirmed malicious process chain or a production SOC environment.