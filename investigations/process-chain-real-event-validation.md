# Real-Event Process-Chain Detection Validation

**Validation date:** December 10, 2026
**Environment:** Windows 11 Home, PowerShell 5.1
**Data source:** Windows Security Event Log
**Event IDs:** 4688 (Process Creation), 4689 (Process Termination)
**Collection window:** Previous 24 hours at execution time
**Validation type:** Read-only analysis of real host telemetry

## 1. Objective

The objective of this validation was to evaluate the process-chain investigation workflow against actual Windows Security event data.

The workflow was used to:

- Collect process creation and termination events.
- Parse the event records into normalized process lifecycle data.
- Reconstruct process instances and parent-child relationships.
- Build a process tree from confirmed relationships.
- Evaluate reconstructed relationships against configured suspicious process-chain detection patterns.
- Generate a Markdown investigation report from the detection output.

This validation evaluates the behavior of the implemented analysis and detection logic. It is not a comprehensive security assessment of the host.

## 2. Data Collection

Windows Security events were collected using `Get-WinEvent` with a 24-hour lookback window.

The collection included:

- Event ID 4688 — A new process has been created.
- Event ID 4689 — A process has exited.

The collection was read-only. No event records were modified or deleted.

### Collection results

| Metric | Result |
|---|---:|
| Total events collected | 5,375 |
| Process creation events (4688) | 2,702 |
| Process termination events (4689) | 2,673 |
| Successfully parsed events | 5,375 |
| Parsing failures | 0 |

All collected events were successfully parsed by the existing process lifecycle event parser.

## 3. Process Lifecycle Reconstruction

The parsed creation and termination events were supplied together to the process ancestry reconstruction function.

This allowed the analysis to correlate process creation records with their corresponding termination records where sufficient evidence was available.

### Reconstruction results

| Metric | Result |
|---|---:|
| Input events | 5,375 |
| Process instances | 2,702 |
| Relationships evaluated | 2,702 |
| Confirmed relationships | 884 |
| Unresolved relationships | 1,818 |
| Ambiguous relationships | 0 |
| Lifecycle anomalies | 0 |
| Matched process lifetimes | 2,619 |
| No termination observed | 83 |

### Interpretation

A total of 2,619 process instances had matching termination evidence.

For 83 instances, no corresponding termination event was observed within the collected telemetry.

This does not establish that those processes were still running. Their termination events may have occurred outside the collection window or may otherwise have been unavailable.

The reconstruction identified 884 confirmed parent-child relationships. A further 1,818 relationships could not be confirmed because the corresponding parent process instance was not observed.

No ambiguous relationships or lifecycle anomalies were reported in this execution.

## 4. Process-Tree Reconstruction

The process-tree reconstruction function was executed using the reconstructed process ancestry results.

### Results

| Metric | Result |
|---|---:|
| Process nodes | 2,702 |
| Confirmed edges | 884 |
| Unlinked edges | 0 |
| Tree reconstruction anomalies | 0 |

The resulting tree contained the 884 confirmed relationships.

**Important limitation:** The 1,818 unresolved relationships identified during ancestry reconstruction were not represented as unlinked edges in the process tree. They remained unresolved at the earlier reconstruction stage.

Therefore, zero unlinked tree edges must not be interpreted as meaning that all 2,702 process relationships were successfully established.

## 5. Suspicious Process-Chain Detection

The suspicious process-chain detection function was executed against the reconstructed process-tree evidence.

The detector evaluates configured patterns, including:

- CHAIN-001 — Office application to PowerShell to command shell.
- CHAIN-002 — PowerShell to command shell.
- CHAIN-003 — Command shell to Certutil to PowerShell.

These patterns are intended to identify process behavior requiring analyst review. A pattern match alone does not establish malicious activity.

### Detection results

| Metric | Result |
|---|---:|
| Total findings | 0 |
| High-priority findings | 0 |
| Medium-priority findings | 0 |
| Low-priority findings | 0 |
| Input issues | 0 |
| Detection anomalies | 0 |
| Detection status | NoPatternMatch |

### Interpretation

None of the configured suspicious process-chain patterns matched the confirmed relationships supplied to the detector.

This is a valid detection outcome for the available evidence. It does not prove that the host was free from malicious activity.

The detector evaluated only its configured patterns and the available confirmed process relationships. Unresolved relationships and activity outside the collection window limit the conclusions that can be drawn.

## 6. Investigation Report Generation

The detection result was passed to the process-chain investigation report generator.

The generator produced a Markdown report containing:

- Detection summary and priority counts.
- Evidence gaps and unresolved relationship summaries.
- Analyst assessment guidance.
- Recommended triage actions.
- MITRE ATT&CK mapping guidance.

The report summarized 1,818 unresolved relationships by reason rather than printing every individual process identifier and executable path.

This reduced unnecessary host-specific detail while preserving the underlying detection result.

The generated report was approximately 1.8 KB and contained 40 lines.

## 7. Test Validation

The report generator's automated test suite was executed after the evidence-gap summary was updated.

**Result: 17/17 tests passed.**

The tests covered:

- Non-empty Markdown report generation.
- Detection pattern and priority identification.
- Process names and identifiers.
- Confirmed parent-child relationship evidence.
- Missing command-line evidence.
- Separation of observed evidence and analyst assessment.
- Zero and multiple finding scenarios.
- Multiple confirmed relationships.
- Summarized unlinked relationship evidence.
- Missing relationship evidence.
- Anomaly preservation.
- Invalid input handling.
- Report file export.
- Exported evidence preservation.
- Creation of missing output directories.

## 8. Limitations and Considerations

The following limitations apply to this validation:

1. **Collection window:** Only the previous 24 hours of available Security event data were examined.
2. **Telemetry coverage:** The results depend on the process creation and termination events available in the Security log.
3. **Unresolved parent relationships:** 1,818 relationships could not be confirmed because their parent process instances were not observed.
4. **Process termination evidence:** 83 process instances had no observed termination event in the collection.
5. **Detection coverage:** The detector evaluates a limited set of configured process-chain patterns rather than every possible malicious behavior.
6. **No finding does not mean no threat:** A zero-finding result cannot establish that the host is secure.
7. **Contextual investigation:** Process names and ancestry alone are insufficient to determine intent. Command lines, user activity, timestamps, endpoint telemetry, network evidence, and business context may be required.

## 9. Conclusion

The real-event validation demonstrated that the process-chain investigation workflow could collect, parse, reconstruct, analyze, and report on Windows Security process telemetry.

All 5,375 collected events were parsed successfully. The ancestry reconstruction identified 884 confirmed relationships and 1,818 unresolved relationships, with no reported lifecycle anomalies.

The process-chain detector returned zero findings across the confirmed relationships supplied to it. The report generator successfully converted that result into a compact investigation report while retaining the unresolved relationship count and clearly communicating the limitations.

The validation demonstrates functional behavior of the implemented workflow against real Windows telemetry. It does not establish the absence of malicious activity on the host.

**Overall outcome:** Successful real-event pipeline validation, with documented evidence limitations.

---

*This document records the observed results of one validation run. Results may differ in subsequent executions as host activity and available event data change.*
