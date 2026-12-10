
function New-ProcessChainInvestigationReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$DetectionResult
    )

    if ($null -eq $DetectionResult) {
        throw 'DetectionResult cannot be null.'
    }

    if ($null -eq $DetectionResult.PSObject.Properties['Findings']) {
        throw 'DetectionResult must contain a Findings property.'
    }

    $lines = New-Object System.Collections.ArrayList

    $addLine = {
        param([string]$Value)
        [void]$lines.Add($Value)
    }

    $formatValue = {
        param($Value)

        if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {
            return 'Not available'
        }

        $formatted = [string]$Value
        $formatted = $formatted -replace '\|', '\|'
        $formatted = $formatted -replace '[\r\n]+', ' '
        return $formatted
    }

    $status = 'Not available'
    if ($null -ne $DetectionResult.PSObject.Properties['Status']) {
        $status = & $formatValue $DetectionResult.Status
    }

    $findingCount = @($DetectionResult.Findings).Count
    $highCount = 0
    $mediumCount = 0

    if ($null -ne $DetectionResult.PSObject.Properties['HighPriorityCount']) {
        $highCount = $DetectionResult.HighPriorityCount
    }

    if ($null -ne $DetectionResult.PSObject.Properties['MediumPriorityCount']) {
        $mediumCount = $DetectionResult.MediumPriorityCount
    }

    & $addLine '# Process-Chain Investigation Report'
    & $addLine ''
    & $addLine ("Generated: {0}" -f [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss UTC'))
    & $addLine ''
    & $addLine '## Summary'
    & $addLine ''
    & $addLine ("- Detection status: {0}" -f $status)
    & $addLine ("- Findings: {0}" -f $findingCount)
    & $addLine ("- High-priority findings: {0}" -f $highCount)
    & $addLine ("- Medium-priority findings: {0}" -f $mediumCount)
    & $addLine ''

    if ($findingCount -eq 0) {
        & $addLine 'No findings were returned by the detection logic.'
        & $addLine ''
    }

    $findingIndex = 0

    foreach ($finding in @($DetectionResult.Findings)) {
        $findingIndex++

        $patternId = 'Not available'
        $patternName = 'Not available'
        $priority = 'Not available'

        if ($null -ne $finding.PSObject.Properties['PatternId']) {
            $patternId = & $formatValue $finding.PatternId
        }

        if ($null -ne $finding.PSObject.Properties['PatternName']) {
            $patternName = & $formatValue $finding.PatternName
        }

        if ($null -ne $finding.PSObject.Properties['Priority']) {
            $priority = & $formatValue $finding.Priority
        }

        & $addLine ("## Finding {0}: {1}" -f $findingIndex, $patternId)
        & $addLine ''
        & $addLine ("- Pattern: {0}" -f $patternName)
        & $addLine ("- Priority: {0}" -f $priority)

        $processChain = @()
        if ($null -ne $finding.PSObject.Properties['ProcessChain']) {
            $processChain = @($finding.ProcessChain)
        }

        if ($processChain.Count -gt 0) {
            $chainText = (@($processChain | ForEach-Object {
                & $formatValue $_
            }) -join ' -> ')
        }
        else {
            $chainText = 'Not available'
        }

        & $addLine ("- Process chain: {0}" -f $chainText)

        if ($null -ne $finding.PSObject.Properties['ProcessIds']) {
            $processIds = @($finding.ProcessIds)
            if ($processIds.Count -gt 0) {
                & $addLine ("- Process IDs: {0}" -f ($processIds -join ' -> '))
            }
        }

        if ($null -ne $finding.PSObject.Properties['NodeIds']) {
            $nodeIds = @($finding.NodeIds)
            if ($nodeIds.Count -gt 0) {
                & $addLine ("- Node IDs: {0}" -f ($nodeIds -join ' -> '))
            }
        }

        & $addLine ''
        & $addLine '### Observed Evidence'
        & $addLine ''

        $processEvidence = @()
        if ($null -ne $finding.PSObject.Properties['ProcessEvidence']) {
            $processEvidence = @($finding.ProcessEvidence)
        }

        if ($processEvidence.Count -eq 0) {
            & $addLine 'No detailed process evidence was supplied with this finding.'
            & $addLine ''
        }
        else {
            foreach ($process in $processEvidence) {
                $nodeId = 'Not available'
                $processName = 'Not available'
                $processId = 'Not available'
                $commandLine = ''
                $createdAt = 'Not available'
                $terminatedAt = 'Not available'

                if ($null -ne $process.PSObject.Properties['NodeId']) {
                    $nodeId = & $formatValue $process.NodeId
                }
                if ($null -ne $process.PSObject.Properties['ProcessName']) {
                    $processName = & $formatValue $process.ProcessName
                }
                if ($null -ne $process.PSObject.Properties['ProcessId']) {
                    $processId = & $formatValue $process.ProcessId
                }
                if ($null -ne $process.PSObject.Properties['CommandLine']) {
                    $commandLine = [string]$process.CommandLine
                }
                if ($null -ne $process.PSObject.Properties['CreatedAt']) {
                    $createdAt = & $formatValue $process.CreatedAt
                }
                if ($null -ne $process.PSObject.Properties['TerminatedAt']) {
                    $terminatedAt = & $formatValue $process.TerminatedAt
                }

                & $addLine ("- **{0}** (PID: {1}; Node ID: {2})" -f $processName, $processId, $nodeId)

                if ([string]::IsNullOrWhiteSpace($commandLine)) {
                    & $addLine '  - Command line: Missing from supplied evidence.'
                }
                else {
                    & $addLine ('  - Command line: `{0}`' -f ((& $formatValue $commandLine)))
                }

                & $addLine ("  - Created: {0}" -f $createdAt)
                & $addLine ("  - Terminated: {0}" -f $terminatedAt)
            }

            & $addLine ''
        }

        & $addLine '### Relationship Evidence'
        & $addLine ''

        $relationshipEvidence = @()
        if ($null -ne $finding.PSObject.Properties['RelationshipEvidence']) {
            $relationshipEvidence = @($finding.RelationshipEvidence)
        }

        if ($relationshipEvidence.Count -eq 0) {
            & $addLine 'No relationship evidence was supplied with this finding. Do not assume that the process relationship is confirmed.'
        }
        else {
            foreach ($relationship in $relationshipEvidence) {
                $parentName = 'Not available'
                $parentId = 'Not available'
                $childName = 'Not available'
                $childId = 'Not available'
                $relationshipStatus = 'Not available'

                if ($null -ne $relationship.PSObject.Properties['ParentProcessName']) {
                    $parentName = & $formatValue $relationship.ParentProcessName
                }
                if ($null -ne $relationship.PSObject.Properties['ParentProcessId']) {
                    $parentId = & $formatValue $relationship.ParentProcessId
                }
                if ($null -ne $relationship.PSObject.Properties['ChildProcessName']) {
                    $childName = & $formatValue $relationship.ChildProcessName
                }
                if ($null -ne $relationship.PSObject.Properties['ChildProcessId']) {
                    $childId = & $formatValue $relationship.ChildProcessId
                }
                if ($null -ne $relationship.PSObject.Properties['RelationshipStatus']) {
                    $relationshipStatus = & $formatValue $relationship.RelationshipStatus
                }

                & $addLine ("- {0} (PID: {1}) -> {2} (PID: {3})" -f $parentName, $parentId, $childName, $childId)
                & $addLine ("  - Relationship status: {0}" -f $relationshipStatus)
            }
        }

        & $addLine ''
    }

    & $addLine '## Evidence Gaps'
    & $addLine ''

    $gapCount = 0

    foreach ($finding in @($DetectionResult.Findings)) {
        $processEvidence = @()
        if ($null -ne $finding.PSObject.Properties['ProcessEvidence']) {
            $processEvidence = @($finding.ProcessEvidence)
        }

        foreach ($process in $processEvidence) {
            if (
                $null -eq $process.PSObject.Properties['CommandLine'] -or
                [string]::IsNullOrWhiteSpace([string]$process.CommandLine)
            ) {
                $gapCount++
                $processName = 'Unknown process'
                $processId = 'Unknown PID'

                if ($null -ne $process.PSObject.Properties['ProcessName']) {
                    $processName = $process.ProcessName
                }
                if ($null -ne $process.PSObject.Properties['ProcessId']) {
                    $processId = $process.ProcessId
                }

                & $addLine ("- Missing command-line evidence for {0} (PID: {1})." -f $processName, $processId)
            }
        }
    }

    $inputIssues = @()
    if ($null -ne $DetectionResult.PSObject.Properties['InputIssues']) {
        $inputIssues = @($DetectionResult.InputIssues)
    }

    foreach ($issue in $inputIssues) {
        $gapCount++
        $issueText = ConvertTo-Json -InputObject $issue -Compress -Depth 5
        & $addLine ("- Input issue: {0}" -f $issueText)
    }

       $unlinkedRelationships = @()
    if ($null -ne $DetectionResult.PSObject.Properties['UnlinkedRelationships']) {
        $unlinkedRelationships = @($DetectionResult.UnlinkedRelationships)
    }

    if ($unlinkedRelationships.Count -gt 0) {
        $gapCount += $unlinkedRelationships.Count

        & $addLine ("- Unlinked relationships: {0}" -f $unlinkedRelationships.Count)

        $unlinkedGroups = $unlinkedRelationships |
            Group-Object -Property Reason |
            Sort-Object Count -Descending

        foreach ($group in $unlinkedGroups) {
            $reason = $group.Name

            if ([string]::IsNullOrWhiteSpace($reason)) {
                $reason = 'Unspecified'
            }

            & $addLine ("  - {0}: {1}" -f $reason, $group.Count)
        }

        & $addLine ''
        & $addLine 'Individual process identifiers and executable paths are omitted from this summary.'
    }

    $anomalies = @()
    if ($null -ne $DetectionResult.PSObject.Properties['Anomalies']) {
        $anomalies = @($DetectionResult.Anomalies)
    }

    foreach ($anomaly in $anomalies) {
        $gapCount++
        $anomalyText = ConvertTo-Json -InputObject $anomaly -Compress -Depth 5
        & $addLine ("- Anomaly: {0}" -f $anomalyText)
    }

    if ($gapCount -eq 0) {
        & $addLine 'No evidence gaps, input issues, unlinked relationships, or anomalies were reported in the supplied result.'
    }

    & $addLine ''
    & $addLine '## Analyst Assessment'
    & $addLine ''
    & $addLine 'The detection identifies a process pattern for review. A pattern match is a triage signal, not proof of malicious activity or intent.'
    & $addLine ''
    & $addLine 'The process names, identifiers, timestamps, command lines, and relationships above represent the evidence supplied to this report generator. Missing or unlinked evidence must remain an explicit limitation; it must not be treated as proof that an event did not occur.'
    & $addLine ''
    & $addLine 'The analyst should validate the activity against the host, user, business context, expected administrative activity, surrounding events, and available endpoint or network telemetry.'
    & $addLine ''
    & $addLine '## Recommended Triage'
    & $addLine ''
    & $addLine '1. Confirm whether the process activity was expected for the host and user.'
    & $addLine '2. Review the complete command lines and relevant parent and child process context.'
    & $addLine '3. Correlate process timestamps with logon activity and other nearby security events.'
    & $addLine '4. Investigate missing command lines, unlinked relationships, input issues, and reported anomalies.'
    & $addLine '5. Record the analyst conclusion and supporting evidence before escalating or closing the alert.'
    & $addLine ''
    & $addLine '## MITRE ATT&CK Mapping'
    & $addLine ''
    & $addLine 'No ATT&CK technique is automatically assigned by this report generator. Map a technique only after validating that the observed behavior and available evidence support that specific technique. A process-chain match alone is insufficient.'
    & $addLine ''

    return ($lines -join [Environment]::NewLine)
}

function Export-ProcessChainInvestigationReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$DetectionResult,

        [Parameter()]
        [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\investigations\reports')
    )

    if ($null -eq $DetectionResult) {
        throw 'DetectionResult cannot be null.'
    }

    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        throw 'OutputDirectory cannot be empty.'
    }

    if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force |
            Out-Null
    }

    $reportContent = New-ProcessChainInvestigationReport `
        -DetectionResult $DetectionResult

    $timestamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff')
    $fileName = "process-chain-investigation-$timestamp.md"
    $filePath = Join-Path $OutputDirectory $fileName

    Set-Content -LiteralPath $filePath `
        -Value $reportContent `
        -Encoding UTF8 `
        -ErrorAction Stop

    return (Get-Item -LiteralPath $filePath).FullName
}
