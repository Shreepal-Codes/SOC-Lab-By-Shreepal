
function Invoke-SuspiciousProcessChainReview {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$TreeResult
    )

    # Validate required input properties.
    foreach ($requiredProperty in @('Nodes', 'Edges')) {
        if ($null -eq $TreeResult.PSObject.Properties[$requiredProperty]) {
            throw "TreeResult is missing required property: $requiredProperty"
        }
    }

    $nodes = @($TreeResult.Nodes)
    $edges = @($TreeResult.Edges)

    $inputIssues = New-Object System.Collections.ArrayList
    $findings = New-Object System.Collections.ArrayList

    $unlinkedRelationships = @()
    $anomalies = @()

    if ($null -ne $TreeResult.PSObject.Properties['UnlinkedRelationships']) {
        $unlinkedRelationships = @($TreeResult.UnlinkedRelationships)
    }

    if ($null -ne $TreeResult.PSObject.Properties['Anomalies']) {
        $anomalies = @($TreeResult.Anomalies)
    }

    # Index process nodes by their unique creation-record identity.
    $nodeLookup = @{}

    foreach ($node in $nodes) {
        if ($null -eq $node.NodeId -or
            [string]::IsNullOrWhiteSpace([string]$node.NodeId)) {

            [void]$inputIssues.Add([PSCustomObject]@{
                Type = 'MissingNodeId'
                NodeId = $null
            })

            continue
        }

        $nodeId = [string]$node.NodeId

        if ($nodeLookup.ContainsKey($nodeId)) {
            [void]$inputIssues.Add([PSCustomObject]@{
                Type = 'DuplicateNodeId'
                NodeId = $nodeId
            })

            continue
        }

        $nodeLookup[$nodeId] = $node
    }

    # Build adjacency using confirmed relationships only.
    $adjacency = @{}

    foreach ($nodeId in $nodeLookup.Keys) {
        $adjacency[$nodeId] = New-Object System.Collections.ArrayList
    }

    foreach ($edge in $edges) {
        if ($edge.RelationshipStatus -ne 'Confirmed') {
            continue
        }

        $parentId = [string]$edge.ParentNodeId
        $childId = [string]$edge.ChildNodeId

        if (-not $nodeLookup.ContainsKey($parentId) -or
            -not $nodeLookup.ContainsKey($childId)) {

            [void]$inputIssues.Add([PSCustomObject]@{
                Type = 'InvalidConfirmedEdge'
                ParentNodeId = $parentId
                ChildNodeId = $childId
            })

            continue
        }

        if ($parentId -eq $childId) {
            [void]$inputIssues.Add([PSCustomObject]@{
                Type = 'SelfReferencingEdge'
                ParentNodeId = $parentId
                ChildNodeId = $childId
            })

            continue
        }

        if ($childId -notin $adjacency[$parentId]) {
            [void]$adjacency[$parentId].Add($childId)
        }
    }

    # Detect cycles in confirmed process relationships.
    $visitState = @{}
    $cycleState = @{
        Detected = $false
    }

    $visitNode = {
        param([string]$NodeId)

        $visitState[$NodeId] = 1

        foreach ($childId in @($adjacency[$NodeId])) {
            if (-not $visitState.ContainsKey($childId)) {
                & $visitNode $childId
            }
            elseif ($visitState[$childId] -eq 1) {
                $cycleState.Detected = $true
            }
        }

        $visitState[$NodeId] = 2
    }

    foreach ($nodeId in $nodeLookup.Keys) {
        if (-not $visitState.ContainsKey($nodeId)) {
            & $visitNode $nodeId
        }
    }

    if ($cycleState.Detected) {
        [void]$inputIssues.Add([PSCustomObject]@{
            Type = 'CyclicConfirmedRelationships'
        })

        # Do not generate findings from a cyclic process graph.
        foreach ($nodeId in $adjacency.Keys) {
            $adjacency[$nodeId].Clear()
        }
    }

    # Normalize process image names.
    $getProcessName = {
        param($Node)

        $name = [string]$Node.ProcessName

        if ([string]::IsNullOrWhiteSpace($name)) {
            return ''
        }

        return [System.IO.Path]::GetFileName($name).ToLowerInvariant()
    }

    # Create a consistent finding with retained process and relationship evidence.
    $addFinding = {
        param(
            [string]$PatternId,
            [string]$PatternName,
            [string]$Priority,
            [string[]]$NodeIds
        )

        $chainNodes = @(
            foreach ($id in $NodeIds) {
                $nodeLookup[$id]
            }
        )

        $processChain = @(
            foreach ($node in $chainNodes) {
                & $getProcessName $node
            }
        )

        $processIds = @(
            foreach ($node in $chainNodes) {
                $node.ProcessId
            }
        )

        $commandLines = @(
            foreach ($node in $chainNodes) {
                if ($null -ne $node.CommandLine) {
                    [string]$node.CommandLine
                }
                else {
                    ''
                }
            }
        )

        $commandLineStatuses = @(
            foreach ($commandLine in $commandLines) {
                if ([string]::IsNullOrWhiteSpace($commandLine)) {
                    'Missing'
                }
                else {
                    'Available'
                }
            }
        )

        $processEvidence = @(
            foreach ($node in $chainNodes) {
                [PSCustomObject]@{
                    NodeId = $node.NodeId
                    ProcessId = $node.ProcessId
                    ProcessName = $node.ProcessName
                    CommandLine = $node.CommandLine
                    CreatedAt = $node.CreatedAt
                    TerminatedAt = $node.TerminatedAt
                }
            }
        )

        # Retain the exact confirmed relationships behind this finding.
        $relationshipEvidence = New-Object System.Collections.ArrayList

        for ($i = 0; $i -lt ($NodeIds.Count - 1); $i++) {
            $parentId = [string]$NodeIds[$i]
            $childId = [string]$NodeIds[$i + 1]

            $matchedEdge = $null

            foreach ($edge in $edges) {
                if (
                    [string]$edge.ParentNodeId -eq $parentId -and
                    [string]$edge.ChildNodeId -eq $childId -and
                    $edge.RelationshipStatus -eq 'Confirmed'
                ) {
                    $matchedEdge = $edge
                    break
                }
            }

            if ($null -ne $matchedEdge) {
                $parentNode = $nodeLookup[$parentId]
                $childNode = $nodeLookup[$childId]

                [void]$relationshipEvidence.Add([PSCustomObject]@{
                    ParentNodeId = $parentId
                    ParentProcessName = $parentNode.ProcessName
                    ParentProcessId = $parentNode.ProcessId
                    ChildNodeId = $childId
                    ChildProcessName = $childNode.ProcessName
                    ChildProcessId = $childNode.ProcessId
                    RelationshipStatus = $matchedEdge.RelationshipStatus
                })
            }
        }

        [void]$findings.Add([PSCustomObject]@{
            PatternId = $PatternId
            PatternName = $PatternName
            Priority = $Priority
            NodeIds = @($NodeIds)
            ProcessChain = @($processChain)
            ProcessIds = @($processIds)
            CommandLines = @($commandLines)
            CommandLineStatuses = @($commandLineStatuses)
            ProcessEvidence = @($processEvidence)
            RelationshipEvidence = @($relationshipEvidence.ToArray())
        })
    }


    # Pattern 1: Office -> PowerShell -> cmd.
    $officeProcesses = @(
        'winword.exe',
        'excel.exe',
        'powerpnt.exe',
        'outlook.exe'
    )

    $powershellProcesses = @(
        'powershell.exe',
        'pwsh.exe'
    )

    $cmdProcesses = @('cmd.exe')

    $officeChainPairs = @{}

    foreach ($officeId in @($nodeLookup.Keys)) {
        $officeName = & $getProcessName $nodeLookup[$officeId]

        if ($officeName -notin $officeProcesses) {
            continue
        }

        foreach ($powershellId in @($adjacency[$officeId])) {
            $powershellName = & $getProcessName $nodeLookup[$powershellId]

            if ($powershellName -notin $powershellProcesses) {
                continue
            }

            foreach ($cmdId in @($adjacency[$powershellId])) {
                $cmdName = & $getProcessName $nodeLookup[$cmdId]

                if ($cmdName -notin $cmdProcesses) {
                    continue
                }

                $pairKey = "$powershellId|$cmdId"
                $officeChainPairs[$pairKey] = $true

                & $addFinding `
                    'CHAIN-001' `
                    'Office to PowerShell to command shell' `
                    'High' `
                    @($officeId, $powershellId, $cmdId)
            }
        }
    }

    # Pattern 2: PowerShell -> cmd.
    # Suppress this finding when the same pair belongs to CHAIN-001.
    foreach ($powershellId in @($nodeLookup.Keys)) {
        $powershellName = & $getProcessName $nodeLookup[$powershellId]

        if ($powershellName -notin $powershellProcesses) {
            continue
        }

        foreach ($cmdId in @($adjacency[$powershellId])) {
            $cmdName = & $getProcessName $nodeLookup[$cmdId]

            if ($cmdName -notin $cmdProcesses) {
                continue
            }

            $pairKey = "$powershellId|$cmdId"

            if ($officeChainPairs.ContainsKey($pairKey)) {
                continue
            }

            & $addFinding `
                'CHAIN-002' `
                'PowerShell to command shell' `
                'Medium' `
                @($powershellId, $cmdId)
        }
    }

    # Pattern 3: cmd -> certutil -> PowerShell.
    foreach ($cmdId in @($nodeLookup.Keys)) {
        $cmdName = & $getProcessName $nodeLookup[$cmdId]

        if ($cmdName -notin $cmdProcesses) {
            continue
        }

        foreach ($certutilId in @($adjacency[$cmdId])) {
            $certutilName = & $getProcessName $nodeLookup[$certutilId]

            if ($certutilName -ne 'certutil.exe') {
                continue
            }

            foreach ($powershellId in @($adjacency[$certutilId])) {
                $powershellName = & $getProcessName $nodeLookup[$powershellId]

                if ($powershellName -notin $powershellProcesses) {
                    continue
                }

                & $addFinding `
                    'CHAIN-003' `
                    'Command shell to certutil to PowerShell' `
                    'Medium' `
                    @($cmdId, $certutilId, $powershellId)
            }
        }
    }

    $highPriorityCount = @(
        $findings | Where-Object { $_.Priority -eq 'High' }
    ).Count

    $mediumPriorityCount = @(
        $findings | Where-Object { $_.Priority -eq 'Medium' }
    ).Count

    $status = 'NoPatternMatch'

    if ($findings.Count -gt 0 -or $inputIssues.Count -gt 0) {
        $status = 'ReviewRecommended'
    }

    [PSCustomObject]@{
        Status = $status
        FindingCount = $findings.Count
        HighPriorityCount = $highPriorityCount
        MediumPriorityCount = $mediumPriorityCount
        Findings = @($findings.ToArray())
        InputIssues = @($inputIssues.ToArray())
        UnlinkedRelationships = @($unlinkedRelationships)
        Anomalies = @($anomalies)
    }
}
