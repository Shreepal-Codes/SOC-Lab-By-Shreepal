
function Invoke-ProcessTreeReconstruction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$AncestryResult
    )

    $requiredProperties = @(
        'ProcessInstances',
        'Relationships'
    )

    foreach ($property in $requiredProperties) {
        if ($null -eq $AncestryResult.PSObject.Properties[$property]) {
            throw "Ancestry result is missing required property: $property"
        }
    }

    $nodes = [System.Collections.Generic.List[object]]::new()
    $edges = [System.Collections.Generic.List[object]]::new()
    $unlinkedRelationships = [System.Collections.Generic.List[object]]::new()
    $anomalies = [System.Collections.Generic.List[object]]::new()

    $nodeLookup = @{}

    # Build one node for each process instance.
    foreach ($instance in @($AncestryResult.ProcessInstances)) {

        $creationRecordId = [string]$instance.CreationRecordId

        if ([string]::IsNullOrWhiteSpace($creationRecordId)) {
            $anomalies.Add([PSCustomObject]@{
                Type = 'MissingCreationRecordId'
                ProcessId = $instance.ProcessId
                ProcessName = $instance.ProcessName
            })

            continue
        }

        $nodeId = $creationRecordId

        if ($nodeLookup.ContainsKey($nodeId)) {
            $anomalies.Add([PSCustomObject]@{
                Type = 'DuplicateCreationRecordId'
                CreationRecordId = $nodeId
                ProcessId = $instance.ProcessId
            })

            continue
        }

        $node = [PSCustomObject]@{
            NodeId = $nodeId
            ProcessId = $instance.ProcessId
            ProcessName = $instance.ProcessName
            CommandLine = $instance.CommandLine
            ParentProcessId = $instance.ParentProcessId
            CreationRecordId = $instance.CreationRecordId
            CreatedAt = $instance.CreatedAt
            TerminatedAt = $instance.TerminatedAt
            ParentNodeId = $null
            ChildNodeIds = @()
            IsObservedRoot = $false
        }

        $nodes.Add($node)
        $nodeLookup[$nodeId] = $node
    }

    # Only confirmed relationships are eligible to become edges.
    foreach ($relationship in @($AncestryResult.Relationships)) {

        if ($relationship.RelationshipStatus -ne 'Confirmed') {
            $unlinkedRelationships.Add($relationship)
            continue
        }

        $parentNodeId = [string]$relationship.ParentCreationRecordId
        $childNodeId = [string]$relationship.ChildCreationRecordId

        if (
            [string]::IsNullOrWhiteSpace($parentNodeId) -or
            [string]::IsNullOrWhiteSpace($childNodeId)
        ) {
            $unlinkedRelationships.Add($relationship)

            $anomalies.Add([PSCustomObject]@{
                Type = 'ConfirmedRelationshipMissingNodeIdentity'
                ParentCreationRecordId = $parentNodeId
                ChildCreationRecordId = $childNodeId
            })

            continue
        }

        if (
            -not $nodeLookup.ContainsKey($parentNodeId) -or
            -not $nodeLookup.ContainsKey($childNodeId)
        ) {
            $unlinkedRelationships.Add($relationship)

            $anomalies.Add([PSCustomObject]@{
                Type = 'RelationshipNodeNotFound'
                ParentCreationRecordId = $parentNodeId
                ChildCreationRecordId = $childNodeId
            })

            continue
        }

        if ($parentNodeId -eq $childNodeId) {
            $unlinkedRelationships.Add($relationship)

            $anomalies.Add([PSCustomObject]@{
                Type = 'SelfReferencingTreeEdge'
                CreationRecordId = $parentNodeId
            })

            continue
        }

        $parentNode = $nodeLookup[$parentNodeId]
        $childNode = $nodeLookup[$childNodeId]

        if ($null -ne $childNode.ParentNodeId) {
            $unlinkedRelationships.Add($relationship)

            $anomalies.Add([PSCustomObject]@{
                Type = 'MultipleConfirmedParents'
                ChildCreationRecordId = $childNodeId
                ExistingParentCreationRecordId = $childNode.ParentNodeId
                AdditionalParentCreationRecordId = $parentNodeId
            })

            continue
        }

        # Check whether adding this edge would create a cycle.
        $currentNodeId = $parentNodeId
        $wouldCreateCycle = $false

        while (-not [string]::IsNullOrWhiteSpace($currentNodeId)) {

            if ($currentNodeId -eq $childNodeId) {
                $wouldCreateCycle = $true
                break
            }

            if (-not $nodeLookup.ContainsKey($currentNodeId)) {
                break
            }

            $currentNodeId = $nodeLookup[$currentNodeId].ParentNodeId
        }

        if ($wouldCreateCycle) {
            $unlinkedRelationships.Add($relationship)

            $anomalies.Add([PSCustomObject]@{
                Type = 'ProcessTreeCycleDetected'
                ParentCreationRecordId = $parentNodeId
                ChildCreationRecordId = $childNodeId
            })

            continue
        }

        # Connect the two process instances.
        $childNode.ParentNodeId = $parentNodeId

        $parentChildren = @($parentNode.ChildNodeIds) + @($childNodeId)
        $parentNode.ChildNodeIds = $parentChildren

        $edges.Add([PSCustomObject]@{
            ParentNodeId = $parentNodeId
            ChildNodeId = $childNodeId
            ParentProcessId = $parentNode.ProcessId
            ChildProcessId = $childNode.ProcessId
            RelationshipStatus = 'Confirmed'
        })
    }

    # Nodes without a confirmed parent are roots of observed trees.
    $rootNodes = @(
        $nodes | Where-Object {
            [string]::IsNullOrWhiteSpace([string]$_.ParentNodeId)
        }
    )

    foreach ($root in $rootNodes) {
        $root.IsObservedRoot = $true
    }

    # Build a separate tree for each observed root.
    $trees = [System.Collections.Generic.List[object]]::new()

    foreach ($root in $rootNodes) {

        $treeNodes = [System.Collections.Generic.List[object]]::new()
        $visited = [System.Collections.Generic.HashSet[string]]::new()

        $queue = [System.Collections.Generic.Queue[string]]::new()
        $queue.Enqueue([string]$root.NodeId)

        while ($queue.Count -gt 0) {

            $currentNodeId = $queue.Dequeue()

            if (-not $visited.Add($currentNodeId)) {
                continue
            }

            $currentNode = $nodeLookup[$currentNodeId]
            $treeNodes.Add($currentNode)

            foreach ($childNodeId in @($currentNode.ChildNodeIds)) {
                $queue.Enqueue([string]$childNodeId)
            }
        }

        $trees.Add([PSCustomObject]@{
            RootNodeId = $root.NodeId
            RootProcessId = $root.ProcessId
            RootProcessName = $root.ProcessName
            Nodes = @($treeNodes.ToArray())
            NodeCount = $treeNodes.Count
        })
    }

    return [PSCustomObject]@{
        Trees = @($trees.ToArray())
        Nodes = @($nodes.ToArray())
        Edges = @($edges.ToArray())
        UnlinkedRelationships = @($unlinkedRelationships.ToArray())
        Anomalies = @(
            @($AncestryResult.Anomalies) + @($anomalies.ToArray())
        )
    }
}
