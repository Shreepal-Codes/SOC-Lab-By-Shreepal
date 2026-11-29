
$ErrorActionPreference = 'Stop'

. "G:\SOC-Investigation-Lab\analysis\process-tree-reconstruction.ps1"

$script:Passed = 0
$script:Failed = 0

function Write-TestResult {
    param(
        [string]$Name,
        [bool]$Condition
    )

    if ($Condition) {
        $script:Passed++
        Write-Host "[PASS] $Name" -ForegroundColor Green
    }
    else {
        $script:Failed++
        Write-Host "[FAIL] $Name" -ForegroundColor Red
    }
}

function New-TestInstance {
    param(
        [string]$ProcessId,
        [string]$ProcessName,
        [string]$CreationRecordId,
        [string]$ParentProcessId = '0'
    )

    [PSCustomObject]@{
        ProcessId = [uint64]$ProcessId
        ProcessName = $ProcessName
        ParentProcessId = [uint64]$ParentProcessId
        CreatedAt = [DateTimeOffset]::Parse('2026-11-29T10:00:00Z')
        TerminatedAt = $null
        Lifetime = $null
        Status = 'NoTerminationObserved'
        CreationRecordId = $CreationRecordId
        TerminationRecordId = $null
    }
}

function New-TestRelationship {
    param(
        [string]$ParentProcessId,
        [string]$ChildProcessId,
        [string]$ParentCreationRecordId,
        [string]$ChildCreationRecordId,
        [string]$Status = 'Confirmed'
    )

    [PSCustomObject]@{
        ParentProcessId = [uint64]$ParentProcessId
        ChildProcessId = [uint64]$ChildProcessId
        ParentCreationRecordId = $ParentCreationRecordId
        ChildCreationRecordId = $ChildCreationRecordId
        RelationshipStatus = $Status
        Reason = 'TestRelationship'
    }
}

function New-TestAncestryResult {
    param(
        [object[]]$Instances,
        [object[]]$Relationships
    )

    [PSCustomObject]@{
        ProcessInstances = @($Instances)
        Relationships = @($Relationships)
        Anomalies = @()
    }
}

# Test 1: One parent and one child.
$instances = @(
    (New-TestInstance '100' 'explorer.exe' '1')
    (New-TestInstance '200' 'cmd.exe' '2' '100')
)

$relationships = @(
    (New-TestRelationship '100' '200' '1' '2')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances $relationships
)

Write-TestResult 'Single parent-child tree reconstructed' (
    $result.Trees.Count -eq 1 -and
    $result.Trees[0].NodeCount -eq 2 -and
    $result.Edges.Count -eq 1
)

# Test 2: One parent with multiple children.
$instances = @(
    (New-TestInstance '100' 'explorer.exe' '10')
    (New-TestInstance '200' 'cmd.exe' '11' '100')
    (New-TestInstance '300' 'powershell.exe' '12' '100')
    (New-TestInstance '400' 'notepad.exe' '13' '100')
)

$relationships = @(
    (New-TestRelationship '100' '200' '10' '11')
    (New-TestRelationship '100' '300' '10' '12')
    (New-TestRelationship '100' '400' '10' '13')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances $relationships
)

Write-TestResult 'Multiple children branch from one parent' (
    $result.Trees.Count -eq 1 -and
    $result.Trees[0].NodeCount -eq 4 -and
    $result.Edges.Count -eq 3
)

# Test 3: Multiple generations.
$instances = @(
    (New-TestInstance '100' 'explorer.exe' '20')
    (New-TestInstance '200' 'powershell.exe' '21' '100')
    (New-TestInstance '300' 'cmd.exe' '22' '200')
    (New-TestInstance '400' 'ping.exe' '23' '300')
)

$relationships = @(
    (New-TestRelationship '100' '200' '20' '21')
    (New-TestRelationship '200' '300' '21' '22')
    (New-TestRelationship '300' '400' '22' '23')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances $relationships
)

Write-TestResult 'Three-level ancestry reconstructed' (
    $result.Trees.Count -eq 1 -and
    $result.Trees[0].NodeCount -eq 4 -and
    $result.Edges.Count -eq 3
)

# Test 4: Two independent trees.
$instances = @(
    (New-TestInstance '100' 'explorer.exe' '30')
    (New-TestInstance '200' 'cmd.exe' '31' '100')
    (New-TestInstance '300' 'services.exe' '32')
    (New-TestInstance '400' 'svchost.exe' '33' '300')
)

$relationships = @(
    (New-TestRelationship '100' '200' '30' '31')
    (New-TestRelationship '300' '400' '32' '33')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances $relationships
)

Write-TestResult 'Independent process trees remain separate' (
    $result.Trees.Count -eq 2 -and
    $result.Edges.Count -eq 2
)

# Test 5: PID reuse must not merge process instances.
$instances = @(
    (New-TestInstance '500' 'explorer.exe' '40')
    (New-TestInstance '500' 'notepad.exe' '41')
    (New-TestInstance '600' 'cmd.exe' '42' '500')
)

$relationships = @(
    (New-TestRelationship '500' '600' '41' '42')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances $relationships
)

$cmdNode = $result.Nodes |
    Where-Object { $_.CreationRecordId -eq '42' }

Write-TestResult 'PID reuse keeps process instances distinct' (
    $result.Nodes.Count -eq 3 -and
    $result.Trees.Count -eq 2 -and
    $cmdNode.ParentNodeId -eq '41'
)

# Test 6: Unresolved relationships must not create edges.
$instances = @(
    (New-TestInstance '700' 'powershell.exe' '50' '999')
)

$relationships = @(
    (New-TestRelationship '999' '700' 'missing' '50' 'Unresolved')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances $relationships
)

Write-TestResult 'Unresolved parent remains unlinked' (
    $result.Edges.Count -eq 0 -and
    $result.UnlinkedRelationships.Count -eq 1 -and
    $result.Trees.Count -eq 1
)

# Test 7: Ambiguous relationships must not create edges.
$instances = @(
    (New-TestInstance '800' 'explorer.exe' '60')
    (New-TestInstance '801' 'cmd.exe' '61' '800')
)

$relationships = @(
    (New-TestRelationship '800' '801' '60' '61' 'Ambiguous')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances $relationships
)

Write-TestResult 'Ambiguous parent remains unlinked' (
    $result.Edges.Count -eq 0 -and
    $result.UnlinkedRelationships.Count -eq 1
)

# Test 8: Missing creation record identity.
$instances = @(
    (New-TestInstance '900' 'explorer.exe' '')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances @()
)

Write-TestResult 'Missing creation identity is reported' (
    $result.Nodes.Count -eq 0 -and
    $result.Anomalies.Type -contains 'MissingCreationRecordId'
)

# Test 9: Multiple confirmed parents for one child.
$instances = @(
    (New-TestInstance '1000' 'explorer.exe' '70')
    (New-TestInstance '1001' 'services.exe' '71')
    (New-TestInstance '1002' 'cmd.exe' '72')
)

$relationships = @(
    (New-TestRelationship '1000' '1002' '70' '72')
    (New-TestRelationship '1001' '1002' '71' '72')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances $relationships
)

Write-TestResult 'Multiple confirmed parents are rejected' (
    $result.Edges.Count -eq 1 -and
    $result.UnlinkedRelationships.Count -eq 1 -and
    $result.Anomalies.Type -contains 'MultipleConfirmedParents'
)

# Test 10: Cycle detection.
$instances = @(
    (New-TestInstance '1100' 'explorer.exe' '80')
    (New-TestInstance '1101' 'cmd.exe' '81')
    (New-TestInstance '1102' 'powershell.exe' '82')
)

$relationships = @(
    (New-TestRelationship '1100' '1101' '80' '81')
    (New-TestRelationship '1101' '1102' '81' '82')
    (New-TestRelationship '1102' '1100' '82' '80')
)

$result = Invoke-ProcessTreeReconstruction (
    New-TestAncestryResult $instances $relationships
)

Write-TestResult 'Process tree cycles are detected and rejected' (
    $result.Edges.Count -eq 2 -and
    $result.UnlinkedRelationships.Count -eq 1 -and
    $result.Anomalies.Type -contains 'ProcessTreeCycleDetected'
)

Write-Host "`n==============================="
Write-Host "Process Tree Reconstruction Results"
Write-Host "==============================="
Write-Host "Passed: $script:Passed" -ForegroundColor Green
Write-Host "Failed: $script:Failed" -ForegroundColor Red
Write-Host "Total:  $($script:Passed + $script:Failed)"

if ($script:Failed -gt 0) {
    throw "Process tree reconstruction tests failed."
}
