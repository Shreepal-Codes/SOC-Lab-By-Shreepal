
$ErrorActionPreference = 'Stop'

. "G:\SOC-Investigation-Lab\detections\suspicious-process-chain-review.ps1"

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

function New-TestNode {
    param(
        [string]$NodeId,
        [string]$ProcessId,
        [string]$ProcessName,
        [string]$CommandLine = ''
    )

    [PSCustomObject]@{
        NodeId = $NodeId
        ProcessId = [uint64]$ProcessId
        ProcessName = $ProcessName
        CommandLine = $CommandLine
        ParentProcessId = [uint64]0
        CreationRecordId = $NodeId
        CreatedAt = [DateTimeOffset]::Parse('2026-12-01T10:00:00Z')
        TerminatedAt = $null
        ParentNodeId = $null
        ChildNodeIds = @()
        IsObservedRoot = $false
    }
}

function New-TestEdge {
    param(
        [string]$ParentNodeId,
        [string]$ChildNodeId,
        [string]$Status = 'Confirmed'
    )

    [PSCustomObject]@{
        ParentNodeId = $ParentNodeId
        ChildNodeId = $ChildNodeId
        ParentProcessId = [uint64]1000
        ChildProcessId = [uint64]1001
        RelationshipStatus = $Status
    }
}

function New-TestTreeResult {
    param(
        [object[]]$Nodes,
        [object[]]$Edges
    )

    [PSCustomObject]@{
        Nodes = @($Nodes)
        Edges = @($Edges)
        UnlinkedRelationships = @()
        Anomalies = @()
    }
}

# Test 1: Office -> PowerShell -> cmd.
$nodes = @(
    (New-TestNode '100' '1000' 'WINWORD.EXE' 'WINWORD.EXE document.docx')
    (New-TestNode '101' '1001' 'powershell.exe' 'powershell.exe -NoProfile')
    (New-TestNode '102' '1002' 'cmd.exe' 'cmd.exe /c whoami')
)

$edges = @(
    (New-TestEdge '100' '101')
    (New-TestEdge '101' '102')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'Office to PowerShell to cmd is High priority' (
    $result.FindingCount -eq 1 -and
    $result.Findings[0].PatternId -eq 'CHAIN-001' -and
    $result.Findings[0].Priority -eq 'High'
)

Write-TestResult 'Office chain suppresses duplicate PowerShell-to-cmd finding' (
    $result.FindingCount -eq 1
)

# Test 2: PowerShell -> cmd.
$nodes = @(
    (New-TestNode '200' '2000' 'powershell.exe' 'powershell.exe -NoProfile')
    (New-TestNode '201' '2001' 'cmd.exe' 'cmd.exe /c whoami')
)

$edges = @(
    (New-TestEdge '200' '201')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'PowerShell to cmd is Medium priority' (
    $result.FindingCount -eq 1 -and
    $result.Findings[0].PatternId -eq 'CHAIN-002' -and
    $result.Findings[0].Priority -eq 'Medium'
)

# Test 3: cmd -> certutil -> PowerShell.
$nodes = @(
    (New-TestNode '300' '3000' 'cmd.exe' 'cmd.exe /c certutil.exe')
    (New-TestNode '301' '3001' 'certutil.exe' 'certutil.exe -urlcache example')
    (New-TestNode '302' '3002' 'powershell.exe' 'powershell.exe -enc example')
)

$edges = @(
    (New-TestEdge '300' '301')
    (New-TestEdge '301' '302')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'cmd to certutil to PowerShell is detected' (
    $result.FindingCount -eq 1 -and
    $result.Findings[0].PatternId -eq 'CHAIN-003' -and
    $result.Findings[0].Priority -eq 'Medium'
)

# Test 4: Unconfirmed relationships must not create findings.
$nodes = @(
    (New-TestNode '400' '4000' 'powershell.exe')
    (New-TestNode '401' '4001' 'cmd.exe')
)

$edges = @(
    (New-TestEdge '400' '401' 'Unresolved')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'Unconfirmed edges are ignored' (
    $result.FindingCount -eq 0 -and
    $result.Status -eq 'NoPatternMatch'
)

# Test 5: Missing command line must not erase a valid chain.
$nodes = @(
    (New-TestNode '500' '5000' 'powershell.exe' '')
    (New-TestNode '501' '5001' 'cmd.exe' 'cmd.exe /c whoami')
)

$edges = @(
    (New-TestEdge '500' '501')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'Chain is detected when command line is missing' (
    $result.FindingCount -eq 1 -and
    $result.Findings[0].CommandLineStatuses[0] -eq 'Missing' -and
    $result.Findings[0].CommandLineStatuses[1] -eq 'Available'
)

# Test 6: Unrelated process chains should not match.
$nodes = @(
    (New-TestNode '600' '6000' 'explorer.exe')
    (New-TestNode '601' '6001' 'notepad.exe')
)

$edges = @(
    (New-TestEdge '600' '601')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'Unrelated process chain produces no finding' (
    $result.FindingCount -eq 0 -and
    $result.Status -eq 'NoPatternMatch'
)

# Test 7: Missing required input property is rejected.
$malformedInput = [PSCustomObject]@{
    Nodes = @()
}

$threwExpectedError = $false

try {
    Invoke-SuspiciousProcessChainReview $malformedInput
}
catch {
    $threwExpectedError = $_.Exception.Message -like '*missing required property: Edges*'
}

Write-TestResult 'Missing required input property is rejected' (
    $threwExpectedError
)

# Test 8: Duplicate NodeIds are reported as input issues.
$nodes = @(
    (New-TestNode '700' '7000' 'explorer.exe')
    (New-TestNode '700' '7001' 'notepad.exe')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes @()
)

Write-TestResult 'Duplicate NodeIds are reported' (
    $result.InputIssues.Count -eq 1 -and
    $result.InputIssues[0].Type -eq 'DuplicateNodeId' -and
    $result.Status -eq 'ReviewRecommended'
)
# Test 9: Self-referencing confirmed edges are reported.
$nodes = @(
    (New-TestNode '800' '8000' 'powershell.exe')
)

$edges = @(
    (New-TestEdge '800' '800')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'Self-referencing confirmed edge is reported' (
    $result.InputIssues.Count -eq 1 -and
    $result.InputIssues[0].Type -eq 'SelfReferencingEdge' -and
    $result.Status -eq 'ReviewRecommended'
)
# Test 10: Cyclic confirmed relationships are reported.
$nodes = @(
    (New-TestNode '900' '9000' 'powershell.exe')
    (New-TestNode '901' '9001' 'cmd.exe')
)

$edges = @(
    (New-TestEdge '900' '901')
    (New-TestEdge '901' '900')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'Cyclic confirmed relationships are reported' (
    $result.InputIssues.Count -eq 1 -and
    $result.InputIssues[0].Type -eq 'CyclicConfirmedRelationships' -and
    $result.FindingCount -eq 0 -and
    $result.Status -eq 'ReviewRecommended'
)
# Test 11: A disconnected cycle suppresses findings from the entire graph.
$nodes = @(
    (New-TestNode '910' '9100' 'powershell.exe')
    (New-TestNode '911' '9101' 'cmd.exe')
    (New-TestNode '912' '9102' 'explorer.exe')
    (New-TestNode '913' '9103' 'notepad.exe')
)

$edges = @(
    (New-TestEdge '910' '911')
    (New-TestEdge '912' '913')
    (New-TestEdge '913' '912')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'Disconnected cycle suppresses findings' (
    $result.InputIssues.Count -eq 1 -and
    $result.InputIssues[0].Type -eq 'CyclicConfirmedRelationships' -and
    $result.FindingCount -eq 0 -and
    $result.Status -eq 'ReviewRecommended'
)
# Test 12: Duplicate confirmed edges must not duplicate findings.
$nodes = @(
    (New-TestNode '920' '9200' 'cmd.exe')
    (New-TestNode '921' '9201' 'certutil.exe')
    (New-TestNode '922' '9202' 'powershell.exe')
)

$edges = @(
    (New-TestEdge '920' '921')
    (New-TestEdge '920' '921')
    (New-TestEdge '921' '922')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

Write-TestResult 'Duplicate confirmed edges do not duplicate findings' (
    $result.FindingCount -eq 1 -and
    $result.Findings[0].PatternId -eq 'CHAIN-003'
)
# Test 13: Findings retain exact confirmed relationship evidence.
$nodes = @(
    (New-TestNode '930' '9300' 'WINWORD.EXE')
    (New-TestNode '931' '9301' 'powershell.exe')
    (New-TestNode '932' '9302' 'cmd.exe')
)

$edges = @(
    (New-TestEdge '930' '931')
    (New-TestEdge '931' '932')
)

$result = Invoke-SuspiciousProcessChainReview (
    New-TestTreeResult $nodes $edges
)

$relationshipEvidence = $result.Findings[0].RelationshipEvidence

Write-TestResult 'Finding retains both confirmed relationships in chain order' (
    $result.FindingCount -eq 1 -and
    $null -ne $relationshipEvidence -and
    $relationshipEvidence.Count -eq 2 -and
    $relationshipEvidence[0].ParentNodeId -eq '930' -and
    $relationshipEvidence[0].ChildNodeId -eq '931' -and
    $relationshipEvidence[1].ParentNodeId -eq '931' -and
    $relationshipEvidence[1].ChildNodeId -eq '932'
)

Write-TestResult 'Relationship evidence retains process identities' (
    $relationshipEvidence.Count -eq 2 -and
    $relationshipEvidence[0].ParentProcessName -eq 'WINWORD.EXE' -and
    $relationshipEvidence[0].ParentProcessId -eq [uint64]9300 -and
    $relationshipEvidence[0].ChildProcessName -eq 'powershell.exe' -and
    $relationshipEvidence[0].ChildProcessId -eq [uint64]9301 -and
    $relationshipEvidence[0].RelationshipStatus -eq 'Confirmed'
)
Write-Host "`n========================================"
Write-Host "Suspicious Process Chain Review Results"
Write-Host "========================================"
Write-Host "Passed: $script:Passed" -ForegroundColor Green
Write-Host "Failed: $script:Failed" -ForegroundColor Red
Write-Host "Total:  $($script:Passed + $script:Failed)"

if ($script:Failed -gt 0) {
    throw "Suspicious process chain review tests failed."
}
