
$ErrorActionPreference = 'Stop'

. "G:\SOC-Investigation-Lab\reporting\process-chain-investigation-report.ps1"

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

function New-TestInvestigationResult {
    param(
        [bool]$MissingCommandLine = $false,
        [bool]$NoFindings = $false
    )

    if ($NoFindings) {
        return [PSCustomObject]@{
            Status = 'NoPatternMatch'
            FindingCount = 0
            HighPriorityCount = 0
            MediumPriorityCount = 0
            Findings = @()
            InputIssues = @()
            UnlinkedRelationships = @()
            Anomalies = @()
        }
    }

    $parentCommandLine = 'powershell.exe -NoProfile'
    $childCommandLine = 'cmd.exe /c echo SOC-LAB-CHAIN-VALIDATION'

    if ($MissingCommandLine) {
        $childCommandLine = ''
    }

    $finding = [PSCustomObject]@{
        PatternId = 'CHAIN-002'
        PatternName = 'PowerShell to command shell'
        Priority = 'Medium'
        NodeIds = @('930', '931')
        ProcessChain = @('powershell.exe', 'cmd.exe')
        ProcessIds = @([uint64]6440, [uint64]14704)
        CommandLines = @($parentCommandLine, $childCommandLine)
        CommandLineStatuses = @('Available', $(if ($MissingCommandLine) { 'Missing' } else { 'Available' }))
        ProcessEvidence = @(
            [PSCustomObject]@{
                NodeId = '930'
                ProcessId = [uint64]6440
                ProcessName = 'powershell.exe'
                CommandLine = $parentCommandLine
                CreatedAt = [DateTimeOffset]::Parse('2026-12-01T10:00:00Z')
                TerminatedAt = [DateTimeOffset]::Parse('2026-12-01T10:00:05Z')
            }
            [PSCustomObject]@{
                NodeId = '931'
                ProcessId = [uint64]14704
                ProcessName = 'cmd.exe'
                CommandLine = $childCommandLine
                CreatedAt = [DateTimeOffset]::Parse('2026-12-01T10:00:01Z')
                TerminatedAt = [DateTimeOffset]::Parse('2026-12-01T10:00:04Z')
            }
        )
        RelationshipEvidence = @(
            [PSCustomObject]@{
                ParentNodeId = '930'
                ParentProcessName = 'powershell.exe'
                ParentProcessId = [uint64]6440
                ChildNodeId = '931'
                ChildProcessName = 'cmd.exe'
                ChildProcessId = [uint64]14704
                RelationshipStatus = 'Confirmed'
            }
        )
    }

    [PSCustomObject]@{
        Status = 'ReviewRecommended'
        FindingCount = 1
        HighPriorityCount = 0
        MediumPriorityCount = 1
        Findings = @($finding)
        InputIssues = @()
        UnlinkedRelationships = @(
            [PSCustomObject]@{
                ParentProcessId = [uint64]13556
                ChildProcessId = [uint64]6440
                Reason = 'Parent process instance was not observed'
            }
        )
        Anomalies = @()
    }
}

# Test 1: Generate a non-empty investigation report.
$result = New-TestInvestigationResult
$report = New-ProcessChainInvestigationReport -DetectionResult $result

Write-TestResult 'Generates a non-empty Markdown report' (
    -not [string]::IsNullOrWhiteSpace($report)
)

# Test 2: Preserve alert identification and priority.
Write-TestResult 'Report identifies the detection pattern and priority' (
    $report -match 'CHAIN-002' -and
    $report -match 'PowerShell to command shell' -and
    $report -match 'Medium'
)

# Test 3: Preserve process identities.
Write-TestResult 'Report preserves process names and PIDs' (
    $report -match 'powershell\.exe' -and
    $report -match 'cmd\.exe' -and
    $report -match '6440' -and
    $report -match '14704'
)

# Test 4: Preserve confirmed relationship evidence.
Write-TestResult 'Report identifies the confirmed parent-child relationship' (
    $report -match 'Confirmed' -and
    $report -match 'Relationship Evidence'
)

# Test 5: Identify missing command-line evidence.
$resultWithMissingCommandLine = New-TestInvestigationResult -MissingCommandLine $true
$missingEvidenceReport = New-ProcessChainInvestigationReport `
    -DetectionResult $resultWithMissingCommandLine

Write-TestResult 'Report identifies missing command-line evidence' (
    $missingEvidenceReport -match 'Missing' -and
    $missingEvidenceReport -match 'Command'
)

# Test 6: Separate observed facts from analyst assessment.
Write-TestResult 'Report separates observed evidence from analyst assessment' (
    $report -match 'Observed Evidence' -and
    $report -match 'Analyst Assessment'
)

# Test 7: Handle a result containing no findings.
$emptyResult = New-TestInvestigationResult -NoFindings $true
$emptyReport = New-ProcessChainInvestigationReport -DetectionResult $emptyResult

Write-TestResult 'Report handles zero findings without errors' (
    -not [string]::IsNullOrWhiteSpace($emptyReport) -and
    $emptyReport -match 'No findings'
)

# Test 8: Include multiple findings in one report.
$multiFindingResult = New-TestInvestigationResult
$secondFinding = $multiFindingResult.Findings[0].PSObject.Copy()
$secondFinding.PatternId = 'CHAIN-003'
$secondFinding.PatternName = 'Command shell to utility to PowerShell'
$secondFinding.Priority = 'High'

$multiFindingResult.Findings = @(
    $multiFindingResult.Findings[0]
    $secondFinding
)
$multiFindingResult.FindingCount = 2
$multiFindingResult.HighPriorityCount = 1
$multiFindingResult.MediumPriorityCount = 1

$multiFindingReport = New-ProcessChainInvestigationReport `
    -DetectionResult $multiFindingResult

Write-TestResult 'Report includes multiple findings' (
    $multiFindingReport -match 'CHAIN-002' -and
    $multiFindingReport -match 'CHAIN-003'
)

# Test 9: Preserve multiple confirmed relationships.
$multiRelationshipResult = New-TestInvestigationResult
$secondRelationship = [PSCustomObject]@{
    ParentNodeId = '931'
    ParentProcessName = 'cmd.exe'
    ParentProcessId = [uint64]14704
    ChildNodeId = '932'
    ChildProcessName = 'certutil.exe'
    ChildProcessId = [uint64]15000
    RelationshipStatus = 'Confirmed'
}

$multiRelationshipResult.Findings[0].RelationshipEvidence = @(
    $multiRelationshipResult.Findings[0].RelationshipEvidence[0]
    $secondRelationship
)

$multiRelationshipReport = New-ProcessChainInvestigationReport `
    -DetectionResult $multiRelationshipResult

Write-TestResult 'Report preserves multiple confirmed relationships' (
    $multiRelationshipReport -match '6440' -and
    $multiRelationshipReport -match '14704' -and
    $multiRelationshipReport -match '15000'
)

# Test 10: Summarize unlinked relationship information.
Write-TestResult 'Report summarizes unlinked relationship evidence' (
    $report -match 'Unlinked relationships: 1' -and
    $report -match 'Parent process instance was not observed'
)
# Test 11: Handle a finding without relationship evidence.
$noRelationshipResult = New-TestInvestigationResult
$noRelationshipResult.Findings[0].RelationshipEvidence = @()

$noRelationshipReport = New-ProcessChainInvestigationReport `
    -DetectionResult $noRelationshipResult

Write-TestResult 'Report handles missing relationship evidence' (
    $noRelationshipReport -match 'No relationship evidence was supplied'
)

# Test 12: Preserve anomaly information.
$anomalyResult = New-TestInvestigationResult
$anomalyResult.Anomalies = @(
    [PSCustomObject]@{
        Type = 'DuplicateProcessEvent'
        Description = 'A duplicate process event was observed.'
    }
)

$anomalyReport = New-ProcessChainInvestigationReport `
    -DetectionResult $anomalyResult

Write-TestResult 'Report preserves anomaly information' (
    $anomalyReport -match 'DuplicateProcessEvent' -and
    $anomalyReport -match 'duplicate process event'
)

# Test 13: Reject null detection input.
$nullInputRejected = $false

try {
    New-ProcessChainInvestigationReport -DetectionResult $null
}
catch {
    $nullInputRejected = $true
}

Write-TestResult 'Report rejects null detection input' (
    $nullInputRejected
)

# Test 14: Reject input without a Findings property.
$invalidInputRejected = $false

try {
    New-ProcessChainInvestigationReport `
        -DetectionResult ([PSCustomObject]@{
            Status = 'ReviewRecommended'
        })
}
catch {
    $invalidInputRejected = $_.Exception.Message -match 'Findings property'
}

Write-TestResult 'Report rejects input without Findings property' (
    $invalidInputRejected
)

# Test 15: Export a report to disk.
$exportTestDirectory = Join-Path $env:TEMP 'SOC-Lab-Report-Export-Test'

$exportedPath = Export-ProcessChainInvestigationReport `
    -DetectionResult (New-TestInvestigationResult) `
    -OutputDirectory $exportTestDirectory

Write-TestResult 'Export creates a Markdown report file' (
    (Test-Path -LiteralPath $exportedPath -PathType Leaf) -and
    $exportedPath.EndsWith('.md')
)

# Test 16: Exported report preserves generated content.
$exportedContent = Get-Content -LiteralPath $exportedPath -Raw

Write-TestResult 'Exported report preserves investigation evidence' (
    $exportedContent -match 'CHAIN-002' -and
    $exportedContent -match '6440' -and
    $exportedContent -match '14704' -and
    $exportedContent -match 'Analyst Assessment'
)

# Test 17: Export creates a missing output directory.
$nestedExportDirectory = Join-Path $exportTestDirectory 'nested\reports'

$nestedExportPath = Export-ProcessChainInvestigationReport `
    -DetectionResult (New-TestInvestigationResult) `
    -OutputDirectory $nestedExportDirectory

Write-TestResult 'Export creates missing output directories' (
    (Test-Path -LiteralPath $nestedExportDirectory -PathType Container) -and
    (Test-Path -LiteralPath $nestedExportPath -PathType Leaf)
)

Write-Host "`n========================================"
Write-Host "Process-Chain Investigation Report Tests"
Write-Host "========================================"
Write-Host "Passed: $script:Passed"
Write-Host "Failed: $script:Failed"
Write-Host "========================================"

if ($script:Failed -gt 0) {
    throw "Process-chain investigation report tests failed."
}
