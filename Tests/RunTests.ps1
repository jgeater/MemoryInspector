param(
	[Parameter(Mandatory = $true)][string] $Executable,
	[Parameter(Mandatory = $true)][ValidateSet(32, 64)][int] $Architecture
)

$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $Executable).Path
$directory = Join-Path ([System.IO.Path]::GetTempPath()) ('MemoryInspectorTest_' + [char]0x6d4b + '_' + [guid]::NewGuid().ToString('N'))
$testExe = Join-Path $directory 'MemoryInspector.exe'

function Assert-True([bool] $Condition, [string] $Message) {
	if (-not $Condition) { throw $Message }
}

function Invoke-Inspector([string] $Arguments = '') {
	$start = New-Object System.Diagnostics.ProcessStartInfo
	$start.FileName = $testExe
	$start.Arguments = $Arguments
	$start.WorkingDirectory = [System.IO.Path]::GetTempPath()
	$start.UseShellExecute = $false
	$start.RedirectStandardOutput = $true
	$start.RedirectStandardError = $true
	$start.StandardOutputEncoding = New-Object System.Text.UTF8Encoding
	$start.StandardErrorEncoding = New-Object System.Text.UTF8Encoding
	$process = New-Object System.Diagnostics.Process
	$process.StartInfo = $start
	try {
		Assert-True ($process.Start()) 'Failed to start inspector'
		$stdoutTask = $process.StandardOutput.ReadToEndAsync()
		$stderrTask = $process.StandardError.ReadToEndAsync()
		Assert-True ($process.WaitForExit(60000)) 'Inspector did not finish within 60 seconds'
		return [pscustomobject]@{
			ExitCode = $process.ExitCode
			Output = $stdoutTask.GetAwaiter().GetResult()
			ErrorOutput = $stderrTask.GetAwaiter().GetResult()
		}
	}
	finally {
		if (-not $process.HasExited) { $process.Kill() }
		$process.Dispose()
	}
}

New-Item -ItemType Directory -Path $directory | Out-Null
try {
	Copy-Item -LiteralPath $source -Destination $testExe
	$result = Invoke-Inspector
	Assert-True ($result.ExitCode -eq 0 -or $result.ExitCode -eq 2) ("Inspector failed: " + $result.ErrorOutput)
	Assert-True ([string]::IsNullOrEmpty($result.ErrorOutput)) 'Unexpected stderr on successful export'
	$reports = @(Get-ChildItem -LiteralPath $directory -Filter 'MemoryReport_*.txt')
	Assert-True ($reports.Count -eq 1) 'Expected exactly one report beside EXE'
	Assert-True ($reports[0].Name -match '^MemoryReport_.+_\d{8}_\d{6}(?:_\d+)?\.txt$') 'Report filename shape'
	$text = [System.IO.File]::ReadAllText($reports[0].FullName, [System.Text.Encoding]::UTF8)
	Assert-True ($result.Output.StartsWith($text, [System.StringComparison]::Ordinal)) 'Console/report content differs'
	Assert-True ($text.Contains("Architecture: $Architecture-bit")) 'Wrong architecture'
	Assert-True ($text.Contains("Path: $testExe")) 'Unicode executable path not preserved'
	foreach ($section in @('Environment', 'Process Information', 'Memory Usage', 'Module Summary', 'Full Module List', 'Potentially Injected Modules', 'Largest Modules', 'CLR Detection', 'Warnings')) {
		Assert-True ($text.Contains($section)) ("Missing section: $section")
	}
	$osBuild = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
	Assert-True ($text.Contains("OS Build: $osBuild")) 'OS version manifest did not report the real OS build'
	foreach ($label in @('Physical RAM', 'System Commit Limit', 'Working Set', 'Peak Working Set', 'Private Bytes', 'Memory used by Potentially Injected Modules', 'Memory used by Windows Hotpatch Modules', 'Peak Memory used by Potentially Injected Modules', 'Peak Memory used by Windows Hotpatch Modules', 'Pagefile Usage', 'Peak Pagefile Usage', 'Virtual Size', 'Virtual Committed', 'Virtual Reserved', 'Paged Pool', 'Non-Paged Pool')) {
		Assert-True ([regex]::IsMatch($text, "(?m)^${label}: (?:\d+\.\d MB|Unavailable \(see warnings\))\r?$")) ("Memory format: $label")
	}
	$total = [int][regex]::Match($text, 'Total Modules: (\d+)').Groups[1].Value
	$microsoft = [int][regex]::Match($text, 'Microsoft Modules: (\d+)').Groups[1].Value
	$other = [int][regex]::Match($text, 'Non-Microsoft Modules: (\d+)').Groups[1].Value
	$injected = [int][regex]::Match($text, 'Potentially Injected: (\d+)').Groups[1].Value
	Assert-True ($total -gt 0 -and $total -eq $microsoft + $other) 'Summary counts do not add up'
	$reportedPid = [int][regex]::Match($text, '(?m)^PID: (\d+)\r?$').Groups[1].Value
	Assert-True ($reportedPid -gt 0) 'Report PID not found'
	$csvPath = Join-Path $directory ("Modules_{0}.csv" -f $reportedPid)
	$rows = @(Import-Csv -LiteralPath $csvPath -Encoding UTF8)
	Assert-True ($rows.Count -eq $total) 'CSV module count disagrees with report'
	Assert-True (($rows[0].PSObject.Properties.Name -join ',') -eq 'ModuleName,SizeMB,ResidentWorkingSetMB,PeakResidentWorkingSetMB,Company,Version,Product,Path,WindowsHotpatch,SuspectedInjected') 'CSV columns differ from specification'
	Assert-True (@($rows | Where-Object { $_.SuspectedInjected -eq 'true' }).Count -eq $injected) 'CSV suspected count disagrees with report'
	$full = ($text -split 'Full Module List\r?\n-+\r?\n', 2)[1]
	$full = ($full -split 'Potentially Injected Modules\r?\n', 2)[0]
	Assert-True ([regex]::Matches($full, '(?m)^Module Name: ').Count -eq $total) 'Full module list count'
	Assert-True ([regex]::Matches($full, '\*\*\* POTENTIALLY INJECTED \*\*\*').Count -eq $injected) 'Flag count in full module list'
	$largest = ($text -split 'Largest Modules By Resident Working Set\r?\n-+\r?\n', 2)[1]
	$largest = ($largest -split '\r?\nWarnings\r?\n', 2)[0]
	$sizes = [regex]::Matches($largest, '(?m)^.+ (\d+\.\d) MB resident')
	Assert-True ($sizes.Count -eq $total) 'Largest module list count'
	$previous = [double]::PositiveInfinity
	foreach ($size in $sizes) {
		$value = [double]::Parse($size.Groups[1].Value, [System.Globalization.CultureInfo]::InvariantCulture)
		Assert-True ($value -le $previous) 'Largest modules not sorted descending'
		$previous = $value
	}
	$again = Invoke-Inspector
	Assert-True ($again.ExitCode -eq 0 -or $again.ExitCode -eq 2) 'Second report failed'
	Assert-True (@(Get-ChildItem -LiteralPath $directory -Filter 'MemoryReport_*.txt').Count -eq 2) 'Existing report was overwritten'
	Assert-True ([System.IO.File]::ReadAllText($reports[0].FullName, [System.Text.Encoding]::UTF8) -eq $text) 'First report changed'
	$failureTargetPid = $PID
	$blockedCsvPath = Join-Path $directory ("Modules_{0}.csv" -f $failureTargetPid)
	if (Test-Path -LiteralPath $blockedCsvPath) { Remove-Item -LiteralPath $blockedCsvPath -Recurse }
	New-Item -ItemType Directory -Path $blockedCsvPath | Out-Null
	$failed = Invoke-Inspector ("--PID " + $failureTargetPid)
	Assert-True ($failed.ExitCode -eq 1) 'Export failure did not return exit code 1'
	Assert-True ($failed.ErrorOutput.Contains(("Modules_{0}.csv" -f $failureTargetPid)) -and $failed.ErrorOutput.Contains('MoveFileExW')) 'Export error not explicit'
	Assert-True (-not $failed.Output.Contains('CSV exported:')) 'Export failure claimed CSV success'
	Assert-True (@(Get-ChildItem -LiteralPath $directory -Filter 'MemoryReport_*.txt').Count -eq 2) 'Failed CSV commit left a report from the failed export'
	Write-Output "All $Architecture-bit integration tests passed (initial exit code $($result.ExitCode))."
}
finally {
	foreach ($csv in @(Get-ChildItem -LiteralPath $directory -Filter 'Modules_*.csv' -ErrorAction SilentlyContinue)) {
		Remove-Item -LiteralPath $csv.FullName -Recurse
	}
	foreach ($report in @(Get-ChildItem -LiteralPath $directory -Filter 'MemoryReport_*.txt')) {
		Remove-Item -LiteralPath $report.FullName
	}
	if (Test-Path -LiteralPath $testExe) { Remove-Item -LiteralPath $testExe }
	Remove-Item -LiteralPath $directory
}
