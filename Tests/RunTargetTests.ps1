param(
	[Parameter(Mandatory = $true)][string] $Executable,
	[Parameter(Mandatory = $true)][string] $TargetExecutable,
	[Parameter(Mandatory = $true)][ValidateSet(32, 64)][int] $TargetArchitecture,
	[switch] $ExpectUnsupported
)

$ErrorActionPreference = 'Stop'
$inspectorSource = (Resolve-Path -LiteralPath $Executable).Path
$targetSource = (Resolve-Path -LiteralPath $TargetExecutable).Path
$directory = Join-Path ([System.IO.Path]::GetTempPath()) ('MemoryInspectorTargetTest_' + [char]0x6d4b + '_' + [guid]::NewGuid().ToString('N'))
$inspectorPath = Join-Path $directory 'MemoryInspector.exe'
$target = $null

function Assert-True([bool] $Condition, [string] $Message) {
	if (-not $Condition) { throw $Message }
}

function Invoke-Inspector([string] $Arguments) {
	$start = New-Object System.Diagnostics.ProcessStartInfo
	$start.FileName = $inspectorPath
	$start.Arguments = $Arguments
	$start.WorkingDirectory = [System.IO.Path]::GetTempPath()
	$start.UseShellExecute = $false
	$start.RedirectStandardOutput = $true
	$start.RedirectStandardError = $true
	$start.StandardOutputEncoding = New-Object System.Text.UTF8Encoding
	$process = New-Object System.Diagnostics.Process
	$process.StartInfo = $start
	try {
		Assert-True ($process.Start()) 'Inspector did not start'
		$stdoutTask = $process.StandardOutput.ReadToEndAsync()
		$stderrTask = $process.StandardError.ReadToEndAsync()
		Assert-True ($process.WaitForExit(60000)) 'Inspection timed out'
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
	Copy-Item -LiteralPath $inspectorSource -Destination $inspectorPath
	$help = Invoke-Inspector '--help'
	Assert-True ($help.ExitCode -eq 0 -and $help.Output.Contains('--pid <PID>')) 'Help output'
	foreach ($invalid in @('--pid', '--pid 0', '--pid -1', '--pid 12x', '--pid 4294967296', '--unknown', '--pid 1 extra', '--observe', '--observe 0', '--observe 12x', '--observe 1 extra')) {
		$bad = Invoke-Inspector $invalid
		Assert-True ($bad.ExitCode -eq 1 -and $bad.ErrorOutput.Contains('MemoryInspector error:')) ("Invalid arguments: $invalid")
	}
	Assert-True (@(Get-ChildItem -LiteralPath $directory -Filter 'MemoryReport_*.txt').Count -eq 0) 'Invalid arguments created reports'

	$start = New-Object System.Diagnostics.ProcessStartInfo
	$start.FileName = $targetSource
	$start.UseShellExecute = $false
	$start.RedirectStandardOutput = $true
	$start.RedirectStandardInput = $true
	$target = New-Object System.Diagnostics.Process
	$target.StartInfo = $start
	Assert-True ($target.Start()) 'Target did not start'
	$readyTask = $target.StandardOutput.ReadLineAsync()
	Assert-True ($readyTask.Wait(10000) -and $readyTask.Result -eq 'READY') 'Target did not allocate memory and become ready'
	$result = Invoke-Inspector ("--PID " + $target.Id)
	if ($ExpectUnsupported) {
		Assert-True ($result.ExitCode -eq 1 -and $result.ErrorOutput.Contains('Run the x64')) 'x86-to-x64 must give actionable error'
		Assert-True (@(Get-ChildItem -LiteralPath $directory -Filter 'MemoryReport_*.txt').Count -eq 0) 'Unsupported target created report'
	}
	else {
		Assert-True ($result.ExitCode -eq 0 -or $result.ExitCode -eq 2) ("Target inspection failed: " + $result.ErrorOutput)
		$reports = @(Get-ChildItem -LiteralPath $directory -Filter 'MemoryReport_*.txt')
		Assert-True ($reports.Count -eq 1) 'Report not saved beside inspector'
		$text = [System.IO.File]::ReadAllText($reports[0].FullName, [System.Text.Encoding]::UTF8)
		Assert-True ($text.Contains('Scope: external same-user process')) 'External scope missing'
		Assert-True ([regex]::IsMatch($text, "(?m)^PID: $($target.Id)\r?$")) 'Reported inspector PID instead of target PID'
		Assert-True ([regex]::IsMatch($text, "(?m)^Architecture: $TargetArchitecture-bit\r?$")) 'Wrong target architecture'
		Assert-True ($text.Contains("Path: $targetSource")) 'Wrong target executable path'
		foreach ($label in @('Private Bytes', 'Working Set', 'Virtual Committed')) {
			$match = [regex]::Match($text, "(?m)^${label}: (\d+\.\d) MB\r?$")
			Assert-True ($match.Success) ("Missing target counter: $label")
			$value = [double]::Parse($match.Groups[1].Value, [System.Globalization.CultureInfo]::InvariantCulture)
			Assert-True ($value -ge 64.0) ("Did not measure 64 MB target allocation: $label")
		}
		$csvPath = Join-Path $directory ("Modules_{0}.csv" -f $target.Id)
		$rows = @(Import-Csv -LiteralPath $csvPath -Encoding UTF8)
		$targetModule = @($rows | Where-Object { $_.Path -eq $targetSource })
		Assert-True ($targetModule.Count -eq 1) 'Target executable not in module list'
		Assert-True ($targetModule[0].SuspectedInjected -eq 'false') 'Rule A incorrectly used inspector directory'
		Assert-True (@($rows | Where-Object { $_.Path -eq $inspectorPath }).Count -eq 0) 'Inspector module leaked into target report'
		Assert-True ([regex]::IsMatch($text, '(?m)^Resident In Working Set: (?:\d+\.\d MB|Unavailable \(see warnings\))\r?$')) 'Module resident working-set field missing'
		$total = [int][regex]::Match($text, 'Total Modules: (\d+)').Groups[1].Value
		Assert-True ($rows.Count -eq $total) 'Target CSV/module summary disagreement'
		$full = ($text -split 'Full Module List\r?\n-+\r?\n', 2)[1]
		$full = ($full -split 'Potentially Injected Modules\r?\n', 2)[0]
		$digits = $TargetArchitecture / 4
		Assert-True ([regex]::Matches($full, "(?m)^Base: 0x[0-9A-F]{$digits}\r?$").Count -eq $total) 'Wrong target address width'
	}
	$target.StandardInput.WriteLine()
	Assert-True ($target.WaitForExit(10000)) 'Target did not exit'
	$exited = Invoke-Inspector ("--pid " + $target.Id)
	Assert-True ($exited.ExitCode -eq 1 -and $exited.ErrorOutput.Length -gt 0) 'Exited process inspection silently succeeded'
	Write-Output "Target tests passed ($TargetArchitecture-bit target; unsupported=$ExpectUnsupported)."
}
finally {
	if ($null -ne $target) {
		if (-not $target.HasExited) { $target.Kill(); $target.WaitForExit() }
		$target.Dispose()
	}
	foreach ($report in @(Get-ChildItem -LiteralPath $directory -Filter 'MemoryReport_*.txt')) {
		Remove-Item -LiteralPath $report.FullName
	}
	foreach ($csv in @(Get-ChildItem -LiteralPath $directory -Filter 'Modules_*.csv' -ErrorAction SilentlyContinue)) {
		Remove-Item -LiteralPath $csv.FullName
	}
	if (Test-Path -LiteralPath $inspectorPath) { Remove-Item -LiteralPath $inspectorPath }
	Remove-Item -LiteralPath $directory
}
