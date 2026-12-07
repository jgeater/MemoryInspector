param(
	[Parameter(Mandatory = $true)][string] $OutputPath
)

$ErrorActionPreference = 'Stop'
$now = Get-Date
$dateKey = $now.ToString('yyyyMMdd')
$counterRoot = if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { $env:TEMP } else { $env:LOCALAPPDATA }
$counterDirectory = Join-Path $counterRoot 'MemoryInspector\BuildVersionCounters'
$counterPath = Join-Path $counterDirectory ("BuildCounter_{0}.txt" -f $dateKey)

New-Item -ItemType Directory -Path $counterDirectory -Force | Out-Null

$counter = 0
if (Test-Path -LiteralPath $counterPath) {
	$raw = Get-Content -LiteralPath $counterPath -Raw
	if (-not [int]::TryParse($raw.Trim(), [ref]$counter)) {
		throw "Invalid build counter contents at $counterPath"
	}
}
$counter++
if ($counter -gt 65535) {
	throw "Build counter exceeded version component limit (65535) for $dateKey."
}
Set-Content -LiteralPath $counterPath -Value $counter -Encoding ASCII

$versionNumeric = '{0},{1},{2},{3}' -f $now.Year, $now.Month, $now.Day, $counter
$versionString = '{0}.{1}.{2}.{3}' -f $now.Year, $now.Month, $now.Day, $counter

$content = @(
	"#define VER_FILEVERSION $versionNumeric"
	"#define VER_FILEVERSION_STR `"$versionString`""
	"#define VER_PRODUCTVERSION $versionNumeric"
	"#define VER_PRODUCTVERSION_STR `"$versionString`""
) -join "`r`n"

$directory = Split-Path -Parent $OutputPath
if (-not [string]::IsNullOrWhiteSpace($directory)) {
	New-Item -ItemType Directory -Path $directory -Force | Out-Null
}

Set-Content -LiteralPath $OutputPath -Value $content -Encoding ASCII
