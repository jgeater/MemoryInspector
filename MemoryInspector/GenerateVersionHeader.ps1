param(
	[Parameter(Mandatory = $true)][string] $OutputPath
)

$ErrorActionPreference = 'Stop'
$now = Get-Date
$versionNumeric = '{0},{1},{2},0' -f $now.Year, $now.Month, $now.Day
$versionString = '{0}.{1}.{2}.0' -f $now.Year, $now.Month, $now.Day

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
