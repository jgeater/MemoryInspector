# MemoryInspector

Native C++17 Unicode console diagnostics for its own process or a running
same-user process on Windows 10, Windows 11 and Windows Server 2019+.

## Build

Open `MemoryInspector.sln` in Visual Studio 2022 or newer with Desktop development
with C++ and a Windows 10/11 SDK installed. Choose Debug/Release and x86/x64.
The project selects v143 in VS 2022 and v145 in VS 2026. `MemoryInspector.slnx`
is also available for newer Visual Studio versions. The static CRT permits
copying the built EXE to another supported system without a VC++ redistributable.

From a Developer Command Prompt:

```powershell
msbuild MemoryInspector.sln /p:Configuration=Release /p:Platform=x64
msbuild MemoryInspector.sln /p:Configuration=Release /p:Platform=x86
```

The executable's Windows File Version and Product Version are generated at build
time using the local build date and daily build counter in `YYYY.M.D.N` format,
where `N` increments with each local build on that date.

## Recent updates

- `--pid` argument matching is now case-insensitive.
- Module export file naming is now `Modules_<PID>.csv`.
- Report and CSV exports are staged before final placement.
- Added MIT license details and executable copyright metadata.
- Set executable icon from `MemoryInspector/Discover.ico`.

## Usage

```text
MemoryInspector.exe                 (inspect itself)
MemoryInspector.exe --pid 12345     (inspect a running same-user process)
MemoryInspector.exe --pid 12345 --observe 5
MemoryInspector.exe --pid 12345 --observe
MemoryInspector.exe --help
```

`--observe <minutes>` samples module resident memory until the requested duration expires.
`--observe` alone samples until the target PID exits. Both option names are case-insensitive.
If `--observe <minutes>` is used and the PID exits before the window completes, observation
stops immediately, the report is still exported, and `Observation Status: target exited`
is recorded in the report. The report includes the elapsed time and samples collected before
exit; no report is claimed to represent the full requested duration. Warning-only completion
uses exit code `2`; collection/export failure uses exit code `1`.
Observed peak totals include shared resident pages and remain sample-based, not lifetime
historical peaks. Options may be specified in either order, for example `--observe 5 --pid 12345`.

Find the PID in Task Manager's Details tab. Ownership is checked by comparing
process-token user SIDs, not user names. No debug privilege is enabled; only
query/read/synchronize access is requested. Same ownership does not guarantee
access: elevated or protected targets may be denied by Windows. Use a matching
integrity/elevation context where appropriate; access errors are reported.
The x64 inspector supports both x64 and x86 targets. The x86 inspector supports
only x86 targets; a 64-bit target produces an explicit request to use x64.
PID, executable path, architecture, identity, integrity, memory, modules and CLR
information describe the target. Machine/OS/RAM/page-file information describes
the shared host. Rule A uses the target's application directory. The target is
not modified or suspended; exiting during collection produces an explicit error.

Place the inspector EXE in a writable directory. Output goes to the console and to:

```text
MemoryReport_<ComputerName>_<YYYYMMDD_HHMMSS>.txt
Modules_<PID>.csv
```

Both exports are UTF-8 with a BOM and are placed beside the EXE, not in the
working directory. Report timestamps use local time. Existing reports are not
overwritten; collisions receive a numeric suffix. The matching `Modules_<PID>.csv`
file is overwritten for each inspected target PID. Both exports are staged before
final placement, and an unsuccessful CSV commit removes the report from that
export attempt. Errors are reported explicitly; no fallback output directory is used.
Exit codes: 0 = complete; 1 = collection/output failure; 2 = exported with warnings.

### `Modules_<PID>.csv` column definitions

- `ModuleName`: module base filename. If the filename cannot be obtained, this is `Unavailable`.
- `SizeMB`: PE image size reported by `GetModuleInformation`, in MB using 1,048,576 bytes per MB.
- `ResidentWorkingSetMB`: estimated resident bytes from the module's image range currently reported by `QueryWorkingSetEx`, in MB. Shared pages are included; this is not private or exclusive memory usage.
- `PeakResidentWorkingSetMB`: highest resident value observed by repeated `QueryWorkingSetEx` snapshots during collection, in MB. This is an observed collection peak, not a Windows lifetime historical peak.
- `Company`: `CompanyName` value from Windows version resources. If `CompanyName` is blank or unavailable, `LegalCopyright` is used when present; otherwise `Unavailable`.
- `Version`: FileVersion value from Windows version resources, or `Unavailable` when no metadata is available.
- `Product`: ProductName value from Windows version resources, or `Unavailable` when no metadata is available.
- `Path`: full executable or module path reported for the loaded module, or an empty value when unavailable. NT-style paths (for example `\Device\...` or `\SystemRoot\...`) are normalized to DOS-style paths when possible.
- `WindowsHotpatch`: `true` when the module name or path contains recognized Windows hotpatch indicators; otherwise `false`.
- `SuspectedInjected`: `true` when any configured Rule A, B, or C matches; otherwise `false`. Hotpatch modules always have `SuspectedInjected=false`.

Text fields beginning with `=`, `+`, `-`, or `@` (including after leading whitespace) are prefixed with a literal apostrophe in CSV output to prevent spreadsheet formula interpretation.

Resident working-set values can change as Windows trims pages or modules load/unload. Blank `SizeMB` or `ResidentWorkingSetMB` values indicate metadata or measurement was unavailable.

## Included data

Environment, process identity/integrity, OS build, physical RAM, configured page
file size, system commit limit, process memory counters, reserved/committed virtual
address space, full module/version metadata, summary counts, suspected modules
with reasons, each module's PE image size and resident working-set bytes, modules
ranked by resident working-set usage, CLR detection and module CSV.
Memory Usage includes four classification totals: current and observed-peak resident
working-set sums for `Potentially Injected Modules` and `Windows Hotpatch Modules`.
During normal collection, peak values start with the initial module snapshot. With
`--observe`, peak values are updated at one-second intervals for the requested duration
or until the target exits. Windows does not expose a lifetime per-module resident peak;
these values are observed collection peaks, not historical peaks. Shared pages are included, so these totals
must not be interpreted as private or exclusive memory usage. A total is `0.0 MB`
when no modules match the class and `Unavailable (see warnings)` when resident data
could not be measured for a matching module.

Memory values use MB = 1,048,576 bytes and one decimal place. CLR Version is the
loaded runtime DLL's file version. Optional working-set page breakdown is not
implemented.

## Interpretation and limitations

### Windows hotpatch classification

Before the injected-module heuristics run, a module is classified as `WINDOWS HOTPATCH`
when its module name has the exact `_hotpatch.dll` suffix, or when it is under the Windows
directory and contains `hotpatch` in the name or a hotpatch path segment such as
`\hotpatch\`, `\hotpatch-`, or `\hotpatch_`. Matching is case-insensitive.
Windows hotpatch modules are excluded from Rules A, B, and C and are reported as
`WindowsHotpatch=true` in CSV output.

### `POTENTIALLY INJECTED` flagging rules

A module is labeled `POTENTIALLY INJECTED` when **any one** of these rules matches:

- **Rule A (path location):** module path is outside both:
  - the actual Windows directory, and
  - the inspected process application directory.
  Path checks are case-insensitive and require a directory boundary match.
- **Rule B (Company vendor match):** the reported company field (CompanyName, with
  LegalCopyright fallback when CompanyName is blank/unavailable) contains one of the
  configured security/monitoring vendor strings (case-insensitive).
- **Rule C (module name pattern):** module base filename contains one of the configured
  name patterns (case-insensitive).

If multiple rules match, all matched reasons are printed under that module in the
report. Version resources are read using their language translations; module paths are
normalized from NT device forms when possible before metadata lookup, and 32-bit
System32 alias names such as `*_12345.dll` are retried with stripped suffix plus
SysWOW64 and Sysnative fallback paths when present; missing metadata is displayed as
unavailable. Microsoft classification uses the reported company field
(CompanyName with LegalCopyright fallback) containing "Microsoft", not a verified
digital signature; unavailable company metadata is counted with non-Microsoft modules.

A flag does NOT prove injection, malicious behavior or memory-usage causation.
Legitimate plug-ins can be flagged; software without matching paths/names/company
metadata can be missed. Only normally loaded modules visible to PSAPI are listed;
manual mappings, data-file loads and activity in other processes are not detected.
DLL `Size` is the PE image size, not resident/private memory. `Resident In Working Set`
is the number of pages in the module's image range reported by `QueryWorkingSetEx` as
currently resident in this process. Shared pages are included in this value and may
also be counted for other processes; it is not exclusive/private memory usage and
must not be summed as process-private consumption. Module resident usage can change
as Windows trims pages or loads/unloads modules. Pagefile Usage is process commit
charge, not disk page-file occupancy. Page File Size is the sum of configured paging
files; GlobalMemoryStatusEx
TotalPageFile is shown separately as System Commit Limit.

Counters and module lists are sequential, not an atomic snapshot. In self mode,
the utility's own allocations affect measurements. External inspection does not
load code into the target. Module loads/unloads during collection can cause
warnings or collection errors. Run comparable target workloads/configurations on
both machines; use --pid for the affected application's actual memory/modules.
Reports contain user, machine and file-path information; handle them accordingly.

## Tests

Unit tests need only the Windows SDK and compiler. From an x64 or x86 Native Tools
Command Prompt at the solution directory:

```powershell
cl /nologo /std:c++17 /EHsc /MT /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 Tests\MemoryInspectorTests.cpp /Fe:MemoryInspectorTests.exe /link Psapi.lib Version.lib Advapi32.lib
MemoryInspectorTests.exe
```

Integration tests (after building each architecture):

```powershell
powershell -NoProfile -File Tests\RunTests.ps1 -Executable .\x64\Release\MemoryInspector.exe -Architecture 64
powershell -NoProfile -File Tests\RunTests.ps1 -Executable .\Release\MemoryInspector.exe -Architecture 32
```

The integration test uses a unique directory under the OS temporary directory and
removes only the files it creates. It validates Unicode paths, CSV/report agreement,
observation option validation, PID exit handling, and early-exit report export.
memory precision, image-size ordering, OS build reporting and explicit export errors.

External-process tests use a same-user fixture with 64 MB of touched private memory.
Compile the fixture in each architecture's Native Tools Command Prompt:

```powershell
cl /nologo /std:c++17 /EHsc /MT Tests\InspectionTarget.cpp /Fe:InspectionTarget.exe
```

Then, using an inspector and fixture of the desired architectures:

```powershell
powershell -NoProfile -File Tests\RunTargetTests.ps1 -Executable .\x64\Release\MemoryInspector.exe -TargetExecutable .\InspectionTarget.exe -TargetArchitecture 64
```

Use `-TargetArchitecture 32` for an x86 fixture. To test rejecting an x64 fixture
from the x86 inspector, specify `-TargetArchitecture 64 -ExpectUnsupported`.
Tests verify the target PID/path, known memory allocation, target module list,
Rule A application-directory selection, address width, output location, argument
validation, help and exited-process errors. The fixture is stopped and test
exports are removed at completion.

## License

MIT License. See `LICENSE.txt`.

Copyright (c) 2026 James Geater.
