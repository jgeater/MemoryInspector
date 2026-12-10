# Security and Code Quality Review

Review date: 2026-12-10

## Review status

| Finding | Status | Verification |
|---|---|---|
| CSV formula injection | ✅ FIXED | Formula detection now covers comprehensive leading whitespace/control handling. |
| Resident final-page rounding | ✅ FIXED | Resident accounting now uses exact remaining-image-byte accounting. |
| UNC module path normalization | ✅ FIXED | Extended and NT UNC prefixes now convert to valid UNC DOS paths. |
| Staged export write/flush cleanup | ✅ FIXED | Staged files are deleted after write or flush failures. |
| Direct regression coverage | ✅ ADDED | Unit coverage now includes formula whitespace, UNC prefixes, and partial-page accounting. |

## Security findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | ✅ RESOLVED | MemoryInspector/MemoryInspector.cpp | 697-720 | CSV formula protection now covers comprehensive leading whitespace/control handling. | 9/10 |

### CSV formula injection

Module name, company, file version, product name, and path values are exported through `CsvField()`. The function skips whitespace recognized by `std::iswspace` plus CR/LF, then prefixes formula-significant `=`, `+`, `-`, or `@` fields with a literal apostrophe.

## Code quality findings

| # | Severity | File | Lines | Issue | Confidence |
|---|----------|------|-------|-------|------------|
| 1 | ✅ RESOLVED | MemoryInspector/MemoryInspector.cpp | 196-209 | Win32 and NT UNC prefixes now normalize to valid UNC DOS paths. | 9/10 |
| 2 | ✅ RESOLVED | MemoryInspector/MemoryInspector.cpp | 723-742, 1160-1196 | Staged export files are removed after write or flush failures. | 9/10 |
| 3 | ✅ RESOLVED | MemoryInspector/MemoryInspector.cpp | 697-720 | Formula protection now covers comprehensive leading whitespace/control variants. | 9/10 |
| 4 | ✅ RESOLVED | Tests/MemoryInspectorTests.cpp | 29-114 | Unit coverage now includes formula whitespace, UNC normalization, and partial-page accounting. | 9/10 |

### UNC module path normalization

The normalization function now converts Win32/NT UNC prefixes to valid UNC DOS paths. It maps `\\?\UNC\server\share\...` and `\??\UNC\server\share\...` to `\\server\share\...` before metadata lookup.

### Staged export cleanup

`WriteExport()` now closes the staged file and deletes it if `WriteBytes()` or `FlushFileBuffers()` fails or throws. This prevents partial hidden temporary files from surviving export failures.

### Resident working-set rounding — fixed

`ReadResidentBytes()` now uses only the remaining image bytes for the final resident page, so an unaligned `SizeOfImage` cannot contribute a full extra page. Unit/integration coverage should continue to assert exact partial-page behavior with a pure accounting helper or mockable page-query boundary.

### Test coverage

Unit coverage now includes formula triggers and CR/LF-leading formula text, Win32/NT UNC normalization, and exact resident page/partial-page accounting. Export transaction write/flush failure cleanup remains best covered by integration tests that can induce filesystem failures.

## Scope

This review was limited to the current workspace implementation and export paths. It does not prove that the heuristics or machine configuration are malicious; module-memory and classification findings remain diagnostic estimates.
