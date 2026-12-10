# Security and Code Quality Review

Review date: 2026-12-10

## Security findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | MemoryInspector/MemoryInspector.cpp | 691-699, 1127-1136 | CSV formula-injection risk for module names and version metadata that begin with formula-significant characters | 8/10 |

### CSV formula injection

`CsvField()` currently only quotes fields and escapes embedded quotation marks. It does not neutralize spreadsheet formula prefixes such as `=`, `+`, `-`, or `@`.

The export writes module name, company, file version, product name, and path fields without formula-prefix neutralization. If a process or module provides such data, opening the exported CSV in spreadsheet software could interpret it as a formula.

**Recommendation:** Neutralize formula-significant leading characters in every exported text field, for example with a leading apostrophe. Also account for fields containing leading whitespace before formula-significant characters if spreadsheet applications treat them as formulas.

## Code quality findings

| # | Severity | File | Lines | Issue | Confidence |
|---|----------|------|-------|-------|------------|
| 1 | MEDIUM | MemoryInspector/MemoryInspector.cpp | 471-497 | Resident working-set calculation can overcount unaligned final pages | 9/10 |

### Resident working-set rounding

`ReadResidentBytes()` rounds `SizeOfImage` up to a page count, but adds a full page size for every resident page, including the final partial page. This can overstate resident module memory and classification totals by up to one page per module.

**Recommendation:** When counting a resident page, add `min(pageSize, imageSize - byteOffset)` rather than always adding `pageSize`.

## Scope

This review was limited to the current workspace implementation and export paths. It does not prove that the heuristics or machine configuration are malicious; module-memory and classification findings remain diagnostic estimates.
